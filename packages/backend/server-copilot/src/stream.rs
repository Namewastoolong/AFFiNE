use std::{convert::Infallible, sync::Arc};

use axum::response::sse::Event;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tracing::warn;
use zeroize::Zeroizing;

use super::{
  ByokEndpoint, CopilotMessageRole, CopilotRuntime, build_upstream_http_client, build_upstream_request,
  build_upstream_request_with_schema, image_stream_helpers::parse_sse_line_full, parse_sse_data, protocol::TokenUsage,
  resolve_protocol, sanitize_byok_error,
};
use server_types::DomainError;

const MAX_ERROR_BODY_BYTES: usize = 16 * 1024;
const MAX_SSE_LINE_BYTES: usize = 256 * 1024;
const MAX_ACCUMULATED_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CopilotStreamEvent {
  Delta { content: String },
  Done { message_id: String, content: String },
  Error { message: String },
}

#[derive(Clone, Copy)]
pub enum StreamMode {
  Text,
  Object,
  Action,
  Images,
}

impl StreamMode {
  pub(super) fn feature_kind(self, is_image_action: bool) -> &'static str {
    if is_image_action || matches!(self, Self::Images) {
      "image"
    } else if matches!(self, Self::Action) {
      "action"
    } else {
      "chat"
    }
  }
}

pub(super) const KNOWN_ACTION_IDS: &[&str] = &[
  "mindmap.generate",
  "slides.outline",
  "image.filter.sketch",
  "image.filter.clay",
  "image.filter.anime",
  "image.filter.pixel",
];

pub struct StreamTarget {
  pub base_url: String,
  pub byok_endpoint: Option<ByokEndpoint>,
  pub api_key: Zeroizing<String>,
  pub provider: String,
  pub model: String,
  pub using_byok: bool,
  pub provider_source: &'static str,
  pub requires_unlimited_copilot: bool,
  pub prompt_reasoning_effort: Option<&'static str>,
}

pub async fn stream_upstream_completion(
  runtime: Arc<CopilotRuntime>,
  session_id: String,
  user_id: String,
  target: StreamTarget,
  messages: Vec<Value>,
  tx: mpsc::Sender<Result<Event, Infallible>>,
) {
  let client = match build_upstream_http_client(&runtime, &target).await {
    Ok(client) => client,
    Err(err) => {
      let _ = send_event(
        &tx,
        &CopilotStreamEvent::Error {
          message: err.to_string(),
        },
      )
      .await;
      return;
    }
  };
  let protocol = match resolve_protocol(&target.provider, target.byok_endpoint.as_ref(), &target.model) {
    Ok(p) => p,
    Err(err) => {
      let _ = send_event(
        &tx,
        &CopilotStreamEvent::Error {
          message: err.to_string(),
        },
      )
      .await;
      return;
    }
  };
  let req = match build_upstream_request(&client, &target, protocol, &messages) {
    Ok(r) => r,
    Err(err) => {
      let _ = send_event(
        &tx,
        &CopilotStreamEvent::Error {
          message: err.to_string(),
        },
      )
      .await;
      return;
    }
  };
  let response = match req.send().await {
    Ok(resp) => resp,
    Err(err) => {
      let msg = sanitize_byok_error(&err.to_string(), Some(target.api_key.as_str()));
      warn!(provider = %target.provider, error = %msg, "copilot upstream request failed");
      let _ = send_event(
        &tx,
        &CopilotStreamEvent::Error {
          message: "upstream provider request failed".to_string(),
        },
      )
      .await;
      return;
    }
  };
  if !response.status().is_success() {
    let status = response.status();
    let body = read_bounded_error_body(response, MAX_ERROR_BODY_BYTES).await;
    let sanitized = sanitize_byok_error(&body, Some(target.api_key.as_str()));
    warn!(
      provider = %target.provider,
      status = %status.as_u16(),
      body = %sanitized,
      "copilot upstream returned non-2xx status"
    );
    let _ = send_event(
      &tx,
      &CopilotStreamEvent::Error {
        message: format!("upstream provider error (status {})", status.as_u16()),
      },
    )
    .await;
    return;
  }

  let mut accumulated = String::new();
  let mut line_buf: Vec<u8> = Vec::new();
  let mut stream = response.bytes_stream();
  let mut finished = false;
  while let Some(chunk) = stream.next().await {
    if tx.is_closed() {
      return;
    }
    let bytes = match chunk {
      Ok(b) => b,
      Err(err) => {
        let msg = sanitize_byok_error(&err.to_string(), Some(target.api_key.as_str()));
        warn!(provider = %target.provider, error = %msg, "copilot upstream stream read failed");
        let _ = send_event(
          &tx,
          &CopilotStreamEvent::Error {
            message: "upstream provider stream interrupted".to_string(),
          },
        )
        .await;
        return;
      }
    };
    line_buf.extend_from_slice(&bytes);

    while let Some(pos) = line_buf.iter().position(|b| *b == b'\n') {
      let raw_line: Vec<u8> = line_buf.drain(..=pos).collect();
      let line_owned =
        String::from_utf8(raw_line).unwrap_or_else(|err| String::from_utf8_lossy(err.as_bytes()).into_owned());
      let line = line_owned.trim();
      if let Some(data) = line.strip_prefix("data:").map(str::trim) {
        let parsed = parse_sse_data(protocol, data);
        if let Some(err_msg) = parsed.error {
          let _ = send_event(&tx, &CopilotStreamEvent::Error { message: err_msg }).await;
          return;
        }
        if let Some(delta) = parsed.delta {
          if accumulated.len().saturating_add(delta.len()) > MAX_ACCUMULATED_BYTES {
            let _ = send_event(
              &tx,
              &CopilotStreamEvent::Error {
                message: "copilot upstream response exceeded maximum size".to_string(),
              },
            )
            .await;
            return;
          }
          accumulated.push_str(&delta);
          if !send_event(&tx, &CopilotStreamEvent::Delta { content: delta }).await {
            return;
          }
        }
        if parsed.done {
          finished = true;
          break;
        }
      }
    }

    if finished {
      break;
    }
    if line_buf.len() > MAX_SSE_LINE_BYTES {
      let _ = send_event(
        &tx,
        &CopilotStreamEvent::Error {
          message: "copilot upstream SSE line exceeded maximum size".to_string(),
        },
      )
      .await;
      return;
    }
  }

  if !finished && !line_buf.is_empty() {
    let line_owned =
      String::from_utf8(line_buf).unwrap_or_else(|err| String::from_utf8_lossy(err.as_bytes()).into_owned());
    let line = line_owned.trim();
    if let Some(data) = line.strip_prefix("data:").map(str::trim) {
      let parsed = parse_sse_data(protocol, data);
      if let Some(err_msg) = parsed.error {
        let _ = send_event(&tx, &CopilotStreamEvent::Error { message: err_msg }).await;
        return;
      }
      if let Some(delta) = parsed.delta {
        if accumulated.len().saturating_add(delta.len()) > MAX_ACCUMULATED_BYTES {
          let _ = send_event(
            &tx,
            &CopilotStreamEvent::Error {
              message: "copilot upstream response exceeded maximum size".to_string(),
            },
          )
          .await;
          return;
        }
        accumulated.push_str(&delta);
        if !send_event(&tx, &CopilotStreamEvent::Delta { content: delta }).await {
          return;
        }
      }
      if parsed.done {
        finished = true;
      }
    }
  }

  if tx.is_closed() {
    return;
  }
  if !finished {
    let _ = send_event(
      &tx,
      &CopilotStreamEvent::Error {
        message: "copilot upstream stream ended prematurely".to_string(),
      },
    )
    .await;
    return;
  }
  match runtime
    .append_message(
      &session_id,
      &user_id,
      CopilotMessageRole::Assistant,
      &accumulated,
      None,
      Some(json!({ "model": target.model, "provider": target.provider })),
    )
    .await
  {
    Ok(saved) => {
      let _ = send_event(
        &tx,
        &CopilotStreamEvent::Done {
          message_id: saved.id,
          content: saved.content,
        },
      )
      .await;
    }
    Err(err) => {
      warn!(session_id = %session_id, error = %err, "failed to persist assistant message");
      let _ = send_event(
        &tx,
        &CopilotStreamEvent::Error {
          message: "failed to persist assistant response".to_string(),
        },
      )
      .await;
    }
  }
}

async fn read_bounded_error_body(response: reqwest::Response, max_bytes: usize) -> String {
  let mut collected = Vec::new();
  let mut stream = response.bytes_stream();
  while let Some(Ok(chunk)) = stream.next().await {
    let remaining = max_bytes.saturating_sub(collected.len());
    if remaining == 0 {
      break;
    }
    let take = chunk.len().min(remaining);
    collected.extend_from_slice(&chunk[..take]);
    if collected.len() >= max_bytes {
      break;
    }
  }
  String::from_utf8_lossy(&collected).into_owned()
}

async fn send_event(tx: &mpsc::Sender<Result<Event, Infallible>>, payload: &CopilotStreamEvent) -> bool {
  let Ok(data) = serde_json::to_string(payload) else {
    return false;
  };
  tx.send(Ok(Event::default().data(data))).await.is_ok()
}

pub(super) async fn collect_action_text(
  runtime: &CopilotRuntime,
  target: &StreamTarget,
  messages: &[Value],
  json_schema: Option<&Value>,
) -> Result<(String, TokenUsage), DomainError> {
  let client = build_upstream_http_client(runtime, target).await?;
  let protocol = resolve_protocol(&target.provider, target.byok_endpoint.as_ref(), &target.model)?;
  let response = build_upstream_request_with_schema(&client, target, protocol, messages, json_schema)?
    .send()
    .await
    .map_err(|err| {
      let msg = sanitize_byok_error(&err.to_string(), Some(target.api_key.as_str()));
      warn!(provider = %target.provider, error = %msg, "copilot action upstream request failed");
      DomainError::Internal("copilot_failed_to_generate_text".to_owned())
    })?;
  if !response.status().is_success() {
    let status = response.status().as_u16();
    return Err(DomainError::Internal(format!(
      "copilot_provider_side_error:{}:http:status {status}",
      target.provider
    )));
  }

  let (mut accumulated, mut line_buf) = (String::new(), Vec::new());
  let mut usage = TokenUsage::default();
  let mut stream = response.bytes_stream();
  let mut finished = false;
  while let Some(chunk) = stream.next().await {
    let bytes = chunk.map_err(|_| DomainError::Internal("copilot_failed_to_generate_text".to_owned()))?;
    line_buf.extend_from_slice(&bytes);
    let mut consumed = 0usize;
    while let Some(rel) = line_buf[consumed..].iter().position(|b| *b == b'\n') {
      let end = consumed + rel + 1;
      let parsed = parse_sse_line_full(
        &line_buf[consumed..end],
        protocol,
        &target.provider,
        target.api_key.as_str(),
      )?;
      consumed = end;
      if let Some(parsed) = parsed {
        if let Some(u) = parsed.usage {
          usage.update_in_round(u);
        }
        if let Some(delta) = parsed.delta {
          if accumulated.len().saturating_add(delta.len()) > MAX_ACCUMULATED_BYTES {
            return Err(DomainError::Internal("copilot_failed_to_generate_text".to_owned()));
          }
          accumulated.push_str(&delta);
        }
        if parsed.done {
          finished = true;
          break;
        }
      }
    }
    if consumed > 0 {
      line_buf.drain(..consumed);
    }
    if line_buf.len() > MAX_SSE_LINE_BYTES {
      return Err(DomainError::Internal("copilot_failed_to_generate_text".to_owned()));
    }
    if finished {
      break;
    }
  }
  if !finished
    && !line_buf.is_empty()
    && let Some(parsed) = parse_sse_line_full(&line_buf, protocol, &target.provider, target.api_key.as_str())?
  {
    if let Some(u) = parsed.usage {
      usage.update_in_round(u);
    }
    if let Some(delta) = parsed.delta {
      if accumulated.len().saturating_add(delta.len()) > MAX_ACCUMULATED_BYTES {
        return Err(DomainError::Internal("copilot_failed_to_generate_text".to_owned()));
      }
      accumulated.push_str(&delta);
    }
  }
  Ok((accumulated, usage))
}
