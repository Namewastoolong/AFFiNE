//! Bounded Anthropic Messages SSE streaming adapter with SSRF validation and
//! secret-safe error sanitization.

use std::net::SocketAddr;
use std::time::Duration;

use futures_util::StreamExt;
use reqwest::{Client, redirect::Policy};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use server_domain::safe_fetch::{SafeFetchPolicy, is_blocked_ip, validate_url_policy};
use tokio::sync::mpsc;
use url::{Host, Url};
use zeroize::Zeroizing;

use super::sanitize_byok_error;
use server_types::DomainError;

pub const ANTHROPIC_DEFAULT_BASE_URL: &str = "https://api.anthropic.com";
pub const ANTHROPIC_API_VERSION: &str = "2023-06-01";
pub const PROVIDER_MAX_SSE_LINE_BYTES: usize = 256 * 1024;
pub const PROVIDER_MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
const MAX_ERROR_BODY_BYTES: usize = 16 * 1024;
const DNS_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnthropicMessageTurn {
  pub role: String,
  pub content: String,
}

#[derive(Clone)]
pub struct AnthropicStreamRequest {
  pub base_url: String,
  pub api_key: Zeroizing<String>,
  pub model: String,
  pub system: Option<String>,
  pub messages: Vec<AnthropicMessageTurn>,
  pub max_tokens: u32,
  pub policy: SafeFetchPolicy,
}

impl std::fmt::Debug for AnthropicStreamRequest {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("AnthropicStreamRequest")
      .field("base_url", &self.base_url)
      .field("api_key", &"[REDACTED]")
      .field("model", &self.model)
      .field("max_tokens", &self.max_tokens)
      .finish()
  }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AnthropicSseEvent {
  pub delta: Option<String>,
  pub done: bool,
  pub error: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AnthropicStreamOutput {
  pub text: String,
  pub total_bytes: usize,
}

pub fn build_anthropic_messages_url(base_url: &str) -> Result<String, DomainError> {
  let trimmed = base_url.trim().trim_end_matches('/');
  if trimmed.is_empty() {
    return Err(DomainError::Validation("anthropic base URL must not be empty".into()));
  }
  if trimmed.ends_with("/v1") {
    Ok(format!("{trimmed}/messages"))
  } else {
    Ok(format!("{trimmed}/v1/messages"))
  }
}

pub fn build_anthropic_messages_body(req: &AnthropicStreamRequest) -> Result<Value, DomainError> {
  if req.model.trim().is_empty() {
    return Err(DomainError::Validation("anthropic model must not be empty".into()));
  }
  let messages: Vec<Value> = req
    .messages
    .iter()
    .map(|turn| json!({ "role": turn.role, "content": turn.content }))
    .collect();
  let mut payload = json!({
    "model": req.model,
    "max_tokens": req.max_tokens.max(1),
    "stream": true,
    "messages": messages,
  });
  if let Some(system) = req.system.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
    payload["system"] = Value::String(system.to_owned());
  }
  Ok(payload)
}

pub fn parse_anthropic_sse_data(data: &str, api_key: Option<&str>) -> AnthropicSseEvent {
  let Ok(parsed) = serde_json::from_str::<Value>(data) else {
    return AnthropicSseEvent::default();
  };
  match parsed.get("type").and_then(Value::as_str) {
    Some("content_block_delta") => AnthropicSseEvent {
      delta: parsed
        .pointer("/delta/text")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned),
      ..AnthropicSseEvent::default()
    },
    Some("message_delta") if parsed.pointer("/delta/stop_reason").and_then(Value::as_str) == Some("refusal") => {
      AnthropicSseEvent {
        error: Some("anthropic stream refused".to_owned()),
        ..AnthropicSseEvent::default()
      }
    }
    Some("message_stop") => AnthropicSseEvent {
      done: true,
      ..AnthropicSseEvent::default()
    },
    Some("error") => {
      let raw = parsed
        .pointer("/error/message")
        .and_then(Value::as_str)
        .unwrap_or("anthropic stream error");
      AnthropicSseEvent {
        error: Some(sanitize_byok_error(raw, api_key)),
        ..AnthropicSseEvent::default()
      }
    }
    _ => AnthropicSseEvent::default(),
  }
}

pub async fn build_ssrf_pinned_client(url_str: &str, policy: &SafeFetchPolicy) -> Result<Client, DomainError> {
  let url = Url::parse(url_str).map_err(|e| DomainError::Validation(format!("invalid upstream URL: {e}")))?;
  validate_url_policy(&url, policy).map_err(|e| DomainError::Forbidden(format!("upstream URL blocked: {e}")))?;

  let port = url
    .port_or_known_default()
    .ok_or_else(|| DomainError::Validation("upstream URL has no default port".into()))?;
  let allow_private = policy.allow_private_origins.contains(&url.origin());

  let (domain_to_pin, addrs): (Option<String>, Vec<SocketAddr>) = match url.host() {
    Some(Host::Ipv4(v4)) => (None, vec![SocketAddr::new(v4.into(), port)]),
    Some(Host::Ipv6(v6)) => (None, vec![SocketAddr::new(v6.into(), port)]),
    Some(Host::Domain(domain)) => {
      let resolved = tokio::time::timeout(DNS_TIMEOUT, tokio::net::lookup_host((domain, port)))
        .await
        .map_err(|_| DomainError::Unavailable("upstream DNS resolution timed out".into()))?
        .map_err(|_| DomainError::Unavailable("upstream DNS resolution failed".into()))?;
      let list: Vec<SocketAddr> = resolved.collect();
      if list.is_empty() {
        return Err(DomainError::Unavailable("upstream DNS returned no addresses".into()));
      }
      (Some(domain.to_owned()), list)
    }
    None => return Err(DomainError::Validation("upstream URL missing host".into())),
  };

  if !allow_private && addrs.iter().any(|addr| is_blocked_ip(addr.ip())) {
    return Err(DomainError::Forbidden("upstream IP address is blocked".into()));
  }

  let mut builder = Client::builder()
    .no_proxy()
    .redirect(Policy::none())
    .connect_timeout(policy.connect_timeout)
    .timeout(policy.timeout);
  if let Some(domain) = domain_to_pin {
    builder = builder.resolve_to_addrs(&domain, &addrs);
  }
  builder
    .build()
    .map_err(|_| DomainError::Internal("failed to build upstream HTTP client".into()))
}

pub async fn read_bounded_error_text(response: reqwest::Response, api_key: Option<&str>) -> String {
  let mut buf = Vec::new();
  let mut stream = response.bytes_stream();
  while let Some(Ok(chunk)) = stream.next().await {
    let remaining = MAX_ERROR_BODY_BYTES.saturating_sub(buf.len());
    if remaining == 0 {
      break;
    }
    buf.extend_from_slice(&chunk[..chunk.len().min(remaining)]);
    if buf.len() >= MAX_ERROR_BODY_BYTES {
      break;
    }
  }
  sanitize_byok_error(&String::from_utf8_lossy(&buf), api_key)
}

pub(super) fn drain_bounded_sse_lines<F>(
  line_buf: &mut Vec<u8>,
  max_line_bytes: usize,
  mut on_line: F,
) -> Result<bool, DomainError>
where
  F: FnMut(&str) -> Result<bool, DomainError>,
{
  let mut offset = 0usize;
  let mut finished = false;
  while let Some(rel_pos) = line_buf[offset..].iter().position(|&b| b == b'\n') {
    if rel_pos > max_line_bytes {
      line_buf.clear();
      return Err(DomainError::Validation(
        "upstream SSE line exceeded maximum allowed size".into(),
      ));
    }
    let slice = &line_buf[offset..offset + rel_pos];
    offset += rel_pos + 1;
    let line = String::from_utf8_lossy(slice);
    if on_line(line.trim())? {
      finished = true;
      break;
    }
  }
  if offset > 0 {
    let remaining = line_buf.len() - offset;
    line_buf.copy_within(offset.., 0);
    line_buf.truncate(remaining);
  }
  if !finished && line_buf.len() > max_line_bytes {
    return Err(DomainError::Validation(
      "upstream SSE line exceeded maximum allowed size".into(),
    ));
  }
  Ok(finished)
}

pub async fn collect_bounded_sse_stream<F>(
  response: reqwest::Response,
  provider: &str,
  api_key: &str,
  max_body: usize,
  delta_tx: Option<&mpsc::Sender<String>>,
  mut parse_data: F,
) -> Result<(String, usize), DomainError>
where
  F: FnMut(&str) -> (Option<String>, bool, Option<String>),
{
  let mut accumulated = String::new();
  let mut line_buf = Vec::new();
  let mut total_bytes = 0usize;
  let mut finished = false;
  let mut stream = response.bytes_stream();

  while let Some(chunk) = stream.next().await {
    let bytes = chunk.map_err(|e| {
      DomainError::Unavailable(format!(
        "{provider} stream interrupted: {}",
        sanitize_byok_error(&e.to_string(), Some(api_key))
      ))
    })?;
    total_bytes = total_bytes.saturating_add(bytes.len());
    if total_bytes > max_body {
      return Err(DomainError::Validation(format!(
        "{provider} response exceeded maximum body size"
      )));
    }
    line_buf.extend_from_slice(&bytes);

    let mut pending_deltas = Vec::new();
    finished = drain_bounded_sse_lines(&mut line_buf, PROVIDER_MAX_SSE_LINE_BYTES, |line| {
      let Some(data) = line.strip_prefix("data:").map(str::trim) else {
        return Ok(false);
      };
      let (delta, done, error) = parse_data(data);
      if let Some(err) = error {
        return Err(DomainError::Unavailable(err));
      }
      if let Some(delta) = delta {
        accumulated.push_str(&delta);
        pending_deltas.push(delta);
      }
      Ok(done)
    })?;

    if let Some(tx) = delta_tx {
      for delta in pending_deltas {
        if tx.send(delta).await.is_err() {
          return Err(DomainError::Unavailable(format!("{provider} stream receiver closed")));
        }
      }
    }
    if finished {
      break;
    }
  }

  if !finished && !line_buf.is_empty() {
    if line_buf.len() > PROVIDER_MAX_SSE_LINE_BYTES {
      return Err(DomainError::Validation(
        "upstream SSE line exceeded maximum allowed size".into(),
      ));
    }
    let tail = String::from_utf8_lossy(&line_buf);
    if let Some(data) = tail.trim().strip_prefix("data:").map(str::trim) {
      let (delta, done, error) = parse_data(data);
      if let Some(err) = error {
        return Err(DomainError::Unavailable(err));
      }
      if let Some(delta) = delta {
        accumulated.push_str(&delta);
        if let Some(tx) = delta_tx {
          let _ = tx.send(delta).await;
        }
      }
      finished = done;
    }
  }

  if !finished {
    return Err(DomainError::Unavailable(format!(
      "{provider} stream ended without terminal event"
    )));
  }
  Ok((accumulated, total_bytes))
}

pub async fn stream_anthropic_messages(
  req: &AnthropicStreamRequest,
  delta_tx: Option<&mpsc::Sender<String>>,
) -> Result<AnthropicStreamOutput, DomainError> {
  let url = build_anthropic_messages_url(&req.base_url)?;
  let body = build_anthropic_messages_body(req)?;
  let client = build_ssrf_pinned_client(&url, &req.policy).await?;

  let response = client
    .post(&url)
    .header("x-api-key", req.api_key.as_str())
    .header("anthropic-version", ANTHROPIC_API_VERSION)
    .json(&body)
    .send()
    .await
    .map_err(|e| {
      DomainError::Unavailable(format!(
        "anthropic request failed: {}",
        sanitize_byok_error(&e.to_string(), Some(req.api_key.as_str()))
      ))
    })?;

  if !response.status().is_success() {
    let status = response.status().as_u16();
    let msg = read_bounded_error_text(response, Some(req.api_key.as_str())).await;
    return Err(DomainError::Unavailable(format!(
      "anthropic upstream returned status {status}: {msg}"
    )));
  }

  let max_body = req.policy.max_response_bytes.min(PROVIDER_MAX_RESPONSE_BYTES);
  let (text, total_bytes) = collect_bounded_sse_stream(
    response,
    "anthropic",
    req.api_key.as_str(),
    max_body,
    delta_tx,
    |data| {
      let ev = parse_anthropic_sse_data(data, Some(req.api_key.as_str()));
      (ev.delta, ev.done, ev.error)
    },
  )
  .await?;
  Ok(AnthropicStreamOutput { text, total_bytes })
}
