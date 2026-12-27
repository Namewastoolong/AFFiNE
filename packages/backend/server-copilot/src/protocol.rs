use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;

pub(super) use super::protocol_build::{
  build_upstream_request, build_upstream_request_with_schema, build_upstream_request_with_tools, resolve_protocol,
};

static GEMINI_CALL_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UpstreamProtocol {
  OpenAiChatCompletions,
  OpenAiResponses,
  AnthropicMessages,
  GeminiStreamGenerateContent,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct UpstreamToolCall {
  pub index: Option<usize>,
  pub id: String,
  pub name: String,
  pub arguments: String,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TokenUsage {
  pub prompt_tokens: i32,
  pub completion_tokens: i32,
  pub total_tokens: i32,
}

impl TokenUsage {
  pub fn update_in_round(&mut self, other: Self) {
    self.prompt_tokens = self.prompt_tokens.max(other.prompt_tokens);
    self.completion_tokens = self.completion_tokens.max(other.completion_tokens);
    let derived = self.prompt_tokens.saturating_add(self.completion_tokens);
    self.total_tokens = self.total_tokens.max(other.total_tokens).max(derived);
  }

  pub fn accumulate_round(&mut self, round: Self) {
    self.prompt_tokens = self.prompt_tokens.saturating_add(round.prompt_tokens);
    self.completion_tokens = self.completion_tokens.saturating_add(round.completion_tokens);
    self.total_tokens = self
      .total_tokens
      .saturating_add(round.total_tokens)
      .max(self.prompt_tokens.saturating_add(self.completion_tokens));
  }

  pub fn has_any(self) -> bool {
    self.prompt_tokens > 0 || self.completion_tokens > 0 || self.total_tokens > 0
  }
}

fn parse_token_count(val: Option<&Value>) -> i32 {
  val
    .and_then(Value::as_i64)
    .filter(|&n| n > 0)
    .map(|n| i32::try_from(n).unwrap_or(i32::MAX))
    .unwrap_or(0)
}

fn parse_usage_fields(obj: &Value, p_key: &str, c_key: &str, t_key: &str) -> Option<TokenUsage> {
  let usage = TokenUsage {
    prompt_tokens: parse_token_count(obj.get(p_key)),
    completion_tokens: parse_token_count(obj.get(c_key)),
    total_tokens: parse_token_count(obj.get(t_key)),
  };
  if usage.has_any() {
    let mut out = TokenUsage::default();
    out.update_in_round(usage);
    Some(out)
  } else {
    None
  }
}

#[derive(Default)]
pub struct ParsedSseChunk {
  pub delta: Option<String>,
  pub reasoning: Option<String>,
  pub tool_calls: Vec<UpstreamToolCall>,
  pub citations: Vec<(usize, String)>,
  pub usage: Option<TokenUsage>,
  pub done: bool,
  pub error: Option<String>,
}

fn extract_openai_citations(parsed: &Value) -> Vec<(usize, String)> {
  let mut citations = Vec::new();
  let sources = parsed
    .get("citations")
    .or_else(|| parsed.pointer("/choices/0/delta/citations"))
    .and_then(Value::as_array);
  if let Some(items) = sources {
    for (idx, item) in items.iter().enumerate() {
      let url = item
        .as_str()
        .or_else(|| item.get("url").and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty());
      if let Some(u) = url {
        let cite_idx = item
          .get("index")
          .and_then(Value::as_u64)
          .and_then(|n| usize::try_from(n).ok())
          .unwrap_or(idx + 1);
        citations.push((cite_idx, u.to_owned()));
      }
    }
  }
  citations
}

pub fn parse_sse_data(protocol: UpstreamProtocol, data: &str) -> ParsedSseChunk {
  if protocol == UpstreamProtocol::OpenAiChatCompletions && data == "[DONE]" {
    return ParsedSseChunk {
      done: true,
      ..ParsedSseChunk::default()
    };
  }
  let Ok(parsed) = serde_json::from_str::<Value>(data) else {
    return ParsedSseChunk::default();
  };
  match protocol {
    UpstreamProtocol::OpenAiChatCompletions => {
      if parsed.get("error").is_some_and(|e| !e.is_null()) {
        return ParsedSseChunk {
          error: Some("upstream provider stream error".to_string()),
          ..ParsedSseChunk::default()
        };
      }
      let delta = parsed
        .pointer("/choices/0/delta/content")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
      let reasoning = parsed
        .pointer("/choices/0/delta/reasoning_content")
        .or_else(|| parsed.pointer("/choices/0/delta/reasoning"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
      let mut tool_calls = Vec::new();
      if let Some(calls) = parsed.pointer("/choices/0/delta/tool_calls").and_then(Value::as_array) {
        for call in calls {
          let index = call
            .get("index")
            .and_then(Value::as_u64)
            .and_then(|n| usize::try_from(n).ok());
          let id = call.get("id").and_then(Value::as_str).unwrap_or_default().to_string();
          let name = call
            .pointer("/function/name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
          let arguments = call
            .pointer("/function/arguments")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
          if !id.is_empty() || !name.is_empty() || !arguments.is_empty() {
            tool_calls.push(UpstreamToolCall {
              index,
              id,
              name,
              arguments,
            });
          }
        }
      }
      let citations = extract_openai_citations(&parsed);
      let usage = parsed
        .get("usage")
        .and_then(|u| parse_usage_fields(u, "prompt_tokens", "completion_tokens", "total_tokens"));
      ParsedSseChunk {
        delta,
        reasoning,
        tool_calls,
        citations,
        usage,
        ..ParsedSseChunk::default()
      }
    }
    UpstreamProtocol::OpenAiResponses => match parsed.get("type").and_then(Value::as_str) {
      Some("response.output_text.delta") => ParsedSseChunk {
        delta: parsed
          .get("delta")
          .and_then(Value::as_str)
          .filter(|s| !s.is_empty())
          .map(str::to_string),
        ..ParsedSseChunk::default()
      },
      Some("response.reasoning_summary_text.delta" | "response.reasoning_text.delta") => ParsedSseChunk {
        reasoning: parsed
          .get("delta")
          .and_then(Value::as_str)
          .filter(|s| !s.is_empty())
          .map(str::to_string),
        ..ParsedSseChunk::default()
      },
      Some("response.output_item.added")
        if parsed.pointer("/item/type").and_then(Value::as_str) == Some("function_call") =>
      {
        let index = parsed
          .get("output_index")
          .and_then(Value::as_u64)
          .and_then(|n| usize::try_from(n).ok());
        let id = parsed
          .pointer("/item/call_id")
          .or_else(|| parsed.pointer("/item/id"))
          .and_then(Value::as_str)
          .unwrap_or_default()
          .to_string();
        let name = parsed
          .pointer("/item/name")
          .and_then(Value::as_str)
          .unwrap_or_default()
          .to_string();
        ParsedSseChunk {
          tool_calls: vec![UpstreamToolCall {
            index,
            id,
            name,
            arguments: String::new(),
          }],
          ..ParsedSseChunk::default()
        }
      }
      Some("response.function_call_arguments.delta") => {
        let index = parsed
          .get("output_index")
          .and_then(Value::as_u64)
          .and_then(|n| usize::try_from(n).ok());
        let delta = parsed
          .get("delta")
          .and_then(Value::as_str)
          .unwrap_or_default()
          .to_string();
        ParsedSseChunk {
          tool_calls: if delta.is_empty() {
            Vec::new()
          } else {
            vec![UpstreamToolCall {
              index,
              id: String::new(),
              name: String::new(),
              arguments: delta,
            }]
          },
          ..ParsedSseChunk::default()
        }
      }
      Some("response.output_text.annotation.added") => {
        let mut citations = Vec::new();
        if let Some(url) = parsed
          .pointer("/annotation/url")
          .and_then(Value::as_str)
          .map(str::trim)
          .filter(|s| !s.is_empty())
        {
          let idx = parsed
            .get("annotation_index")
            .and_then(Value::as_u64)
            .and_then(|n| usize::try_from(n + 1).ok())
            .unwrap_or(1);
          citations.push((idx, url.to_owned()));
        }
        ParsedSseChunk {
          citations,
          ..ParsedSseChunk::default()
        }
      }
      Some("response.completed") => ParsedSseChunk {
        usage: parsed
          .pointer("/response/usage")
          .and_then(|u| parse_usage_fields(u, "input_tokens", "output_tokens", "total_tokens")),
        done: true,
        ..ParsedSseChunk::default()
      },
      Some("response.failed" | "response.incomplete" | "response.cancelled" | "error") => ParsedSseChunk {
        error: Some("upstream provider stream incomplete or failed".to_string()),
        ..ParsedSseChunk::default()
      },
      _ => ParsedSseChunk::default(),
    },
    UpstreamProtocol::AnthropicMessages => match parsed.get("type").and_then(Value::as_str) {
      Some("content_block_start")
        if parsed.pointer("/content_block/type").and_then(Value::as_str) == Some("tool_use") =>
      {
        let index = parsed
          .get("index")
          .and_then(Value::as_u64)
          .and_then(|n| usize::try_from(n).ok());
        let id = parsed
          .pointer("/content_block/id")
          .and_then(Value::as_str)
          .unwrap_or_default()
          .to_string();
        let name = parsed
          .pointer("/content_block/name")
          .and_then(Value::as_str)
          .unwrap_or_default()
          .to_string();
        ParsedSseChunk {
          tool_calls: vec![UpstreamToolCall {
            index,
            id,
            name,
            arguments: String::new(),
          }],
          ..ParsedSseChunk::default()
        }
      }
      Some("content_block_delta") => {
        let index = parsed
          .get("index")
          .and_then(Value::as_u64)
          .and_then(|n| usize::try_from(n).ok());
        let delta_type = parsed.pointer("/delta/type").and_then(Value::as_str);
        if delta_type == Some("thinking_delta") {
          ParsedSseChunk {
            reasoning: parsed
              .pointer("/delta/thinking")
              .and_then(Value::as_str)
              .filter(|s| !s.is_empty())
              .map(str::to_string),
            ..ParsedSseChunk::default()
          }
        } else if delta_type == Some("input_json_delta") {
          let partial = parsed
            .pointer("/delta/partial_json")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
          ParsedSseChunk {
            tool_calls: if partial.is_empty() {
              Vec::new()
            } else {
              vec![UpstreamToolCall {
                index,
                id: String::new(),
                name: String::new(),
                arguments: partial,
              }]
            },
            ..ParsedSseChunk::default()
          }
        } else {
          ParsedSseChunk {
            delta: parsed
              .pointer("/delta/text")
              .and_then(Value::as_str)
              .filter(|s| !s.is_empty())
              .map(str::to_string),
            ..ParsedSseChunk::default()
          }
        }
      }
      Some("message_start") => ParsedSseChunk {
        usage: parsed
          .pointer("/message/usage")
          .and_then(|u| parse_usage_fields(u, "input_tokens", "output_tokens", "total_tokens")),
        ..ParsedSseChunk::default()
      },
      Some("message_delta") if parsed.pointer("/delta/stop_reason").and_then(Value::as_str) == Some("refusal") => {
        ParsedSseChunk {
          error: Some("upstream provider stream refused".to_string()),
          ..ParsedSseChunk::default()
        }
      }
      Some("message_delta") => ParsedSseChunk {
        usage: parsed
          .get("usage")
          .and_then(|u| parse_usage_fields(u, "input_tokens", "output_tokens", "total_tokens")),
        ..ParsedSseChunk::default()
      },
      Some("message_stop") => ParsedSseChunk {
        done: true,
        ..ParsedSseChunk::default()
      },
      Some("error") => ParsedSseChunk {
        error: Some("upstream provider stream error".to_string()),
        ..ParsedSseChunk::default()
      },
      _ => ParsedSseChunk::default(),
    },
    UpstreamProtocol::GeminiStreamGenerateContent => {
      if parsed.get("error").is_some() {
        return ParsedSseChunk {
          error: Some("upstream provider stream error".to_string()),
          ..ParsedSseChunk::default()
        };
      }
      let mut text = String::new();
      let mut reasoning = String::new();
      let mut tool_calls = Vec::new();
      if let Some(parts) = parsed.pointer("/candidates/0/content/parts").and_then(Value::as_array) {
        for part in parts {
          if let Some(piece) = part.get("text").and_then(Value::as_str) {
            if part.get("thought").and_then(Value::as_bool) == Some(true) {
              reasoning.push_str(piece);
            } else {
              text.push_str(piece);
            }
          }
          if let Some(fc) = part.get("functionCall").and_then(Value::as_object)
            && let Some(name) = fc.get("name").and_then(Value::as_str)
          {
            let args = fc.get("args").map(Value::to_string).unwrap_or_else(|| "{}".to_owned());
            let seq = GEMINI_CALL_SEQ.fetch_add(1, Ordering::Relaxed);
            tool_calls.push(UpstreamToolCall {
              index: None,
              id: format!("gemini-{name}-{seq}"),
              name: name.to_owned(),
              arguments: args,
            });
          }
        }
      }
      let mut citations = Vec::new();
      if let Some(chunks) = parsed
        .pointer("/candidates/0/groundingMetadata/groundingChunks")
        .and_then(Value::as_array)
      {
        for (idx, chunk) in chunks.iter().enumerate() {
          if let Some(uri) = chunk.pointer("/web/uri").and_then(Value::as_str) {
            citations.push((idx + 1, uri.to_owned()));
          }
        }
      }
      let finish_reason = parsed
        .pointer("/candidates/0/finishReason")
        .and_then(Value::as_str)
        .filter(|r| !r.is_empty());
      let (done, error) = match finish_reason {
        Some("STOP" | "MAX_TOKENS") => (true, None),
        Some(other) => (false, Some(format!("upstream provider stopped with reason: {other}"))),
        None => (false, None),
      };
      let usage = parsed
        .get("usageMetadata")
        .and_then(|u| parse_usage_fields(u, "promptTokenCount", "candidatesTokenCount", "totalTokenCount"));
      ParsedSseChunk {
        delta: (!text.is_empty()).then_some(text),
        reasoning: (!reasoning.is_empty()).then_some(reasoning),
        tool_calls,
        citations,
        usage,
        done,
        error,
      }
    }
  }
}
