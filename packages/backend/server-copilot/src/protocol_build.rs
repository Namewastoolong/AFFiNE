//! Multi-provider upstream protocol resolution and request builders
//! (`OpenAiChatCompletions`, `OpenAiResponses`, `AnthropicMessages`,
//! `GeminiStreamGenerateContent`) with native tool schemas and structured
//! output support.

use llm_adapter::{
  core::ReasoningConfig,
  protocol::{
    anthropic::request::encode_thinking,
    gemini::request::encode_thinking_config,
    openai::{encode_chat_reasoning, encode_responses_reasoning},
  },
};
use reqwest::{Client, RequestBuilder};
use serde_json::{Value, json};

use super::{
  ByokEndpoint, StreamTarget,
  protocol::UpstreamProtocol,
  protocol_messages::{to_anthropic_messages, to_gemini_contents, to_openai_chat_messages, to_openai_responses_input},
};
use server_types::DomainError;

pub fn resolve_protocol(
  provider: &str,
  byok_endpoint: Option<&ByokEndpoint>,
  model: &str,
) -> Result<UpstreamProtocol, DomainError> {
  if let Some(ByokEndpoint::OpenAiCompatible { dialect, .. }) = byok_endpoint
    && matches!(provider, "openai" | "anthropic" | "google" | "gemini")
  {
    return Ok(if dialect.as_deref() == Some("responses") {
      UpstreamProtocol::OpenAiResponses
    } else {
      UpstreamProtocol::OpenAiChatCompletions
    });
  }
  match (provider, byok_endpoint) {
    ("openai", _) => Ok(UpstreamProtocol::OpenAiChatCompletions),
    ("anthropic", Some(ByokEndpoint::ProviderDefault) | None) => Ok(UpstreamProtocol::AnthropicMessages),
    ("gemini" | "google", Some(ByokEndpoint::ProviderDefault) | None) => {
      if model.trim().is_empty() || model.chars().any(|c| matches!(c, '/' | '?' | '#')) {
        return Err(DomainError::Validation("invalid gemini model identifier".to_string()));
      }
      Ok(UpstreamProtocol::GeminiStreamGenerateContent)
    }
    _ => Err(DomainError::Validation(format!(
      "unsupported copilot streaming provider: {provider}"
    ))),
  }
}

pub(super) fn build_upstream_request(
  client: &Client,
  target: &StreamTarget,
  protocol: UpstreamProtocol,
  messages: &[Value],
) -> Result<RequestBuilder, DomainError> {
  build_upstream_request_with_schema(client, target, protocol, messages, None)
}

pub fn build_upstream_request_with_schema(
  client: &Client,
  target: &StreamTarget,
  protocol: UpstreamProtocol,
  messages: &[Value],
  json_schema: Option<&Value>,
) -> Result<RequestBuilder, DomainError> {
  build_upstream_request_with_tools(client, target, protocol, messages, json_schema, None)
}

pub(super) fn append_v1_path(base: &str, suffix: &str) -> String {
  let t = base.trim_end_matches('/');
  if t.ends_with("/v1") {
    format!("{t}/{suffix}")
  } else {
    format!("{t}/v1/{suffix}")
  }
}

fn split_system_and_raw_turns(messages: &[Value]) -> (String, Vec<&Value>) {
  let (mut system, mut turns) = (String::new(), Vec::new());
  for msg in messages {
    if msg.get("role").and_then(Value::as_str) == Some("system") {
      if let Some(text) = msg.get("content").and_then(Value::as_str) {
        if !system.is_empty() {
          system.push('\n');
        }
        system.push_str(text);
      }
    } else {
      turns.push(msg);
    }
  }
  (system, turns)
}

fn map_tools_schema(tools: &[Value], include_type: bool, schema_key: &str) -> Vec<Value> {
  tools
    .iter()
    .filter_map(|t| {
      let f = t.get("function")?;
      let mut obj = serde_json::Map::new();
      if include_type {
        obj.insert("type".into(), json!("function"));
      }
      obj.insert("name".into(), json!(f.get("name")?.as_str()?));
      obj.insert(
        "description".into(),
        json!(f.get("description").and_then(Value::as_str).unwrap_or_default()),
      );
      obj.insert(
        schema_key.into(),
        f.get("parameters")
          .cloned()
          .unwrap_or_else(|| json!({"type": "object"})),
      );
      Some(Value::Object(obj))
    })
    .collect()
}

pub fn build_upstream_request_with_tools(
  client: &Client,
  target: &StreamTarget,
  protocol: UpstreamProtocol,
  messages: &[Value],
  json_schema: Option<&Value>,
  tools: Option<&[Value]>,
) -> Result<RequestBuilder, DomainError> {
  let reasoning = match target.byok_endpoint {
    Some(ByokEndpoint::OpenAiCompatible { .. }) => None,
    _ => target
      .prompt_reasoning_effort
      .map(|effort| ReasoningConfig::default_only_effort(effort).to_value()),
  };
  let reasoning = reasoning.as_ref();
  match protocol {
    UpstreamProtocol::OpenAiChatCompletions => {
      let url = append_v1_path(&target.base_url, "chat/completions");
      let mut body = json!({
        "model": target.model,
        "stream": true,
        "messages": to_openai_chat_messages(messages)?,
      });
      if let Some((field, value)) = encode_chat_reasoning(&target.model, reasoning) {
        body[field] = value;
      }
      if let Some(tools) = tools.filter(|t| !t.is_empty()) {
        body["tools"] = Value::Array(tools.to_vec());
      }
      if let Some(schema) = json_schema {
        body["response_format"] = json!({
          "type": "json_schema",
          "json_schema": { "name": "structured_output", "strict": true, "schema": schema }
        });
      }
      Ok(
        client
          .post(&url)
          .header("Authorization", format!("Bearer {}", target.api_key.as_str()))
          .json(&body),
      )
    }
    UpstreamProtocol::OpenAiResponses => {
      let url = append_v1_path(&target.base_url, "responses");
      let (instructions, turns) = split_system_and_raw_turns(messages);
      let mut body = json!({
        "model": target.model,
        "stream": true,
        "instructions": instructions,
        "input": to_openai_responses_input(&turns)?,
      });
      if let Some(value) = encode_responses_reasoning(&target.model, reasoning) {
        body["reasoning"] = value;
      }
      if let Some(tools) = tools.filter(|t| !t.is_empty()) {
        let resp_tools = map_tools_schema(tools, true, "parameters");
        if !resp_tools.is_empty() {
          body["tools"] = Value::Array(resp_tools);
        }
      }
      if let Some(schema) = json_schema {
        body["text"] = json!({
          "format": { "type": "json_schema", "name": "structured_output", "strict": true, "schema": schema }
        });
      }
      Ok(
        client
          .post(&url)
          .header("Authorization", format!("Bearer {}", target.api_key.as_str()))
          .json(&body),
      )
    }
    UpstreamProtocol::AnthropicMessages => {
      let url = append_v1_path(&target.base_url, "messages");
      let (mut system, turns) = split_system_and_raw_turns(messages);
      if let Some(schema) = json_schema {
        if !system.is_empty() {
          system.push('\n');
        }
        system.push_str(&format!(
          "Respond ONLY with a valid JSON object matching schema: {schema}"
        ));
      }
      let mut body = json!({
        "model": target.model,
        "max_tokens": 4096,
        "stream": true,
        "system": system,
        "messages": to_anthropic_messages(&turns)?,
      });
      if let Some(params) = encode_thinking(&target.model, reasoning) {
        body["thinking"] = params.thinking;
        if let Some(output_config) = params.output_config {
          body["output_config"] = output_config;
        }
      }
      if let Some(tools) = tools.filter(|t| !t.is_empty()) {
        let ant_tools = map_tools_schema(tools, false, "input_schema");
        if !ant_tools.is_empty() {
          body["tools"] = Value::Array(ant_tools);
        }
      }
      Ok(
        client
          .post(&url)
          .header("x-api-key", target.api_key.as_str())
          .header("anthropic-version", "2023-06-01")
          .json(&body),
      )
    }
    UpstreamProtocol::GeminiStreamGenerateContent => {
      let base = target.base_url.trim_end_matches('/');
      let prefix = if base.ends_with("/v1beta") {
        base.to_string()
      } else {
        format!("{base}/v1beta")
      };
      let url = format!("{prefix}/models/{}:streamGenerateContent?alt=sse", target.model);
      let (system, turns) = split_system_and_raw_turns(messages);
      let mut body = json!({
        "systemInstruction": { "parts": [{ "text": system }] },
        "contents": to_gemini_contents(&turns)?,
      });
      if let Some(tools) = tools.filter(|t| !t.is_empty()) {
        let decls = map_tools_schema(tools, false, "parameters");
        if !decls.is_empty() {
          body["tools"] = json!([{ "functionDeclarations": decls }]);
        }
      }
      if let Some(schema) = json_schema {
        body["generationConfig"] = json!({
          "responseMimeType": "application/json",
          "responseSchema": schema,
        });
      }
      if let Some(thinking_config) = encode_thinking_config(&target.model, reasoning, false) {
        body["generationConfig"]["thinkingConfig"] = thinking_config;
      }
      Ok(
        client
          .post(&url)
          .header("x-goog-api-key", target.api_key.as_str())
          .json(&body),
      )
    }
  }
}
