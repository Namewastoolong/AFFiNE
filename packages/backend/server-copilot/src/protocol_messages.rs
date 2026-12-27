//! Provider-specific neutral-to-wire message conversion for OpenAI Chat
//! Completions, OpenAI Responses, Anthropic Messages, and Gemini GenerateContent.

use serde_json::{Value, json};

use server_types::DomainError;

fn attachment_filename(part: &Value, default_name: &str) -> String {
  part
    .get("filename")
    .and_then(Value::as_str)
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .unwrap_or(default_name)
    .to_owned()
}

fn openai_audio_format(mime: &str) -> Option<&'static str> {
  match mime.to_ascii_lowercase().as_str() {
    "audio/wav" | "audio/x-wav" | "audio/wave" => Some("wav"),
    "audio/mpeg" | "audio/mp3" => Some("mp3"),
    _ => None,
  }
}

fn unsupported_or_historical_text(part: &Value, mime: &str) -> Result<String, DomainError> {
  if part.get("current_turn").and_then(Value::as_bool) == Some(false) {
    Ok(format!("[Attachment omitted: unsupported media type {mime}]"))
  } else {
    Err(DomainError::Validation(format!(
      "unsupported_attachment_mime_for_provider:{mime}"
    )))
  }
}

fn is_gemini_inline_mime(mime: &str) -> bool {
  let m = mime.to_ascii_lowercase();
  m.starts_with("image/")
    || m.starts_with("audio/")
    || m.starts_with("video/")
    || m.starts_with("text/")
    || m == "application/pdf"
}

fn parse_call_args(call: &Value) -> Value {
  let raw = call
    .pointer("/function/arguments")
    .and_then(Value::as_str)
    .unwrap_or("{}");
  serde_json::from_str(raw).unwrap_or_else(|_| json!({}))
}

/// Converts internal neutral message objects into standard OpenAI Chat
/// Completions messages (stripping non-standard top-level keys).
pub(super) fn to_openai_chat_messages(messages: &[Value]) -> Result<Vec<Value>, DomainError> {
  let mut out = Vec::with_capacity(messages.len());
  for msg in messages {
    let role = msg.get("role").and_then(Value::as_str).unwrap_or("user");
    if role == "tool" {
      out.push(json!({
        "role": "tool",
        "tool_call_id": msg.get("tool_call_id").and_then(Value::as_str).unwrap_or_default(),
        "content": msg.get("content").and_then(Value::as_str).unwrap_or_default(),
      }));
      continue;
    }
    if let Some(calls) = msg.get("tool_calls").and_then(Value::as_array) {
      out.push(json!({
        "role": "assistant",
        "content": msg.get("content").cloned().unwrap_or_else(|| Value::String(String::new())),
        "tool_calls": calls,
      }));
      continue;
    }
    let content = match msg.get("media_parts").and_then(Value::as_array) {
      Some(parts) if !parts.is_empty() => {
        let mut blocks = Vec::with_capacity(parts.len() + 1);
        let text = msg.get("content").and_then(Value::as_str).unwrap_or_default();
        if !text.is_empty() {
          blocks.push(json!({ "type": "text", "text": text }));
        }
        for part in parts {
          let mime = part
            .get("mime")
            .and_then(Value::as_str)
            .unwrap_or("application/octet-stream");
          if let Some(text_preview) = part.get("text").and_then(Value::as_str) {
            blocks.push(json!({ "type": "text", "text": text_preview }));
            continue;
          }
          let data = part.get("data").and_then(Value::as_str).unwrap_or_default();
          if mime.starts_with("image/") {
            blocks.push(json!({
              "type": "image_url",
              "image_url": { "url": format!("data:{mime};base64,{data}") }
            }));
          } else if mime == "application/pdf" {
            let filename = attachment_filename(part, "attachment.pdf");
            blocks.push(json!({
              "type": "file",
              "file": { "filename": filename, "file_data": format!("data:{mime};base64,{data}") }
            }));
          } else if let Some(fmt) = openai_audio_format(mime) {
            blocks.push(json!({
              "type": "input_audio",
              "input_audio": { "data": data, "format": fmt }
            }));
          } else {
            blocks.push(json!({ "type": "text", "text": unsupported_or_historical_text(part, mime)? }));
          }
        }
        Value::Array(blocks)
      }
      _ => msg
        .get("content")
        .cloned()
        .unwrap_or_else(|| Value::String(String::new())),
    };
    out.push(json!({ "role": role, "content": content }));
  }
  Ok(out)
}

pub(super) fn to_openai_responses_input(turns: &[&Value]) -> Result<Vec<Value>, DomainError> {
  let mut items = Vec::with_capacity(turns.len());
  for msg in turns {
    let role = msg.get("role").and_then(Value::as_str).unwrap_or("user");
    if role == "tool" {
      items.push(json!({
        "type": "function_call_output",
        "call_id": msg.get("tool_call_id").and_then(Value::as_str).unwrap_or_default(),
        "output": msg.get("content").and_then(Value::as_str).unwrap_or_default(),
      }));
      continue;
    }
    if let Some(calls) = msg.get("tool_calls").and_then(Value::as_array) {
      for call in calls {
        items.push(json!({
          "type": "function_call",
          "call_id": call.get("id").and_then(Value::as_str).unwrap_or_default(),
          "name": call.pointer("/function/name").and_then(Value::as_str).unwrap_or_default(),
          "arguments": call.pointer("/function/arguments").and_then(Value::as_str).unwrap_or("{}"),
        }));
      }
      continue;
    }
    let text = msg.get("content").and_then(Value::as_str).unwrap_or_default();
    if let Some(parts) = msg.get("media_parts").and_then(Value::as_array)
      && !parts.is_empty()
    {
      let mut blocks = Vec::with_capacity(parts.len() + 1);
      if !text.is_empty() {
        blocks.push(json!({ "type": "input_text", "text": text }));
      }
      for part in parts {
        let mime = part
          .get("mime")
          .and_then(Value::as_str)
          .unwrap_or("application/octet-stream");
        if let Some(preview) = part.get("text").and_then(Value::as_str) {
          blocks.push(json!({ "type": "input_text", "text": preview }));
          continue;
        }
        let data = part.get("data").and_then(Value::as_str).unwrap_or_default();
        if mime.starts_with("image/") {
          blocks.push(json!({
            "type": "input_image",
            "image_url": format!("data:{mime};base64,{data}")
          }));
        } else if mime == "application/pdf" {
          let filename = attachment_filename(part, "attachment.pdf");
          blocks.push(json!({
            "type": "input_file",
            "filename": filename,
            "file_data": format!("data:{mime};base64,{data}")
          }));
        } else {
          blocks.push(json!({ "type": "input_text", "text": unsupported_or_historical_text(part, mime)? }));
        }
      }
      items.push(json!({ "role": role, "content": blocks }));
    } else {
      items.push(json!({ "role": role, "content": text }));
    }
  }
  Ok(items)
}

pub fn to_anthropic_messages(turns: &[&Value]) -> Result<Vec<Value>, DomainError> {
  let mut out: Vec<Value> = Vec::with_capacity(turns.len());
  for msg in turns {
    let role = msg.get("role").and_then(Value::as_str).unwrap_or("user");
    if role == "tool" {
      let block = json!({
        "type": "tool_result",
        "tool_use_id": msg.get("tool_call_id").and_then(Value::as_str).unwrap_or_default(),
        "content": msg.get("content").and_then(Value::as_str).unwrap_or_default(),
      });
      if let Some(last) = out.last_mut()
        && last.get("role").and_then(Value::as_str) == Some("user")
        && let Some(arr) = last.get_mut("content").and_then(Value::as_array_mut)
        && !arr.is_empty()
        && arr
          .iter()
          .all(|b| b.get("type").and_then(Value::as_str) == Some("tool_result"))
      {
        arr.push(block);
      } else {
        out.push(json!({ "role": "user", "content": [block] }));
      }
      continue;
    }
    if let Some(calls) = msg.get("tool_calls").and_then(Value::as_array) {
      let mut blocks = Vec::with_capacity(calls.len() + 1);
      if let Some(round_text) = msg.get("content").and_then(Value::as_str)
        && !round_text.is_empty()
      {
        blocks.push(json!({ "type": "text", "text": round_text }));
      }
      for call in calls {
        blocks.push(json!({
          "type": "tool_use",
          "id": call.get("id").and_then(Value::as_str).unwrap_or_default(),
          "name": call.pointer("/function/name").and_then(Value::as_str).unwrap_or_default(),
          "input": parse_call_args(call),
        }));
      }
      out.push(json!({ "role": "assistant", "content": blocks }));
      continue;
    }
    let text = msg.get("content").and_then(Value::as_str).unwrap_or_default();
    if let Some(parts) = msg.get("media_parts").and_then(Value::as_array)
      && !parts.is_empty()
    {
      let mut blocks = Vec::with_capacity(parts.len() + 1);
      for part in parts {
        let mime = part
          .get("mime")
          .and_then(Value::as_str)
          .unwrap_or("application/octet-stream");
        if let Some(preview) = part.get("text").and_then(Value::as_str) {
          blocks.push(json!({ "type": "text", "text": preview }));
          continue;
        }
        let data = part.get("data").and_then(Value::as_str).unwrap_or_default();
        if mime.starts_with("image/") {
          blocks.push(json!({
            "type": "image",
            "source": { "type": "base64", "media_type": mime, "data": data }
          }));
        } else if mime == "application/pdf" {
          blocks.push(json!({
            "type": "document",
            "source": { "type": "base64", "media_type": mime, "data": data }
          }));
        } else {
          blocks.push(json!({ "type": "text", "text": unsupported_or_historical_text(part, mime)? }));
        }
      }
      if !text.is_empty() {
        blocks.push(json!({ "type": "text", "text": text }));
      }
      out.push(json!({ "role": role, "content": blocks }));
    } else {
      out.push(json!({ "role": role, "content": text }));
    }
  }
  Ok(out)
}

pub fn to_gemini_contents(turns: &[&Value]) -> Result<Vec<Value>, DomainError> {
  let mut out: Vec<Value> = Vec::with_capacity(turns.len());
  for msg in turns {
    let role = msg.get("role").and_then(Value::as_str).unwrap_or("user");
    if role == "tool" {
      let name = msg
        .get("tool_name")
        .or_else(|| msg.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("tool");
      let raw = msg.get("content").and_then(Value::as_str).unwrap_or("{}");
      let response_val: Value = serde_json::from_str(raw).unwrap_or_else(|_| json!({ "output": raw }));
      let part = json!({ "functionResponse": { "name": name, "response": response_val } });
      if let Some(last) = out.last_mut()
        && last.get("role").and_then(Value::as_str) == Some("user")
        && let Some(parts) = last.get_mut("parts").and_then(Value::as_array_mut)
        && !parts.is_empty()
        && parts.iter().any(|p| p.get("functionResponse").is_some())
      {
        parts.push(part);
      } else {
        out.push(json!({ "role": "user", "parts": [part] }));
      }
      continue;
    }
    if let Some(calls) = msg.get("tool_calls").and_then(Value::as_array) {
      let mut parts = Vec::with_capacity(calls.len() + 1);
      if let Some(round_text) = msg.get("content").and_then(Value::as_str)
        && !round_text.is_empty()
      {
        parts.push(json!({ "text": round_text }));
      }
      for call in calls {
        parts.push(json!({
          "functionCall": {
            "name": call.pointer("/function/name").and_then(Value::as_str).unwrap_or_default(),
            "args": parse_call_args(call),
          }
        }));
      }
      out.push(json!({ "role": "model", "parts": parts }));
      continue;
    }
    let gemini_role = if role == "assistant" { "model" } else { "user" };
    let text = msg.get("content").and_then(Value::as_str).unwrap_or_default();
    let mut parts = Vec::new();
    if let Some(media) = msg.get("media_parts").and_then(Value::as_array) {
      for part in media {
        let mime = part
          .get("mime")
          .and_then(Value::as_str)
          .unwrap_or("application/octet-stream");
        if let Some(preview) = part.get("text").and_then(Value::as_str) {
          parts.push(json!({ "text": preview }));
          continue;
        }
        let data = part.get("data").and_then(Value::as_str).unwrap_or_default();
        if !data.is_empty() && is_gemini_inline_mime(mime) {
          parts.push(json!({ "inlineData": { "mimeType": mime, "data": data } }));
        } else {
          parts.push(json!({ "text": unsupported_or_historical_text(part, mime)? }));
        }
      }
    }
    if !text.is_empty() || parts.is_empty() {
      parts.push(json!({ "text": text }));
    }
    out.push(json!({ "role": gemini_role, "parts": parts }));
  }
  Ok(out)
}
