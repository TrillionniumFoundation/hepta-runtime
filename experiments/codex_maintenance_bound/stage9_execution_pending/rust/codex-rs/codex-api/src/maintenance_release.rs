//! Validate the complete already-charged stream before the original loop sees it.
//! No partial model output or tool call is released before terminal usage and
//! the durable budget completion. The exact original SSE bytes are replayed.
use crate::maintenance_http::Completion;
use crate::maintenance_scope::MAINTENANCE_MCP_NAMESPACE;
use bytes::Bytes;
use eventsource_stream::Eventsource;
use futures::StreamExt;
use serde::Deserialize;
use serde::Deserializer;
use serde::de::MapAccess;
use serde::de::SeqAccess;
use serde::de::Visitor;
use serde_json::Map;
use serde_json::Number;
use serde_json::Value;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::fmt;

const MAX_BYTES: usize = 8 * 1024 * 1024;
const TOOLS: [&str; 8] = [
    "maintenance_describe",
    "maintenance_read",
    "maintenance_plan",
    "maintenance_candidate",
    "maintenance_probe",
    "maintenance_check",
    "maintenance_finish",
    "maintenance_status",
];

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("maintenance delivery lacks exact complete original response evidence")]
pub(crate) struct ReleaseError;

struct StrictValue(Value);

impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StrictVisitor;
        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = StrictValue;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("finite JSON with no duplicate object member")
            }
            fn visit_bool<E: serde::de::Error>(self, value: bool) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Bool(value)))
            }
            fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Number(value.into())))
            }
            fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Number(value.into())))
            }
            fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<Self::Value, E> {
                Number::from_f64(value)
                    .map(|number| StrictValue(Value::Number(number)))
                    .ok_or_else(|| E::custom("non-finite JSON number"))
            }
            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::String(value.to_string())))
            }
            fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::String(value)))
            }
            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Null))
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Null))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut values = Vec::new();
                while let Some(StrictValue(value)) = seq.next_element()? {
                    values.push(value);
                }
                Ok(StrictValue(Value::Array(values)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut values = Map::new();
                while let Some((key, StrictValue(value))) = map.next_entry::<String, StrictValue>()? {
                    if values.insert(key, value).is_some() {
                        return Err(serde::de::Error::custom("duplicate JSON member"));
                    }
                }
                Ok(StrictValue(Value::Object(values)))
            }
        }
        deserializer.deserialize_any(StrictVisitor)
    }
}

pub(crate) fn strict_json(raw: &[u8], maximum: usize) -> Result<Value, ReleaseError> {
    if raw.is_empty() || raw.len() > maximum {
        return Err(ReleaseError);
    }
    let mut parser = serde_json::Deserializer::from_slice(raw);
    let StrictValue(value) = StrictValue::deserialize(&mut parser).map_err(|_| ReleaseError)?;
    parser.end().map_err(|_| ReleaseError)?;
    Ok(value)
}

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub(crate) struct ToolPermit {
    pub(crate) call_id: String,
    pub(crate) item_id: String,
    pub(crate) name: String,
    pub(crate) arguments: Value,
    pub(crate) output_index: u64,
}

fn nonempty(value: &Value, maximum: usize) -> Result<&str, ReleaseError> {
    value
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= maximum)
        .ok_or(ReleaseError)
}

fn same_json(left: &Value, right: &Value) -> Result<bool, ReleaseError> {
    let mut left = left.clone();
    let mut right = right.clone();
    left.sort_all_objects();
    right.sort_all_objects();
    Ok(serde_json::to_vec(&left).map_err(|_| ReleaseError)?
        == serde_json::to_vec(&right).map_err(|_| ReleaseError)?)
}

// Eventsource follows the permissive SSE rules. The execution profile first
// rejects ambiguous framing so its independent reader cannot see different
// event bytes from the original loop, including an ignored partial EOF frame.
fn checked_framing(raw: &[u8]) -> Result<(), ReleaseError> {
    let text = std::str::from_utf8(raw).map_err(|_| ReleaseError)?;
    if text.contains('\0') || text.starts_with('\u{feff}') {
        return Err(ReleaseError);
    }
    let normalized = text.replace("\r\n", "\n");
    if normalized.contains('\r') || !normalized.ends_with("\n\n") {
        return Err(ReleaseError);
    }
    let mut events = 0usize;
    for frame in normalized.split("\n\n") {
        let mut data = false;
        let mut event = false;
        for line in frame.split('\n') {
            if line.is_empty() || line.starts_with(':') {
                continue;
            }
            let (key, body) = line.split_once(':').ok_or(ReleaseError)?;
            let body = body.strip_prefix(' ').unwrap_or(body);
            match key {
                "data" => data = true,
                "event" if !event => event = true,
                "id" => {}
                "retry" if !body.is_empty() && body.bytes().all(|byte| byte.is_ascii_digit()) => {}
                _ => return Err(ReleaseError),
            }
        }
        events += usize::from(data);
    }
    if events == 0 || events > 65_536 {
        return Err(ReleaseError);
    }
    Ok(())
}

fn checked_output(value: &Value) -> Result<(), ReleaseError> {
    if !matches!(
        value.get("type").and_then(Value::as_str),
        Some("message" | "reasoning" | "function_call")
    ) {
        return Err(ReleaseError);
    }
    Ok(())
}

/// This is downstream of BoundedResponses::finish. It never performs counting,
/// generation or authentication and cannot replace terminal usage verification.
pub(crate) async fn verify_complete_stream(
    raw: &[u8],
    completion: &Completion,
    context: &str,
) -> Result<Vec<ToolPermit>, ReleaseError> {
    if raw.is_empty() || raw.len() > MAX_BYTES || context.is_empty() {
        return Err(ReleaseError);
    }
    checked_framing(raw)?;
    let bytes = Bytes::copy_from_slice(raw);
    let stream = futures::stream::once(async move { Ok::<Bytes, std::io::Error>(bytes) });
    let mut events = Box::pin(stream.eventsource());
    let mut created = false;
    let mut terminal = false;
    let mut marker = false;
    let mut count = 0usize;
    let mut added = BTreeMap::<u64, Value>::new();
    let mut done = BTreeMap::<u64, Value>::new();
    while let Some(event) = events.next().await {
        count += 1;
        if count > 65_536 {
            return Err(ReleaseError);
        }
        let event = event.map_err(|_| ReleaseError)?;
        if event.data == "[DONE]" {
            if !terminal || marker {
                return Err(ReleaseError);
            }
            marker = true;
            continue;
        }
        if terminal || marker {
            return Err(ReleaseError);
        }
        let value = strict_json(event.data.as_bytes(), MAX_BYTES)?;
        let kind = nonempty(&value["type"], 256)?;
        if !event.event.is_empty() && event.event != "message" && event.event != kind {
            return Err(ReleaseError);
        }
        if kind == "response.created" {
            let response = &value["response"];
            if created
                || response["id"].as_str() != Some(completion.response_id.as_str())
                || response["model"] != "gpt-6.1-sol"
                || response["status"] != "in_progress"
            {
                return Err(ReleaseError);
            }
            created = true;
            continue;
        }
        if !created
            || !kind.starts_with("response.")
            || matches!(kind, "response.failed" | "response.error")
        {
            return Err(ReleaseError);
        }
        match kind {
            "response.output_item.added" | "response.output_item.done" => {
                let index = value["output_index"]
                    .as_u64()
                    .filter(|index| *index < 1024)
                    .ok_or(ReleaseError)?;
                let output = &value["item"];
                checked_output(output)?;
                let destination = if kind == "response.output_item.added" {
                    &mut added
                } else {
                    &mut done
                };
                if destination.insert(index, output.clone()).is_some() {
                    return Err(ReleaseError);
                }
            }
            "response.completed" | "response.incomplete" => {
                if !same_json(&value["response"], &completion.terminal_response)? {
                    return Err(ReleaseError);
                }
                terminal = true;
            }
            _ => {}
        }
    }
    if !terminal {
        return Err(ReleaseError);
    }
    let outputs = completion.terminal_response["output"]
        .as_array()
        .filter(|items| items.len() <= 1024)
        .ok_or(ReleaseError)?;
    if done.len() != outputs.len() || added.keys().any(|index| !done.contains_key(index)) {
        return Err(ReleaseError);
    }
    let mut permits = Vec::new();
    let mut call_ids = BTreeSet::new();
    let mut item_ids = BTreeSet::new();
    let mut keys = BTreeSet::new();
    for (index, output) in outputs.iter().enumerate() {
        let index = index as u64;
        if !same_json(done.get(&index).ok_or(ReleaseError)?, output)? {
            return Err(ReleaseError);
        }
        if let Some(initial) = added.get(&index) {
            if initial["type"] != output["type"] || initial["id"] != output["id"] {
                return Err(ReleaseError);
            }
            if output["type"] == "function_call" {
                for key in ["name", "namespace", "call_id"] {
                    if initial[key] != output[key] {
                        return Err(ReleaseError);
                    }
                }
                let prefix = match initial.get("arguments") {
                    None => "",
                    Some(Value::String(value)) => value.as_str(),
                    _ => return Err(ReleaseError),
                };
                if !nonempty(&output["arguments"], 2 << 20)?.starts_with(prefix) {
                    return Err(ReleaseError);
                }
            }
        }
        if output["type"] != "function_call" {
            continue;
        }
        let name = nonempty(&output["name"], 128)?;
        if output["namespace"] != MAINTENANCE_MCP_NAMESPACE || !TOOLS.contains(&name) {
            return Err(ReleaseError);
        }
        let call_id = nonempty(&output["call_id"], 512)?;
        let item_id = nonempty(&output["id"], 512)?;
        if !call_ids.insert(call_id.to_string()) || !item_ids.insert(item_id.to_string()) {
            return Err(ReleaseError);
        }
        let arguments = strict_json(nonempty(&output["arguments"], 2 << 20)?.as_bytes(), 2 << 20)?;
        if !arguments.is_object() {
            return Err(ReleaseError);
        }
        let key = nonempty(&arguments["idempotency_key"], 160)?;
        if !key
            .bytes()
            .all(|v| v.is_ascii_alphanumeric() || matches!(v, b'_' | b'.' | b':' | b'-'))
            || !keys.insert(key.to_string())
            || (name != "maintenance_describe" && arguments["context"].as_str() != Some(context))
        {
            return Err(ReleaseError);
        }
        permits.push(ToolPermit {
            call_id: call_id.to_string(),
            item_id: item_id.to_string(),
            name: name.to_string(),
            arguments,
            output_index: index,
        });
    }
    for controlled in ["maintenance_plan", "maintenance_finish"] {
        if permits.iter().filter(|permit| permit.name == controlled).count() > 1 {
            return Err(ReleaseError);
        }
    }
    Ok(permits)
}

#[cfg(test)]
#[path = "maintenance_release_tests.rs"]
mod tests;
