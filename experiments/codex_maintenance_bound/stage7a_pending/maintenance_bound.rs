//! Experimental maintenance request accounting, before provider admission.
//!
//! A caller must obtain the count response from the authenticated public
//! Responses input-token endpoint for `count_body`, then send only `wire_body`.
//! This module does not authenticate a route, launch a request or read tokens.
//! It is deliberately not wired into the official CLI until those boundaries,
//! every retry/transport and durable process custody are independently covered.

use serde_json::Map;
use serde_json::Value;
use serde_json::json;
use std::fmt;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

const CELL_TOKENS: u64 = 125_000;
const MODEL: &str = "gpt-6.1-sol";
static NEXT_OWNER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BoundError {
    UnsupportedRequest,
    MissingCount,
    MissingUsage,
    InvalidUsage,
    BudgetExhausted,
    RequestAlreadyInFlight,
    ForeignCompletion,
    Halted,
}

impl fmt::Display for BoundError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "maintenance request bound: {self:?}")
    }
}

impl std::error::Error for BoundError {}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct CountRequest {
    original: Value,
    count_body: Value,
}

impl CountRequest {
    pub(crate) fn new(original: Value) -> Result<Self, BoundError> {
        let fields = original.as_object().ok_or(BoundError::UnsupportedRequest)?;
        let input_fields = [
            "model",
            "instructions",
            "input",
            "tools",
            "tool_choice",
            "parallel_tool_calls",
            "reasoning",
            "text",
        ];
        let delivery_fields = [
            "store",
            "stream",
            "include",
            "service_tier",
            "prompt_cache_key",
        ];
        if fields.keys().any(|key| {
            !input_fields.contains(&key.as_str()) && !delivery_fields.contains(&key.as_str())
        }) || fields.get("model") != Some(&json!(MODEL))
        {
            return Err(BoundError::UnsupportedRequest);
        }
        if original.pointer("/reasoning/effort") != Some(&json!("high"))
            || fields.get("store") != Some(&Value::Bool(false))
            || fields.get("stream") != Some(&Value::Bool(true))
            || !fields.get("input").is_some_and(Value::is_array)
            || !bounded_tools(fields.get("tools"))
            || contains_external_input(&original)
        {
            return Err(BoundError::UnsupportedRequest);
        }
        let mut count = Map::new();
        for key in input_fields {
            if let Some(value) = fields.get(key) {
                count.insert(key.to_string(), value.clone());
            }
        }
        // Internal Codex client_metadata/stream_options are intentionally not
        // accepted as public-API counting parameters. A future route adapter
        // must remove them from both requests under its own reviewed profile.
        // The full explicit input is counted; no conversation/template lookup
        // or automatic trimming may change it between count and generation.
        count.insert("truncation".to_string(), json!("disabled"));
        Ok(Self {
            original,
            count_body: Value::Object(count),
        })
    }

    pub(crate) fn count_body(&self) -> &Value {
        &self.count_body
    }
}

fn bounded_tools(value: Option<&Value>) -> bool {
    let Some(value) = value else { return true };
    let Some(tools) = value.as_array() else {
        return false;
    };
    // An allowlist prevents a newly introduced hosted tool from starting work
    // outside the counted text-model response and its output-token cap.
    tools.iter().all(|tool| {
        matches!(
            tool.get("type").and_then(Value::as_str),
            Some("function" | "custom")
        )
    })
}

fn contains_external_input(value: &Value) -> bool {
    match value {
        Value::Object(fields) => {
            if fields.keys().any(|key| {
                matches!(
                    key.as_str(),
                    "conversation"
                        | "previous_response_id"
                        | "file_id"
                        | "file_url"
                        | "image_url"
                        | "audio_url"
                        | "video_url"
                )
            }) {
                return true;
            }
            if let Some(kind) = fields.get("type").and_then(Value::as_str)
                && matches!(
                    kind,
                    "item_reference"
                        | "input_file"
                        | "input_image"
                        | "web_search"
                        | "web_search_preview"
                        | "file_search"
                        | "code_interpreter"
                        | "computer"
                        | "mcp"
                        | "tool_search"
                )
            {
                return true;
            }
            fields.values().any(contains_external_input)
        }
        Value::Array(values) => values.iter().any(contains_external_input),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => false,
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Reservation {
    owner: u64,
    sequence: u64,
    input_tokens: u64,
    output_limit: u64,
    maximum_charge: u64,
    wire_body: Value,
}

impl Reservation {
    pub(crate) fn wire_body(&self) -> &Value {
        &self.wire_body
    }

    pub(crate) fn maximum_charge(&self) -> u64 {
        self.maximum_charge
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ObservedUsage {
    pub(crate) input_tokens: u64,
    pub(crate) cached_input_tokens: u64,
    pub(crate) output_tokens: u64,
    pub(crate) reasoning_output_tokens: u64,
    pub(crate) conservative_charge: u64,
}

#[derive(Debug)]
pub(crate) struct CellBudget {
    owner: u64,
    charged: u64,
    sequence: u64,
    pending: Option<Reservation>,
    halted: bool,
}

impl Default for CellBudget {
    fn default() -> Self {
        // This namespace distinguishes cells in one process. It is not a
        // substitute for the separately required durable launch journal.
        let owner = NEXT_OWNER
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                value.checked_add(1)
            })
            .unwrap_or(0);
        Self {
            owner,
            charged: 0,
            sequence: 0,
            pending: None,
            halted: owner == 0,
        }
    }
}

impl CellBudget {
    pub(crate) fn ensure_idle(&self) -> Result<(), BoundError> {
        if self.halted {
            return Err(BoundError::Halted);
        }
        if self.pending.is_some() {
            return Err(BoundError::RequestAlreadyInFlight);
        }
        Ok(())
    }

    pub(crate) fn reserve(
        &mut self,
        counted_request: CountRequest,
        count_response: &Value,
        output_limit: u64,
    ) -> Result<Reservation, BoundError> {
        if self.halted {
            return Err(BoundError::Halted);
        }
        if self.pending.is_some() {
            return Err(BoundError::RequestAlreadyInFlight);
        }
        if count_response.get("object") != Some(&json!("response.input_tokens")) {
            return Err(BoundError::MissingCount);
        }
        let input_tokens = count_response
            .get("input_tokens")
            .and_then(Value::as_u64)
            .ok_or(BoundError::MissingCount)?;
        if input_tokens == 0 {
            return Err(BoundError::MissingCount);
        }
        if output_limit < 16 {
            return Err(BoundError::UnsupportedRequest);
        }
        let maximum_charge = output_limit
            .checked_mul(2)
            .and_then(|output| input_tokens.checked_add(output))
            .ok_or(BoundError::BudgetExhausted)?;
        if maximum_charge > CELL_TOKENS - self.charged {
            return Err(BoundError::BudgetExhausted);
        }
        let mut wire_body = counted_request.original;
        let fields = wire_body
            .as_object_mut()
            .ok_or(BoundError::UnsupportedRequest)?;
        fields.insert("max_output_tokens".to_string(), json!(output_limit));
        fields.insert("truncation".to_string(), json!("disabled"));
        self.sequence += 1;
        let reservation = Reservation {
            owner: self.owner,
            sequence: self.sequence,
            input_tokens,
            output_limit,
            maximum_charge,
            wire_body,
        };
        self.pending = Some(reservation.clone());
        Ok(reservation)
    }

    /// Give the original adaptive loop every output token still permitted by
    /// the conservative cell bound. No per-round quota is invented here.
    pub(crate) fn reserve_remaining(
        &mut self,
        counted_request: CountRequest,
        count_response: &Value,
    ) -> Result<Reservation, BoundError> {
        self.ensure_idle()?;
        if count_response.get("object") != Some(&json!("response.input_tokens")) {
            return Err(BoundError::MissingCount);
        }
        let input = count_response
            .get("input_tokens")
            .and_then(Value::as_u64)
            .filter(|value| *value > 0)
            .ok_or(BoundError::MissingCount)?;
        let output_limit = CELL_TOKENS
            .checked_sub(self.charged)
            .and_then(|remaining| remaining.checked_sub(input))
            .ok_or(BoundError::BudgetExhausted)?
            / 2;
        if output_limit < 16 {
            return Err(BoundError::BudgetExhausted);
        }
        self.reserve(counted_request, count_response, output_limit)
    }

    pub(crate) fn validate_completion(
        &self,
        reservation: &Reservation,
        raw_usage: &Value,
    ) -> Result<ObservedUsage, BoundError> {
        if self.halted {
            return Err(BoundError::Halted);
        }
        if self.pending.as_ref() != Some(reservation) {
            return Err(BoundError::ForeignCompletion);
        }
        self.checked_usage(reservation, raw_usage)
    }

    pub(crate) fn complete(
        &mut self,
        reservation: &Reservation,
        raw_usage: &Value,
    ) -> Result<ObservedUsage, BoundError> {
        let observed = self.validate_completion(reservation, raw_usage);
        match observed {
            Ok(observed) => {
                self.charged += observed.conservative_charge;
                self.pending = None;
                Ok(observed)
            }
            Err(error) => {
                // Unknown/invalid usage keeps the complete reservation held.
                // A cancellation or missing stream cannot turn it into zero.
                self.halted = true;
                Err(error)
            }
        }
    }

    fn checked_usage(
        &self,
        reservation: &Reservation,
        usage: &Value,
    ) -> Result<ObservedUsage, BoundError> {
        let values = [
            "/input_tokens",
            "/input_tokens_details/cached_tokens",
            "/output_tokens",
            "/output_tokens_details/reasoning_tokens",
        ];
        let mut counts = Vec::with_capacity(values.len());
        for path in values {
            counts.push(
                usage
                    .pointer(path)
                    .and_then(Value::as_u64)
                    .ok_or(BoundError::MissingUsage)?,
            );
        }
        let input = counts[0];
        let cached = counts[1];
        let output = counts[2];
        let reasoning = counts[3];
        let charge = input
            .checked_add(output)
            .and_then(|sum| sum.checked_add(reasoning))
            .ok_or(BoundError::InvalidUsage)?;
        if input > reservation.input_tokens
            || cached > input
            || output > reservation.output_limit
            || reasoning > output
            || charge > reservation.maximum_charge
            || (input == 0 && output == 0)
        {
            return Err(BoundError::InvalidUsage);
        }
        if let Some(total) = usage.get("total_tokens")
            && total.as_u64() != input.checked_add(output)
        {
            return Err(BoundError::InvalidUsage);
        }
        Ok(ObservedUsage {
            input_tokens: input,
            cached_input_tokens: cached,
            output_tokens: output,
            reasoning_output_tokens: reasoning,
            conservative_charge: charge,
        })
    }

    pub(crate) fn abandon(&mut self) {
        self.halted = true;
    }

    pub(crate) fn held_or_charged(&self) -> u64 {
        self.charged + self.pending.as_ref().map_or(0, Reservation::maximum_charge)
    }
}

#[cfg(test)]
#[path = "maintenance_bound_tests.rs"]
mod tests;
