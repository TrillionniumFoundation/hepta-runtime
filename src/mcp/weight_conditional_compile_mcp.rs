// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Read-only MCP transport for exact finite-law conditional analysis.
//!
//! The inner JSON remains an opaque UTF-8 string until the original raw-byte
//! analyzer parses it. No numeric Value conversion occurs at this boundary.
//! A blocking worker owns admission until bounded encoding finishes, including
//! after cancellation of its asynchronous waiter. Source hashes identify the
//! compiled implementation, not a binary or authenticated law/checkpoint.

use anyhow::{ensure, Context, Result};
use rmcp::model::{CallToolResult, ContentBlock};
use rmcp::schemars;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

use super::weight_conditional_compile as core;

const MAX_ENVELOPE_BYTES: usize = core::MAX_OUTPUT_BYTES + 16_384;
const DEADLINE: Duration = Duration::from_secs(5);
static WORKERS: OnceLock<Arc<Semaphore>> = OnceLock::new();

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConditionalCompileParams {
	/// Exact finite-law JSON as a string, containing schema, probabilities,
	/// increments, next_utilities and next_observation_cells. At most 65,536
	/// UTF-8 bytes after outer JSON string decoding. Send numeric tokens intact:
	/// -0 and admitted integers up to 80 bits must not pass through floating
	/// point. Integers or canonical rational strings are accepted by the core.
	/// The supplied law, observation partition and utilities remain declarations.
	#[schemars(length(min = 1, max = 65536))]
	pub request_json: String,
	/// Lowercase SHA256 of those exact decoded request_json UTF-8 bytes, including
	/// whitespace. This binds supplied bytes; it does not authenticate provenance.
	#[schemars(length(min = 64, max = 64))]
	pub expected_request_sha256: String,
}

fn sha(bytes: &[u8]) -> String {
	Sha256::digest(bytes)
		.iter()
		.map(|byte| format!("{byte:02x}"))
		.collect()
}

fn deadline(end: Instant) -> Result<()> {
	ensure!(
		Instant::now() <= end,
		"conditional MCP cooperative deadline exceeded"
	);
	Ok(())
}

fn core_sources() -> Vec<Value> {
	[
		(
			"weight_conditional_compile.rs",
			include_bytes!("weight_conditional_compile.rs").as_slice(),
		),
		(
			"weight_conditional_compile_exact.rs",
			include_bytes!("weight_conditional_compile_exact.rs").as_slice(),
		),
		(
			"weight_conditional_compile_input.rs",
			include_bytes!("weight_conditional_compile_input.rs").as_slice(),
		),
		(
			"weight_conditional_compile_algebra.rs",
			include_bytes!("weight_conditional_compile_algebra.rs").as_slice(),
		),
	]
	.into_iter()
	.map(|(path, bytes)| json!({"path": path, "bytes": bytes.len(), "sha256": sha(bytes)}))
	.collect()
}

struct BoundedOutput {
	bytes: Vec<u8>,
	limit: usize,
}

impl Write for BoundedOutput {
	fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
		if bytes.len() > self.limit.saturating_sub(self.bytes.len()) {
			return Err(std::io::Error::other(
				"conditional MCP output byte budget exceeded",
			));
		}
		self.bytes.extend_from_slice(bytes);
		Ok(bytes.len())
	}

	fn flush(&mut self) -> std::io::Result<()> {
		Ok(())
	}
}

fn execute(params: &ConditionalCompileParams, end: Instant) -> Result<CallToolResult> {
	deadline(end)?;
	ensure!(
		!params.request_json.is_empty() && params.request_json.len() <= core::MAX_INPUT_BYTES,
		"conditional MCP request_json must contain 1..65536 UTF-8 bytes"
	);
	ensure!(
		params.expected_request_sha256.len() == 64
			&& params
				.expected_request_sha256
				.bytes()
				.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
		"conditional MCP request digest must be 64 lowercase hexadecimal characters"
	);
	let request_sha256 = sha(params.request_json.as_bytes());
	ensure!(
		request_sha256 == params.expected_request_sha256,
		"conditional MCP request SHA256 mismatch"
	);
	deadline(end)?;
	// Only the analyzer's already encoded OUTPUT is parsed as a Value. Its
	// exact rationals are strings; no caller numeric token is reserialized.
	let encoded = core::evaluate_bytes_with_deadline(params.request_json.as_bytes(), end)?;
	let analysis: Value =
		serde_json::from_slice(&encoded).context("conditional analyzer returned invalid JSON")?;
	// A mathematical refusal is a completed analysis, not malformed input.
	// Callers must inspect analysis.status; neither success nor refusal grants edits.
	let denied = analysis["status"] == "DENY";
	let response = json!({
		"schema": "hepta.weight-conditional-compile.mcp.v1",
		"analysis": analysis,
		"request_bytes": params.request_json.len(),
		"request_sha256": request_sha256,
		"input_commitment_encoding": "decoded request_json UTF-8 bytes, not outer JSON-RPC framing",
		"core_source_files": core_sources(),
		"adapter_source_sha256": sha(include_bytes!("weight_conditional_compile_mcp.rs")),
		"compiled_source_hashes_are_executable_authentication": false,
		"maximum_concurrent_workers": 1,
		"cooperative_deadline_seconds": 5,
		"inner_input_byte_budget": core::MAX_INPUT_BYTES,
		"inner_output_byte_budget": core::MAX_OUTPUT_BYTES,
		"source_law_and_observer_verified": false,
		"shared_parameter_head_solved": false,
		"actual_checkpoint_tensor_binding": "UNAVAILABLE",
		"checkpoint_edit_authorized": false,
		"stochastic_fbsde_global_qualified": false,
		"external_efficacy_claimed": false,
		"model_forward_count": 0,
		"training_steps": 0,
		"checkpoint_mutation_count": 0,
		"scope": "exact finite-law conditional analysis of caller declarations; no checkpoint, law authentication, model evaluation, edit or global stochastic qualification"
	});
	deadline(end)?;
	let mut output = BoundedOutput {
		bytes: Vec::new(),
		limit: MAX_ENVELOPE_BYTES,
	};
	serde_json::to_writer(&mut output, &response).context("encoding conditional MCP envelope")?;
	let text = String::from_utf8(output.bytes).context("conditional MCP output is not UTF-8")?;
	let mut result = CallToolResult::success(vec![ContentBlock::text(text)]);
	result.structured_content = Some(response);
	result.is_error = Some(denied);
	// Text and structured content both occupy wire bytes. Apply the runtime's
	// complete result limit rather than checking only the inner JSON.
	let mut wire = BoundedOutput {
		bytes: Vec::new(),
		limit: crate::utils::truncation::MAX_RESULT_BYTES,
	};
	serde_json::to_writer(&mut wire, &result).context("encoding bounded conditional MCP result")?;
	deadline(end)?;
	Ok(result)
}

async fn run_worker<F>(workers: Arc<Semaphore>, work: F) -> Result<CallToolResult>
where
	F: FnOnce() -> Result<CallToolResult> + Send + 'static,
{
	let permit = workers
		.try_acquire_owned()
		.context("native conditional analysis busy; no work admitted or queued")?;
	tokio::task::spawn_blocking(move || {
		// Dropping the async JoinHandle cannot release admission for this CPU task.
		let _permit = permit;
		work()
	})
	.await
	.context("native conditional analysis worker failed")?
}

pub async fn analyze(params: ConditionalCompileParams) -> Result<CallToolResult> {
	let end = Instant::now() + DEADLINE;
	let workers = WORKERS.get_or_init(|| Arc::new(Semaphore::new(1))).clone();
	run_worker(workers, move || execute(&params, end)).await
}

#[cfg(test)]
#[path = "weight_conditional_compile_mcp_tests.rs"]
mod tests;
