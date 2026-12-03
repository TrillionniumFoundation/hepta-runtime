// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Bounded stdin/stdout proof prototype. No paths, edits, activation or MCP registration.
#![recursion_limit = "256"]

mod confidence_cube;
mod factor_f32;
mod input;
mod math;
mod parameter_f32;
mod proof;
mod stored_matrix;

#[cfg(test)]
#[path = "tests.rs"]
mod tests;

use hepta_weight_program_native::{json, MAX_INPUT_BYTES, MAX_OUTPUT_BYTES};
use std::io::{Read, Write};
use std::process::ExitCode;

fn evaluate() -> anyhow::Result<Vec<u8>> {
	let mut bytes = Vec::new();
	std::io::stdin()
		.lock()
		.take(MAX_INPUT_BYTES as u64 + 1)
		.read_to_end(&mut bytes)?;
	anyhow::ensure!(bytes.len() <= MAX_INPUT_BYTES, "request exceeds byte bound");
	let parsed = json::parse(&bytes)?;
	let mut report = match parsed.get("schema").and_then(serde_json::Value::as_str) {
		Some("hepta.laya.act.exact-real-request.v1") => proof::run(input::admit(&bytes)?)?,
		Some("hepta.laya.act.factor-f32-fixed-h-request.v1") => factor_f32::evaluate(&bytes)?,
		Some("hepta.laya.act.confidence-cube-stored-f32-request.v1") => {
			confidence_cube::evaluate(&bytes)?
		}
		_ => anyhow::bail!("unsupported ACT request profile"),
	};
	report["request_sha256"] = serde_json::json!(json::sha(&bytes));
	report["named_source_binding_sha256"] =
		serde_json::json!(json::sha(include_bytes!("../SOURCE_BINDING.json")));
	report["named_source_binding_is_complete_execution_closure"] = serde_json::json!(false);
	let payload = serde_json::to_vec(&report)?;
	report["complete_result_payload_sha256"] = serde_json::json!(json::sha(&payload));
	let output = serde_json::to_vec(&report)?;
	anyhow::ensure!(
		output.len() <= MAX_OUTPUT_BYTES,
		"response exceeds byte bound"
	);
	Ok(output)
}

fn main() -> ExitCode {
	let (output, code) = match evaluate() {
		Ok(bytes) => (bytes, ExitCode::SUCCESS),
		Err(error) => {
			let report = serde_json::json!({"schema":"hepta.laya.act.native-rejection.v1",
				"outcome":"REJECTED", "error":error.to_string(), "source_modified":false,
				"durable_receipt":false, "production_eligible":false});
			let Ok(bytes) = serde_json::to_vec(&report) else {
				return ExitCode::from(3);
			};
			(bytes, ExitCode::from(2))
		}
	};
	let mut out = std::io::stdout().lock();
	if out
		.write_all(&output)
		.and_then(|_| out.write_all(b"\n"))
		.and_then(|_| out.flush())
		.is_err()
	{
		ExitCode::from(3)
	} else {
		code
	}
}
