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

//! Stdio-only native owner; no checkpoint paths, process launch, or persistent publication.
use hepta_weight_program_native::{json, request, transaction, MAX_INPUT_BYTES, MAX_OUTPUT_BYTES};
use std::io::{Read, Write};
use std::process::ExitCode;
fn evaluate() -> anyhow::Result<Vec<u8>> {
	let mut input = Vec::new();
	std::io::stdin()
		.lock()
		.take(MAX_INPUT_BYTES as u64 + 1)
		.read_to_end(&mut input)?;
	anyhow::ensure!(input.len() <= MAX_INPUT_BYTES, "request exceeds byte bound");
	let request_hash = json::sha(&input);
	let mut report = transaction::run(request::parse(&input)?)?;
	report["request_sha256"] = serde_json::json!(request_hash);
	report["implementation"] =
		serde_json::json!("rust_native_owned_parameters_and_same_candidate_verifier");
	report["named_source_binding_sha256"] =
		serde_json::json!(json::sha(include_bytes!("../SOURCE_BINDING.json")));
	report["named_source_binding_is_complete_execution_closure"] = serde_json::json!(false);
	let semantic = serde_json::to_vec(&report)?;
	report["complete_result_payload_sha256"] = serde_json::json!(json::sha(&semantic));
	let output = serde_json::to_vec(&report)?;
	anyhow::ensure!(
		output.len() <= MAX_OUTPUT_BYTES,
		"response exceeds byte bound"
	);
	Ok(output)
}
fn main() -> ExitCode {
	match evaluate() {
		Ok(output) => {
			let mut out = std::io::stdout().lock();
			if out
				.write_all(&output)
				.and_then(|_| out.write_all(b"\n"))
				.and_then(|_| out.flush())
				.is_ok()
			{
				ExitCode::SUCCESS
			} else {
				ExitCode::from(3)
			}
		}
		Err(error) => {
			let result = serde_json::json!({"schema":"hepta.weight.native-owner-rejection.v1","accepted":false,"outcome":"rejected_before_publication","error":error.to_string(),"source_modified":false,"durable_receipt":false,"production_eligible":false});
			if let Ok(bytes) = serde_json::to_vec(&result) {
				let mut out = std::io::stdout().lock();
				let _ = out.write_all(&bytes);
				let _ = out.write_all(b"\n");
			}
			ExitCode::from(2)
		}
	}
}
