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

//! Internal native weight-program worker over one digest-bound stdin frame.
//! It opens no checkpoint path and performs no durable publication. Start before
//! Tokio; the controller retains deadlines, cancellation, child reaping, and
//! reader joins through the existing native worker transport. CPU limits do not
//! bound an idle or incomplete input pipe.

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
use anyhow::bail;
use anyhow::{Context, Result};
use hepta_weight_program_native::{json, request, transaction};
use serde::{Deserialize, Serialize};
use serde_json::{json as value, Value};
use std::io::{self, Read, Write};

const FRAME_SCHEMA: &str = "hepta.weight.native-program-frame.v1";
const REPLY_SCHEMA: &str = "hepta.weight.native-program-reply.v1";
const MAX_HEADER_BYTES: usize = 4096;
const MAX_INPUT_BYTES: usize = hepta_weight_program_native::MAX_INPUT_BYTES;
const MAX_OUTPUT_BYTES: usize = hepta_weight_program_native::MAX_OUTPUT_BYTES;
const MAX_DIAGNOSTIC_BYTES: usize = 4096;
const OUTPUT_LIMIT_EXIT: i32 = 76;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Header {
	schema: String,
	correlation_id: String,
	payload_sha256: String,
	payload_bytes: u64,
	core_source_binding_sha256: String,
	max_output_bytes: usize,
}

#[derive(Clone, Copy, Debug, Serialize)]
struct EffectiveLimits {
	address_space_bytes: u64,
	cpu_seconds: u64,
	file_size_bytes: u64,
	open_files: u64,
	core_file_bytes: u64,
}

struct CapturedFrame {
	header: Header,
	payload: Vec<u8>,
}

struct FrameFailure {
	reason: &'static str,
	message: &'static str,
	reply_limit: usize,
}

pub(super) fn core_binding_sha() -> String {
	json::sha(include_bytes!(
		"../../crates/weight-program-native/SOURCE_BINDING.json"
	))
}

pub(super) fn source_bindings() -> Value {
	value!({
		"schema": "hepta.weight.native-program-named-source-bindings.v1",
		"reviewed_runtime_base": "29cdbf98de14c7a20503006b6f1bf0a289381374",
		"complete_execution_closure": false,
		"files": {
			"src/mcp/weight_program_worker.rs": json::sha(include_bytes!("weight_program_worker.rs")),
			"src/mcp/weight_program.rs": json::sha(include_bytes!("weight_program.rs")),
			"src/mcp/weight_program_store.rs": json::sha(include_bytes!("weight_program_store.rs")),
			"src/mcp/weight_program_gpi.rs": json::sha(include_bytes!("weight_program_gpi.rs")),
			"src/mcp/weight_program_bump_floor.rs": json::sha(include_bytes!("weight_program_bump_floor.rs")),
			"src/mcp/weight_program_composed.rs": json::sha(include_bytes!("weight_program_composed.rs")),
			"src/mcp/weight_program_strict.rs": json::sha(include_bytes!("weight_program_strict.rs")),
			"src/mcp/weight_program_strict_clearance.rs": json::sha(include_bytes!("weight_program_strict_clearance.rs")),
			"src/mcp/weight_program_bundle.rs": json::sha(include_bytes!("weight_program_bundle.rs")),
			"src/mcp/weight_program_bundle_rows.rs": json::sha(include_bytes!("weight_program_bundle_rows.rs")),
			"src/mcp/weight_program_bundle_candidate.rs": json::sha(include_bytes!("weight_program_bundle_candidate.rs")),
			"src/mcp/rea_worker_transport.rs": json::sha(include_bytes!("rea_worker_transport.rs")),
			"src/mcp/rea_seccomp.rs": json::sha(include_bytes!("rea_seccomp.rs")),
			"src/main.rs": json::sha(include_bytes!("../main.rs")),
			"src/cli.rs": json::sha(include_bytes!("../cli.rs")),
			"Cargo.toml": json::sha(include_bytes!("../../Cargo.toml")),
			"Cargo.lock": json::sha(include_bytes!("../../Cargo.lock")),
			"crates/weight-program-native/SOURCE_BINDING.json": core_binding_sha(),
		}
	})
}

fn valid_digest(text: &str) -> bool {
	text.len() == 64
		&& text
			.bytes()
			.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn read_frame(input: &mut impl Read) -> std::result::Result<CapturedFrame, FrameFailure> {
	let failure = |reason, message, reply_limit| FrameFailure {
		reason,
		message,
		reply_limit,
	};
	let mut prefix = [0_u8; 4];
	input.read_exact(&mut prefix).map_err(|_| {
		failure(
			"protocol",
			"Incomplete weight-program header length.",
			MAX_OUTPUT_BYTES,
		)
	})?;
	let header_len = u32::from_le_bytes(prefix) as usize;
	if header_len == 0 || header_len > MAX_HEADER_BYTES {
		return Err(failure(
			"protocol",
			"Weight-program header length is out of bounds.",
			MAX_OUTPUT_BYTES,
		));
	}
	let mut raw_header = vec![0_u8; header_len];
	input.read_exact(&mut raw_header).map_err(|_| {
		failure(
			"protocol",
			"Incomplete weight-program header.",
			MAX_OUTPUT_BYTES,
		)
	})?;
	// The shared parser rejects duplicate members recursively, before serde can
	// discard one of two conflicting declarations.
	let header: Header = json::parse(&raw_header)
		.and_then(|v| serde_json::from_value(v).map_err(anyhow::Error::from))
		.map_err(|_| {
			failure(
				"protocol",
				"Invalid or duplicate weight-program header.",
				MAX_OUTPUT_BYTES,
			)
		})?;
	let limit = header.max_output_bytes.min(MAX_OUTPUT_BYTES);
	if header.schema != FRAME_SCHEMA
		|| header.max_output_bytes == 0
		|| header.max_output_bytes > MAX_OUTPUT_BYTES
		|| header.correlation_id.is_empty()
		|| header.correlation_id.len() > 128
		|| !header
			.correlation_id
			.bytes()
			.all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
	{
		return Err(failure(
			"protocol",
			"Weight-program frame metadata is not admitted.",
			limit,
		));
	}
	if !valid_digest(&header.payload_sha256)
		|| !valid_digest(&header.core_source_binding_sha256)
		|| header.core_source_binding_sha256 != core_binding_sha()
	{
		return Err(failure(
			"integrity",
			"Weight-program source or payload identity is invalid.",
			limit,
		));
	}
	let length = usize::try_from(header.payload_bytes).map_err(|_| {
		failure(
			"input-limit",
			"Weight-program payload is not addressable.",
			limit,
		)
	})?;
	if length == 0 || length > MAX_INPUT_BYTES {
		return Err(failure(
			"input-limit",
			"Weight-program payload exceeds its fixed bound.",
			limit,
		));
	}
	let mut payload = Vec::new();
	payload.try_reserve_exact(length).map_err(|_| {
		failure(
			"resource-limit",
			"Weight-program payload allocation failed.",
			limit,
		)
	})?;
	payload.resize(length, 0);
	input
		.read_exact(&mut payload)
		.map_err(|_| failure("protocol", "Weight-program payload is incomplete.", limit))?;
	let mut extra = [0_u8; 1];
	loop {
		match input.read(&mut extra) {
			Ok(0) => break,
			Ok(_) => {
				return Err(failure(
					"protocol",
					"Weight-program frame has trailing bytes.",
					limit,
				));
			}
			Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
			Err(_) => {
				return Err(failure(
					"protocol",
					"Weight-program frame EOF was not established.",
					limit,
				));
			}
		}
	}
	if json::sha(&payload) != header.payload_sha256 {
		return Err(failure(
			"integrity",
			"Weight-program payload SHA-256 mismatch.",
			limit,
		));
	}
	Ok(CapturedFrame { header, payload })
}

fn base_reply(header: Option<&Header>, limits: Option<EffectiveLimits>) -> Value {
	value!({
		"schema": REPLY_SCHEMA,
		"ok": false,
		"correlation_id": header.map(|h| h.correlation_id.as_str()),
		"request_sha256": header.map(|h| h.payload_sha256.as_str()),
		"core_source_binding_sha256": core_binding_sha(),
		"named_source_bindings": source_bindings(),
		"reported_limits": limits,
		"post_read_guard_applied": false,
		"authorization_verified_here": false,
		"durable_receipt": false,
		"publication_performed": false,
		"production_eligible": false,
	})
}

fn fail(mut reply: Value, reason: &str, message: &str) -> Value {
	reply["ok"] = value!(false);
	reply["reason"] = value!(reason);
	// Diagnostic text is not a truncated result or acceptance certificate.
	reply["message"] = value!(message.chars().take(512).collect::<String>());
	reply
}

fn signed_reply(mut reply: Value) -> Result<Vec<u8>> {
	let payload = serde_json::to_vec(&reply).context("cannot encode native weight reply")?;
	reply["complete_reply_payload_sha256"] = value!(json::sha(&payload));
	serde_json::to_vec(&reply).context("cannot encode bound native weight reply")
}

fn deliver(
	output: &mut impl Write,
	diagnostics: &mut impl Write,
	reply: Value,
	limit: usize,
) -> Result<i32> {
	let encoded = signed_reply(reply.clone())?;
	if encoded.len() < limit {
		output.write_all(&encoded)?;
		output.write_all(b"\n")?;
		output.flush()?;
		return Ok(0);
	}
	let mut rejected = base_reply(None, None);
	rejected["correlation_id"] = reply["correlation_id"].clone();
	rejected["request_sha256"] = reply["request_sha256"].clone();
	let rejected = fail(
		rejected,
		"output-limit",
		"Complete native weight reply exceeds its declared budget.",
	);
	let encoded = signed_reply(rejected)?;
	if encoded.len() < limit {
		output.write_all(&encoded)?;
		output.write_all(b"\n")?;
		output.flush()?;
		return Ok(0);
	}
	// Even an error cannot exceed an admitted tiny stdout budget.
	super::rea_worker_transport::write_json(
		diagnostics,
		&value!({"schema": REPLY_SCHEMA, "ok": false, "reason": "output-limit",
			"message": "Complete native weight failure reply does not fit; stdout is empty."}),
		MAX_DIAGNOSTIC_BYTES,
	)?;
	Ok(OUTPUT_LIMIT_EXIT)
}

fn serve_frame(
	input: &mut impl Read,
	output: &mut impl Write,
	diagnostics: &mut impl Write,
	limits: Option<EffectiveLimits>,
	seal: impl FnOnce() -> Result<()>,
) -> Result<i32> {
	let frame = match read_frame(input) {
		Ok(frame) => frame,
		Err(error) => {
			let reply = fail(base_reply(None, limits), error.reason, error.message);
			return deliver(output, diagnostics, reply, error.reply_limit);
		}
	};
	let mut reply = base_reply(Some(&frame.header), limits);
	if seal().is_err() {
		let reply = fail(
			reply,
			"unavailable",
			"Native weight post-read isolation was not established.",
		);
		return deliver(output, diagnostics, reply, frame.header.max_output_bytes);
	}
	reply["post_read_guard_applied"] = value!(true);
	let result = request::parse(&frame.payload).and_then(transaction::run);
	drop(frame.payload);
	match result {
		Ok(result) => {
			reply["ok"] = value!(true);
			reply["operation_report"] = result;
		}
		Err(error) => {
			// Any private in-memory values are dropped. This does not fabricate
			// an ISA undo receipt for admission or compilation failures.
			reply = fail(reply, "kernel-rejected", &error.to_string());
		}
	}
	deliver(output, diagnostics, reply, frame.header.max_output_bytes)
}

fn install_limits() -> Result<EffectiveLimits> {
	#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
	{
		bail!("Native weight execution currently requires Linux x86_64.");
	}
	#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
	{
		super::rea_worker_transport::install_limits(MAX_OUTPUT_BYTES, 768 * 1024 * 1024, 25)?;
		let read = |kind| -> Result<u64> {
			let mut value = libc::rlimit {
				rlim_cur: 0,
				rlim_max: 0,
			};
			if unsafe { libc::getrlimit(kind, &mut value) } != 0 {
				return Err(io::Error::last_os_error())
					.context("cannot observe native weight resource limits");
			}
			Ok(value.rlim_cur)
		};
		Ok(EffectiveLimits {
			address_space_bytes: read(libc::RLIMIT_AS)?,
			cpu_seconds: read(libc::RLIMIT_CPU)?,
			file_size_bytes: read(libc::RLIMIT_FSIZE)?,
			open_files: read(libc::RLIMIT_NOFILE)?,
			core_file_bytes: read(libc::RLIMIT_CORE)?,
		})
	}
}

/// Stdin-only internal CLI entry. The public MCP owner is a separate layer.
pub fn run_worker() -> Result<i32> {
	let limits = match install_limits() {
		Ok(limits) => limits,
		Err(_) => {
			let reply = fail(
				base_reply(None, None),
				"unavailable",
				"Native weight platform or inherited resource limits are unavailable.",
			);
			return deliver(
				&mut io::stdout().lock(),
				&mut io::stderr().lock(),
				reply,
				MAX_OUTPUT_BYTES,
			);
		}
	};
	serve_frame(
		&mut io::stdin().lock(),
		&mut io::stdout().lock(),
		&mut io::stderr().lock(),
		Some(limits),
		super::rea_seccomp::tighten_after_read,
	)
}

#[cfg(test)]
#[path = "weight_program_worker_tests.rs"]
mod tests;
