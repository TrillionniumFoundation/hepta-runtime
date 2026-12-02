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

//! Frame/admission controls. Closure injection below tests ordering only; these
//! tests do not claim that an operating-system seccomp guard was installed.

use super::*;
use std::cell::Cell;
use std::io::Cursor;

fn tiny_checkpoint() -> Vec<u8> {
	let header = br#"{"probe":{"dtype":"F32","shape":[1,1],"data_offsets":[0,4]}}"#;
	let mut bytes = (header.len() as u64).to_le_bytes().to_vec();
	bytes.extend_from_slice(header);
	bytes.extend_from_slice(&1.0_f32.to_le_bytes());
	bytes
}

fn inspect_payload() -> Vec<u8> {
	let bytes = tiny_checkpoint();
	serde_json::to_vec(&value!({
		"operation": "inspect",
		"checkpoint": {
			"family": "safetensors_f32",
			"sha256": json::sha(&bytes),
			"bytes_hex": json::hex(&bytes),
		}
	}))
	.unwrap()
}

fn header(payload: &[u8], limit: usize) -> Header {
	Header {
		schema: FRAME_SCHEMA.to_owned(),
		correlation_id: "fixed-control-v1".to_owned(),
		payload_sha256: json::sha(payload),
		payload_bytes: payload.len() as u64,
		core_source_binding_sha256: core_binding_sha(),
		max_output_bytes: limit,
	}
}

fn frame_raw(header: &[u8], payload: &[u8]) -> Vec<u8> {
	let mut bytes = (header.len() as u32).to_le_bytes().to_vec();
	bytes.extend_from_slice(header);
	bytes.extend_from_slice(payload);
	bytes
}

fn frame(header: &Header, payload: &[u8]) -> Vec<u8> {
	frame_raw(&serde_json::to_vec(header).unwrap(), payload)
}

fn verify_reply(output: &[u8]) -> Value {
	assert_eq!(output.last(), Some(&b'\n'));
	let mut reply: Value = serde_json::from_slice(output).unwrap();
	let digest = reply
		.as_object_mut()
		.unwrap()
		.remove("complete_reply_payload_sha256")
		.unwrap();
	assert_eq!(
		digest,
		value!(json::sha(&serde_json::to_vec(&reply).unwrap()))
	);
	reply
}

#[test]
fn complete_frame_inspects_actual_stored_word_and_binds_the_request() {
	let payload = inspect_payload();
	let h = header(&payload, MAX_OUTPUT_BYTES);
	let bytes = frame(&h, &payload);
	let mut output = Vec::new();
	let mut diagnostics = Vec::new();
	let seal_count = Cell::new(0);
	assert_eq!(
		serve_frame(
			&mut Cursor::new(bytes),
			&mut output,
			&mut diagnostics,
			None,
			|| {
				seal_count.set(seal_count.get() + 1);
				Ok(())
			}
		)
		.unwrap(),
		0
	);
	assert_eq!(seal_count.get(), 1);
	assert!(diagnostics.is_empty());
	let reply = verify_reply(&output);
	assert_eq!(reply["ok"], true);
	assert_eq!(reply["request_sha256"], h.payload_sha256);
	assert_eq!(
		reply["operation_report"]["complete_source_sha256"],
		json::sha(&tiny_checkpoint())
	);
	assert_eq!(reply["durable_receipt"], false);
	assert_eq!(reply["publication_performed"], false);
	assert_eq!(reply["authorization_verified_here"], false);
}

#[test]
fn invalid_frames_never_reach_post_read_sealing_or_kernel_dispatch() {
	let payload = inspect_payload();
	let good = header(&payload, MAX_OUTPUT_BYTES);
	let mut cases = Vec::new();
	let mut h = good.clone();
	h.schema.push('x');
	cases.push(frame(&h, &payload));
	let mut h = good.clone();
	h.correlation_id = "bad/id".to_owned();
	cases.push(frame(&h, &payload));
	let mut h = good.clone();
	h.payload_sha256 = "0".repeat(64);
	cases.push(frame(&h, &payload));
	let mut h = good.clone();
	h.core_source_binding_sha256 = "0".repeat(64);
	cases.push(frame(&h, &payload));
	let mut h = good.clone();
	h.payload_bytes = 0;
	cases.push(frame(&h, &payload));
	let mut h = good.clone();
	h.payload_bytes = MAX_INPUT_BYTES as u64 + 1;
	cases.push(frame(&h, &payload));
	let mut trailing = frame(&good, &payload);
	trailing.push(b' ');
	cases.push(trailing);
	let mut truncated = frame(&good, &payload);
	truncated.pop();
	cases.push(truncated);
	cases.push((MAX_HEADER_BYTES as u32 + 1).to_le_bytes().to_vec());
	let mut duplicate = serde_json::to_vec(&good).unwrap();
	duplicate.pop();
	duplicate.extend_from_slice(b",\"schema\":\"hepta.weight.native-program-frame.v1\"}");
	cases.push(frame_raw(&duplicate, &payload));
	let mut unknown = serde_json::to_value(&good).unwrap();
	unknown["unknown"] = value!(1);
	cases.push(frame_raw(&serde_json::to_vec(&unknown).unwrap(), &payload));
	for bytes in cases {
		let mut output = Vec::new();
		let mut diagnostics = Vec::new();
		let called = Cell::new(false);
		assert_eq!(
			serve_frame(
				&mut Cursor::new(bytes),
				&mut output,
				&mut diagnostics,
				None,
				|| {
					called.set(true);
					Ok(())
				}
			)
			.unwrap(),
			0
		);
		assert!(!called.get());
		assert!(diagnostics.is_empty());
		let reply = verify_reply(&output);
		assert_eq!(reply["ok"], false);
		assert!(reply.get("operation_report").is_none());
		assert_eq!(reply["post_read_guard_applied"], false);
	}
}

#[test]
fn guard_failure_has_no_native_operation_or_fabricated_undo_receipt() {
	let payload = inspect_payload();
	let bytes = frame(&header(&payload, MAX_OUTPUT_BYTES), &payload);
	let mut output = Vec::new();
	let mut diagnostics = Vec::new();
	assert_eq!(
		serve_frame(
			&mut Cursor::new(bytes),
			&mut output,
			&mut diagnostics,
			None,
			|| anyhow::bail!("injected ordering control")
		)
		.unwrap(),
		0
	);
	let reply = verify_reply(&output);
	assert_eq!(reply["ok"], false);
	assert_eq!(reply["reason"], "unavailable");
	assert_eq!(reply["post_read_guard_applied"], false);
	assert!(reply.get("operation_report").is_none());
	assert!(reply.get("rollback_words_verified").is_none());
}

#[test]
fn duplicate_payload_is_rejected_after_authenticated_frame_without_undo_claim() {
	let payload = br#"{"operation":"inspect","operation":"transact"}"#;
	let bytes = frame(&header(payload, MAX_OUTPUT_BYTES), payload);
	let mut output = Vec::new();
	let mut diagnostics = Vec::new();
	assert_eq!(
		serve_frame(
			&mut Cursor::new(bytes),
			&mut output,
			&mut diagnostics,
			None,
			|| Ok(())
		)
		.unwrap(),
		0
	);
	let reply = verify_reply(&output);
	assert_eq!(reply["ok"], false);
	assert_eq!(reply["reason"], "kernel-rejected");
	assert_eq!(reply["post_read_guard_applied"], true);
	assert!(reply.get("operation_report").is_none());
	assert!(reply.get("rollback_words_verified").is_none());
}

#[test]
fn tiny_reply_budget_emits_no_partial_stdout() {
	let payload = inspect_payload();
	let bytes = frame(&header(&payload, 1), &payload);
	let mut output = Vec::new();
	let mut diagnostics = Vec::new();
	assert_eq!(
		serve_frame(
			&mut Cursor::new(bytes),
			&mut output,
			&mut diagnostics,
			None,
			|| Ok(())
		)
		.unwrap(),
		OUTPUT_LIMIT_EXIT
	);
	assert!(output.is_empty());
	assert!(diagnostics.len() <= MAX_DIAGNOSTIC_BYTES);
	let reply: Value = serde_json::from_slice(&diagnostics).unwrap();
	assert_eq!(reply["reason"], "output-limit");
}

#[test]
fn declared_limit_includes_the_final_newline() {
	let reply = base_reply(None, None);
	let encoded = signed_reply(reply.clone()).unwrap();
	let mut output = Vec::new();
	let mut diagnostics = Vec::new();
	assert_eq!(
		deliver(&mut output, &mut diagnostics, reply, encoded.len() + 1).unwrap(),
		0
	);
	assert_eq!(output.len(), encoded.len() + 1);
	assert!(diagnostics.is_empty());
}
