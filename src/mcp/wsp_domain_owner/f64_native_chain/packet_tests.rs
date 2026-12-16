// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Synthetic bytes remain diagnostics; no fake NativeTerminalOutput is created.
use super::*;
fn expected_patch() -> PatchExpected {
	PatchExpected {
		payload: vec![0; 1568],
		patch: vec![1; 24],
		target: vec![2; 1568],
		spec_sha256: "1".repeat(64),
	}
}
fn patch_return(e: &PatchExpected, status: u64, output: &[u8]) -> Vec<u8> {
	serde_json::to_vec(
		&serde_json::json!({"schema":"hepta-wsp-f64-patch-return-v1",
		"qualified_image_sha256":PATCH_SHA,"entry":"wsp18_patch_f0","native_calls":"1",
		"input_payload_sha256":sha(&e.payload),"patch_sha256":sha(&e.patch),
		"input_after_sha256":sha(&e.payload),"patch_after_sha256":sha(&e.patch),
		"full_u64_return":status.to_string(),"output_hex":hex(output),
		"output_sha256":sha(output),"call_spec_sha256":e.spec_sha256}),
	)
	.unwrap()
}
#[test]
fn all196_success_is_exact() {
	let e = expected_patch();
	let raw = patch_return(&e, 1568, &e.target);
	let d = analyse_patch(&raw, b"", &e).unwrap();
	assert_eq!(d.status, 1568);
	assert_eq!(d.output, e.target);
}
#[test]
fn high_u64_refusal_is_not_truncated_to_success() {
	let e = expected_patch();
	let full = (1u64 << 32) + 1568;
	let d = analyse_patch(&patch_return(&e, full, &vec![0xa5; 1568]), b"", &e).unwrap();
	assert_eq!(d.status, full);
	assert_ne!(d.status, 1568);
}
#[test]
fn wrong_word_or_partial_output_is_rejected() {
	let e = expected_patch();
	let mut target = e.target.clone();
	target[1567] ^= 1;
	assert!(analyse_patch(&patch_return(&e, 1568, &target), b"", &e).is_err());
	assert!(analyse_patch(&patch_return(&e, 1568, &e.target[..1567]), b"", &e).is_err());
}
#[test]
fn stderr_and_changed_inputs_fail_closed() {
	let e = expected_patch();
	let raw = patch_return(&e, 1568, &e.target);
	assert!(analyse_patch(&raw, b"truncated", &e).is_err());
	let mut value: serde_json::Value = serde_json::from_slice(&raw).unwrap();
	value["input_after_sha256"] = serde_json::json!("0".repeat(64));
	assert!(analyse_patch(&serde_json::to_vec(&value).unwrap(), b"", &e).is_err());
}
#[test]
fn duplicate_keys_cannot_change_return_or_authority() {
	let e = expected_patch();
	let raw = patch_return(&e, 1568, &e.target);
	let mut text = String::from_utf8(raw).unwrap();
	text.pop();
	text.push_str(",\"full_u64_return\":\"0\"}");
	assert!(analyse_patch(text.as_bytes(), b"", &e).is_err());
}
