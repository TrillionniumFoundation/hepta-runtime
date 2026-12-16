// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Decoder-only cases; none constructs the opaque runtime NativeTerminalOutput.
use super::*;
use serde_json::{json, Value};

fn h(c: char) -> String {
	std::iter::repeat_n(c, 64).collect()
}
fn expected() -> ExpectedGateReturn {
	ExpectedGateReturn {
		protocol_sha256: h('1'),
		qualified_image_sha256: h('2'),
		before_state_sha256: h('3'),
		event_sha256: h('4'),
		event_manifest_sha256: h('5'),
		original_request_digest: h('6'),
		controller_authority_sha256: h('7'),
		ndu_authority_sha256: h('8'),
	}
}
fn raw(status: &str) -> Value {
	let bytes = if status == "1024" {
		[0u8; 1024]
	} else {
		[0xa5u8; 1024]
	};
	json!({
		"schema":"hepta-wsp-domain-gate-return-v1","protocol_sha256":h('1'),
		"qualified_image_sha256":h('2'),"entry":"wspdomv1_f9",
		"before_state_sha256":h('3'),"event_sha256":h('4'),
		"event_manifest_sha256":h('5'),"controller_authority_sha256":h('7'),
		"ndu_authority_sha256":h('8'),"native_calls":"1",
		"full_u64_return":status,
		"state_after_hex":bytes.iter().map(|b|format!("{b:02x}")).collect::<String>(),
		"state_after_sha256":sha(&bytes)
	})
}
fn decode(value: Value) -> Result<VerifiedGateReturn> {
	decode_bound(
		"original-job".into(),
		&serde_json::to_vec(&value).unwrap(),
		b"",
		&expected(),
	)
}

#[test]
fn exact_packet_decoder_does_not_claim_model_quality() {
	let r = decode(raw("1024")).unwrap();
	assert_eq!(r.accepted_state().unwrap().len(), 1024);
	assert_eq!(r.job_id(), "original-job");
}
#[test]
fn foreign_goal_or_qualified_image_is_rejected() {
	for field in [
		"ndu_authority_sha256",
		"qualified_image_sha256",
		"event_sha256",
	] {
		let mut value = raw("1024");
		value[field] = h('a').into();
		assert!(decode(value).is_err());
	}
}
#[test]
fn alias_error_full_high_word_is_preserved() {
	let r = decode(raw("17179869184")).unwrap();
	assert_eq!(r.full_u64_return(), 4u64 << 32);
	assert!(r.accepted_state().is_none());
}
#[test]
fn refusing_gate_cannot_modify_distinct_output() {
	let mut value = raw("4294967290");
	let changed = [0u8; 1024];
	value["state_after_hex"] = "00".repeat(1024).into();
	value["state_after_sha256"] = sha(&changed).into();
	assert!(decode(value).is_err());
}
#[test]
fn summary_pass_field_is_not_an_authority() {
	let mut value = raw("1024");
	value["passed"] = true.into();
	assert!(decode(value).is_err());
}
#[test]
fn duplicate_core_field_is_rejected() {
	let text = serde_json::to_string(&raw("1024")).unwrap();
	let duplicate = text.replacen("{", "{\"native_calls\":\"1\",", 1);
	assert!(decode_bound("job".into(), duplicate.as_bytes(), b"", &expected()).is_err());
}
#[test]
fn stderr_or_incomplete_bytes_refuses_commit() {
	let text = serde_json::to_vec(&raw("1024")).unwrap();
	assert!(decode_bound("job".into(), &text, b"warning", &expected()).is_err());
	let mut value = raw("1024");
	value["state_after_hex"] = "00".repeat(1023).into();
	assert!(decode(value).is_err());
}
#[test]
fn numeric_or_overflow_return_word_is_not_truncated() {
	let mut value = raw("1024");
	value["full_u64_return"] = 1024.into();
	assert!(decode(value).is_err());
	assert!(decode(raw("18446744073709551616")).is_err());
}
