// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Component tests requiring the actual, separately qualified linked image.
//! These do not stand in for original store/async/scope/public-interface gates.

use super::*;
use serde_json::json;

fn retained(state: ResultState, bytes: Option<usize>) -> Record {
	Record {
		request_id: "a".repeat(64),
		owner: "b".repeat(64),
		tool_name: "host_list".into(),
		accepted_unix_ms: 0,
		policy_binding: "c".repeat(64),
		state,
		payload_base64: None,
		payload_bytes: bytes,
		payload_sha256: None,
	}
}

fn original_value(
	tool: &str,
	dispatch: &str,
	elapsed: Option<u64>,
	record: Option<&Record>,
) -> Value {
	json!({"request_id":"a".repeat(64),"tool_name":tool,"dispatch_state":dispatch,
		"elapsed_ms":elapsed,"result_state":super::super::result_state(record,tool),
		"result_bytes":record.and_then(|record|record.payload_bytes),
		"retained_tools":["host_list","host_health","effective_config"],
		"metadata_lookup_does_not_prove_delivery_or_business_success":true,
		"automatic_retry":false,"early_return_async_start_supported":false})
}

#[test]
fn all_seven_states_match_original_fields_and_values() -> Result<()> {
	let records = [
		None,
		Some(retained(ResultState::Unknown, None)),
		Some(retained(ResultState::Stored, Some(0))),
		Some(retained(ResultState::Overflow, None)),
		Some(retained(ResultState::RefusedDto, None)),
		Some(retained(ResultState::NotCompleted, None)),
	];
	let mut states = std::collections::BTreeSet::new();
	for record in &records {
		for dispatch in ["unknown", "accepted", "completed", "failed"] {
			for elapsed in [None, Some(0), Some(u64::MAX)] {
				let value = project(
					&"a".repeat(64),
					"host_list",
					dispatch,
					elapsed,
					record.as_ref(),
				)?;
				assert_eq!(
					value,
					original_value("host_list", dispatch, elapsed, record.as_ref())
				);
				states.insert(value["result_state"].to_string());
			}
		}
	}
	let value = project(&"a".repeat(64), "request_status", "unknown", None, None)?;
	assert_eq!(
		value,
		original_value("request_status", "unknown", None, None)
	);
	states.insert(value["result_state"].to_string());
	assert_eq!(states.len(), 7);
	Ok(())
}

#[test]
fn every_original_retained_tool_uses_legacy_unavailable_when_absent() -> Result<()> {
	for tool in ["host_list", "host_health", "effective_config"] {
		let value = project(&"a".repeat(64), tool, "completed", Some(0), None)?;
		assert_eq!(value, original_value(tool, "completed", Some(0), None));
		assert_eq!(value["result_state"], "not_retained_legacy_or_unavailable");
	}
	Ok(())
}

#[test]
fn maximum_tool_and_elapsed_are_complete_and_never_truncated() -> Result<()> {
	let tool = "z".repeat(64);
	let value = project(&"a".repeat(64), &tool, "completed", Some(u64::MAX), None)?;
	assert_eq!(
		value,
		original_value(&tool, "completed", Some(u64::MAX), None)
	);
	assert_eq!(value["tool_name"], tool);
	assert_eq!(value["elapsed_ms"], json!(u64::MAX));
	assert!(serde_json::to_vec(&value)?.len() < OUTPUT_BYTES);
	Ok(())
}

#[test]
fn complete_retained_payload_extent_is_projected_without_payload_copy() -> Result<()> {
	let record = retained(ResultState::Stored, Some(65536));
	let value = project(
		&"a".repeat(64),
		"host_list",
		"completed",
		Some(1),
		Some(&record),
	)?;
	assert_eq!(
		value,
		original_value("host_list", "completed", Some(1), Some(&record))
	);
	assert_eq!(value["result_bytes"], 65536);
	let frame = packet(
		&"a".repeat(64),
		"host_list",
		"completed",
		Some(1),
		Some(&record),
	)?;
	assert_eq!(frame.len(), 256);
	assert!(!frame
		.windows(64)
		.any(|bytes| bytes == record.owner.as_bytes()));
	assert!(!frame
		.windows(64)
		.any(|bytes| bytes == record.policy_binding.as_bytes()));
	Ok(())
}

#[test]
fn frame_presence_and_reserved_words_are_canonical() -> Result<()> {
	let frame = packet(&"a".repeat(64), "host_list", "unknown", None, None)?;
	assert_eq!(&frame[..8], b"HRSTAT01");
	assert_eq!(&frame[8..16], &[0; 8]);
	assert_eq!(&frame[24..64], &[0; 40]);
	assert_eq!(&frame[72..128], &[0; 56]);
	assert!(frame[201..].iter().all(|byte| *byte == 0));
	Ok(())
}

#[test]
fn projection_error_has_a_distinct_class_even_with_context() {
	let error: anyhow::Error = ProjectionFailure("component refused".into()).into();
	assert!(failed(&error));
	assert!(failed(&error.context("request status")));
	assert!(!failed(&anyhow::anyhow!(
		"request unavailable to this scope"
	)));
	assert!(!failed(&anyhow::anyhow!(
		"request result unavailable to this scope or current policy"
	)));
}

#[test]
fn malformed_private_snapshot_never_returns_an_original_success() {
	let record = retained(ResultState::Stored, Some(65537));
	let error = project(
		&"a".repeat(64),
		"host_list",
		"completed",
		None,
		Some(&record),
	)
	.expect_err("out-of-domain snapshot must fail in the component");
	assert!(failed(&error));
	let error = project(
		&"a".repeat(64),
		"host_list",
		"new_unknown_state",
		None,
		None,
	)
	.expect_err("unknown private enum must fail before the call");
	assert!(failed(&error));
}
