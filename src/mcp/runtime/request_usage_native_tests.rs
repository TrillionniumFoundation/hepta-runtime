// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Compare the actual linked HIA image with the original final projection.
use super::*;
use serde_json::json;
use std::panic::{catch_unwind, AssertUnwindSafe};

fn original(
	values: [u64; 3],
	active: u64,
	tools: &BTreeMap<String, u64>,
	first: Option<u128>,
	last: Option<u128>,
) -> Result<Value> {
	let unknown = values[0]
		.checked_sub(active)
		.ok_or_else(|| anyhow::anyhow!("archive active count changed"))?;
	let value = json!({"schema":"hepta-private-usage-v1","total_requests":values.iter().sum::<u64>(),"completed":values[1],"failed":values[2],"unknown":unknown,"active":active,"tool_counts":tools,"first_accepted_unix_ms":first,"last_accepted_unix_ms":last,"retention":"archive_metadata_not_evicted_with_hot_cache","coverage":"metadata_retained_at_archive_introduction_and_subsequent_admitted_requests","semantics":"dispatch_observation_not_transport_delivery_or_business_success","contains_parameters_or_output":false,"scope":"same_verified_credential_or_native_session"});
	if serde_json::to_vec(&value)?.len() > OUTPUT_BYTES {
		bail!("usage statistics wire budget exceeded");
	}
	Ok(value)
}

fn compare(
	values: [u64; 3],
	active: u64,
	tools: &BTreeMap<String, u64>,
	first: Option<u128>,
	last: Option<u128>,
) {
	let expected = catch_unwind(AssertUnwindSafe(|| {
		original(values, active, tools, first, last)
	}));
	let before = call_count();
	let actual = catch_unwind(AssertUnwindSafe(|| {
		project(values, active, tools, first, last)
	}));
	assert!(
		call_count() > before,
		"the real native image was not called"
	);
	match (expected, actual) {
		(Ok(Ok(expected)), Ok(Ok(actual))) => {
			assert_eq!(actual, expected);
			assert_eq!(
				serde_json::to_vec(&actual).unwrap(),
				serde_json::to_vec(&expected).unwrap()
			);
		}
		(Ok(Err(expected)), Ok(Err(actual))) => {
			assert_eq!(actual.to_string(), expected.to_string())
		}
		(Err(expected), Err(actual)) => {
			let text = |p: &Box<dyn std::any::Any + Send>| {
				p.downcast_ref::<String>()
					.cloned()
					.or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()))
			};
			assert_eq!(text(&actual), text(&expected));
		}
		_ => panic!("HIA changed the original success, error or panic outcome"),
	}
}

#[test]
fn complete_json_matches_original_utf8_controls_order_and_u64_limits() {
	let mut tools = BTreeMap::new();
	for (index, key) in [
		"",
		"a",
		"aa",
		"b",
		"\"\\",
		"\0\u{1}\u{8}\t\n\u{c}\r\u{1f}",
		"\u{7f}",
		"é",
		"中",
		"😀",
		"\u{10ffff}",
	]
	.iter()
	.enumerate()
	{
		tools.insert((*key).into(), index as u64);
	}
	for value in [0, 1, 9, 10, 99, 100, (1u64 << 53) + 1, 1u64 << 63, u64::MAX] {
		compare(
			[value, 0, 0],
			value / 2,
			&tools,
			Some(0),
			Some(u64::MAX as u128),
		);
	}
	compare([0, 0, 0], 0, &BTreeMap::new(), None, None);
}

#[test]
fn complete_wire_boundary_and_oversized_private_frame_preserve_original_refusal() {
	let fixed = original(
		[0, 1, 0],
		0,
		&BTreeMap::from([(String::new(), 1)]),
		None,
		None,
	)
	.unwrap();
	let fixed_bytes = serde_json::to_vec(&fixed).unwrap().len();
	for target in [OUTPUT_BYTES - 1, OUTPUT_BYTES, OUTPUT_BYTES + 1] {
		let tools = BTreeMap::from([("x".repeat(target - fixed_bytes), 1)]);
		compare([0, 1, 0], 0, &tools, None, None);
	}
	let oversized = BTreeMap::from([("x".repeat(PACKET_BYTES), 1)]);
	compare([0, 1, 0], 0, &oversized, None, None);
	compare(
		[0, u64::MAX, 1],
		1,
		&oversized,
		Some(u128::MAX),
		Some(u128::MAX),
	);
	compare(
		[u64::MAX, 1, 0],
		0,
		&oversized,
		Some(u128::MAX),
		Some(u128::MAX),
	);
}

#[test]
fn actual_rust_overflow_policy_and_refusal_order_match_the_original_expression() {
	// This also runs with overflow-checks and debug-assertions set independently.
	let tools = BTreeMap::new();
	for values in [
		[u64::MAX, 1, 0],
		[u64::MAX - 1, 0, 2],
		[u64::MAX, u64::MAX, u64::MAX],
		[0, u64::MAX, 1],
	] {
		compare(values, 0, &tools, None, None);
		compare(values, 0, &tools, Some(u128::MAX), Some(u128::MAX));
	}
	compare(
		[0, u64::MAX, 1],
		1,
		&tools,
		Some(u128::MAX),
		Some(u128::MAX),
	);
	compare([1, 0, 0], 0, &tools, Some(u128::MAX), Some(0));
	compare([1, 0, 0], 0, &tools, Some(0), Some(u128::MAX));
}

#[test]
fn private_abi_refusal_never_returns_the_former_successful_projection() {
	for code in [16, 17, 19, u64::MAX] {
		let before = call_count();
		ABI_OVERRIDE.with(|value| value.set(Some(code)));
		let error = project([1, 2, 3], 0, &BTreeMap::new(), None, None).unwrap_err();
		assert!(error.to_string().contains("private ABI"));
		assert_eq!(call_count(), before + 1);
	}
}

#[test]
fn repeated_independent_contexts_preserve_complete_tool_maps() {
	for count in [1, 17, 600, 2048, 6000] {
		let tools = (0..count)
			.map(|n| (format!("tool-{n:08}"), (n as u64) * 7))
			.collect();
		compare([7, 9, 13], 3, &tools, Some(8), Some(99));
		compare([0, 0, 0], 0, &BTreeMap::new(), None, None);
	}
}
