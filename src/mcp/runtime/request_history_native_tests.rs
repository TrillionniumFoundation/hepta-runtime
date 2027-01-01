// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Actual HIA calls, typed continuation ownership and fail-closed adapter tests.
use super::*;
use serde_json::{json, Value};
use std::panic::{catch_unwind, AssertUnwindSafe};

fn owner() -> String {
	"a".repeat(64)
}
fn id(index: usize) -> String {
	format!("{:064x}", index + 1)
}
fn params(after: Option<String>, limit: Option<u16>) -> RequestHistoryParams {
	RequestHistoryParams {
		after_id: after,
		limit,
	}
}
fn record(index: usize, state: DurableState) -> Record {
	Record {
		request_id: id(index),
		owner: owner(),
		tool_name: "_".repeat(64),
		state,
		accepted_unix_ms: index as u128,
		elapsed_ms: Some(u64::MAX),
	}
}
fn output(records: &[Record], after: Option<String>, limit: Option<u16>) -> String {
	Page::admit(&owner(), &params(after, limit))
		.unwrap()
		.render(records, |_| Ok(false))
		.unwrap()
}
fn panic_message(value: Box<dyn std::any::Any + Send>) -> String {
	if let Some(text) = value.downcast_ref::<String>() {
		text.clone()
	} else if let Some(text) = value.downcast_ref::<&str>() {
		(*text).to_owned()
	} else {
		panic!("unexpected original panic carrier")
	}
}

#[test]
fn native_image_and_full_source_are_bound_and_reentrant() {
	assert!(admitted());
	let expected = output(&[], None, None);
	let threads: Vec<_> = (0..4)
		.map(|_| {
			let expected = expected.clone();
			std::thread::spawn(move || {
				for _ in 0..32 {
					assert_eq!(output(&[], None, None), expected);
				}
				assert_eq!(CALLS.with(std::cell::Cell::get), 64);
			})
		})
		.collect();
	for thread in threads {
		thread.join().unwrap();
	}
}

#[test]
fn original_owner_then_page_refusal_order_and_full_lengths_are_preserved() {
	for value in [
		"".to_owned(),
		"a".repeat(63),
		"a".repeat(65),
		"A".repeat(64),
		"g".repeat(64),
		"é".repeat(32),
		"a".repeat(1 << 20),
	] {
		let error = Page::admit(&value, &params(Some("bad".into()), Some(0)))
			.err()
			.unwrap();
		assert_eq!(
			error.to_string(),
			"request history unavailable to this session"
		);
	}
	for limit in [0, 33, u16::MAX] {
		let error = Page::admit(&owner(), &params(None, Some(limit)))
			.err()
			.unwrap();
		assert_eq!(error.to_string(), "invalid request history page");
	}
	for cursor in [
		"".to_owned(),
		"f".repeat(63),
		"f".repeat(65),
		"F".repeat(64),
		"x".repeat(64),
		"é".repeat(32),
		"f".repeat(1 << 20),
	] {
		let error = Page::admit(&owner(), &params(Some(cursor), None))
			.err()
			.unwrap();
		assert_eq!(error.to_string(), "invalid request history page");
	}
}

#[test]
fn full_global_domain_first_page_and_last_cursor_keep_exact_json() {
	let records: Vec<_> = (0..MAX_GLOBAL)
		.map(|i| record(i, DurableState::Completed))
		.collect();
	let actual = output(&records, None, None);
	let rows: Vec<_> = records[..32]
		.iter()
		.map(|r| {
			json!({
				"request_id":r.request_id,"tool_name":r.tool_name,"state":"completed",
				"accepted_unix_ms":r.accepted_unix_ms,"elapsed_ms":r.elapsed_ms
			})
		})
		.collect();
	let expected = json!({
		"requests":rows,"next_after_id":id(31),
		"retention":{"global":512,"per_session":128},
		"status_semantics":"native_request_dispatch_observation_not_side_effect_delivery_or_business_success",
		"session_scope":"native_mcp_session_only","cross_session_resume":false,
		"history_is_live":true,"automatic_operation_retry":false
	});
	assert_eq!(actual, serde_json::to_string(&expected).unwrap());
	let final_page: Value =
		serde_json::from_str(&output(&records, Some(id(511)), Some(32))).unwrap();
	assert_eq!(final_page["requests"], json!([]));
	assert_eq!(final_page["next_after_id"], Value::Null);
}

#[test]
fn only_selected_unknown_records_touch_active_in_original_order() {
	let mut records: Vec<_> = (0..12)
		.map(|i| {
			record(
				i,
				match i % 3 {
					0 => DurableState::Unknown,
					1 => DurableState::Completed,
					_ => DurableState::Failed,
				},
			)
		})
		.collect();
	records[7].owner = "b".repeat(64);
	let mut observed = Vec::new();
	let actual = Page::admit(&owner(), &params(Some(id(5)), Some(3)))
		.unwrap()
		.render(&records, |request| {
			observed.push(request.to_owned());
			Ok(true)
		})
		.unwrap();
	let value: Value = serde_json::from_str(&actual).unwrap();
	assert_eq!(observed, vec![id(6), id(9)]);
	assert_eq!(value["requests"].as_array().unwrap().len(), 3);
	assert_eq!(value["requests"][0]["state"], "accepted");
	assert_eq!(value["requests"][1]["state"], "failed");
	assert_eq!(value["requests"][2]["state"], "accepted");
	assert_eq!(value["next_after_id"], id(9));
}

#[test]
fn active_owner_error_keeps_its_error_and_stops_later_observations() {
	let records: Vec<_> = (0..3).map(|i| record(i, DurableState::Unknown)).collect();
	let mut observed = Vec::new();
	let error = Page::admit(&owner(), &params(None, None))
		.unwrap()
		.render(&records, |request| {
			observed.push(request.to_owned());
			if request == id(1) {
				bail!("original ACTIVE owner failure sentinel");
			}
			Ok(false)
		})
		.unwrap_err();
	assert_eq!(error.to_string(), "original ACTIVE owner failure sentinel");
	assert_eq!(observed, vec![id(0), id(1)]);
}

#[test]
fn selected_wide_timestamp_keeps_original_panic_and_observation_prefix() {
	let wide = u128::from(u64::MAX) + 1;
	let original = catch_unwind(|| {
		let _ = json!(wide);
	})
	.unwrap_err();
	let mut records: Vec<_> = (0..3).map(|i| record(i, DurableState::Unknown)).collect();
	records[1].accepted_unix_ms = wide;
	let mut observed = Vec::new();
	let actual = catch_unwind(AssertUnwindSafe(|| {
		Page::admit(&owner(), &params(None, None))
			.unwrap()
			.render(&records, |request| {
				observed.push(request.to_owned());
				Ok(true)
			})
	}))
	.unwrap_err();
	assert_eq!(panic_message(actual), panic_message(original));
	assert_eq!(observed, vec![id(0), id(1)]);
	for state in [DurableState::Completed, DurableState::Failed] {
		records[0].state = state;
		records[0].accepted_unix_ms = u128::MAX;
		let mut observations = 0;
		assert!(catch_unwind(AssertUnwindSafe(|| {
			Page::admit(&owner(), &params(None, None))
				.unwrap()
				.render(&records, |_| {
					observations += 1;
					Ok(false)
				})
		}))
		.is_err());
		assert_eq!(observations, 0);
	}
}

#[test]
fn unselected_wide_timestamps_are_not_rejected_or_observed() {
	let mut foreign = record(0, DurableState::Unknown);
	foreign.owner = "b".repeat(64);
	foreign.accepted_unix_ms = u128::MAX;
	let mut later = record(2, DurableState::Unknown);
	later.accepted_unix_ms = u128::MAX;
	let records = [foreign, record(1, DurableState::Completed), later];
	let mut observations = 0;
	let actual = Page::admit(&owner(), &params(None, Some(1)))
		.unwrap()
		.render(&records, |_| {
			observations += 1;
			Ok(false)
		})
		.unwrap();
	assert_eq!(observations, 0);
	let value: Value = serde_json::from_str(&actual).unwrap();
	assert_eq!(value["requests"][0]["request_id"], id(1));
	assert_eq!(value["next_after_id"], id(1));
}

#[test]
fn other_owner_or_expired_cursor_is_refused_without_active_access() {
	let mut records = [
		record(0, DurableState::Unknown),
		record(1, DurableState::Unknown),
	];
	records[0].owner = "b".repeat(64);
	for cursor in [id(0), "f".repeat(64)] {
		let mut observations = 0;
		let error = Page::admit(&owner(), &params(Some(cursor), None))
			.unwrap()
			.render(&records, |_| {
				observations += 1;
				Ok(false)
			})
			.unwrap_err();
		assert_eq!(
			error.to_string(),
			"request history cursor expired or unavailable to this session"
		);
		assert_eq!(observations, 0);
	}
}

#[test]
fn native_abi_envelope_and_index_failures_never_use_successful_rust_fallback() {
	for status in [1, 16, 17, 1u64 << 32, u64::MAX] {
		let before = CALLS.with(std::cell::Cell::get);
		ABI_OVERRIDE.with(|slot| slot.set(Some(status)));
		assert!(Page::admit(&owner(), &params(None, None)).is_err());
		assert_eq!(CALLS.with(std::cell::Cell::get), before + 1);
	}
	let records = [record(0, DurableState::Unknown)];
	let page = Page::admit(&owner(), &params(None, None)).unwrap();
	ACTION_OVERRIDE.with(|slot| slot.set(Some(99)));
	let mut observations = 0;
	assert!(page
		.render(&records, |_| {
			observations += 1;
			Ok(false)
		})
		.is_err());
	assert_eq!(observations, 0);
	let page = Page::admit(&owner(), &params(None, None)).unwrap();
	INDEX_OVERRIDE.with(|slot| slot.set(Some(512)));
	assert!(page
		.render(&records, |_| {
			observations += 1;
			Ok(false)
		})
		.is_err());
	assert_eq!(observations, 0);
}
