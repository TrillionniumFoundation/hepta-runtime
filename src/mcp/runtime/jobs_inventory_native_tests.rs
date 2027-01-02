// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Current typed transport versus the complete retained original Rust bodies.
use super::super::super::InventoryLimits;
use super::super::{checked_cursor_reference, observe, render_with_lease_reference};
use super::*;
use serde_json::json;
use std::os::unix::fs::PermissionsExt;

fn normalized(value: Result<Option<Cursor<'_>>>) -> std::result::Result<Value, String> {
	value
		.map(|cursor| match cursor {
			None => Value::Null,
			Some(Cursor::Page {
				token,
				after,
				captured,
			}) => json!(["page", token, after, captured]),
			Some(Cursor::Pending(token, step)) => json!(["pending", token, step]),
		})
		.map_err(|error| format!("{error:#}"))
}

fn cursor_case(cursor: Option<String>, limit: Option<u16>) {
	let params = ProcessListPageParams {
		cursor,
		limit,
		..Default::default()
	};
	assert_eq!(
		normalized(checked_cursor(&params)),
		normalized(checked_cursor_reference(&params))
	);
}

#[test]
fn complete_typed_limit_domain_matches_original() {
	for limit in 0..=u16::MAX {
		cursor_case(None, Some(limit));
	}
	cursor_case(None, None);
}

#[test]
fn original_cursor_errors_and_error_causes_are_preserved() {
	let token = "a".repeat(64);
	let cursors = [
		String::new(),
		token.clone(),
		format!("{token}:a@b.C_9-z"),
		format!("capture-v1:{token}:job-1"),
		format!("pending:{token}:0007"),
		format!("pending:{token}:18446744073709551615"),
		format!("pending:{token}:18446744073709551616"),
		format!("pending:{token}:18446744073709551616x"),
		format!("pending:{token}:{}", "9".repeat(190)),
		format!("pending:{token}:"),
		"pending:bad:1".into(),
		format!("{token}:bad:name"),
		format!("{token}:🙂"),
		"x".repeat(257),
	];
	for value in cursors {
		for limit in [None, Some(0), Some(1), Some(128), Some(129), Some(u16::MAX)] {
			cursor_case(Some(value.clone()), limit);
		}
	}
}

#[test]
fn cursor_reply_ranges_borrow_the_original_parameter() {
	let params = ProcessListPageParams {
		cursor: Some(format!("capture-v1:{}:job-9", "b".repeat(64))),
		..Default::default()
	};
	let Some(Cursor::Page {
		token,
		after,
		captured,
	}) = checked_cursor(&params).unwrap()
	else {
		panic!("missing page")
	};
	let original = params.cursor.as_ref().unwrap();
	assert!(captured);
	assert_eq!(token.as_ptr(), original.as_ptr().wrapping_add(11));
	assert_eq!(after.as_ptr(), original.as_ptr().wrapping_add(76));
}

#[test]
fn cursor_private_reply_corruption_never_enters_reference_success() {
	let params = ProcessListPageParams::default();
	let mut reply = [0; CURSOR_REPLY];
	reply[..8].copy_from_slice(b"PJPCR001");
	put(&mut reply, 64, 128);
	assert!(decode_cursor(&params, 80, &reply).unwrap().is_none());
	for offset in [0, 8, 16, 24, 32, 40, 48, 56, 64, 72] {
		let mut broken = reply;
		put(&mut broken, offset, u64::MAX);
		assert!(
			decode_cursor(&params, 80, &broken).is_err(),
			"offset {offset}"
		);
	}
	for returned in [0, 79, 81, u64::from(u32::MAX), u64::MAX] {
		assert!(decode_cursor(&params, returned, &reply).is_err());
	}
}

fn snapshot(count: usize) -> (tempfile::TempDir, Snapshot) {
	let owner = tempfile::tempdir().unwrap();
	let root = owner.path().join("state");
	std::fs::create_dir(&root).unwrap();
	std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
	std::fs::create_dir(root.join("jobs")).unwrap();
	std::fs::set_permissions(root.join("jobs"), std::fs::Permissions::from_mode(0o700)).unwrap();
	for index in 0..count {
		let id = format!("job-{index:05}");
		let path = root.join("jobs").join(format!("{id}.json"));
		let row = json!({"id":id,"host":"main","created_unix_ms":index,
			"execution_mode":"operator","ssh_target":"PRIVATE_TARGET","unit":"PRIVATE_UNIT",
			"remote_job_dir":"/PRIVATE_PATH","executable":"/PRIVATE_EXECUTABLE","args":[],
			"cwd":null,"env_keys":[],"idempotency_key":null,"request_fingerprint":0,"launch_state":"launched"});
		std::fs::write(&path, serde_json::to_vec(&row).unwrap()).unwrap();
		std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
	}
	let observed = observe(&root, None, InventoryLimits::default()).unwrap();
	(owner, observed)
}

fn render_case(
	snapshot: &Snapshot,
	limit: Option<u16>,
	after: Option<&str>,
	validation: Option<ObservationInterval>,
	lease: Value,
) {
	let params = ProcessListPageParams {
		limit,
		..Default::default()
	};
	let expected = render_with_lease_reference(snapshot, &params, after, validation, lease.clone())
		.map_err(|error| format!("{error:#}"));
	let actual = render_with_lease(snapshot, &params, after, validation, lease)
		.map_err(|error| format!("{error:#}"));
	assert_eq!(actual, expected);
}

#[test]
fn complete_inner_page_and_wire_budget_match_original() {
	for count in [0, 1, 2, 129] {
		let (_owner, snapshot) = snapshot(count);
		for after in [None, Some("job-00000"), Some("job-00001"), Some("missing")] {
			for limit in [None, Some(1), Some(128)] {
				render_case(
					&snapshot,
					limit,
					after,
					None,
					json!({"remaining_ms":17,"ttl_seconds":300}),
				);
			}
		}
	}
}

#[test]
fn arbitrary_lease_values_and_missing_cursor_precedence_match_original() {
	let (_owner, snapshot) = snapshot(2);
	for lease in [
		Value::Null,
		json!(true),
		json!([1, "🙂", null]),
		json!({"z":["\u{0}","用户"],"a":{"n":u64::MAX}}),
		json!("x".repeat(70_000)),
	] {
		for after in [None, Some("missing"), Some("job-00001")] {
			render_case(&snapshot, Some(1), after, None, lease.clone());
		}
	}
}

#[test]
fn complete_unicode_rows_and_shrink_loop_match_original() {
	let (_owner, mut snapshot) = snapshot(4);
	for scalar in [
		'\u{0}', '\u{8}', '\u{1f}', '"', '\\', '中', '🙂', '\u{2028}',
	] {
		for row in &mut snapshot.rows {
			row.host = format!("前{scalar}後");
			row.launch_state = scalar.to_string().repeat(20_000);
		}
		for after in [None, Some("job-00000"), Some("job-00003"), Some("missing")] {
			render_case(&snapshot, Some(128), after, None, Value::Null);
		}
	}
}

#[test]
fn complete_u64_timestamps_and_all_interval_fields_match_original() {
	let (_owner, mut snapshot) = snapshot(2);
	for value in [0, 1, 1 << 53, 1 << 63, u64::MAX] {
		for row in &mut snapshot.rows {
			row.created_unix_ms = u128::from(value);
		}
		let interval = ObservationInterval {
			started_unix_ms: value,
			completed_unix_ms: value,
			elapsed_ms: value,
		};
		snapshot.observation = interval;
		render_case(
			&snapshot,
			Some(1),
			None,
			Some(interval),
			json!({"anchor_unix_ms":value,"renewals":value}),
		);
	}
}

#[test]
fn page_private_reply_extents_and_semantic_refusals_are_strict() {
	let mut reply = [0; 66];
	reply[..8].copy_from_slice(b"PJPRR001");
	put(&mut reply, 40, 2);
	put(&mut reply, 48, 81);
	put(&mut reply, 56, 1);
	assert_eq!(decode_page(66, &reply, 0, 128).unwrap(), (2, 0, false, 81));
	for offset in [0, 8, 16, 24, 32, 40, 48, 56] {
		let mut broken = reply;
		put(&mut broken, offset, u64::MAX);
		assert!(decode_page(66, &broken, 0, 128).is_err(), "offset {offset}");
	}
	for status in [1, 2] {
		let mut refusal = [0; 64];
		refusal[..8].copy_from_slice(b"PJPRR001");
		put(&mut refusal, 8, status);
		assert!(decode_page(64, &refusal, 0, 128).is_err());
		put(&mut refusal, 24, 1);
		assert_eq!(
			decode_page(64, &refusal, 0, 128).unwrap_err().to_string(),
			boundary().to_string()
		);
	}
}

#[test]
fn complete_frame_has_all_rows_and_original_metadata_without_page_selection() {
	let (_owner, snapshot) = snapshot(129);
	let params = ProcessListPageParams {
		limit: Some(1),
		..Default::default()
	};
	let raw = frame(&snapshot, &params, None, None, &json!({"x":[1,2,3]})).unwrap();
	assert_eq!(word(&raw, 56).unwrap(), 129);
	assert_eq!(word(&raw, 96).unwrap(), 129);
	for (index, row) in snapshot.rows.iter().enumerate() {
		let at = PAGE_HEADER + index * ROW_BYTES;
		for (field, text) in [(16, &row.id), (32, &row.host), (48, &row.launch_state)] {
			let start = word(&raw, at + field).unwrap() as usize;
			let len = word(&raw, at + field + 8).unwrap() as usize;
			assert_eq!(&raw[start..start + len], text.as_bytes());
		}
	}
}
