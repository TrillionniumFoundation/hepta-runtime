// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! The complete frozen Rust history consumer runs against the same real store.
include!("request_history_reference.rs");
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

fn fixture() -> tempfile::TempDir {
	tempfile::Builder::new()
		.permissions(std::fs::Permissions::from_mode(0o700))
		.tempdir_in(std::env::temp_dir().canonicalize().unwrap())
		.unwrap()
}
fn compare(root: &Path, owner: &str, params: RequestHistoryParams) {
	let old = reference_history_at(root, owner, params.clone());
	let new = history_at(root, owner, params);
	match (old, new) {
		(Ok(expected), Ok(actual)) => assert_eq!(actual.as_bytes(), expected.as_bytes()),
		(Err(expected), Err(actual)) => assert_eq!(actual.to_string(), expected.to_string()),
		(Ok(_), Err(actual)) => panic!("native refused original successful history: {actual}"),
		(Err(expected), Ok(_)) => panic!("native accepted original refused history: {expected}"),
	}
}

#[test]
fn complete_native_history_consumer_matches_original_pages_sessions_and_live_states() {
	let root = fixture();
	prepare_at(root.path()).unwrap();
	let owners: Vec<_> = ['a', 'b', 'c']
		.into_iter()
		.map(|c| c.to_string().repeat(64))
		.collect();
	let mut live = Vec::new();
	let mut ids = Vec::new();
	for i in 0..40 {
		let ticket = begin_at(root.path(), &owners[i % 3], "request_history").unwrap();
		ids.push(ticket.request_id().to_owned());
		match i % 4 {
			0 => live.push(ticket),
			1 => finish_sync(ticket, AuditCompletion::Completed).unwrap(),
			2 => finish_sync(ticket, AuditCompletion::Failed).unwrap(),
			_ => drop(ticket),
		}
	}
	for owner in &owners {
		for limit in [
			None,
			Some(1),
			Some(2),
			Some(32),
			Some(0),
			Some(33),
			Some(u16::MAX),
		] {
			for cursor in [
				None,
				Some(ids[0].clone()),
				Some(ids[1].clone()),
				Some(ids[39].clone()),
				Some("f".repeat(64)),
				Some("bad".into()),
			] {
				compare(
					root.path(),
					owner,
					RequestHistoryParams {
						after_id: cursor,
						limit,
					},
				);
			}
		}
	}
	let before = history_native::invocation_count();
	compare(
		root.path(),
		&owners[0],
		RequestHistoryParams {
			after_id: None,
			limit: None,
		},
	);
	assert!(history_native::invocation_count() > before);
	drop(live);
	for owner in &owners {
		compare(
			root.path(),
			owner,
			RequestHistoryParams {
				after_id: None,
				limit: None,
			},
		);
	}
}

#[test]
fn complete_consumer_keeps_parameter_refusal_before_opening_the_store() {
	let root = fixture();
	let missing = root.path().join("must-not-be-created");
	for (owner, params) in [
		(
			"bad".to_owned(),
			RequestHistoryParams {
				after_id: Some("bad".into()),
				limit: Some(0),
			},
		),
		(
			"a".repeat(64),
			RequestHistoryParams {
				after_id: None,
				limit: Some(0),
			},
		),
		(
			"a".repeat(64),
			RequestHistoryParams {
				after_id: Some("bad".into()),
				limit: None,
			},
		),
	] {
		compare(&missing, &owner, params);
		assert!(!missing.exists());
	}
}

#[test]
fn complete_consumer_keeps_unrelated_corrupt_file_refusal_and_private_modes() {
	let root = fixture();
	let owner = "a".repeat(64);
	prepare_at(root.path()).unwrap();
	let path = root
		.path()
		.join(STORE_NAME)
		.join(format!("{}.json", "f".repeat(64)));
	let mut file = std::fs::OpenOptions::new()
		.write(true)
		.create_new(true)
		.mode(0o600)
		.open(&path)
		.unwrap();
	file.write_all(b"{corrupt foreign private metadata")
		.unwrap();
	drop(file);
	compare(
		root.path(),
		&owner,
		RequestHistoryParams {
			after_id: None,
			limit: None,
		},
	);
	let denied = history_at(
		root.path(),
		&owner,
		RequestHistoryParams {
			after_id: None,
			limit: None,
		},
	);
	assert!(denied.is_err());
	assert_eq!(
		std::fs::read(&path).unwrap(),
		b"{corrupt foreign private metadata"
	);
	std::fs::remove_file(&path).unwrap();
	let directory = root.path().join(STORE_NAME);
	std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o755)).unwrap();
	compare(
		root.path(),
		&owner,
		RequestHistoryParams {
			after_id: None,
			limit: None,
		},
	);
	let denied = history_at(
		root.path(),
		&owner,
		RequestHistoryParams {
			after_id: None,
			limit: None,
		},
	);
	assert!(denied.is_err());
	assert_eq!(
		std::fs::metadata(&directory).unwrap().permissions().mode() & 0o7777,
		0o755
	);
}

#[test]
fn complete_consumer_keeps_full_512_store_sort_page_chain_and_513_refusal() {
	let root = fixture();
	let owner = "a".repeat(64);
	prepare_at(root.path()).unwrap();
	let directory = open_store(root.path()).unwrap();
	{
		let _guard = store_lock().unwrap();
		// Publish through the original retained-record writer, in reverse
		// filename order with repeated timestamps. Reading still uses the
		// original (full u128 timestamp, request id) ordering.
		for index in (0..MAX_GLOBAL).rev() {
			let record = Record {
				request_id: format!("{:064x}", index + 1),
				owner: owner.clone(),
				tool_name: "_".repeat(64),
				state: if index % 2 == 0 {
					DurableState::Completed
				} else {
					DurableState::Failed
				},
				accepted_unix_ms: ((MAX_GLOBAL - index) / 7) as u128,
				elapsed_ms: if index % 2 == 0 { Some(u64::MAX) } else { None },
			};
			save(&directory, &record, false).unwrap();
		}
	}
	let retained = entries(&directory).unwrap();
	assert_eq!(retained.len(), MAX_GLOBAL);
	assert!(retained
		.windows(2)
		.all(|pair| (pair[0].accepted_unix_ms, &pair[0].request_id)
			< (pair[1].accepted_unix_ms, &pair[1].request_id)));
	let mut cursor = None;
	let mut seen = Vec::new();
	for page_number in 0..16 {
		let params = RequestHistoryParams {
			after_id: cursor.clone(),
			limit: Some(32),
		};
		compare(root.path(), &owner, params.clone());
		let page: Value =
			serde_json::from_str(&history_at(root.path(), &owner, params).unwrap()).unwrap();
		let rows = page["requests"].as_array().unwrap();
		assert_eq!(rows.len(), 32);
		seen.extend(
			rows.iter()
				.map(|r| r["request_id"].as_str().unwrap().to_owned()),
		);
		if page_number == 15 {
			assert_eq!(page["next_after_id"], Value::Null);
		} else {
			cursor = Some(page["next_after_id"].as_str().unwrap().to_owned());
			assert_eq!(
				cursor.as_deref(),
				rows.last().unwrap()["request_id"].as_str()
			);
		}
	}
	assert_eq!(
		seen,
		retained
			.iter()
			.map(|r| r.request_id.clone())
			.collect::<Vec<_>>()
	);
	compare(
		root.path(),
		&owner,
		RequestHistoryParams {
			after_id: Some(retained.last().unwrap().request_id.clone()),
			limit: Some(32),
		},
	);
	{
		let _guard = store_lock().unwrap();
		let excess = Record {
			request_id: format!("{:064x}", MAX_GLOBAL + 1),
			owner: "b".repeat(64),
			tool_name: "request_history".into(),
			state: DurableState::Completed,
			accepted_unix_ms: 0,
			elapsed_ms: None,
		};
		save(&directory, &excess, false).unwrap();
	}
	// A full-store refusal precedes an otherwise expired owner cursor,
	// even when the excess record belongs to another owner.
	let params = RequestHistoryParams {
		after_id: Some("f".repeat(64)),
		limit: Some(32),
	};
	let original = reference_history_at(root.path(), &owner, params.clone()).unwrap_err();
	assert_ne!(
		original.to_string(),
		"request history cursor expired or unavailable to this session"
	);
	compare(root.path(), &owner, params);
}

#[test]
fn complete_consumer_keeps_clock_extremes_foreign_cursors_and_unknown_read_only() {
	let root = fixture();
	let owner = "a".repeat(64);
	let other = "b".repeat(64);
	let id = |value: u64| format!("{value:064x}");
	let exact_time = (1_u128 << 53) + 1;
	prepare_at(root.path()).unwrap();
	let directory = open_store(root.path()).unwrap();
	{
		let _guard = store_lock().unwrap();
		// Persist through the original writer in non-monotonic clock order.
		// Both unselected wide timestamps must survive real JSON decoding.
		let records = [
			(
				10,
				owner.clone(),
				DurableState::Completed,
				u64::MAX as u128,
				Some(u64::MAX),
			),
			(11, owner.clone(), DurableState::Unknown, 0, None),
			(12, owner.clone(), DurableState::Failed, exact_time, Some(0)),
			(13, owner.clone(), DurableState::Completed, exact_time, None),
			(14, other.clone(), DurableState::Unknown, u128::MAX, None),
			(
				15,
				owner.clone(),
				DurableState::Completed,
				u128::MAX,
				Some(1),
			),
			(16, other.clone(), DurableState::Completed, 1, Some(1)),
		];
		for (number, record_owner, state, accepted_unix_ms, elapsed_ms) in records {
			let record = Record {
				request_id: id(number),
				owner: record_owner,
				tool_name: "shell_start".into(),
				state,
				accepted_unix_ms,
				elapsed_ms,
			};
			save(&directory, &record, false).unwrap();
		}
	}
	let retained = entries(&directory).unwrap();
	assert_eq!(retained.len(), 7);
	for number in [14, 15] {
		assert_eq!(
			retained
				.iter()
				.find(|record| record.request_id == id(number))
				.unwrap()
				.accepted_unix_ms,
			u128::MAX
		);
	}
	let snapshot = || {
		std::fs::read_dir(root.path().join(STORE_NAME))
			.unwrap()
			.map(|entry| {
				let entry = entry.unwrap();
				assert!(entry.file_type().unwrap().is_file());
				(entry.file_name(), std::fs::read(entry.path()).unwrap())
			})
			.collect::<std::collections::BTreeMap<_, _>>()
	};
	let before = snapshot();
	assert_eq!(before.len(), 7);
	let page = |caller: &str, after_id: Option<String>, limit: u16| -> Value {
		let params = RequestHistoryParams {
			after_id,
			limit: Some(limit),
		};
		let expected = reference_history_at(root.path(), caller, params.clone()).unwrap();
		let actual = history_at(root.path(), caller, params).unwrap();
		assert_eq!(actual.as_bytes(), expected.as_bytes());
		serde_json::from_str(&actual).unwrap()
	};
	let first = page(&owner, None, 4);
	let rows = first["requests"].as_array().unwrap();
	assert_eq!(
		rows.iter()
			.map(|row| row["request_id"].as_str().unwrap().to_owned())
			.collect::<Vec<_>>(),
		[11, 12, 13, 10].into_iter().map(&id).collect::<Vec<_>>()
	);
	assert_eq!(rows[0]["state"].as_str(), Some("unknown"));
	assert_eq!(rows[1]["state"].as_str(), Some("failed"));
	assert_eq!(rows[2]["state"].as_str(), Some("completed"));
	assert_eq!(rows[3]["state"].as_str(), Some("completed"));
	assert_eq!(rows[0]["accepted_unix_ms"].as_u64(), Some(0));
	assert_eq!(
		rows[1]["accepted_unix_ms"].as_u64(),
		Some((1_u64 << 53) + 1)
	);
	assert_eq!(
		rows[2]["accepted_unix_ms"].as_u64(),
		Some((1_u64 << 53) + 1)
	);
	assert_eq!(rows[3]["accepted_unix_ms"].as_u64(), Some(u64::MAX));
	assert_eq!(rows[0]["elapsed_ms"], Value::Null);
	assert_eq!(rows[1]["elapsed_ms"].as_u64(), Some(0));
	assert_eq!(rows[2]["elapsed_ms"], Value::Null);
	assert_eq!(rows[3]["elapsed_ms"].as_u64(), Some(u64::MAX));
	assert_eq!(first["next_after_id"], Value::String(id(10)));
	assert_eq!(first["automatic_operation_retry"], Value::Bool(false));

	let tied = page(&owner, Some(id(12)), 1);
	assert_eq!(tied["requests"].as_array().unwrap().len(), 1);
	assert_eq!(tied["requests"][0]["request_id"], Value::String(id(13)));
	assert_eq!(tied["next_after_id"], Value::String(id(13)));

	let after_wide = page(&owner, Some(id(15)), 1);
	assert!(after_wide["requests"].as_array().unwrap().is_empty());
	assert_eq!(after_wide["next_after_id"], Value::Null);

	let foreign_page = page(&other, None, 1);
	assert_eq!(foreign_page["requests"].as_array().unwrap().len(), 1);
	assert_eq!(
		foreign_page["requests"][0]["request_id"],
		Value::String(id(16))
	);
	assert_eq!(foreign_page["next_after_id"], Value::String(id(16)));
	for (caller, foreign_cursor) in [(&owner, 14), (&other, 11)] {
		let params = RequestHistoryParams {
			after_id: Some(id(foreign_cursor)),
			limit: Some(1),
		};
		let expected = reference_history_at(root.path(), caller, params.clone()).unwrap_err();
		let actual = history_at(root.path(), caller, params).unwrap_err();
		assert_eq!(
			expected.to_string(),
			"request history cursor expired or unavailable to this session"
		);
		assert_eq!(actual.to_string(), expected.to_string());
	}
	assert_eq!(page(&owner, None, 4), first);
	assert_eq!(snapshot(), before);
}
