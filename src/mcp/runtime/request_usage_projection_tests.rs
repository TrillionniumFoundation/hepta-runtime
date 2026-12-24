// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Real owner projections over one redb transaction and a validated pending view.
use super::*;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

fn record(owner: &str, tool: &str, time: u128, state: DurableState) -> Record {
	Record {
		request_id: new_id().unwrap(),
		owner: owner.to_owned(),
		tool_name: tool.to_owned(),
		state,
		accepted_unix_ms: time,
		elapsed_ms: (state != DurableState::Unknown).then_some(1),
	}
}

fn database(root: &Path) -> Database {
	let file = std::fs::OpenOptions::new()
		.read(true)
		.write(true)
		.create_new(true)
		.mode(0o600)
		.open(root.join("usage-projection.redb"))
		.unwrap();
	open_database(file, Instant::now() + Duration::from_secs(10))
		.unwrap()
		.0
}

// No background index worker is started. The disposable database is built from
// these freshly created originals; all handles leave before TempDir cleanup.
#[test]
fn one_validated_view_has_exact_private_counts_for_four_owners() {
	let root = tempfile::Builder::new()
		.permissions(std::fs::Permissions::from_mode(0o700))
		.tempdir_in(std::env::temp_dir().canonicalize().unwrap())
		.unwrap();
	let _guard = store_lock().unwrap();
	let hot = open_store(root.path()).unwrap();
	let archive = hot_snapshot(root.path(), &hot).unwrap().1;
	let owners: Vec<_> = (0..4).map(|index| format!("{index:064x}")).collect();
	let records = [
		record(&owners[0], "host_list", 10, DurableState::Completed),
		record(&owners[0], "file_info", 11, DurableState::Unknown),
		record(&owners[1], "file_info", 20, DurableState::Failed),
		record(&owners[2], "host_list", 30, DurableState::Unknown),
	];
	let mut entries = Vec::new();
	for record in &records {
		save_archive_with_sync(&archive, record, false, true).unwrap();
		entries.push(Entry {
			record: record.clone(),
			stamp: stamp(&archive, &format!("{}.json", record.request_id)).unwrap(),
		});
	}
	let active = Arc::new(AtomicBool::new(true));
	active_registry()
		.unwrap()
		.insert(records[3].request_id.clone(), Arc::downgrade(&active));
	let database = database(root.path());
	apply(&database, entries, None, true).unwrap();
	let deadline = Instant::now() + QUERY_BUDGET;
	let view = PendingView::default();
	content::verify_members(&database, &archive, &view, deadline).unwrap();
	let observed = usage_from_view(&database, &view, &owners, deadline).unwrap();
	assert!(!observed.large);
	let values: Vec<_> = observed.values.into_iter().map(Result::unwrap).collect();
	assert_eq!(values[0]["total_requests"], 2);
	assert_eq!(values[0]["completed"], 1);
	assert_eq!(values[0]["unknown"], 1);
	assert_eq!(values[0]["active"], 0);
	assert_eq!(
		values[0]["tool_counts"],
		json!({"file_info":1,"host_list":1})
	);
	assert_eq!(values[0]["first_accepted_unix_ms"], 10);
	assert_eq!(values[0]["last_accepted_unix_ms"], 11);
	assert_eq!(values[1]["total_requests"], 1);
	assert_eq!(values[1]["failed"], 1);
	assert_eq!(values[1]["tool_counts"], json!({"file_info":1}));
	assert_eq!(values[2]["active"], 1);
	assert_eq!(values[2]["unknown"], 0);
	assert_eq!(values[2]["tool_counts"], json!({"host_list":1}));
	assert_eq!(values[3]["total_requests"], 0);
	assert_eq!(values[3]["tool_counts"], json!({}));
	assert!(values[3]["first_accepted_unix_ms"].is_null());
	assert!(values[3]["last_accepted_unix_ms"].is_null());
	for value in values {
		assert_eq!(value["scope"], "same_verified_credential_or_native_session");
		assert_eq!(value["contains_parameters_or_output"], false);
	}
}

#[test]
fn legitimate_completion_and_addition_share_the_same_readonly_pending_view() {
	let root = tempfile::Builder::new()
		.permissions(std::fs::Permissions::from_mode(0o700))
		.tempdir_in(std::env::temp_dir().canonicalize().unwrap())
		.unwrap();
	let _guard = store_lock().unwrap();
	let hot = open_store(root.path()).unwrap();
	let archive = hot_snapshot(root.path(), &hot).unwrap().1;
	let owners = ["a".repeat(64), "b".repeat(64), "c".repeat(64)];
	let original = record(&owners[0], "host_list", 10, DurableState::Unknown);
	save_archive_with_sync(&archive, &original, false, true).unwrap();
	let first = Entry {
		record: original.clone(),
		stamp: stamp(&archive, &format!("{}.json", original.request_id)).unwrap(),
	};
	let database = database(root.path());
	apply(&database, [first.clone()], None, true).unwrap();
	let mut completed = original.clone();
	completed.state = DurableState::Completed;
	completed.elapsed_ms = Some(5);
	save_archive_with_sync(&archive, &completed, true, true).unwrap();
	let added = record(&owners[1], "file_info", 20, DurableState::Unknown);
	save_archive_with_sync(&archive, &added, false, true).unwrap();
	let mut pending = BTreeMap::new();
	for record in [completed, added] {
		let entry = Entry {
			stamp: stamp(&archive, &format!("{}.json", record.request_id)).unwrap(),
			record,
		};
		pending.insert(id(&entry.record.request_id).unwrap(), entry);
	}
	let before_count = database
		.begin_read()
		.unwrap()
		.open_table(ROWS)
		.unwrap()
		.len()
		.unwrap();
	let deadline = Instant::now() + QUERY_BUDGET;
	#[cfg(hia_pending_view_native)]
	let native_before = pending_native::call_count();
	let view = PendingView::new(&database, &pending, deadline).unwrap();
	#[cfg(hia_pending_view_native)]
	assert_eq!(pending_native::call_count() - native_before, pending.len());
	content::verify_members(&database, &archive, &view, deadline).unwrap();
	let values: Vec<_> = usage_from_view(&database, &view, &owners, deadline)
		.unwrap()
		.values
		.into_iter()
		.map(Result::unwrap)
		.collect();
	assert_eq!(values[0]["completed"], 1);
	assert_eq!(values[0]["unknown"], 0);
	assert_eq!(values[0]["total_requests"], 1);
	assert_eq!(values[1]["unknown"], 1);
	assert_eq!(values[1]["total_requests"], 1);
	assert_eq!(values[1]["first_accepted_unix_ms"], 20);
	assert_eq!(values[2]["total_requests"], 0);
	assert_eq!(pending.len(), 2);
	let transaction = database.begin_read().unwrap();
	let rows = transaction.open_table(ROWS).unwrap();
	assert_eq!(rows.len().unwrap(), before_count);
	let unchanged = codec::decode(
		rows.get(id(&original.request_id).unwrap().as_slice())
			.unwrap()
			.unwrap()
			.value(),
	)
	.unwrap();
	assert!(unchanged.record == first.record);
	assert!(unchanged.stamp == first.stamp);
}

#[test]
fn a_real_owner_wire_budget_error_stays_local_in_the_shared_projection_transaction() {
	// This derived-table fixture tests projection bounds only; it is not a
	// complete archive or an input to read_snapshot/content validation.
	let root = tempfile::tempdir().unwrap();
	let database = database(root.path());
	let owners = ["a".repeat(64), "b".repeat(64)];
	let transaction = database.begin_write().unwrap();
	{
		transaction.open_table(ROWS).unwrap();
		transaction.open_table(ORDER).unwrap();
		let mut counts = transaction.open_table(COUNTS).unwrap();
		let mut prefix = id(&owners[0]).unwrap().to_vec();
		prefix.push(b't');
		for number in 0..600u16 {
			let mut key = prefix.clone();
			key.extend_from_slice("t".repeat(62).as_bytes());
			key.push(b'a' + (number / 26) as u8);
			key.push(b'a' + (number % 26) as u8);
			counts.insert(key.as_slice(), 1u64).unwrap();
		}
	}
	transaction.commit().unwrap();
	let mut values = usage_from_view(
		&database,
		&PendingView::default(),
		&owners,
		Instant::now() + QUERY_BUDGET,
	)
	.unwrap()
	.values
	.into_iter();
	assert!(values
		.next()
		.unwrap()
		.unwrap_err()
		.to_string()
		.contains("wire budget"));
	let healthy = values.next().unwrap().unwrap();
	assert_eq!(healthy["total_requests"], 0);
	assert_eq!(healthy["tool_counts"], json!({}));
	assert!(values.next().is_none());
}

#[cfg(hia_pending_view_native)]
#[test]
fn legacy_json_pending_records_preserve_original_decision_order_before_native_dispatch() {
	// Pre-HAR1 disposable rows deserialize strings before original verification.
	// This real redb fixture isolates that private transition domain; the tests
	// above still perform complete original-archive verification and projection.
	enum Expected {
		Keep,
		Replace,
		Identity,
		Terminal,
		InvalidOwner,
		InvalidTool,
	}
	let root = tempfile::tempdir().unwrap();
	let database = database(root.path());
	let valid = Entry {
		record: record(&"a".repeat(64), "host_list", 10, DurableState::Unknown),
		stamp: FileStamp {
			device: 1,
			inode: 2,
			mode: 0o100600,
			uid: 1000,
			links: 1,
			length: 123,
			modified: (7, 8),
			changed: (9, 10),
		},
	};
	let mut cases = Vec::new();
	let mut invalid = valid.clone();
	invalid.record.owner = "short".into();
	invalid.record.tool_name = "INVALID".into();
	cases.push((invalid.clone(), invalid.clone(), Expected::Keep));
	let mut stamp_only = invalid.clone();
	stamp_only.stamp.inode += 1;
	cases.push((invalid.clone(), stamp_only, Expected::InvalidOwner));
	cases.push((valid.clone(), invalid.clone(), Expected::Identity));
	cases.push((invalid, valid.clone(), Expected::Identity));
	let mut invalid_tool = valid.clone();
	invalid_tool.record.tool_name = "INVALID".into();
	let mut stamp_only = invalid_tool.clone();
	stamp_only.stamp.inode += 1;
	cases.push((invalid_tool.clone(), stamp_only, Expected::InvalidTool));
	invalid_tool.record.state = DurableState::Completed;
	invalid_tool.record.elapsed_ms = Some(1);
	let mut conflicting = invalid_tool.clone();
	conflicting.record.elapsed_ms = Some(2);
	cases.push((invalid_tool, conflicting, Expected::Terminal));
	let mut bad_request = valid.clone();
	bad_request.record.request_id = "legacy-invalid-request".into();
	cases.push((bad_request.clone(), valid.clone(), Expected::Replace));
	bad_request.record.state = DurableState::Completed;
	bad_request.record.elapsed_ms = Some(1);
	let mut terminal = valid.clone();
	terminal.record.state = DurableState::Completed;
	terminal.record.elapsed_ms = Some(1);
	cases.push((bad_request.clone(), terminal.clone(), Expected::Terminal));
	cases.push((bad_request, valid.clone(), Expected::Keep));
	let mut invalid_unknown = valid.clone();
	invalid_unknown.record.owner = "short".into();
	cases.push((terminal, invalid_unknown, Expected::Identity));
	let key = id(&valid.record.request_id).unwrap();
	assert_eq!(cases.len(), 10);
	for (number, (old, new, expected)) in cases.into_iter().enumerate() {
		let raw = serde_json::to_vec(&old).unwrap();
		assert_ne!(&raw[..4], b"HAR1");
		let write = database.begin_write().unwrap();
		{
			let mut rows = write.open_table(ROWS).unwrap();
			rows.insert(key.as_slice(), raw.as_slice()).unwrap();
		}
		write.commit().unwrap();
		assert!(!pending_native::supports(&new, Some(&old)));
		let calls = pending_native::call_count();
		let result = PendingView::new(
			&database,
			&BTreeMap::from([(key, new.clone())]),
			Instant::now() + QUERY_BUDGET,
		);
		assert_eq!(pending_native::call_count(), calls, "legacy case {number}");
		match expected {
			Expected::Keep => {
				let view = result.unwrap();
				assert!(view.entries.is_empty(), "legacy case {number}");
				assert!(view.delta.is_empty(), "legacy case {number}");
			}
			Expected::Replace => {
				let view = result.unwrap();
				assert_eq!(view.entries.len(), 1);
				assert!(view.entries[&key].record == new.record);
				assert_eq!(view.delta.len(), 2);
				assert!(view.delta.values().all(|value| *value == 0));
			}
			Expected::Identity | Expected::Terminal => {
				let error = result.err().unwrap();
				let conflict = error.downcast_ref::<OriginalRecordConflict>();
				match expected {
					Expected::Identity => {
						assert!(matches!(conflict, Some(OriginalRecordConflict::Identity)));
					}
					Expected::Terminal => {
						assert!(matches!(conflict, Some(OriginalRecordConflict::Terminal)));
					}
					_ => unreachable!(),
				}
			}
			Expected::InvalidOwner => {
				assert_eq!(
					result.err().unwrap().to_string(),
					"invalid archive index identity"
				);
			}
			Expected::InvalidTool => {
				assert_eq!(
					result.err().unwrap().to_string(),
					"invalid archive index tool"
				);
			}
		}
		let read = database.begin_read().unwrap();
		let rows = read.open_table(ROWS).unwrap();
		assert_eq!(rows.get(key.as_slice()).unwrap().unwrap().value(), raw);
	}
}

#[test]
fn usage_projection_checked_arithmetic_and_wire_timestamp_domain() {
	// Valid original projections keep the exact representable JSON values.
	let tools = BTreeMap::from([("file_info".into(), 1)]);
	let value = usage_projection_value([2, 1, 1], 1, tools.clone(), Some(0), Some(u64::MAX as u128)).unwrap();
	assert_eq!(value["total_requests"], 4);
	assert_eq!(value["unknown"], 1);
	assert_eq!(value["active"], 1);
	assert_eq!(value["tool_counts"], json!({"file_info":1}));
	assert_eq!(value["first_accepted_unix_ms"], 0);
	assert_eq!(value["last_accepted_unix_ms"], u64::MAX);
	let empty = usage_projection_value([0, 0, 0], 0, BTreeMap::new(), None, None).unwrap();
	assert!(empty["first_accepted_unix_ms"].is_null());
	assert!(empty["last_accepted_unix_ms"].is_null());
	let invalid = [
		([0, 0, 0], 1, None, None, "archive active count changed"),
		([u64::MAX, 1, 0], 0, None, None, "archive usage total count overflow"),
		([0, u64::MAX, 1], 0, None, None, "archive usage total count overflow"),
		([1, 0, 0], 0, Some(u64::MAX as u128 + 1), None, "archive accepted time out of wire range"),
		([1, 0, 0], 0, None, Some(u128::MAX), "archive accepted time out of wire range"),
	];
	for (values, active, first, last, reason) in invalid {
		let observed = std::panic::catch_unwind(|| {
			usage_projection_value(values, active, BTreeMap::new(), first, last)
		}).expect("metadata projection must not panic");
		assert_eq!(observed.unwrap_err().to_string(), reason);
	}
}
