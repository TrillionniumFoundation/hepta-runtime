// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Real redb lookup order and full-string candidate controls; not yet executed.
use super::super::{codec, open_database, FileStamp, Record, QUERY_BUDGET, ROWS};
use super::*;
use redb::{Database, ReadableDatabase, ReadableTable};
use std::collections::BTreeMap;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{Duration, Instant};

fn entry() -> Entry {
	Entry {
		record: Record {
			request_id: "1".repeat(64),
			owner: "a".repeat(64),
			tool_name: "host_list".into(),
			state: DurableState::Unknown,
			accepted_unix_ms: 10,
			elapsed_ms: None,
		},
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
	}
}

fn database(root: &Path) -> Database {
	let file = std::fs::OpenOptions::new()
		.read(true)
		.write(true)
		.create_new(true)
		.mode(0o600)
		.open(root.join("pending-v2.redb"))
		.unwrap();
	open_database(file, Instant::now() + Duration::from_secs(10))
		.unwrap()
		.0
}

fn replace_row(database: &Database, raw: Option<&[u8]>) {
	let write = database.begin_write().unwrap();
	{
		let mut rows = write.open_table(ROWS).unwrap();
		let key = [0x11u8; 32];
		if let Some(raw) = raw {
			rows.insert(key.as_slice(), raw).unwrap();
		} else {
			rows.remove(key.as_slice()).unwrap();
		}
	}
	write.commit().unwrap();
}

fn row(database: &Database) -> Option<Vec<u8>> {
	let read = database.begin_read().unwrap();
	let rows = read.open_table(ROWS).unwrap();
	let result = rows
		.get([0x11u8; 32].as_slice())
		.unwrap()
		.map(|value| value.value().to_vec());
	result
}

fn view(database: &Database, value: &Entry) -> Result<PendingView> {
	PendingView::new(
		database,
		&BTreeMap::from([([0x11u8; 32], value.clone())]),
		Instant::now() + QUERY_BUDGET,
	)
}

#[test]
fn key_admission_precedes_bad_legacy_json_and_absent_rows() {
	let root = tempfile::tempdir().unwrap();
	let database = database(root.path());
	for raw in [None, Some(b"{not-json".as_slice())] {
		for (request, expected) in [
			("1".repeat(63), "invalid archive index identity"),
			("A".repeat(64), "invalid identity"),
			("é".repeat(32), "invalid identity"),
			("1".repeat(65_537), "invalid archive index identity"),
			("c".repeat(64), "archive pending identity changed"),
		] {
			replace_row(&database, raw);
			let mut value = entry();
			value.record.request_id = request;
			value.record.owner = "short".into();
			value.record.tool_name = "INVALID".into();
			assert_eq!(encode_key(&[0x11; 32], &value).len(), 128);
			let calls = call_count();
			assert_eq!(view(&database, &value).err().unwrap().to_string(), expected);
			assert_eq!(call_count(), calls + 1);
			assert_eq!(row(&database).as_deref(), raw);
		}
	}
}

#[test]
fn legacy_decode_precedes_owner_tool_validation_and_absence_stays_distinct() {
	let root = tempfile::tempdir().unwrap();
	let database = database(root.path());
	let mut value = entry();
	value.record.owner = "short".into();
	value.record.tool_name = "INVALID".into();
	let bad = b"{";
	replace_row(&database, Some(bad));
	let expected = codec::decode(bad).err().unwrap().to_string();
	let calls = call_count();
	assert_eq!(view(&database, &value).err().unwrap().to_string(), expected);
	assert_eq!(call_count(), calls + 1);
	assert_eq!(row(&database).as_deref(), Some(bad.as_slice()));
	replace_row(&database, None);
	let calls = call_count();
	assert_eq!(
		view(&database, &value).err().unwrap().to_string(),
		"invalid archive index identity"
	);
	assert_eq!(call_count(), calls + 2);
	assert!(row(&database).is_none());
}

#[test]
fn all_ten_original_legacy_cases_are_consumed_by_hia() {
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
	let valid = entry();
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
	assert_eq!(cases.len(), 10);
	for (number, (old, new, expected)) in cases.into_iter().enumerate() {
		let raw = serde_json::to_vec(&old).unwrap();
		replace_row(&database, Some(&raw));
		let calls = call_count();
		let result = view(&database, &new);
		assert_eq!(call_count(), calls + 2, "legacy case {number}");
		match expected {
			Expected::Keep => {
				let view = result.unwrap();
				assert!(view.entries.is_empty() && view.delta.is_empty());
			}
			Expected::Replace => {
				let view = result.unwrap();
				assert_eq!(view.entries.len(), 1);
				assert!(view.entries[&[0x11; 32]].record == new.record);
				assert_eq!(view.delta.len(), 2);
				assert!(view.delta.values().all(|value| *value == 0));
			}
			Expected::Identity => assert!(matches!(
				result
					.err()
					.unwrap()
					.downcast_ref::<OriginalRecordConflict>(),
				Some(OriginalRecordConflict::Identity)
			)),
			Expected::Terminal => assert!(matches!(
				result
					.err()
					.unwrap()
					.downcast_ref::<OriginalRecordConflict>(),
				Some(OriginalRecordConflict::Terminal)
			)),
			Expected::InvalidOwner => assert_eq!(
				result.err().unwrap().to_string(),
				"invalid archive index identity"
			),
			Expected::InvalidTool => assert_eq!(
				result.err().unwrap().to_string(),
				"invalid archive index tool"
			),
		}
		assert_eq!(row(&database).as_deref(), Some(raw.as_slice()));
	}
}

#[test]
fn full_string_identity_keeps_nul_unicode_and_long_suffixes() {
	let root = tempfile::tempdir().unwrap();
	let database = database(root.path());
	for text in [
		String::new(),
		"\0".repeat(64),
		"é".repeat(32),
		"_".repeat(65_537),
	] {
		let mut old = entry();
		old.record.owner = text.clone();
		old.record.tool_name = text;
		let raw = serde_json::to_vec(&old).unwrap();
		replace_row(&database, Some(&raw));
		let calls = call_count();
		let result = view(&database, &old).unwrap();
		assert!(result.entries.is_empty() && result.delta.is_empty());
		assert_eq!(call_count(), calls + 2);
		let mut changed = old.clone();
		let last = changed.record.tool_name.pop();
		changed
			.record
			.tool_name
			.push(if last == Some('é') { 'è' } else { 'x' });
		let calls = call_count();
		assert!(matches!(
			view(&database, &changed)
				.err()
				.unwrap()
				.downcast_ref::<OriginalRecordConflict>(),
			Some(OriginalRecordConflict::Identity)
		));
		assert_eq!(call_count(), calls + 2);
		assert_eq!(row(&database).as_deref(), Some(raw.as_slice()));
	}
	for (owner, expected) in [
		("x".repeat(63), "invalid archive index identity"),
		("A".repeat(64), "invalid identity"),
		("é".repeat(32), "invalid identity"),
	] {
		let mut old = entry();
		old.record.owner = owner;
		old.record.tool_name = "INVALID".into();
		let raw = serde_json::to_vec(&old).unwrap();
		replace_row(&database, Some(&raw));
		let mut changed = old;
		changed.stamp.inode += 1;
		assert_eq!(
			view(&database, &changed).err().unwrap().to_string(),
			expected
		);
	}
	for (old_owner, new_owner) in [
		("A".repeat(64), "a".repeat(64)),
		("é".into(), "e\u{301}".into()),
	] {
		let mut old = entry();
		old.record.owner = old_owner;
		replace_row(&database, Some(&serde_json::to_vec(&old).unwrap()));
		let mut new = old;
		new.record.owner = new_owner;
		assert!(matches!(
			view(&database, &new)
				.err()
				.unwrap()
				.downcast_ref::<OriginalRecordConflict>(),
			Some(OriginalRecordConflict::Identity)
		));
	}
}

#[test]
fn absent_row_inserts_without_writing_and_expired_deadline_stays_first() {
	let root = tempfile::tempdir().unwrap();
	let database = database(root.path());
	replace_row(&database, None);
	let value = entry();
	let calls = call_count();
	let result = view(&database, &value).unwrap();
	assert_eq!(call_count(), calls + 2);
	assert_eq!(result.entries.len(), 1);
	assert_eq!(result.delta.len(), 2);
	assert!(result.delta.values().all(|value| *value == 1));
	assert!(row(&database).is_none());
	replace_row(&database, Some(b"{"));
	let mut bad = value;
	bad.record.request_id = "short".into();
	let calls = call_count();
	let result = PendingView::new(
		&database,
		&BTreeMap::from([([0x11; 32], bad)]),
		Instant::now(),
	);
	assert_eq!(
		result.err().unwrap().to_string(),
		"archive metadata query total deadline exceeded"
	);
	assert_eq!(call_count(), calls);
}

#[test]
fn full_width_metadata_and_counts_keep_original_arithmetic() {
	const INPUT: &[u8] = include_bytes!("request_pending_transition_v2_oracle_inputs.bin.gz");
	const OUTPUT: &[u8] = include_bytes!("request_pending_transition_v2_oracle_outputs.bin.gz");
	let decode = |compressed: &[u8], compressed_pin: [u8; 32], size: usize, expected: [u8; 32]| {
		let digest: [u8; 32] = Sha256::digest(compressed).into();
		assert_eq!(digest, compressed_pin);
		let mut reader = flate2::read::GzDecoder::new(compressed).take((size + 1) as u64);
		let mut bytes = Vec::new();
		reader.read_to_end(&mut bytes).unwrap();
		assert_eq!(bytes.len(), size);
		let digest: [u8; 32] = Sha256::digest(&bytes).into();
		assert_eq!(digest, expected);
		bytes
	};
	let inputs = decode(INPUT, INPUT_GZIP_PIN, INPUT_LEN, INPUT_PIN);
	let outputs = decode(OUTPUT, OUTPUT_GZIP_PIN, OUTPUT_LEN, OUTPUT_PIN);
	let mut at = 0;
	let mut cases = 0;
	while at < inputs.len() {
		let size = u64::from_le_bytes(inputs[at..at + 8].try_into().unwrap());
		let size = usize::try_from(size).unwrap();
		at += 8;
		let end = at.checked_add(size).unwrap();
		let response = invoke(&inputs[at..end]).unwrap();
		assert_eq!(response, outputs[cases * 176..(cases + 1) * 176]);
		cases += 1;
		at = end;
	}
	assert_eq!(at, inputs.len());
	assert_eq!(cases, FIXTURE_CASES);
	assert_eq!(outputs.len(), cases * 176);
	let mut value = entry();
	value.record.accepted_unix_ms = u128::MAX;
	value.record.elapsed_ms = Some(u64::MAX);
	value.stamp.mode = u32::MAX;
	value.stamp.uid = u32::MAX;
	value.stamp.modified = (i64::MIN, i64::MAX);
	value.stamp.changed = (-1, -2);
	let response = invoke(&encode_transition(&[0x11; 32], &value, Some(&value))).unwrap();
	assert_eq!(get(&response, 8), 0);
	assert_eq!(get(&response, 16), 0);
	for prior in [0, 1, u64::MAX / 2, 1u64 << 63, u64::MAX] {
		for change in [0, 1, -1, i64::MIN, i64::MAX] {
			let expected = if change >= 0 {
				prior.checked_add(change as u64)
			} else {
				prior.checked_sub(change.unsigned_abs())
			};
			match expected {
				Some(value) => assert_eq!(changed_count(prior, change).unwrap(), value),
				None => assert_eq!(
					changed_count(prior, change).unwrap_err().to_string(),
					"archive index count overflow"
				),
			}
		}
	}
}

#[test]
fn malformed_ranges_and_short_outputs_preserve_all_private_sentinels() {
	let original = encode_transition(&[0x11; 32], &entry(), None);
	let mut cases = Vec::new();
	for (at, value) in [
		(16, 2),
		(24, 399),
		(64, 399),
		(72, u64::MAX),
		(80, u64::MAX),
		(112, 3),
		(136, 2),
		(168, u64::from(u32::MAX) + 1),
		(232, 1),
	] {
		let mut bad = original.clone();
		put(&mut bad, at, value);
		cases.push(bad);
	}
	let mut bad_utf8 = original.clone();
	bad_utf8[400] = 255;
	cases.push(bad_utf8);
	let mut trailing = original.clone();
	trailing.push(0);
	cases.push(trailing);
	cases.push(original[..399].to_vec());
	assert!(admitted());
	let address = hepta_hia_pending_transition_v2 as *const () as usize;
	let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
	let selected = maps.lines().find(|line| {
		let range = line.split_whitespace().next().unwrap();
		let (start, end) = range.split_once('-').unwrap();
		let start = usize::from_str_radix(start, 16).unwrap();
		let end = usize::from_str_radix(end, 16).unwrap();
		start <= address && address + IMAGE.len() <= end
	});
	let permissions = selected.unwrap().split_whitespace().nth(1).unwrap();
	assert!(permissions.starts_with("r-x"));
	assert!(!permissions.contains('w'));
	for raw in &cases {
		let calls = call_count();
		assert!(invoke(raw).is_err());
		assert_eq!(call_count(), calls + 1);
		let mut output = [0xa5; 192];
		let mut workspace = [0x5a; 31];
		let result = unsafe {
			hepta_hia_pending_transition_v2(
				raw.as_ptr(),
				raw.len() as u64,
				output.as_mut_ptr(),
				192,
				workspace.as_mut_ptr(),
				31,
			)
		};
		assert_eq!(result, u32::MAX);
		assert_eq!(output, [0xa5; 192]);
		assert_eq!(workspace, [0x5a; 31]);
	}
	for capacity in [0, 1, 63, 64, 175] {
		let mut output = [0xa5; 192];
		let mut workspace = [0x5a; 31];
		let result = unsafe {
			hepta_hia_pending_transition_v2(
				original.as_ptr(),
				original.len() as u64,
				output.as_mut_ptr(),
				capacity,
				workspace.as_mut_ptr(),
				31,
			)
		};
		assert_eq!(result, u32::MAX - 1);
		assert_eq!(output, [0xa5; 192]);
		assert_eq!(workspace, [0x5a; 31]);
	}
	for workspace_len in [0, 1, 31] {
		let mut output = [0xa5; 192];
		let mut workspace = [0x5a; 31];
		let result = unsafe {
			hepta_hia_pending_transition_v2(
				original.as_ptr(),
				original.len() as u64,
				output.as_mut_ptr(),
				192,
				workspace.as_mut_ptr(),
				workspace_len,
			)
		};
		assert_eq!(result, 176);
		assert_eq!(&output[..8], b"HAPDR002");
		assert_eq!(&output[176..], &[0xa5; 16]);
		assert_eq!(workspace, [0x5a; 31]);
	}
}
