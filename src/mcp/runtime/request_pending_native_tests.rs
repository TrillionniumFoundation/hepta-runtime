// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Linked ABI and typed consumer checks against the retained production oracle.

use super::super::{FileStamp, Record};
use super::*;

const INPUT: &[u8] = include_bytes!("fixtures/hia_pending_transition_v1/oracle-input.bin");
const EXPECTED: &[u8] = include_bytes!("fixtures/hia_pending_transition_v1/oracle-output.bin");

fn original_entry() -> Entry {
	Entry {
		record: Record {
			request_id: "11".repeat(32),
			owner: "22".repeat(32),
			tool_name: "host_list".to_owned(),
			state: DurableState::Unknown,
			accepted_unix_ms: 123,
			elapsed_ms: None,
		},
		stamp: FileStamp {
			device: 11,
			inode: 22,
			mode: 0o100600,
			uid: 1000,
			links: 1,
			length: 512,
			modified: (7, 8),
			changed: (9, 10),
		},
	}
}

#[test]
fn linked_image_matches_every_original_rust_response() {
	assert!(admitted());
	let input_digest: [u8; 32] = Sha256::digest(INPUT).into();
	let expected_digest: [u8; 32] = Sha256::digest(EXPECTED).into();
	assert_eq!(
		input_digest,
		[
			0xaa, 0x32, 0x11, 0x96, 0x52, 0x9f, 0xba, 0x1c, 0xe7, 0xf8, 0xb0, 0x30, 0x44, 0xb3,
			0x92, 0x2f, 0xaf, 0x77, 0x66, 0x13, 0x11, 0x4b, 0x72, 0x4c, 0x6d, 0x9a, 0xb9, 0x4c,
			0x0f, 0xc7, 0x49, 0xed,
		]
	);
	assert_eq!(
		expected_digest,
		[
			0x00, 0x27, 0xc9, 0xec, 0x14, 0xb5, 0x2d, 0xe9, 0x23, 0x86, 0x1e, 0x47, 0x0e, 0xec,
			0x0a, 0x19, 0xb0, 0x55, 0x27, 0xcc, 0x72, 0xd8, 0x62, 0x73, 0x0c, 0xe7, 0xc6, 0x82,
			0xa5, 0x7a, 0xbc, 0x61,
		]
	);
	let mut at = 0;
	let mut cases = 0;
	while at < INPUT.len() {
		let size = u32::from_le_bytes(INPUT[at..at + 4].try_into().unwrap()) as usize;
		at += 4;
		assert!(matches!(size, 32 | 576));
		let calls = call_count();
		let observed = invoke(&INPUT[at..at + size]).unwrap();
		assert_eq!(call_count(), calls + 1);
		assert_eq!(observed, EXPECTED[cases * 64..(cases + 1) * 64]);
		at += size;
		cases += 1;
	}
	assert_eq!(at, INPUT.len());
	assert_eq!(cases, 432);
	assert_eq!(EXPECTED.len(), cases * 64);
}

#[test]
fn linked_image_retains_all_original_abi_refusals() {
	assert!(admitted());
	let base = INPUT[4..580].to_vec();
	let mut controls = Vec::new();
	for size in [0, 1, 7, 8, 15, 16, 31, 32, 63, 64, 319, 320, 575, 577] {
		let mut input = base.clone();
		input.resize(size, 0);
		controls.push((input, 113, u32::MAX));
	}
	for (offset, value) in [
		(0, 0),
		(8, 2),
		(16, 2),
		(24, 1),
		(128, 0),
		(128, 65),
		(200, 3),
		(224, 2),
		(256, 1u64 << 32),
		(264, 1u64 << 32),
	] {
		let mut input = base.clone();
		put(&mut input, offset, value);
		controls.push((input, 113, u32::MAX));
	}
	for (offset, value) in [(136, 65), (145, 1)] {
		let mut input = base.clone();
		input[offset] = value;
		controls.push((input, 113, u32::MAX));
	}
	for capacity in [0, 1, 7, 8, 31, 63] {
		controls.push((base.clone(), capacity, u32::MAX - 1));
	}
	assert_eq!(controls.len(), 32);
	for (input, capacity, expected) in controls {
		let before = input.clone();
		// The wrapper owns a fixed 64-byte output, so its refusal checks apply
		// to malformed-source controls rather than the six caller capacities.
		if expected == u32::MAX {
			let calls = call_count();
			assert_eq!(
				invoke(&input).unwrap_err().to_string(),
				"HIA pending policy refused its typed input or changed its private ABI"
			);
			assert_eq!(call_count(), calls + 1);
		}
		let mut output = vec![0xa5; capacity];
		let mut workspace = [0x5a; 31];
		// The fixed image is admitted above; empty buffers have zero capacities.
		let observed = unsafe {
			hepta_hia_pending_transition_v1(
				input.as_ptr(),
				input.len() as u64,
				output.as_mut_ptr(),
				output.len() as u64,
				workspace.as_mut_ptr(),
				workspace.len() as u64,
			)
		};
		assert_eq!(observed, expected);
		assert_eq!(input, before);
		assert_eq!(output, vec![0xa5; capacity]);
		assert_eq!(workspace, [0x5a; 31]);
	}
}

#[test]
fn typed_preflight_refusals_do_not_enter_native_or_change_the_view() {
	let original = original_entry();
	let key = id(&original.record.request_id).unwrap();
	let mut invalid_tool = original.clone();
	invalid_tool.record.tool_name.clear();
	let mut invalid_request = original.clone();
	invalid_request.record.request_id = "short".into();
	let mut invalid_owner = original.clone();
	invalid_owner.record.owner = "short".into();
	for malformed in [invalid_tool, invalid_request, invalid_owner] {
		for (entry, old) in [(&malformed, None), (&original, Some(&malformed))] {
			assert!(!supports(entry, old));
			let mut view = PendingView::default();
			let calls = call_count();
			assert!(apply(&mut view, &key, entry, old).is_err());
			assert_eq!(call_count(), calls);
			assert!(view.entries.is_empty());
			assert!(view.delta.is_empty());
		}
	}
}

#[test]
fn typed_wire_preserves_the_original_record_and_full_width_words() {
	let mut entry = original_entry();
	let key = id(&entry.record.request_id).unwrap();
	let wire = encode(&key, &entry, Some(&entry)).unwrap();
	assert_eq!(wire, INPUT[4..580]);
	entry.record.accepted_unix_ms = u128::MAX;
	entry.record.elapsed_ms = Some(u64::MAX);
	entry.stamp.mode = u32::MAX;
	entry.stamp.uid = u32::MAX;
	entry.stamp.modified = (i64::MIN, i64::MAX);
	entry.stamp.changed = (-1, -2);
	let wire = encode(&key, &entry, None).unwrap();
	assert_eq!(&wire[208..224], &[0xff; 16]);
	assert_eq!(&wire[224..232], &1u64.to_le_bytes());
	assert_eq!(&wire[232..240], &[0xff; 8]);
	assert_eq!(&wire[256..264], &(u32::MAX as u64).to_le_bytes());
	assert_eq!(&wire[264..272], &(u32::MAX as u64).to_le_bytes());
	assert_eq!(&wire[288..296], &i64::MIN.to_le_bytes());
	assert_eq!(&wire[296..304], &i64::MAX.to_le_bytes());
	assert_eq!(&wire[304..312], &(-1i64).to_le_bytes());
	assert_eq!(&wire[312..320], &(-2i64).to_le_bytes());
	assert_eq!(&wire[320..], &[0; 256]);
	assert_eq!(get(&invoke(&wire).unwrap(), 16), 2);
}

#[test]
fn linked_code_lives_in_an_executable_nonwritable_mapping() {
	let address = hepta_hia_pending_transition_v1 as *const () as usize;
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
}

#[test]
fn native_actions_preserve_zero_deltas_and_original_conflict_types() {
	let old = original_entry();
	let key = id(&old.record.request_id).unwrap();
	let mut changed = old.clone();
	changed.stamp.inode += 1;
	let mut view = PendingView::default();
	apply(&mut view, &key, &changed, Some(&old)).unwrap();
	assert_eq!(view.entries.len(), 1);
	assert_eq!(view.entries[&key].stamp.inode, changed.stamp.inode);
	assert_eq!(view.delta.len(), 2);
	assert!(view.delta.values().all(|value| *value == 0));
	changed.record.owner = "33".repeat(32);
	let error = apply(&mut view, &key, &changed, Some(&old)).unwrap_err();
	assert!(matches!(
		error.downcast_ref::<OriginalRecordConflict>(),
		Some(OriginalRecordConflict::Identity)
	));
	assert_eq!(view.entries.len(), 1);
	assert!(view.delta.values().all(|value| *value == 0));
	let mut terminal = old.clone();
	terminal.record.state = DurableState::Completed;
	terminal.record.elapsed_ms = Some(1);
	let mut conflicting = terminal.clone();
	conflicting.record.elapsed_ms = Some(2);
	let error = apply(&mut view, &key, &conflicting, Some(&terminal)).unwrap_err();
	assert!(matches!(
		error.downcast_ref::<OriginalRecordConflict>(),
		Some(OriginalRecordConflict::Terminal)
	));
}

#[test]
fn native_count_adapts_the_entire_signed_delta_domain() {
	assert_eq!(changed_count(1u64 << 63, i64::MIN).unwrap(), 0);
	assert_eq!(changed_count(u64::MAX, i64::MIN).unwrap(), i64::MAX as u64);
	assert_eq!(changed_count(0, i64::MAX).unwrap(), i64::MAX as u64);
	assert_eq!(changed_count(u64::MAX, 0).unwrap(), u64::MAX);
	for (prior, delta) in [(0, -1), (0, i64::MIN), (u64::MAX, 1)] {
		assert_eq!(
			changed_count(prior, delta).unwrap_err().to_string(),
			"archive index count overflow"
		);
	}
}
