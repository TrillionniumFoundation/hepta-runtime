// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Original HAR1 byte/error parity, borrowed lifetimes and native refusal controls.
use super::super::{cold, id, valid_tool, Id, Record};
use super::*;

#[allow(dead_code)]
#[path = "request_archive_codec_reference_v1.rs"]
mod reference;

fn entry(state: DurableState, time: u128, elapsed: Option<u64>) -> Entry {
	Entry {
		record: Record {
			request_id: "f".repeat(64),
			owner: "a".repeat(64),
			tool_name: "_".repeat(64),
			state,
			accepted_unix_ms: time,
			elapsed_ms: elapsed,
		},
		stamp: FileStamp {
			device: u64::MAX,
			inode: u64::MAX - 1,
			mode: u32::MAX,
			uid: u32::MAX - 1,
			links: u64::MAX - 2,
			length: u64::MAX - 3,
			modified: (i64::MIN, -1),
			changed: (i64::MAX, 999_999_999),
		},
	}
}

fn same_error(actual: anyhow::Error, expected: anyhow::Error) {
	assert_eq!(actual.to_string(), expected.to_string());
	assert_eq!(format!("{actual:#}"), format!("{expected:#}"));
	let utf8 = |error: &anyhow::Error| {
		error
			.downcast_ref::<std::str::Utf8Error>()
			.map(|error| (error.valid_up_to(), error.error_len()))
	};
	assert_eq!(utf8(&actual), utf8(&expected));
}

fn same_view(raw: &[u8]) {
	let before = CALLS.get();
	let actual = super::super::view(raw);
	assert_eq!(CALLS.get(), before + 1);
	match (actual, reference::view(raw)) {
		(Ok(actual), Ok(expected)) => {
			assert_eq!(actual.identity, expected.identity);
			assert_eq!(actual.owner, expected.owner);
			assert_eq!(actual.accepted, expected.accepted);
			assert_eq!(actual.elapsed, expected.elapsed);
			assert!(actual.state == expected.state);
			assert!(actual.stamp == expected.stamp);
			assert_eq!(actual.tool, expected.tool);
			assert_eq!(actual.tool.as_ptr(), raw[FIXED..].as_ptr());
		}
		(Err(actual), Err(expected)) => same_error(actual, expected),
		(Ok(_), Err(error)) => panic!("native accepted a refused original row: {error:#}"),
		(Err(error), Ok(_)) => panic!("native refused a valid original row: {error:#}"),
	}
}

fn same_encode(value: &Entry) -> Option<Vec<u8>> {
	let before = CALLS.get();
	let actual = super::super::encode(value);
	assert_eq!(CALLS.get(), before + 1);
	match (actual, reference::encode(value)) {
		(Ok(actual), Ok(expected)) => {
			assert_eq!(actual, expected);
			Some(actual)
		}
		(Err(actual), Err(expected)) => {
			same_error(actual, expected);
			None
		}
		(Ok(_), Err(error)) => panic!("native encoded a refused original row: {error:#}"),
		(Err(error), Ok(_)) => panic!("native refused original encoding: {error:#}"),
	}
}

fn same_decode(raw: &[u8]) {
	let before = CALLS.get();
	let actual = super::super::decode(raw);
	assert_eq!(CALLS.get() - before, usize::from(raw.starts_with(b"HAR1")));
	match (actual, reference::decode(raw)) {
		(Ok(actual), Ok(expected)) => {
			assert!(actual.record == expected.record);
			assert!(actual.stamp == expected.stamp);
		}
		(Err(actual), Err(expected)) => same_error(actual, expected),
		(Ok(_), Err(error)) => panic!("native decoded a refused original row: {error:#}"),
		(Err(error), Ok(_)) => panic!("native refused original decoding: {error:#}"),
	}
}

#[test]
fn native_har1_preserves_full_width_fields_and_exact_original_bytes() {
	assert!(admitted());
	for state in [
		DurableState::Unknown,
		DurableState::Completed,
		DurableState::Failed,
	] {
		for time in [
			0,
			1,
			u128::from(u64::MAX),
			u128::from(u64::MAX) + 1,
			u128::MAX >> 1,
			1 << 127,
			u128::MAX,
		] {
			for elapsed in [None, Some(0), Some(1), Some(u64::MAX)] {
				for tool in ["a".to_owned(), "_".repeat(64)] {
					let mut value = entry(state, time, elapsed);
					value.record.tool_name = tool;
					let raw = same_encode(&value).unwrap();
					same_view(&raw);
					same_decode(&raw);
					let restored = super::super::decode(&raw).unwrap();
					assert!(restored.record == value.record && restored.stamp == value.stamp);
				}
			}
		}
	}
	for index in 0..64u64 {
		let mut value = entry(
			DurableState::Completed,
			u128::from(index) << 64,
			Some(index),
		);
		value.record.request_id = format!("{index:064x}");
		value.record.owner = format!("{:064x}", u128::MAX - u128::from(index));
		value.stamp.device = index.wrapping_mul(0x9e37_79b9_7f4a_7c15);
		value.stamp.inode = !value.stamp.device;
		value.stamp.mode = index as u32;
		value.stamp.uid = !(index as u32);
		value.stamp.links = value.stamp.device.rotate_left(11);
		value.stamp.length = !value.stamp.links;
		value.stamp.modified = (value.stamp.device as i64, value.stamp.inode as i64);
		value.stamp.changed = (value.stamp.links as i64, value.stamp.length as i64);
		let raw = same_encode(&value).unwrap();
		same_view(&raw);
		same_decode(&raw);
	}
	assert_eq!(DIAGNOSTICS.get(), 0);
}

#[test]
fn native_har1_keeps_original_encode_rejection_order_and_complete_lengths() {
	let base = entry(DurableState::Completed, u128::MAX, Some(u64::MAX));
	for length in [0, 1, 63, 64, 65, 4096, 1_048_576] {
		for which in 0..3 {
			let mut value = base.clone();
			match which {
				0 => value.record.request_id = "a".repeat(length),
				1 => value.record.owner = "b".repeat(length),
				_ => value.record.tool_name = "_".repeat(length),
			}
			same_encode(&value);
		}
	}
	for text in ["G".repeat(64), "é".repeat(32), "a".repeat(63) + "\0"] {
		let mut value = base.clone();
		value.record.request_id = text.clone();
		same_encode(&value);
		value = base.clone();
		value.record.owner = text;
		same_encode(&value);
	}
	for tool in ["0", "A", "é", "a b", "\0", "a-"] {
		let mut value = base.clone();
		value.record.tool_name = tool.into();
		value.record.request_id = "G".repeat(64);
		value.record.owner.clear();
		same_encode(&value);
		assert_eq!(
			super::super::encode(&value).unwrap_err().to_string(),
			"invalid archive index tool"
		);
	}
	let mut value = base;
	value.record.request_id = "G".repeat(64);
	value.record.owner.clear();
	same_encode(&value);
	assert_eq!(
		super::super::encode(&value).unwrap_err().to_string(),
		"invalid identity"
	);
	value.record.request_id.clear();
	same_encode(&value);
	assert_eq!(
		super::super::encode(&value).unwrap_err().to_string(),
		"invalid archive index identity"
	);
	assert_eq!(DIAGNOSTICS.get(), 0);
}

#[test]
fn native_har1_matches_each_byte_value_at_every_original_wire_position() {
	let raw = reference::encode(&entry(DurableState::Completed, u128::MAX, None)).unwrap();
	let mut changed = raw.clone();
	for position in 0..raw.len() {
		for byte in 0..=u8::MAX {
			changed[position] = byte;
			same_view(&changed);
		}
		changed[position] = raw[position];
	}
}

#[test]
fn native_har1_matches_full_frame_extent_and_compact_dispatch() {
	let raw = reference::encode(&entry(DurableState::Failed, 1 << 127, None)).unwrap();
	for size in 0..raw.len() {
		same_view(&raw[..size]);
	}
	for extra in 1..=65 {
		let mut changed = raw.clone();
		changed.extend(std::iter::repeat_n(0, extra));
		same_view(&changed);
	}
	for size in [0, 65, 255] {
		let mut changed = raw.clone();
		changed[166] = size;
		same_view(&changed);
	}
	let value = entry(DurableState::Completed, u128::MAX, Some(u64::MAX));
	let legacy = serde_json::to_vec(&value).unwrap();
	same_decode(&legacy);
	same_decode(b"{broken json");
	same_decode(b"HAR0broken");
	assert!(super::super::view_if_compact(&legacy).unwrap().is_none());
	assert!(reference::view_if_compact(&legacy).unwrap().is_none());
	let mut changed = raw.clone();
	changed[84] = 255;
	let before = CALLS.get();
	assert!(super::super::view_if_compact(&changed).is_err());
	assert_eq!(CALLS.get(), before + 1);
	same_decode(&changed);
	assert!(super::super::view_if_compact(&raw).unwrap().is_some());
}

#[test]
fn native_har1_preserves_utf8_error_type_details_and_prior_refusals() {
	let raw = reference::encode(&entry(DurableState::Completed, 0, None)).unwrap();
	let cases: &[&[u8]] = &[
		b"\x80",
		b"\xc0\x80",
		b"\xc1\xbf",
		b"\xc2",
		b"\xc2\x00",
		b"\xc2\x80",
		b"\xdf\xbf",
		b"\xe0\x80\x80",
		b"\xe0\xa0",
		b"\xe0\xa0\x80",
		b"\xed\xa0\x80",
		b"\xed\x9f\xbf",
		b"\xef\xbf\xbf",
		b"\xf0\x80\x80\x80",
		b"\xf0\x90\x80",
		b"\xf0\x90\x80\x80",
		b"\xf4\x90\x80\x80",
		b"\xf4\x8f\xbf\xbf",
		b"\xf5\x80\x80\x80",
		b"0_\xe1\x80A",
		b"__\xf1\x80\x80A",
	];
	for prefix in [0, 1, 17, 59] {
		for case in cases {
			let mut changed = raw[..FIXED].to_vec();
			changed.extend(std::iter::repeat_n(b'_', prefix));
			changed.extend_from_slice(case);
			changed[166] = (changed.len() - FIXED) as u8;
			same_view(&changed);
			same_decode(&changed);
		}
	}
	let mut changed = raw;
	changed[FIXED] = b'0';
	changed[FIXED + 1] = 255;
	same_view(&changed);
	changed[93] = 255;
	same_view(&changed);
	assert_eq!(
		super::super::view(&changed).err().unwrap().to_string(),
		"invalid compact archive state"
	);
	changed[84] = 255;
	same_view(&changed);
	assert_eq!(
		super::super::view(&changed).err().unwrap().to_string(),
		"invalid compact archive elapsed"
	);
	changed[166] = 0;
	same_view(&changed);
	assert_eq!(
		super::super::view(&changed).err().unwrap().to_string(),
		"invalid compact archive row"
	);
	assert!(DIAGNOSTICS.get() > 0);
}

#[test]
fn native_har1_borrows_the_original_row_and_has_no_cross_call_state() {
	std::thread::scope(|scope| {
		for lane in 0..4u64 {
			scope.spawn(move || {
				for index in 0..100u64 {
					let value_number = lane * 100 + index;
					let mut value = entry(
						DurableState::Completed,
						u128::from(value_number) << 64,
						Some(value_number),
					);
					value.record.request_id = format!("{value_number:064x}");
					value.record.tool_name = "_".repeat((index % 64 + 1) as usize);
					let raw = same_encode(&value).unwrap();
					let observed = super::super::view(&raw).unwrap();
					assert_eq!(observed.tool.as_ptr(), raw[FIXED..].as_ptr());
					let owned = super::super::decode(&raw).unwrap();
					assert!(owned.record == value.record && owned.stamp == value.stamp);
					same_view(&raw);
				}
			});
		}
	});
}

#[test]
fn native_har1_rejects_native_failures_and_bad_replies_without_success_fallback() {
	let value = entry(DurableState::Completed, 1, None);
	let raw = reference::encode(&value).unwrap();
	for status in [u64::MAX, 1u64 << 32, u64::from(u32::MAX), 8] {
		RETURN_OVERRIDE.set(Some(status));
		assert!(super::super::view(&raw).is_err());
		RETURN_OVERRIDE.set(Some(status));
		assert!(super::super::encode(&value).is_err());
	}
	RETURN_OVERRIDE.set(Some(1));
	assert!(super::super::view(&raw).is_err());
	RETURN_OVERRIDE.set(Some(7));
	let error = super::super::view(&raw).err().unwrap();
	assert!(error.to_string().contains("native divergence"));
	CORRUPT_RESPONSE.set(true);
	assert!(super::super::view(&raw).is_err());
	CORRUPT_RESPONSE.set(true);
	assert!(super::super::encode(&value).is_err());
	for size in [0, 166, 232, u64::MAX] {
		WRITTEN_OVERRIDE.set(Some(size));
		assert!(super::super::encode(&value).is_err());
	}
	WRITTEN_OVERRIDE.set(Some(0));
	assert!(super::super::decode(&raw).is_err());
	let accepted = super::super::decode(&raw).unwrap();
	assert!(accepted.record == value.record && accepted.stamp == value.stamp);
}
