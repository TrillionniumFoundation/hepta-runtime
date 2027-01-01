// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Original Serde equivalence, immutable ABI admission and complete payload controls.

use super::*;

// This is the same transparent borrowing field used by the original owner.
#[derive(serde::Deserialize)]
#[serde(transparent)]
struct OriginalBorrowedText<'input>(#[serde(borrow)] Cow<'input, str>);

fn sample() -> Record {
	Record {
		request_id: "a".repeat(64),
		owner: "b".repeat(64),
		tool_name: "host_list".into(),
		state: DurableState::Completed,
		accepted_unix_ms: u128::MAX,
		elapsed_ms: Some(u64::MAX),
	}
}

fn assert_error(expected: &serde_json::Error, actual: &anyhow::Error, raw: &[u8]) {
	let actual = actual
		.downcast_ref::<serde_json::Error>()
		.unwrap_or_else(|| panic!("native error carrier changed for {raw:?}: {actual}"));
	assert_eq!(actual.to_string(), expected.to_string(), "raw={raw:?}");
	assert_eq!(actual.classify(), expected.classify(), "raw={raw:?}");
	assert_eq!(actual.line(), expected.line(), "raw={raw:?}");
	assert_eq!(actual.column(), expected.column(), "raw={raw:?}");
}

// The original frozen A58 corpus calls this in addition to all its unchanged
// frozen/owned/borrowed assertions. No sample or baseline expectation is removed.
pub(crate) fn assert_original_parity(raw: &[u8]) {
	let original = serde_json::from_slice::<Record>(raw);
	let native = from_slice_owned(raw);
	match (original, native) {
		(Ok(original), Ok(native)) => {
			assert!(native == original, "native owned Record changed: {raw:?}");
			assert_eq!(
				to_vec(&native).unwrap(),
				serde_json::to_vec(&original).unwrap()
			);
			let reference: RecordFields<OriginalBorrowedText<'_>> =
				serde_json::from_slice(raw).unwrap();
			let borrowed = from_slice(raw).unwrap();
			assert_eq!(borrowed.request_id, original.request_id);
			assert_eq!(borrowed.owner, original.owner);
			assert_eq!(borrowed.tool_name, original.tool_name);
			assert!(borrowed.state == original.state);
			assert_eq!(borrowed.accepted_unix_ms, original.accepted_unix_ms);
			assert_eq!(borrowed.elapsed_ms, original.elapsed_ms);
			for (field, reference_value, native_value) in [
				("request_id", &reference.request_id.0, &borrowed.request_id),
				("owner", &reference.owner.0, &borrowed.owner),
				("tool_name", &reference.tool_name.0, &borrowed.tool_name),
			] {
				assert_eq!(native_value, reference_value, "field={field}, raw={raw:?}");
				match (reference_value, native_value) {
					(Cow::Borrowed(expected), Cow::Borrowed(actual)) => {
						assert_eq!(
							actual.as_ptr(),
							expected.as_ptr(),
							"field={field}, raw={raw:?}"
						);
					}
					(Cow::Owned(_), Cow::Owned(_)) => {}
					_ => panic!("native borrowing differs: field={field}, raw={raw:?}"),
				}
			}
		}
		(Err(original), Err(native)) => {
			assert_error(&original, &native, raw);
			match from_slice(raw) {
				Ok(_) => panic!("native borrowed Record accepted a rejected input: {raw:?}"),
				Err(native) => assert_error(&original, &native, raw),
			}
		}
		(original, native) => panic!(
			"native Record acceptance changed: original={}, native={}, raw={raw:?}",
			original.is_ok(),
			native.is_ok()
		),
	}
}

#[test]
fn full_width_values_and_original_compact_bytes_use_native_calls() {
	assert!(admitted());
	let before = CALLS.with(std::cell::Cell::get);
	for accepted in [0, 1, u64::MAX as u128, 1u128 << 64, 1u128 << 127, u128::MAX] {
		for elapsed in [None, Some(0), Some(u64::MAX)] {
			for state in [
				DurableState::Unknown,
				DurableState::Completed,
				DurableState::Failed,
			] {
				let mut record = sample();
				record.accepted_unix_ms = accepted;
				record.elapsed_ms = elapsed;
				record.state = state;
				let original = serde_json::to_vec(&record).unwrap();
				assert_eq!(to_vec(&record).unwrap(), original);
				assert_original_parity(&original);
			}
		}
	}
	assert!(CALLS.with(std::cell::Cell::get) > before);
}

#[test]
fn rendering_preserves_every_control_escape_and_full_unicode() {
	let values = [
		String::new(),
		(0u8..32).map(char::from).collect(),
		"quote\" reverse\\ slash/ \u{7f} é e\u{301} \u{1d11e} \u{2028}\u{2029}".into(),
		"\0".repeat(MAX_RECORD_BYTES),
	];
	for value in values {
		let mut record = sample();
		record.request_id = value;
		record.owner.clear();
		record.tool_name.clear();
		assert_eq!(
			to_vec(&record).unwrap(),
			serde_json::to_vec(&record).unwrap()
		);
	}
	let mut record = sample();
	record.request_id = "x".repeat(MAX_RECORD_BYTES + 1);
	record.owner.clear();
	record.tool_name.clear();
	let before = CALLS.with(std::cell::Cell::get);
	assert_eq!(
		to_vec(&record).unwrap_err().to_string(),
		"request audit record size refused"
	);
	assert_eq!(CALLS.with(std::cell::Cell::get), before);
}

#[test]
fn plain_wire_strings_borrow_and_escaped_fields_own_independently() {
	let original = serde_json::to_vec(&sample()).unwrap();
	for mask in 0..8 {
		let mut text = String::from_utf8(original.clone()).unwrap();
		for (field, key) in ["request_id", "owner", "tool_name"].into_iter().enumerate() {
			if mask & (1 << field) != 0 {
				let start = text.find(&format!("\"{key}\":\"")).unwrap() + key.len() + 4;
				let byte = text.as_bytes()[start];
				text.replace_range(start..start + 1, &format!("\\u{byte:04x}"));
			}
		}
		let raw = text.as_bytes();
		let parsed = from_slice(raw).unwrap();
		for (field, value) in [&parsed.request_id, &parsed.owner, &parsed.tool_name]
			.into_iter()
			.enumerate()
		{
			if mask & (1 << field) == 0 {
				let Cow::Borrowed(value) = value else {
					panic!("native plain field allocated: mask={mask}, field={field}");
				};
				assert!(value.as_ptr() as usize >= raw.as_ptr() as usize);
				assert!(value.as_ptr() as usize + value.len() <= raw.as_ptr() as usize + raw.len());
			} else {
				assert!(matches!(value, Cow::Owned(_)));
			}
		}
		assert_original_parity(raw);
	}
}

#[test]
fn native_rejection_and_bad_reply_never_return_a_reference_success() {
	let raw = serde_json::to_vec(&sample()).unwrap();
	assert!(serde_json::from_slice::<Record>(&raw).is_ok());
	let before = DIAGNOSTICS.with(std::cell::Cell::get);
	RETURN_OVERRIDE.with(|value| value.set(Some(1)));
	let error = match from_slice(&raw) {
		Ok(_) => panic!("native refusal fell back to a successful Rust Record"),
		Err(error) => error,
	};
	assert!(error.to_string().contains("native divergence"));
	assert_eq!(DIAGNOSTICS.with(std::cell::Cell::get), before + 1);
	RETURN_OVERRIDE.with(|value| value.set(Some(u32::MAX)));
	assert!(from_slice(&raw).is_err());
	assert_eq!(DIAGNOSTICS.with(std::cell::Cell::get), before + 1);
	ABI_RETURN_OVERRIDE.with(|value| value.set(Some(1u64 << 32)));
	let error = match from_slice(&raw) {
		Ok(_) => panic!("nonzero native ABI status returned a Record"),
		Err(error) => error,
	};
	assert!(error.to_string().contains("nonzero ABI status"));
	assert_eq!(DIAGNOSTICS.with(std::cell::Cell::get), before + 1);
	CORRUPT_RESPONSE.with(|value| value.set(true));
	assert!(from_slice(&raw).is_err());
	assert_eq!(DIAGNOSTICS.with(std::cell::Cell::get), before + 1);
}

#[test]
fn private_abi_bounds_refuse_before_changing_output_or_workspace() {
	assert!(admitted());
	let raw = serde_json::to_vec(&sample()).unwrap();
	for (source, capacity, workspace_size, operation, expected) in [
		(
			raw.clone(),
			OUTPUT_BYTES - 1,
			WORKSPACE_BYTES,
			0,
			u32::MAX - 1,
		),
		(
			raw.clone(),
			OUTPUT_BYTES,
			WORKSPACE_BYTES - 1,
			0,
			u32::MAX - 1,
		),
		(raw.clone(), OUTPUT_BYTES, WORKSPACE_BYTES, 7, u32::MAX),
		(
			vec![b' '; MAX_RECORD_BYTES + 1],
			OUTPUT_BYTES,
			WORKSPACE_BYTES,
			0,
			2,
		),
		(
			vec![0; HEADER - 1],
			OUTPUT_BYTES,
			WORKSPACE_BYTES,
			u64::MAX,
			u32::MAX,
		),
	] {
		let original_source = source.clone();
		let mut output = vec![0xa5; capacity];
		let mut workspace = vec![0x5a; workspace_size];
		put(&mut workspace, 0, operation);
		let original_workspace = workspace.clone();
		let status = unsafe {
			hepta_hia_audit_record_json_v1(
				source.as_ptr(),
				source.len() as u64,
				output.as_mut_ptr(),
				output.len() as u64,
				workspace.as_mut_ptr(),
				workspace.len() as u64,
			)
		};
		assert_eq!(status, u64::from(expected));
		assert_eq!(source, original_source);
		assert_eq!(output, vec![0xa5; capacity]);
		assert_eq!(workspace, original_workspace);
	}
}

#[test]
fn independent_native_calls_preserve_concurrent_borrowed_lifetimes() {
	std::thread::scope(|scope| {
		for worker in 0..4 {
			scope.spawn(move || {
				for round in 0..16 {
					let mut record = sample();
					record.accepted_unix_ms = (u128::MAX - worker) - round;
					let raw = serde_json::to_vec(&record).unwrap();
					let borrowed = from_slice(&raw).unwrap();
					let owned = from_slice_owned(&raw).unwrap();
					assert!(owned == record);
					assert_eq!(borrowed.accepted_unix_ms, record.accepted_unix_ms);
					assert_eq!(borrowed.request_id, record.request_id);
					assert_eq!(to_vec(&owned).unwrap(), raw);
				}
			});
		}
	});
}

#[test]
fn empty_unicode_and_complete_input_preserve_original_borrowing() {
	for fields in [
		["", "", ""],
		["é e\u{301} \u{1d11e} \u{2028}\u{2029}", "所有者", "plain"],
		["quote\"slash\\", "\u{7f}", "line\nfeed"],
	] {
		let mut record = sample();
		record.request_id = fields[0].into();
		record.owner = fields[1].into();
		record.tool_name = fields[2].into();
		let raw = serde_json::to_vec(&record).unwrap();
		assert_original_parity(&raw);
		let mut complete = vec![b' '; MAX_RECORD_BYTES - raw.len()];
		complete.extend_from_slice(&raw);
		assert_eq!(complete.len(), MAX_RECORD_BYTES);
		assert_original_parity(&complete);
	}
}

#[test]
fn isolated_numeric_refusals_keep_original_complete_diagnostics() {
	let sample = sample();
	let raw = String::from_utf8(serde_json::to_vec(&sample).unwrap()).unwrap();
	for (field, original_value) in [
		("accepted_unix_ms", sample.accepted_unix_ms.to_string()),
		("elapsed_ms", sample.elapsed_ms.unwrap().to_string()),
	] {
		for invalid in ["-0", "0.0", "1e0"] {
			let before = format!("\"{field}\":{original_value}");
			assert_eq!(raw.matches(&before).count(), 1);
			let changed = raw.replace(&before, &format!("\"{field}\":{invalid}"));
			assert!(serde_json::from_slice::<Record>(changed.as_bytes()).is_err());
			assert_original_parity(changed.as_bytes());
		}
	}
}

#[test]
fn complete_input_and_payload_extents_preserve_every_byte() {
	for field in 0..3 {
		let mut record = sample();
		record.request_id.clear();
		record.owner.clear();
		record.tool_name.clear();
		let overhead = serde_json::to_vec(&record).unwrap().len();
		assert!(overhead < MAX_RECORD_BYTES);
		for size in [1023, 1024, 1025, MAX_RECORD_BYTES - overhead] {
			record.request_id.clear();
			record.owner.clear();
			record.tool_name.clear();
			let value = "x".repeat(size);
			match field {
				0 => record.request_id = value,
				1 => record.owner = value,
				_ => record.tool_name = value,
			}
			let raw = serde_json::to_vec(&record).unwrap();
			assert_eq!(raw.len(), overhead + size);
			assert_original_parity(&raw);
		}
	}
	let mut record = sample();
	record.request_id.clear();
	record.owner.clear();
	record.tool_name.clear();
	let overhead = serde_json::to_vec(&record).unwrap().len();
	record.request_id = "é".repeat((MAX_RECORD_BYTES - overhead) / 2);
	let mut raw = serde_json::to_vec(&record).unwrap();
	raw.resize(MAX_RECORD_BYTES, b' ');
	assert_original_parity(&raw);
}
