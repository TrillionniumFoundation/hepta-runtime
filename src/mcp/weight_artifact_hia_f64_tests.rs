// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Explicit eight-byte frame and opt-in actual v2 image controls.

use super::*;

fn change(offset: u64, before: u64, after: u64) -> ByteChange {
	ByteChange {
		index: 76,
		file_offset: offset,
		expected_hex: super::super::hex(&before.to_le_bytes()),
		replacement_hex: super::super::hex(&after.to_le_bytes()),
	}
}

#[test]
fn v2_preserves_every_native_word_bit_and_rejects_cross_version_widths() {
	let edit = change(806, 0x8000_0000_0000_0000, 0x0100_0000_0000_0001);
	let raw = frame_profile(Profile::HcsnF64V2, std::slice::from_ref(&edit), 1526).unwrap();
	assert_eq!(&raw[..8], b"HCWPA002");
	assert_eq!(word(&raw, 64).unwrap(), 806);
	assert_eq!(word(&raw, 72).unwrap(), 8);
	assert_eq!(word(&raw, 80).unwrap(), 0x8000_0000_0000_0000);
	assert_eq!(word(&raw, 88).unwrap(), 0x0100_0000_0000_0001);
	assert!(frame(&[edit], 1526).is_err());
	for width in [0, 2, 4, 7, 9] {
		let mut bad = change(806, 0, 1);
		bad.expected_hex = "00".repeat(width);
		bad.replacement_hex = "00".repeat(width);
		assert!(frame_profile(Profile::HcsnF64V2, &[bad], 1526).is_err());
	}
}

#[test]
fn v2_receipt_binds_the_version_and_exact_changed_byte_cap() {
	let changes = vec![change(806, 0, 1)];
	let mut plan = frame_profile(Profile::HcsnF64V2, &changes, 1526).unwrap();
	put(&mut plan, 16, 806);
	put(&mut plan, 24, 8);
	let mut receipt = [0_u8; 64];
	receipt[..8].copy_from_slice(b"HCWPR002");
	for (offset, value) in [(8, 0), (16, 1), (24, u64::MAX), (32, 806), (40, 8), (48, 1)] {
		put(&mut receipt, offset, value);
	}
	assert_eq!(
		admit_receipt_profile(Profile::HcsnF64V2, 64, &plan, 8, &changes, &receipt).unwrap(),
		1
	);
	assert!(admit_receipt(64, &plan, 8, &changes, &receipt).is_err());
	receipt[..8].copy_from_slice(b"HCWPR001");
	assert!(admit_receipt_profile(Profile::HcsnF64V2, 64, &plan, 8, &changes, &receipt).is_err());
	receipt[..8].copy_from_slice(b"HCWPR002");
	put(&mut receipt, 16, 9);
	assert!(admit_receipt_profile(Profile::HcsnF64V2, 64, &plan, 8, &changes, &receipt).is_err());
	assert!(
		admit_receipt_profile(Profile::HcsnF64V2, 64, &plan, 8, &changes, &receipt[..63]).is_err()
	);
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[tokio::test]
#[ignore = "requires the frozen actual v2 HIA image manifest and exact hash"]
async fn actual_v2_native_spans_match_all_seven_f64_word_splits() {
	let selected = tokio::task::spawn_blocking(qualification_image)
		.await
		.unwrap()
		.unwrap();
	assert_eq!(selected.binding.profile().unwrap(), Profile::HcsnF64V2);
	for split in 1..8 {
		let temp = tempfile::tempdir().unwrap();
		let mut source = vec![0x3c_u8; 2 * MAX_WINDOW + 32];
		let offset = MAX_WINDOW - split;
		let before = 0x8000_0000_0000_0000_u64;
		let after = 0x0100_0000_0000_0001_u64;
		source[offset..offset + 8].copy_from_slice(&before.to_le_bytes());
		let edits = [change(offset as u64, before, after)];
		let input = temp.path().join("source");
		tokio::fs::write(&input, &source).await.unwrap();
		let mut reference_input = tokio::fs::File::open(&input).await.unwrap();
		let mut actual_input = tokio::fs::File::open(&input).await.unwrap();
		let mut reference_output = tokio::fs::File::create(temp.path().join("rust"))
			.await
			.unwrap();
		let mut actual_output = tokio::fs::File::create(temp.path().join("hia"))
			.await
			.unwrap();
		let reference = super::super::transform_changes(
			&mut reference_input,
			Some(&mut reference_output),
			&edits,
			source.len() as u64,
		)
		.await
		.unwrap();
		let actual = selected
			.transform(
				&mut actual_input,
				Some(&mut actual_output),
				&edits,
				source.len() as u64,
			)
			.await
			.unwrap();
		drop(reference_output);
		drop(actual_output);
		assert_eq!(actual, reference);
		assert_eq!(
			tokio::fs::read(temp.path().join("rust")).await.unwrap(),
			tokio::fs::read(temp.path().join("hia")).await.unwrap()
		);
		assert_eq!(tokio::fs::read(input).await.unwrap(), source);
	}
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
#[ignore = "requires the frozen actual v2 HIA image manifest and exact hash"]
fn actual_v2_late_high_byte_mismatch_preserves_the_whole_window() {
	let selected = qualification_image().unwrap();
	assert_eq!(selected.binding.profile().unwrap(), Profile::HcsnF64V2);
	let mut edits: Vec<_> = (0..1024)
		.map(|i| change(i * 8, 0, 0x3ff0_0000_0000_0000))
		.collect();
	edits[1023].expected_hex = "0000000000000001".into();
	let mut plan = frame_profile(Profile::HcsnF64V2, &edits, 8192).unwrap();
	put(&mut plan, 24, 8192);
	let mut state = vec![0_u8; 8192];
	assert!(selected.apply_window(&plan, &mut state, &edits).is_err());
	assert_eq!(state, vec![0; 8192]);
	plan[..8].copy_from_slice(b"HCWPA001");
	assert!(selected.apply_window(&plan, &mut state, &edits).is_err());
	assert_eq!(state, vec![0; 8192]);
}
