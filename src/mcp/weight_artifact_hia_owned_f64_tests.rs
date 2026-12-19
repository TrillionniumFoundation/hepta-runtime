// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Owned F64 span/capture controls; synthetic provider records, no native claim.

use super::*;

#[test]
fn the_complete_real_hcsn_readout_fits_the_unchanged_owned_snapshot_cap() {
	let changes: Vec<_> = (76..166)
		.map(|index| ByteChange {
			index,
			file_offset: 198 + 8 * index,
			expected_hex: "0000000000000000".into(),
			replacement_hex: "000000000000f03f".into(),
		})
		.collect();
	let (mut plan, start, extent) =
		affected_span_profile(Profile::HcsnF64V2, &changes, 1526).unwrap();
	assert_eq!((plan.len(), start, extent), (2944, 806, 720));
	assert_eq!(plan.len() + extent + 64, 3728);
	put(&mut plan, 16, start);
	put(&mut plan, 24, extent as u64);
	let before = vec![0_u8; extent];
	let after = expected_window_profile(Profile::HcsnF64V2, &before, start, &changes).unwrap();
	assert!(after
		.chunks_exact(8)
		.all(|bytes| bytes == 1.0_f64.to_le_bytes()));
	let mut receipt = vec![0_u8; 64];
	receipt[..8].copy_from_slice(b"HCWPR002");
	for (at, value) in [
		(8, 0),
		(16, 180),
		(24, u64::MAX),
		(32, start),
		(40, 720),
		(48, 90),
	] {
		put(&mut receipt, at, value);
	}
	let mut returned = ReturnedBytes {
		code: 64,
		buffers: vec![plan.clone(), after.clone(), receipt],
		evidence: json!({"synthetic_control":true}),
	};
	assert_eq!(
		validate_returned_profile(Profile::HcsnF64V2, &plan, &before, &changes, &returned).unwrap(),
		(after, 180)
	);
	returned.buffers[1][719] ^= 1;
	assert!(
		validate_returned_profile(Profile::HcsnF64V2, &plan, &before, &changes, &returned).is_err()
	);
	assert!(affected_span(&changes, 1526).is_err());
}

#[test]
fn expected_word_comparison_checks_the_eighth_byte() {
	let changes = [ByteChange {
		index: 76,
		file_offset: 806,
		expected_hex: "0000000000000001".into(),
		replacement_hex: "0000000000000000".into(),
	}];
	assert!(expected_window_profile(Profile::HcsnF64V2, &[0; 8], 806, &changes).is_err());
	let mut exact = [0_u8; 8];
	exact[7] = 1;
	assert_eq!(
		expected_window_profile(Profile::HcsnF64V2, &exact, 806, &changes).unwrap(),
		vec![0; 8]
	);
}
