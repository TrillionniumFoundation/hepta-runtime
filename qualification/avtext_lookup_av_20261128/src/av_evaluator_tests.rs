// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Synthetic score orientation and finite input controls, without encoder calls.

use super::*;

#[test]
fn score_rows_are_av_columns_are_fixed_text_candidates() {
	let mut embedding = vec![0.0_f32; (AV_ROWS + ROWS) * 256];
	embedding[0] = 1.0;
	embedding[256 + 1] = 1.0;
	embedding[AV_ROWS * 256] = 1.0;
	embedding[(AV_ROWS + 1) * 256 + 1] = -1.0;
	let scores = joint_scores(&embedding).unwrap();
	assert_eq!(scores.len(), AV_ROWS * ROWS);
	assert_eq!(scores[0], 12.0);
	assert_eq!(scores[1], 0.0);
	assert_eq!(scores[ROWS], 0.0);
	assert_eq!(scores[ROWS + 1], -12.0);
}

#[test]
fn score_contract_refuses_nonfinite_and_wrong_dimensions() {
	assert!(joint_scores(&[1.0_f32; 3])
		.unwrap_err()
		.contains("dimensions/finite"));
	let mut embedding = vec![0.0_f32; (AV_ROWS + ROWS) * 256];
	embedding[37] = f32::NAN;
	assert!(joint_scores(&embedding)
		.unwrap_err()
		.contains("dimensions/finite"));
}
