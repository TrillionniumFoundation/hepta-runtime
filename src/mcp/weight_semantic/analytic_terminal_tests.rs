// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Neutral-word identity and explicit selector/source arithmetic controls.

use super::*;

fn prediction() -> EncodedPrediction {
	let mut bank = vec![0.; 9];
	bank[7] = 0.25;
	EncodedPrediction {
		public_features: vec![],
		mass: vec![],
		bank,
		hidden: vec![0.; 48],
		out: vec![-0., -1., -2., 0.25],
	}
}

#[test]
fn analytic_terminal_neutral_is_original_words_not_recomputed_q() {
	let source = prediction();
	let result = scores(&source, &[0.; HEAD_WORDS], 0.).unwrap();
	let original = super::super::policy::scores(&source);
	assert!(result
		.scores
		.iter()
		.zip(original)
		.all(|(a, b)| a.to_bits() == b.to_bits()));
	assert_eq!(result.scores[1].to_bits(), (-0_f64).to_bits());
	assert_eq!(result.appended_q_head_calls, 0);
}

#[test]
fn analytic_terminal_reads_bank_seven_and_each_declared_q_bias() {
	let mut q = [0.; HEAD_WORDS];
	q[48] = 0.125;
	q[97] = -0.25;
	q[146] = 0.375;
	let result = scores(&prediction(), &q, 1.).unwrap();
	assert_eq!(result.scores, [0., 0.125, -0.25, 0.375, 0.5, -0.5]);
	assert_eq!(result.appended_q_head_calls, 1);
	let mut source = prediction();
	source.bank[7] = 0.5;
	assert_eq!(
		b49::chosen(
			&scores(&source, &[-1.; HEAD_WORDS], 1.).unwrap().scores,
			&[true; 6]
		),
		0
	);
}

#[test]
fn analytic_terminal_selector_is_discrete_and_nonfinite_active_q_is_refused() {
	for word in [-0., -1., 0.5, 2., f64::NAN, f64::INFINITY] {
		assert!(scores(&prediction(), &[0.; HEAD_WORDS], word).is_err());
	}
	let mut q = [0.; HEAD_WORDS];
	q[146] = f64::INFINITY;
	assert!(scores(&prediction(), &q, 1.).is_err());
}
