// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Independent structural invariants of a shared cosine factor.

use super::*;

fn identity(direction: Vec<f64>) -> Input {
	Input {
		weights: Matrix::new(2, 2, vec![1.0, 0.0, 0.0, 1.0]).unwrap(),
		keys: Matrix::new(1, 2, vec![1.0, 0.0]).unwrap(),
		text: Matrix::new(2, 2, vec![1.0, 0.0, 0.0, 1.0]).unwrap(),
		direction: Matrix::new(2, 2, direction).unwrap(),
		labels: vec![0],
	}
}

#[test]
fn known_orthogonal_scores_and_scale_invariance() {
	let input = identity(vec![1.0, 0.0, 0.0, 1.0]);
	let output = evaluate(&input).unwrap();
	assert_eq!(output.scores.values, vec![12.0, 0.0]);
	assert!((output.loss - (-12.0_f64).exp().ln_1p()).abs() < 1e-14);
	assert!(output.score_jvp.values.iter().all(|x| x.abs() < 1e-14));
	assert!(output.ggn_weights.values.iter().all(|x| x.abs() < 1e-14));
	let radial: f64 = input
		.weights
		.values
		.iter()
		.zip(output.gradient_weights.values)
		.map(|(a, b)| a * b)
		.sum();
	assert!(radial.abs() < 1e-14);
}

#[test]
fn right_orthogonal_gauge_has_zero_first_order_effect() {
	let output = evaluate(&identity(vec![0.0, 1.0, -1.0, 0.0])).unwrap();
	assert!(output.score_jvp.values.iter().all(|x| *x == 0.0));
	assert!(output.ggn_weights.values.iter().all(|x| *x == 0.0));
}

#[test]
fn tied_branch_derivative_matches_known_cross_angle() {
	let output = evaluate(&identity(vec![0.0, 1.0, 0.0, 0.0])).unwrap();
	assert_eq!(output.score_jvp.values, vec![0.0, 12.0]);
	// Both instances of the same head must contribute to the score derivative.
	let g01 = output.gradient_weights.values[1];
	let g10 = output.gradient_weights.values[2];
	assert!((g01 - g10).abs() < 1e-14);
	assert!(g01 > 0.0);
}

#[test]
fn degenerate_norm_and_invalid_targets_abstain() {
	let mut input = identity(vec![0.0; 4]);
	input.weights.values.fill(0.0);
	assert!(evaluate(&input).is_err());
	let mut input = identity(vec![0.0; 4]);
	input.labels[0] = 2;
	assert!(evaluate(&input).is_err());
}
