// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Independent analytic cases for the bounded local trust-region solver.

use super::ball;

#[test]
fn active_ball_matches_closed_form() {
	let (alpha, result) = ball(&[1.0, 0.0, 0.0, 1.0], &[-2.0, -2.0], 1.0).unwrap();
	for value in alpha {
		assert!((value - 0.5_f64.sqrt()).abs() < 1e-12);
	}
	assert!(result["radius_multiplier"].as_f64().unwrap() > 0.0);
}
#[test]
fn interior_solution_and_non_spd_refusal() {
	let (alpha, result) = ball(&[2.0, 0.0, 0.0, 4.0], &[-1.0, 1.0], 2.0).unwrap();
	assert!((alpha[0] - 0.5).abs() < 1e-12 && (alpha[1] + 0.25).abs() < 1e-12);
	assert_eq!(result["radius_multiplier"].as_f64().unwrap(), 0.0);
	assert!(ball(&[1.0, 0.0, 0.0, -1.0], &[1.0, 1.0], 1.0).is_err());
}

#[test]
fn library_svd_recovers_a_known_full_size_diagonal_spectrum() {
	let mut values = vec![0.0; 96 * 256];
	for i in 0..96 {
		values[i * 256 + i] = (96 - i) as f64;
	}
	let gradient = hepta_shared_cosine_metric::metric::Matrix::new(96, 256, values).unwrap();
	let (basis, result) = super::directions(&gradient).unwrap();
	assert_eq!(basis.len(), 16);
	assert!(result["reconstruction_relative_l2"].as_f64().unwrap() < 1e-12);
	for (r, q) in basis.iter().enumerate() {
		let contraction: f64 = q
			.values
			.iter()
			.zip(&gradient.values)
			.map(|(a, b)| a * b)
			.sum();
		assert!((contraction - (96 - r) as f64).abs() < 1e-10);
	}
}
