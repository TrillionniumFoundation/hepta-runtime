// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Lost-penalty regression witnesses and bounded square-root solve qualification.

use super::*;
use std::time::Duration;

fn collinear(scale: f64, lambda: f64) -> RidgePlanParams {
	RidgePlanParams {
		features: vec![vec![scale, scale]],
		targets: vec![vec![2.0 * scale]],
		sample_weights: vec![vec![1.0]],
		base_weights: vec![vec![0.0, 0.0]],
		lambda,
		max_update_l2_norm: None,
	}
}

fn weights(report: &Value) -> Vec<Vec<f64>> {
	serde_json::from_value(report["weights_f64"].clone()).unwrap()
}

#[test]
fn positive_ridge_survives_gram_rounding_without_changing_the_penalty() {
	for (scale, lambda) in [(1.0, 1e-16), (1e8, 1.0)] {
		let params = collinear(scale, lambda);
		let report = super::super::solve(&params).unwrap();
		let expected = 2.0 * scale * scale / (2.0 * scale * scale + lambda);
		for value in &weights(&report)[0] {
			assert!((value - expected).abs() < 1e-12);
		}
		assert_eq!(report["augmented_qr_fallback_outputs"], 1);
		assert_eq!(
			report["method"],
			"supervised_proximal_weighted_ridge_cholesky_with_augmented_qr_f64"
		);
		assert_eq!(
			report["diagnostics"][0]["regularizer_visible_in_formed_gram_diagonal"],
			false
		);
		assert_eq!(
			report["diagnostics"][0]["augmented_qr"]["penalty_changed"],
			false
		);
		assert_eq!(report["gradient_steps"], 0);
		assert_eq!(report["production_eligible"], false);
	}
}

#[test]
fn successful_cholesky_does_not_hide_a_lost_regularizer() {
	let epsilon = 4e-8;
	let mut params = collinear(1.0, 1e-20);
	params.features.push(vec![0.0, epsilon]);
	params.targets = vec![vec![5.0], vec![3.0 * epsilon]];
	params.sample_weights.push(vec![1.0]);
	let dims = super::super::validate(&params).unwrap();
	let end = Instant::now() + Duration::from_secs(5);
	let (matrix, rhs, visible) = super::super::normal_equations(&params, dims, 0, end).unwrap();
	assert!(!visible);
	assert!(super::super::cholesky_solve(&matrix, &rhs, 2, end).is_ok());
	let report = super::super::solve(&params).unwrap();
	let square = epsilon * epsilon;
	let denominator = square + 2.0 * params.lambda + params.lambda * square + params.lambda.powi(2);
	let expected = [
		(2.0 * square + 5.0 * params.lambda) / denominator,
		(3.0 * square + 5.0 * params.lambda + 3.0 * params.lambda * square) / denominator,
	];
	for (found, expected) in weights(&report)[0].iter().zip(expected) {
		assert!((found - expected).abs() < 1e-10, "{found} != {expected}");
	}
	assert_eq!(report["augmented_qr_fallback_outputs"], 1);
}

#[test]
fn centered_qr_preserves_the_proximal_nullspace_anchor() {
	let mut params = collinear(1e8, 1.0);
	params.targets = vec![vec![6e8]];
	params.base_weights = vec![vec![1.0, -1.0]];
	let report = super::super::solve(&params).unwrap();
	let found = weights(&report);
	assert!((found[0][0] - 4.0).abs() < 1e-12);
	assert!((found[0][1] - 2.0).abs() < 1e-12);
	let lowered: Vec<Vec<f32>> = serde_json::from_value(report["weights_f32"].clone()).unwrap();
	let edits: Vec<super::super::ExactElementEdit> =
		serde_json::from_value(report["f32_element_edits"].clone()).unwrap();
	assert_eq!(edits.len(), 2);
	for edit in edits {
		let index = edit.index as usize;
		assert_eq!(
			edit.expected_hex,
			super::super::element(params.base_weights[0][index] as f32)
		);
		assert_eq!(
			edit.replacement_hex,
			super::super::element(lowered[0][index])
		);
	}
}

#[test]
fn zero_weight_rows_are_not_used_and_each_output_keeps_its_own_weights() {
	let mut params = collinear(1.0, 1e-16);
	params.features.push(vec![1e200, -1e200]);
	params.targets = vec![vec![2.0, 4.0], vec![1e200, -1e200]];
	params.sample_weights = vec![vec![1.0, 2.0], vec![0.0, 0.0]];
	params.base_weights.push(vec![0.0, 0.0]);
	let report = super::super::solve(&params).unwrap();
	let found = weights(&report);
	assert!((found[0][0] - 1.0).abs() < 1e-12);
	assert!((found[1][0] - 2.0).abs() < 1e-12);
	assert_eq!(report["augmented_qr_fallback_outputs"], 2);
}

#[test]
fn unresolved_rank_and_exhausted_work_fail_before_returning_a_candidate() {
	let params = collinear(1.0, 1e-320);
	assert!(super::super::solve(&params)
		.unwrap_err()
		.to_string()
		.contains("positive definiteness"));
	let params = collinear(1.0, 1e-16);
	let dims = super::super::validate(&params).unwrap();
	let mut charged = MAX_WORK;
	let error = solve(
		&params,
		dims,
		0,
		Instant::now() + Duration::from_secs(5),
		&mut charged,
	)
	.err()
	.unwrap();
	assert!(error.to_string().contains("shared ridge arithmetic budget"));
	assert_eq!(charged, MAX_WORK);
}

#[test]
fn expired_deadline_does_not_charge_fallback_work() {
	let params = collinear(1.0, 1e-16);
	let dims = super::super::validate(&params).unwrap();
	let mut charged = dims.work;
	assert!(solve(&params, dims, 0, Instant::now(), &mut charged).is_err());
	assert_eq!(charged, dims.work);
}

#[test]
fn explicit_trust_region_never_uses_an_unconstrained_fallback() {
	let mut params = collinear(1.0, 1e-16);
	params.max_update_l2_norm = Some(0.1);
	assert!(super::super::solve(&params)
		.unwrap_err()
		.to_string()
		.contains("positive definiteness"));
	params.lambda = 1.0;
	let report = super::super::solve(&params).unwrap();
	assert_eq!(
		report["method"],
		"supervised_proximal_weighted_ridge_joint_l2_trust_region_f64"
	);
	assert_eq!(report["f32_update_budget"]["within_budget"], true);
}

#[test]
fn well_resolved_and_exact_anchor_problems_keep_the_original_fast_path() {
	let report = super::super::solve(&collinear(1.0, 1.0)).unwrap();
	assert_eq!(report["augmented_qr_fallback_outputs"], 0);
	assert_eq!(
		report["method"],
		"supervised_proximal_weighted_ridge_cholesky_f64"
	);
	assert_eq!(
		report["diagnostics"][0]["solver"],
		"normal_equation_cholesky_f64"
	);
	let mut params = collinear(1.0, 1e-16);
	params.base_weights = vec![vec![1.0, 1.0]];
	let report = super::super::solve(&params).unwrap();
	assert_eq!(report["augmented_qr_fallback_outputs"], 0);
	assert_eq!(report["f32_edit_count"], 0);
}
