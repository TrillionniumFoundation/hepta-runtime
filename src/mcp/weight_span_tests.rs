// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Exact contradictions, attainable directions and strict-radius boundaries.

use super::*;

fn encoded(values: &[f64]) -> (String, String) {
	let bytes: Vec<_> = values.iter().flat_map(|v| v.to_le_bytes()).collect();
	(
		bytes.iter().map(|b| format!("{b:02x}")).collect(),
		sha(&bytes),
	)
}

fn request(n: usize, c: &[f64], k: &[f64], r: &[f64], radius: f64) -> SpanParams {
	let (protected_f64_le_hex, expected_protected_sha256) = encoded(c);
	let (edit_f64_le_hex, expected_edit_sha256) = encoded(k);
	let (residual_f64_le_hex, expected_residual_sha256) = encoded(r);
	SpanParams {
		parent_sha256: "1".repeat(64),
		feature_generator_sha256: "2".repeat(64),
		columns: n,
		outputs: 1,
		protected_rows: c.len() / n,
		edit_rows: k.len() / n,
		protected_f64_le_hex,
		expected_protected_sha256,
		edit_f64_le_hex,
		expected_edit_sha256,
		residual_f64_le_hex,
		expected_residual_sha256,
		maximum_update_l2_norm: radius,
	}
}

#[test]
fn full_rank_preservation_rejects_nonzero_target_without_a_projector() {
	let result = evaluate(request(2, &[1., 0., 0., 1.], &[0.25, -0.5], &[1.], 1e6)).unwrap();
	assert_eq!(result["status"], "EXACT_INCONSISTENT");
	assert_eq!(result["exact_protected_nullity"], 0);
	assert_eq!(result["candidate_produced"], false);
}

#[test]
fn rank_deficient_protection_rejects_an_in_span_target() {
	let result = evaluate(request(3, &[1., 2., 0.], &[2., 4., 0.], &[1.], 1e6)).unwrap();
	assert_eq!(result["status"], "EXACT_INCONSISTENT");
	assert_eq!(result["exact_protected_rank"], 1);
	assert_eq!(result["exact_protected_nullity"], 2);
}

#[test]
fn exact_tiny_direction_is_budget_rejected_instead_of_thresholded_away() {
	let tiny = 2_f64.powi(-50);
	let result = evaluate(request(2, &[1., 0.], &[1., tiny], &[1.], 1.)).unwrap();
	assert_eq!(result["status"], "LOWER_BOUND_EXCEEDS_RADIUS");
	assert_eq!(
		result["squared_frobenius_lower_bound"]["numerator"],
		(BigInt::from(1) << 100_usize).to_string()
	);
	assert_eq!(result["squared_frobenius_lower_bound"]["denominator"], "1");
	assert_eq!(result["exact_linear_system_consistent"], true);
}

#[test]
fn represented_radius_boundary_is_exact_and_survival_is_not_acceptance() {
	let exact = evaluate(request(2, &[1., 0.], &[0., 1.], &[0.5], 0.5)).unwrap();
	assert_eq!(exact["status"], "NOT_EXCLUDED");
	assert_eq!(exact["radius_feasibility_proved"], false);
	let below = evaluate(request(
		2,
		&[1., 0.],
		&[0., 1.],
		&[0.5],
		0.5_f64.next_down(),
	))
	.unwrap();
	assert_eq!(below["status"], "LOWER_BOUND_EXCEEDS_RADIUS");
}

#[test]
fn dependent_edit_rows_with_incompatible_outputs_are_detected() {
	let result = evaluate(request(2, &[], &[1., 1., 2., 2.], &[1., 3.], 100.)).unwrap();
	assert_eq!(result["status"], "EXACT_INCONSISTENT");
	assert_eq!(result["exact_protected_rank"], 0);
}

#[test]
fn subnormal_coefficients_are_not_lost_to_floating_rank() {
	let result = evaluate(request(1, &[f64::from_bits(1)], &[1.], &[1.], 1.)).unwrap();
	assert_eq!(result["status"], "EXACT_INCONSISTENT");
	assert_eq!(result["exact_protected_rank"], 1);
}

#[test]
fn byte_identity_nonfinite_and_dimension_changes_are_refused() {
	let mut p = request(1, &[], &[1.], &[1.], 1.);
	p.expected_edit_sha256 = "0".repeat(64);
	assert!(evaluate(p)
		.unwrap_err()
		.to_string()
		.contains("identity differs"));
	assert!(evaluate(request(1, &[], &[f64::INFINITY], &[1.], 1.)).is_err());
	let mut p = request(1, &[], &[1.], &[1.], 1.);
	p.columns = usize::MAX;
	assert!(evaluate(p).is_err());
}

#[test]
fn multioutput_bound_is_joint_frobenius_not_per_column() {
	let mut p = request(1, &[], &[1.], &[3., 4.], 5.);
	p.outputs = 2;
	assert_eq!(evaluate(p.clone()).unwrap()["status"], "NOT_EXCLUDED");
	p.maximum_update_l2_norm = 4.;
	assert_eq!(evaluate(p).unwrap()["status"], "LOWER_BOUND_EXCEEDS_RADIUS");
}

#[test]
fn nonmonotone_protection_pivots_keep_the_same_exact_constraints() {
	// D=(-1,1,-2/3) is an exact feasible witness for both orderings.
	// Scaling only j>=pivot would change the second protection row into
	// (1,0,-3), instead of the equivalent (2,0,-3), and falsely reject K.
	for c in [&[0., 2., 3., 1., 1., 0.][..], &[1., 1., 0., 0., 2., 3.][..]] {
		let result = evaluate(request(3, c, &[1., 2., 0.], &[1.], 10.)).unwrap();
		assert_eq!(result["status"], "NOT_EXCLUDED");
		assert_eq!(result["exact_protected_rank"], 2);
		assert_eq!(result["exact_coefficient_rank_of_processed_rows"], 3);
	}
}

#[test]
fn bareiss_scales_rows_with_a_zero_pivot_coefficient() {
	// The second pivot is 6 and the preceding pivot is 2. The last row
	// has coefficient zero, but must still scale from (0,0,5|1) to
	// (0,0,10|2) before the second exact division.
	let c = [2., 1., 0., 0., 3., 1.];
	let result = evaluate(request(3, &c, &[0., 0., 5.], &[1.], 0.2)).unwrap();
	assert_eq!(result["status"], "NOT_EXCLUDED");
	assert_eq!(result["exact_protected_rank"], 2);
	assert_eq!(result["squared_frobenius_lower_bound"]["numerator"], "1");
	assert_eq!(result["squared_frobenius_lower_bound"]["denominator"], "25");
	let result = evaluate(request(3, &c, &[0., 0., 5.], &[1.], 0.2_f64.next_down())).unwrap();
	assert_eq!(result["status"], "LOWER_BOUND_EXCEEDS_RADIUS");
}

#[test]
fn complete_256_coordinate_profile_keeps_the_last_coordinate_and_the_same_budgets() {
	let mut c = vec![0.; 256];
	c[0] = 1.;
	let mut k = vec![0.; 256];
	k[255] = 1.;
	let result = evaluate(request(256, &c, &k, &[0.5], 0.5)).unwrap();
	assert_eq!(result["status"], "NOT_EXCLUDED");
	assert_eq!(result["columns"], 256);
	assert_eq!(result["exact_protected_rank"], 1);
	assert!(evaluate(request(257, &[], &vec![0.; 257], &[0.], 1.)).is_err());
}
