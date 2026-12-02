// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Candidate witnesses must satisfy the exact represented equations, not just span feasibility.

use super::*;

fn encoded(values: &[f64]) -> (String, String) {
	let bytes: Vec<_> = values.iter().flat_map(|v| v.to_le_bytes()).collect();
	(
		bytes.iter().map(|b| format!("{b:02x}")).collect(),
		sha(&bytes),
	)
}

fn request(
	protected: &[&[f64]],
	edits: &[&[f64]],
	targets: &[&[f64]],
	before: &[f64],
	after: &[f64],
	radius: f64,
) -> CandidateParams {
	let columns = edits[0].len();
	let outputs = targets[0].len();
	let flat = |rows: &[&[f64]]| {
		rows.iter()
			.flat_map(|row| row.iter().copied())
			.collect::<Vec<_>>()
	};
	let (protected_f64_le_hex, expected_protected_sha256) = encoded(&flat(protected));
	let (edit_f64_le_hex, expected_edit_sha256) = encoded(&flat(edits));
	let (residual_f64_le_hex, expected_residual_sha256) = encoded(&flat(targets));
	let (before_f64_le_hex, expected_before_sha256) = encoded(before);
	let (after_f64_le_hex, expected_after_sha256) = encoded(after);
	CandidateParams {
		constraints: SpanParams {
			parent_sha256: "1".repeat(64),
			feature_generator_sha256: "2".repeat(64),
			columns,
			outputs,
			protected_rows: protected.len(),
			edit_rows: edits.len(),
			protected_f64_le_hex,
			expected_protected_sha256,
			edit_f64_le_hex,
			expected_edit_sha256,
			residual_f64_le_hex,
			expected_residual_sha256,
			maximum_update_l2_norm: radius,
		},
		before_f64_le_hex,
		expected_before_sha256,
		after_f64_le_hex,
		expected_after_sha256,
	}
}

#[test]
fn existential_survival_does_not_accept_a_protection_breaking_candidate() {
	// [1,-1] is feasible, but the proposed [1,0] breaks C D=0.
	let result = evaluate(request(
		&[&[1., 1.]],
		&[&[1., 0.]],
		&[&[1.]],
		&[0., 0.],
		&[1., 0.],
		2.,
	))
	.unwrap();
	assert_eq!(result["preflight"]["status"], "NOT_EXCLUDED");
	assert_eq!(result["status"], "REPRESENTED_PROTECTION_VIOLATION");
	assert_eq!(result["candidate_equations_and_radius_verified"], false);
	assert_eq!(result["target_violations"], 0);
}

#[test]
fn rounding_the_planned_edit_to_f32_can_break_the_target() {
	let increment = 3. * 2_f64.powi(-24);
	let represented = (1. + increment) as f32 as f64;
	assert_ne!(represented - 1., increment);
	let result = evaluate(request(
		&[],
		&[&[1.]],
		&[&[increment]],
		&[1.],
		&[represented],
		1.,
	))
	.unwrap();
	assert_eq!(result["preflight"]["status"], "NOT_EXCLUDED");
	assert_eq!(result["status"], "REPRESENTED_TARGET_VIOLATION");
}

#[test]
fn exact_f32_operands_are_not_subtracted_as_rounded_f64() {
	let large = 2_f64.powi(100);
	assert_eq!(large as f32 as f64, large);
	assert_eq!(1. - large, -large); // A floating delta would silently lose one.
	let result = evaluate(request(
		&[],
		&[&[1.]],
		&[&[-large]],
		&[large],
		&[1.],
		2_f64.powi(101),
	))
	.unwrap();
	assert_eq!(result["status"], "REPRESENTED_TARGET_VIOLATION");
	assert_eq!(result["target_violations"], 1);
	assert_eq!(result["within_radius"], true);
}

#[test]
fn subnormal_difference_defect_survives_exact_subtraction() {
	let tiny = f64::from_bits(1);
	assert_eq!(1. - tiny, 1.);
	let result = evaluate(request(&[], &[&[1.]], &[&[1.]], &[tiny], &[1.], 1.)).unwrap();
	assert_eq!(result["status"], "REPRESENTED_TARGET_VIOLATION");
	assert_eq!(result["first_target_violation"]["defect_integer"], "-1");
	assert_eq!(
		result["first_target_violation"]["defect_unit_exponent"],
		-1074
	);
	assert_eq!(result["within_radius"], true);
}

#[test]
fn overflow_of_a_floating_delta_cannot_bypass_the_radius() {
	let result = evaluate(request(
		&[],
		&[&[0.]],
		&[&[0.]],
		&[f64::MAX],
		&[-f64::MAX],
		f64::MAX,
	))
	.unwrap();
	assert_eq!(result["status"], "REPRESENTED_RADIUS_EXCEEDED");
	assert_eq!(result["target_violations"], 0);
	assert_eq!(result["within_radius"], false);
}

#[test]
fn multioutput_candidate_uses_coordinate_major_layout_and_a_joint_radius() {
	let params = request(
		&[],
		&[&[1., 2.]],
		&[&[7., 10.]],
		&[0.; 4],
		&[1., 2., 3., 4.],
		6.,
	);
	let result = evaluate(params.clone()).unwrap();
	assert_eq!(result["status"], "REPRESENTED_LINEAR_CONSTRAINTS_SATISFIED");
	assert_eq!(result["candidate_equations_and_radius_verified"], true);
	let mut outside = params;
	outside.constraints.maximum_update_l2_norm = 5.;
	assert_eq!(
		evaluate(outside).unwrap()["status"],
		"REPRESENTED_RADIUS_EXCEEDED"
	);
}

#[test]
fn candidate_operand_identity_and_finiteness_are_checked() {
	let mut params = request(&[], &[&[1.]], &[&[1.]], &[0.], &[1.], 1.);
	params.expected_before_sha256 = "0".repeat(64);
	assert!(evaluate(params)
		.unwrap_err()
		.to_string()
		.contains("identity differs"));
	assert!(evaluate(request(
		&[],
		&[&[1.]],
		&[&[1.]],
		&[0.],
		&[f64::INFINITY],
		1.
	))
	.is_err());
}
