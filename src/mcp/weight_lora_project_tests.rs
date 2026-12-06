// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Independent small-matrix, serialization and rejection controls for proposals.

use super::*;

#[test]
fn removes_exact_coordinate_and_preserves_orthogonal_words() {
	let a = vec![vec![1.0, 2.0, -3.0], vec![-4.0, 5.0, 6.0]];
	let p = vec![vec![1.0], vec![0.0], vec![0.0]];
	let result = project(&a, &p).unwrap();
	assert_eq!(
		result.projected_a_f32,
		vec![vec![0.0, 2.0, -3.0], vec![0.0, 5.0, 6.0]]
	);
	assert_eq!(result.edits.len(), 2);
	assert_eq!(result.edits[0].index, 0);
	assert_eq!(result.edits[1].index, 3);
	assert_eq!(result.edits[0].expected_bits, 1.0_f32.to_bits());
	assert_eq!(result.protected_component_norm_after_f32_f64, 0.0);
	assert!(result.fits_existing_single_patch_coordinate_count());
	assert_eq!(a[0][0], 1.0);
}

#[test]
fn rotated_basis_matches_hand_solution_after_f32_rounding() {
	let a = vec![vec![1.0, 2.0], vec![-2.0, 1.0]];
	let p = vec![vec![0.6], vec![0.8]];
	let result = project(&a, &p).unwrap();
	let expected = [[-0.32_f32, 0.24_f32], [-1.76_f32, 1.32_f32]];
	for (actual, expected) in result
		.projected_a_f32
		.iter()
		.flatten()
		.zip(expected.iter().flatten())
	{
		assert_eq!(actual.to_bits(), expected.to_bits());
	}
	assert!(result.protected_component_norm_after_f32_f64 < 1e-7);
	assert!(result.protected_component_norm_after_f32_f64 > 0.0);
	assert!(result.protected_component_norm_before_f64 > 2.0);
	assert!(result.a_frobenius_norm_after_f64 <= result.a_frobenius_norm_before_f64);
}

#[test]
fn non_axis_orthogonal_factor_is_an_exact_noop() {
	let a = vec![vec![4.0, -3.0]];
	let p = vec![vec![0.6], vec![0.8]];
	let result = project(&a, &p).unwrap();
	assert_eq!(result.projected_a_f32, a);
	assert!(result.edits.is_empty());
	assert_eq!(result.a_update_l2_norm_f64, 0.0);
}

#[test]
fn empty_subspace_preserves_negative_zero_and_all_bits() {
	let a = vec![vec![-0.0, f32::from_bits(1), -1.25]];
	let p = vec![vec![], vec![], vec![]];
	let result = project(&a, &p).unwrap();
	assert_eq!(
		result.projected_a_f32[0]
			.iter()
			.map(|x| x.to_bits())
			.collect::<Vec<_>>(),
		a[0].iter().map(|x| x.to_bits()).collect::<Vec<_>>()
	);
	assert!(result.edits.is_empty());
	assert!(!result.fits_existing_single_patch_coordinate_count());
	assert_eq!(result.matrix_multiply_accumulate_pairs, 0);
}

#[test]
fn full_input_basis_removes_factor_without_changing_shape() {
	let a = vec![vec![0.5, -2.0], vec![7.0, 3.0]];
	let p = vec![vec![0.0, 1.0], vec![1.0, 0.0]];
	let result = project(&a, &p).unwrap();
	assert_eq!(result.projected_a_f32, vec![vec![0.0, 0.0], vec![0.0, 0.0]]);
	assert_eq!(
		(result.rank, result.input_dimension, result.protected_rank),
		(2, 2, 2)
	);
}

#[test]
fn basis_sign_and_column_permutation_leave_projection_unchanged() {
	let a = vec![vec![1.25, -2.5, 3.75]];
	let p = vec![vec![1.0, 0.0], vec![0.0, 1.0], vec![0.0, 0.0]];
	let changed = vec![vec![0.0, -1.0], vec![1.0, 0.0], vec![0.0, 0.0]];
	assert_eq!(
		project(&a, &p).unwrap().projected_a_f32,
		project(&a, &changed).unwrap().projected_a_f32
	);
}

#[test]
fn rejects_nonorthogonal_and_duplicate_basis_columns() {
	let a = vec![vec![1.0, 2.0]];
	for p in [
		vec![vec![2.0], vec![0.0]],
		vec![vec![1.0, 1.0], vec![0.0, 0.0]],
		vec![vec![0.0], vec![0.0]],
	] {
		assert_eq!(
			project(&a, &p).unwrap_err(),
			ProjectionError::NonOrthonormal
		);
	}
}

#[test]
fn rejects_ragged_missing_and_transposed_inputs() {
	assert_eq!(
		project(&[vec![1.0, 2.0], vec![3.0]], &[vec![1.0], vec![0.0]]).unwrap_err(),
		ProjectionError::Shape
	);
	assert_eq!(
		project(&[vec![1.0, 2.0]], &[vec![1.0, 0.0]]).unwrap_err(),
		ProjectionError::Shape
	);
	assert_eq!(
		project(&[vec![1.0, 2.0]], &[vec![1.0], vec![]]).unwrap_err(),
		ProjectionError::Shape
	);
	assert_eq!(project(&[], &[]).unwrap_err(), ProjectionError::Dimensions);
}

#[test]
fn rejects_nonfinite_and_f32_overflow_instead_of_clipping() {
	assert_eq!(
		project(&[vec![f32::NAN]], &[vec![1.0]]).unwrap_err(),
		ProjectionError::NonFinite
	);
	assert_eq!(
		project(&[vec![1.0]], &[vec![f64::INFINITY]]).unwrap_err(),
		ProjectionError::NonFinite
	);
	assert_eq!(
		project(&[vec![f32::MAX, f32::MAX]], &[vec![0.8], vec![-0.6]]).unwrap_err(),
		ProjectionError::F32Overflow
	);
}

#[test]
fn validates_dimension_work_and_deadline_before_proposal() {
	assert_eq!(
		project(&[vec![0.0; MAX_INPUTS + 1]], &[]).unwrap_err(),
		ProjectionError::Dimensions
	);
	let a = vec![vec![0.0; MAX_INPUTS]; 16];
	let p = vec![vec![0.0; MAX_PROTECTED_RANK]; MAX_INPUTS];
	assert_eq!(project(&a, &p).unwrap_err(), ProjectionError::WorkBudget);
	let now = Instant::now();
	assert_eq!(
		project_until(&[vec![1.0]], &[vec![1.0]], now, now).unwrap_err(),
		ProjectionError::Deadline
	);
}

#[test]
fn real_price_factor_shape_reports_1536_changes_without_claiming_single_patch() {
	let a = vec![vec![1.0; 768]; 2];
	let normalization = 1.0 / 768.0_f64.sqrt();
	let p = vec![vec![normalization]; 768];
	let result = project(&a, &p).unwrap();
	assert_eq!(result.edits.len(), 1536);
	assert!(!result.fits_existing_single_patch_coordinate_count());
	assert_eq!(result.projected_a_f32.len(), 2);
	assert_eq!(result.projected_a_f32[0].len(), 768);
	assert_eq!(result.edits.last().unwrap().index, 1535);
}

#[test]
fn edits_reverse_every_f32_word_exactly() {
	let a = vec![vec![1.0, 2.0], vec![-2.0, 1.0]];
	let result = project(&a, &[vec![0.6], vec![0.8]]).unwrap();
	let mut words: Vec<_> = result
		.projected_a_f32
		.iter()
		.flatten()
		.map(|x| x.to_bits())
		.collect();
	for edit in &result.edits {
		assert_eq!(words[edit.index], edit.replacement_bits);
		words[edit.index] = edit.expected_bits;
	}
	assert_eq!(
		words,
		a.iter().flatten().map(|x| x.to_bits()).collect::<Vec<_>>()
	);
}
