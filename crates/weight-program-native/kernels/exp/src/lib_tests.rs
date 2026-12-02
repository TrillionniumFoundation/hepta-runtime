// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Boundary controls for the exact floor and bounded primitive, not model tests.

use super::{evaluate_clipped, evaluate_logit, exact_grid_index, parse_frame};

#[test]
fn floor_handles_signed_zero_and_extreme_right_shifts() {
	assert_eq!(exact_grid_index(0.0).unwrap(), 0);
	assert_eq!(exact_grid_index(-0.0).unwrap(), 0);
	assert_eq!(exact_grid_index(f64::from_bits(1)).unwrap(), 0);
	assert_eq!(exact_grid_index(-f64::from_bits(1)).unwrap(), -1);
	assert_eq!(exact_grid_index(1.0).unwrap(), 23);
	assert_eq!(exact_grid_index(-1.0).unwrap(), -24);
	assert_eq!(exact_grid_index(700.0).unwrap(), 16158);
	assert_eq!(exact_grid_index(-700.0).unwrap(), -16159);
}

#[test]
fn bounded_exp_and_outer_sigmoid_have_distinct_input_contracts() {
	assert!(evaluate_clipped(701.0).is_err());
	assert!(evaluate_clipped(f64::NAN).is_err());
	assert!(evaluate_logit(f64::INFINITY).is_err());
	let positive = evaluate_logit(f64::MAX).unwrap();
	assert_eq!(positive.clipped_exp_argument, (-700.0_f64).to_bits());
	assert_eq!(
		evaluate_clipped(0.0).unwrap().value.to_bits(),
		1.0_f64.to_bits()
	);
}

#[test]
fn frame_requires_exact_finite_extent() {
	let mut bytes = b"HXPCMP1\0".to_vec();
	bytes.extend(1_u32.to_le_bytes());
	bytes.extend(0.0_f64.to_le_bytes());
	assert_eq!(parse_frame(&bytes).unwrap(), vec![0.0]);
	bytes.push(0);
	assert!(parse_frame(&bytes).is_err());
	bytes.truncate(12);
	bytes.extend(f64::NAN.to_le_bytes());
	assert!(parse_frame(&bytes).is_err());
}
