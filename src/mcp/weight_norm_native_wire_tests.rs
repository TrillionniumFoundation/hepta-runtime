// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Source-only controls for the added wire; no provider or native invocation.

use super::*;

#[test]
fn radius_four_has_exact_integer_cap_two_to_302() {
	let mut expected = [0_u8; 72];
	expected[37] = 64;
	assert_eq!(cap_bytes(4.0).unwrap(), expected);
}

#[test]
fn radius_extremes_preserve_the_original_f64_predicate() {
	assert_eq!(cap_bytes(0.0).unwrap(), [0; 72]);
	assert_eq!(cap_bytes(-0.0).unwrap(), [0; 72]);
	assert_eq!(cap_bytes(f64::from_bits(1)).unwrap(), [0; 72]);
	assert_eq!(cap_bytes(f64::MAX).unwrap(), [255; 72]);
	assert!(cap_bytes(-1.0).is_err());
	assert!(cap_bytes(f64::NAN).is_err());
	assert!(cap_bytes(f64::INFINITY).is_err());
}

#[test]
fn smallest_subnormal_measurement_is_one_integer_unit() {
	let tiny = f32::from_bits(1);
	let plan = Plan::new(&[(0.0, tiny)], f64::from(tiny)).unwrap();
	assert_eq!(&plan.wire[..8], &[87, 70, 78, 49, 1, 0, 0, 0]);
	assert_eq!(plan.wire.len(), 88);
	assert_eq!(plan.expected_output[0], 1);
	assert!(plan.expected_output[1..72].iter().all(|b| *b == 0));
	assert_eq!(&plan.expected_output[72..], &[1, 0, 0, 0, 1, 0, 0, 0]);
	assert!(Plan::new(&[(0.0, tiny)], 0.0).is_err());
}

#[test]
fn signed_zero_is_bitwise_changed_but_has_zero_norm() {
	let plan = Plan::new(&[(0.0, -0.0)], 0.0).unwrap();
	assert!(plan.expected_output[..72].iter().all(|b| *b == 0));
	assert_eq!(&plan.expected_output[72..76], &[1, 0, 0, 0]);
	assert_ne!(&plan.wire[8..12], &plan.wire[12..16]);
}

#[test]
fn original_1024_edit_limit_is_not_widened() {
	assert!(Plan::new(&[(0.0, 0.0); 1024], 0.0).is_ok());
	assert!(Plan::new(&[(0.0, 0.0); 1025], 0.0).is_err());
	assert!(Plan::new(&[], 0.0).is_err());
	assert!(Plan::new(&[(f32::INFINITY, 0.0)], 1.0).is_err());
}

#[test]
fn native_fail_unknown_and_changed_captures_cannot_pass() {
	let plan = Plan::new(&[(0.0, 1.0)], 1.0).unwrap();
	assert!(plan.admit(1, &plan.wire, &plan.expected_output).is_ok());
	for code in [0, 2, u32::MAX] {
		assert!(plan.admit(code, &plan.wire, &plan.expected_output).is_err());
	}
	let mut wrong = plan.expected_output;
	wrong[0] ^= 1;
	assert!(plan.admit(1, &plan.wire, &wrong).is_err());
	let mut input = plan.wire.clone();
	input[8] ^= 1;
	assert!(plan.admit(1, &input, &plan.expected_output).is_err());
	assert!(plan
		.admit(1, &plan.wire, &plan.expected_output[..79])
		.is_err());
}

#[test]
fn represented_lora_parameter_norm_is_not_a_ba_statement() {
	// A:1->2, B:1->0.5 has parameter squared norm 1.25 although BA stays 1.
	assert!(Plan::new(&[(1.0, 2.0), (1.0, 0.5)], 1.0).is_err());
	assert!(Plan::new(&[(1.0, 2.0), (1.0, 0.5)], 2.0).is_ok());
}
