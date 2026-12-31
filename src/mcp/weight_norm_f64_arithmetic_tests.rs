// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Binary64 boundary tests for exact mixed-precision cohort update budgets.

use super::*;

#[test]
fn exact_radius_and_adjacent_binary64_radii_are_distinguished() {
	let pairs = [(0.0, 3.0), (0.0, 4.0)];
	let report = check_pairs(pairs, 5.0).unwrap();
	assert!(report.within_budget);
	assert_eq!(report.squared_update_unit_exponent, -2148);
	assert_eq!(
		report.squared_update_units_hex,
		Integer::shifted(25, 2148).unwrap().hex()
	);
	assert!(
		!check_pairs(pairs, 5.0_f64.next_down())
			.unwrap()
			.within_budget
	);
	assert!(check_pairs(pairs, 5.0_f64.next_up()).unwrap().within_budget);
}

#[test]
fn one_ulp_change_cannot_disappear_through_a_binary32_cast() {
	let delta = 2_f64.powi(-52);
	let pairs = [(1.0, 1.0_f64.next_up())];
	assert!(check_pairs(pairs, delta).unwrap().within_budget);
	assert!(!check_pairs(pairs, delta.next_down()).unwrap().within_budget);
	assert!(!check_pairs(pairs, 0.0).unwrap().within_budget);
}

#[test]
fn minimum_subnormal_and_underflowed_float_squares_remain_nonzero() {
	let tiny = f64::from_bits(1);
	let report = check_pairs([(0.0, tiny)], tiny).unwrap();
	assert_eq!(report.squared_update_units_hex, "1");
	assert!(report.within_budget);
	assert_eq!(tiny * tiny, 0.0);
	assert!(!check_pairs([(0.0, tiny)], 0.0).unwrap().within_budget);
	assert!(!check_pairs([(tiny, -tiny)], tiny).unwrap().within_budget);
	assert!(
		check_pairs([(tiny, -tiny)], f64::from_bits(2))
			.unwrap()
			.within_budget
	);
}

#[test]
fn small_contributions_at_both_extremes_survive_exact_accumulation() {
	let tiny = f64::from_bits(1);
	assert!(
		!check_pairs([(0.0, 1.0), (0.0, tiny)], 1.0)
			.unwrap()
			.within_budget
	);
	assert!(
		check_pairs([(0.0, 1.0), (0.0, tiny)], 1.0_f64.next_up())
			.unwrap()
			.within_budget
	);
	assert!(
		check_pairs([(0.0, f64::MAX)], f64::MAX)
			.unwrap()
			.within_budget
	);
	assert!(
		!check_pairs([(0.0, f64::MAX), (0.0, tiny)], f64::MAX)
			.unwrap()
			.within_budget
	);
	assert!(!check_pairs([(tiny, -1.0)], 1.0).unwrap().within_budget);
}

#[test]
fn all_1024_maximum_opposite_updates_fit_4224_bits_without_overflow() {
	let report = check_pairs(vec![(f64::MAX, -f64::MAX); 1024], f64::MAX).unwrap();
	assert_eq!(report.elements_checked, 1024);
	assert!(!report.within_budget);
	// 1024 * (2 * max)^2 has exactly 4208 bits in 2^-2148 units.
	assert_eq!(report.squared_update_units_hex.len(), 1052);
	assert_eq!(&report.squared_update_units_hex[..1], "f");
}

#[test]
fn maximum_count_distinguishes_an_exact_norm_from_the_adjacent_radius() {
	let pairs = vec![(0.0, 1.0); 1024];
	assert!(check_pairs(pairs.clone(), 32.0).unwrap().within_budget);
	assert!(
		!check_pairs(pairs, 32.0_f64.next_down())
			.unwrap()
			.within_budget
	);
}

#[test]
fn signed_zeros_and_equal_finite_extremes_have_zero_numeric_distance() {
	let report = check_pairs([(1.0, 1.0), (-0.0, 0.0), (f64::MAX, f64::MAX)], -0.0).unwrap();
	assert!(report.within_budget);
	assert_eq!(report.squared_update_units_hex, "0");
	assert_eq!(report.radius_f64_bits, "8000000000000000");
	assert!(check_pairs([], 0.0).unwrap().within_budget);
}

#[test]
fn mixed_precision_values_are_not_rounded_during_joint_accounting() {
	let f32_tiny = f64::from(f32::from_bits(1));
	let f16_tiny = 2_f64.powi(-24);
	let bf16_step = 2_f64.powi(-7);
	let pairs = [(0.0, f32_tiny), (0.0, f16_tiny), (1.0, 1.0 + bf16_step)];
	assert!(!check_pairs(pairs, bf16_step).unwrap().within_budget);
	assert!(check_pairs(pairs, 1.0).unwrap().within_budget);
}

#[test]
fn nonfinite_pairs_invalid_radii_and_excess_count_are_rejected() {
	for radius in [-1.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
		assert!(check_pairs([], radius).is_err());
	}
	for value in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
		assert!(check_pairs([(value, 0.0)], 1.0).is_err());
		assert!(check_pairs([(0.0, value)], 1.0).is_err());
	}
	assert!(check_pairs(vec![(0.0, 0.0); 1025], 1.0).is_err());
}
