// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Boundary controls for exact represented-F64 feasibility, not model quality.

use super::*;

#[test]
fn smallest_subnormal_is_not_zero_under_a_zero_radius() {
	let tiny = f64::from_bits(1);
	let rejected = check_pairs([(0.0, tiny)], 0.0).unwrap();
	assert!(!rejected.within_budget);
	assert_eq!(rejected.squared_update_units_hex, "1");
	assert_eq!(rejected.squared_update_unit_exponent, -2148);
	assert!(check_pairs([(0.0, tiny)], tiny).unwrap().within_budget);
}

#[test]
fn exact_subnormal_equality_and_one_unit_outside() {
	let tiny = f64::from_bits(1);
	assert!(
		check_pairs([(0.0, tiny); 4], f64::from_bits(2))
			.unwrap()
			.within_budget
	);
	assert!(
		!check_pairs([(0.0, tiny); 5], f64::from_bits(2))
			.unwrap()
			.within_budget
	);
}

#[test]
fn signed_zero_changes_bytes_but_has_exact_zero_norm() {
	assert_ne!((-0.0_f64).to_bits(), 0.0_f64.to_bits());
	let checked = check_pairs([(-0.0, 0.0), (0.0, -0.0)], 0.0).unwrap();
	assert!(checked.within_budget);
	assert_eq!(checked.squared_update_units_hex, "0");
}

#[test]
fn finite_maximum_radius_and_opposite_signs_do_not_overflow() {
	assert!(
		check_pairs([(0.0, f64::MAX)], f64::MAX)
			.unwrap()
			.within_budget
	);
	assert!(
		!check_pairs([(-f64::MAX, f64::MAX)], f64::MAX)
			.unwrap()
			.within_budget
	);
	let sum = check_pairs([(-f64::MAX, f64::MAX); 1024], f64::MAX).unwrap();
	assert!(!sum.within_budget);
	assert!(sum.squared_update_units_hex.len() <= 1052);
	assert_eq!(sum.elements_checked, 1024);
}

#[test]
fn equality_and_adjacent_radius_bits_are_exact() {
	assert!(
		check_pairs([(0.0, 3.0), (0.0, 4.0)], 5.0)
			.unwrap()
			.within_budget
	);
	let below = f64::from_bits(5.0_f64.to_bits() - 1);
	assert!(
		!check_pairs([(0.0, 3.0), (0.0, 4.0)], below)
			.unwrap()
			.within_budget
	);
	assert!(check_pairs([(0.0, 1.0); 90], 10.0).unwrap().within_budget);
	assert!(!check_pairs([(0.0, 1.0); 90], 9.0).unwrap().within_budget);
}

#[test]
fn differences_below_f32_resolution_are_retained() {
	let next = f64::from_bits(1.0_f64.to_bits() + 1);
	assert_eq!(next as f32, 1.0_f32);
	assert!(!check_pairs([(1.0, next)], 0.0).unwrap().within_budget);
	assert!(
		check_pairs([(1.0, next)], 2.0_f64.powi(-52))
			.unwrap()
			.within_budget
	);
}

#[test]
fn finite_and_count_bounds_are_explicit() {
	for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
		assert!(check_pairs([(bad, 0.0)], 1.0).is_err());
		assert!(check_pairs([(0.0, bad)], 1.0).is_err());
		assert!(check_pairs([(0.0, 0.0)], bad).is_err());
	}
	assert!(check_pairs([(0.0, 0.0)], -1.0).is_err());
	assert!(check_pairs([(0.0, 0.0); 1025], 0.0).is_err());
}

#[test]
fn normal_subnormal_boundary_has_one_integer_unit_difference() {
	let least_normal = f64::MIN_POSITIVE;
	let largest_subnormal = f64::from_bits(least_normal.to_bits() - 1);
	let checked = check_pairs([(largest_subnormal, least_normal)], f64::from_bits(1)).unwrap();
	assert!(checked.within_budget);
	assert_eq!(checked.squared_update_units_hex, "1");
}
