// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Exact-boundary, smallest-subnormal and width cases for the fixed relative norm.

use super::check_shared_cosine_ratio;

#[test]
fn shared_ratio_detects_subnormal_excess_at_an_exact_boundary() {
	let mut pairs = vec![(0.0, 0.0); 96 * 256];
	pairs[0] = (5.0, 6.0);
	assert!(
		check_shared_cosine_ratio(pairs.clone())
			.unwrap()
			.within_budget
	);
	pairs[96 * 256 - 1] = (0.0, f32::from_bits(1));
	assert!(!check_shared_cosine_ratio(pairs).unwrap().within_budget);
}

#[test]
fn shared_ratio_exact_count_and_nonfinite_refusals_preserve_generic_cap() {
	for count in [0, 1024, 24575, 24577] {
		assert!(check_shared_cosine_ratio(vec![(0.0, 0.0); count]).is_err());
	}
	assert!(super::super::check_pairs(vec![(0.0, 0.0); 1025], 1.0).is_err());
	for pair in [
		(f32::NAN, 0.0),
		(0.0, f32::NAN),
		(f32::INFINITY, 0.0),
		(0.0, f32::NEG_INFINITY),
	] {
		let mut values = vec![(0.0, 0.0); 24576];
		values[123] = pair;
		assert!(check_shared_cosine_ratio(values).is_err());
	}
	let zeros = check_shared_cosine_ratio(vec![(-0.0, 0.0); 24576]).unwrap();
	assert!(zeros.within_budget);
	assert_eq!(zeros.squared_update_units_hex, "0");
}

#[test]
fn shared_ratio_extreme_width_matches_an_independent_dyadic_expression() {
	let result = check_shared_cosine_ratio(vec![(f32::MAX, -f32::MAX); 24576]).unwrap();
	assert!(!result.within_budget);
	// 25 * 24576 * [2 * (2^24-1) * 2^253]^2, evaluated with independent integers.
	assert_eq!(
		result.scaled_update_units_hex,
		"95fffed40000960000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	);
}
