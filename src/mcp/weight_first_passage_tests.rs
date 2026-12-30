// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Probability-domain and rounding-boundary controls for the first-exit partition.

use super::*;

#[test]
fn survivor_and_absorbed_endpoints_are_valid_partitions() {
	for row in [
		[0.25, 0.125, 0.625],
		[0.0, 0.0, 1.0],
		[1.0, 0.0, 0.0],
		[0.0, 1.0, 0.0],
		[-0.0, 1.0, -0.0],
	] {
		assert_eq!(mass_status(row[0], row[1], row[2], 0.0), 1);
	}
}

#[test]
fn losing_or_double_counting_survival_is_rejected() {
	assert_eq!(mass_status(0.25, 0.125, 0.0, 1e-8), 0);
	assert_eq!(mass_status(0.25, 0.75, 0.625, 1e-8), 0);
}

#[test]
fn invalid_probability_never_passes_a_large_tolerance() {
	for value in [
		f64::NAN,
		f64::INFINITY,
		f64::NEG_INFINITY,
		-f64::MIN_POSITIVE,
		-1.0,
		1.0_f64.next_up(),
		f64::MAX,
	] {
		for index in 0..3 {
			let mut row = [0.25, 0.125, 0.625];
			row[index] = value;
			assert_eq!(mass_status(row[0], row[1], row[2], 0.99), 0);
		}
	}
}

#[test]
fn invalid_tolerance_is_distinct_from_a_failed_partition() {
	for tolerance in [
		f64::NAN,
		f64::INFINITY,
		f64::NEG_INFINITY,
		-f64::MIN_POSITIVE,
		-1.0,
		1.0,
		f64::MAX,
	] {
		assert!(!valid_tolerance(tolerance));
		assert_eq!(mass_status(0.25, 0.125, 0.625, tolerance), 2);
	}
	assert_eq!(mass_status(0.25, 0.125, 0.625, -0.0), 1);
}

#[test]
fn exact_tolerance_boundary_is_inclusive() {
	let delta = 2.0_f64.powi(-30);
	assert_eq!(mass_status(0.25, 0.125, 0.625 + delta, delta), 1);
	assert_eq!(
		mass_status(0.25, 0.125, 0.625 + delta, delta.next_down()),
		0
	);
	assert_eq!(mass_status(0.25, 0.125, 0.625 - delta, delta), 1);
	assert_eq!(
		mass_status(0.25, 0.125, 0.625 - delta, delta.next_down()),
		0
	);
}
