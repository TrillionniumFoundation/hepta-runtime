// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Small independent arithmetic and one-tick-reset controls, no neural cohort.
use super::*;

#[test]
fn row_major_linear_bias_and_group_order() {
	assert_eq!(
		linear_raw(
			&[1.0, 2.0, 3.0, 4.0],
			&[2.0, 0.0, 0.0, 3.0],
			Some(&[1.0, -1.0]),
			2,
			2
		)
		.unwrap(),
		vec![3.0, 5.0, 7.0, 11.0]
	);
	assert!(linear_raw(&[1.0], &[1.0, 2.0], None, 2, 1).is_err());
}

#[test]
fn normalization_and_zero_vector() {
	assert_eq!(unit_raw(&[0.0; 4], 4).unwrap(), vec![0.0; 4]);
	assert_eq!(
		norm_raw(&[2.0; 4], &[1.0; 4], &[0.0; 4]).unwrap(),
		vec![0.0; 4]
	);
	let n = unit_raw(&[3.0, 4.0], 2).unwrap();
	assert!((n[0] - 0.6).abs() < 1e-7 && (n[1] - 0.8).abs() < 1e-7);
}

#[test]
fn refractory_reset_is_delayed_one_tick() {
	let row = [
		0.5_f32, 0.0, 0.0, 0.0, 0.5, 0.0, 0.75, 0.0, 0.0, 0.25, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0,
		0.0, 1.0, 0.0,
	];
	let kernel = row.repeat(4097);
	let reset = [1.0, 0.0, 0.0, 0.0];
	let (mass, flow) = step_mass(&reset, 0.0, &reset, &kernel, 0.0);
	assert_eq!(mass, [0.5, 0.0, 0.0, 0.0]);
	assert_eq!(flow, 0.5);
	let (mass, flow) = step_mass(&mass, flow, &reset, &kernel, 0.0);
	assert_eq!(mass, [0.75, 0.0, 0.0, 0.0]);
	assert_eq!(flow, 0.25);
}

#[test]
fn lookup_endpoints_use_last_two_rows_without_overflow() {
	let mut kernel = vec![0.0; 4097 * 4 * 5];
	for row in 0..4097 {
		kernel[row * 20] = row as f32;
	}
	assert_eq!(interpolate(&kernel, -10.0, 0, 0), 0.0);
	assert_eq!(interpolate(&kernel, 0.0, 0, 0), 2048.0);
	assert_eq!(interpolate(&kernel, 10.0, 0, 0), 4096.0);
}
