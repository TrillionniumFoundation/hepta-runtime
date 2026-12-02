// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Analytic identities and edge cases independent of model forward.
use super::*;

#[test]
fn erf_identity_and_limits() {
	assert_eq!(erff(0.0), 0.0);
	assert_eq!(erff(-0.0).to_bits(), (-0.0_f32).to_bits());
	assert_eq!(erff(f32::INFINITY), 1.0);
	assert_eq!(erff(f32::NEG_INFINITY), -1.0);
	assert!(erff(f32::NAN).is_nan());
	for x in [0.1, 0.84375, 1.0, 1.25, 2.857143, 5.999, 6.0, 10.0] {
		assert_eq!(erff(-x), -erff(x));
		assert!((0.0..=1.0).contains(&erff(x)));
	}
	assert!((erff(1.0) - 0.8427007929497149_f64 as f32).abs() <= 1.2e-7);
}

#[test]
fn exact_erf_gelu_identity_and_control_values() {
	assert_eq!(gelu(0.0), 0.0);
	for x in [0.125_f32, 0.5, 1.0, 2.0, 4.0, 8.0] {
		assert!((gelu(x) - gelu(-x) - x).abs() <= 5e-7);
	}
	assert!((gelu(1.0) - 0.8413447460685429_f64 as f32).abs() <= 1.2e-7);
}

#[test]
fn physical_scalar_domains() {
	assert_eq!(tanhf(0.0), 0.0);
	assert_eq!(log1pf(0.0), 0.0);
	for i in -1000..=1000 {
		let t = tanhf(i as f32 / 100.0);
		assert!(t.is_finite() && (-1.0..=1.0).contains(&t));
		assert!(log1pf(0.3 * t).is_finite());
	}
}
