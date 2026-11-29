// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Independent scalar, saturation, representation and exact-word admission controls.

use super::*;

fn unit_feature() -> Vec<f64> {
	let mut feature = vec![0.0; FEATURES];
	feature[0] = 1.0;
	feature
}

#[test]
fn public_single_reward_has_an_exact_minimum_norm_solution() {
	let result = compile(&unit_feature(), -0.115).unwrap();
	assert!((result.continuous[0] + 0.0575).abs() < 1e-16);
	assert!((result.continuous[FEATURES] + 0.0575).abs() < 1e-16);
	assert!(result.continuous[1..FEATURES].iter().all(|v| *v == 0.0));
	assert!(result.target_reachable);
	assert!(result.continuous_huber < 1e-28);
	assert!((USD_SCALE * result.stored_prediction + 11.5).abs() < 1e-6);
	assert!(within_radius(&result.stored));
	let norm = result.continuous.iter().map(|v| v * v).sum::<f64>().sqrt();
	assert!((norm - 0.08131727983645297).abs() < 1e-15);
}

#[test]
fn scalar_sgd_reference_explains_the_published_rounded_training_value() {
	let target = -0.115;
	let mut prediction = 0.0;
	for _ in 0..16 {
		let residual: f64 = prediction - target;
		assert!(residual.abs() < 1.0);
		assert!(residual.abs() * 2_f64.sqrt() < 1.0);
		prediction -= 0.05 * 2.0 * residual;
	}
	assert!((USD_SCALE * prediction + 9.369026782820383).abs() < 1e-12);
	assert!((prediction - target * (1.0 - 0.9_f64.powi(16))).abs() < 1e-15);
}

#[test]
fn unreachable_target_stops_at_the_existing_radius() {
	for target in [-8.0, 8.0] {
		let result = compile(&unit_feature(), target).unwrap();
		assert!(!result.target_reachable);
		assert!((USD_SCALE * result.maximum_magnitude - 14.142135623730951).abs() < 1e-12);
		assert!((result.continuous_prediction.abs() - 0.1 * 2_f64.sqrt()).abs() < 1e-15);
		assert!((result.continuous_huber - (8.0 - 0.1 * 2_f64.sqrt() - 0.5)).abs() < 1e-14);
		assert!(within_radius(&result.stored));
		assert!(result.stored_huber - result.continuous_huber < 1e-7);
	}
}

#[test]
fn zero_features_keep_the_bias_geometry_instead_of_assuming_norm_two() {
	let result = compile(&vec![0.0; FEATURES], -0.115).unwrap();
	assert_eq!(result.augmented_squared_norm, 1.0);
	assert!(!result.target_reachable);
	assert_eq!(result.continuous_prediction, -0.1);
	assert!(within_radius(&result.stored));
	assert_eq!(result.rounding_passes, 1);
}

#[test]
fn dense_and_subnormal_inputs_produce_admitted_f32_words() {
	let mut dense = vec![1.0 / (FEATURES as f64).sqrt(); FEATURES];
	for (index, value) in dense.iter_mut().enumerate() {
		if index % 2 == 1 {
			*value = -*value;
		}
	}
	for target in [-8.0, -0.115, 0.0, 0.115, 8.0] {
		let result = compile(&dense, target).unwrap();
		assert!(within_radius(&result.stored));
		assert!(result.stored_huber - result.continuous_huber < 1e-7);
	}
	let mut tiny = vec![0.0; FEATURES];
	tiny[0] = 1e-40;
	assert!(within_radius(&compile(&tiny, 0.05).unwrap().stored));
}

#[test]
fn exact_word_admission_rejects_one_ulp_radius_overshoot() {
	let mut words = vec![0.0; WORDS];
	words[0] = 0.1_f32;
	assert!(!within_radius(&words));
	words[0] = f32::from_bits(0.1_f32.to_bits() - 1);
	assert!(within_radius(&words));
	words.fill(f32::from_bits(1));
	assert!(within_radius(&words));
	words.fill(f32::MAX);
	assert!(!within_radius(&words));
	words[0] = f32::NAN;
	assert!(!within_radius(&words));
	assert!(!within_radius(&words[..FEATURES]));
}

#[test]
fn rejects_nonfinite_or_out_of_profile_inputs() {
	assert!(compile(&[0.0], 0.0).is_err());
	assert!(compile(&unit_feature(), 8.01).is_err());
	assert!(compile(&unit_feature(), f64::NAN).is_err());
	let mut features = unit_feature();
	features[1] = 1.0;
	assert!(compile(&features, 0.0).is_err());
	features[1] = f64::INFINITY;
	assert!(compile(&features, 0.0).is_err());
}

#[test]
fn perpendicular_displacement_cannot_improve_the_minimum_norm_interpolant() {
	let result = compile(&unit_feature(), 0.115).unwrap();
	let base_norm: f64 = result.continuous.iter().map(|v| v * v).sum();
	let mut displaced = result.continuous.clone();
	displaced[1] = 0.02;
	let new_norm: f64 = displaced.iter().map(|v| v * v).sum();
	assert_eq!(
		displaced[0] + displaced[FEATURES],
		result.continuous_prediction
	);
	assert!((new_norm - base_norm - 0.0004).abs() < 1e-18);
}
