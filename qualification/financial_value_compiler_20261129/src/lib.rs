// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Single-observation bounded Huber compilation for the separate frozen Laya
//! monetary readout. This pure numerical primitive has no model/session access.
//!
//! It starts from the documented zero head, preserves the 0.1 absolute radius,
//! and does not estimate the unobserved counterfactual or out-of-sample value.

mod exact_norm;
pub use exact_norm::within_radius;

pub const FEATURES: usize = 768;
pub const WORDS: usize = FEATURES + 1;
pub const RADIUS: f64 = 0.1;
pub const USD_SCALE: f64 = 100.0;
pub const MAX_TARGET: f64 = 8.0;
const MAX_ROUNDING_PASSES: usize = 4;

#[derive(Debug)]
pub struct Compilation {
	pub continuous: Vec<f64>,
	pub stored: Vec<f32>,
	pub augmented_squared_norm: f64,
	pub continuous_prediction: f64,
	pub stored_prediction: f64,
	pub maximum_magnitude: f64,
	pub target_reachable: bool,
	pub continuous_huber: f64,
	pub stored_huber: f64,
	pub rounding_passes: usize,
	pub stored_radius_checks: usize,
}

/// Compensated scalar arithmetic reduces summation drift. It is not an interval
/// enclosure and does not replace exact admission of the final F32 words.
fn dot(left: &[f64], right: &[f64]) -> f64 {
	let mut sum = 0.0;
	let mut correction = 0.0;
	for (a, b) in left.iter().zip(right) {
		let adjusted = a * b - correction;
		let next = sum + adjusted;
		correction = (next - sum) - adjusted;
		sum = next;
	}
	sum
}

pub fn huber(residual: f64) -> f64 {
	let absolute = residual.abs();
	if absolute <= 1.0 {
		0.5 * residual * residual
	} else {
		absolute - 0.5
	}
}

/// The exact real-arithmetic optimum follows by projecting the target onto the
/// attainable prediction interval. Among all minimizers, the returned continuous
/// direction has minimum Euclidean norm. F64 computes that formula numerically;
/// the rounded F32 point is separately admitted, not called an exact optimizer.
pub fn compile(features: &[f64], target_scaled: f64) -> Result<Compilation, &'static str> {
	if features.len() != FEATURES || features.iter().any(|v| !v.is_finite()) {
		return Err("finite 768-coordinate feature required");
	}
	if !target_scaled.is_finite() || target_scaled.abs() > MAX_TARGET {
		return Err("target outside the existing scaled USD profile");
	}
	let feature_squared_norm = dot(features, features);
	if !feature_squared_norm.is_finite() || feature_squared_norm > 1.00001 {
		return Err("feature is outside the normalized-input profile");
	}
	let mut augmented = features.to_vec();
	augmented.push(1.0);
	let squared_norm = dot(&augmented, &augmented);
	let norm = squared_norm.sqrt();
	let maximum_magnitude = RADIUS * norm;
	let coefficient = (target_scaled / squared_norm).clamp(-RADIUS / norm, RADIUS / norm);
	let continuous: Vec<f64> = augmented.iter().map(|value| coefficient * value).collect();
	let mut stored: Vec<f32> = continuous.iter().map(|value| *value as f32).collect();
	let mut rounding_passes = 0;
	let mut stored_radius_checks = 1;
	while !within_radius(&stored) {
		if rounding_passes >= MAX_ROUNDING_PASSES {
			return Err("F32 radius not admitted within fixed rounding budget");
		}
		for value in &mut stored {
			*value = exact_norm::toward_zero(*value);
		}
		rounding_passes += 1;
		stored_radius_checks += 1;
	}
	let continuous_prediction = dot(&continuous, &augmented);
	let widened: Vec<f64> = stored.iter().map(|value| f64::from(*value)).collect();
	let stored_prediction = dot(&widened, &augmented);
	Ok(Compilation {
		continuous,
		stored,
		augmented_squared_norm: squared_norm,
		continuous_prediction,
		stored_prediction,
		maximum_magnitude,
		target_reachable: target_scaled.abs() <= maximum_magnitude,
		continuous_huber: huber(continuous_prediction - target_scaled),
		stored_huber: huber(stored_prediction - target_scaled),
		rounding_passes,
		stored_radius_checks,
	})
}

#[cfg(test)]
#[path = "lib_tests.rs"]
mod lib_tests;
