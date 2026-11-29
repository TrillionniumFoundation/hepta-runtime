// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Public scalar diagnostic on a synthetic unit feature; no private checkpoint input.

use hepta_financial_value_compiler::{FEATURES, USD_SCALE, compile, within_radius};

fn main() -> Result<(), Box<dyn std::error::Error>> {
	let mut features = vec![0.0; FEATURES];
	features[0] = 1.0;
	let result = compile(&features, -0.115)?;
	let saturation = compile(&features, 8.0)?;
	let norm = result.continuous.iter().map(|v| v * v).sum::<f64>().sqrt();
	let sgd_prediction = -0.115 * (1.0 - 0.9_f64.powi(16));
	println!(
		"{{\n  \"schema\": \"hepta.financial-value.compiler.numeric.v1\",\n  \"scope\": \"public scalar example with synthetic unit feature\",\n  \"target_usd\": -11.5,\n  \"sgd16_scalar_usd\": {:.17},\n  \"continuous_prediction_usd\": {:.17},\n  \"stored_prediction_usd\": {:.17},\n  \"minimum_continuous_norm\": {:.17},\n  \"maximum_unit_feature_usd\": {:.17},\n  \"saturated_800usd_prediction\": {:.17},\n  \"stored_radius_pass\": {},\n  \"saturated_radius_pass\": {},\n  \"rounding_passes\": {},\n  \"saturated_rounding_passes\": {},\n  \"compiler_optimizer_steps\": 0,\n  \"private_checkpoint_forwards\": 0,\n  \"future_quality_verified\": false\n}}",
		USD_SCALE * sgd_prediction,
		USD_SCALE * result.continuous_prediction,
		USD_SCALE * result.stored_prediction,
		norm,
		USD_SCALE * result.maximum_magnitude,
		USD_SCALE * saturation.stored_prediction,
		within_radius(&result.stored),
		within_radius(&saturation.stored),
		result.rounding_passes,
		saturation.rounding_passes,
	);
	Ok(())
}
