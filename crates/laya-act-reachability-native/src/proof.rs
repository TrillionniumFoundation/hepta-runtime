// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Exact-real outer bounds: ReLU(z)-1/2 <= z*Phi(z) <= ReLU(z).
//! Checked integer arithmetic and conservative norm caps may abstain, never infer reachability.
use crate::input::Admitted;
use crate::math::{integer, shift, sqrt_upper, sum_squares, Ratio, Word};
use anyhow::{ensure, Context, Result};
use hepta_exact_core::integer::Integer;
use serde_json::{json, Value};
use std::cmp::Ordering;

fn fixed(words: &[Word], scale: usize) -> Result<Vec<i128>> {
	words.iter().map(|w| w.fixed(scale)).collect()
}

fn checked_term(sum: i128, left: i128, right: i128) -> Result<i128> {
	sum.checked_add(
		left.checked_mul(right)
			.context("exact affine product overflow")?,
	)
	.context("exact affine sum overflow")
}

fn minimum(previous: &mut Option<Ratio>, value: &Ratio) -> Result<()> {
	if match previous {
		Some(old) => value.cmp(old)? == Ordering::Less,
		None => true,
	} {
		*previous = Some(value.clone());
	}
	Ok(())
}

fn optional_ratio(value: &Option<Ratio>) -> Result<Value> {
	value
		.as_ref()
		.map(Ratio::json)
		.transpose()
		.map(|x| x.unwrap_or(Value::Null))
}

pub fn run(model: Admitted) -> Result<Value> {
	let base_squared = sum_squares(&model.w2, 24)?;
	let base_norm = Ratio::small(sqrt_upper(&base_squared, 1000)?, 1000)?;
	let current_squared = sum_squares(&model.a, 149)?.mul(&sum_squares(&model.b, 149)?)?;
	let current_norm = Ratio::small(sqrt_upper(&current_squared, 1_000_000)?, 1_000_000)?;
	let relative = Ratio::small(1, 200)?;
	let original_radius = base_norm.mul(&relative)?;
	let current_radius = current_norm.add(&base_norm.add(&current_norm)?.mul(&relative)?)?;
	let sqrt2 = Ratio::small(99, 70)?;
	ensure!(
		sqrt2.mul(&sqrt2)?.cmp(&Ratio::small(2, 1)?)? == Ordering::Greater,
		"sqrt(2) upper bound invalid"
	);
	let w1 = fixed(&model.w1, 24)?;
	let b1 = fixed(&model.b1, 24)?;
	let w2 = fixed(&model.w2, 24)?;
	let b2 = fixed(&model.b2, 24)?;
	let scale = (24 + model.input_power).max(34);
	let half = shift(1, scale - 1)?;
	let mut rows = Vec::new();
	let mut original_min = None;
	let mut current_min = None;
	let mut original_ratio_min = None;
	let mut current_ratio_min = None;
	let mut all_original = true;
	let mut all_current = true;
	for (row_index, input) in model.inputs.iter().enumerate() {
		let mut x = Vec::with_capacity(769);
		for (j, word) in input.iter().enumerate() {
			if !(768..771).contains(&j) {
				x.push(word.fixed(model.input_power)?);
			}
		}
		let mut margin = integer(
			b2[0]
				.checked_sub(b2[1])
				.context("bias difference overflow")?,
		)?
		.checked_shl(scale)?;
		let mut hidden_squared = Integer::zero();
		for j in 0..256 {
			let weights = &w1[j * 772..(j + 1) * 772];
			let mut zfixed = shift(b1[j], model.input_power)?;
			for k in 0..768 {
				zfixed = checked_term(zfixed, weights[k], x[k])?;
			}
			zfixed = checked_term(zfixed, weights[771], x[768])?;
			let (mut conf_low, mut conf_high) = (0i128, 0i128);
			for &w in &weights[768..771] {
				conf_low = checked_term(conf_low, w, if w >= 0 { -1 } else { 1025 })?;
				conf_high = checked_term(conf_high, w, if w >= 0 { 1025 } else { -1 })?;
			}
			let common = shift(zfixed, scale - 24 - model.input_power)?;
			let lo = common
				.checked_add(shift(conf_low, scale - 34)?)
				.context("interval lower overflow")?;
			let hi = common
				.checked_add(shift(conf_high, scale - 34)?)
				.context("interval upper overflow")?;
			ensure!(lo <= hi, "affine interval order");
			let hlo = lo.max(0).checked_sub(half).context("GELU lower overflow")?;
			let hhi = hi.max(0);
			let coefficient = w2[j]
				.checked_sub(w2[256 + j])
				.context("readout difference overflow")?;
			let bound = if coefficient >= 0 { hlo } else { hhi };
			margin = margin.checked_add(&integer(coefficient)?.checked_mul(&integer(bound)?)?)?;
			if j < 64 {
				let cap = hlo
					.checked_abs()
					.context("hidden absolute overflow")?
					.max(hhi);
				let cap = integer(cap)?;
				hidden_squared = hidden_squared.checked_add(&cap.checked_mul(&cap)?)?;
			}
		}
		let margin = Ratio::dyadic(margin, scale + 24)?;
		let hidden_norm = sqrt_upper(&Ratio::dyadic(hidden_squared, 2 * scale)?, 1)?;
		let sensitivity = sqrt2.mul(&Ratio::small(hidden_norm, 1)?)?;
		let original_drop = sensitivity.mul(&original_radius)?;
		let current_drop = sensitivity.mul(&current_radius)?;
		let original_remaining = margin.sub(&original_drop)?;
		let current_remaining = margin.sub(&current_drop)?;
		all_original &= original_remaining.positive();
		all_current &= current_remaining.positive();
		minimum(&mut original_min, &original_remaining)?;
		minimum(&mut current_min, &current_remaining)?;
		let required = if sensitivity.positive() {
			Some(margin.div(&sensitivity)?)
		} else {
			None
		};
		let original_ratio = if original_drop.positive() {
			Some(margin.div(&original_drop)?)
		} else {
			None
		};
		let current_ratio = if current_drop.positive() {
			Some(margin.div(&current_drop)?)
		} else {
			None
		};
		if let Some(r) = &original_ratio {
			minimum(&mut original_ratio_min, r)?;
		}
		if let Some(r) = &current_ratio {
			minimum(&mut current_ratio_min, r)?;
		}
		rows.push(json!({
			"row":row_index + 1, "feature_sha256":model.identities["ordered_feature_sha256"][row_index],
			"parent_margin_lower":margin.json()?, "editable_hidden_norm_integer_cap":hidden_norm,
			"maximum_original_ball_margin_drop_upper":original_drop.json()?,
			"remaining_original_margin_lower":original_remaining.json()?,
			"remaining_current_margin_lower":current_remaining.json()?,
			"required_effective_radius_lower":optional_ratio(&required)?,
			"required_to_original_radius_ratio_lower":optional_ratio(&original_ratio)?,
			"required_to_current_total_radius_ratio_lower":optional_ratio(&current_ratio)?,
			"original_ball_excludes_escalation":original_remaining.positive(),
			"current_ball_excludes_escalation":current_remaining.positive()
		}));
	}
	Ok(json!({
		"schema":"hepta.laya.act.native-exact-real-result.v1",
		"outcome": if all_original && all_current { "PROVED_BOTH_DECLARED_REAL_BALLS" } else { "ABSTAIN" },
		"original_ball_all_rows_proved":all_original, "current_ball_all_rows_proved":all_current,
		"identities":model.identities, "base_norm_squared":base_squared.json()?,
		"base_norm_upper":base_norm.json()?, "current_ba_squared_norm_exact":current_squared.json()?,
		"current_ba_norm_upper":current_norm.json()?, "original_radius_upper":original_radius.json()?,
		"current_total_radius_about_zero_upper":current_radius.json()?, "sqrt2_upper":sqrt2.json()?,
		"minimum_original_remaining_margin_lower":optional_ratio(&original_min)?,
		"minimum_current_remaining_margin_lower":optional_ratio(&current_min)?,
		"minimum_required_to_original_radius_ratio_lower":optional_ratio(&original_ratio_min)?,
		"minimum_required_to_current_total_radius_ratio_lower":optional_ratio(&current_ratio_min)?,
		"rows":rows,
		"scope":{
			"arithmetic":"exact real dyadic weights, real GELU; bounded checked integers for all proof arithmetic",
			"head":"772 -> 256 real GELU -> 2; output index 0 ACT, index 1 ESCALATE",
			"editable_support":"P64 selects columns 0..63; rank-unrestricted effective 2x64 matrix contains rank-1 LoRA",
			"original_ball":"||D||_F <= (1/200)||W2||_F; zero-ACT parent from pinned B=0 constructor and scorer-only restore",
			"current_ball":"||D-D_current||_F <= (1/200)||W2+D_current||_F; triangle-inequality outer ball about zero",
			"confidence_cube":"[-1/1024, 1025/1024]^3; fixed supplied coordinates 0..767 and 771",
			"mask":"42 complete retained files, all seven options valid; fixed F32 k/255 bits 3ce0e0e1",
			"norm_caps":"computed from source tensors using exact squared comparisons, not supplied margins or norms",
			"zero_denominator_ratio":"null means denominator zero; no finite lower ratio reported",
			"does_not_certify":["arbitrary F32 backend or two-stage LoRA factor gauges", "full 321M model inference",
				"future or independent holdout performance", "PRICE invariance or financial profit", "current deployed MCP availability"],
			"nonpositive_bound_means":"ABSTAIN, not evidence that an edit succeeds"
		},
		"work": {"retained_rows":model.inputs.len(), "exact_hidden_interval_rows":model.inputs.len()*256,
			"fixed_affine_products":model.inputs.len()*256*769,
			"confidence_interval_products":model.inputs.len()*256*3*2,
			"real_GELU_evaluations":0, "model_backbone_forwards":0, "head_float_forwards":0,
			"gradients":0, "optimizer_steps":0, "exact_policy_DP":0, "candidate_edits":0},
		"source_modified":false, "durable_receipt":false, "production_eligible":false
	}))
}
