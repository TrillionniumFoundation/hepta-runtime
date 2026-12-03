// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0

//! Joint confidence-cube / stored-readout certificate on fixed pooled inputs.
//! Every bound is reconstructed from complete admitted tensors. A positive result
//! remains conditional on the named expression and whole-interval GELU profiles.
use crate::input::{self, Admitted, Pinned};
use crate::math::{integer, shift, sqrt_upper, Ratio};
use crate::stored_matrix::{self, ParameterWords, NORM_GRID};
use anyhow::{ensure, Context, Result};
use hepta_exact_core::integer::Integer;
use hepta_weight_program_native::json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::cmp::Ordering;

const UPSTREAM_SOURCE: &str = "09367ede4c900fba2116e3dfdfe857dce63aa717e773b63f91051a1bc1191e7f";
const MATH_PROFILE: &str = "debd9ada54d7bc4a20dacfd75b8bfeb0feff311ede0b163101737aa88386d6b5";
const K1: u64 = 1546;
const K2: u64 = 644;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
	schema: String,
	model_request: Pinned,
	upstream_source: Pinned,
}

#[derive(Clone, Debug)]
struct Affine {
	alpha: i128,
	absolute_fixed: i128,
	beta: [i128; 3],
}

struct Interval {
	lower: Integer,
	upper: Integer,
	error: Integer,
	finite: bool,
}

fn integer_trace(value: &Integer) -> Result<Value> {
	let (coefficient, shift) = value.normalized_hex()?;
	Ok(json!([coefficient, shift]))
}

fn checked_sum(left: i128, right: i128) -> Result<i128> {
	left.checked_add(right)
		.context("cube checked-i128 sum overflow")
}

fn checked_product(left: i128, right: i128) -> Result<i128> {
	left.checked_mul(right)
		.context("cube checked-i128 product overflow")
}

fn reconstruct_affine(model: &Admitted) -> Result<(Vec<Vec<Affine>>, Value)> {
	ensure!(
		model.input_power <= 64
			&& model.w1.len() == 256 * 772
			&& model.b1.len() == 256
			&& !model.inputs.is_empty()
			&& model.inputs.len() <= 42
			&& model.inputs.iter().all(|v| v.len() == 772),
		"complete fixed-input affine arithmetic profile"
	);
	let w = model
		.w1
		.iter()
		.map(|v| v.fixed(24))
		.collect::<Result<Vec<_>>>()?;
	let bias = model
		.b1
		.iter()
		.map(|v| v.fixed(24))
		.collect::<Result<Vec<_>>>()?;
	let weight_limit = 65504i128 << 24;
	ensure!(
		w.iter()
			.chain(&bias)
			.all(|v| v.unsigned_abs() <= weight_limit as u128),
		"W1 coefficients exceed finite F16 arithmetic profile"
	);
	let mut rows = Vec::with_capacity(model.inputs.len());
	let mut traces = Vec::with_capacity(model.inputs.len());
	for (index, input) in model.inputs.iter().enumerate() {
		let fixed = (0..768)
			.chain([771])
			.map(|j| Ok((j, input[j].fixed(model.input_power)?)))
			.collect::<Result<Vec<_>>>()?;
		let input_limit = shift(8192, model.input_power)?;
		ensure!(
			fixed
				.iter()
				.all(|(_, x)| x.unsigned_abs() <= input_limit as u128),
			"fixed input exceeds arithmetic coordinate cap"
		);
		let mut row = Vec::with_capacity(256);
		let mut units = Vec::with_capacity(256);
		for unit in 0..256 {
			let mut alpha = shift(bias[unit], model.input_power)?;
			let mut absolute = alpha.checked_abs().context("absolute bias overflow")?;
			for (column, x) in &fixed {
				let product = checked_product(w[unit * 772 + *column], *x)?;
				alpha = checked_sum(alpha, product)?;
				absolute = checked_sum(
					absolute,
					product.checked_abs().context("absolute product overflow")?,
				)?;
			}
			let beta = [
				w[unit * 772 + 768],
				w[unit * 772 + 769],
				w[unit * 772 + 770],
			];
			units.push(json!({"alpha":integer_trace(&integer(alpha)?)?,
				"absolute_fixed":integer_trace(&integer(absolute)?)?}));
			row.push(Affine {
				alpha,
				absolute_fixed: absolute,
				beta,
			});
		}
		traces.push(json!({"index":index,"units":units}));
		rows.push(row);
	}
	Ok((
		rows,
		json!({"scale_exponent":-i64::try_from(24 + model.input_power)?,"rows":traces}),
	))
}

fn preactivation(unit: &Affine, cube: i128, input_power: usize) -> Result<Interval> {
	ensure!(
		(1..=2).contains(&cube) && input_power <= 64,
		"fixed cube arithmetic domain"
	);
	let q = 24 + input_power;
	let (mut negative, mut positive, mut absolute_beta) = (0, 0, 0);
	for beta in unit.beta {
		negative = checked_sum(negative, beta.min(0))?;
		positive = checked_sum(positive, beta.max(0))?;
		absolute_beta = checked_sum(
			absolute_beta,
			beta.checked_abs().context("absolute beta overflow")?,
		)?;
	}
	let lo = checked_sum(
		unit.alpha,
		shift(checked_product(cube, negative)?, input_power)?,
	)?;
	let hi = checked_sum(
		unit.alpha,
		shift(checked_product(cube, positive)?, input_power)?,
	)?;
	let absolute = checked_sum(
		unit.absolute_fixed,
		shift(checked_product(cube, absolute_beta)?, input_power)?,
	)?;
	ensure!(absolute >= 0, "nonnegative absolute input sum");
	let d = (1 << 24) - K1;
	let denominator = Integer::from_u64(d).checked_shl(126)?;
	let convert =
		|n: i128| -> Result<Integer> { Ok(integer(n)?.checked_mul_u64(d)?.checked_shl(126 - q)?) };
	let error = integer(absolute)?
		.checked_mul_u64(K1)?
		.checked_shl(126 - q)?
		.checked_add(&Integer::from_u64(K1))?;
	let intermediate = integer(absolute)?
		.checked_shl(150 - q)?
		.checked_add(&Integer::from_u64(K1))?;
	let maximum = Integer::from_u64((1 << 24) - 1).checked_shl(104)?;
	Ok(Interval {
		lower: convert(lo)?.checked_sub(&error)?,
		upper: convert(hi)?.checked_add(&error)?,
		error,
		finite: intermediate <= maximum.checked_mul(&denominator)?,
	})
}

fn hidden_box(
	interval: &Interval,
	epsilon: u64,
	denominator: &Integer,
) -> Result<(Integer, Integer)> {
	ensure!(epsilon <= 1, "fixed activation error condition");
	let half = Integer::from_u64((1 << 24) - K1).checked_shl(125)?;
	let allowance = denominator.checked_mul_u64(epsilon)?;
	let lower = interval
		.lower
		.clone()
		.max(Integer::zero())
		.checked_sub(&half)?
		.checked_sub(&allowance)?;
	let upper = interval
		.upper
		.clone()
		.max(Integer::zero())
		.checked_add(&allowance)?;
	Ok((lower, upper))
}

fn minimum(previous: &mut Option<Ratio>, value: &Ratio) -> Result<()> {
	if previous
		.as_ref()
		.map(|old| value.cmp(old))
		.transpose()?
		.is_none_or(|c| c == Ordering::Less)
	{
		*previous = Some(value.clone());
	}
	Ok(())
}

pub(crate) fn evaluate(bytes: &[u8]) -> Result<Value> {
	let request: Request = serde_json::from_value(json::parse(bytes)?)?;
	ensure!(
		request.schema == "hepta.laya.act.confidence-cube-stored-f32-request.v1",
		"confidence cube request schema"
	);
	ensure!(
		request.upstream_source.sha256 == UPSTREAM_SOURCE,
		"unreviewed confidence feature semantics"
	);
	let upstream = request.upstream_source.decode(128 * 1024)?;
	std::str::from_utf8(&upstream).context("upstream source witness must be UTF-8")?;
	let model_bytes = request.model_request.decode(12 * 1024 * 1024)?;
	let model = input::admit(&model_bytes)?;
	let decoded: input::Request = serde_json::from_value(json::parse(&model_bytes)?)?;
	let raw = stored_matrix::raw_parameters(&decoded)?;
	let mut report = run(&model, &raw)?;
	report["complete_model_request_sha256"] = json!(request.model_request.sha256);
	report["upstream_source_sha256"] = json!(request.upstream_source.sha256);
	report["math_profile_sha256"] = json!(MATH_PROFILE);
	Ok(report)
}

pub(crate) fn run(model: &Admitted, raw: &ParameterWords) -> Result<Value> {
	ensure!(model.b2.len() == 2, "complete readout biases");
	let (centers, parameter_trace) = stored_matrix::build(model, raw)?;
	let (affine, affine_trace) = reconstruct_affine(model)?;
	let denominator = Integer::from_u64((1 << 24) - K1).checked_shl(126)?;
	let denominator_squared = denominator.checked_mul(&denominator)?;
	let w = model
		.w2
		.iter()
		.map(|v| v.large_fixed(24))
		.collect::<Result<Vec<_>>>()?;
	let bias = model
		.b2
		.iter()
		.map(|v| v.large_fixed(24))
		.collect::<Result<Vec<_>>>()?;
	let gamma1 = Ratio::small(K1, (1 << 24) - K1)?;
	let gamma2 = Ratio::small(K2, (1 << 24) - K2)?;
	let additive1 = Ratio::new(Integer::from_u64(K1), denominator.clone())?;
	let additive2 = Ratio::new(
		Integer::from_u64(K2)
			.checked_mul_u64((1 << 24) - 1)?
			.checked_shl(104)?,
		Integer::from_u64((1 << 24) - K2).checked_shl(126)?,
	)?;
	let hidden_limit = denominator.checked_shl(32)?;
	let mut profiles = Vec::with_capacity(4);
	let mut pre_traces = Vec::with_capacity(2);
	let mut all_proved = true;
	for cube in [1i128, 2] {
		let pre = affine
			.iter()
			.map(|row| {
				row.iter()
					.map(|unit| preactivation(unit, cube, model.input_power))
					.collect::<Result<Vec<_>>>()
			})
			.collect::<Result<Vec<_>>>()?;
		let mut pre_rows = Vec::with_capacity(pre.len());
		for (index, row) in pre.iter().enumerate() {
			pre_rows.push(json!({"index":index,
				"lower":row.iter().map(|v| integer_trace(&v.lower)).collect::<Result<Vec<_>>>()?,
				"upper":row.iter().map(|v| integer_trace(&v.upper)).collect::<Result<Vec<_>>>()?,
				"error":row.iter().map(|v| integer_trace(&v.error)).collect::<Result<Vec<_>>>()?}));
		}
		pre_traces.push(json!({"cube_upper":cube,"rows":pre_rows}));
		for epsilon in [0u64, 1] {
			let mut rows = Vec::with_capacity(pre.len() * 2);
			let mut boxes = Vec::with_capacity(pre.len());
			let mut all_profile = true;
			let mut worst = None;
			for (index, intervals) in pre.iter().enumerate() {
				let values = intervals
					.iter()
					.map(|v| hidden_box(v, epsilon, &denominator))
					.collect::<Result<Vec<_>>>()?;
				let maxima = values
					.iter()
					.map(|(lo, hi)| lo.abs().max(hi.abs()))
					.collect::<Vec<_>>();
				let hidden_domain = maxima.iter().all(|m| m <= &hidden_limit);
				let finite_domain = intervals.iter().all(|v| v.finite);
				let mut h_squared = Integer::zero();
				for maximum in &maxima[..64] {
					h_squared = h_squared.checked_add(&maximum.checked_mul(maximum)?)?;
				}
				let h_squared = Ratio::new(h_squared, denominator_squared.clone())?;
				let h_cap = Ratio::small(sqrt_upper(&h_squared, NORM_GRID)?, NORM_GRID)?;
				let mut absolute = Vec::with_capacity(2);
				for r in 0..2 {
					let mut sum = bias[r].abs().checked_mul(&denominator)?;
					for j in 0..256 {
						sum = sum.checked_add(&w[r * 256 + j].abs().checked_mul(&maxima[j])?)?;
					}
					absolute.push(Ratio::new(sum, denominator.checked_shl(24)?)?);
				}
				boxes.push(json!({"index":index,
					"lower":values.iter().map(|v| integer_trace(&v.0)).collect::<Result<Vec<_>>>()?,
					"upper":values.iter().map(|v| integer_trace(&v.1)).collect::<Result<Vec<_>>>()?}));
				for center in &centers {
					let mut margin = bias[0]
						.checked_sub(&bias[1])?
						.checked_shl(298 - 24)?
						.checked_mul(&denominator)?;
					for (j, coefficient) in center.difference.iter().enumerate() {
						let endpoint = if coefficient >= &Integer::zero() {
							&values[j].0
						} else {
							&values[j].1
						};
						margin = margin.checked_add(&coefficient.checked_mul(endpoint)?)?;
					}
					let margin = Ratio::new(margin, denominator.checked_shl(298)?)?;
					let loss = Ratio::small(99, 70)?.mul(&center.radius)?.mul(&h_cap)?;
					let candidate_absolute = center.candidate_cap.mul(&h_cap)?;
					let errors = absolute
						.iter()
						.map(|v| gamma2.mul(&v.add(&candidate_absolute)?)?.add(&additive2))
						.collect::<Result<Vec<_>>>()?;
					let remaining = margin.sub(&loss)?.sub(&errors[0])?.sub(&errors[1])?;
					let proved = finite_domain && hidden_domain && remaining.positive();
					all_profile &= proved;
					minimum(&mut worst, &remaining)?;
					rows.push(json!({"index":index,"center":center.name,
						"first_layer_finite_domain":finite_domain,"hidden_range_domain":hidden_domain,
						"hidden_square_upper":h_squared.json()?,"hidden_norm_upper":h_cap.json()?,
						"absolute_base_terms":absolute.iter().map(Ratio::json).collect::<Result<Vec<_>>>()?,
						"center_box_margin_lower":margin.json()?,"matrix_margin_loss_upper":loss.json()?,
						"readout_error_upper":errors.iter().map(Ratio::json).collect::<Result<Vec<_>>>()?,
						"remaining_margin_lower":remaining.json()?,"conditional_action_zero_proved":proved}));
				}
			}
			all_proved &= all_profile;
			profiles.push(
				json!({"cube_upper":cube,"activation_error_condition":epsilon,
				"activation_condition_proved_for_opaque_backend":false,"rows":rows,
				"minimum_remaining_margin_lower":worst.context("nonempty profile")?.json()?,
				"all_rows_two_centers_proved":all_profile,"hidden_boxes":boxes}),
			);
		}
	}
	let n = model.inputs.len();
	Ok(
		json!({"schema":"hepta.laya.act.confidence-cube-stored-f32-report.v1",
		"outcome":if all_proved { "CONDITIONALLY_PROVED_ALL_FOUR_CUBE_FAMILIES" } else { "INCONCLUSIVE" },
		"input_identities":model.identities,"centers":centers.iter().map(|v| v.report.clone()).collect::<Vec<_>>(),
		"gamma_W1":gamma1.json()?,"gamma_readout":gamma2.json()?,
		"first_layer_additive_error":additive1.json()?,"readout_additive_error":additive2.json()?,
		"common_interval_denominator":integer_trace(&denominator)?,"affine_trace":affine_trace,
		"preactivation_traces":pre_traces,"parameter_rounding_trace":parameter_trace,"profiles":profiles,
		"all_four_profiles_proved_conditionally":all_proved,
		"parent_adapter_role":"source_provenance_and_separate_schema_only",
		"current_reference_role":"complete_current_adapter_stored_word_center",
		"scorer_candidate_scope":"arbitrary_only_while_pooled_W1_b1_k_fixed_and_confidence_in_named_cube",
		"conditional_scope":"fixed_pooled_W1_b1_k_rank1_P64_stored_matrix_balls_RNE32_expression_activation_error_finite_outputs",
		"opaque_backend_conformance_proved":false,"activation_global_error_proved":false,
		"deployed_F64_norm_filter_equivalence_proved":false,"PRICE_quality_improvement_proved":false,
		"upstream_execution_authenticated_by_native":false,"pooled_or_W1_edits_covered":false,
		"full_321m_model_inference_or_universal_no_go":false,"production_eligible":false,"PR304_claims_expanded":false,
		"work":{"exact_fixed_W1_input_multiplications":n*256*769,"exact_W1_reconstructions":n*256,
			"exact_cube_unit_bounds":n*256*2,"exact_hidden_unit_boxes":n*256*4,"exact_row_family_bounds":n*8,
			"reference_parameter_RNE32_products":128,"reference_parameter_RNE32_additions":128,
			"new_neural_graph_executions":0,"new_GELU_calls":0,"new_backbone_calls":0,
			"backward_calls":0,"optimizer_steps":0,"new_graph_DP":0,"new_worlds":0,"new_candidate_parameters":0}}),
	)
}

#[cfg(test)]
#[path = "confidence_cube_tests.rs"]
mod tests;
