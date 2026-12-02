// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0

//! Exact downstream bounds for captured F32 H and norm-bounded rank-one factors.
//! Backend expression conformance and producer execution authenticity are explicit
//! assumptions, not consequences of a hash or a positive arithmetic certificate.
use crate::input::{self, Admitted, Pinned};
use crate::math::{sqrt_upper, sum_squares, Ratio, Word};
use anyhow::{ensure, Context, Result};
use hepta_exact_core::integer::Integer;
use hepta_weight_program_native::json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::cmp::Ordering;

pub const CAPTURE_SOURCE_SHA: &str =
	"27e10f9e16f9d5c9735c3dfee8d909b4b285b0a6bf65e44a1d4f083b6f3172a5";
pub const CAPTURE_PROTOCOL_SHA: &str =
	"fea30fbf278a7dfe91b1f28a36afb0399484e9b3bfb198d6a959cfdab4110018";
pub const MATH_PROFILE_SHA: &str =
	"69c30b6cb2424e5cfa032dabde46584a71ded5f2eefab8da24b96e0b427cb973";
const K: u64 = 644;
const NORM_GRID: u64 = 1_000_000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
	schema: String,
	model_request: Pinned,
	capture_report: Pinned,
	hidden_f32: Pinned,
}

fn expect(value: &Value, key: &str, expected: Value) -> Result<()> {
	ensure!(value.get(key) == Some(&expected), "capture {key} binding");
	Ok(())
}

fn exact_hidden(raw: &[u8], rows: usize) -> Result<Vec<Vec<Word>>> {
	ensure!(rows > 0 && rows <= 42, "fixed hidden row limit");
	ensure!(raw.len() == rows * 256 * 4, "complete H256 F32 extent");
	let limit = Integer::from_u64(1).checked_shl(149 + 32)?;
	let words = raw
		.chunks_exact(4)
		.map(|b| {
			let word = Word::f32(u32::from_le_bytes(b.try_into()?))?;
			ensure!(
				word.large_fixed(149)?.abs() <= limit,
				"hidden coordinate exceeds fixed-H arithmetic profile"
			);
			Ok(word)
		})
		.collect::<Result<Vec<_>>>()?;
	Ok(words.chunks_exact(256).map(<[Word]>::to_vec).collect())
}

fn bind_capture(capture: &Value, model: &Admitted, model_raw: &[u8], h: &[u8]) -> Result<()> {
	for (key, expected) in [
		("schema", json!("hepta.laya.act.fixed-h256-capture.v2")),
		("status", json!("CAPTURED")),
		("capture_source_sha256", json!(CAPTURE_SOURCE_SHA)),
		("protocol_sha256", json!(CAPTURE_PROTOCOL_SHA)),
		("device", json!("cpu")),
		("rows", json!(42)),
		("input_width", json!(772)),
		("hidden_width", json!(256)),
		(
			"representation_scope",
			json!("fixed_original_act_input_fixed_scorer_and_upstream"),
		),
		(
			"original_saved_act_semantics",
			json!("current_incumbent_full_forward_output_including_ACT_LoRA"),
		),
		("old_backend_identity_claimed", json!(false)),
		("cloud_revalidates_full_original_features", json!(false)),
		(
			"backend_RNE32_expression_conformance_formally_proved",
			json!(false),
		),
		(
			"hidden_origin_independently_recomputed_by_native_verifier",
			json!(false),
		),
		("production_eligible", json!(false)),
		("proof_outcome", json!("NOT_EVALUATED_BY_CAPTURE")),
	] {
		expect(capture, key, expected)?;
	}
	expect(
		capture,
		"ordered_feature_sha256",
		model.identities["ordered_feature_sha256"].clone(),
	)?;
	let files = capture
		.get("input_identities")
		.context("capture input identities")?;
	for (filename, model_key) in [
		("actual_act_head.safetensors", "head_sha256"),
		("current_adapter.safetensors", "adapter_sha256"),
		("parent_adapter.safetensors", "parent_adapter_sha256"),
		("resident_model.py", "resident_source_sha256"),
		("original_model.py", "original_model_source_sha256"),
	] {
		ensure!(
			files[filename]["sha256"] == model.identities[model_key],
			"capture {filename} identity"
		);
	}
	ensure!(
		files["MATH_PROFILE_v1.md"]["sha256"] == MATH_PROFILE_SHA,
		"reviewed math profile"
	);
	let request: input::Request = serde_json::from_value(json::parse(model_raw)?)?;
	let mut input_words = Vec::with_capacity(42 * 772 * 4);
	for file in request.features {
		let table = input::safetensors(&file.decode(2 * 1024 * 1024)?)?;
		input_words.extend_from_slice(&table.get("act_input").context("ACT input tensor")?.data);
	}
	for (name, raw) in [
		("H256.f32le", h),
		("INPUT772.f32le", input_words.as_slice()),
	] {
		let declared = &capture["outputs"][name];
		ensure!(
			declared["sha256"] == json::sha(raw) && declared["bytes"] == raw.len(),
			"capture raw {name} binding"
		);
	}
	// A malicious caller can invent a receipt: this is consistency, not producer
	// authentication. The output preserves that unresolved execution obligation.
	Ok(())
}

pub fn evaluate(bytes: &[u8]) -> Result<Value> {
	let request: Request = serde_json::from_value(json::parse(bytes)?)?;
	ensure!(
		request.schema == "hepta.laya.act.factor-f32-fixed-h-request.v1",
		"factor F32 request schema"
	);
	let model_raw = request.model_request.decode(12 * 1024 * 1024)?;
	let model = input::admit(&model_raw)?;
	let hidden_raw = request.hidden_f32.decode(42 * 256 * 4)?;
	let hidden = exact_hidden(&hidden_raw, 42)?;
	let capture_raw = request.capture_report.decode(256 * 1024)?;
	let capture = json::parse(&capture_raw)?;
	bind_capture(&capture, &model, &model_raw, &hidden_raw)?;
	let mut report = run(&model, &hidden)?;
	report["complete_model_request_sha256"] = json!(request.model_request.sha256);
	report["capture_report_sha256"] = json!(request.capture_report.sha256);
	report["hidden_f32_sha256"] = json!(request.hidden_f32.sha256);
	report["capture_protocol_sha256"] = json!(CAPTURE_PROTOCOL_SHA);
	report["capture_source_sha256"] = json!(CAPTURE_SOURCE_SHA);
	report["math_profile_sha256"] = json!(MATH_PROFILE_SHA);
	report["capture_input_cross_bindings_checked"] = json!(true);
	Ok(report)
}

fn add_square(sum: &mut Integer, value: &Integer) -> Result<()> {
	*sum = sum.checked_add(&value.checked_mul(value)?)?;
	Ok(())
}

fn min_assign(previous: &mut Option<Ratio>, value: &Ratio) -> Result<()> {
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
		.map(|v| v.unwrap_or(Value::Null))
}

pub(crate) fn run(model: &Admitted, hidden: &[Vec<Word>]) -> Result<Value> {
	ensure!(
		model.a.len() == 64 && model.b.len() == 2 && model.w2.len() == 512 && model.b2.len() == 2,
		"complete readout shape"
	);
	ensure!(
		!hidden.is_empty()
			&& hidden.len() == model.inputs.len()
			&& hidden.iter().all(|h| h.len() == 256),
		"whole fixed representation"
	);
	let a_squared = sum_squares(&model.a, 149)?;
	let b_squared = sum_squares(&model.b, 149)?;
	let one = Ratio::small(1, 1)?;
	ensure!(
		a_squared.cmp(&one)? != Ordering::Greater && b_squared.cmp(&one)? != Ordering::Greater,
		"current reference violates factor norm cap one"
	);
	let delta_squared = a_squared.mul(&b_squared)?;
	let base_squared = sum_squares(&model.w2, 24)?;
	let w = model
		.w2
		.iter()
		.map(|x| x.large_fixed(24))
		.collect::<Result<Vec<_>>>()?;
	let bias = model
		.b2
		.iter()
		.map(|x| x.large_fixed(24))
		.collect::<Result<Vec<_>>>()?;
	let a = model
		.a
		.iter()
		.map(|x| x.large_fixed(149))
		.collect::<Result<Vec<_>>>()?;
	let b = model
		.b
		.iter()
		.map(|x| x.large_fixed(149))
		.collect::<Result<Vec<_>>>()?;
	let mut current_matrix_squared = Integer::zero();
	let mut c = Vec::with_capacity(128);
	for value in &b {
		for x in &a {
			c.push(value.checked_mul(x)?);
		}
	}
	for row in 0..2 {
		for j in 0..256 {
			let mut value = w[row * 256 + j].checked_shl(298 - 24)?;
			if j < 64 {
				value = value.checked_add(&c[row * 64 + j])?;
			}
			add_square(&mut current_matrix_squared, &value)?;
		}
	}
	let current_squared = Ratio::dyadic(current_matrix_squared, 596)?;
	let original_radius = Ratio::small(sqrt_upper(&base_squared, NORM_GRID)?, NORM_GRID * 200)?;
	let current_radius = Ratio::small(sqrt_upper(&current_squared, NORM_GRID)?, NORM_GRID * 200)?;
	let gamma = Ratio::small(K, (1u64 << 24) - K)?;
	let epsilon = Ratio::new(
		Integer::from_u64(K),
		Integer::from_u64((1u64 << 24) - K).checked_shl(126)?,
	)?;
	let sqrt2 = Ratio::small(99, 70)?;
	ensure!(
		sqrt2.mul(&sqrt2)?.cmp(&Ratio::small(2, 1)?)? == Ordering::Greater,
		"sqrt2 upper bound"
	);
	let mut rows = Vec::new();
	let (mut original_min, mut current_min) = (None, None);
	let (mut all_original, mut all_current) = (true, true);
	let coordinate_cap = Integer::from_u64(1).checked_shl(181)?;
	for (index, words) in hidden.iter().enumerate() {
		let h = words
			.iter()
			.map(|x| x.large_fixed(149))
			.collect::<Result<Vec<_>>>()?;
		ensure!(
			h.iter().all(|x| x.abs() <= coordinate_cap),
			"hidden coordinate exceeds fixed-H arithmetic profile"
		);
		let h_squared = sum_squares(&words[..64], 149)?;
		let h_cap_integer = sqrt_upper(&h_squared, NORM_GRID)?;
		let h_cap = Ratio::small(h_cap_integer, NORM_GRID)?;
		let mut abs_sums = Vec::new();
		let mut errors = Vec::new();
		let mut base_outputs = Vec::new();
		for r in 0..2 {
			let mut output = bias[r].checked_shl(149)?;
			let mut absolute = output.abs();
			for j in 0..256 {
				let product = w[r * 256 + j].checked_mul(&h[j])?;
				output = output.checked_add(&product)?;
				absolute = absolute.checked_add(&product.abs())?;
			}
			let u = Ratio::dyadic(absolute, 173)?;
			errors.push(gamma.mul(&u.add(&h_cap)?)?.add(&epsilon)?);
			abs_sums.push(u);
			base_outputs.push(output);
		}
		let margin_integer = base_outputs[0].checked_sub(&base_outputs[1])?;
		let original_margin = Ratio::dyadic(margin_integer.clone(), 173)?;
		let mut current_margin_integer = margin_integer.checked_shl(447 - 173)?;
		for j in 0..64 {
			current_margin_integer = current_margin_integer
				.checked_add(&c[j].checked_sub(&c[64 + j])?.checked_mul(&h[j])?)?;
		}
		let current_margin = Ratio::dyadic(current_margin_integer, 447)?;
		let original_loss = sqrt2.mul(&h_cap)?.mul(&original_radius)?;
		let current_loss = sqrt2.mul(&h_cap)?.mul(&current_radius)?;
		let combined_error = errors[0].add(&errors[1])?;
		let original_remaining = original_margin.sub(&original_loss)?.sub(&combined_error)?;
		let current_remaining = current_margin.sub(&current_loss)?.sub(&combined_error)?;
		all_original &= original_remaining.positive();
		all_current &= current_remaining.positive();
		min_assign(&mut original_min, &original_remaining)?;
		min_assign(&mut current_min, &current_remaining)?;
		rows.push(json!({"index":index,"editable_hidden_norm_squared":h_squared.json()?,
			"editable_hidden_norm_cap_numerator":h_cap_integer,"editable_hidden_norm_cap_denominator":NORM_GRID,
			"base_absolute_monomial_sums":[abs_sums[0].json()?,abs_sums[1].json()?],
			"logit_rounding_error_upper":[errors[0].json()?,errors[1].json()?],
			"original_center_real_margin":original_margin.json()?,"current_center_real_margin":current_margin.json()?,
			"original_ball_margin_loss_upper":original_loss.json()?,"current_ball_margin_loss_upper":current_loss.json()?,
			"original_family_remaining_margin":original_remaining.json()?,"current_family_remaining_margin":current_remaining.json()?,
			"original_family_action_zero_proved":original_remaining.positive(),"current_family_action_zero_proved":current_remaining.positive()}));
	}
	Ok(
		json!({"schema":"hepta.laya.act.factor-f32-fixed-h-certificate.v1",
		"outcome":if all_original && all_current {"CONDITIONALLY_PROVED_BOTH_FIXED_H_FAMILIES"} else {"INCONCLUSIVE"},
		"mathematical_scope":"fixed captured F32 H; exact real BA balls; rank1 P64; each factor norm<=1; at most644 RNE32 gradual-underflow expression primitives",
		"identities":model.identities,"rows":rows,"original_family_all_rows_proved":all_original,"current_family_all_rows_proved":all_current,
		"original_minimum_remaining_margin":optional_ratio(&original_min)?,"current_minimum_remaining_margin":optional_ratio(&current_min)?,
		"current_reference_a_norm_squared":a_squared.json()?,"current_reference_b_norm_squared":b_squared.json()?,
		"current_reference_exact_ba_norm_squared":delta_squared.json()?,"original_matrix_norm_squared":base_squared.json()?,
		"current_exact_matrix_norm_squared":current_squared.json()?,"original_radius_upper":original_radius.json()?,"current_radius_upper":current_radius.json()?,
		"current_reference_inside_original_exact_ball":delta_squared.cmp(&base_squared.mul(&Ratio::small(1,40000)?)?)? != Ordering::Greater,
		"gamma_644":gamma.json()?,"underflow_error_upper":epsilon.json()?,"relative_matrix_radius":Ratio::small(1,200)?.json()?,
		"sqrt2_upper":sqrt2.json()?,"factor_norm_cap_is_new_profile_constraint":true,"hidden_coordinate_cap_is_interface_constraint":true,
		"primitive_rounding_expression_conformance_assumed":true,"backend_expression_conformance_formally_proved":false,
		"capture_execution_authenticated_by_native":false,"hidden_origin_independently_recomputed_by_native":false,
		"deployed_f64_norm_report_filter_equivalence_proved":false,"stored_f32_effective_matrix_ball_certified":false,
		"joint_scorer_or_representation_edits_covered":false,"full_321m_model_inference_or_universal_no_go":false,
		"work":{"integer_only_readout_bounds":hidden.len(),"new_neural_forward_calls":0,"new_gelu_calls":0,"gradient_calls":0,"candidate_edits":0},
		"source_modified":false,"production_eligible":false,"durable_receipt":false}),
	)
}

#[cfg(test)]
#[path = "factor_f32_tests.rs"]
mod tests;
