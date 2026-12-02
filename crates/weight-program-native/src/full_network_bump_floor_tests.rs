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

//! Manufactured complete-model, source binding and fixed-B bump-floor interface controls.
use super::*;
use crate::{request, transaction};

fn source() -> Value {
	let mut w1 = vec![vec![0.; 85]; 48];
	w1[0][0] = 1.;
	w1[0][2] = -0.;
	let mut w2 = vec![vec![0.; 48]; 4];
	w2[0][47] = 4.;
	json!({"schema":"joint-policy-v1","family":"renewal","n_grid":31,
		"public_dimensions":43,"head_dimensions":[85,48,4],"parameter_count":4332,"fit":11,
		"network":{"w1":w1,"b1":vec![0.;48],"w2":w2,"b2":[0.8,0.,0.,0.5]},
		"physics":{"negative_zero":-0.,"subnormal":f64::from_bits(1)},
		"metadata":{"revision":u64::MAX,"label":"manufactured bump-floor control"}})
}

fn checkpoint(value: &Value) -> Value {
	let raw = serde_json::to_vec(value).unwrap();
	json!({"sha256":encoding::sha(&raw),"bytes_hex":encoding::hex(&raw)})
}

fn image(checkpoint: &Value) -> FullImage {
	FullImage::admit(&serde_json::from_value(checkpoint.clone()).unwrap()).unwrap()
}

fn packet(actions: &[u8], branched: bool) -> Vec<u8> {
	let n = actions.len() as u32;
	let mut raw = hepta_exact_core::wire::MAGIC.to_vec();
	raw.extend(n.to_le_bytes());
	raw.extend(0u32.to_le_bytes());
	raw.extend([1, 0, 0, 0]);
	for i in 0..n {
		raw.extend(i.to_le_bytes());
	}
	for i in 0..n {
		let is_root = branched && i == 0;
		let tick = if i == 0 {
			0
		} else if branched {
			1
		} else {
			6
		};
		raw.extend([tick, if is_root { 0x37 } else { 0x31 }, 0, 0]);
		let payoff = if branched {
			[0.25, 0.5, 0.75][i as usize]
		} else {
			0.5
		};
		for a in 0..6 {
			let v = if a == 4 {
				-payoff
			} else if a == 5 {
				payoff
			} else {
				0.
			};
			raw.extend(f64::to_le_bytes(v));
		}
		for a in 1..=3 {
			if is_root && a < 3 {
				raw.extend([1, 0, 0, 0]);
				raw.extend(1f64.to_le_bytes());
				raw.extend((a as u32).to_le_bytes());
				raw.extend(0f64.to_le_bytes());
			} else {
				raw.extend([0, 0, 0, 0]);
			}
		}
	}
	raw.extend(actions);
	raw
}

fn rebind(input: &mut Value) {
	let baseline = image(&input["baseline"]);
	let anchor = image(&input["anchor"]);
	let e = &mut input["evidence"];
	let ids = e["state_ids"].as_array().unwrap();
	let parts: Vec<_> = ids.iter().map(|x| x.as_str().unwrap().as_bytes()).collect();
	let state_sha = encoding::framed_sha("hepta.weight.state-sequence.v1", &parts);
	let n = ids.len() as u64;
	let numeric = numeric_digest(&rounding::check_numeric_profile().unwrap());
	e["state_order_sha256"] = json!(state_sha);
	e["numeric_profile_sha256"] = json!(numeric);
	e["feature_binding_sha256"] = json!(encoding::framed_sha(
		BINDING_DOMAIN,
		&[
			FEATURE_PROFILE.as_bytes(),
			HEAD_PROFILE.as_bytes(),
			FLOOR_PROFILE.as_bytes(),
			MaskProfile::FixedBWholeQCoverV1.name().as_bytes(),
			baseline.model.sha().as_bytes(),
			anchor.model.sha().as_bytes(),
			baseline.fixed_identity.as_bytes(),
			e["graph_sha256"].as_str().unwrap().as_bytes(),
			state_sha.as_bytes(),
			e["feature_sha256"].as_str().unwrap().as_bytes(),
			e["z_sha256"].as_str().unwrap().as_bytes(),
			numeric.as_bytes(),
			&n.to_le_bytes(),
		]
	));
}
fn set_z(input: &mut Value, words: &[u64]) {
	let raw: Vec<_> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
	input["evidence"]["z_f64_le_hex"] = json!(encoding::hex(&raw));
	input["evidence"]["z_sha256"] = json!(encoding::sha(&raw));
	rebind(input);
}
fn set_wire(input: &mut Value, wire: &[u8]) {
	input["evidence"]["graph_wire_hex"] = json!(encoding::hex(wire));
	input["evidence"]["graph_sha256"] = json!(encoding::sha(wire));
	rebind(input);
}
fn input() -> Value {
	let baseline = source();
	let mut anchor = baseline.clone();
	anchor["network"]["w1"][0][3] = json!(1.);
	let wire = packet(&[1, 5, 5], true);
	let features = vec![0u8; 3 * 85 * 8];
	let mut request = json!({"operation":"compile_neuron_charge244_bump_floor",
		"baseline":checkpoint(&baseline),"anchor":checkpoint(&anchor),
		"evidence":{"graph_wire_hex":encoding::hex(&wire),"graph_sha256":encoding::sha(&wire),
			"feature_f64_le_hex":encoding::hex(&features),"feature_sha256":encoding::sha(&features),
			"state_ids":(0..3).map(|i|format!("{i:064x}")).collect::<Vec<_>>(),
			"state_order_sha256":"","numeric_profile_sha256":"","feature_binding_sha256":"",
			"z_f64_le_hex":"","z_sha256":"","mask_profile":"fixed_b_whole_q_cover_v1"}});
	set_z(&mut request, &[0.125f64.to_bits(), 0, 0]);
	request
}
fn run(input: &Value) -> Result<Value> {
	transaction::run(request::parse(&serde_json::to_vec(input).unwrap())?)
}

#[test]
fn native_baseline_and_all_exact_margins_compile_without_accepting_weights() {
	let result = run(&input()).unwrap();
	assert_eq!(result["status"], "SUFFICIENT_ACTION_CERTIFICATE_COMPUTED");
	assert_eq!(result["baseline_actions"], json!([1, 5, 5]));
	assert_eq!(
		result["floor_values"][0],
		json!({"coefficient_hex":"5","exponent":-3})
	);
	assert_eq!(
		result["action_margins"][0][2],
		json!({"coefficient_hex":"1","exponent":-3})
	);
	assert_eq!(result["safe_action_masks"], json!([4, 32, 32]));
	assert_eq!(result["safe_fixed_b_action_masks"], json!([4, 32, 32]));
	assert_eq!(result["witness_action_by_state"], json!([2, 5, 5]));
	assert_eq!(result["work"]["hidden_forward_rows"], 3);
	assert_eq!(result["work"]["head_forward_rows"], 3);
	assert_eq!(result["work"]["exact_policy_evaluations"], 1);
	assert_eq!(result["work"]["safe_action_rows"], 11);
	assert_eq!(result["work"]["candidate_materializations"], 0);
	for name in [
		"accepted",
		"source_modified",
		"production_eligible",
		"shared_q147_realizability_proved",
		"feature_origin_authenticated_here",
		"full_value_floor_family_no_go",
	] {
		assert_eq!(result[name], false);
	}
}

#[test]
fn fixed_terminal_ties_choose_stop_and_cover_can_remove_every_raw_safe_action() {
	let mut request = input();
	for role in ["baseline", "anchor"] {
		let mut model = image(&request[role]).value;
		model["network"]["b2"] = json!([0., 0., 0., -0.]);
		request[role] = checkpoint(&model);
	}
	set_wire(&mut request, &packet(&[0, 0, 0], true));
	set_z(&mut request, &[0, 0, 0]);
	let zero = run(&request).unwrap();
	assert_eq!(zero["fixed_terminal_winners"], json!([0, 0, 0]));
	assert_eq!(zero["fixed_b_whole_q_action_cover"], json!([7, 1, 1]));
	assert_eq!(zero["safe_fixed_b_action_masks"], json!([7, 1, 1]));
	assert_eq!(
		zero["terminal_score_words_order_0_4_5"][0],
		json!(vec!["0000000000000000"; 3])
	);
	set_z(&mut request, &[0.125f64.to_bits(), 0, 0]);
	let raised = run(&request).unwrap();
	assert_eq!(raised["safe_action_masks"][0], 32);
	assert_eq!(raised["safe_fixed_b_action_masks"][0], 0);
	assert_eq!(
		raised["status"],
		"UNAVAILABLE_IN_THIS_SUFFICIENT_ACTION_FAMILY"
	);
	assert_eq!(raised["raw_empty_state_indices"], json!([]));
	assert_eq!(raised["fixed_b_empty_state_indices"], json!([0]));
	assert_eq!(raised["witness_action_by_state"][0], Value::Null);
	assert_eq!(raised["all_state_floor_abstract_policy_certified"], false);
	assert_eq!(raised["full_value_floor_family_no_go"], false);
}

#[test]
fn signed_zero_bumps_have_equal_exact_semantics_but_distinct_bindings() {
	let mut request = input();
	set_z(&mut request, &[0, 0, 0]);
	let positive = run(&request).unwrap();
	set_z(&mut request, &[1u64 << 63, 0, 0]);
	let negative = run(&request).unwrap();
	for key in [
		"baseline_values",
		"floor_values",
		"action_values",
		"action_margins",
		"safe_fixed_b_action_masks",
	] {
		assert_eq!(positive[key], negative[key]);
	}
	assert_ne!(positive["z_sha256"], negative["z_sha256"]);
	assert_ne!(
		positive["feature_binding_sha256"],
		negative["feature_binding_sha256"]
	);
}

#[test]
fn supplied_intermediate_values_and_unregistered_mask_profiles_are_rejected() {
	for field in [
		"hidden_f64_le_hex",
		"scores",
		"baseline_values",
		"floor_values",
		"action_margins",
		"teacher",
	] {
		let mut request = input();
		request["evidence"][field] = json!([]);
		assert!(run(&request).is_err());
	}
	let mut request = input();
	request["evidence"]["mask_profile"] = json!("all_actions_unchecked");
	assert!(run(&request).is_err());
}

#[test]
fn invalid_complete_bump_words_fail_before_native_forward() {
	for words in [
		vec![0, 0],
		vec![0, 0, 0, 0],
		vec![(-0.125f64).to_bits(), 0, 0],
		vec![f64::NAN.to_bits(), 0, 0],
		vec![4f64.to_bits() + 1, 0, 0],
	] {
		let mut request = input();
		set_z(&mut request, &words);
		let baseline = image(&request["baseline"]);
		let anchor = image(&request["anchor"]);
		let e: Evidence = serde_json::from_value(request["evidence"].clone()).unwrap();
		assert!(admit_evidence(
			&baseline,
			&anchor,
			&e,
			&rounding::check_numeric_profile().unwrap()
		)
		.is_err());
		assert!(run(&request).is_err());
	}
}

#[test]
fn every_input_identity_and_fixed_b_word_including_signed_zero_is_checked() {
	for field in [
		"graph_sha256",
		"feature_sha256",
		"state_order_sha256",
		"numeric_profile_sha256",
		"z_sha256",
		"feature_binding_sha256",
	] {
		let mut request = input();
		request["evidence"][field] = json!("f".repeat(64));
		assert!(run(&request).is_err());
	}
	let mut request = input();
	request["baseline"]["sha256"] = json!("0".repeat(64));
	assert!(run(&request).is_err());
	let mut request = input();
	let mut model = image(&request["anchor"]).value;
	model["network"]["w2"][3][1] = json!(-0.);
	request["anchor"] = checkpoint(&model);
	rebind(&mut request);
	assert!(run(&request)
		.unwrap_err()
		.to_string()
		.contains("fixed original-anchor B49"));
	let mut request = input();
	let mut model = image(&request["anchor"]).value;
	model["physics"]["negative_zero"] = json!(0.);
	request["anchor"] = checkpoint(&model);
	rebind(&mut request);
	assert!(run(&request).is_err());
}

#[test]
fn illegal_mask_bits_ticks_edges_and_wrong_original_policy_fail_closed() {
	for (offset, value) in [(32, 7), (33, 0xb7), (33, 0x31)] {
		let mut request = input();
		let mut wire = packet(&[1, 5, 5], true);
		wire[offset] = value;
		set_wire(&mut request, &wire);
		assert!(run(&request).is_err());
	}
	let mut request = input();
	set_wire(&mut request, &packet(&[0, 5, 5], true));
	assert!(run(&request)
		.unwrap_err()
		.to_string()
		.contains("baseline policy differs"));
}

#[test]
fn budgets_unique_states_and_finite_features_remain_required() {
	let mut request = input();
	let mut model = image(&request["baseline"]).value;
	model["network"]["b2"][0] = json!(100.);
	request["baseline"] = checkpoint(&model);
	rebind(&mut request);
	assert!(run(&request)
		.unwrap_err()
		.to_string()
		.contains("original anchor budgets"));
	let mut request = input();
	request["evidence"]["state_ids"][1] = request["evidence"]["state_ids"][0].clone();
	rebind(&mut request);
	assert!(run(&request).is_err());
	let mut request = input();
	let mut raw = vec![0u8; 3 * 85 * 8];
	raw[..8].copy_from_slice(&f64::NAN.to_le_bytes());
	request["evidence"]["feature_f64_le_hex"] = json!(encoding::hex(&raw));
	request["evidence"]["feature_sha256"] = json!(encoding::sha(&raw));
	rebind(&mut request);
	assert!(run(&request).is_err());
}
