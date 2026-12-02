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

//! Manufactured complete-model, source binding and fixed-B GPI interface controls.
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
		"metadata":{"revision":u64::MAX,"label":"manufactured GPI control"}})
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
	let component = image(&input["component"]);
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
			baseline.model.sha().as_bytes(),
			component.model.sha().as_bytes(),
			anchor.model.sha().as_bytes(),
			component.fixed_identity.as_bytes(),
			e["graph_sha256"].as_str().unwrap().as_bytes(),
			state_sha.as_bytes(),
			e["feature_sha256"].as_str().unwrap().as_bytes(),
			numeric.as_bytes(),
			&n.to_le_bytes(),
		]
	));
}

fn input() -> Value {
	let baseline = source();
	let mut component = baseline.clone();
	component["network"]["b2"][1] = json!(0.9);
	let mut anchor = baseline.clone();
	anchor["network"]["w1"][0][3] = json!(1.);
	let wire = packet(&[1, 5, 5], true);
	let features = vec![0u8; 3 * 85 * 8];
	let mut request = json!({"operation":"compile_neuron_charge244_gpi",
		"baseline":checkpoint(&baseline),"component":checkpoint(&component),"anchor":checkpoint(&anchor),
		"evidence":{"graph_wire_hex":encoding::hex(&wire),"graph_sha256":encoding::sha(&wire),
			"feature_f64_le_hex":encoding::hex(&features),"feature_sha256":encoding::sha(&features),
			"state_ids":(0..3).map(|i|format!("{i:064x}")).collect::<Vec<_>>(),
			"state_order_sha256":"","numeric_profile_sha256":"","feature_binding_sha256":""}});
	rebind(&mut request);
	request
}

fn run(input: &Value) -> Result<Value> {
	transaction::run(request::parse(&serde_json::to_vec(input).unwrap())?)
}

#[test]
fn complete_models_native_actions_and_exact_floor_compile_without_candidate_acceptance() {
	let result = run(&input()).unwrap();
	assert_eq!(result["status"], "CERTIFICATE_COMPUTED");
	assert_eq!(result["baseline_actions"], json!([1, 5, 5]));
	assert_eq!(result["component_actions"], json!([2, 5, 5]));
	assert_eq!(result["teacher_actions"], json!([2, 5, 5]));
	assert_eq!(result["safe_action_masks"], json!([4, 32, 32]));
	assert_eq!(result["safe_fixed_b_action_masks"], json!([4, 32, 32]));
	assert_eq!(
		result["floor_values"][0],
		json!({"coefficient_hex":"3","exponent":-2})
	);
	assert_eq!(result["work"]["hidden_forward_rows"], 3);
	assert_eq!(result["work"]["head_forward_rows"], 6);
	assert_eq!(result["work"]["exact_policy_evaluations"], 2);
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
	assert_eq!(
		result["same_hidden_and_legal_mask_groups"][0]["state_indices"],
		json!([1, 2])
	);
}

#[test]
fn fixed_half_belief_ties_choose_stop_without_inventing_other_terminal_actions() {
	let mut request = input();
	for name in ["baseline", "component", "anchor"] {
		let mut model = image(&request[name]).value;
		model["network"]["b2"] = json!([0., 0., 0., -0.]);
		request[name] = checkpoint(&model);
	}
	let wire = packet(&[0, 0, 0], true);
	request["evidence"]["graph_wire_hex"] = json!(encoding::hex(&wire));
	request["evidence"]["graph_sha256"] = json!(encoding::sha(&wire));
	rebind(&mut request);
	let result = run(&request).unwrap();
	assert_eq!(result["fixed_terminal_winners"], json!([0, 0, 0]));
	assert_eq!(result["fixed_b_whole_q_action_cover"], json!([7, 1, 1]));
	assert_eq!(result["safe_fixed_b_action_masks"], json!([7, 1, 1]));
	assert_eq!(result["teacher_actions"], json!([0, 0, 0]));
	assert_eq!(
		result["terminal_score_words_order_0_4_5"][0],
		json!(vec!["0000000000000000"; 3])
	);
}

#[test]
fn supplied_hidden_scores_values_and_teachers_are_rejected_by_the_schema() {
	for field in ["hidden_f64_le_hex", "scores", "values", "teacher"] {
		let mut request = input();
		request["evidence"][field] = json!([]);
		assert!(run(&request).is_err());
	}
}

#[test]
fn fixed_original_b49_is_checked_by_words_including_negative_zero() {
	for (role, column, value) in [("component", 1, -0.), ("anchor", 2, 0.125)] {
		let mut request = input();
		let mut model = image(&request[role]).value;
		model["network"]["w2"][3][column] = json!(value);
		request[role] = checkpoint(&model);
		rebind(&mut request);
		assert!(run(&request)
			.unwrap_err()
			.to_string()
			.contains("fixed original-anchor B49"));
	}
}

#[test]
fn trunk_original_budget_and_all_other_semantics_fail_closed() {
	let mut request = input();
	let mut model = image(&request["component"]).value;
	model["network"]["w1"][0][3] = json!(1.);
	request["component"] = checkpoint(&model);
	rebind(&mut request);
	assert!(run(&request)
		.unwrap_err()
		.to_string()
		.contains("identical complete trunks"));
	let mut request = input();
	let mut model = image(&request["component"]).value;
	model["network"]["b2"][0] = json!(100.);
	request["component"] = checkpoint(&model);
	rebind(&mut request);
	assert!(run(&request)
		.unwrap_err()
		.to_string()
		.contains("original anchor budgets"));
	let mut request = input();
	let mut model = image(&request["component"]).value;
	model["physics"]["negative_zero"] = json!(0.);
	request["component"] = checkpoint(&model);
	rebind(&mut request);
	assert!(run(&request).is_err());
}

#[test]
fn numerical_model_state_and_feature_bindings_are_not_interchangeable() {
	for field in [
		"feature_sha256",
		"state_order_sha256",
		"numeric_profile_sha256",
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

#[test]
fn equal_hidden_groups_preserve_signed_zero_and_do_not_mix_legal_masks() {
	let (graph, _) = hepta_exact_core::wire::decode(&packet(&[1, 5, 5], true)).unwrap();
	let mut hidden = vec![[0.; 49]; 3];
	for row in &mut hidden {
		row[48] = 1.;
	}
	let (groups, conflict) = same_hidden_and_mask_groups(&hidden, &graph, &[2, 16, 32]).unwrap();
	assert!(conflict);
	assert_eq!(groups.len(), 1);
	assert_eq!(groups[0]["state_indices"], json!([1, 2]));
	hidden[2][0] = -0.;
	let (groups, conflict) = same_hidden_and_mask_groups(&hidden, &graph, &[2, 16, 32]).unwrap();
	assert!(!conflict);
	assert!(groups.is_empty());
}

#[test]
fn oversized_complete_graph_and_wrong_baseline_policy_are_rejected() {
	let mut request = input();
	let wire = packet(&[0, 5, 5], true);
	request["evidence"]["graph_wire_hex"] = json!(encoding::hex(&wire));
	request["evidence"]["graph_sha256"] = json!(encoding::sha(&wire));
	rebind(&mut request);
	assert!(run(&request)
		.unwrap_err()
		.to_string()
		.contains("baseline policy differs"));
	let mut request = input();
	let wire = packet(&vec![5; 513], false);
	request["evidence"]["graph_wire_hex"] = json!(encoding::hex(&wire));
	request["evidence"]["graph_sha256"] = json!(encoding::sha(&wire));
	rebind(&mut request);
	assert!(run(&request)
		.unwrap_err()
		.to_string()
		.contains("at most 512"));
}
