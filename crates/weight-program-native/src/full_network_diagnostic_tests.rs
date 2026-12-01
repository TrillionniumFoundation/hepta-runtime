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

//! Manufactured complete-model binding, scope and component-copy controls.
use super::*;
use crate::{request, transaction};

fn source() -> Value {
	let mut w1 = vec![vec![0.; 85]; 48];
	w1[0][0] = 1.;
	w1[0][2] = -0.;
	let mut w2 = vec![vec![0.; 48]; 4];
	w2[0][47] = 4.;
	w2[1][1] = -0.;
	json!({
		"schema":"joint-policy-v1","family":"renewal","n_grid":31,
		"public_dimensions":43,"head_dimensions":[85,48,4],"parameter_count":4332,"fit":11,
		"network":{"w1":w1,"b1":vec![0.;48],"w2":w2,"b2":[0.8,0.,0.,0.5]},
		"physics":{"negative_zero":-0.0,"subnormal":f64::from_bits(1)},
		"metadata":{"revision":u64::MAX,"label":"manufactured diagnostic control"}
	})
}
fn checkpoint(value: &Value) -> Value {
	let bytes = serde_json::to_vec(value).unwrap();
	json!({"sha256":encoding::sha(&bytes),"bytes_hex":encoding::hex(&bytes)})
}
fn image(checkpoint: &Value) -> FullImage {
	let raw = encoding::unhex(
		checkpoint["bytes_hex"].as_str().unwrap(),
		crate::admission::MAX_CHECKPOINT_BYTES,
	)
	.unwrap();
	FullImage::from_bytes(raw, checkpoint["sha256"].as_str().unwrap()).unwrap()
}
fn packet(actions: &[u8], single: bool) -> Vec<u8> {
	let n = actions.len() as u32;
	let mut raw = hepta_exact_core::wire::MAGIC.to_vec();
	raw.extend(n.to_le_bytes());
	raw.extend(0u32.to_le_bytes());
	raw.extend([1, 0, 0, 0]);
	for i in 0..n {
		raw.extend(i.to_le_bytes());
	}
	for i in 0..n {
		let tick = if i == 2 { 6 } else { i as u8 };
		let mask = if i == 0 && !single { 0x33 } else { 0x31 };
		raw.extend([tick, mask, 0, 0]);
		let payoff = if single {
			0.5
		} else {
			[0.25, 0.5, 0.75][i as usize]
		};
		for a in 0..6 {
			let value = if a == 4 {
				-payoff
			} else if a == 5 {
				payoff
			} else {
				0.
			};
			raw.extend(f64::to_le_bytes(value));
		}
		for a in 1..=3 {
			if i == 0 && a == 1 && !single {
				raw.extend([1, 0, 0, 0]);
				raw.extend(1f64.to_le_bytes());
				raw.extend(1u32.to_le_bytes());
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
	let current = image(&input["current"]);
	let anchor = image(&input["anchor"]);
	let e = &mut input["evidence"];
	let ids = e["state_ids"].as_array().unwrap();
	let parts: Vec<_> = ids
		.iter()
		.map(|id| id.as_str().unwrap().as_bytes())
		.collect();
	let state_sha = encoding::framed_sha("hepta.weight.state-sequence.v1", &parts);
	let n = ids.len() as u64;
	e["state_order_sha256"] = json!(state_sha);
	e["feature_binding_sha256"] = json!(encoding::framed_sha(
		BINDING_DOMAIN,
		&[
			FEATURE_PROFILE.as_bytes(),
			baseline.model.sha().as_bytes(),
			current.model.sha().as_bytes(),
			anchor.model.sha().as_bytes(),
			current.fixed_identity.as_bytes(),
			e["graph_sha256"].as_str().unwrap().as_bytes(),
			state_sha.as_bytes(),
			e["feature_sha256"].as_str().unwrap().as_bytes(),
			&n.to_le_bytes()
		]
	));
}
fn input(single: bool) -> Value {
	let baseline = source();
	let mut current = baseline.clone();
	let mut anchor = baseline.clone();
	anchor["network"]["w1"][0][3] = json!(1.);
	if single {
		current["network"]["b2"][3] = json!(-0.5);
	} else {
		current["network"]["w2"][3][0] = json!(0.5);
		current["network"]["b2"][3] = json!(0.);
		current["network"]["b2"][0] = json!(0.7);
		current["network"]["w2"][1][1] = json!(0.);
	}
	let policy = if single { vec![5] } else { vec![1, 5, 5] };
	let wire = packet(&policy, single);
	let mut raw = Vec::new();
	for i in 0..policy.len() {
		let mut row = [0f64; 85];
		row[0] = if i == 2 { -1. } else { 1. };
		for x in row {
			raw.extend(x.to_le_bytes());
		}
	}
	let mut request = json!({
		"operation":"diagnose_neuron_charge244_fixed_b_q_family",
		"baseline":checkpoint(&baseline),"current":checkpoint(&current),"anchor":checkpoint(&anchor),
		"include_component_plans":true,
		"evidence":{"graph_wire_hex":encoding::hex(&wire),"graph_sha256":encoding::sha(&wire),
			"feature_f64_le_hex":encoding::hex(&raw),"feature_sha256":encoding::sha(&raw),
			"state_ids":(0..policy.len()).map(|i|format!("{i:064x}")).collect::<Vec<_>>(),
			"state_order_sha256":"","feature_binding_sha256":""}});
	rebind(&mut request);
	request
}
fn run(input: &Value) -> Result<Value> {
	transaction::run(request::parse(&serde_json::to_vec(input).unwrap())?)
}

#[test]
fn root_recovery_and_all_state_no_go_are_distinct() {
	let input = input(false);
	let result = run(&input).unwrap();
	assert_eq!(result["status"], "CERTIFICATE_COMPUTED");
	assert_eq!(result["q_only_root_floor_impossible"], false);
	assert_eq!(
		result["q_only_strict_root_improvement_over_baseline_impossible"],
		true
	);
	assert_eq!(result["q_only_all_state_baseline_floor_impossible"], true);
	assert_eq!(
		result["upper_vs_baseline"]["below_baseline_state_indices"],
		json!([2])
	);
	assert_eq!(result["allowed_action_masks"], json!([0x22, 0x20, 0x10]));
	assert_eq!(result["upper_witness_policy"], json!([1, 5, 4]));
	assert_eq!(result["work"]["hidden_forward_rows"], 3);
	assert_eq!(result["work"]["head_forward_rows"], 6);
	assert_eq!(result["work"]["exact_policy_evaluations"], 2);
	assert_eq!(result["work"]["exact_restricted_maximizations"], 1);
	assert_eq!(result["source_modified"], false);
	assert_eq!(result["automatic_rollback_executed"], false);
	assert_eq!(result["production_eligible"], false);
}

#[test]
fn wrong_fixed_terminal_excludes_every_q_and_does_not_gain_free_stop() {
	let result = run(&input(true)).unwrap();
	assert_eq!(result["current_terminal_winners"], json!([4]));
	assert_eq!(result["allowed_action_masks"], json!([0x10]));
	assert_eq!(
		result["upper_values"],
		json!([{"coefficient_hex":"-1","exponent":-1}])
	);
	assert_eq!(result["q_only_root_floor_impossible"], true);
	assert_eq!(result["q_only_all_state_baseline_floor_impossible"], true);
}

#[test]
fn half_belief_ties_retain_stop_and_complete_maximizer_ties() {
	let mut input = input(false);
	for name in ["baseline", "current", "anchor"] {
		let mut v = image(&input[name]).value;
		v["network"]["w2"][3][0] = json!(0.);
		v["network"]["b2"][3] = json!(-0.);
		input[name] = checkpoint(&v);
	}
	let wire = packet(&[1, 0, 0], false);
	input["evidence"]["graph_wire_hex"] = json!(encoding::hex(&wire));
	input["evidence"]["graph_sha256"] = json!(encoding::sha(&wire));
	rebind(&mut input);
	let result = run(&input).unwrap();
	assert_eq!(result["current_terminal_winners"], json!([0, 0, 0]));
	assert_eq!(result["allowed_action_masks"], json!([3, 1, 1]));
	assert_eq!(result["upper_optimal_tie_masks"], json!([3, 1, 1]));
	assert_eq!(result["upper_witness_policy"], json!([0, 0, 0]));
	assert_eq!(
		result["current_terminal_score_words_order_0_4_5"][0],
		json!(["0000000000000000", "0000000000000000", "0000000000000000"])
	);
}

#[test]
fn component_copies_keep_signed_zero_and_use_the_original_anchor_ball() {
	let input = input(false);
	let result = run(&input).unwrap();
	let baseline = image(&input["baseline"]);
	let current = image(&input["current"]);
	for (i, expected_q, expected_b) in [
		(
			0,
			&baseline.parameters[1].words()[..147],
			&current.parameters[1].words()[147..],
		),
		(
			1,
			&current.parameters[1].words()[..147],
			&baseline.parameters[1].words()[147..],
		),
	] {
		let plan = &result["component_plans"][i];
		let candidate = FullImage::from_bytes(
			encoding::unhex(
				plan["candidate_checkpoint_hex"].as_str().unwrap(),
				crate::admission::MAX_CHECKPOINT_BYTES,
			)
			.unwrap(),
			plan["candidate_checkpoint_sha256"].as_str().unwrap(),
		)
		.unwrap();
		assert_eq!(&candidate.parameters[1].words()[..147], expected_q);
		assert_eq!(&candidate.parameters[1].words()[147..], expected_b);
		assert_eq!(candidate.parameters[0], current.parameters[0]);
		current.same_family(&candidate).unwrap();
		assert_eq!(plan["original_anchor_budget_pass"], true);
		assert_eq!(plan["orthogonal_zero_anchor_subset_theorem_applies"], true);
		assert_eq!(plan["quality_verified"], false);
		assert_eq!(plan["accepted"], false);
	}
	assert_eq!(baseline.parameters[1].words()[50], (-0f64).to_bits());
	assert_eq!(current.parameters[1].words()[50], 0);
	assert_ne!(input["baseline"]["sha256"], input["anchor"]["sha256"]);
}

#[test]
fn two_feasible_nonanchor_components_may_combine_outside_the_original_ball() {
	let mut input = input(false);
	let mut anchor = source();
	anchor["network"]["b2"][3] = json!(0.);
	anchor["network"]["w1"][0][3] = json!(1.);
	let mut baseline = anchor.clone();
	baseline["network"]["w1"][0][3] = json!(0.);
	baseline["network"]["b2"][0] = json!(2.7);
	let mut current = anchor.clone();
	current["network"]["w1"][0][3] = json!(0.);
	current["network"]["b2"][3] = json!(1.9);
	input["baseline"] = checkpoint(&baseline);
	input["current"] = checkpoint(&current);
	input["anchor"] = checkpoint(&anchor);
	let wire = packet(&[1, 0, 0], false);
	input["evidence"]["graph_wire_hex"] = json!(encoding::hex(&wire));
	input["evidence"]["graph_sha256"] = json!(encoding::sha(&wire));
	rebind(&mut input);
	let result = run(&input).unwrap();
	assert_eq!(
		result["component_plans"][0]["original_anchor_budget_pass"],
		false
	);
	assert_eq!(
		result["component_plans"][0]["orthogonal_zero_anchor_subset_theorem_applies"],
		false
	);
	assert_eq!(
		result["component_plans"][1]["original_anchor_budget_pass"],
		true
	);
}

#[test]
fn detached_caches_policy_trunk_binding_and_overbudget_models_fail_closed() {
	let good = input(false);
	let mut foreign = good.clone();
	foreign["evidence"]["hidden_f64_le_hex"] = json!("00");
	assert!(run(&foreign).is_err());
	let mut foreign = good.clone();
	foreign["evidence"]["state_ids"][1] = json!("f".repeat(64));
	assert!(run(&foreign).is_err());
	let mut foreign = good.clone();
	let wire = packet(&[0, 5, 5], false);
	foreign["evidence"]["graph_wire_hex"] = json!(encoding::hex(&wire));
	foreign["evidence"]["graph_sha256"] = json!(encoding::sha(&wire));
	rebind(&mut foreign);
	assert!(run(&foreign)
		.unwrap_err()
		.to_string()
		.contains("baseline policy"));
	let mut foreign = good.clone();
	let mut v = image(&foreign["current"]).value;
	v["network"]["w1"][0][3] = json!(1.);
	foreign["current"] = checkpoint(&v);
	rebind(&mut foreign);
	assert!(run(&foreign)
		.unwrap_err()
		.to_string()
		.contains("identical complete trunks"));
	let mut foreign = good.clone();
	let mut v = image(&foreign["current"]).value;
	v["network"]["b2"][0] = json!(100.);
	foreign["current"] = checkpoint(&v);
	rebind(&mut foreign);
	assert!(run(&foreign)
		.unwrap_err()
		.to_string()
		.contains("original anchor budgets"));
	let mut foreign = good;
	foreign["evidence"]["feature_binding_sha256"] = json!("0".repeat(64));
	assert!(run(&foreign).is_err());
}

#[test]
fn optional_plans_do_not_turn_certificates_into_quality_acceptance() {
	let mut input = input(false);
	input["include_component_plans"] = json!(false);
	let result = run(&input).unwrap();
	assert_eq!(result["component_plans"], json!([]));
	assert_eq!(result["work"]["private_candidate_materializations"], 0);
	assert_eq!(result["shared_q147_realizability_proved"], false);
	assert_eq!(result["feature_origin_authenticated_here"], false);
}
