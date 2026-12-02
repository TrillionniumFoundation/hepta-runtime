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

//! Manufactured full-family controls; no original checkpoint or experimental graph.
use super::*;
use crate::{request, transaction};
use hepta_exact_core::{Graph, Node};

fn word(value: f64) -> String {
	format!("{:016x}", value.to_bits())
}

fn source() -> Vec<u8> {
	let mut w1 = vec![vec![0.; 85]; 48];
	w1[0][3] = 1.;
	w1[0][2] = -0.;
	let mut w2 = vec![vec![0.; 48]; 4];
	w2[0][0] = 4.;
	serde_json::to_vec(&json!({
		"schema":"joint-policy-v1","family":"renewal","n_grid":31,
		"public_dimensions":43,"head_dimensions":[85,48,4],
		"parameter_count":4332,"fit":11,
		"network":{"w1":w1,"b1":vec![0.;48],"w2":w2,"b2":vec![0.;4]},
		"physics":{"negative_zero":-0.0,"subnormal":f64::from_bits(1)},
		"metadata":{"revision":u64::MAX,"label":"manufactured control"}
	}))
	.unwrap()
}

fn checkpoint(bytes: &[u8]) -> Value {
	json!({"sha256":encoding::sha(bytes),"bytes_hex":encoding::hex(bytes)})
}

fn graph_packet(unreachable: bool) -> Vec<u8> {
	let n = if unreachable { 3u32 } else { 2u32 };
	let mut raw = hepta_exact_core::wire::MAGIC.to_vec();
	raw.extend(n.to_le_bytes());
	raw.extend(0u32.to_le_bytes());
	raw.extend([1, 0, 0, 0]);
	for index in 0..n {
		raw.extend(index.to_le_bytes());
	}
	for index in 0..n {
		let tick = if index == 2 { 6 } else { index as u8 };
		raw.extend([tick, if index == 0 { 0x33 } else { 0x31 }, 0, 0]);
		let terminal: f64 = match index {
			0 => -0.5,
			1 => 13. / 16.,
			_ => -13. / 16.,
		};
		for action in 0..6 {
			raw.extend((if action == 5 { terminal } else { 0. }).to_le_bytes());
		}
		for action in 1..=3 {
			if index == 0 && action == 1 {
				raw.extend([1, 0, 0, 0]);
				raw.extend(1f64.to_le_bytes());
				raw.extend(1u32.to_le_bytes());
				raw.extend(0f64.to_le_bytes());
			} else {
				raw.extend([0, 0, 0, 0]);
			}
		}
	}
	raw.push(1);
	raw.extend(vec![0; n as usize - 1]);
	raw
}

fn rebind_feature(input: &mut Value) {
	let bytes = encoding::unhex(
		input["parent"]["bytes_hex"].as_str().unwrap(),
		MAX_CHECKPOINT_BYTES,
	)
	.unwrap();
	let parent = FullImage::from_bytes(bytes, input["parent"]["sha256"].as_str().unwrap()).unwrap();
	let count = input["gate"]["state_ids"].as_array().unwrap().len() as u64;
	let binding = encoding::framed_sha(
		"hepta.weight.native-full-hidden-x85.v1",
		&[
			b"hepta.renewal.bound-supplied-x85.native-hidden.v1",
			input["parent"]["sha256"].as_str().unwrap().as_bytes(),
			input["anchor"]["sha256"].as_str().unwrap().as_bytes(),
			parent.fixed_identity.as_bytes(),
			input["gate"]["graph_sha256"].as_str().unwrap().as_bytes(),
			input["gate"]["state_order_sha256"]
				.as_str()
				.unwrap()
				.as_bytes(),
			input["gate"]["feature_sha256"].as_str().unwrap().as_bytes(),
			&count.to_le_bytes(),
		],
	);
	input["gate"]["feature_binding_sha256"] = json!(binding);
}

fn input(unreachable: bool, global: bool) -> Value {
	let bytes = source();
	let n = if unreachable { 3usize } else { 2usize };
	let graph = graph_packet(unreachable);
	let mut features = Vec::new();
	for _ in 0..n {
		for column in 0..85 {
			features.extend((if column == 3 { 1f64 } else { 0f64 }).to_le_bytes());
		}
	}
	let ids: Vec<_> = (0..n)
		.map(|index| encoding::sha(format!("full-state-{index}").as_bytes()))
		.collect();
	let parts: Vec<_> = ids.iter().map(|id| id.as_bytes()).collect();
	let state_sha = encoding::framed_sha("hepta.weight.state-sequence.v1", &parts);
	let mut input = json!({
		"operation":"transact_neuron_charge244",
		"parent":checkpoint(&bytes),"anchor":checkpoint(&bytes),
		"program":[
			{"target":"charge_column","rect":[0,48,0,1],"operation":{"opcode":"scale","factor_word":word(0.)}},
			{"target":"charge_column","rect":[0,48,0,1],"operation":{"opcode":"add","alpha_word":word(1.),"delta_words":vec![word(0.);48]}},
			{"target":"readout","rect":[3,4,48,49],"operation":{"opcode":"add","alpha_word":word(1.),"delta_words":[word(1.)]}},
			{"target":"readout","rect":[0,1,48,49],"operation":{"opcode":"add","alpha_word":word(1.),"delta_words":[word(0.5)]}}
		],
		"gate":{
			"graph_wire_hex":encoding::hex(&graph),"graph_sha256":encoding::sha(&graph),
			"feature_f64_le_hex":encoding::hex(&features),"feature_sha256":encoding::sha(&features),
			"state_ids":ids,"state_order_sha256":state_sha,"feature_binding_sha256":"",
			"minimum_gain_word":word(0.),"require_all_states_nondecreasing":global
		}
	});
	rebind_feature(&mut input);
	input
}

fn run(input: Value) -> Value {
	transaction::run(request::parse(&serde_json::to_vec(&input).unwrap()).unwrap()).unwrap()
}

fn assert_restored(result: &Value, source_hex: &Value) {
	assert_eq!(result["accepted"], false);
	assert_eq!(result["rollback_words_verified"], true);
	assert_eq!(result["rollback_complete_source_bytes_verified"], true);
	assert_eq!(result["final_checkpoint_hex"], *source_hex);
}

#[test]
fn full_native_hidden_edits_are_charged_and_strict_gain_accepts() {
	let input = input(false, true);
	let result = run(input.clone());
	assert_eq!(result["accepted"], true);
	assert_eq!(result["head_budget_pass"], true);
	assert_eq!(result["structure_budget_pass"], true);
	assert_eq!(result["gate"]["parent_actions"], json!([1, 0]));
	assert_eq!(result["gate"]["candidate_actions"], json!([1, 5]));
	assert_eq!(
		result["gate"]["root_gain"],
		json!({"coefficient_hex":"d","exponent":-4})
	);
	assert_ne!(
		result["gate"]["parent_hidden_f64_le_sha256"],
		result["gate"]["candidate_hidden_f64_le_sha256"]
	);
	assert_eq!(result["gate"]["hidden_forwards"], 4);
	assert_eq!(
		result["gate"]["candidate_hidden_reused_from_current_parent"],
		false
	);
	assert_eq!(result["gate"]["candidate_conditional_x3_invariance"], true);
	let old = source();
	let original = FullImage::from_bytes(old.clone(), &encoding::sha(&old)).unwrap();
	let final_bytes = encoding::unhex(
		result["final_checkpoint_hex"].as_str().unwrap(),
		MAX_CHECKPOINT_BYTES,
	)
	.unwrap();
	let child =
		FullImage::from_bytes(final_bytes, result["final_sha256"].as_str().unwrap()).unwrap();
	original.same_family(&child).unwrap();
	assert!(child.parameters[0].words().iter().all(|word| *word == 0));
	assert_ne!(result["final_checkpoint_hex"], input["parent"]["bytes_hex"]);
}

#[test]
fn head_only_transaction_reuses_current_hidden_and_preserves_full_quality_gate() {
	let mut request = input(false, true);
	request["program"].as_array_mut().unwrap().drain(..2);
	let result = run(request);
	assert_eq!(result["accepted"], true);
	assert_eq!(result["gate"]["parent_actions"], json!([1, 0]));
	assert_eq!(result["gate"]["candidate_actions"], json!([1, 5]));
	assert_eq!(result["gate"]["hidden_forwards"], 2);
	assert_eq!(result["gate"]["head_forwards"], 4);
	assert_eq!(result["gate"]["exact_policy_evaluations"], 2);
	assert_eq!(result["gate"]["native_hidden_preactivation_words"], 96);
	assert_eq!(result["gate"]["compatible_tanh_fused_words"], 96);
	assert_eq!(
		result["gate"]["discarded_tanh_unfused_diagnostic_words"],
		96
	);
	assert_eq!(
		result["gate"]["candidate_hidden_reused_from_current_parent"],
		true
	);
	assert_eq!(
		result["gate"]["parent_hidden_f64_le_sha256"],
		result["gate"]["candidate_hidden_f64_le_sha256"]
	);
	assert_eq!(
		result["gate"]["root_gain"],
		json!({"coefficient_hex":"d","exponent":-4})
	);
}

#[test]
fn changed_hidden_zero_sign_forces_new_forward_even_when_activations_match() {
	let mut request = input(false, true);
	request["program"].as_array_mut().unwrap().drain(..2);
	request["program"].as_array_mut().unwrap().insert(
		0,
		json!({
			"target":"charge_column","rect":[1,2,0,1],
			"operation":{"opcode":"scale","factor_word":word(-1.)}
		}),
	);
	let result = run(request);
	assert_eq!(result["accepted"], true);
	assert_eq!(
		result["gate"]["candidate_hidden_reused_from_current_parent"],
		false
	);
	assert_eq!(result["gate"]["hidden_forwards"], 4);
	assert_eq!(result["gate"]["head_forwards"], 4);
	assert_eq!(result["gate"]["exact_policy_evaluations"], 2);
	assert_eq!(
		result["gate"]["parent_hidden_f64_le_sha256"],
		result["gate"]["candidate_hidden_f64_le_sha256"]
	);
	assert_eq!(
		result["gate"]["root_gain"],
		json!({"coefficient_hex":"d","exponent":-4})
	);
}

#[test]
fn head_only_reuse_still_rejects_off_path_loss_and_restores_complete_bytes() {
	let mut request = input(true, true);
	request["program"].as_array_mut().unwrap().drain(..2);
	let source_hex = request["parent"]["bytes_hex"].clone();
	let result = run(request);
	assert_eq!(
		result["gate"]["candidate_hidden_reused_from_current_parent"],
		true
	);
	assert_eq!(result["gate"]["hidden_forwards"], 3);
	assert_eq!(result["gate"]["strict_root_gain"], true);
	assert_eq!(result["gate"]["all_states_nondecreasing"], false);
	assert_eq!(
		result["gate"]["negative_states"].as_array().unwrap().len(),
		1
	);
	assert_restored(&result, &source_hex);
}

#[test]
fn all_state_requirement_rejects_actual_off_path_loss_and_restores_bytes() {
	let root_only = run(input(true, false));
	assert_eq!(root_only["accepted"], true);
	assert_eq!(root_only["gate"]["all_states_nondecreasing"], false);
	assert_eq!(
		root_only["gate"]["negative_states"]
			.as_array()
			.unwrap()
			.len(),
		1
	);
	let input = input(true, true);
	let source_hex = input["parent"]["bytes_hex"].clone();
	let result = run(input);
	assert_eq!(result["gate"]["strict_root_gain"], true);
	assert_restored(&result, &source_hex);
}

#[test]
fn independent_exact_structure_and_head_caps_are_hard_before_forward() {
	let mut structure = input(false, true);
	structure["program"][0]["operation"]["factor_word"] = json!(word(-1.));
	let source_hex = structure["parent"]["bytes_hex"].clone();
	let result = run(structure);
	assert_restored(&result, &source_hex);
	assert_eq!(result["structure_budget_pass"], false);
	assert_eq!(result["head_budget_pass"], true);
	assert!(result["gate"].is_null());
	let mut head = input(false, true);
	head["program"].as_array_mut().unwrap().insert(
		0,
		json!({
			"target":"readout","rect":[0,1,0,49],
			"operation":{"opcode":"scale","factor_word":word(2.)}
		}),
	);
	let result = run(head);
	assert_restored(&result, &source_hex);
	assert_eq!(result["head_budget_pass"], false);
	assert_eq!(result["structure_budget_pass"], true);
	assert!(result["gate"].is_null());
}

#[test]
fn reordered_state_and_detached_parent_policy_are_rejected() {
	let mut order = input(false, true);
	order["gate"]["state_ids"]
		.as_array_mut()
		.unwrap()
		.swap(0, 1);
	let source_hex = order["parent"]["bytes_hex"].clone();
	let result = run(order);
	assert_restored(&result, &source_hex);
	assert!(result["error"].as_str().unwrap().contains("ordered state"));
	let mut detached = input(false, true);
	let mut wire =
		encoding::unhex(detached["gate"]["graph_wire_hex"].as_str().unwrap(), 10000).unwrap();
	let end = wire.len();
	wire[end - 2] = 0;
	detached["gate"]["graph_wire_hex"] = json!(encoding::hex(&wire));
	detached["gate"]["graph_sha256"] = json!(encoding::sha(&wire));
	rebind_feature(&mut detached);
	let result = run(detached);
	assert_restored(&result, &source_hex);
	assert!(result["error"].as_str().unwrap().contains("parent policy"));
}

#[test]
fn complete_model_admission_preserves_every_other_numeric_leaf() {
	let original = source();
	let value =
		run(json!({"operation":"inspect_neuron_charge244","checkpoint":checkpoint(&original)}));
	assert_eq!(value["serialize_readmit_parameters_identical"], true);
	assert_eq!(
		value["serialize_readmit_noneditable_semantics_identical"],
		true
	);
	let mut altered: Value = serde_json::from_slice(&original).unwrap();
	altered["physics"]["negative_zero"] = json!(0.0);
	let altered = serde_json::to_vec(&altered).unwrap();
	let mut request = input(false, true);
	request["anchor"] = checkpoint(&altered);
	assert!(
		transaction::run(request::parse(&serde_json::to_vec(&request).unwrap()).unwrap()).is_err()
	);
	let mut request = input(false, true);
	request["program"][0]["target"] = json!("network.w1");
	assert!(
		transaction::run(request::parse(&serde_json::to_vec(&request).unwrap()).unwrap()).is_err()
	);
}

#[test]
fn exact_value_bridge_has_known_hex_radix_and_signed_exponents() {
	for (word, coefficient, exponent) in [
		((13f64 / 16.).to_bits(), "d", -4),
		((-13f64 / 16.).to_bits(), "-d", -4),
		(1, "1", -1074),
		((-0f64).to_bits(), "0", 0),
	] {
		let mut terminal_words = [0; 6];
		terminal_words[4] = word;
		let graph = Graph::new(
			vec![Node {
				tick: 0,
				mask: 0x31,
				terminal_words,
				edges: std::array::from_fn(|_| Vec::new()),
			}],
			vec![0],
			0,
		)
		.unwrap();
		let parts = graph.evaluate(&[4]).unwrap()[0].canonical_parts().unwrap();
		assert_eq!(parts, (coefficient.into(), exponent));
	}
}
