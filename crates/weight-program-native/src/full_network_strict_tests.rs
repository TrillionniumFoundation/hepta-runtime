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

//! Manufactured end-to-end controls. These are not actual-world improvement data.
use super::*;
use crate::{request, transaction};

fn word(value: f64) -> String {
	format!("{:016x}", value.to_bits())
}

fn fixture(unused_weight: f64, initial_bias: f64, successor_payoff: f64) -> Value {
	let mut w1 = vec![vec![0.; 85]; 48];
	w1[0][2] = -0.;
	let mut w2 = vec![vec![0.; 48]; 4];
	w2[0][0] = unused_weight;
	let source = serde_json::to_vec(&json!({
		"schema":"joint-policy-v1","family":"renewal","n_grid":31,
		"public_dimensions":43,"head_dimensions":[85,48,4],"parameter_count":4332,"fit":11,
		"network":{"w1":w1,"b1":vec![0.;48],"w2":w2,"b2":[initial_bias,0.,0.,0.]},
		"metadata":{"label":"strict compiler manufactured control","revision":u64::MAX},
		"physics":{"signed_zero":-0.0,"minimum_subnormal":f64::from_bits(1)}
	}))
	.unwrap();
	let checkpoint = FullCheckpoint {
		sha256: encoding::sha(&source),
		bytes_hex: encoding::hex(&source),
	};
	let image = FullImage::admit(&checkpoint).unwrap();
	let mut graph = b"HNDAG001".to_vec();
	graph.extend(2u32.to_le_bytes());
	graph.extend(0u32.to_le_bytes());
	graph.extend([1, 0, 0, 0]);
	graph.extend(0u32.to_le_bytes());
	graph.extend(1u32.to_le_bytes());
	for index in 0..2u8 {
		graph.extend([index, if index == 0 { 0x33 } else { 0x31 }, 0, 0]);
		for action in 0..6 {
			graph.extend(
				(if index == 1 && action == 0 {
					successor_payoff
				} else {
					0.
				})
				.to_le_bytes(),
			);
		}
		for action in 1..=3 {
			if index == 0 && action == 1 {
				graph.extend([1, 0, 0, 0]);
				graph.extend(1f64.to_le_bytes());
				graph.extend(1u32.to_le_bytes());
				graph.extend(0f64.to_le_bytes());
			} else {
				graph.extend([0, 0, 0, 0]);
			}
		}
	}
	graph.extend([0, 0]);
	let features = vec![0u8; 2 * 85 * 8];
	let ids: Vec<_> = (0..2)
		.map(|i| encoding::sha(format!("strict-manufactured-state-{i}").as_bytes()))
		.collect();
	let parts: Vec<_> = ids.iter().map(|x| x.as_bytes()).collect();
	let state_sha = encoding::framed_sha("hepta.weight.state-sequence.v1", &parts);
	let graph_sha = encoding::sha(&graph);
	let feature_sha = encoding::sha(&features);
	let feature_binding = encoding::framed_sha(
		"hepta.weight.native-full-hidden-x85.v1",
		&[
			b"hepta.renewal.bound-supplied-x85.native-hidden.v1",
			checkpoint.sha256.as_bytes(),
			checkpoint.sha256.as_bytes(),
			image.fixed_identity.as_bytes(),
			graph_sha.as_bytes(),
			state_sha.as_bytes(),
			feature_sha.as_bytes(),
			&2u64.to_le_bytes(),
		],
	);
	json!({"operation":OPERATION,"objective_profile":composed::OBJECTIVE_PROFILE,
		"planning_profile":planner::ORIGINAL_TRUNK_PROFILE,"goal_profile":PROFILE,
		"anchor":{"sha256":checkpoint.sha256,"bytes_hex":checkpoint.bytes_hex},
		"gate":{"graph_wire_hex":encoding::hex(&graph),"graph_sha256":graph_sha,
			"feature_f64_le_hex":encoding::hex(&features),"feature_sha256":feature_sha,
			"state_ids":ids,"state_order_sha256":state_sha,"feature_binding_sha256":feature_binding,
			"minimum_gain_word":word(0.),"require_all_states_nondecreasing":true}})
}

fn run(input: &Value) -> Result<Value> {
	transaction::run(request::parse(&serde_json::to_vec(input)?)?)
}

#[test]
fn graph_derived_nonzero_candidate_joins_exact_path_bound_and_complete_gate() {
	let input = fixture(1., -0.25, 0.5);
	let result = run(&input).unwrap();
	assert_eq!(result["accepted"], true);
	assert_eq!(result["goal"]["target"]["state"], 0);
	assert_eq!(result["goal"]["target"]["action"], 1);
	assert_eq!(
		result["goal"]["strict_root_gain_lower_bound"],
		json!({"coefficient_hex":"1","exponent":-1})
	);
	assert_eq!(result["compiled_halfspaces"]["complete_unique_rows"], 1);
	assert_eq!(
		result["compiled_halfspaces"]["origin_satisfies_all_compiled_rows"],
		false
	);
	assert_eq!(result["composed"]["strict_stored_halfspaces_pass"], true);
	assert_eq!(result["numerical_profile"], NUMERICAL_PROFILE);
	assert_eq!(result["numerical_planning"]["available"], true);
	assert_eq!(
		result["composed"]["planning"]["problem_sha256"],
		result["numerical_planning"]["semantic_problem_sha256"]
	);
	assert_eq!(
		result["composed"]["planning"]["solver"]["input_problem_sha256"],
		result["numerical_planning"]["numerical_problem_sha256"]
	);
	assert_ne!(
		result["numerical_planning"]["semantic_problem_sha256"],
		result["numerical_planning"]["numerical_problem_sha256"]
	);
	assert_eq!(
		result["composed"]["planning"]["program"]
			.as_array()
			.unwrap()
			.len(),
		1
	);
	assert_eq!(
		result["composed"]["transaction"]["gate"]["root_gain"],
		json!({"coefficient_hex":"1","exponent":-1})
	);
	assert_eq!(
		result["composed"]["transaction"]["gate"]
			["internally_compiled_strict_family_membership_verified"],
		true
	);
	assert_eq!(
		result["composed"]["transaction"]["gate"]["internally_compiled_strict_root_bound_verified"],
		true
	);
	assert_eq!(result["work"]["native_hidden_rows"], 2);
	assert_eq!(result["work"]["native_full_head_rows_at_least"], 4);
	assert_eq!(
		result["work"]["native_exact_policy_evaluations_at_least"],
		2
	);
	assert_eq!(result["work"]["optimizer_invocations"], 1);
	assert_eq!(result["work"]["arithmetic_call_counts_complete"], true);
	assert_eq!(result["work"]["same_call_parent_preparation_reused"], true);
	let before =
		FullImage::admit(&serde_json::from_value(input["anchor"].clone()).unwrap()).unwrap();
	let after = FullImage::admit(&FullCheckpoint {
		sha256: result["final_sha256"].as_str().unwrap().into(),
		bytes_hex: result["final_checkpoint_hex"].as_str().unwrap().into(),
	})
	.unwrap();
	before.same_family(&after).unwrap();
	assert_eq!(before.parameters[0], after.parameters[0]);
	assert_eq!(
		before.parameters[1].words()[147..],
		after.parameters[1].words()[147..]
	);
	assert_ne!(
		before.parameters[1].words()[..147],
		after.parameters[1].words()[..147]
	);
	for key in [
		"production_eligible",
		"NDU_general_verified",
		"semantic_law_verified",
		"feature_origin_verified_here",
		"caller_teacher_or_goal_accepted",
	] {
		assert_eq!(result[key], false);
	}
}

#[test]
fn no_positive_safe_target_retains_every_parent_byte_without_solver_or_transaction() {
	let input = fixture(1., -0.25, 0.);
	let result = run(&input).unwrap();
	assert_eq!(result["status"], "STRICT_GOAL_UNAVAILABLE_PARENT_RETAINED");
	assert_eq!(result["goal"]["available"], false);
	assert_eq!(result["work"]["optimizer_invocations"], 0);
	assert_eq!(result["work"]["full_transaction_invocations"], 0);
	assert_eq!(
		result["work"]["native_exact_policy_evaluations_at_least"],
		1
	);
	assert_eq!(result["final_checkpoint_hex"], input["anchor"]["bytes_hex"]);
	assert_eq!(result["transaction_rollback_verified"], false);
	assert_eq!(result["global_weight_family_infeasibility_verified"], false);
}

#[test]
fn insufficient_original_ball_abstains_without_relaxing_budget_or_changing_target() {
	let input = fixture(0.1, -0.25, 0.5);
	let result = run(&input).unwrap();
	assert_eq!(result["goal"]["available"], true);
	assert_eq!(result["accepted"], false);
	assert_eq!(
		result["composed"]["planning"]["candidate_budget"]["head_budget_pass"],
		false
	);
	assert_eq!(result["work"]["full_transaction_invocations"], 0);
	assert_eq!(result["final_checkpoint_hex"], input["anchor"]["bytes_hex"]);
}

#[test]
fn numerical_clearance_excludes_the_old_approximate_zero_solution_without_relaxing_stored_gate() {
	let input = fixture(1., -2f64.powi(-45), 0.5);
	let result = run(&input).unwrap();
	assert_eq!(result["goal"]["available"], true);
	assert_eq!(result["composed"]["planning"]["proposal_ready"], true);
	assert_eq!(result["composed"]["strict_stored_halfspaces_pass"], true);
	assert_eq!(result["accepted"], true);
	assert_eq!(result["work"]["full_transaction_invocations"], 1);
	assert_ne!(result["final_checkpoint_hex"], input["anchor"]["bytes_hex"]);
	assert_eq!(
		result["composed"]["transaction"]["gate"]["all_states_nondecreasing"],
		true
	);
	assert_eq!(
		result["composed"]["transaction"]["gate"]["strict_root_gain"],
		true
	);
}

#[test]
fn caller_teachers_paths_values_or_summary_are_not_admitted() {
	for key in [
		"summary",
		"target",
		"hidden",
		"baseline_values",
		"path",
		"program",
	] {
		let mut input = fixture(1., -0.25, 0.5);
		input[key] = json!({});
		assert!(request::parse(&serde_json::to_vec(&input).unwrap()).is_err());
	}
}

#[test]
fn profile_and_floor_preflight_precedes_model_and_neural_admission() {
	let original = fixture(1., -0.25, 0.5);
	for key in ["objective_profile", "planning_profile", "goal_profile"] {
		let mut input = original.clone();
		input[key] = json!("different");
		input["anchor"]["bytes_hex"] = json!("invalid");
		assert!(run(&input)
			.unwrap_err()
			.to_string()
			.contains("exact objective"));
	}
	let mut input = original.clone();
	input["gate"]["require_all_states_nondecreasing"] = json!(false);
	input["anchor"]["bytes_hex"] = json!("invalid");
	assert!(run(&input)
		.unwrap_err()
		.to_string()
		.contains("all-state floor"));
	let mut input = original;
	input["gate"]["minimum_gain_word"] = json!(word(0.25));
	input["anchor"]["bytes_hex"] = json!("invalid");
	assert!(run(&input)
		.unwrap_err()
		.to_string()
		.contains("strict-greater-than-zero"));
}

#[test]
fn q_norm_domain_is_checked_before_feature_forward() {
	let mut input = fixture(2., -0.25, 0.5);
	input["gate"]["feature_f64_le_hex"] = json!("not admitted");
	assert!(run(&input)
		.unwrap_err()
		.to_string()
		.contains("squared norm below four"));
}

#[test]
fn prepared_parent_token_refuses_a_changed_complete_gate_request() {
	let input = fixture(1., -0.25, 0.5);
	let image =
		FullImage::admit(&serde_json::from_value(input["anchor"].clone()).unwrap()).unwrap();
	let mut params: FullGate = serde_json::from_value(input["gate"].clone()).unwrap();
	let prepared = gate::prepare(&image, &image, &params).unwrap();
	params.minimum_gain_word = word(0.125);
	assert!(
		gate::verify_prepared(&image, &image, &image, &params, prepared)
			.unwrap_err()
			.to_string()
			.contains("arithmetic identity differs")
	);
}
