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

use super::*;
use crate::{request, transaction};
use hepta_wisa_typed_qualification::{Program, Runtime};

fn word(value: f64) -> String {
	format!("{:016x}", value.to_bits())
}

fn legacy_fixture(unused_weight: f64, initial_bias: f64, successor_payoff: f64) -> Value {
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
	json!({"operation":strict::OPERATION,"objective_profile":composed::OBJECTIVE_PROFILE,
		"planning_profile":planner::ORIGINAL_TRUNK_PROFILE,"goal_profile":strict::PROFILE,
		"anchor":{"sha256":checkpoint.sha256,"bytes_hex":checkpoint.bytes_hex},
		"gate":{"graph_wire_hex":encoding::hex(&graph),"graph_sha256":graph_sha,
			"feature_f64_le_hex":encoding::hex(&features),"feature_sha256":feature_sha,
			"state_ids":ids,"state_order_sha256":state_sha,"feature_binding_sha256":feature_binding,
			"minimum_gain_word":word(0.),"require_all_states_nondecreasing":true}})
}

pub(super) fn fixture(first: f64, second: f64) -> Value {
	let a = legacy_fixture(1., -0.25, first);
	let b = legacy_fixture(1., -0.25, second);
	assert_eq!(a["anchor"], b["anchor"]);
	json!({"operation":OPERATION,"objective_profile":composed::OBJECTIVE_PROFILE,
		"planning_profile":planner::ORIGINAL_TRUNK_PROFILE,"goal_profile":PROFILE,
		"anchor":a["anchor"],"gates":[a["gate"],b["gate"]]})
}
fn run(input: &Value) -> Result<Value> {
	transaction::run(request::parse(&serde_json::to_vec(input)?)?)
}
pub(super) fn image(input: &Value) -> FullImage {
	FullImage::admit(&serde_json::from_value(input["anchor"].clone()).unwrap()).unwrap()
}

#[test]
fn both_gates_accept_one_nonzero_candidate_and_one_private_apply() {
	let input = fixture(0.5, 0.25);
	let result = run(&input).unwrap();
	assert_eq!(result["accepted"], true);
	assert_eq!(result["semantic_union"]["source_rows"], 2);
	assert_eq!(result["semantic_union"]["complete_unique_rows"], 1);
	assert_eq!(result["semantic_union"]["complete_memberships"], 2);
	assert_eq!(result["work"]["native_hidden_rows"], 4);
	assert_eq!(result["work"]["native_full_head_rows_at_least"], 8);
	assert_eq!(
		result["work"]["native_exact_policy_evaluations_at_least"],
		4
	);
	for field in [
		"optimizer_invocations",
		"ISA_executions_started",
		"ISA_executions_completed",
		"candidate_materializations_started",
		"candidate_materializations_completed",
	] {
		assert_eq!(result["work"][field], 1, "{field}");
	}
	assert_eq!(result["work"]["per_graph_parameter_applications"], 0);
	assert_eq!(result["planning"]["program"].as_array().unwrap().len(), 1);
	assert_eq!(result["decision"]["gate_calls_completed"], 2);
	assert_eq!(result["decision"]["aggregate_decisions"], 1);
	for record in result["decision"]["gate_results"].as_array().unwrap() {
		assert_eq!(record["candidate_sha256"], result["final_sha256"]);
		assert_eq!(record["gate"]["accepted"], true);
		assert_eq!(
			record["gate"]["candidate_hidden_reused_from_current_parent"],
			true
		);
	}
	assert_eq!(
		result["planning"]["planned_candidate_sha256"],
		result["final_sha256"]
	);
	assert_eq!(
		result["planning"]["stored_candidate_halfspaces"]
			["exact_stored_candidate_satisfies_supplied_halfspaces"],
		true
	);
	assert_eq!(
		result["planning"]["candidate_budget"]["head_budget_pass"],
		true
	);
	assert_eq!(
		result["planning"]["solver"]["input_problem_sha256"],
		result["numerical_planning"]["numerical_problem_sha256"]
	);
	assert_eq!(
		result["generated_summary"]["problem_sha256"],
		result["numerical_planning"]["semantic_problem_sha256"]
	);
	assert_ne!(
		result["numerical_planning"]["semantic_problem_sha256"],
		result["numerical_planning"]["numerical_problem_sha256"]
	);
	let before = image(&input);
	let after = FullImage::admit(&FullCheckpoint {
		sha256: result["final_sha256"].as_str().unwrap().into(),
		bytes_hex: result["final_checkpoint_hex"].as_str().unwrap().into(),
	})
	.unwrap();
	before.model.same_fixed_family(&after.model).unwrap();
	assert_eq!(before.parameters[0], after.parameters[0]);
	assert_eq!(
		before.parameters[1].words()[147..],
		after.parameters[1].words()[147..]
	);
	assert_ne!(
		before.parameters[1].words()[..147],
		after.parameters[1].words()[..147]
	);
	assert_eq!(result["transaction_rollback_verified"], false);
	for flag in [
		"production_eligible",
		"NDU_general_verified",
		"semantic_law_verified",
		"caller_teacher_or_goal_accepted",
		"arbitrary_mid_episode_policy_switching_authorized",
	] {
		assert_eq!(result[flag], false);
	}
}

#[test]
fn second_goal_unavailable_retains_parent_without_qr_or_parameter_apply() {
	let input = fixture(0.5, 0.);
	let result = run(&input).unwrap();
	assert_eq!(result["graphs"][0]["goal"]["available"], true);
	assert_eq!(result["graphs"][1]["goal"]["available"], false);
	assert_eq!(result["accepted"], false);
	assert_eq!(result["final_checkpoint_hex"], input["anchor"]["bytes_hex"]);
	assert_eq!(result["work"]["native_hidden_rows"], 4);
	assert_eq!(
		result["work"]["native_exact_policy_evaluations_at_least"],
		2
	);
	assert_eq!(result["work"]["optimizer_invocations"], 0);
	assert_eq!(result["work"]["ISA_executions_started"], 0);
	assert!(result["decision"].is_null());
	assert_eq!(result["parent_retained_complete_bytes_verified"], true);
	assert_eq!(result["transaction_rollback_verified"], false);
}

#[test]
fn both_gate_identities_and_required_floor_are_admitted_before_preparation() {
	let input = fixture(0.5, 0.25);
	for field in [
		"feature_sha256",
		"graph_sha256",
		"feature_binding_sha256",
		"state_order_sha256",
	] {
		let mut bad = input.clone();
		bad["gates"][1][field] = json!("0".repeat(64));
		assert!(run(&bad).is_err(), "{field}");
	}
	let mut bad = input.clone();
	bad["gates"][1]["require_all_states_nondecreasing"] = json!(false);
	assert!(run(&bad).is_err());
	bad = input;
	bad["gates"][1]["minimum_gain_word"] = json!(word(0.01));
	assert!(run(&bad).is_err());
}

#[test]
fn new_route_refuses_profile_substitution_teachers_and_missing_graphs() {
	let input = fixture(0.5, 0.25);
	for profile in [strict::PROFILE, planner::ZERO_CHARGE_PROFILE] {
		let mut bad = input.clone();
		bad["goal_profile"] = json!(profile);
		assert!(run(&bad).is_err());
	}
	let mut bad = input.clone();
	bad["teacher"] = json!({"problem_wire_hex":"00"});
	assert!(request::parse(&serde_json::to_vec(&bad).unwrap()).is_err());
	bad = input.clone();
	bad["gates"].as_array_mut().unwrap().pop();
	assert!(run(&bad).is_err());
	bad = input.clone();
	bad["gates"]
		.as_array_mut()
		.unwrap()
		.push(input["gates"][0].clone());
	assert!(run(&bad).is_err());
}

#[test]
fn legacy_single_graph_route_retains_its_separate_profile_and_result() {
	let input = legacy_fixture(1., -0.25, 0.5);
	let result = run(&input).unwrap();
	assert_eq!(result["schema"], strict::SCHEMA);
	assert_eq!(result["goal_profile"], strict::PROFILE);
	assert_eq!(result["accepted"], true);
	assert!(result.get("bundle_binding_sha256").is_none());
}

#[test]
fn atomic_decision_observes_both_gates_and_restores_one_journal_on_either_rejection() {
	// This private-gate control deliberately supplies one no-improvement graph;
	// the public compiler abstains earlier on it. It tests the atomic owner of
	// a live private journal, not an asserted public goal or a second QR call.
	for payoffs in [[0., 0.5], [0.5, 0.]] {
		let input = fixture(payoffs[0], payoffs[1]);
		let anchor = image(&input);
		let mut prepared = Vec::new();
		for gate in input["gates"].as_array().unwrap() {
			prepared.push(prepare(&anchor, serde_json::from_value(gate.clone()).unwrap()).unwrap());
		}
		let goals: Vec<_> = prepared.iter().map(|g| g.goal.clone()).collect();
		let mut delta = vec![0.; 147];
		delta[48] = 0.35;
		let program = planner::program(
			&delta,
			&anchor.parameters[1].words()[147..],
			planner::ORIGINAL_TRUNK_PROFILE,
		);
		let instructions: Vec<request::Instruction> = serde_json::from_value(program).unwrap();
		let mut runtime = Runtime::new(anchor.parameters.clone()).unwrap();
		let compiled = Program::compile(
			&runtime,
			instructions
				.into_iter()
				.map(request::Instruction::compile)
				.collect::<Result<Vec<_>>>()
				.unwrap(),
		)
		.unwrap();
		runtime.execute(&compiled).unwrap();
		let candidate = anchor.candidate(runtime.parameters()).unwrap();
		let sha = candidate.model.sha().to_owned();
		let pending = proposal::PendingCandidate { candidate, runtime };
		let decision = proposal::verify_and_decide(
			&anchor,
			pending,
			prepared.into_iter().map(|g| (g.params, g.parent)).collect(),
			&goals,
		)
		.unwrap();
		assert_eq!(decision["accepted"], false);
		assert_eq!(decision["gate_calls_completed"], 2);
		assert_eq!(decision["aggregate_decisions"], 1);
		assert_eq!(decision["candidate_sha256"], sha);
		assert_eq!(decision["rollback_words_verified"], true);
		assert_eq!(decision["rollback_complete_source_bytes_verified"], true);
		assert_eq!(
			decision["final_checkpoint_hex"],
			input["anchor"]["bytes_hex"]
		);
		assert_eq!(
			decision["gate_results"][0]["gate"]["accepted"],
			payoffs[0] > 0.
		);
		assert_eq!(
			decision["gate_results"][1]["gate"]["accepted"],
			payoffs[1] > 0.
		);
	}
}

#[test]
fn immutable_storage_add_checks_signed_zero_finite_words_and_complete_extent() {
	let mut original = vec![0u64; 147];
	let mut point = vec![0u64; 147];
	let mut stored = vec![0u64; 147];
	original[0] = (-0f64).to_bits();
	point[0] = (-0f64).to_bits();
	stored[0] = (-0f64).to_bits();
	verify_q147_storage_add(&original, &point, &stored).unwrap();
	stored[0] = 0;
	assert!(verify_q147_storage_add(&original, &point, &stored).is_err());
	stored[0] = (-0f64).to_bits();
	assert!(verify_q147_storage_add(&original[..146], &point, &stored).is_err());
	point[1] = f64::NAN.to_bits();
	assert!(verify_q147_storage_add(&original, &point, &stored).is_err());
	point[1] = f64::MAX.to_bits();
	original[1] = f64::MAX.to_bits();
	assert!(verify_q147_storage_add(&original, &point, &stored).is_err());
}
