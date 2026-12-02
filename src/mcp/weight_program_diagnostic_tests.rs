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

//! Manufactured controller reports exercise schema, scope and durable delivery.
//! No fixture is a real checkpoint; these tests call no neural kernel or graph DP.
use super::*;

fn scalar(coefficient: &str) -> Value {
	json!({"coefficient_hex":coefficient,"exponent":0})
}

fn budget_fixture(pass: bool) -> Value {
	json!({
		"head_mode":"anchor_q147_half_norm","structure_mode":"anchor_charge_column_norm",
		"head_anchor_squared_distance":if pass {scalar("0")} else {json!({"coefficient_hex":"1","exponent":1})},
		"structure_anchor_squared_distance":scalar("0"),
		"combined_anchor_squared_distance":if pass {scalar("0")} else {json!({"coefficient_hex":"1","exponent":1})},
		"head_budget_squared":scalar("1"),"structure_budget_squared":scalar("1"),
		"head_budget_pass":pass,"structure_budget_pass":true,
		"head_budget_compared_without_sqrt":true,"structural_cost_is_separately_accounted":true
	})
}

fn comparison(root_below: bool) -> Value {
	let below = if root_below {
		json!([0, 1])
	} else {
		json!([1])
	};
	json!({
		"root_relation_to_baseline":if root_below {"below"}else{"equal"},
		"root_difference_from_baseline":scalar(if root_below {"-1"}else{"0"}),
		"below_baseline_state_indices":below,"above_baseline_states":0,
		"equal_baseline_states":if root_below {0}else{1},
		"first_below_baseline_exact_witness":{
			"state_index":if root_below {0}else{1},"state_id":core_json::sha(b"manufactured state"),
			"value":scalar("-1"),"baseline_floor":scalar("0"),"difference":scalar("-1")
		}
	})
}

fn diagnostic_fixture(components: bool) -> Value {
	let mut report = json!({
		"schema":"hepta.weight.native-fixed-b-q-family-diagnostic.v1","status":"CERTIFICATE_COMPUTED",
		"same_complete_trunk_verified":true,"baseline_budget":budget_fixture(true),"current_budget":budget_fixture(true),
		"feature_binding_domain":"hepta.weight.native-fixed-b-q-family.x85.v1",
		"states":2,"initial_state_index":0,"baseline_actions":[0,4],"current_actions":[1,5],
		"baseline_root_value":scalar("0"),"current_root_value":scalar("-1"),"current_vs_baseline":comparison(true),
		"current_belief_logit_words":["0000000000000000","4059000000000000"],
		"current_terminal_score_words_order_0_4_5":[["0000000000000000","0000000000000000","0000000000000000"],["0000000000000000","bff0000000000000","3ff0000000000000"]],
		"current_terminal_winners":[0,5],"allowed_action_masks":[15,46],
		"upper_values":[scalar("0"),scalar("-1")],"upper_witness_policy":[0,1],"upper_optimal_tie_masks":[1,2],
		"upper_vs_baseline":comparison(false),
		"q_only_root_floor_impossible":false,"q_only_strict_root_improvement_over_baseline_impossible":true,
		"q_only_all_state_baseline_floor_impossible":true,
		"q_family_scope":"all finite Q-only policies with fixed stored non-Q scores, legal masks and dynamics; the relaxation drops all shared-head, parameter and norm restrictions",
		"shared_q147_realizability_proved":false,"does_not_exclude_belief_or_representation_edits":true,
	});
	let metadata = json!({
		"component_plans":[],"work":{"hidden_forward_rows":2,"head_forward_rows":4,
			"exact_policy_evaluations":2,"exact_restricted_maximizations":1,"restricted_bellman_action_evaluations":8,
			"private_candidate_materializations":if components {2}else{0},"gradient_steps":0,"optimizer_steps":0,"new_worlds":0},
		"numeric_profile":{"mxcsr_control":8064,"separated_word":"0000000000000000","fused_word":"0000000000000000","underflow_word":"0000000000000000","tiny_add_word":"0000000000000000"},
		"feature_origin_authenticated_here":false,"graph_generation_or_law_proved_here":false,"independent_new_world_evidence":false,
		"source_modified":false,"source_parameter_writes":0,"automatic_rollback_executed":false,
		"durable_receipt":false,"live_pointer_changed":false,"production_eligible":false
	});
	report
		.as_object_mut()
		.unwrap()
		.extend(metadata.as_object().unwrap().clone());
	for field in [
		"baseline_checkpoint_sha256",
		"current_checkpoint_sha256",
		"original_anchor_checkpoint_sha256",
		"fixed_noneditable_model_semantics_sha256",
		"graph_sha256",
		"state_order_sha256",
		"feature_sha256",
		"feature_binding_sha256",
		"native_hidden_f64_le_sha256",
		"baseline_logit_score_trace_sha256",
		"current_logit_score_trace_sha256",
		"baseline_value_trace_sha256",
		"current_value_trace_sha256",
		"upper_value_trace_sha256",
	] {
		report[field] = json!(core_json::sha(field.as_bytes()));
	}
	if components {
		let mut plans = Vec::new();
		for (i, name) in ["BASELINE_Q_CURRENT_B", "CURRENT_Q_BASELINE_B"]
			.iter()
			.enumerate()
		{
			let bytes = format!("Explicit controller fixture {name}; not a model").into_bytes();
			let (q, b) = if i == 0 {
				("baseline_checkpoint_sha256", "current_checkpoint_sha256")
			} else {
				("current_checkpoint_sha256", "baseline_checkpoint_sha256")
			};
			plans.push(json!({
				"name":name,"operation":"copy_exact_q147_and_b49_words","q_source_sha256":report[q],"b_source_sha256":report[b],
				"candidate_checkpoint_sha256":core_json::sha(&bytes),"candidate_checkpoint_hex":core_json::hex(&bytes),
				"candidate_head_f64_le_sha256":core_json::sha(name.as_bytes()),
				"complete_model_serialize_readmit_words_verified":true,"all_nonhead_words_and_semantics_preserved":true,
				"head_q_anchor_squared_distance":scalar("1"),"head_b_anchor_squared_distance":scalar("1"),
				"original_anchor_budget":budget_fixture(false),"original_anchor_budget_pass":false,
				"baseline_head_is_original_anchor":false,"orthogonal_zero_anchor_subset_theorem_applies":false,
				"candidate_hidden_or_head_forwards":0,"candidate_policy_evaluations":0,"quality_verified":false,"accepted":false,
				"outcome":"proposal_only_requires_actual_native_transaction_quality_gate"
			}));
		}
		report["component_plans"] = json!(plans);
	}
	report
}

fn fixture_intent() -> Intent {
	Intent {
		schema: INTENT_SCHEMA.into(),
		receipt_id: format!(
			"{ID_PREFIX}{}",
			core_json::sha(b"diagnostic controller fixture")
		),
		owner_sha256: core_json::sha(b"test owner"),
		policy_sha256: core_json::sha(b"test policy"),
		request_id: "diagnostic-fixture".into(),
		source_path: "/explicit-fixture-not-read".into(),
		request: pin(b"explicit manufactured request"),
		implementation: implementation(),
		planner_only: false,
	}
}

fn reply(intent: &Intent, report: Value) -> Value {
	let mut result = json!({
		"schema":"hepta.weight.native-program-reply.v1","ok":true,
		"correlation_id":intent.receipt_id,"request_sha256":intent.request.sha256,
		"core_source_binding_sha256":weight_program_worker::core_binding_sha(),"named_source_bindings":weight_program_worker::source_bindings(),
		"reported_limits":{"address_space_bytes":768*1024*1024_u64,"cpu_seconds":25,"file_size_bytes":MAX_REPORT,"open_files":64,"core_file_bytes":0},
		"post_read_guard_applied":true,"authorization_verified_here":false,"durable_receipt":false,"publication_performed":false,
		"production_eligible":false,"operation_report":report
	});
	result["complete_reply_payload_sha256"] =
		json!(core_json::sha(&serde_json::to_vec(&result).unwrap()));
	result
}

#[test]
fn diagnostic_root_and_all_state_no_go_are_independent() {
	let intent = fixture_intent();
	let report = diagnostic_fixture(false);
	let (status, summary, final_bytes) =
		checked_reply(&reply(&intent, report.clone()), &intent).unwrap();
	assert_eq!(status, "COMPLETED_CERTIFICATE");
	assert_eq!(summary["program_accepted"], false);
	assert_eq!(summary["q_only_root_floor_impossible"], false);
	assert_eq!(summary["q_only_all_state_baseline_floor_impossible"], true);
	assert_eq!(summary["upper_below_baseline_states"], 1);
	assert!(final_bytes.is_none());
	for field in [
		"q_only_root_floor_impossible",
		"q_only_strict_root_improvement_over_baseline_impossible",
		"q_only_all_state_baseline_floor_impossible",
	] {
		let mut broken = report.clone();
		broken[field] = json!(!broken[field].as_bool().unwrap());
		assert!(
			checked_reply(&reply(&intent, broken), &intent).is_err(),
			"{field}"
		);
	}
}

#[test]
fn diagnostic_rejects_scope_and_relaxation_corruption_without_a_graph_call() {
	let intent = fixture_intent();
	for (path, replacement) in [
		("/feature_origin_authenticated_here", json!(true)),
		("/independent_new_world_evidence", json!(true)),
		("/shared_q147_realizability_proved", json!(true)),
		(
			"/does_not_exclude_belief_or_representation_edits",
			json!(false),
		),
		("/automatic_rollback_executed", json!(true)),
		("/source_parameter_writes", json!(1)),
		("/feature_binding_sha256", json!("bad")),
		("/states", json!(3)),
		("/baseline_budget/head_budget_pass", json!(false)),
		("/current_budget/structure_budget_pass", json!(false)),
		("/allowed_action_masks/1", json!(47)),
		("/upper_optimal_tie_masks/0", json!(0)),
		("/upper_witness_policy/0", json!(1)),
		("/current_terminal_winners/0", json!(2)),
		("/current_belief_logit_words/0", json!("7ff8000000000000")),
		("/upper_values/0/coefficient_hex", json!("2")),
		("/upper_values/0/exponent", json!(1)),
		(
			"/upper_vs_baseline/below_baseline_state_indices",
			json!([1, 1]),
		),
		(
			"/upper_vs_baseline/first_below_baseline_exact_witness/difference/coefficient_hex",
			json!("1"),
		),
		("/work/hidden_forward_rows", json!(0)),
		("/work/restricted_bellman_action_evaluations", json!(7)),
		("/numeric_profile/mxcsr_control", json!(8064 | 0x8000)),
	] {
		let mut broken = diagnostic_fixture(false);
		*broken.pointer_mut(path).unwrap() = replacement;
		assert!(
			checked_reply(&reply(&intent, broken), &intent).is_err(),
			"{path}"
		);
	}
	let mut missing = diagnostic_fixture(false);
	missing.as_object_mut().unwrap().remove("graph_sha256");
	assert!(checked_reply(&reply(&intent, missing), &intent).is_err());
	let mut accepted = diagnostic_fixture(false);
	accepted["accepted"] = json!(true);
	assert!(checked_reply(&reply(&intent, accepted), &intent).is_err());
	let mut planning_intent = fixture_intent();
	planning_intent.planner_only = true;
	assert!(checked_reply(
		&reply(&planning_intent, diagnostic_fixture(false)),
		&planning_intent
	)
	.is_err());
}

#[test]
fn component_proposals_may_fail_budget_but_never_become_accepted_checkpoints() {
	let intent = fixture_intent();
	let report = diagnostic_fixture(true);
	let (status, summary, final_bytes) =
		checked_reply(&reply(&intent, report.clone()), &intent).unwrap();
	assert_eq!(status, "COMPLETED_CERTIFICATE");
	assert!(final_bytes.is_none());
	assert_eq!(
		summary["component_plans"][0]["original_anchor_budget_pass"],
		false
	);
	assert!(summary["component_plans"][0]
		.get("candidate_checkpoint_hex")
		.is_none());
	for (field, replacement) in [
		("accepted", json!(true)),
		("quality_verified", json!(true)),
		("candidate_hidden_or_head_forwards", json!(2)),
		("q_source_sha256", json!(core_json::sha(b"detached"))),
		("candidate_checkpoint_hex", json!("00")),
		("original_anchor_budget_pass", json!(true)),
		("orthogonal_zero_anchor_subset_theorem_applies", json!(true)),
	] {
		let mut broken = report.clone();
		broken["component_plans"][0][field] = replacement;
		assert!(
			checked_reply(&reply(&intent, broken), &intent).is_err(),
			"{field}"
		);
	}
}

#[tokio::test]
async fn diagnostic_report_is_retained_and_reconciled_without_a_final_checkpoint() {
	let temp = tempfile::tempdir().unwrap();
	let source = temp.path().join("source");
	tokio::fs::create_dir(&source).await.unwrap();
	let state = temp.path().join("state");
	tokio::fs::DirBuilder::new()
		.mode(0o700)
		.create(&state)
		.await
		.unwrap();
	let scope = Scope {
		state: tokio::fs::canonicalize(state).await.unwrap(),
		roots: vec![source.clone()],
		owner: core_json::sha(b"test authenticated owner"),
		policy: core_json::sha(b"test current policy"),
	};
	let bytes = br#"{"operation":"diagnose_neuron_charge244_fixed_b_q_family","manufactured_controller_fixture":true}"#;
	let path = source.join("request.json");
	tokio::fs::write(&path, bytes).await.unwrap();
	let params = ExecuteParams {
		path: path.to_str().unwrap().into(),
		expected_sha256: core_json::sha(bytes),
		request_id: "one-diagnostic".into(),
	};
	let done = execute_at(scope.clone(), params.clone(), (), |header, _| async move {
		let header: Value = core_json::parse(&header).unwrap();
		let mut intent = fixture_intent();
		intent.receipt_id = header["correlation_id"].as_str().unwrap().into();
		intent.request.sha256 = header["payload_sha256"].as_str().unwrap().into();
		Ok(reply(&intent, diagnostic_fixture(true)))
	})
	.await
	.unwrap();
	assert_eq!(done["status"], "COMPLETED_CERTIFICATE");
	assert_eq!(done["durable_receipt"], true);
	assert!(done["artifacts"]["final_checkpoint"].is_null());
	tokio::fs::remove_file(path).await.unwrap();
	let repeated = execute_at(scope.clone(), params, (), |_, _| async {
		panic!("completed diagnostic was redispatched")
	})
	.await
	.unwrap();
	assert_eq!(repeated["reused"], true);
	assert_eq!(repeated["terminal_sha256"], done["terminal_sha256"]);
	let queried = query_at(&scope, done["receipt_id"].as_str().unwrap())
		.await
		.unwrap();
	assert_eq!(queried["status"], "COMPLETED_CERTIFICATE");
	let page = read_at(
		&scope,
		ReadParams {
			receipt_id: done["receipt_id"].as_str().unwrap().into(),
			expected_terminal_sha256: done["terminal_sha256"].as_str().unwrap().into(),
			artifact: Artifact::Report,
			expected_artifact_sha256: done["artifacts"]["report"]["sha256"]
				.as_str()
				.unwrap()
				.into(),
			offset: 0,
			length: 32,
		},
	)
	.await
	.unwrap();
	assert_eq!(page["complete_artifact_rehashed"], true);
	assert_eq!(page["new_execution"], false);
}
