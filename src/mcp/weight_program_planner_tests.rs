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

//! Manufactured planner receipt controls. Replies are injected explicitly, not
//! actual worker or model executions; the separate HTTP qualification covers those.
use super::*;

async fn planning_fixture() -> (TempDir, Scope, ExecuteParams) {
	let (temp, scope, mut params) = fixture().await;
	let bytes = br#"{"operation":"plan_neuron_charge244_q147","manufactured_fixture":true}"#;
	tokio::fs::write(&params.path, bytes).await.unwrap();
	params.expected_sha256 = core_json::sha(bytes);
	(temp, scope, params)
}

fn planning_report(ready: bool) -> Value {
	let source = core_json::sha(b"manufactured anchor");
	let program = json!([{}, {}, {}, {}, {}]);
	json!({
		"schema":"hepta.weight.native-plan.v1",
		"family":"hepta_neuron_f64_charge_column_and_head",
		"condition":hepta_weight_program_native::full_network::planner::ZERO_CHARGE_PROFILE,
		"representation_profile":hepta_weight_program_native::full_network::planner::ZERO_CHARGE_PROFILE,
		"source_modified":false,"production_eligible":false,
		"status":if ready {"NUMERICAL_PROPOSAL"}else{"ABSTAINED"},
		"proposal_ready":ready,"program_accepted":false,"candidate_published":false,
		"policy_quality_verified":false,"physical_source_or_summary_derivation_verified":false,
		"exact_nonconvex_global_optimality_verified":false,
		"requires_full_network_transaction":true,"private_parameters_restored":true,
		"neural_forwards":0,"gradient_steps":0,"optimizer_invocations":1,
		"anchor_checkpoint_sha256":source,"requires_session_parent_sha256":source,
		"summary_binding_sha256":core_json::sha(b"manufactured summary"),
		"candidate_budget":{"head_budget_pass":true,"structure_budget_pass":true},
		"solver":{"numerical_kkt_met":ready},
		"program":if ready {program.clone()}else{Value::Null},
		"program_sha256":if ready {json!(core_json::sha(&serde_json::to_vec(&program).unwrap()))}else{Value::Null},
		"planned_candidate_sha256":if ready {json!(core_json::sha(b"manufactured candidate"))}else{Value::Null},
		"stored_candidate_halfspaces":{"negative_row_count":1,
			"exact_stored_candidate_satisfies_supplied_halfspaces":false}
	})
}

#[tokio::test]
async fn planner_only_rejection_is_durable_without_dispatch() {
	let (_temp, scope, params) = fixture().await;
	let result = execute_at_mode(
		scope.clone(),
		params.clone(),
		(),
		|_, _| async { panic!("nonplanning input was dispatched through planner-only tool") },
		true,
	)
	.await
	.unwrap();
	assert_eq!(result["status"], "PLANNING_INPUT_REJECTED");
	assert_eq!(result["durable_receipt"], true);
	assert_eq!(result["summary"]["worker_dispatched"], false);
	assert!(result["artifacts"]["final_checkpoint"].is_null());
	assert_ne!(
		result["receipt_id"],
		receipt_id(&scope, &params.request_id).unwrap()
	);
	tokio::fs::remove_file(&params.path).await.unwrap();
	let repeated = execute_at_mode(
		scope.clone(),
		params,
		(),
		|_, _| async { panic!("durable planning rejection was redispatched") },
		true,
	)
	.await
	.unwrap();
	assert_eq!(repeated["terminal_sha256"], result["terminal_sha256"]);
	assert_eq!(repeated["reused"], true);
	let query = query_at(&scope, result["receipt_id"].as_str().unwrap())
		.await
		.unwrap();
	assert_eq!(query["status"], "PLANNING_INPUT_REJECTED");
}

#[tokio::test]
async fn numerical_plan_is_a_durable_report_without_checkpoint_or_quality_acceptance() {
	for ready in [true, false] {
		let (_temp, scope, params) = planning_fixture().await;
		let result = execute_at_mode(
			scope.clone(),
			params.clone(),
			(),
			move |header, _| async move { Ok(bound_reply(header, Some(planning_report(ready)))) },
			true,
		)
		.await
		.unwrap();
		assert_eq!(
			result["status"],
			if ready {
				"PLANNED_NUMERICAL_PROPOSAL"
			} else {
				"PLANNING_ABSTAINED"
			}
		);
		assert_eq!(result["summary"]["program_accepted"], false);
		assert_eq!(result["summary"]["policy_quality_verified"], false);
		assert_eq!(result["summary"]["negative_constraint_count"], 1);
		assert!(result["artifacts"]["final_checkpoint"].is_null());
		tokio::fs::remove_file(&params.path).await.unwrap();
		let repeated = execute_at_mode(
			scope.clone(),
			params,
			(),
			|_, _| async { panic!("completed planner was dispatched twice") },
			true,
		)
		.await
		.unwrap();
		assert_eq!(repeated["terminal_sha256"], result["terminal_sha256"]);
		let query = query_at(&scope, result["receipt_id"].as_str().unwrap())
			.await
			.unwrap();
		assert_eq!(query["terminal_sha256"], result["terminal_sha256"]);
	}
}

#[tokio::test]
async fn unknown_planning_intent_never_reruns_and_is_not_general_execute_identity() {
	let (_temp, scope, params) = planning_fixture().await;
	let id = receipt_id_mode(&scope, &params.request_id, true).unwrap();
	let general = receipt_id(&scope, &params.request_id).unwrap();
	assert_ne!(id, general);
	let (send, receive) = tokio::sync::oneshot::channel();
	let work = tokio::spawn(execute_at_mode(
		scope.clone(),
		params.clone(),
		(),
		move |_, _| async move {
			send.send(()).unwrap();
			std::future::pending::<std::result::Result<Value, Failure>>().await
		},
		true,
	));
	receive.await.unwrap();
	work.abort();
	assert!(work.await.unwrap_err().is_cancelled());
	let query = query_at(&scope, &id).await.unwrap();
	assert_eq!(query["status"], "EXECUTION_UNCONFIRMED");
	let repeated = execute_at_mode(
		scope,
		params,
		(),
		|_, _| async { panic!("unknown planner was redispatched") },
		true,
	)
	.await
	.unwrap();
	assert_eq!(repeated["status"], "EXECUTION_UNCONFIRMED");
}

#[tokio::test]
async fn inconsistent_planning_claim_or_foreign_operation_remains_unconfirmed() {
	for change in ["policy", "budget", "digest", "operation"] {
		let (_temp, scope, params) = planning_fixture().await;
		let mut report = planning_report(true);
		match change {
			"policy" => report["policy_quality_verified"] = json!(true),
			"budget" => report["candidate_budget"]["head_budget_pass"] = json!(false),
			"digest" => report["program_sha256"] = json!(core_json::sha(b"detached")),
			_ => report = restored_fixture(),
		}
		let result = execute_at_mode(
			scope,
			params,
			(),
			move |header, _| async move { Ok(bound_reply(header, Some(report))) },
			true,
		)
		.await
		.unwrap();
		assert_eq!(result["status"], "EXECUTION_UNCONFIRMED");
		assert!(result["artifacts"]["final_checkpoint"].is_null());
	}
}

#[tokio::test]
async fn legacy_planner_route_keeps_original_request_identity_but_refuses_profile_substitution() {
	let (_temp, scope, params) = planning_fixture().await;
	let mut report = planning_report(true);
	report["condition"] =
		json!(hepta_weight_program_native::full_network::planner::ORIGINAL_TRUNK_PROFILE);
	report["representation_profile"] = report["condition"].clone();
	report["original_trunk_and_b49_required_unchanged"] = json!(true);
	report["original_trunk_and_b49_storage_verified"] = json!(true);
	report["program"] = json!([{"target":"readout","rect":[0,3,0,49],"operation":{
		"opcode":"add","alpha_word":"3ff0000000000000","delta_words":vec!["0000000000000000";147]}}]);
	report["program_sha256"] = json!(core_json::sha(
		&serde_json::to_vec(&report["program"]).unwrap()
	));
	let original_request_sha = params.expected_sha256.clone();
	let done = execute_at_mode(
		scope.clone(),
		params.clone(),
		(),
		move |header, _| async move {
			// The injected frame still binds the actual original captured request.
			Ok(bound_reply(header, Some(report)))
		},
		true,
	)
	.await
	.unwrap();
	assert_eq!(done["request_sha256"], original_request_sha);
	assert_eq!(done["status"], "EXECUTION_UNCONFIRMED");
	assert!(done["artifacts"]["final_checkpoint"].is_null());
	assert!(done["summary"]["validation_error"]
		.as_str()
		.unwrap()
		.contains("legacy planner-only route"));
	let again = execute_at_mode(
		scope,
		params,
		(),
		|_, _| async { panic!("reprofiled unknown result was redispatched") },
		true,
	)
	.await
	.unwrap();
	assert_eq!(again["terminal_sha256"], done["terminal_sha256"]);
}
