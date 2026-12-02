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

//! Manufactured controller reports: no real model, neural call or graph DP.
use super::*;

fn scalar(coefficient: &str) -> Value {
	json!({"coefficient_hex":coefficient,"exponent":0})
}

fn rebind(r: &mut Value) {
	let profile = &r["numeric_profile"];
	let mut words = vec![profile["mxcsr_control"].as_u64().unwrap().to_le_bytes()];
	for field in [
		"separated_word",
		"fused_word",
		"underflow_word",
		"tiny_add_word",
	] {
		words.push(
			u64::from_str_radix(profile[field].as_str().unwrap(), 16)
				.unwrap()
				.to_le_bytes(),
		);
	}
	let parts: Vec<_> = words.iter().map(|w| w.as_slice()).collect();
	r["numeric_profile_sha256"] = json!(core_json::framed_sha(
		"hepta.weight.native-gpi.numeric-profile.v1",
		&parts
	));
	let parts: Vec<_> = r["state_ids"]
		.as_array()
		.unwrap()
		.iter()
		.map(|id| id.as_str().unwrap().as_bytes())
		.collect();
	r["state_order_sha256"] = json!(core_json::framed_sha(
		"hepta.weight.state-sequence.v1",
		&parts
	));
	let raw = core_json::unhex(
		r["native_hidden_f64_le_hex"].as_str().unwrap(),
		512 * 49 * 8,
	)
	.unwrap();
	r["native_hidden_f64_le_sha256"] = json!(core_json::sha(&raw));
	let mut parts = Vec::new();
	for field in [
		"feature_profile",
		"head_profile",
		"baseline_checkpoint_sha256",
		"component_checkpoint_sha256",
		"original_anchor_checkpoint_sha256",
		"fixed_noneditable_model_semantics_sha256",
		"graph_sha256",
		"state_order_sha256",
		"feature_sha256",
		"numeric_profile_sha256",
	] {
		parts.push(r[field].as_str().unwrap().as_bytes());
	}
	let size = r["states"].as_u64().unwrap().to_le_bytes();
	parts.push(&size);
	r["feature_binding_sha256"] = json!(core_json::framed_sha(
		"hepta.weight.native-gpi.x85-models.v1",
		&parts
	));
}

fn fixture(conflict: bool) -> Value {
	let mut r = json!({
		"schema":"hepta.weight.native-gpi-safe-action-certificate.v1","status":"CERTIFICATE_COMPUTED",
		"same_complete_trunk_verified":true,"fixed_original_anchor_B49_verified":true,
		"all_state_floor_abstract_policy_exists":true,"source_parameter_writes":0,
		"states":2,"initial_state_index":0
	});
	r["state_ids"] = json!([
		core_json::sha(b"GPI state 0"),
		core_json::sha(b"GPI state 1")
	]);
	for field in ["baseline_actions", "component_actions", "teacher_actions"] {
		r[field] = json!([0, 0]);
	}
	r["teacher_sources"] = json!(["component", "component"]);
	for field in ["baseline_values", "component_values", "floor_values"] {
		r[field] = json!([scalar("0"), scalar("0")]);
	}
	let action_values = json!([scalar("0"), null, null, null, scalar("0"), scalar("0")]);
	r["action_values"] = json!([action_values.clone(), action_values]);
	r["safe_action_masks"] = json!([49, 49]);
	for field in ["fixed_b_whole_q_action_cover", "safe_fixed_b_action_masks"] {
		r[field] = json!([1, 1]);
	}
	r["fixed_terminal_winners"] = json!([0, 0]);
	let zeros = json!(["0000000000000000", "0000000000000000", "0000000000000000"]);
	r["terminal_score_words_order_0_4_5"] = json!([zeros.clone(), zeros]);
	r["belief_logit_words"] = json!(["0000000000000000", "0000000000000000"]);
	let scopes = json!({
		"teacher_value_tie_rule":"component_on_exact_value_tie_not_neural_score_tie","native_score_tie_rule":"first_legal_index",
		"fixed_b_cover_scope":"all legal Q1..3 plus exactly the native first-index terminal winner; no additional STOP",
		"safe_family_scope":"Q_g >= g is sufficient, not necessary, for all-state V >= g",
		"alias_scope":"empty intersection excludes only this sufficient safe family under the common H and same legal mask; different-mask priority compatibility is not checked",
		"feature_binding_domain":"hepta.weight.native-gpi.x85-models.v1","feature_profile":"hepta.renewal.bound-supplied-x85.native-hidden.v1","head_profile":"hepta.renewal.sum49-separated.native-exp.first-index.v1"
	});
	r.as_object_mut()
		.unwrap()
		.extend(scopes.as_object().unwrap().clone());
	r["numeric_profile"] = json!({"mxcsr_control":8064,"separated_word":"0000000000000000","fused_word":"bc90000000000000","underflow_word":"0008000000000000","tiny_add_word":"0000000000000002"});
	r["work"] = json!({"hidden_forward_rows":2,"head_forward_rows":4,"exact_policy_evaluations":2,
		"policy_selected_action_rows":4,"policy_selected_edge_terms":0,"safe_action_rows":6,"safe_edge_terms":0,
		"gradient_steps":0,"optimizer_steps":0,"new_worlds":0,"candidate_materializations":0});
	for flag in [
		"shared_q147_realizability_proved",
		"full_value_floor_family_no_go",
		"feature_origin_authenticated_here",
		"graph_generation_or_law_proved_here",
		"independent_new_world_evidence",
		"candidate_quality_verified",
		"accepted",
		"source_modified",
		"automatic_rollback_executed",
		"durable_receipt",
		"live_pointer_changed",
		"production_eligible",
	] {
		r[flag] = json!(false);
	}
	for field in [
		"baseline_checkpoint_sha256",
		"component_checkpoint_sha256",
		"original_anchor_checkpoint_sha256",
		"fixed_noneditable_model_semantics_sha256",
		"baseline_head_f64_le_sha256",
		"component_head_f64_le_sha256",
		"original_anchor_head_f64_le_sha256",
		"fixed_b49_f64_le_sha256",
		"graph_sha256",
		"feature_sha256",
		"baseline_logit_score_trace_sha256",
		"component_logit_score_trace_sha256",
	] {
		r[field] = json!(core_json::sha(field.as_bytes()));
	}
	let budget = json!({"head_mode":"anchor_q147_half_norm","structure_mode":"anchor_charge_column_norm",
		"head_anchor_squared_distance":scalar("0"),"structure_anchor_squared_distance":scalar("0"),"combined_anchor_squared_distance":scalar("0"),
		"head_budget_squared":scalar("1"),"structure_budget_squared":scalar("1"),"head_budget_pass":true,"structure_budget_pass":true,
		"head_budget_compared_without_sqrt":true,"structural_cost_is_separately_accounted":true});
	r["baseline_budget"] = budget.clone();
	r["component_budget"] = budget;
	let mut row = vec![0u8; 49 * 8];
	row[48 * 8..49 * 8].copy_from_slice(&1f64.to_le_bytes());
	r["native_hidden_f64_le_hex"] = json!(core_json::hex(&[row.clone(), row.clone()].concat()));
	if conflict {
		r["baseline_values"] = json!([scalar("1"), scalar("0")]);
		r["component_values"] = json!([scalar("0"), scalar("1")]);
		r["floor_values"] = json!([scalar("1"), scalar("1")]);
		r["component_actions"] = json!([1, 1]);
		r["teacher_actions"] = json!([0, 1]);
		r["teacher_sources"] = json!(["baseline", "component"]);
		r["action_values"] = json!([
			[
				scalar("1"),
				scalar("0"),
				null,
				null,
				scalar("0"),
				scalar("0")
			],
			[
				scalar("0"),
				scalar("1"),
				null,
				null,
				scalar("0"),
				scalar("0")
			]
		]);
		r["safe_action_masks"] = json!([1, 2]);
		r["safe_fixed_b_action_masks"] = json!([1, 2]);
		r["fixed_b_whole_q_action_cover"] = json!([3, 3]);
		r["work"]["safe_action_rows"] = json!(8);
	}
	r["same_hidden_and_legal_mask_groups"] = json!([{"state_indices":[0,1],"hidden_f64_le_sha256":core_json::sha(&row),"legal_action_mask":if conflict {51}else{49},"safe_fixed_b_intersection":if conflict {0}else{1},"empty_intersection":conflict}]);
	r["sufficient_safe_family_shared_score_excluded"] = json!(conflict);
	rebind(&mut r);
	r
}

fn intent() -> Intent {
	Intent {
		schema: INTENT_SCHEMA.into(),
		receipt_id: format!("{ID_PREFIX}{}", core_json::sha(b"GPI controller fixture")),
		owner_sha256: core_json::sha(b"GPI owner"),
		policy_sha256: core_json::sha(b"GPI policy"),
		request_id: "gpi-fixture".into(),
		source_path: "/explicit-fixture-not-read".into(),
		request: pin(b"manufactured GPI request"),
		implementation: implementation(),
		planner_only: false,
	}
}

fn reply(intent: &Intent, report: Value) -> Value {
	let mut result = json!({"schema":"hepta.weight.native-program-reply.v1","ok":true,"correlation_id":intent.receipt_id,
		"request_sha256":intent.request.sha256,"core_source_binding_sha256":weight_program_worker::core_binding_sha(),
		"named_source_bindings":weight_program_worker::source_bindings(),"reported_limits":{"address_space_bytes":768*1024*1024u64,"cpu_seconds":25,"file_size_bytes":MAX_REPORT,"open_files":64,"core_file_bytes":0},
		"post_read_guard_applied":true,"authorization_verified_here":false,"durable_receipt":false,"publication_performed":false,"production_eligible":false,"operation_report":report});
	result["complete_reply_payload_sha256"] =
		json!(core_json::sha(&serde_json::to_vec(&result).unwrap()));
	result
}

#[test]
fn gpi_certificate_and_sufficient_alias_conflict_never_accept_a_checkpoint() {
	let i = intent();
	for conflict in [false, true] {
		let (status, summary, final_bytes) =
			checked_reply(&reply(&i, fixture(conflict)), &i).unwrap();
		assert_eq!(status, "COMPLETED_CERTIFICATE");
		assert!(final_bytes.is_none());
		assert_eq!(summary["program_accepted"], false);
		assert_eq!(
			summary["sufficient_safe_family_shared_score_excluded"],
			conflict
		);
		assert_eq!(summary["full_value_floor_family_no_go"], false);
		assert_eq!(summary["shared_q147_realizability_proved"], false);
	}
}

#[test]
fn gpi_rejects_extent_tie_budget_provenance_and_work_corruption() {
	let i = intent();
	for (path, replacement) in [
		("/states", json!(3)),
		("/teacher_sources/0", json!("baseline")),
		("/fixed_terminal_winners/0", json!(4)),
		("/fixed_b_whole_q_action_cover/0", json!(17)),
		("/safe_fixed_b_action_masks/0", json!(2)),
		("/same_hidden_and_legal_mask_groups", json!([])),
		("/baseline_budget/head_budget_pass", json!(false)),
		("/component_budget/structure_budget_pass", json!(false)),
		(
			"/feature_binding_sha256",
			json!(core_json::sha(b"detached")),
		),
		("/work/safe_action_rows", json!(5)),
		("/work/candidate_materializations", json!(1)),
		("/candidate_quality_verified", json!(true)),
		("/full_value_floor_family_no_go", json!(true)),
		("/feature_origin_authenticated_here", json!(true)),
		("/accepted", json!(true)),
		("/baseline_values/0/coefficient_hex", json!("2")),
	] {
		let mut r = fixture(false);
		*r.pointer_mut(path).unwrap() = replacement;
		assert!(checked_reply(&reply(&i, r), &i).is_err(), "{path}");
	}
	let mut r = fixture(false);
	r["final_checkpoint_hex"] = json!("00");
	assert!(checked_reply(&reply(&i, r), &i).is_err());
	let mut planner = intent();
	planner.planner_only = true;
	assert!(checked_reply(&reply(&planner, fixture(false)), &planner).is_err());
}

#[test]
fn gpi_rechecks_full_hidden_bias_profile_and_unique_state_bindings() {
	let i = intent();
	let mut r = fixture(false);
	r["state_ids"][1] = r["state_ids"][0].clone();
	rebind(&mut r);
	assert!(checked_reply(&reply(&i, r), &i).is_err());
	let mut r = fixture(false);
	r["numeric_profile"]["mxcsr_control"] = json!(8064 | 0x8000);
	rebind(&mut r);
	assert!(checked_reply(&reply(&i, r), &i).is_err());
	let mut r = fixture(false);
	let mut raw = core_json::unhex(r["native_hidden_f64_le_hex"].as_str().unwrap(), 1024).unwrap();
	raw[48 * 8..49 * 8].copy_from_slice(&0f64.to_le_bytes());
	r["native_hidden_f64_le_hex"] = json!(core_json::hex(&raw));
	rebind(&mut r);
	assert!(checked_reply(&reply(&i, r), &i).is_err());
}

#[tokio::test]
async fn gpi_durable_report_reuses_original_identity_without_final_or_redispatch() {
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
		owner: core_json::sha(b"gpi authenticated owner"),
		policy: core_json::sha(b"gpi policy"),
	};
	let bytes =
		br#"{"operation":"compile_neuron_charge244_gpi","manufactured_controller_fixture":true}"#;
	let path = source.join("request.json");
	tokio::fs::write(&path, bytes).await.unwrap();
	let params = ExecuteParams {
		path: path.to_str().unwrap().into(),
		expected_sha256: core_json::sha(bytes),
		request_id: "one-gpi".into(),
	};
	let done = execute_at(scope.clone(), params.clone(), (), |header, _| async move {
		let h: Value = core_json::parse(&header).unwrap();
		let mut i = intent();
		i.receipt_id = h["correlation_id"].as_str().unwrap().into();
		i.request.sha256 = h["payload_sha256"].as_str().unwrap().into();
		Ok(reply(&i, fixture(false)))
	})
	.await
	.unwrap();
	assert_eq!(done["status"], "COMPLETED_CERTIFICATE");
	assert!(done["artifacts"]["final_checkpoint"].is_null());
	tokio::fs::remove_file(path).await.unwrap();
	let reused = execute_at(scope.clone(), params, (), |_, _| async {
		panic!("completed GPI redispatched")
	})
	.await
	.unwrap();
	assert_eq!(reused["reused"], true);
	assert_eq!(reused["terminal_sha256"], done["terminal_sha256"]);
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
