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

//! Manufactured controller frames, not model or graph quality evidence.
//! No network, hidden/head evaluation or DP is performed by these tests.
use super::*;

fn scalar(c: &str) -> Value {
	json!({"coefficient_hex":c,"exponent":0})
}
fn rebind(r: &mut Value) {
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
	for (raw, sha) in [
		("native_hidden_f64_le_hex", "native_hidden_f64_le_sha256"),
		("z_f64_le_hex", "z_sha256"),
	] {
		r[sha] = json!(core_json::sha(
			&core_json::unhex(r[raw].as_str().unwrap(), MAX_REPORT).unwrap()
		));
	}
	let p = &r["numeric_profile"];
	let mut words = vec![p["mxcsr_control"].as_u64().unwrap().to_le_bytes()];
	for field in [
		"separated_word",
		"fused_word",
		"underflow_word",
		"tiny_add_word",
	] {
		words.push(
			u64::from_str_radix(p[field].as_str().unwrap(), 16)
				.unwrap()
				.to_le_bytes(),
		);
	}
	let parts: Vec<_> = words.iter().map(|w| w.as_slice()).collect();
	r["numeric_profile_sha256"] = json!(core_json::framed_sha(
		"hepta.weight.native-bump-floor.numeric-profile.v1",
		&parts
	));
	let mut parts = Vec::new();
	for field in [
		"feature_profile",
		"head_profile",
		"floor_profile",
		"mask_profile",
		"baseline_checkpoint_sha256",
		"original_anchor_checkpoint_sha256",
		"fixed_noneditable_model_semantics_sha256",
		"graph_sha256",
		"state_order_sha256",
		"feature_sha256",
		"z_sha256",
		"numeric_profile_sha256",
	] {
		parts.push(r[field].as_str().unwrap().as_bytes());
	}
	let size = r["states"].as_u64().unwrap().to_le_bytes();
	parts.push(&size);
	r["feature_binding_sha256"] = json!(core_json::framed_sha(
		"hepta.weight.native-bump-floor.x85-models-z.v1",
		&parts
	));
}

fn fixture(n: usize, empty: bool) -> (Value, Vec<u8>) {
	let mut r = json!({
		"schema":"hepta.weight.native-bump-floor-certificate.v1",
		"status":if empty {"UNAVAILABLE_IN_THIS_SUFFICIENT_ACTION_FAMILY"} else {"SUFFICIENT_ACTION_CERTIFICATE_COMPUTED"},
		"fixed_original_anchor_B49_verified":true,"source_parameter_writes":0,
		"all_state_floor_abstract_policy_certified":!empty,"sufficient_action_witness_exists":!empty,
		"states":n,"initial_state_index":0,
		"raw_empty_state_indices":if empty {vec![0]} else {vec![]},"fixed_b_empty_state_indices":if empty {vec![0]} else {vec![]},
		"numeric_profile":{"mxcsr_control":8064,"separated_word":"0000000000000000","fused_word":"bc90000000000000",
			"underflow_word":"0008000000000000","tiny_add_word":"0000000000000002"},
		"feature_binding_domain":"hepta.weight.native-bump-floor.x85-models-z.v1",
		"feature_profile":"hepta.renewal.bound-supplied-x85.native-hidden.v1",
		"head_profile":"hepta.renewal.sum49-separated.native-exp.first-index.v1",
		"floor_profile":"hepta.renewal.exact-dyadic-baseline-plus-z.v1","mask_profile":"fixed_b_whole_q_cover_v1",
		"z_upper_bound_word":"4010000000000000","z_upper_bound_scope":"interface constraint, not a proved value bound",
		"signed_zero_rule":"exact zero for arithmetic; original z, X, model and graph bytes remain bound",
		"native_score_tie_rule":"first_legal_index","witness_tie_rule":"first_safe_fixed_b_index; null at empty rows; not neural realizability",
		"fixed_b_cover_scope":"all legal Q1..3 plus exactly the native first-index terminal winner; no additional STOP",
		"safe_family_scope":"Q_L >= L is sufficient, not necessary, for all-state V >= L; an empty row is only unavailable in this sufficient action family",
		"value_units":"the supplied graph terminal-payoff and edge-fee units; z uses the same units",
		"arithmetic_scope":"exact stored binary64 dyadics on admitted six-tick DAG; no probability renormalization, Q32 rounding, cyclic reset or general NDU aggregation",
		"work":{"hidden_forward_rows":n,"head_forward_rows":n,"exact_policy_evaluations":1,"policy_selected_action_rows":n,
			"policy_selected_edge_terms":0,"exact_bump_additions":n,"safe_action_rows":3*n,"safe_edge_terms":0,
			"gradient_steps":0,"optimizer_steps":0,"new_worlds":0,"candidate_materializations":0}
	});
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
		"fixed_noneditable_model_semantics_sha256",
		"baseline_complete_trunk_f64_le_sha256",
		"baseline_head_f64_le_sha256",
		"original_anchor_head_f64_le_sha256",
		"fixed_b49_f64_le_sha256",
		"baseline_logit_score_trace_sha256",
	] {
		r[field] = json!(core_json::sha(field.as_bytes()));
	}
	r["baseline_budget"] = json!({"head_mode":"anchor_q147_half_norm","structure_mode":"anchor_charge_column_norm",
        "head_anchor_squared_distance":scalar("0"),"structure_anchor_squared_distance":scalar("0"),"combined_anchor_squared_distance":scalar("0"),
        "head_budget_squared":scalar("1"),"structure_budget_squared":scalar("1"),"head_budget_pass":true,"structure_budget_pass":true,
        "head_budget_compared_without_sqrt":true,"structural_cost_is_separately_accounted":true});
	r["state_ids"] = json!((0..n)
		.map(|i| core_json::sha(format!("manufactured floor state {i}").as_bytes()))
		.collect::<Vec<_>>());
	for (field, value) in [
		("baseline_actions", json!(0)),
		("baseline_values", scalar("0")),
		("floor_values", scalar("0")),
		("legal_action_masks", json!(49)),
		("safe_action_masks", json!(49)),
		("fixed_b_whole_q_action_cover", json!(1)),
		("safe_fixed_b_action_masks", json!(1)),
		("witness_action_by_state", json!(0)),
		("fixed_terminal_winners", json!(0)),
		("belief_logit_words", json!("0000000000000000")),
		(
			"terminal_score_words_order_0_4_5",
			json!(["0000000000000000", "0000000000000000", "0000000000000000"]),
		),
		(
			"action_values",
			json!([scalar("0"), null, null, null, scalar("0"), scalar("0")]),
		),
		(
			"action_margins",
			json!([scalar("0"), null, null, null, scalar("0"), scalar("0")]),
		),
	] {
		r[field] = json!(vec![value; n]);
	}
	let mut z = vec![0u8; n * 8];
	if empty {
		z[..8].copy_from_slice(&1f64.to_le_bytes());
		r["floor_values"][0] = scalar("1");
		r["action_margins"][0] =
			json!([scalar("-1"), null, null, null, scalar("-1"), scalar("-1")]);
		r["safe_action_masks"][0] = json!(0);
		r["safe_fixed_b_action_masks"][0] = json!(0);
		r["witness_action_by_state"][0] = Value::Null;
	}
	r["z_f64_le_hex"] = json!(core_json::hex(&z));
	let mut h = vec![0u8; n * 49 * 8];
	for i in 0..n {
		h[(i * 49 + 48) * 8..(i * 49 + 49) * 8].copy_from_slice(&1f64.to_le_bytes());
	}
	r["native_hidden_f64_le_hex"] = json!(core_json::hex(&h));
	let baseline = b"manufactured baseline bytes";
	let anchor = b"distinct original norm-anchor bytes";
	let graph = b"manufactured wire: this owner fixture does not claim native graph admission";
	let x = vec![0u8; n * 85 * 8];
	r["baseline_checkpoint_sha256"] = json!(core_json::sha(baseline));
	r["original_anchor_checkpoint_sha256"] = json!(core_json::sha(anchor));
	r["graph_sha256"] = json!(core_json::sha(graph));
	r["feature_sha256"] = json!(core_json::sha(&x));
	rebind(&mut r);
	let mut e =
		json!({"graph_wire_hex":core_json::hex(graph),"feature_f64_le_hex":core_json::hex(&x)});
	for field in [
		"graph_sha256",
		"feature_sha256",
		"state_ids",
		"state_order_sha256",
		"numeric_profile_sha256",
		"z_f64_le_hex",
		"z_sha256",
		"mask_profile",
		"feature_binding_sha256",
	] {
		e[field] = r[field].clone();
	}
	let request = json!({"operation":"compile_neuron_charge244_bump_floor",
        "baseline":{"sha256":core_json::sha(baseline),"bytes_hex":core_json::hex(baseline)},
        "anchor":{"sha256":core_json::sha(anchor),"bytes_hex":core_json::hex(anchor)},"evidence":e});
	(r, serde_json::to_vec(&request).unwrap())
}
fn intent(bytes: &[u8]) -> Intent {
	Intent {
		schema: INTENT_SCHEMA.into(),
		receipt_id: format!("{ID_PREFIX}{}", core_json::sha(b"bump-floor owner fixture")),
		owner_sha256: core_json::sha(b"fixture owner"),
		policy_sha256: core_json::sha(b"fixture policy"),
		request_id: "bump-floor-fixture".into(),
		source_path: "/explicit-fixture-not-read".into(),
		request: pin(bytes),
		implementation: json!({"manufactured_fixture":true}),
		planner_only: false,
	}
}
fn frame(i: &Intent, r: Value) -> Value {
	let mut v = json!({"schema":"hepta.weight.native-program-reply.v1","ok":true,"correlation_id":i.receipt_id,
        "request_sha256":i.request.sha256,"core_source_binding_sha256":weight_program_worker::core_binding_sha(),
        "named_source_bindings":weight_program_worker::source_bindings(),
        "reported_limits":{"address_space_bytes":768*1024*1024u64,"cpu_seconds":25,"file_size_bytes":MAX_REPORT,"open_files":64,"core_file_bytes":0},
        "post_read_guard_applied":true,"authorization_verified_here":false,"durable_receipt":false,"publication_performed":false,
        "production_eligible":false,"operation_report":r});
	resign(&mut v);
	v
}
fn resign(v: &mut Value) {
	v.as_object_mut()
		.unwrap()
		.remove("complete_reply_payload_sha256");
	v["complete_reply_payload_sha256"] = json!(core_json::sha(&serde_json::to_vec(v).unwrap()));
}
fn accepted(r: Value, bytes: &[u8]) -> Result<(String, Value, Option<Vec<u8>>)> {
	let i = intent(bytes);
	checked_reply_for_request(&frame(&i, r), &i, bytes)
}

#[test]
fn bump_floor_available_and_empty_are_read_only_certificates() {
	for empty in [false, true] {
		let (r, b) = fixture(2, empty);
		let (status, s, artifact) = accepted(r, &b).unwrap();
		assert_eq!(status, "COMPLETED_CERTIFICATE");
		assert!(artifact.is_none());
		assert_eq!(s["sufficient_action_witness_exists"], !empty);
		assert_eq!(s["full_value_floor_family_no_go"], false);
		assert_eq!(s["program_accepted"], false);
		assert_eq!(s["shared_q147_realizability_proved"], false);
		assert_eq!(s["captured_request_binding_verified"], true);
		assert_eq!(s["owner_independently_recomputed_graph_dp"], false);
	}
}
#[test]
fn bump_floor_supports_4096_without_reusing_512_gpi_limit() {
	let (r, b) = fixture(4096, false);
	assert!(accepted(r, &b).is_ok());
	let (mut r, b) = fixture(2, false);
	r["states"] = json!(4097);
	assert!(accepted(r, &b).is_err());
}
#[test]
fn bump_floor_rejects_forged_empty_coverage_witness_and_no_go() {
	for (path, value) in [
		("/raw_empty_state_indices", json!([])),
		("/fixed_b_empty_state_indices", json!([0, 0])),
		("/witness_action_by_state/0", json!(0)),
		("/sufficient_action_witness_exists", json!(true)),
		("/full_value_floor_family_no_go", json!(true)),
		("/safe_fixed_b_action_masks/0", json!(64)),
	] {
		let (mut r, b) = fixture(2, true);
		*r.pointer_mut(path).unwrap() = value;
		assert!(accepted(r, &b).is_err(), "{path}");
	}
}
#[test]
fn bump_floor_rechecks_exact_z_and_action_subtraction_not_only_signs() {
	for (path, value) in [
		("/floor_values/0", scalar("1")),
		("/action_margins/0/0", scalar("1")),
		("/action_values/0/4", scalar("1")),
		("/action_margins/0/1", scalar("0")),
		("/action_values/0/0/exponent", json!(-7519)),
		("/action_values/0/0/coefficient_hex", json!("2")),
	] {
		let (mut r, b) = fixture(2, false);
		*r.pointer_mut(path).unwrap() = value;
		assert!(accepted(r, &b).is_err(), "{path}");
	}
}
#[test]
fn bump_floor_rejects_rehashed_report_detached_from_original_request() {
	for field in [
		"baseline_checkpoint_sha256",
		"original_anchor_checkpoint_sha256",
		"graph_sha256",
		"feature_sha256",
	] {
		let (mut r, b) = fixture(2, false);
		r[field] = json!(core_json::sha(b"self-consistent substituted identity"));
		rebind(&mut r);
		assert!(accepted(r, &b).is_err(), "{field}");
	}
	let (r, b) = fixture(2, false);
	let mut v: Value = core_json::parse(&b).unwrap();
	v["baseline"]["bytes_hex"] = json!("00");
	assert!(accepted(r, &serde_json::to_vec(&v).unwrap()).is_err());
}
#[test]
fn bump_floor_signed_zero_is_equal_arithmetic_but_distinct_bound_bytes() {
	let (mut r, b) = fixture(2, false);
	let old = r["z_sha256"].clone();
	let z = [(-0f64).to_le_bytes(), 0f64.to_le_bytes()].concat();
	r["z_f64_le_hex"] = json!(core_json::hex(&z));
	rebind(&mut r);
	assert_ne!(r["z_sha256"], old);
	assert!(accepted(r.clone(), &b).is_err());
	let mut input: Value = core_json::parse(&b).unwrap();
	for field in ["z_f64_le_hex", "z_sha256", "feature_binding_sha256"] {
		input["evidence"][field] = r[field].clone();
	}
	// -0 and +0 tie: first terminal action remains 0.
	r["terminal_score_words_order_0_4_5"][0][0] = json!("8000000000000000");
	assert!(accepted(r, &serde_json::to_vec(&input).unwrap()).is_ok());
}
#[test]
fn bump_floor_rejects_teacher_candidate_scope_and_profile_injection() {
	for field in [
		"teacher_actions",
		"teacher_sources",
		"program",
		"final_checkpoint_hex",
	] {
		let (mut r, b) = fixture(2, false);
		r[field] = Value::Null;
		assert!(accepted(r, &b).is_err(), "{field}");
	}
	for (path, value) in [
		("/numeric_profile/mxcsr_control", json!(8064 | 0x8000)),
		("/numeric_profile/tiny_add_word", json!("0000000000000001")),
		("/feature_origin_authenticated_here", json!(true)),
		("/graph_generation_or_law_proved_here", json!(true)),
		("/safe_family_scope", json!("all parameters infeasible")),
		("/work/exact_policy_evaluations", json!(2)),
		("/work/safe_edge_terms", json!(19)),
	] {
		let (mut r, b) = fixture(2, false);
		*r.pointer_mut(path).unwrap() = value;
		rebind(&mut r);
		assert!(accepted(r, &b).is_err(), "{path}");
	}
}
#[test]
fn bump_floor_rejects_source_pin_and_incomplete_cli_envelope() {
	let (r, b) = fixture(2, false);
	let i = intent(&b);
	let mut v = frame(&i, r.clone());
	v["named_source_bindings"]["files"]["src/mcp/weight_program_bump_floor.rs"] =
		json!(core_json::sha(b"wrong owner checker"));
	resign(&mut v);
	assert!(checked_reply_for_request(&v, &i, &b).is_err());
	let mut r = r;
	r["request_sha256"] = json!(i.request.sha256);
	assert!(accepted(r, &b).is_err());
}
#[test]
fn bump_floor_rejects_hidden_extent_bias_and_terminal_tie_corruption() {
	for (path, value) in [
		("/native_hidden_f64_le_hex", json!("00")),
		("/fixed_terminal_winners/0", json!(4)),
		("/action_values/0", json!([])),
		("/witness_action_by_state", json!([])),
		("/legal_action_masks/0", json!(17)),
	] {
		let (mut r, b) = fixture(2, false);
		*r.pointer_mut(path).unwrap() = value;
		rebind(&mut r);
		assert!(accepted(r, &b).is_err(), "{path}");
	}
	let (mut r, b) = fixture(2, false);
	let mut h =
		core_json::unhex(r["native_hidden_f64_le_hex"].as_str().unwrap(), MAX_REPORT).unwrap();
	h[48 * 8..49 * 8].fill(0);
	r["native_hidden_f64_le_hex"] = json!(core_json::hex(&h));
	rebind(&mut r);
	assert!(accepted(r, &b).is_err());
}
#[test]
fn bump_floor_rejects_input_teacher_profile_and_partial_capture() {
	for (path, value) in [
		("/evidence/mask_profile", json!("old_gpi")),
		("/operation", json!("inspect_neuron_charge244")),
	] {
		let (r, b) = fixture(2, false);
		let mut v: Value = core_json::parse(&b).unwrap();
		*v.pointer_mut(path).unwrap() = value;
		assert!(accepted(r, &serde_json::to_vec(&v).unwrap()).is_err());
	}
	let (r, b) = fixture(2, false);
	let mut v: Value = core_json::parse(&b).unwrap();
	v["teacher_actions"] = json!([0, 0]);
	assert!(accepted(r.clone(), &serde_json::to_vec(&v).unwrap()).is_err());
	let i = intent(&b);
	assert!(checked_reply_for_request(&frame(&i, r), &i, &b[..b.len() - 1]).is_err());
}

#[tokio::test]
async fn bump_floor_durable_query_read_preserves_original_without_candidate_or_redispatch() {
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
		owner: core_json::sha(b"bump floor authenticated owner"),
		policy: core_json::sha(b"bump floor policy"),
	};
	let (r, b) = fixture(2, true);
	let path = source.join("request.json");
	tokio::fs::write(&path, &b).await.unwrap();
	let params = ExecuteParams {
		path: path.to_str().unwrap().into(),
		expected_sha256: core_json::sha(&b),
		request_id: "one-bump-floor".into(),
	};
	let done = execute_at(
		scope.clone(),
		params.clone(),
		(),
		|header, bytes| async move {
			let h: Value = core_json::parse(&header).unwrap();
			let mut i = intent(&bytes);
			i.receipt_id = h["correlation_id"].as_str().unwrap().into();
			Ok(frame(&i, r))
		},
	)
	.await
	.unwrap();
	assert_eq!(done["status"], "COMPLETED_CERTIFICATE");
	assert!(done["artifacts"]["final_checkpoint"].is_null());
	assert_eq!(done["summary"]["captured_request_binding_verified"], true);
	tokio::fs::remove_file(path).await.unwrap();
	let reused = execute_at(scope.clone(), params, (), |_, _| async {
		panic!("completed floor redispatched")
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
