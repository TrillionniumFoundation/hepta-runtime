// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Synthetic evidence-contract controls only. No private checkpoint, real law,
//! Actor, graph DP, native execution, process launch, or remote IO is performed.
use super::*;
use std::path::PathBuf;

fn fixture() -> (Value, Value, Value, Value) {
	let mut actual = json!({});
	let mut baseline = json!({"A_roots":{},"X_roots":{},"root_distributions":{"A":{},"X":{}},"A_risk":{},"X_risk":{}});
	let mut margin = json!({"all64_root_comparison":{}});
	let mut result = json!({
		"root_values_exact":{},"all64_root_comparison":{},"root_mixture_risk_metrics":{},
		"truthful_evidence":{
			"whole_source_and_profile_bound":true,"parent_word_identity":true,
			"one_REPAIR_W2_word_and_REPAIR_bias_only":true,"complete_actual_forward":true,
			"baseline_full_score_word_and_complete_policy_cache_gate":true,"whole_graph_contract":true,
			"actual_value_and_legacy_risk_complete":true,"risk_mean_correction_identity":true},
		"original_A5_numerical_gates_with_new_explicit_cache_evidence":{"gates":{
			"evidence_complete":true,"strict_primary_mean_gain":true,
			"four_group_primary_mean_non_drop":true,"four_group_legacy_CVaR_non_drop":true,
			"four_group_legacy_shortfall_non_increase":true},"delta_J_exact":"159/128"},
		"unchanged_stronger_full64_gates":{"root_deltas_vs_X":{},"complete_stoploss_checks":{},
			"gates":{"per_root_J_non_drop_vs_X":false,
				"every_world_law_complete_stoploss_nonincrease_vs_X":false,
				"both_laws_strict_positive_in_an_IID_world":true,
				"both_laws_strict_positive_in_a_non_ood15_OOD_world":true,
				"full64_mean_J_strictly_above_MARGIN":true},
			"J_delta_all64_vs_X":"31/128","J_delta_all64_vs_MARGIN":"31/128"},
		"passes_all_quality_gates":false
	});
	for group in groups() {
		let (g, law) = group.split_once('/').unwrap();
		let mut nd = Vec::new();
		for i in 0..16 {
			let root = format!("{g}_{i:02}/{law}");
			let bad = root == "iid_00/learned";
			let x = if bad { "-1/4" } else { "1/4" };
			result["root_values_exact"][&root] = json!(x);
			baseline["A_roots"][&root] = json!("-1");
			baseline["X_roots"][&root] = json!("0");
			margin["all64_root_comparison"][&root] = json!({"actual":"0"});
			result["all64_root_comparison"][&root] = json!({
                "actual":x,"A":"-1","AXIS1":"0","MARGIN":"0",
                "delta_A":if bad {"3/4"} else {"5/4"},"delta_AXIS1":x,"delta_MARGIN":x});
			result["unchanged_stronger_full64_gates"]["root_deltas_vs_X"][&root] = json!(x);
			let knots = if bad {
				json!([{"knot":"-1/4","new_minus_old":"0"},{"knot":"0","new_minus_old":"1/4"}])
			} else {
				json!([{"knot":"0","new_minus_old":"0"},{"knot":"1/4","new_minus_old":"-1/4"}])
			};
			result["unchanged_stronger_full64_gates"]["complete_stoploss_checks"][&root] =
				json!({"safe":!bad,"new_atoms":1,"old_atoms":1,"knots":knots});
			nd.push(json!([[x, "1"]]));
		}
		actual[group] = json!(nd);
		baseline["root_distributions"]["A"][group] = json!(vec![json!([["-1", "1"]]); 16]);
		baseline["root_distributions"]["X"][group] = json!(vec![json!([["0", "1"]]); 16]);
		baseline["A_risk"][group] =
			json!({"lower_CVaR_5_percent":"-1","expected_shortfall_at_zero":"1"});
		baseline["X_risk"][group] =
			json!({"lower_CVaR_5_percent":"0","expected_shortfall_at_zero":"0"});
		result["root_mixture_risk_metrics"][group] = if group == "iid/learned" {
			json!({"lower_CVaR_5_percent":"-1/4","expected_shortfall_at_zero":"1/64"})
		} else {
			json!({"lower_CVaR_5_percent":"1/4","expected_shortfall_at_zero":"0"})
		};
	}
	(result, baseline, margin, actual)
}
#[test]
fn exact_full64_negative_is_a_complete_valid_outcome() {
	let (r, a, m, d) = fixture();
	let v = recheck(&r, &a, &m, &d, &|| Ok(())).unwrap();
	assert!(!v.accepted);
	assert!(v.original_a5.values().all(|x| *x));
	assert!(!v.stronger["per_root_J_non_drop_vs_X"]);
	assert!(!v.stronger["every_world_law_complete_stoploss_nonincrease_vs_X"]);
	assert_eq!(v.knots, 128);
}
#[test]
fn forged_acceptance_or_single_gate_cannot_override_exact_full64() {
	let (r, a, m, d) = fixture();
	let mut bad = r.clone();
	bad["passes_all_quality_gates"] = json!(true);
	assert!(recheck(&bad, &a, &m, &d, &|| Ok(())).is_err());
	for key in [
		"per_root_J_non_drop_vs_X",
		"every_world_law_complete_stoploss_nonincrease_vs_X",
	] {
		let mut bad = r.clone();
		bad["unchanged_stronger_full64_gates"]["gates"][key] = json!(true);
		assert!(recheck(&bad, &a, &m, &d, &|| Ok(())).is_err());
	}
}
#[test]
fn omitted_world_or_crossed_law_cannot_complete() {
	let (r, a, m, d) = fixture();
	let mut missing = r.clone();
	missing["root_values_exact"]
		.as_object_mut()
		.unwrap()
		.remove("ood_15/independent");
	assert!(recheck(&missing, &a, &m, &d, &|| Ok(())).is_err());
	let mut crossed = d.clone();
	crossed["iid/learned"] = d["iid/independent"].clone();
	assert!(recheck(&r, &a, &m, &crossed, &|| Ok(())).is_err());
}
#[test]
fn full_support_knots_cannot_be_omitted_or_forged() {
	let (r, a, m, d) = fixture();
	let mut missing = r.clone();
	missing["unchanged_stronger_full64_gates"]["complete_stoploss_checks"]["iid_00/learned"]
		["knots"]
		.as_array_mut()
		.unwrap()
		.pop();
	assert!(recheck(&missing, &a, &m, &d, &|| Ok(())).is_err());
	let mut wrong = r.clone();
	wrong["unchanged_stronger_full64_gates"]["complete_stoploss_checks"]["iid_00/learned"]
		["knots"][1]["new_minus_old"] = json!("0");
	assert!(recheck(&wrong, &a, &m, &d, &|| Ok(())).is_err());
}
#[test]
fn probability_mass_and_old_evidence_label_are_not_relaxed() {
	let (r, a, m, d) = fixture();
	let mut bad = d.clone();
	bad["ood/learned"][0][0][1] = json!("1/2");
	assert!(recheck(&r, &a, &m, &bad, &|| Ok(())).is_err());
	let mut old = r.clone();
	let x = old["truthful_evidence"]
		.as_object_mut()
		.unwrap()
		.remove("baseline_full_score_word_and_complete_policy_cache_gate")
		.unwrap();
	old["truthful_evidence"]["baseline_full_score_word_gate"] = x;
	assert!(recheck(&old, &a, &m, &d, &|| Ok(())).is_err());
}
#[test]
fn margin_comparison_and_exact_aggregate_are_bound() {
	let (r, a, m, d) = fixture();
	let mut bad = r.clone();
	bad["all64_root_comparison"]["ood_00/learned"]["MARGIN"] = json!("1");
	assert!(recheck(&bad, &a, &m, &d, &|| Ok(())).is_err());
	let mut bad = r.clone();
	bad["unchanged_stronger_full64_gates"]["J_delta_all64_vs_MARGIN"] = json!("1/4");
	assert!(recheck(&bad, &a, &m, &d, &|| Ok(())).is_err());
}
fn file(name: &str) -> File {
	File {
		path: PathBuf::from(format!("/private/{name}")),
		pin: artifact::Pin::of(name.as_bytes()),
	}
}
fn execution_fixture() -> (Authority, Value, Value, Value, Value, Value, Value) {
	let mut outputs = BTreeMap::new();
	for n in ["RESULTS.json", "COMPLETE.json", "MANIFEST.json"] {
		outputs.insert(n.into(), file(n));
	}
	let authority = Authority {
		schema: "wsp-two-coordinate-local-exec-negative-full64-authority.v1".into(),
		source_prepublication_commit: "11".repeat(20),
		actual_publication_commit: "22".repeat(20),
		expected_session_id: 123,
		exec_start: file("start"),
		exec_terminal: file("terminal"),
		root_dispatch: file("dispatch"),
		frozen_local_request: file("request"),
		source_manifest: file("source"),
		source_files: BTreeMap::new(),
		output_files: outputs,
		point: file("point"),
	};
	let request = json!({
		"schema":"fixed-candidate-original-Actor-full64-local-exec-request.v1",
		"status":"PREPARED_NOT_EXECUTED","automatic_retry":false,
		"old98_native_qualification_not_reused":true,"old_X_word_gate_not_claimed":true,
		"owner":{"sha256":SOURCE_OWNER},"source_manifest":authority.source_manifest.pin,
		"argv":["-I","-B","-u","/private/run_full64.py",authority.source_manifest.pin.sha256],
		"exec_command":{"cmd":format!("/private/python -I -B -u /private/run_full64.py {}",authority.source_manifest.pin.sha256)}
	});
	let start = json!({"chunk_id":"ab12","wall_time_seconds":1.0,"session_id":123,"original_token_count":0,"output":""});
	let result = json!({"counts":{"predict_returns":60264}});
	let complete = json!({"counts":{"predict_returns":60264}});
	let end = json!({"status":STATUS,"counts":result["counts"],"passes_all_quality_gates":false,
        "RESULTS":authority.output_files["RESULTS.json"].pin,
        "COMPLETE":authority.output_files["COMPLETE.json"].pin,
        "MANIFEST":authority.output_files["MANIFEST.json"].pin});
	let terminal = json!({"chunk_id":"cd34","wall_time_seconds":0.1,"exit_code":0,"original_token_count":50,
        "output":format!("{}\n",serde_json::to_string(&end).unwrap())});
	let dispatch = json!({"source_commit":authority.source_prepublication_commit,
        "stage_originals_fully_verified":true,"all99_pins_match":true,"AST15":true,
        "unique_scientific_attempt":1,"request":request["exec_command"]});
	(
		authority, start, terminal, dispatch, request, result, complete,
	)
}
#[test]
fn real_local_exec_shape_does_not_invent_h_job_fields() {
	let (a, s, t, d, q, r, c) = execution_fixture();
	execution(&a, &s, &t, &d, &q, &r, &c).unwrap();
	assert!(t.get("session_id").is_none());
	assert!(t.get("job_id").is_none());
	assert!(t.get("output_durable").is_none());
}
#[test]
fn wrong_session_failure_and_opaque_terminal_are_rejected() {
	let (a, s, t, d, q, r, c) = execution_fixture();
	let mut wrong = s.clone();
	wrong["session_id"] = json!(124);
	assert!(execution(&a, &wrong, &t, &d, &q, &r, &c).is_err());
	let mut wrong = t.clone();
	wrong["exit_code"] = json!(2);
	assert!(execution(&a, &s, &wrong, &d, &q, &r, &c).is_err());
	assert!(execution(&a, &s, &json!({"x":1}), &d, &q, &r, &c).is_err());
}
#[test]
fn local_terminal_sha_and_source_dispatch_are_not_interchangeable() {
	let (a, s, t, d, q, r, c) = execution_fixture();
	let mut wrong = d.clone();
	wrong["unique_scientific_attempt"] = json!(2);
	assert!(execution(&a, &s, &t, &wrong, &q, &r, &c).is_err());
	let mut wrong = t.clone();
	let mut end: Value = serde_json::from_str(wrong["output"].as_str().unwrap()).unwrap();
	end["RESULTS"]["sha256"] = json!("00".repeat(32));
	wrong["output"] = json!(serde_json::to_string(&end).unwrap());
	assert!(execution(&a, &s, &wrong, &d, &q, &r, &c).is_err());
}
