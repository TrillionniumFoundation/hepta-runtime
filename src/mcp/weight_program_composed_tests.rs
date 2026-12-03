// Copyright 2026 TrillionniumFoundation
// Licensed under the Apache License, Version 2.0.

//! Semantic checker controls only. These do not manufacture an auth/seccomp frame.
use super::*;
use hepta_weight_program_native::{full_network::FullCheckpoint, json as encoding, transaction};
use native::{FEATURE_SOURCE_NAME, GRAPH_SOURCE_NAME, OBJECTIVE_PROFILE, OPERATION};

fn word(value: f64) -> String {
	format!("{:016x}", value.to_bits())
}

pub(crate) fn fixture(off_path: bool, rhs: f64) -> Value {
	let mut w1 = vec![vec![0.; 85]; 48];
	w1[0][3] = 1.;
	w1[0][2] = -0.;
	let mut w2 = vec![vec![0.; 48]; 4];
	w2[0][0] = 4.;
	let source = serde_json::to_vec(&json!({
		"schema":"joint-policy-v1","family":"renewal","n_grid":31,
		"public_dimensions":43,"head_dimensions":[85,48,4],"parameter_count":4332,"fit":11,
		"network":{"w1":w1,"b1":vec![0.;48],"w2":w2,"b2":vec![0.;4]},
		"physics":{"negative_zero":-0.0,"subnormal":f64::from_bits(1)},
		"metadata":{"revision":u64::MAX,"label":"manufactured composed control"}
	}))
	.unwrap();
	let checkpoint = FullCheckpoint {
		sha256: encoding::sha(&source),
		bytes_hex: encoding::hex(&source),
	};
	let inspection =
		hepta_weight_program_native::full_network::inspect(checkpoint.clone()).unwrap();
	let fixed_identity = inspection["fixed_noneditable_model_semantics_sha256"]
		.as_str()
		.unwrap();
	let n: u32 = if off_path { 3 } else { 2 };
	let mut graph = b"HNDAG001".to_vec();
	graph.extend(n.to_le_bytes());
	graph.extend(0u32.to_le_bytes());
	graph.extend([1, 0, 0, 0]);
	for i in 0..n {
		graph.extend(i.to_le_bytes());
	}
	for i in 0..n {
		graph.extend([
			if i == 2 { 6 } else { i as u8 },
			if i == 0 { 0x33 } else { 0x31 },
			0,
			0,
		]);
		let payoff = match i {
			0 => -0.5,
			1 => 13. / 16.,
			_ => -13. / 16.,
		};
		for action in 0..6 {
			graph.extend((if action == 5 { payoff } else { 0f64 }).to_le_bytes());
		}
		for action in 1..=3 {
			if i == 0 && action == 1 {
				graph.extend([1, 0, 0, 0]);
				graph.extend(1f64.to_le_bytes());
				graph.extend(1u32.to_le_bytes());
				graph.extend(0f64.to_le_bytes());
			} else {
				graph.extend([0, 0, 0, 0]);
			}
		}
	}
	graph.push(1);
	graph.extend(vec![0; n as usize - 1]);
	let mut features = Vec::new();
	for _ in 0..n {
		for column in 0..85 {
			features.extend((if column == 3 { 1f64 } else { 0f64 }).to_le_bytes());
		}
	}
	let ids: Vec<_> = (0..n)
		.map(|i| encoding::sha(format!("composed-state-{i}").as_bytes()))
		.collect();
	let id_parts: Vec<_> = ids.iter().map(|id| id.as_bytes()).collect();
	let order = encoding::framed_sha("hepta.weight.state-sequence.v1", &id_parts);
	let graph_sha = encoding::sha(&graph);
	let feature_sha = encoding::sha(&features);
	let feature_binding = encoding::framed_sha(
		"hepta.weight.native-full-hidden-x85.v1",
		&[
			b"hepta.renewal.bound-supplied-x85.native-hidden.v1",
			checkpoint.sha256.as_bytes(),
			checkpoint.sha256.as_bytes(),
			fixed_identity.as_bytes(),
			graph_sha.as_bytes(),
			order.as_bytes(),
			feature_sha.as_bytes(),
			&(n as u64).to_le_bytes(),
		],
	);
	let mut problem = b"HNPLAN01".to_vec();
	problem.extend(147u32.to_le_bytes());
	problem.extend(1u32.to_le_bytes());
	problem.extend(rhs.to_le_bytes());
	for column in 0..147 {
		problem.extend((if column == 48 { 1f64 } else { 0f64 }).to_le_bytes());
	}
	let problem_sha = encoding::sha(&problem);
	let mut fixed_b = vec![word(0.); 49];
	fixed_b[48] = word(1.);
	let b_raw: Vec<_> = fixed_b
		.iter()
		.flat_map(|w| u64::from_str_radix(w, 16).unwrap().to_le_bytes())
		.collect();
	let sources = json!([
		{"name":GRAPH_SOURCE_NAME,"bytes":graph.len(),"sha256":graph_sha},
		{"name":FEATURE_SOURCE_NAME,"bytes":features.len(),"sha256":feature_sha}
	]);
	let source_records: Vec<_> = sources
		.as_array()
		.unwrap()
		.iter()
		.map(|s| {
			encoding::framed_sha(
				"hepta.weight.conditional-q147-source.v1",
				&[
					s["name"].as_str().unwrap().as_bytes(),
					&s["bytes"].as_u64().unwrap().to_le_bytes(),
					s["sha256"].as_str().unwrap().as_bytes(),
				],
			)
		})
		.collect();
	let count = 2u64.to_le_bytes();
	let mut parts: Vec<&[u8]> = vec![&count];
	parts.extend(source_records.iter().map(|s| s.as_bytes()));
	let sources_sha = encoding::framed_sha("hepta.weight.conditional-q147-sources.v1", &parts);
	let summary_binding = encoding::framed_sha(
		"hepta.weight.conditional-q147-summary.v1",
		&[
			b"zero-charge-column.fixed-B49.original-anchor-Q147-delta.v1",
			checkpoint.sha256.as_bytes(),
			fixed_identity.as_bytes(),
			problem_sha.as_bytes(),
			encoding::sha(&b_raw).as_bytes(),
			sources_sha.as_bytes(),
			&1u64.to_le_bytes(),
			&147u64.to_le_bytes(),
		],
	);
	json!({
		"operation":OPERATION,"objective_profile":OBJECTIVE_PROFILE,
		"planning_profile":hepta_weight_program_native::full_network::planner::ZERO_CHARGE_PROFILE,
		"anchor":{"sha256":checkpoint.sha256,"bytes_hex":checkpoint.bytes_hex},
		"summary":{"fixed_b_words":fixed_b,"problem_wire_hex":encoding::hex(&problem),
			"problem_sha256":problem_sha,"sources":sources,"summary_binding_sha256":summary_binding},
		"gate":{"graph_wire_hex":encoding::hex(&graph),"graph_sha256":graph_sha,
			"feature_f64_le_hex":encoding::hex(&features),"feature_sha256":feature_sha,
			"state_ids":ids,"state_order_sha256":order,"feature_binding_sha256":feature_binding,
			"minimum_gain_word":word(0.),"require_all_states_nondecreasing":true}
	})
}

fn evidence(off_path: bool, rhs: f64) -> (Value, Vec<u8>, Intent, Value) {
	let input = fixture(off_path, rhs);
	let bytes = serde_json::to_vec(&input).unwrap();
	let report = transaction::run(request::parse(&bytes).unwrap()).unwrap();
	let intent = Intent {
		schema: "semantic-test-only".into(),
		receipt_id: "semantic-test-only".into(),
		owner_sha256: encoding::sha(b"manufactured owner"),
		policy_sha256: encoding::sha(b"manufactured policy"),
		request_id: "semantic-test-only".into(),
		source_path: "/manufactured/input".into(),
		request: super::super::pin(&bytes),
		implementation: Value::Null,
		planner_only: false,
	};
	let limits = json!({"address_space_bytes":768*1024*1024,"cpu_seconds":25,
		"file_size_bytes":16*1024*1024,"open_files":64,"core_file_bytes":0});
	(report, bytes, intent, limits)
}

#[test]
fn accepted_and_restored_compositions_preserve_the_complete_original_bindings() {
	for off_path in [false, true] {
		let (report, bytes, intent, limits) = evidence(off_path, 0.5);
		let (status, summary, final_bytes) = checked(&report, &limits, &intent).unwrap();
		check_request(&report, &bytes, &intent.request.sha256).unwrap();
		assert_eq!(
			status,
			if off_path {
				"REJECTED_AND_RESTORED"
			} else {
				"ACCEPTED_ON_SUPPLIED_EVIDENCE"
			}
		);
		assert_eq!(summary["owner_recomputed_neural_or_DP"], false);
		assert_eq!(summary["semantic_law_verified"], false);
		assert_eq!(summary["NDU_general_verified"], false);
		assert_eq!(encoding::sha(&final_bytes.unwrap()), report["final_sha256"]);
	}
}

#[test]
fn planning_abstention_is_parent_retention_not_a_claimed_transaction_rollback() {
	let (report, bytes, intent, limits) = evidence(false, 4.);
	let (status, summary, final_bytes) = checked(&report, &limits, &intent).unwrap();
	assert_eq!(status, "PLANNING_ABSTAINED_PARENT_RETAINED");
	assert_eq!(summary["transaction_rollback_verified"], false);
	assert_eq!(summary["program_accepted"], false);
	assert!(final_bytes.is_some());
	check_request(&report, &bytes, &intent.request.sha256).unwrap();
	let mut forged = report;
	forged["transaction_rollback_verified"] = json!(true);
	assert!(checked(&forged, &limits, &intent).is_err());
}

#[test]
fn program_candidate_parent_and_objective_substitution_is_rejected() {
	let (report, _, intent, limits) = evidence(false, 0.5);
	for path in [
		"/program_sha256",
		"/planned_candidate_sha256",
		"/actual_candidate_sha256",
		"/transaction/anchor_checkpoint_sha256",
		"/gate_identity/graph_sha256",
		"/gate_identity/planning_problem_sha256",
		"/gate_identity/objective_profile",
	] {
		let mut forged = report.clone();
		*forged.pointer_mut(path).unwrap() = json!(encoding::sha(b"different"));
		assert!(checked(&forged, &limits, &intent).is_err(), "{path}");
	}
}

#[test]
fn scope_inflation_missing_join_or_multiple_transaction_claims_are_rejected() {
	let (report, _, intent, limits) = evidence(false, 0.5);
	for path in [
		"/NDU_general_verified",
		"/market_objective_verified",
		"/summary_semantic_derivation_verified",
		"/circuit/feature_producer_execution_authenticated",
		"/circuit/general_ndu_aggregator_verified",
		"/planning/physical_source_or_summary_derivation_verified",
	] {
		let mut forged = report.clone();
		*forged.pointer_mut(path).unwrap() = json!(true);
		assert!(checked(&forged, &limits, &intent).is_err(), "{path}");
	}
	let mut forged = report.clone();
	forged["full_transaction_invocations"] = json!(2);
	assert!(checked(&forged, &limits, &intent).is_err());
	let mut forged = report;
	forged["actual_candidate_sha256"] = Value::Null;
	assert!(checked(&forged, &limits, &intent).is_err());
}

#[test]
fn exact_root_margin_and_negative_state_partition_are_checked_without_new_dp() {
	let (report, _, intent, limits) = evidence(false, 0.5);
	let mut forged = report.clone();
	forged["gate_identity"]["minimum_gain_word"] = json!(word(1.));
	assert!(checked(&forged, &limits, &intent)
		.unwrap_err()
		.to_string()
		.contains("strict gain"));
	let mut forged = report;
	forged["transaction"]["gate"]["root_gain"] = json!({"coefficient_hex":"1","exponent":0});
	assert!(checked(&forged, &limits, &intent)
		.unwrap_err()
		.to_string()
		.contains("root difference"));
	let (mut loss, _, intent, limits) = evidence(true, 0.5);
	loss["transaction"]["gate"]["negative_states"] = json!([]);
	assert!(checked(&loss, &limits, &intent).is_err());
}

#[test]
fn captured_graph_problem_feature_and_teacher_changes_are_rejected() {
	let (report, bytes, intent, _) = evidence(false, 0.5);
	assert!(check_request(&report, &bytes, &encoding::sha(b"different request")).is_err());
	let input: Value = serde_json::from_slice(&bytes).unwrap();
	for path in [
		"/gate/feature_sha256",
		"/gate/graph_sha256",
		"/summary/problem_sha256",
		"/summary/summary_binding_sha256",
		"/summary/sources/0/sha256",
	] {
		let mut changed = input.clone();
		*changed.pointer_mut(path).unwrap() = json!(encoding::sha(b"other bytes"));
		let changed = serde_json::to_vec(&changed).unwrap();
		assert!(
			check_request(&report, &changed, &encoding::sha(&changed)).is_err(),
			"{path}"
		);
	}
	let mut teacher = input;
	teacher["caller_policy"] = json!([1, 5]);
	let teacher = serde_json::to_vec(&teacher).unwrap();
	assert!(check_request(&report, &teacher, &encoding::sha(&teacher)).is_err());
	assert_eq!(intent.request.sha256, encoding::sha(&bytes));
}

#[test]
fn negative_state_ids_must_be_the_captured_ordered_graph_ids() {
	let (mut report, bytes, intent, limits) = evidence(true, 0.5);
	report["transaction"]["gate"]["negative_states"][0]["state_id"] =
		json!(encoding::sha(b"wrong state"));
	// The report remains locally well-formed. The captured-request join must reject it.
	checked(&report, &limits, &intent).unwrap();
	assert!(check_request(&report, &bytes, &intent.request.sha256).is_err());
}

// A separate original-trunk fixture: the parent stops at the root, but its fixed
// belief already selects SUBMIT1 at the successor. Raising only WAIT bias can
// improve the root while every hidden and B49 storage word stays unchanged.
fn original_trunk_fixture() -> Value {
	let mut input = fixture(false, 0.5);
	let mut source = encoding::parse(
		&encoding::unhex(input["anchor"]["bytes_hex"].as_str().unwrap(), 1024 * 1024).unwrap(),
	)
	.unwrap();
	source["network"]["w2"][0][0] = json!(0.0);
	// Hidden coordinate 1 is identically zero. This original Q coefficient
	// provides a valid Q-only budget; B49 never contributes to that radius.
	source["network"]["w2"][0][1] = json!(2.0);
	source["network"]["w2"][3][0] = json!(2.0);
	source["network"]["w2"][3][1] = json!(-0.0);
	source["network"]["b2"][0] = json!(-0.25);
	let raw = serde_json::to_vec(&source).unwrap();
	input["anchor"] = json!({"sha256":encoding::sha(&raw),"bytes_hex":encoding::hex(&raw)});
	let mut features = encoding::unhex(
		input["gate"]["feature_f64_le_hex"].as_str().unwrap(),
		1024 * 1024,
	)
	.unwrap();
	features[3 * 8..4 * 8].copy_from_slice(&0f64.to_le_bytes());
	input["gate"]["feature_f64_le_hex"] = json!(encoding::hex(&features));
	let mut graph = encoding::unhex(
		input["gate"]["graph_wire_hex"].as_str().unwrap(),
		1024 * 1024,
	)
	.unwrap();
	let n = graph.len();
	graph[n - 2] = 0;
	graph[n - 1] = 5;
	input["gate"]["graph_wire_hex"] = json!(encoding::hex(&graph));
	input["planning_profile"] = json!(planner::ORIGINAL_TRUNK_PROFILE);
	let mut fixed_b = vec![word(0.); 49];
	fixed_b[0] = word(2.);
	fixed_b[1] = word(-0.);
	input["summary"]["fixed_b_words"] = json!(fixed_b);
	rebind_original_fixture(&mut input);
	input
}

fn rebind_original_fixture(input: &mut Value) {
	let checkpoint = FullCheckpoint {
		sha256: input["anchor"]["sha256"].as_str().unwrap().into(),
		bytes_hex: input["anchor"]["bytes_hex"].as_str().unwrap().into(),
	};
	let inspection =
		hepta_weight_program_native::full_network::inspect(checkpoint.clone()).unwrap();
	let fixed = inspection["fixed_noneditable_model_semantics_sha256"]
		.as_str()
		.unwrap();
	for (raw, hash) in [
		("graph_wire_hex", "graph_sha256"),
		("feature_f64_le_hex", "feature_sha256"),
	] {
		let raw = encoding::unhex(input["gate"][raw].as_str().unwrap(), 1024 * 1024).unwrap();
		input["gate"][hash] = json!(encoding::sha(&raw));
	}
	let gate = &input["gate"];
	input["gate"]["feature_binding_sha256"] = json!(encoding::framed_sha(
		"hepta.weight.native-full-hidden-x85.v1",
		&[
			b"hepta.renewal.bound-supplied-x85.native-hidden.v1",
			checkpoint.sha256.as_bytes(),
			checkpoint.sha256.as_bytes(),
			fixed.as_bytes(),
			gate["graph_sha256"].as_str().unwrap().as_bytes(),
			gate["state_order_sha256"].as_str().unwrap().as_bytes(),
			gate["feature_sha256"].as_str().unwrap().as_bytes(),
			&2u64.to_le_bytes()
		]
	));
	input["summary"]["sources"][0]["sha256"] = input["gate"]["graph_sha256"].clone();
	input["summary"]["sources"][1]["sha256"] = input["gate"]["feature_sha256"].clone();
	let summary = &input["summary"];
	let records: Vec<_> = summary["sources"]
		.as_array()
		.unwrap()
		.iter()
		.map(|s| {
			encoding::framed_sha(
				"hepta.weight.conditional-q147-source.v1",
				&[
					s["name"].as_str().unwrap().as_bytes(),
					&s["bytes"].as_u64().unwrap().to_le_bytes(),
					s["sha256"].as_str().unwrap().as_bytes(),
				],
			)
		})
		.collect();
	let count = 2u64.to_le_bytes();
	let mut parts: Vec<&[u8]> = vec![&count];
	parts.extend(records.iter().map(|s| s.as_bytes()));
	let sources = encoding::framed_sha("hepta.weight.conditional-q147-sources.v1", &parts);
	let b: Vec<_> = summary["fixed_b_words"]
		.as_array()
		.unwrap()
		.iter()
		.flat_map(|w| {
			u64::from_str_radix(w.as_str().unwrap(), 16)
				.unwrap()
				.to_le_bytes()
		})
		.collect();
	input["summary"]["summary_binding_sha256"] = json!(encoding::framed_sha(
		"hepta.weight.conditional-q147-summary.v1",
		&[
			input["planning_profile"].as_str().unwrap().as_bytes(),
			checkpoint.sha256.as_bytes(),
			fixed.as_bytes(),
			summary["problem_sha256"].as_str().unwrap().as_bytes(),
			encoding::sha(&b).as_bytes(),
			sources.as_bytes(),
			&1u64.to_le_bytes(),
			&147u64.to_le_bytes()
		]
	));
}

#[test]
fn original_profile_checks_captured_b49_and_complete_final_trunk_bits() {
	let input = original_trunk_fixture();
	let bytes = serde_json::to_vec(&input).unwrap();
	let report = transaction::run(request::parse(&bytes).unwrap()).unwrap();
	let (_, _, mut intent, limits) = evidence(false, 0.5);
	intent.request = super::super::pin(&bytes);
	checked(&report, &limits, &intent).unwrap();
	check_request(&report, &bytes, &intent.request.sha256).unwrap();
	assert_eq!(report["planning"]["program"].as_array().unwrap().len(), 1);
	for path in [
		"/planning_profile",
		"/planning/representation_profile",
		"/gate_identity/planning_profile",
	] {
		let mut forged = report.clone();
		*forged.pointer_mut(path).unwrap() = json!(planner::ZERO_CHARGE_PROFILE);
		assert!(checked(&forged, &limits, &intent).is_err());
	}
	let mut forged = report.clone();
	let mut final_model = encoding::parse(&complete_bytes(&forged).unwrap()).unwrap();
	final_model["network"]["w1"][0][2] = json!(0.0); // Only the sign of an admitted zero changed.
	let raw = serde_json::to_vec(&final_model).unwrap();
	forged["final_checkpoint_hex"] = json!(encoding::hex(&raw));
	forged["final_sha256"] = json!(encoding::sha(&raw));
	assert!(check_request(&forged, &bytes, &intent.request.sha256)
		.unwrap_err()
		.to_string()
		.contains("protected complete trunk"));
	let mut changed = input;
	changed["summary"]["fixed_b_words"][1] = json!(word(0.));
	rebind_original_fixture(&mut changed);
	let changed = serde_json::to_vec(&changed).unwrap();
	assert!(check_request(&report, &changed, &encoding::sha(&changed)).is_err());
}

#[test]
fn legacy_planner_only_intent_rejects_a_reprofiled_report_with_the_same_request_identity() {
	let (report, bytes, mut intent, limits) = evidence(false, 0.5);
	let input: Value = encoding::parse(&bytes).unwrap();
	let captured = serde_json::to_vec(&json!({
		"operation":"plan_neuron_charge244_q147","anchor":input["anchor"],"summary":input["summary"]
	}))
	.unwrap();
	intent.request = super::super::pin(&captured);
	intent.planner_only = true;
	let request_sha = intent.request.sha256.clone();
	let mut plan = report["planning"].clone();
	checked_operation(&plan, &limits, &intent).unwrap();
	plan["condition"] = json!(planner::ORIGINAL_TRUNK_PROFILE);
	plan["representation_profile"] = json!(planner::ORIGINAL_TRUNK_PROFILE);
	plan["program"] = json!([plan["program"][2].clone()]);
	plan["program_sha256"] = json!(encoding::sha(
		&serde_json::to_vec(&plan["program"]).unwrap()
	));
	plan["original_trunk_and_b49_required_unchanged"] = json!(true);
	plan["original_trunk_and_b49_storage_verified"] = json!(true);
	let error = checked_operation(&plan, &limits, &intent).unwrap_err();
	assert!(error.to_string().contains("legacy planner-only route"));
	assert_eq!(intent.request.sha256, request_sha);
	assert_eq!(encoding::sha(&captured), request_sha);
}
