// Copyright 2026 TrillionniumFoundation
// Licensed under the Apache License, Version 2.0.

//! Small manufactured transaction controls; no original experimental graph.
use super::*;
use crate::{request, transaction};

fn word(value: f64) -> String {
	format!("{:016x}", value.to_bits())
}

fn fixture(off_path: bool, rhs: f64) -> Value {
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
	let image = FullImage::admit(&checkpoint).unwrap();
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
			image.fixed_identity.as_bytes(),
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
			image.fixed_identity.as_bytes(),
			problem_sha.as_bytes(),
			encoding::sha(&b_raw).as_bytes(),
			sources_sha.as_bytes(),
			&1u64.to_le_bytes(),
			&147u64.to_le_bytes(),
		],
	);
	json!({
		"operation":OPERATION,"objective_profile":OBJECTIVE_PROFILE,
		"planning_profile":planner::ZERO_CHARGE_PROFILE,
		"anchor":{"sha256":checkpoint.sha256,"bytes_hex":checkpoint.bytes_hex},
		"summary":{"fixed_b_words":fixed_b,"problem_wire_hex":encoding::hex(&problem),
			"problem_sha256":problem_sha,"sources":sources,"summary_binding_sha256":summary_binding},
		"gate":{"graph_wire_hex":encoding::hex(&graph),"graph_sha256":graph_sha,
			"feature_f64_le_hex":encoding::hex(&features),"feature_sha256":feature_sha,
			"state_ids":ids,"state_order_sha256":order,"feature_binding_sha256":feature_binding,
			"minimum_gain_word":word(0.),"require_all_states_nondecreasing":true}
	})
}

fn run(input: &Value) -> Result<Value> {
	transaction::run(request::parse(&serde_json::to_vec(input)?)?)
}

#[test]
fn proposal_materialization_and_complete_value_acceptance_are_one_internal_program() {
	let input = fixture(false, 0.5);
	let result = run(&input).unwrap();
	assert_eq!(result["status"], "ACCEPTED_ON_SUPPLIED_EVIDENCE");
	assert_eq!(result["planning"]["program_accepted"], false);
	assert_eq!(result["planning"]["optimizer_invocations"], 1);
	assert_eq!(result["full_transaction_invocations"], 1);
	assert_eq!(
		result["program_sha256"],
		result["planning"]["program_sha256"]
	);
	assert_eq!(
		result["planned_candidate_sha256"],
		result["transaction"]["candidate_sha256"]
	);
	assert_eq!(result["candidate_identity_join_verified"], true);
	assert_eq!(
		result["transaction"]["gate"]["candidate_actions"],
		json!([1, 5])
	);
	assert_eq!(
		result["transaction"]["gate"]["root_gain"],
		json!({"coefficient_hex":"d","exponent":-4})
	);
	assert_eq!(
		result["transaction"]["gate"]["all_states_nondecreasing"],
		true
	);
	assert_eq!(result["transaction"]["gate"]["exact_policy_evaluations"], 2);
	assert_eq!(result["final_sha256"], result["actual_candidate_sha256"]);
	assert_ne!(result["final_checkpoint_hex"], input["anchor"]["bytes_hex"]);
	for field in [
		"production_eligible",
		"NDU_general_verified",
		"semantic_law_verified",
		"market_objective_verified",
		"summary_semantic_derivation_verified",
	] {
		assert_eq!(result[field], false);
	}
}

#[test]
fn positive_root_with_off_path_loss_rolls_back_every_original_byte() {
	let input = fixture(true, 0.5);
	let result = run(&input).unwrap();
	assert_eq!(result["status"], "REJECTED_AND_RESTORED");
	assert_eq!(result["transaction"]["gate"]["strict_root_gain"], true);
	assert_eq!(
		result["transaction"]["gate"]["negative_states"]
			.as_array()
			.unwrap()
			.len(),
		1
	);
	assert_eq!(result["transaction_rollback_verified"], true);
	assert_eq!(result["final_checkpoint_hex"], input["anchor"]["bytes_hex"]);
	assert_eq!(
		result["actual_candidate_sha256"],
		result["planned_candidate_sha256"]
	);
	assert_ne!(result["actual_candidate_sha256"], result["final_sha256"]);
}

#[test]
fn exact_budget_abstention_retains_parent_without_a_transaction_or_value_claim() {
	let input = fixture(false, 4.);
	let result = run(&input).unwrap();
	assert_eq!(result["status"], "PLANNING_ABSTAINED_PARENT_RETAINED");
	assert_eq!(
		result["planning"]["candidate_budget"]["head_budget_pass"],
		false
	);
	assert_eq!(result["full_transaction_invocations"], 0);
	assert!(result["transaction"].is_null());
	assert!(result["program_sha256"].is_null());
	assert_eq!(result["transaction_rollback_verified"], false);
	assert_eq!(result["final_checkpoint_hex"], input["anchor"]["bytes_hex"]);
}

#[test]
fn all_state_and_objective_contracts_reject_before_the_planner() {
	let mut input = fixture(false, 0.5);
	input["summary"]["problem_wire_hex"] = json!("invalid planner bytes");
	input["gate"]["require_all_states_nondecreasing"] = json!(false);
	assert!(run(&input)
		.unwrap_err()
		.to_string()
		.contains("complete all-state"));
	input["gate"]["require_all_states_nondecreasing"] = json!(true);
	input["objective_profile"] = json!("unregistered-risk-ratio");
	assert!(run(&input)
		.unwrap_err()
		.to_string()
		.contains("objective profile"));
}

#[test]
fn complete_graph_and_feature_commitments_cannot_be_swapped_between_stages() {
	for index in [0, 1] {
		let mut input = fixture(false, 0.5);
		input["summary"]["sources"][index]["sha256"] = json!(encoding::sha(b"unrelated"));
		assert!(run(&input)
			.unwrap_err()
			.to_string()
			.contains("composed planning source"));
	}
	let mut input = fixture(false, 0.5);
	input["gate"]["feature_binding_sha256"] = json!(encoding::sha(b"another parent"));
	assert!(run(&input)
		.unwrap_err()
		.to_string()
		.contains("feature evidence binding"));
}

#[test]
fn caller_cannot_supply_a_program_or_a_different_parent() {
	for key in ["program", "parent"] {
		let mut input = fixture(false, 0.5);
		input[key] = json!([]);
		assert!(request::parse(&serde_json::to_vec(&input).unwrap()).is_err());
	}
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
	let inspection = crate::full_network::inspect(checkpoint.clone()).unwrap();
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
fn original_trunk_profile_edits_only_q147_and_preserves_every_b49_and_hidden_word() {
	let input = original_trunk_fixture();
	let result = run(&input).unwrap();
	assert_eq!(result["status"], "ACCEPTED_ON_SUPPLIED_EVIDENCE");
	assert_eq!(result["planning"]["program"].as_array().unwrap().len(), 1);
	assert_eq!(
		result["planning"]["program"][0]["rect"],
		json!([0, 3, 0, 49])
	);
	assert_eq!(
		result["planning"]["original_trunk_and_b49_storage_verified"],
		true
	);
	assert_eq!(
		result["transaction"]["gate"]["candidate_hidden_reused_from_current_parent"],
		true
	);
	assert_eq!(result["transaction"]["gate"]["hidden_forwards"], 2);
	let before = FullImage::admit(&FullCheckpoint {
		sha256: input["anchor"]["sha256"].as_str().unwrap().into(),
		bytes_hex: input["anchor"]["bytes_hex"].as_str().unwrap().into(),
	})
	.unwrap();
	let after = FullImage::admit(&FullCheckpoint {
		sha256: result["final_sha256"].as_str().unwrap().into(),
		bytes_hex: result["final_checkpoint_hex"].as_str().unwrap().into(),
	})
	.unwrap();
	before.same_family(&after).unwrap();
	assert_eq!(before.parameters[0], after.parameters[0]);
	assert_eq!(
		&before.parameters[1].words()[147..],
		&after.parameters[1].words()[147..]
	);
	assert_eq!(after.parameters[1].words()[148], (-0.0f64).to_bits());
}

#[test]
fn original_profile_rejects_changed_b_or_swapped_representation_commitments() {
	let input = original_trunk_fixture();
	let mut changed = input.clone();
	changed["summary"]["fixed_b_words"][1] = json!(word(0.));
	rebind_original_fixture(&mut changed);
	assert!(run(&changed)
		.unwrap_err()
		.to_string()
		.contains("original B49"));
	let mut swapped = input.clone();
	swapped["planning_profile"] = json!(planner::ZERO_CHARGE_PROFILE);
	assert!(run(&swapped)
		.unwrap_err()
		.to_string()
		.contains("summary binding"));
	let mut missing = input;
	missing.as_object_mut().unwrap().remove("planning_profile");
	assert!(run(&missing).is_err());
	let legacy = run(&fixture(false, 0.5)).unwrap();
	assert_eq!(
		legacy["planning"]["condition"],
		planner::ZERO_CHARGE_PROFILE
	);
	assert_eq!(legacy["planning"]["program"].as_array().unwrap().len(), 5);
}
