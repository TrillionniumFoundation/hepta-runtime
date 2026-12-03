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

//! Pure semantic controls; no synthetic auth or sandbox claims.
use super::*;
use hepta_weight_program_native::{full_network::FullCheckpoint, json as encoding, transaction};
use native::{OPERATION, PROFILE};
fn word(value: f64) -> String {
	format!("{:016x}", value.to_bits())
}

pub(crate) fn fixture(unused_weight: f64, initial_bias: f64, successor_payoff: f64) -> Value {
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
	let inspection =
		hepta_weight_program_native::full_network::inspect(checkpoint.clone()).unwrap();
	let fixed_identity = inspection["fixed_noneditable_model_semantics_sha256"]
		.as_str()
		.unwrap();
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
			fixed_identity.as_bytes(),
			graph_sha.as_bytes(),
			state_sha.as_bytes(),
			feature_sha.as_bytes(),
			&2u64.to_le_bytes(),
		],
	);
	json!({"operation":OPERATION,"objective_profile":composed_native::OBJECTIVE_PROFILE,
		"planning_profile":planner::ORIGINAL_TRUNK_PROFILE,"goal_profile":PROFILE,
		"anchor":{"sha256":checkpoint.sha256,"bytes_hex":checkpoint.bytes_hex},
		"gate":{"graph_wire_hex":encoding::hex(&graph),"graph_sha256":graph_sha,
			"feature_f64_le_hex":encoding::hex(&features),"feature_sha256":feature_sha,
			"state_ids":ids,"state_order_sha256":state_sha,"feature_binding_sha256":feature_binding,
			"minimum_gain_word":word(0.),"require_all_states_nondecreasing":true}})
}

fn evidence(unused: f64, bias: f64, reward: f64) -> (Value, Vec<u8>, Intent, Value) {
	let bytes = serde_json::to_vec(&fixture(unused, bias, reward)).unwrap();
	let report = transaction::run(request::parse(&bytes).unwrap()).unwrap();
	let intent = Intent {
		schema: "semantic-test-only".into(),
		receipt_id: "semantic-test-only".into(),
		owner_sha256: encoding::sha(b"strict manufactured owner"),
		policy_sha256: encoding::sha(b"strict manufactured policy"),
		request_id: "semantic-test-only".into(),
		source_path: "/manufactured/strict-input".into(),
		request: super::super::pin(&bytes),
		implementation: Value::Null,
		planner_only: false,
	};
	let limits = json!({"address_space_bytes":768*1024*1024,"cpu_seconds":25,"file_size_bytes":16*1024*1024,"open_files":64,"core_file_bytes":0});
	(report, bytes, intent, limits)
}

#[test]
fn strict_accepted_unavailable_and_budget_abstention_preserve_original_request_binding() {
	for (unused, bias, reward, status) in [
		(1., -0.25, 0.5, "ACCEPTED_ON_SUPPLIED_EVIDENCE"),
		(1., -0.25, 0., "STRICT_GOAL_UNAVAILABLE_PARENT_RETAINED"),
		(0.1, -0.25, 0.5, "PLANNING_ABSTAINED_PARENT_RETAINED"),
		(1., -2f64.powi(-45), 0.5, "ACCEPTED_ON_SUPPLIED_EVIDENCE"),
	] {
		let (report, bytes, intent, limits) = evidence(unused, bias, reward);
		let (observed, summary, final_bytes) = checked(&report, &limits, &intent).unwrap();
		assert_eq!(observed, status);
		assert_eq!(summary["owner_recomputed_neural_or_DP"], false);
		check_request(&report, &bytes, &intent.request.sha256).unwrap();
		assert_eq!(
			encoding::sha(&final_bytes.unwrap()),
			report["final_sha256"].as_str().unwrap()
		);
	}
}

#[test]
fn strict_terminal_ties_ordinary_freedom_and_complete_memberships_are_checked() {
	let (report, _, intent, limits) = evidence(1., -0.25, 0.5);
	let mut altered = report.clone();
	altered["goal"]["terminal_winners"][1] = json!(5);
	assert!(checked(&altered, &limits, &intent)
		.unwrap_err()
		.to_string()
		.contains("first-index winner"));
	let mut altered = report.clone();
	altered["goal"]["required_actions"][1] = json!(0);
	assert!(checked(&altered, &limits, &intent)
		.unwrap_err()
		.to_string()
		.contains("silently locked"));
	let mut altered = report.clone();
	altered["compiled_halfspaces"]["memberships"] = json!([]);
	assert!(checked(&altered, &limits, &intent)
		.unwrap_err()
		.to_string()
		.contains("array extent"));
	let mut altered = report;
	altered["compiled_halfspaces"]["truncated_memberships"] = json!(1);
	assert!(checked(&altered, &limits, &intent)
		.unwrap_err()
		.to_string()
		.contains("row profile"));
}

#[test]
fn strict_actual_policy_and_stored_delta_markers_cannot_be_substituted() {
	let (report, _, intent, limits) = evidence(1., -0.25, 0.5);
	let mut altered = report.clone();
	altered["composed"]["strict_stored_halfspaces_pass"] = json!(false);
	assert!(checked(&altered, &limits, &intent)
		.unwrap_err()
		.to_string()
		.contains("stored halfspaces"));
	let mut altered = report.clone();
	altered["composed"]["transaction"]["gate"]["candidate_actions"][1] = json!(4);
	assert!(checked(&altered, &limits, &intent)
		.unwrap_err()
		.to_string()
		.contains("sufficient family"));
	let mut altered = report;
	altered["NDU_general_verified"] = json!(true);
	assert!(checked(&altered, &limits, &intent)
		.unwrap_err()
		.to_string()
		.contains("scope exceeded"));
}

#[test]
fn captured_strict_target_graph_norm_and_teacher_refusals_are_explicit() {
	let (report, bytes, intent, _) = evidence(1., -0.25, 0.5);
	let mut altered = report.clone();
	altered["goal"]["target"]["state_id"] = json!(encoding::sha(b"wrong state"));
	assert!(check_request(&altered, &bytes, &intent.request.sha256)
		.unwrap_err()
		.to_string()
		.contains("target state identity"));
	let mut altered = report.clone();
	altered["domain"]["original_q147_squared_norm"] = json!({"coefficient_hex":"0","exponent":0});
	assert!(check_request(&altered, &bytes, &intent.request.sha256)
		.unwrap_err()
		.to_string()
		.contains("original-word Q norm"));
	let mut input: Value = encoding::parse(&bytes).unwrap();
	input["summary"] = json!({});
	let changed = serde_json::to_vec(&input).unwrap();
	assert!(check_request(&report, &changed, &encoding::sha(&changed)).is_err());
	let mut input: Value = encoding::parse(&bytes).unwrap();
	input["gate"]["state_ids"]
		.as_array_mut()
		.unwrap()
		.swap(0, 1);
	let changed = serde_json::to_vec(&input).unwrap();
	assert!(check_request(&report, &changed, &encoding::sha(&changed))
		.unwrap_err()
		.to_string()
		.contains("gate request binding"));
}

#[test]
fn legacy_planner_only_intent_never_accepts_the_strict_transaction_schema() {
	let (report, _, mut intent, limits) = evidence(1., -0.25, 0.5);
	intent.planner_only = true;
	assert!(super::super::checked_operation(&report, &limits, &intent)
		.unwrap_err()
		.to_string()
		.contains("planner-only"));
}

#[test]
fn strict_clearance_rejects_changed_profile_solver_problem_and_original_source_commitment() {
	let (report, bytes, intent, limits) = evidence(1., -0.25, 0.5);
	let mut altered = report.clone();
	altered["numerical_planning"]["clearance_word"] = json!(word(2f64.powi(-29)));
	assert!(checked(&altered, &limits, &intent)
		.unwrap_err()
		.to_string()
		.contains("fixed mathematical contract"));
	let mut altered = report.clone();
	altered["composed"]["planning"]["solver"]["input_problem_sha256"] =
		report["numerical_planning"]["semantic_problem_sha256"].clone();
	assert!(checked(&altered, &limits, &intent)
		.unwrap_err()
		.to_string()
		.contains("actual numerical solve"));
	let mut altered = report.clone();
	for source in altered["generated_summary"]["sources"]
		.as_array_mut()
		.unwrap()
	{
		if source["name"] == "native_strict_clearance_certificate" {
			source["sha256"] = json!(encoding::sha(b"another clearance certificate"));
		}
	}
	assert!(check_request(&altered, &bytes, &intent.request.sha256)
		.unwrap_err()
		.to_string()
		.contains("internal source join"));
	let mut altered = report;
	altered["numerical_planning"]["unavailable_rows"] = json!([0]);
	assert!(checked(&altered, &limits, &intent)
		.unwrap_err()
		.to_string()
		.contains("complete domain check"));
}

#[test]
fn strict_clearance_checks_the_least_upward_rhs_and_coefficient_bytes_before_certificate_hash() {
	let (report, _, intent, limits) = evidence(1., -0.25, 0.5);
	for rhs_change in [true, false] {
		let mut altered = report.clone();
		let n = &mut altered["numerical_planning"];
		let mut raw = encoding::unhex(
			n["numerical_problem_wire_hex"].as_str().unwrap(),
			16 + 2048 * 148 * 8,
		)
		.unwrap();
		if rhs_change {
			let rhs = u64::from_le_bytes(raw[16..24].try_into().unwrap()) - 1;
			raw[16..24].copy_from_slice(&rhs.to_le_bytes());
			n["relation_rows"][0]["numerical_rhs_word"] = json!(format!("{rhs:016x}"));
		} else {
			// The first zero hidden coefficient is changed, while every digest
			// directly checked before the row relation is repaired consistently.
			raw[24..32].copy_from_slice(&0.5f64.to_le_bytes());
		}
		n["numerical_problem_wire_hex"] = json!(encoding::hex(&raw));
		n["numerical_problem_sha256"] = json!(encoding::sha(&raw));
		n["relation_rows"][0]["numerical_row_sha256"] =
			json!(encoding::sha(&raw[16..16 + 148 * 8]));
		let message = checked(&altered, &limits, &intent).unwrap_err().to_string();
		assert!(
			message.contains(if rhs_change {
				"least finite F64"
			} else {
				"numerical row commitment"
			}),
			"{message}"
		);
	}
}

#[test]
fn legacy_conditional_composition_cannot_import_the_private_strict_numerical_profile() {
	let (report, _, intent, limits) = evidence(1., -0.25, 0.5);
	assert!(composed::checked(&report["composed"], &limits, &intent)
		.unwrap_err()
		.to_string()
		.contains("legacy conditional composition"));
}
