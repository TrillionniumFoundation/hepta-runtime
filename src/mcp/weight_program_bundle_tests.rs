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

//! Pure report/request and storage-algebra controls, without authority frames.
use super::*;
use hepta_weight_program_native::{json as encoding, transaction};

pub(crate) fn fixture(unused: f64, first: f64, second: f64) -> Value {
	let a = strict::tests::fixture(unused, -0.25, first);
	let b = strict::tests::fixture(unused, -0.25, second);
	assert_eq!(a["anchor"], b["anchor"]);
	json!({"operation":native::OPERATION,"anchor":a["anchor"],
        "objective_profile":composed_native::OBJECTIVE_PROFILE,
        "planning_profile":planner::ORIGINAL_TRUNK_PROFILE,"goal_profile":native::PROFILE,
        "gates":[a["gate"],b["gate"]]})
}
fn evidence(unused: f64, second: f64) -> (Value, Vec<u8>, Intent, Value) {
	let bytes = serde_json::to_vec(&fixture(unused, 0.5, second)).unwrap();
	let report = transaction::run(request::parse(&bytes).unwrap()).unwrap();
	let intent = Intent {
		schema: "semantic-test-only".into(),
		receipt_id: "semantic-test-only".into(),
		owner_sha256: encoding::sha(b"bundle manufactured owner"),
		policy_sha256: encoding::sha(b"bundle manufactured policy"),
		request_id: "semantic-test-only".into(),
		source_path: "/manufactured/shared-input".into(),
		request: super::super::pin(&bytes),
		implementation: Value::Null,
		planner_only: false,
	};
	let limits = json!({"address_space_bytes":768*1024*1024,"cpu_seconds":25,"file_size_bytes":16*1024*1024,"open_files":64,"core_file_bytes":0});
	(report, bytes, intent, limits)
}

#[test]
fn shared_owner_checks_one_candidate_complete_acceptance_and_bounded_abstention() {
	for (unused, second, status) in [
		(1., 0.75, "ALL_GRAPHS_ACCEPTED_ONE_SHARED_CANDIDATE"),
		(1., 0., "SOME_STRICT_GOAL_UNAVAILABLE_PARENT_RETAINED"),
		(0.1, 0.75, "FIXED_SEMANTIC_BRANCH_EXCLUDED_PARENT_RETAINED"),
	] {
		let (r, raw, intent, limits) = evidence(unused, second);
		let (observed, summary, bytes) = checked(&r, &limits, &intent).unwrap();
		check_request(&r, &raw, &intent.request.sha256).unwrap();
		assert_eq!(observed, status);
		assert_eq!(summary["owner_recomputed_neural_or_DP"], false);
		assert_eq!(
			summary["owner_storage_add_uses_existing_ISA_primitive"],
			true
		);
		assert_eq!(
			encoding::sha(&bytes.unwrap()),
			r["final_sha256"].as_str().unwrap()
		);
		if r["accepted"] == true {
			assert_eq!(r["work"]["ISA_executions_completed"], 1);
			assert_eq!(r["decision"]["gate_results"].as_array().unwrap().len(), 2);
			assert_eq!(r["work"]["native_hidden_rows"], 4);
		} else {
			assert_eq!(r["transaction_rollback_verified"], false);
			assert!(r["decision"].is_null());
		}
	}
}

#[test]
fn shared_request_preserves_order_original_bytes_and_refuses_teachers_or_profile_aliases() {
	let (r, raw, intent, _) = evidence(1., 0.75);
	assert!(check_request(&r, &raw, &encoding::sha(b"different captured bytes")).is_err());
	for variant in 0..4 {
		let mut input: Value = encoding::parse(&raw).unwrap();
		match variant {
			0 => input["gates"].as_array_mut().unwrap().swap(0, 1),
			1 => input["teacher"] = json!({"candidate":[]}),
			2 => input["planning_profile"] = json!(planner::ZERO_CHARGE_PROFILE),
			_ => input["gates"][1]["require_all_states_nondecreasing"] = json!(false),
		}
		let changed = serde_json::to_vec(&input).unwrap();
		assert!(check_request(&r, &changed, &encoding::sha(&changed)).is_err());
	}
	let mut altered = r;
	altered["graphs"][1]["goal"]["target"]["state_id"] = json!(encoding::sha(b"other state"));
	assert!(check_request(&altered, &raw, &intent.request.sha256).is_err());
}

#[test]
fn shared_registry_semantics_are_checked_even_after_its_digest_is_repaired() {
	let (r, _, intent, limits) = evidence(1., 0.75);
	for field in [
		"mapping",
		"readout_order",
		"hidden_profile",
		"named_source_binding_sha256",
	] {
		let mut altered = r.clone();
		altered["coordinate_registry"][field] =
			json!(encoding::sha(b"other mapping or implementation"));
		altered["coordinate_registry_sha256"] = json!(encoding::sha(
			&serde_json::to_vec(&altered["coordinate_registry"]).unwrap()
		));
		assert!(checked(&altered, &limits, &intent)
			.unwrap_err()
			.to_string()
			.contains("coordinate registry"));
	}
	let mut altered = r;
	altered["domain"]["rational_error_bound_verified"] = json!(false);
	assert!(checked(&altered, &limits, &intent)
		.unwrap_err()
		.to_string()
		.contains("rounding-domain"));
}

#[test]
fn shared_union_preserves_all_original_rows_memberships_and_first_occurrence_maps() {
	let (r, _, intent, limits) = evidence(1., 0.75);
	for variant in 0..3 {
		let mut altered = r.clone();
		match variant {
			0 => {
				altered["semantic_union"]["memberships"]
					.as_array_mut()
					.unwrap()
					.pop();
			}
			1 => {
				altered["semantic_union"]["source_row_origins"]
					.as_array_mut()
					.unwrap()
					.pop();
			}
			_ => {
				altered["semantic_union"]["graph_maps"][1]["source_row_to_union_row"][0] =
					json!(4096)
			}
		}
		assert!(checked(&altered, &limits, &intent).is_err());
	}
	let mut altered = r;
	altered["semantic_union"]["truncated_memberships"] = json!(1);
	assert!(checked(&altered, &limits, &intent)
		.unwrap_err()
		.to_string()
		.contains("scope differs"));
}

#[test]
fn shared_numerical_pplus_cannot_replace_original_p_or_change_the_least_upward_rhs() {
	let (r, _, intent, limits) = evidence(1., 0.75);
	for change_rhs in [true, false] {
		let mut altered = r.clone();
		let n = &mut altered["numerical_planning"];
		let mut raw = encoding::unhex(
			n["numerical_problem_wire_hex"].as_str().unwrap(),
			16 + 2048 * 148 * 8,
		)
		.unwrap();
		if change_rhs {
			let word = u64::from_le_bytes(raw[16..24].try_into().unwrap()) - 1;
			raw[16..24].copy_from_slice(&word.to_le_bytes());
			n["relation_rows"][0]["numerical_rhs_word"] = json!(format!("{word:016x}"));
		} else {
			raw[24..32].copy_from_slice(&0.5f64.to_le_bytes());
		}
		n["numerical_problem_wire_hex"] = json!(encoding::hex(&raw));
		n["numerical_problem_sha256"] = json!(encoding::sha(&raw));
		n["relation_rows"][0]["numerical_row_sha256"] =
			json!(encoding::sha(&raw[16..16 + 148 * 8]));
		// The full owner first checks the complete numerical source commitment.
		assert_eq!(
			checked(&altered, &limits, &intent).unwrap_err().to_string(),
			"bundle exact ordered source reference differs"
		);
		// Exercise the same shipping clearance projection separately, without
		// relabeling this deeper refusal as the first full-owner error.
		let mut view = projection(&altered, 0);
		view["goal_evidence_sha256"] = altered["ordered_goal_evidence_sha256"].clone();
		view["compiled_halfspaces"] = altered["semantic_union"].clone();
		for key in [
			"numerical_profile",
			"numerical_planning",
			"numerical_planning_sha256",
			"generated_summary",
		] {
			view[key] = altered[key].clone();
		}
		let error = strict::check_numerical_projection(&view)
			.unwrap_err()
			.to_string();
		assert!(
			error.contains(if change_rhs {
				"least finite F64"
			} else {
				"numerical row commitment"
			}),
			"{error}"
		);
	}
	let mut altered = r;
	altered["planning"]["solver"]["input_problem_sha256"] =
		altered["semantic_union"]["complete_problem_sha256"].clone();
	assert!(checked(&altered, &limits, &intent)
		.unwrap_err()
		.to_string()
		.contains("solver/numerical/semantic"));
}

#[test]
fn shared_candidate_storage_and_original_ball_are_verified_from_captured_words() {
	let (r, raw, intent, limits) = evidence(1., 0.75);
	let mut altered = r.clone();
	altered["planning"]["candidate_q147_words"][0] = json!("3ff0000000000001");
	assert!(check_request(&altered, &raw, &intent.request.sha256)
		.unwrap_err()
		.to_string()
		.contains("stored Q147 word"));
	let mut altered = r.clone();
	altered["planning"]["candidate_budget"]["head_anchor_squared_distance"] =
		json!({"coefficient_hex":"0","exponent":0});
	assert!(check_request(&altered, &raw, &intent.request.sha256)
		.unwrap_err()
		.to_string()
		.contains("stored original-ball budget"));
	for missing in [false, true] {
		let mut altered = r.clone();
		if missing {
			altered["planning"]["candidate_budget"]
				.as_object_mut()
				.unwrap()
				.remove("head_budget_pass");
		} else {
			altered["planning"]["candidate_budget"]["head_budget_pass"] = json!(false);
		}
		assert!(checked(&altered, &limits, &intent)
			.unwrap_err()
			.to_string()
			.contains("original stored ball or P"));
	}
	let mut altered = r;
	altered["planning"]["stored_candidate_halfspaces"]["minimum_slack"] =
		json!({"coefficient_hex":"0","exponent":0});
	assert!(check_request(&altered, &raw, &intent.request.sha256)
		.unwrap_err()
		.to_string()
		.contains("original stored P slack"));
}

#[test]
fn shared_aggregate_cannot_accept_one_gate_or_two_different_candidates() {
	let (r, _, intent, limits) = evidence(1., 0.75);
	let mut altered = r.clone();
	altered["decision"]["gate_results"]
		.as_array_mut()
		.unwrap()
		.pop();
	assert!(checked(&altered, &limits, &intent)
		.unwrap_err()
		.to_string()
		.contains("atomic decision prefix"));
	let mut altered = r.clone();
	altered["decision"]["gate_results"][1]["candidate_sha256"] =
		json!(encoding::sha(b"another independently good candidate"));
	assert!(checked(&altered, &limits, &intent)
		.unwrap_err()
		.to_string()
		.contains("one shared candidate"));
	let mut altered = r.clone();
	altered["decision"]["gate_results"][1]["gate"]["accepted"] = json!(false);
	assert!(checked(&altered, &limits, &intent)
		.unwrap_err()
		.to_string()
		.contains("both full gates"));
	let mut altered = r;
	altered["work"]["ISA_executions_completed"] = json!(2);
	assert!(checked(&altered, &limits, &intent)
		.unwrap_err()
		.to_string()
		.contains("proposal work differs"));
}

#[test]
fn shared_operation_has_no_legacy_planner_or_production_authority() {
	let (r, _, mut intent, limits) = evidence(1., 0.75);
	intent.planner_only = true;
	assert!(super::super::checked_operation(&r, &limits, &intent)
		.unwrap_err()
		.to_string()
		.contains("planner-only"));
	intent.planner_only = false;
	for field in [
		"NDU_general_verified",
		"unknown_execution_state_is_rollback",
		"production_eligible",
	] {
		let mut altered = r.clone();
		altered[field] = json!(true);
		assert!(checked(&altered, &limits, &intent)
			.unwrap_err()
			.to_string()
			.contains("scope exceeded"));
	}
}
