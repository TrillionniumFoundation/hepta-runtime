// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Distinct Q32 objective admission, durable result isolation and actual inverse bytes.

use super::*;
use std::fs;

fn fixture(root: &Path, reference: bool) -> Params {
	let mut request = super::reference_tests::fixture(root);
	request.profile = if reference {
		NDU_REFERENCE_PROFILE
	} else {
		request.environment_reference = None;
		NDU_NORMALIZED_PROFILE
	}
	.into();
	request
}

fn check_restored(request: &Params, value: &Value) {
	assert_eq!(value["current_durable_completion"], true, "{value}");
	assert_eq!(value["restored_original_bytes"], true, "{value}");
	assert_eq!(value["source_revalidated"], true, "{value}");
	assert_eq!(value["active_model_modified"], false);
	assert_eq!(value["objective_profile"], policy::COST_ONLY_NDU_PROFILE);
	assert_eq!(value["quality"]["profile"], policy::COST_ONLY_NDU_PROFILE);
	assert_eq!(value["quality"]["general_ndu_claimed"], false);
	assert_eq!(value["result"]["owner_profile"], request.profile);
	let source = fs::read(&request.path).unwrap();
	assert_eq!(sha(&source), request.expected_sha256);
	assert_eq!(
		fs::read(value["restoration"]["artifact_path"].as_str().unwrap()).unwrap(),
		source
	);
	assert!(value["quality"]["worlds"]
		.as_array()
		.unwrap()
		.iter()
		.all(|world| world.get("rows").is_none() && world["complete_legal_cost_closure"] == true));
}

#[tokio::test]
async fn cost_objective_both_laws_use_real_owner_and_exact_request_revalidation() {
	for reference in [false, true] {
		let root = tempfile::tempdir().unwrap();
		let state = super::reference_tests::state(root.path());
		let request = fixture(root.path(), reference);
		let first = run_with_roots(request.clone(), &[root.path().into()], &state)
			.await
			.unwrap();
		check_restored(&request, &first);
		assert_eq!(first["accepted"], true, "{first}");
		assert_eq!(
			first["quality"]["environment_law"],
			if reference {
				"fixed_reference"
			} else {
				"stored_normalized"
			}
		);
		assert_eq!(first["quality"]["all_context_noninferiority"], true);
		assert_eq!(
			first["transaction_semantics"],
			"hepta.policy-cost-only-q32.owner-roundtrip.v1"
		);
		let again = run_with_roots(request.clone(), &[root.path().into()], &state)
			.await
			.unwrap();
		check_restored(&request, &again);
		assert_eq!(again["completed_request_revalidated"], true);
		assert_eq!(first["result"], again["result"]);
	}
}

#[tokio::test]
async fn cost_objective_cannot_reuse_linear_completion_or_select_wrong_environment() {
	let root = tempfile::tempdir().unwrap();
	let state = super::reference_tests::state(root.path());
	let mut request = super::reference_tests::fixture(root.path());
	let linear = run_with_roots(request.clone(), &[root.path().into()], &state)
		.await
		.unwrap();
	assert_eq!(linear["accepted"], true);
	let directory = |id: &Value| {
		state
			.join("weight-guard-journal-v1")
			.join(id.as_str().unwrap())
	};
	let linear_record = fs::read(directory(&linear["journal_id"]).join("completion.json")).unwrap();
	request.profile = NDU_REFERENCE_PROFILE.into();
	let ndu = run_with_roots(request.clone(), &[root.path().into()], &state)
		.await
		.unwrap();
	check_restored(&request, &ndu);
	assert_ne!(linear["journal_id"], ndu["journal_id"]);
	assert_ne!(
		linear["transaction_semantics"],
		ndu["transaction_semantics"]
	);
	assert_ne!(linear["quality"], ndu["quality"]);
	let completion = directory(&ndu["journal_id"]).join("completion.json");
	fs::write(&completion, &linear_record).unwrap();
	let inverse = PathBuf::from(ndu["restoration"]["artifact_path"].as_str().unwrap());
	fs::remove_file(&inverse).unwrap();
	assert!(
		run_with_roots(request.clone(), &[root.path().into()], &state)
			.await
			.is_err()
	);
	assert!(!inverse.exists());
	assert_eq!(fs::read(&completion).unwrap(), linear_record);
	let mut missing_packet = request.clone();
	missing_packet.environment_reference = None;
	assert!(prepare(&missing_packet).is_err());
	let mut forbidden_packet = request.clone();
	forbidden_packet.profile = NDU_NORMALIZED_PROFILE.into();
	assert!(prepare(&forbidden_packet).is_err());
	request.profile = policy::COST_ONLY_NDU_PROFILE.into();
	assert!(
		prepare(&request).is_err(),
		"objective alone must not select an environment"
	);
	for field in ["ndu_output", "audit"] {
		let mut caller = serde_json::to_value(&request).unwrap();
		caller[field] = json!("Audit");
		assert!(serde_json::from_value::<Params>(caller).is_err());
	}
}

#[tokio::test]
async fn cost_objective_completion_from_other_law_cannot_rebuild_missing_inverse() {
	let root = tempfile::tempdir().unwrap();
	let state = super::reference_tests::state(root.path());
	let mut request = fixture(root.path(), true);
	let packet = request.environment_reference.take();
	request.profile = NDU_NORMALIZED_PROFILE.into();
	let stored = run_with_roots(request.clone(), &[root.path().into()], &state)
		.await
		.unwrap();
	check_restored(&request, &stored);
	let journal = state.join("weight-guard-journal-v1");
	let from = journal
		.join(stored["journal_id"].as_str().unwrap())
		.join("completion.json");
	let transplanted = fs::read(from).unwrap();
	request.profile = NDU_REFERENCE_PROFILE.into();
	request.environment_reference = packet;
	let reference = run_with_roots(request.clone(), &[root.path().into()], &state)
		.await
		.unwrap();
	check_restored(&request, &reference);
	assert_eq!(
		stored["transaction_semantics"],
		reference["transaction_semantics"]
	);
	assert_ne!(stored["journal_id"], reference["journal_id"]);
	let to = journal
		.join(reference["journal_id"].as_str().unwrap())
		.join("completion.json");
	fs::write(&to, &transplanted).unwrap();
	let inverse = PathBuf::from(reference["restoration"]["artifact_path"].as_str().unwrap());
	fs::remove_file(&inverse).unwrap();
	assert!(run_with_roots(request, &[root.path().into()], &state)
		.await
		.is_err());
	assert!(!inverse.exists());
	assert_eq!(fs::read(to).unwrap(), transplanted);
}

#[tokio::test]
async fn cost_objective_strict_gain_rejects_nonempty_behavior_identity_and_restores() {
	let root = tempfile::tempdir().unwrap();
	let state = super::reference_tests::state(root.path());
	let mut request = fixture(root.path(), true);
	let mut candidate: Value = serde_json::from_str(&request.checkpoint_json).unwrap();
	// This hidden unit has zero output weights: its edit is real but policy-neutral.
	candidate["network"]["w1"][1][0] = json!(1.);
	request.candidate_checkpoint_json = candidate.to_string();
	request.expected_candidate_checkpoint_sha256 =
		sha(request.candidate_checkpoint_json.as_bytes());
	let result = run_with_roots(request.clone(), &[root.path().into()], &state)
		.await
		.unwrap();
	check_restored(&request, &result);
	assert_eq!(result["accepted"], false);
	assert_eq!(result["quality"]["verdict"], "NO_STRICT_NDU_VALUE_GAIN");
	assert_eq!(result["quality"]["all_context_noninferiority"], true);
	assert_eq!(
		result["quality"]["uniform_cohort_mean_gross_gain"],
		json!({"lo":0.,"hi":0.})
	);
}

#[tokio::test]
async fn cost_objective_value_refusal_is_durable_and_plan_does_not_publish() {
	let root = tempfile::tempdir().unwrap();
	let state = super::reference_tests::state(root.path());
	let mut request = fixture(root.path(), false);
	request.declared_edit_cost = 10.;
	let mut plan = request.clone();
	plan.operation = Operation::Plan;
	let planned = run_with_roots(plan, &[root.path().into()], &state)
		.await
		.unwrap();
	assert_eq!(planned["accepted"], false);
	assert_eq!(planned["artifacts_published"], false);
	assert!(!state.join("weight-artifacts-v1").exists());
	let first = run_with_roots(request.clone(), &[root.path().into()], &state)
		.await
		.unwrap();
	check_restored(&request, &first);
	assert_eq!(first["quality"], planned["quality"]);
	assert_eq!(first["accepted"], false);
	let failure = super::reference_tests::entry(&state).join("first_failure.json");
	let old = fs::read(&failure).unwrap();
	let again = run_with_roots(request.clone(), &[root.path().into()], &state)
		.await
		.unwrap();
	check_restored(&request, &again);
	assert_eq!(again["accepted"], false);
	assert_eq!(again["previous_rejection_retained"], true);
	assert_eq!(fs::read(failure).unwrap(), old);
}
