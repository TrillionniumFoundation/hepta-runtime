// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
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
//! Manufactured retained metadata tests; no fabricated runtime compiler capability.
use super::*;
use crate::mcp::rea_model::session::weight::renewal_trial::OwnedResearchProposal;
use crate::mcp::weight_artifact::cohort;
use std::os::unix::fs::PermissionsExt;

async fn setup() -> (tempfile::TempDir, Authority) {
	let temp = tempfile::tempdir().unwrap();
	tokio::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700))
		.await
		.unwrap();
	for name in ["workspace", "state"] {
		let path = temp.path().join(name);
		tokio::fs::create_dir(&path).await.unwrap();
		tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
			.await
			.unwrap();
	}
	crate::mcp::runtime::init_runtime(serde_json::from_value(json!({
        "state_dir":temp.path().join("state"),"controller_workspace_roots":[temp.path().join("workspace")],
        "hosts":{"denied":{"ssh_target":"never-fixed-b-metadata-test","remote_state_dir":temp.path().join("unused"),
            "allow_execute":false,"allow_pty":false,"allow_write":false,"allow_job_network":false}}
    })).unwrap()).unwrap();
	(
		temp,
		Authority::fixture_identity("fixed-b-byte-fixture-owner").unwrap(),
	)
}

fn prepared(authority: &Authority) -> model::Prepared {
	// This is internal manufactured saved metadata, not an OwnedCertifiedFixedBCandidate.
	let mut value = model::prepare(OwnedResearchProposal::fixture(), authority).unwrap();
	let t = value.intent.byte_transform.clone();
	let mut proof = json!({
		"profile":"hepta.renewal.stored-canonical-initial-attainment.v1",
		"attains_bound_fixed_b_initial_upper":true,"exact_values_for_represented_native_graph":true,
		"initial_node":0,"candidate_head196_f64_le_sha256":t["candidate_head196_f64_le_sha256"],
		"parent_head196_f64_le_sha256":t["parent_head196_f64_le_sha256"],
		"checkpoint_json_sha256":"a".repeat(64),"public_law_sha256":"b".repeat(64)
	});
	for key in [
		"all_states_optimality_proved",
		"global_q147_minimum_edit_proved",
		"global_ndu_optimum_proved",
		"original_numpy_parity_authenticated",
		"actual_quality_or_fresh_data_measured",
		"model_write_authority_granted",
		"production_adoption_eligible",
	] {
		proof[key] = json!(false);
	}
	let mut binding = json!({"method":compiler::METHOD,"value_units":compiler::VALUE_UNITS,
        "cohort_worlds":1,"gen_list_index":0,"relative_q147_radius":"1/2",
        "native_owned_execution":true,"opaque_stored_feasible_and_attainment_consumed":true,
        "owner_sha256":authority.binding()["owner_sha256"],"policy_sha256":authority.binding()["policy_sha256"],
        "candidate_gzip_sha256":t["candidate_gzip_sha256"],
        "candidate_head196_f64_le_sha256":t["candidate_head196_f64_le_sha256"],
        "attainment":proof,"original_checkpoint_json_sha256":"a".repeat(64),"public_json_sha256":"b".repeat(64),
        "certificate_sha256":"c".repeat(64),"native_execution_record_sha256":"d".repeat(64),
        "bridge_algorithm_source_sha256":"e".repeat(64)});
	for key in [
		"caller_certificate_accepted",
		"native_verified_plan_consumed",
		"original_numpy_parity_verified",
		"independent_quality_verified",
		"global_q147_minimum_edit_proved",
		"global_ndu_optimum_proved",
		"production_adoption",
	] {
		binding[key] = json!(false);
	}
	value.intent.original_source = json!({"schema":SOURCE_SCHEMA,
        "checkpoint_gzip_sha256":t["parent_gzip_sha256"],
        "candidate_q147_f64_le_sha256":t["candidate_q147_f64_le_sha256"],
        "native_fixed_b":binding,"manufactured_saved_metadata_not_compiler_execution":true});
	value.intent.validate(authority).unwrap();
	value
}

#[tokio::test]
async fn fixed_b_registration_intent_requires_complete_scope_and_current_owner() {
	let (_temp, authority) = setup().await;
	let valid = prepared(&authority).intent;
	assert!(!valid.native_plan_consumed());
	assert!(valid.certified_fixed_b_consumed());
	for field in [
		"attainment",
		"method",
		"certificate_sha256",
		"native_execution_record_sha256",
		"owner_sha256",
		"policy_sha256",
		"value_units",
		"original_checkpoint_json_sha256",
		"public_json_sha256",
		"native_verified_plan_consumed",
		"production_adoption",
	] {
		let mut invalid = valid.clone();
		invalid.original_source["native_fixed_b"]
			.as_object_mut()
			.unwrap()
			.remove(field);
		assert!(invalid.validate(&authority).is_err(), "{field}");
	}
	let mut invalid = valid.clone();
	invalid.original_source["native_fixed_b"]["attainment"]["candidate_head196_f64_le_sha256"] =
		json!("f".repeat(64));
	assert!(invalid.validate(&authority).is_err());
	let foreign = Authority::fixture_identity("foreign-fixed-b-byte-owner").unwrap();
	assert!(valid.validate(&foreign).is_err());
}

fn prepared_for_profile(
	authority: &Authority,
	profile: compiler::NumericProfile,
) -> model::Prepared {
	let mut value = prepared(authority);
	if profile == compiler::NumericProfile::FusedTanhExp235V2 {
		let binding = &mut value.intent.original_source["native_fixed_b"];
		binding["method"] = json!(compiler::method(profile));
		binding["numeric_profile"] = compiler::numeric_binding(profile);
		// A retained prior source commitment must not be replaced by the current build's hash.
		binding["numeric_profile"]["math_source_sha256"] = json!("f".repeat(64));
	}
	value.intent.validate(authority).unwrap();
	value
}

#[tokio::test]
async fn fixed_b_registration_corrupt_candidate_and_certificate_still_restore_original() {
	inverse_for_profile(compiler::NumericProfile::LegacyV1).await;
}

#[tokio::test]
async fn exp235_optin_retained_v2_inverse_and_cross_profile_refusal() {
	inverse_for_profile(compiler::NumericProfile::FusedTanhExp235V2).await;
}

async fn inverse_for_profile(profile: compiler::NumericProfile) {
	let (temp, authority) = setup().await;
	let state = temp.path().join("state");
	let root = cohort::store_root(&state).await.unwrap();
	let prepared = prepared_for_profile(&authority, profile);
	let original = prepared.parent.clone();
	let intent = prepared.intent.clone();
	let journal = cohort::journal_directory(&state, &intent.id().unwrap())
		.await
		.unwrap();
	super::super::artifact::reserve_pair(&root).await.unwrap();
	super::super::artifact::write(
		&journal,
		"renewal-q147-intent.json",
		&serde_json::to_value(&intent).unwrap(),
	)
	.await
	.unwrap();
	super::super::artifact::write(
		&journal,
		"renewal-q147-seal.json",
		&super::super::seal(&intent).unwrap(),
	)
	.await
	.unwrap();
	super::super::artifact::reserve_inverse(&root, &journal, &prepared)
		.await
		.unwrap();
	super::super::artifact::publish(&root, &journal, &intent, false, &prepared.candidate)
		.await
		.unwrap();
	let path = root
		.join(intent.artifact_id(false).unwrap())
		.join("model.json.gz");
	let mut damaged = tokio::fs::read(&path).await.unwrap();
	*damaged.last_mut().unwrap() ^= 1;
	tokio::fs::write(&path, &damaged).await.unwrap();

	let source = crate::mcp::rea_model::session::weight::renewal_source::Source::fixture(
		authority.binding(),
	);
	let semantic = compiler::semantic_with_profile(&source, profile).unwrap();
	let attempt = digest(&serde_json::to_vec(&semantic).unwrap());
	let native = cohort::journal_directory(&state, &attempt).await.unwrap();
	let mut claim = json!({"schema":"hepta.renewal.gen0-native-fixed-b-claim.v1",
		"authority":authority.binding(),"semantic":semantic,"attempt_id":attempt});
	if profile == compiler::NumericProfile::FusedTanhExp235V2 {
		claim["numeric_profile"] = binding(&intent)["numeric_profile"].clone();
	}
	for (name, value) in [
		("renewal-fixed-b-claim.json", claim),
		(
			"renewal-fixed-b-trial.json",
			json!({"journal_id":intent.id().unwrap(),"intent_sha256":intent.sha().unwrap(),
            "native_fixed_b":binding(&intent)}),
		),
		(
			"renewal-fixed-b-execution.json",
			json!({"manufactured_saved_metadata":true,"complete":true}),
		),
	] {
		cohort::write_record(&native, name, &serde_json::to_vec(&value).unwrap())
			.await
			.unwrap();
	}
	cohort::write_record(
		&native,
		"renewal-fixed-b-certificate.json",
		b"damaged optional evidence",
	)
	.await
	.unwrap();
	let wrong_profile = match profile {
		compiler::NumericProfile::LegacyV1 => compiler::NumericProfile::FusedTanhExp235V2,
		compiler::NumericProfile::FusedTanhExp235V2 => compiler::NumericProfile::LegacyV1,
	};
	assert!(cohort::renewal_fixed_b::reconcile_profile(
		&attempt,
		&authority,
		&state,
		Some(wrong_profile),
	)
	.await
	.is_err());
	// No Source/session is supplied to recovery. The inverse is validated before the optional proof.
	let result = cohort::renewal_fixed_b::reconcile(&attempt, &authority, &state)
		.await
		.unwrap();
	assert_eq!(result["method"], compiler::method(profile));
	if profile == compiler::NumericProfile::FusedTanhExp235V2 {
		assert_eq!(
			result["numeric_profile"],
			binding(&intent)["numeric_profile"]
		);
	}
	assert_eq!(
		result["trial"]["status"],
		"RESTORED_WITH_UNVERIFIED_CANDIDATE"
	);
	assert_eq!(result["trial"]["restoration_verified"], true);
	assert_eq!(result["trial"]["native_verified_plan_consumed"], false);
	assert_eq!(result["native_evidence_bytes_reverified"], false);
	assert_eq!(
		tokio::fs::read(
			root.join(intent.artifact_id(true).unwrap())
				.join("model.json.gz")
		)
		.await
		.unwrap(),
		original
	);
	assert_eq!(tokio::fs::read(&path).await.unwrap(), damaged);
	let repeated = cohort::renewal_fixed_b::reconcile(&attempt, &authority, &state)
		.await
		.unwrap();
	assert_eq!(repeated, result);
	println!(
		"FIXED_B_REGISTERED_INVERSE_PROOF {}",
		json!({
        "manufactured_retained_metadata":true,"actual_native_certificate_execution_tested_here":false,
        "method":compiler::method(profile),"cross_profile_recover_refused":true,
        "damaged_candidate_and_optional_certificate":true,"whole_original_inverse":true,
        "source_free_reconcile_idempotent":true,"original_checkpoint_calls":0,"model_calls":0})
	);
}
