// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Five metadata/owner-journal tests. No kernel, witness arithmetic or model call.
use super::*;

fn identity() -> Identity {
	Identity {
		code_sha256: "a".repeat(64),
		tensor_map_sha256: "b".repeat(64),
		data_manifest_sha256: "c".repeat(64),
		objective_sha256: "d".repeat(64),
		dependency_manifest_sha256: "e".repeat(64),
	}
}
fn params() -> VerifyParams {
	VerifyParams {
		schema: REQUEST_SCHEMA.to_owned(),
		request_id: "9".repeat(64),
		parent: Generation {
			artifact_id: format!("wc1_{}", "1".repeat(64)),
			request_id: "3".repeat(64),
			checkpoint_sha256: data::BP4_SHA.to_owned(),
		},
		candidate: Generation {
			artifact_id: format!("wc1_{}", "2".repeat(64)),
			request_id: "4".repeat(64),
			checkpoint_sha256: data::D_SHA.to_owned(),
		},
		expected_parent_identity_sha256: recorded_identity(&identity()),
		expected_candidate_identity_sha256: recorded_identity(&identity()),
		expected_profile_sha256: "f".repeat(64),
		expected_problem_sha256: data::problem_sha(),
		expected_witness_sha256: data::witness_sha(),
		expected_qualification_sha256: kernel::QUALIFICATION_SHA.to_owned(),
		maximum_native_calls: 5,
	}
}
fn installation() -> Installation {
	Installation {
		profile_path: "/tmp/qualified-profile.json".into(),
		profile_sha256: "f".repeat(64),
		kernel_path: "/tmp/qualified-kkt.so".into(),
		qualification_root: "/tmp/qualified-kkt-evidence".into(),
	}
}
fn subject(value: &Generation, source: &str) -> EvaluationSubject {
	EvaluationSubject {
		schema: "hepta.weight.cohort-evaluation-subject.v1",
		artifact_id: value.artifact_id.clone(),
		request_id: value.request_id.clone(),
		source_sha256: source.to_owned(),
		target_sha256: value.checkpoint_sha256.clone(),
		source_size_bytes: 17592,
		artifact_path: PathBuf::from("/tmp/retained")
			.join(&value.artifact_id)
			.join("model.safetensors"),
		identity: identity(),
		restoration_of: None,
		restored_source_sha256: None,
		production_eligible: false,
	}
}
fn receipt(spec: &data::WireSpec) -> Value {
	json!({"role":"q147_kkt","passed":true,"status":0,"status_hex":"0000000000000000",
        "input_sha256":spec.sha256,"output_sha256":spec.expected_output_sha256,
        "input_bytes":spec.bytes,"output_bytes":data::OUTPUT_BYTES,
        "input_unchanged":true,"canaries_unchanged":true,
        "mxcsr_before":8064,"mxcsr_after_native":8064,"mxcsr_after_host_restore":8064})
}
fn certificate(p: &VerifyParams, request: &str) -> Value {
	let specs = data::fixed_specs().unwrap();
	json!({
		"schema":"hepta.weight.q147-kkt-certificate.v1","request_digest":request,
		"parent_generation":p.parent,"candidate_generation":p.candidate,
		"parent_recorded_identity_sha256":p.expected_parent_identity_sha256,
		"candidate_recorded_identity_sha256":p.expected_candidate_identity_sha256,
		"profile_sha256":p.expected_profile_sha256,"problem_sha256":p.expected_problem_sha256,
		"witness_sha256":p.expected_witness_sha256,"qualification_sha256":p.expected_qualification_sha256,
		"qualification_protocol_sha256":kernel::QUALIFICATION_PROTOCOL_SHA,
		"kernel_sha256":kernel::KERNEL_SHA,"hia_source_sha256":kernel::HIA_SOURCE_SHA,
		"implementation_sha256":implementation_sha(),"problem":data::problem().unwrap(),
		"native_input_sha256":specs.iter().map(|s| s.sha256.clone()).collect::<Vec<_>>(),
		"native_output_sha256":specs.iter().map(|s| s.expected_output_sha256.clone()).collect::<Vec<_>>(),
		"inputs_receipt_sha256":"5".repeat(64),"kernel_identity_sha256":"6".repeat(64),
		"coverage":data::counts(),"native_calls":5,
		"continuous_frozen_inner_KKT_verified":true,"exact_RN32_to_candidate_verified":true,
		"historical_D_planning_gate":false,"quality_admission":false,"production_admission":false,
		"new_Actor":0,"new_DP":0,"new_optimizer":0,"new_host_KKT_oracle":0,
		"scope":"frozen_continuous_inner_KKT_and_RN32_only"
	})
}

#[test]
fn q147_kkt_contract_versions_and_fixed_identity_reject_drift() {
	let p = params();
	validate(&p).unwrap();
	assert_eq!(
		data::problem_sha(),
		"e6362e8708d740930dda46bbdb982f55047a5943552c9b06724fc62eb52602ca"
	);
	assert_eq!(
		data::witness_sha(),
		"147b938b0be26a7feaef64024c8b5a724d04e9a16b0eeb26500b67da426c86c4"
	);
	let mut bad = p.clone();
	bad.schema.push_str("-other");
	assert!(validate(&bad).is_err());
	for field in [
		"expected_problem_sha256",
		"expected_witness_sha256",
		"expected_qualification_sha256",
	] {
		let mut value = serde_json::to_value(&p).unwrap();
		value[field] = json!("0".repeat(64));
		let bad: VerifyParams = serde_json::from_value(value).unwrap();
		assert!(validate(&bad).is_err());
	}
	let mut bad = p.clone();
	bad.maximum_native_calls = 6;
	assert!(validate(&bad).is_err());
	let mut bad = p.clone();
	bad.candidate.checkpoint_sha256 = data::BP4_SHA.to_owned();
	assert!(validate(&bad).is_err());
	let mut value = serde_json::to_value(&p).unwrap();
	value["kernel_path"] = json!("/tmp/caller.so");
	assert!(serde_json::from_value::<VerifyParams>(value).is_err());
}

#[test]
fn q147_kkt_generation_and_recorded_identity_are_not_interchangeable() {
	let p = params();
	assert_eq!(
		recorded_identity(&identity()),
		"0d29b669799e0f9c2dbb78f90afd9543c8bce0f53c13a67a91b22aa54b045698"
	);
	let parent = subject(&p.parent, data::BP4_SHA);
	let candidate = subject(&p.candidate, data::BP4_SHA);
	bind_generations(&p, &parent, &candidate).unwrap();
	let mut changed = candidate.clone();
	changed.request_id = "8".repeat(64);
	assert!(bind_generations(&p, &parent, &changed).is_err());
	let mut changed = candidate.clone();
	changed.source_sha256 = data::D_SHA.to_owned();
	assert!(bind_generations(&p, &parent, &changed).is_err());
	let mut changed = candidate.clone();
	changed.identity.objective_sha256 = "7".repeat(64);
	assert!(bind_generations(&p, &parent, &changed).is_err());
	let mut changed = candidate.clone();
	changed.restoration_of = Some(p.parent.artifact_id.clone());
	assert!(bind_generations(&p, &parent, &changed).is_err());
	let mut changed = candidate.clone();
	changed.production_eligible = true;
	assert!(bind_generations(&p, &parent, &changed).is_err());
	let base = request_identity(&p, &installation(), Path::new("/tmp/owner"))
		.unwrap()
		.0;
	let mut changed = p.clone();
	changed.candidate.request_id = "8".repeat(64);
	assert_ne!(
		base,
		request_identity(&changed, &installation(), Path::new("/tmp/owner"))
			.unwrap()
			.0
	);
	assert_ne!(
		base,
		request_identity(&p, &installation(), Path::new("/tmp/other-owner"))
			.unwrap()
			.0
	);
}

#[test]
fn q147_kkt_complete_coverage_and_whole_budget_are_required() {
	for budget in 0..5 {
		assert!(require_budget(budget).is_err());
	}
	require_budget(5).unwrap();
	let specs = data::fixed_specs().unwrap();
	data::validate_specs(&specs).unwrap();
	assert_eq!(specs.iter().skip(1).map(|s| s.n).sum::<u64>(), 3423);
	let mut bad = specs.clone();
	bad.swap(1, 2);
	assert!(data::validate_specs(&bad).is_err());
	let mut bad = specs.clone();
	bad[4].n = 350;
	assert!(data::validate_specs(&bad).is_err());
	let mut bad = specs.clone();
	bad.pop();
	assert!(data::validate_specs(&bad).is_err());
	let mut bad = specs.clone();
	bad[0].path = "/tmp/external.bin".into();
	assert!(data::validate_specs(&bad).is_err());
	let good = receipt(&specs[0]);
	bind_receipt(&good, &specs[0]).unwrap();
	for field in ["input_sha256", "output_sha256"] {
		let mut bad = good.clone();
		bad[field] = json!("0".repeat(64));
		assert!(bind_receipt(&bad, &specs[0]).is_err());
	}
	for field in ["passed", "input_unchanged", "canaries_unchanged"] {
		let mut bad = good.clone();
		bad[field] = json!(false);
		assert!(bind_receipt(&bad, &specs[0]).is_err());
	}
	let mut bad = good.clone();
	bad["mxcsr_after_native"] = json!(0);
	assert!(bind_receipt(&bad, &specs[0]).is_err());
}

#[test]
fn q147_kkt_cached_certificate_cannot_change_generation_problem_or_gate() {
	let p = params();
	let request = "8".repeat(64);
	let good = certificate(&p, &request);
	bind_certificate(&good, &p, &request).unwrap();
	let mut changed = good.clone();
	changed["candidate_generation"]["request_id"] = json!("7".repeat(64));
	assert!(bind_certificate(&changed, &p, &request).is_err());
	assert!(bind_certificate(&good, &p, &"7".repeat(64)).is_err());
	for field in [
		"problem_sha256",
		"witness_sha256",
		"qualification_sha256",
		"parent_recorded_identity_sha256",
		"candidate_recorded_identity_sha256",
		"profile_sha256",
	] {
		let mut changed = good.clone();
		changed[field] = json!("0".repeat(64));
		assert!(bind_certificate(&changed, &p, &request).is_err());
	}
	for field in [
		"historical_D_planning_gate",
		"quality_admission",
		"production_admission",
	] {
		let mut changed = good.clone();
		changed[field] = json!(true);
		assert!(bind_certificate(&changed, &p, &request).is_err());
	}
	let mut changed = good.clone();
	changed["native_calls"] = json!(4);
	assert!(bind_certificate(&changed, &p, &request).is_err());
	let mut changed = good.clone();
	changed["coverage"]["inequality_rows"] = json!(3422);
	assert!(bind_certificate(&changed, &p, &request).is_err());
	let mut changed = good.clone();
	changed["exact_RN32_to_candidate_verified"] = json!(false);
	assert!(bind_certificate(&changed, &p, &request).is_err());
}

#[tokio::test]
async fn q147_kkt_request_journal_refuses_same_key_payload_or_partial_chain() {
	let temp = tempfile::tempdir().unwrap();
	let journal = temp.path().join("journal");
	private_directory(&journal).await.unwrap();
	let p = params();
	let (request, raw) = request_identity(&p, &installation(), temp.path()).unwrap();
	write_record(&journal, "request.json", &raw).await.unwrap();
	write_record(&journal, "request.json", &raw).await.unwrap();
	let mut changed = p.clone();
	changed.maximum_native_calls = 4;
	let changed_raw = request_identity(&changed, &installation(), temp.path())
		.unwrap()
		.1;
	assert!(write_record(&journal, "request.json", &changed_raw)
		.await
		.is_err());
	let specs = data::fixed_specs().unwrap();
	record(
		&journal,
		"call-0.started.json",
		&json!({"request_digest":request,"spec":specs[0]}),
	)
	.await
	.unwrap();
	assert_eq!(
		call_progress(&journal, &request, false).await.unwrap(),
		(1, 0)
	);
	assert!(call_progress(&journal, &request, true).await.is_err());
	assert!(call_progress(&journal, &"7".repeat(64), false)
		.await
		.is_err());
	for spec in &specs {
		record(
			&journal,
			&format!("call-{}.started.json", spec.ordinal),
			&json!({"request_digest":request,"spec":spec}),
		)
		.await
		.unwrap();
		record(
			&journal,
			&format!("call-{}.returned.json", spec.ordinal),
			&json!({"request_digest":request,"ordinal":spec.ordinal,"receipt":receipt(spec)}),
		)
		.await
		.unwrap();
	}
	assert_eq!(
		call_progress(&journal, &request, true).await.unwrap(),
		(5, 5)
	);
	assert!(record(
		&journal,
		"call-0.returned.json",
		&json!({"request_digest":"7".repeat(64)})
	)
	.await
	.is_err());
	record(
		&journal,
		"call-5.started.json",
		&json!({"unexpected_ordinal":5}),
	)
	.await
	.unwrap();
	assert!(call_progress(&journal, &request, true).await.is_err());
}
