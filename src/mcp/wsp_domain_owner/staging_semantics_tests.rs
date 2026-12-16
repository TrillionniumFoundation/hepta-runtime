// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Synthetic persisted-record validation; no fresh native proof is fabricated.
use super::super::native_domain_verify::{Disposition, Semantics};
use super::types::*;
fn records(d: Disposition) -> (Profile, State) {
	let parent = Artifact {
		id: format!("wa1_{}", "1".repeat(64)),
		sha256: "2".repeat(64),
		bytes: 128,
	};
	let p = Profile {
		schema: "hepta.wsp-staging-profile.v1".into(),
		profile: "synthetic-record".into(),
		principal: "5".repeat(64),
		model: "6".repeat(64),
		initial: parent.clone(),
		feature_pipeline_sha256: "7".repeat(64),
		numerical_profile_sha256: "8".repeat(64),
		tensor_name: "weight".into(),
		allowed_indices: vec![0],
		maximum_update_l2_norm: 1.0,
		native_authority: None,
	};
	let phase = if d == Disposition::RiskPass { "4" } else { "6" };
	let verdict = match d {
		Disposition::RiskPass => "1",
		Disposition::RiskFail => "2",
		Disposition::RiskUnresolved => "3",
		_ => panic!("transition only"),
	};
	let sem = Semantics {
		disposition: d,
		native_phase: Some(phase.into()),
		native_verdict: Some(verdict.into()),
		native_sequence: Some("78".into()),
		native_active_generation: Some("11".into()),
		native_high_water: Some("14".into()),
		native_candidate_generation: Some("14".into()),
		native_parent_generation: Some("11".into()),
		native_epoch: Some("7".into()),
		native_revocation: Some("3".into()),
		native_rollback_pending: d != Disposition::RiskPass,
	};
	let gate = GateProof {
		original_request_digest: "9".repeat(64),
		job_id: "synthetic-record-not-observed".into(),
		full_u64_return: "1024".into(),
		native_after_state_sha256: "a".repeat(64),
		evidence_manifest_sha256: "b".repeat(64),
		semantics: sem,
		owner_closure_sha256: "c".repeat(64),
	};
	let s = State {
		schema: "hepta.wsp-staging-state.v1".into(),
		profile_sha256: "d".repeat(64),
		model: p.model.clone(),
		principal: p.principal.clone(),
		generation: "3".into(),
		epoch: "1".into(),
		revocation: "1".into(),
		phase: Phase::Restored,
		last_operation_key: Some("synthetic-verify".into()),
		artifact: parent,
		parent: None,
		gate: Some(gate),
		feature_pipeline_sha256: p.feature_pipeline_sha256.clone(),
		numerical_profile_sha256: p.numerical_profile_sha256.clone(),
	};
	(p, s)
}
#[test]
fn synthetic_1024_fail_and_unresolved_can_record_full_artifact_restoration() {
	for d in [Disposition::RiskFail, Disposition::RiskUnresolved] {
		let (p, mut s) = records(d);
		s.validate(&p, &"d".repeat(64)).unwrap();
		s.phase = Phase::GateVerified;
		s.parent = Some(p.initial.clone());
		assert!(
			s.validate(&p, &"d".repeat(64)).is_err(),
			"1024 alone cannot become GateVerified"
		);
	}
}
#[test]
fn synthetic_1024_pass_cannot_be_relabelled_as_a_completed_native_rollback() {
	let (p, mut s) = records(Disposition::RiskPass);
	assert!(s.validate(&p, &"d".repeat(64)).is_err());
	s.phase = Phase::GateVerified;
	s.parent = Some(p.initial.clone());
	s.validate(&p, &"d".repeat(64)).unwrap();
	assert_ne!(
		s.generation,
		s.gate
			.as_ref()
			.unwrap()
			.semantics
			.native_active_generation
			.as_ref()
			.unwrap()
			.as_str()
	);
}
