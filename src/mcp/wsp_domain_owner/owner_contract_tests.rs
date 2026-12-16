// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Pure admission/recovery boundary cases. These are not real owner qualification.
use super::*;

fn hash(byte: char) -> String {
	std::iter::repeat_n(byte, 64).collect()
}
fn pair() -> (Snapshot, DomainRequest) {
	let handle = ModelHandle {
		model: hash('1'),
		generation: "9".into(),
		epoch: "3".into(),
		revocation: "2".into(),
		state_sha256: hash('2'),
		artifact_sha256: hash('3'),
		feature_pipeline_sha256: hash('4'),
		numerical_profile_sha256: hash('5'),
	};
	let snapshot = Snapshot {
		schema: "hepta-wsp-model-owner-v1".into(),
		principal: hash('6'),
		handle: handle.clone(),
		generation_high_water: "10".into(),
		phase: EffectPhase::Idle,
		pending: None,
		writer_fence_epoch: "1".into(),
	};
	let request = DomainRequest {
		profile: "fit53-domain-research-v1".into(),
		operation: Operation::Verify,
		key: "fixed-first-attempt".into(),
		expected: handle,
		event_manifest_sha256: hash('7'),
		observation_timeout_ms: 10_000,
	};
	(snapshot, request)
}
fn call(s: &Snapshot, r: &DomainRequest) -> Result<Admission> {
	admit(&hash('6'), "fit53-domain-research-v1", s, r)
}
fn pending(s: &mut Snapshot, r: &DomainRequest) {
	s.phase = EffectPhase::PendingOriginal;
	s.pending = Some(PendingIdentity {
		operation_key: r.key.clone(),
		host: "rog".into(),
		request_digest: hash('8'),
		event_manifest_sha256: r.event_manifest_sha256.clone(),
		before_state_sha256: s.handle.state_sha256.clone(),
	});
}
fn facts() -> RecoveryFacts {
	RecoveryFacts {
		original_terminal_authenticated: true,
		original_request_exact: true,
		original_output_complete: true,
		native_return_and_state_exact: true,
		physical_candidate_known: true,
		reconstructed_state_durably_fenced: true,
		inverse_intent_already_present: false,
		inverse_terminal_authenticated: false,
		inverse_return_and_state_exact: false,
		all_words_canonical_and_original_gzip_restored: false,
	}
}

#[test]
fn valid_closed_request_prepares_only() {
	let (s, r) = pair();
	assert_eq!(call(&s, &r).unwrap(), Admission::PrepareSingleEffect);
}
#[test]
fn untrusted_principal_cannot_enter() {
	let (s, r) = pair();
	assert!(admit(&hash('a'), &r.profile, &s, &r).is_err());
}
#[test]
fn stale_generation_epoch_revocation_refused() {
	for field in 0..3 {
		let (s, mut r) = pair();
		match field {
			0 => r.expected.generation = "8".into(),
			1 => r.expected.epoch = "2".into(),
			_ => r.expected.revocation = "1".into(),
		}
		assert!(call(&s, &r).is_err());
	}
}
#[test]
fn changed_pipeline_profile_or_artifact_refused() {
	for field in 0..3 {
		let (s, mut r) = pair();
		match field {
			0 => r.expected.feature_pipeline_sha256 = hash('a'),
			1 => r.expected.numerical_profile_sha256 = hash('b'),
			_ => r.expected.artifact_sha256 = hash('c'),
		}
		assert!(call(&s, &r).is_err());
	}
}
#[test]
fn pending_same_key_is_observation_only() {
	let (mut s, r) = pair();
	pending(&mut s, &r);
	assert!(matches!(
		call(&s, &r).unwrap(),
		Admission::ObserveOriginal(_)
	));
}
#[test]
fn pending_new_key_does_not_create_second_owner() {
	let (mut s, mut r) = pair();
	pending(&mut s, &r);
	r.key = "replacement".into();
	assert_eq!(call(&s, &r).unwrap(), Admission::RejectForReconciliation);
}
#[test]
fn same_key_different_event_is_a_conflict() {
	let (mut s, mut r) = pair();
	pending(&mut s, &r);
	r.event_manifest_sha256 = hash('a');
	assert!(call(&s, &r).is_err());
}
#[test]
fn orphan_pending_state_never_authorizes_launch() {
	let (mut s, r) = pair();
	s.phase = EffectPhase::PendingOriginal;
	assert_eq!(call(&s, &r).unwrap(), Admission::RejectForReconciliation);
}
#[test]
fn unknown_public_field_is_rejected() {
	let (_, r) = pair();
	let mut json = serde_json::to_value(r).unwrap();
	json.as_object_mut()
		.unwrap()
		.insert("passed".into(), true.into());
	assert!(serde_json::from_value::<DomainRequest>(json).is_err());
}
#[test]
fn decimal_u64_never_truncates_or_accepts_floats() {
	assert_eq!(decimal("18446744073709551615").unwrap(), u64::MAX);
	for value in ["18446744073709551616", "01", "+1", "-1", "1.0", "1e3", ""] {
		assert!(decimal(value).is_err());
	}
}
#[test]
fn full_json_numeric_generation_is_rejected() {
	let (_, r) = pair();
	let mut json = serde_json::to_value(r).unwrap();
	json["expected"]["generation"] = serde_json::json!(9);
	assert!(serde_json::from_value::<DomainRequest>(json).is_err());
}
#[test]
fn restore_uses_new_generation_and_revocation() {
	assert_eq!(
		restored_counters("10", "3", "2").unwrap(),
		("11".into(), "4".into(), "3".into())
	);
	assert!(restored_counters("18446744073709551615", "3", "2").is_err());
}
#[test]
fn unknown_acceptance_observes_original() {
	let mut f = facts();
	f.original_terminal_authenticated = false;
	assert_eq!(recover(&f), RecoveryDecision::ObserveSameOriginal);
}
#[test]
fn host_failure_after_accept_needs_exact_state_reconstruction() {
	let mut f = facts();
	f.reconstructed_state_durably_fenced = false;
	assert_eq!(recover(&f), RecoveryDecision::ReconstructExactReturnedState);
}
#[test]
fn complete_candidate_allows_one_inverse_only_after_fence() {
	assert_eq!(
		recover(&facts()),
		RecoveryDecision::AuthorizeOneBoundInverse
	);
}
#[test]
fn inverse_intent_never_replays_even_after_host_failure() {
	let mut f = facts();
	f.inverse_intent_already_present = true;
	assert_eq!(recover(&f), RecoveryDecision::ObserveSameOriginal);
}
#[test]
fn failed_whole_gzip_restore_quarantines() {
	let mut f = facts();
	f.inverse_intent_already_present = true;
	f.inverse_terminal_authenticated = true;
	f.inverse_return_and_state_exact = true;
	assert_eq!(recover(&f), RecoveryDecision::KeepQuarantined);
}
#[test]
fn complete_original_restore_can_publish_fresh_parent() {
	let mut f = facts();
	f.inverse_intent_already_present = true;
	f.inverse_terminal_authenticated = true;
	f.inverse_return_and_state_exact = true;
	f.all_words_canonical_and_original_gzip_restored = true;
	assert_eq!(recover(&f), RecoveryDecision::PublishVerifiedFreshParent);
}
#[test]
fn terminal_without_full_original_output_cannot_repair() {
	let mut f = facts();
	f.original_output_complete = false;
	assert_eq!(recover(&f), RecoveryDecision::KeepQuarantined);
}
#[test]
fn changing_observation_timeout_does_not_change_worker_payload() {
	let (s, mut r) = pair();
	r.observation_timeout_ms = 1;
	assert_eq!(call(&s, &r).unwrap(), Admission::PrepareSingleEffect);
	r.observation_timeout_ms = 30_001;
	assert!(call(&s, &r).is_err());
}

#[test]
fn inverse_claim_cannot_hide_unresolved_original() {
	let mut f = facts();
	f.inverse_intent_already_present = true;
	f.inverse_terminal_authenticated = true;
	f.inverse_return_and_state_exact = true;
	f.all_words_canonical_and_original_gzip_restored = true;
	f.original_terminal_authenticated = false;
	assert_eq!(recover(&f), RecoveryDecision::KeepQuarantined);
}
#[test]
fn restored_bytes_without_reconstructed_fence_cannot_publish() {
	let mut f = facts();
	f.inverse_intent_already_present = true;
	f.inverse_terminal_authenticated = true;
	f.inverse_return_and_state_exact = true;
	f.all_words_canonical_and_original_gzip_restored = true;
	f.reconstructed_state_durably_fenced = false;
	assert_eq!(recover(&f), RecoveryDecision::KeepQuarantined);
}
