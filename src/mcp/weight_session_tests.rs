// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Actual native evaluator/artifact controls for cumulative finite research.

use super::*;

async fn fixture(root: &Path, candidates: Vec<String>) -> Params {
	let original = weight_policy::tests::fixture(root);
	let circuit = weight_circuit::tests::request(&original);
	let inspected = weight_circuit::inspect_with_roots(&circuit, &[root.to_path_buf()])
		.await
		.unwrap();
	let mut proposals = Vec::new();
	for (index, candidate) in candidates.into_iter().enumerate() {
		let path = root.join(format!("proposal-{index}.json"));
		tokio::fs::write(&path, candidate.as_bytes()).await.unwrap();
		proposals.push(Proposal {
			proposal_id: format!("proposal-{index}"),
			checkpoint_path: path.display().to_string(),
			expected_checkpoint_sha256: sha(candidate.as_bytes()),
			maximum_update_l2_norm: 8.,
		});
	}
	Params {
		profile: PROFILE.into(),
		expected_implementation_sha256: implementation_sha256(),
		session_key: "native-finite-test".into(),
		circuit,
		expected_circuit_sha256: inspected.ir_sha256,
		policy_profile: original.profile,
		expected_policy_implementation_sha256: weight_policy::implementation_sha256(),
		worlds: original.worlds,
		proposals,
		budget: Budget {
			maximum_attempts: 8,
			maximum_cumulative_changed_words: 8 * 4324,
			maximum_world_evaluation_slots: 8,
			cooperative_evaluation_milliseconds: 120_000,
		},
		declared_edit_cost: 0.,
		minimum_net_gain: 0.,
	}
}

fn candidates(root: &Path) -> (String, String) {
	let mut request = weight_policy::tests::fixture(root);
	let good = request.candidate_checkpoint_json.clone();
	weight_policy::tests::change_candidate(&mut request, |value| {
		value["network"]["w2"][3][1] = json!(-1.)
	});
	(request.candidate_checkpoint_json, good)
}

#[tokio::test]
async fn actual_reject_inverse_then_qualified_candidate_and_zero_forward_replay() {
	let temp = tempfile::tempdir().unwrap();
	let (wrong, good) = candidates(temp.path());
	let params = fixture(temp.path(), vec![wrong, good]).await;
	let source = tokio::fs::read(&params.circuit.path).await.unwrap();
	let state = temp.path().join("state");
	let result = run_with_roots(params.clone(), &[temp.path().to_path_buf()], &state)
		.await
		.unwrap();
	assert_eq!(
		result["stop_reason"],
		json!(StopReason::QualifiedResearchCandidateNduUnpriced),
		"{result}"
	);
	assert_eq!(result["counters"]["attempts_reserved"], 2);
	assert_eq!(result["counters"]["native_guard_calls_started"], 2);
	assert_eq!(result["attempts"][0]["status"], "refused");
	assert_eq!(
		result["attempts"][1]["status"],
		"qualified_research_candidate"
	);
	for attempt in result["attempts"].as_array().unwrap() {
		assert_eq!(attempt["independent_inverse_full_bytes_match"], true);
		let id = attempt["restoration_artifact_id"].as_str().unwrap();
		let (mut inverse, meta, _) = weight_artifact::open_pinned_artifact(id, &state)
			.await
			.unwrap();
		let (_, bytes) = weight_forward::capture(&mut inverse, meta.len(), 0, meta.len() as usize)
			.await
			.unwrap();
		assert_eq!(bytes, source);
	}
	assert_eq!(tokio::fs::read(&params.circuit.path).await.unwrap(), source);
	let replay = run_with_roots(params, &[temp.path().to_path_buf()], &state)
		.await
		.unwrap();
	assert_eq!(replay["retained_result_replayed"], true);
	assert_eq!(replay["this_call_native_guard_calls"], 0);
	assert_eq!(replay["attempts"], result["attempts"]);
	assert_eq!(replay["ndu_status"], "Unpriced");
}

#[tokio::test]
async fn mid_session_admission_failure_is_charged_and_never_resets_attempt_budget() {
	let temp = tempfile::tempdir().unwrap();
	let (_, good) = candidates(temp.path());
	let mut invalid: Value = serde_json::from_str(&good).unwrap();
	invalid["core"]["tables"][0]["matrix"][0][0] = json!(0.9);
	let mut params = fixture(temp.path(), vec![invalid.to_string(), good]).await;
	params.budget.maximum_attempts = 1;
	let source = tokio::fs::read(&params.circuit.path).await.unwrap();
	let state = temp.path().join("state");
	let result = run_with_roots(params.clone(), &[temp.path().to_path_buf()], &state)
		.await
		.unwrap();
	assert_eq!(
		result["stop_reason"],
		json!(StopReason::AttemptBudgetExhausted)
	);
	assert_eq!(result["counters"]["attempts_reserved"], 1);
	assert_eq!(result["counters"]["native_guard_calls_started"], 0);
	assert_eq!(result["attempts"][0]["status"], "admission_rejected");
	assert!(!state.join("weight-artifacts-v1").exists());
	assert_eq!(tokio::fs::read(&params.circuit.path).await.unwrap(), source);
	let mut changed = params.clone();
	changed.budget.maximum_attempts = 2;
	assert!(
		run_with_roots(changed, &[temp.path().to_path_buf()], &state)
			.await
			.is_err()
	);
	let replay = run_with_roots(params, &[temp.path().to_path_buf()], &state)
		.await
		.unwrap();
	assert_eq!(replay["counters"]["attempts_reserved"], 1);
	assert_eq!(replay["this_call_native_guard_calls"], 0);
}

#[tokio::test]
async fn cumulative_word_budget_counts_rejected_native_candidates() {
	let temp = tempfile::tempdir().unwrap();
	let (wrong, good) = candidates(temp.path());
	let mut params = fixture(temp.path(), vec![wrong, good]).await;
	let bytes = tokio::fs::read(&params.proposals[0].checkpoint_path)
		.await
		.unwrap();
	let request = policy_request(&params, 0, &bytes).unwrap();
	let count = weight_policy::session_candidate_budget(&request).unwrap()["changed_words"]
		.as_u64()
		.unwrap() as usize;
	params.budget.maximum_cumulative_changed_words = count;
	let source = tokio::fs::read(&params.circuit.path).await.unwrap();
	let state = temp.path().join("state");
	let result = run_with_roots(params.clone(), &[temp.path().to_path_buf()], &state)
		.await
		.unwrap();
	assert_eq!(
		result["stop_reason"],
		json!(StopReason::ChangedWordBudgetExhausted)
	);
	assert_eq!(result["counters"]["attempts_reserved"], 2);
	assert_eq!(result["counters"]["native_guard_calls_started"], 1);
	assert_eq!(
		result["counters"]["cumulative_changed_words_reserved"],
		count
	);
	assert_eq!(
		result["attempts"][0]["independent_inverse_full_bytes_match"],
		true
	);
	assert_eq!(tokio::fs::read(&params.circuit.path).await.unwrap(), source);
}

#[tokio::test]
async fn interrupted_session_never_restarts_and_inverse_tampering_invalidates_replay() {
	let temp = tempfile::tempdir().unwrap();
	let (_, good) = candidates(temp.path());
	let params = fixture(temp.path(), vec![good]).await;
	let roots = [temp.path().to_path_buf()];
	let source = weight_circuit::inspect_with_roots(&params.circuit, &roots)
		.await
		.unwrap();
	let proposals = capture_proposals(&params, &roots).await.unwrap();
	let state = temp.path().join("state");
	let bytes = serde_json::to_vec(&params).unwrap();
	let circuit = serde_json::to_vec(&weight_circuit::receipt(&params.circuit, &source)).unwrap();
	let claim = journal::claim(
		&state,
		&params.session_key,
		&bytes,
		&source.source_bytes,
		&circuit,
		&proposals,
	)
	.await
	.unwrap();
	assert!(matches!(&claim, journal::Claim::New(_)));
	drop(claim);
	let refusal = run_with_roots(params.clone(), &roots, &state)
		.await
		.unwrap();
	assert_eq!(
		refusal["stop_reason"],
		json!(StopReason::InterruptedSessionRequiresReconciliation)
	);
	assert_eq!(refusal["this_call_native_guard_calls"], 0);
	let fresh = temp.path().join("fresh-state");
	let result = run_with_roots(params.clone(), &roots, &fresh)
		.await
		.unwrap();
	let id = result["attempts"][0]["restoration_artifact_id"]
		.as_str()
		.unwrap();
	let path = fresh
		.join("weight-artifacts-v1")
		.join(id)
		.join("model.safetensors");
	let mut bytes = tokio::fs::read(&path).await.unwrap();
	let last = bytes.len() - 1;
	bytes[last] ^= 1;
	tokio::fs::write(path, bytes).await.unwrap();
	assert!(run_with_roots(params, &roots, &fresh).await.is_err());
}

#[test]
fn research_input_rejects_nested_duplicates_and_oversize_before_runtime_use() {
	assert!(parse_research_json(br#"{"outer":{"same":1,"same":2}}"#).is_err());
	assert_eq!(
		parse_research_json(br#"{"outer":{"same":1}}"#).unwrap(),
		json!({"outer":{"same":1}})
	);
	assert!(parse_research_json(&vec![b' '; MAX_SESSION_REQUEST_BYTES + 1]).is_err());
}

#[tokio::test]
async fn durable_admission_failure_never_claims_dispatch_or_restarts_incomplete_session() {
	let temp = tempfile::tempdir().unwrap();
	let (_, good) = candidates(temp.path());
	let params = fixture(temp.path(), vec![good]).await;
	let roots = [temp.path().to_path_buf()];
	let source = weight_circuit::inspect_with_roots(&params.circuit, &roots)
		.await
		.unwrap();
	let proposals = capture_proposals(&params, &roots).await.unwrap();
	let request = policy_request(&params, 0, &proposals[0]).unwrap();
	let admitted = weight_policy::session_candidate_budget(&request).unwrap();
	let counters = Counters {
		attempts_reserved: 1,
		cumulative_changed_words_reserved: admitted["changed_words"].as_u64().unwrap() as usize,
		world_evaluation_slots_reserved: params.worlds.len(),
		native_guard_calls_started: 0,
	};
	let state = temp.path().join("state");
	let request_bytes = serde_json::to_vec(&params).unwrap();
	let circuit = serde_json::to_vec(&weight_circuit::receipt(&params.circuit, &source)).unwrap();
	let journal::Claim::New(owner) = journal::claim(
		&state,
		&params.session_key,
		&request_bytes,
		&source.source_bytes,
		&circuit,
		&proposals,
	)
	.await
	.unwrap() else {
		panic!("fresh private owner required");
	};
	let deadline = Instant::now() + Duration::from_secs(30);
	persist_admitted(&owner, 0, &admitted, &counters, deadline)
		.await
		.unwrap();
	let member = state
		.join("weight-research-sessions-v1")
		.join(owner.session_id().unwrap())
		.join("attempt_00_admitted.json");
	let original_record = tokio::fs::read(&member).await.unwrap();
	let value: Value = serde_json::from_slice(&original_record).unwrap();
	assert_eq!(value["native_guard_dispatch_entered"], false);
	assert_eq!(value["counters"]["attempts_reserved"], 1);
	assert_eq!(value["counters"]["native_guard_calls_started"], 0);
	// The real create_new journal refuses this duplicate immutable member.
	assert!(persist_admitted(&owner, 0, &admitted, &counters, deadline)
		.await
		.is_err());
	assert_eq!(counters.native_guard_calls_started, 0);
	assert_eq!(tokio::fs::read(&member).await.unwrap(), original_record);
	assert_eq!(
		tokio::fs::read(&params.circuit.path).await.unwrap(),
		source.source_bytes
	);
	assert!(!state.join("weight-artifacts-v1").exists());
	drop(owner);
	let refused = run_with_roots(params, &roots, &state).await.unwrap();
	assert_eq!(
		refused["stop_reason"],
		json!(StopReason::InterruptedSessionRequiresReconciliation)
	);
	assert_eq!(refused["this_call_native_guard_calls"], 0);
	assert!(!state.join("weight-artifacts-v1").exists());
}

#[tokio::test]
async fn old_session_refuses_new_cost_objectives_before_private_state_creation() {
	let temp = tempfile::tempdir().unwrap();
	let (_, good) = candidates(temp.path());
	let mut params = fixture(temp.path(), vec![good]).await;
	for legacy in [
		weight_semantic::core::policy::PROFILE,
		weight_semantic::core::policy::NORMALIZED_PROFILE,
	] {
		params.policy_profile = legacy.into();
		assert!(validate(&params).is_ok());
	}
	let source = tokio::fs::read(&params.circuit.path).await.unwrap();
	let state = temp.path().join("state-never-created");
	for profile in [
		"hepta.joint-renewal.cost-only-q32-normalized-policy-delta-guard.v1",
		"hepta.joint-renewal.fit53-fixed-reference-cost-only-q32-policy-delta-guard.v1",
	] {
		params.policy_profile = profile.into();
		let error = run_with_roots(params.clone(), &[temp.path().to_path_buf()], &state)
			.await
			.unwrap_err();
		assert!(format!("{error:#}").contains("linear policy profiles"));
		assert!(!state.exists());
		assert_eq!(tokio::fs::read(&params.circuit.path).await.unwrap(), source);
	}
}
