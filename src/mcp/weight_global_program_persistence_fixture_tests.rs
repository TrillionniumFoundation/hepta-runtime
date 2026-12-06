// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Ordinary persisted-stage fixtures. No native model authority or owner call.
//! Every transition uses normal APIs and normal Rust handle destruction.
//! These controls are not evidence of a process crash or power-loss recovery.

use super::super::{
	records::{Entry, Mode},
	store::{Bundles, Store},
};
use super::*;
use crate::mcp::weight_global_program::{MemberInput, ProgramInput};
use crate::mcp::weight_global_program_capture::SourceInput;
use crate::mcp::weight_policy::{PublicSchedule, ReferenceInput};
use serde_json::json;
use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};

fn fixture() -> (Params, Admission, Vec<u8>, [Vec<u8>; 3]) {
	let original = b"anonymous storage fixture; not a native checkpoint".to_vec();
	let checkpoint = r#"{"fixture":"not a native checkpoint"}"#.to_owned();
	let reference = r#"{"fixture":"not an admitted reference law"}"#.to_owned();
	let public = r#"{"fixture":"not a native public schedule"}"#.to_owned();
	let documents = [
		br#"{"fixture":"certificate bytes only; no mathematical authority"}"#.to_vec(),
		br#"{"fixture":"network bytes only; no model evaluation"}"#.to_vec(),
		br#"{"fixture":"table bytes only; no policy decision"}"#.to_vec(),
	];
	let member = |i: usize| MemberInput {
		path: format!("/anonymous/member-{i}.json"),
		expected_sha256: sha(&documents[i]),
		expected_bytes: documents[i].len(),
	};
	let params = Params {
		profile: PROFILE.into(),
		expected_implementation_sha256: implementation_sha256(),
		source: SourceInput {
			path: "/anonymous/storage-fixture.safetensors".into(),
			expected_sha256: sha(&original),
			expected_checkpoint_sha256: sha(checkpoint.as_bytes()),
			checkpoint_json: checkpoint,
		},
		environment_reference: ReferenceInput {
			expected_packet_sha256: sha(reference.as_bytes()),
			packet_json: reference,
		},
		world: PublicSchedule {
			expected_public_sha256: sha(public.as_bytes()),
			public_json: public,
		},
		expected_state_count: 2,
		program: ProgramInput {
			certificate: member(0),
			network: member(1),
			table: member(2),
			expected_source_binding_sha256: sha(b"non-authoritative storage fixture binding"),
			historical_graph_sha256: sha(b"no graph was captured by this fixture"),
		},
		dry_sessions: vec![],
	};
	// This child is compiled only under cfg(test). It does not authenticate a
	// source FD or enter the native owner. All opaque byte pins nevertheless
	// agree between the anonymous admission, request, and stored manifests.
	let admission = Admission::from_identity(Identity {
		schema: "hepta.global-q32.owner-admission.v1",
		profile: PROFILE,
		implementation_sha256: implementation_sha256(),
		complete_container_sha256: params.source.expected_sha256.clone(),
		complete_checkpoint_sha256: params.source.expected_checkpoint_sha256.clone(),
		fixed_reference_sha256: params.environment_reference.expected_packet_sha256.clone(),
		complete_public_sha256: params.world.expected_public_sha256.clone(),
		full_coverage_contract: COVERAGE,
	})
	.unwrap();
	(params, admission, original, documents)
}

fn journal_bytes(state: &Path, entry: &Entry) -> BTreeMap<String, Vec<u8>> {
	let root = state.join("weight-guard-journal-v1").join(&entry.id);
	let mut result = BTreeMap::new();
	for item in std::fs::read_dir(root).unwrap() {
		let item = item.unwrap();
		let name = item.file_name().into_string().unwrap();
		assert!(matches!(
			name.as_str(),
			"intent.json" | "candidate.json" | "first_failure.json" | "completion.json"
		));
		assert!(item.file_type().unwrap().is_file());
		assert!(result
			.insert(name, std::fs::read(item.path()).unwrap())
			.is_none());
	}
	result
}

fn snapshot(
	state: &Path,
	entry: &Entry,
	store: &Store,
	bundles: &Bundles,
	deadline: Instant,
) -> Value {
	json!({
		"journal": journal_bytes(state, entry),
		"baseline": store.read(&bundles.baseline, deadline).unwrap(),
		"candidate": store.read(&bundles.candidate, deadline).unwrap(),
		"inverse": store.read(&bundles.inverse, deadline).unwrap()
	})
}

async fn ordinary_persisted_stage(inverse_present: bool) {
	let temp = tempfile::tempdir().unwrap();
	let state = temp.path().canonicalize().unwrap();
	let roots = vec![state.clone()];
	let deadline = Instant::now() + Duration::from_secs(15);
	let (params, admission, original, documents) = fixture();
	let bundles = Bundles::new(
		&params,
		&original,
		[&documents[0], &documents[1], &documents[2]],
	)
	.unwrap();
	let first = Entry::open(&params, &roots, &state, &admission)
		.await
		.unwrap();
	assert_eq!(first.mode, Mode::Evaluation);
	let first_id = first.id.clone();
	let first_intent = first.intent_hash.clone();
	let store = Store::open(&state, deadline).await.unwrap();
	store.reserve(&bundles, deadline).unwrap();
	store.publish(&bundles.baseline, deadline).unwrap();
	store.publish(&bundles.candidate, deadline).unwrap();
	if inverse_present {
		first.candidate(&bundles.candidate.receipt()).unwrap();
		store.publish(&bundles.inverse, deadline).unwrap();
	}
	let initial_records = journal_bytes(&state, &first);
	assert!(initial_records.contains_key("intent.json"));
	assert_eq!(
		initial_records.contains_key("candidate.json"),
		inverse_present
	);
	assert!(!initial_records.contains_key("first_failure.json"));
	assert!(!initial_records.contains_key("completion.json"));
	assert_eq!(
		store.read(&bundles.inverse, deadline).unwrap().is_some(),
		inverse_present
	);
	let before = snapshot(&state, &first, &store, &bundles, deadline);

	// Normal destruction releases both handles; no signal, abort, failpoint,
	// subprocess, task cancellation, or interrupted write is involved.
	drop(store);
	drop(first);

	let recovered = Entry::open(&params, &roots, &state, &admission)
		.await
		.unwrap();
	let store = Store::open(&state, deadline).await.unwrap();
	assert_eq!(recovered.id, first_id);
	assert_eq!(recovered.intent_hash, first_intent);
	assert_eq!(recovered.mode, Mode::InterruptedRecovery);
	assert!(!recovered.completed());
	assert_eq!(journal_bytes(&state, &recovered), initial_records);
	assert_eq!(
		snapshot(&state, &recovered, &store, &bundles, deadline),
		before
	);
	let candidate_before = store.read(&bundles.candidate, deadline).unwrap().unwrap();
	let inverse_before = store.read(&bundles.inverse, deadline).unwrap();
	store.reserve(&bundles, deadline).unwrap();
	store.publish(&bundles.baseline, deadline).unwrap();
	store.publish(&bundles.candidate, deadline).unwrap();
	recovered.candidate(&bundles.candidate.receipt()).unwrap();
	store.publish(&bundles.inverse, deadline).unwrap();
	let candidate_after = store.read(&bundles.candidate, deadline).unwrap().unwrap();
	let baseline_after = store.read(&bundles.baseline, deadline).unwrap().unwrap();
	let inverse_after = store.read(&bundles.inverse, deadline).unwrap().unwrap();
	assert_eq!(candidate_after, candidate_before);
	assert_eq!(baseline_after, inverse_after);
	assert_eq!(inverse_after.get("model.safetensors"), Some(&original));
	assert_eq!(
		bundles.baseline.content_sha256,
		bundles.inverse.content_sha256
	);
	if let Some(prior_inverse) = inverse_before {
		assert_eq!(prior_inverse, inverse_after);
	}
	let report = json!({
		"scope": "ordinary persisted-stage storage fixture",
		"accepted": false,
		"mode": "interrupted_recovery",
		"native_model_authority": false,
		"owner_called": false,
		"candidate_already_present": true,
		"inverse_already_present": inverse_present,
		"whole_original_artifact_bytes_restored": true,
		"actual_process_crash_test": false
	});
	let first_failure = recovered.first_failure(&report).unwrap();
	let mut semantic = report;
	semantic["first_failure_sha256"] = json!(first_failure);
	assert_eq!(semantic["accepted"], false);
	let completion = recovered.complete(&semantic).unwrap();
	let completed_records = journal_bytes(&state, &recovered);
	assert_eq!(completed_records.len(), 4);
	assert_eq!(
		completed_records.get("intent.json"),
		initial_records.get("intent.json")
	);
	let complete_record: Value =
		serde_json::from_slice(completed_records.get("completion.json").unwrap()).unwrap();
	assert_eq!(complete_record["mode"], "interrupted_recovery");
	assert_eq!(complete_record["semantic_result"], semantic);
	let completed = snapshot(&state, &recovered, &store, &bundles, deadline);
	drop(store);
	drop(recovered);

	let replay = Entry::open(&params, &roots, &state, &admission)
		.await
		.unwrap();
	let store = Store::open(&state, deadline).await.unwrap();
	assert!(replay.completed());
	assert_eq!(replay.mode, Mode::InterruptedRecovery);
	replay.candidate(&bundles.candidate.receipt()).unwrap();
	assert_eq!(replay.complete(&semantic).unwrap(), completion);
	assert_eq!(journal_bytes(&state, &replay), completed_records);
	assert_eq!(
		snapshot(&state, &replay, &store, &bundles, deadline),
		completed
	);
	let stored_entries = std::fs::read_dir(state.join("weight-global-q32-programs-v1"))
		.unwrap()
		.count();
	assert_eq!(stored_entries, 3);
	let receipt = json!({
		"schema": "hepta.ordinary-persisted-stage-fixture.v1",
		"stage": if inverse_present { "inverse_present_without_completion" }
				 else { "candidate_present_without_candidate_record" },
		"native_model_authority": false,
		"new_model_encodes": 0,
		"new_owner_calls": 0,
		"process_crash_injection": false,
		"normal_handle_drop_and_reopen": true,
		"before": before,
		"completed": completed,
		"completed_replay_byte_identical": true,
		"stored_bundle_count": stored_entries
	});
	let raw = serde_json::to_string(&receipt).unwrap();
	assert!(raw.len() <= 128 * 1024);
	println!("PERSISTED_STAGE_FIXTURE {raw}");
}

#[tokio::test]
async fn persisted_candidate_without_candidate_record_reopens_normally() {
	ordinary_persisted_stage(false).await;
}

#[tokio::test]
async fn persisted_inverse_without_completion_reopens_normally() {
	ordinary_persisted_stage(true).await;
}
