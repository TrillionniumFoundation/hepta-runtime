// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Journal-only anonymous controls. They do not mint real model authority.

use super::*;
use crate::mcp::weight_global_program::{DrySession, MemberInput, ProgramInput, PROFILE};
use crate::mcp::weight_global_program_capture::SourceInput;
use crate::mcp::weight_policy::{PublicSchedule, ReferenceInput};

fn params() -> Params {
	let member = MemberInput {
		path: "/anonymous/program.json".into(),
		expected_sha256: "7".repeat(64),
		expected_bytes: 2,
	};
	Params {
		profile: PROFILE.into(),
		expected_implementation_sha256: implementation_sha256(),
		source: SourceInput {
			path: "/anonymous/model.safetensors".into(),
			expected_sha256: "2".repeat(64),
			checkpoint_json: "{}".into(),
			expected_checkpoint_sha256: "3".repeat(64),
		},
		environment_reference: ReferenceInput {
			packet_json: "{}".into(),
			expected_packet_sha256: "4".repeat(64),
		},
		world: PublicSchedule {
			public_json: "{}".into(),
			expected_public_sha256: "5".repeat(64),
		},
		expected_state_count: 2,
		program: ProgramInput {
			certificate: member.clone(),
			network: member.clone(),
			table: member,
			expected_source_binding_sha256: "6".repeat(64),
			historical_graph_sha256: "8".repeat(64),
		},
		dry_sessions: vec![],
	}
}

#[tokio::test]
async fn changed_request_cannot_reopen_the_same_scientific_admission() {
	let temp = tempfile::tempdir().unwrap();
	let state = temp.path().canonicalize().unwrap();
	let roots = vec![state.clone()];
	let admission = super::super::admission::anonymous_journal_fixture();
	let original = params();
	let first = Entry::open(&original, &roots, &state, &admission)
		.await
		.unwrap();
	assert_eq!(first.mode, Mode::Evaluation);
	let id = first.id.clone();
	let intent = first.intent_hash.clone();
	drop(first);
	for which in 0..5 {
		let mut changed = original.clone();
		match which {
			0 => changed.program.network.expected_sha256 = "9".repeat(64),
			1 => changed.program.certificate.path = "/anonymous/another-program.json".into(),
			2 => changed.expected_state_count = 3,
			3 => {
				changed.dry_sessions = vec![DrySession {
					state_index: 0,
					cost_q32: 0,
					occurrences: vec![],
				}]
			}
			_ => changed.source.path = "/anonymous/byte-identical-source-alias.safetensors".into(),
		}
		assert!(Entry::open(&changed, &roots, &state, &admission)
			.await
			.is_err());
	}
	let replay = Entry::open(&original, &roots, &state, &admission)
		.await
		.unwrap();
	assert_eq!(replay.id, id);
	assert_eq!(replay.intent_hash, intent);
	assert_eq!(replay.mode, Mode::InterruptedRecovery);
	assert!(!replay.completed());
}

#[tokio::test]
async fn full_first_failure_and_complete_semantics_survive_identical_reentry() {
	let temp = tempfile::tempdir().unwrap();
	let state = temp.path().canonicalize().unwrap();
	let roots = vec![state.clone()];
	let admission = super::super::admission::anonymous_journal_fixture();
	let original = params();
	let first = Entry::open(&original, &roots, &state, &admission)
		.await
		.unwrap();
	let report = json!({"accepted":false,"phase":"qualification_and_inverse",
        "complete_semantic_before_first_failure_binding":{"quality_error":"state 0 action 1 recurrence",
        "baseline_encode_attempts":2,"baseline_encode_completions":2,"restored_original_bytes":true}});
	let retained = first.first_failure(&report).unwrap();
	assert_eq!(
		retained,
		first
			.first_failure(&json!({"different":"later observation"}))
			.unwrap()
	);
	let raw = journal::read_optional(&first.dir, "first_failure.json", MAX_SMALL)
		.unwrap()
		.unwrap();
	let parsed = authenticate_failure(
		&raw,
		&first.id,
		&first.admission_sha256,
		&first.request_sha256,
		&first.intent_hash,
	)
	.unwrap();
	assert_eq!(parsed.report, report);
	let semantic = json!({"accepted":false,"first_failure_sha256":retained,
        "quality_error":"state 0 action 1 recurrence"});
	let complete = first.complete(&semantic).unwrap();
	drop(first);
	let replay = Entry::open(&original, &roots, &state, &admission)
		.await
		.unwrap();
	assert!(replay.completed());
	assert_eq!(replay.complete(&semantic).unwrap(), complete);
	let mut wrong = semantic.clone();
	wrong["quality_error"] = json!("new result");
	assert!(replay.complete(&wrong).is_err());
}

#[tokio::test]
async fn failed_revalidation_cannot_poison_an_existing_successful_completion() {
	let temp = tempfile::tempdir().unwrap();
	let state = temp.path().canonicalize().unwrap();
	let roots = vec![state.clone()];
	let admission = super::super::admission::anonymous_journal_fixture();
	let original = params();
	let first = Entry::open(&original, &roots, &state, &admission)
		.await
		.unwrap();
	let semantic = json!({"accepted":true,"first_failure_sha256":null});
	let completion_sha = first.complete(&semantic).unwrap();
	let intent_bytes = journal::read_optional(&first.dir, "intent.json", MAX_SMALL)
		.unwrap()
		.unwrap();
	let completion_bytes = journal::read_optional(&first.dir, "completion.json", MAX_RECORD)
		.unwrap()
		.unwrap();
	drop(first);
	let replay = Entry::open(&original, &roots, &state, &admission)
		.await
		.unwrap();
	assert!(replay.completed());
	let invocation_failure = json!({"accepted":false,"phase":"native_capture_construction_and_proof",
		"error":"shared proof deadline exhausted","native_encode_attempts_this_invocation":2,
		"native_encode_completions_this_invocation":2,
		"construction_progress":{"construction_started":true,"arithmetic_work":17}});
	let error = replay.first_failure(&invocation_failure).unwrap_err();
	assert!(error
		.to_string()
		.contains("completed global request cannot create a new first failure"));
	assert_eq!(
		invocation_failure["error"],
		"shared proof deadline exhausted"
	);
	assert_eq!(
		invocation_failure["construction_progress"]["arithmetic_work"],
		17
	);
	assert!(
		journal::read_optional(&replay.dir, "first_failure.json", MAX_SMALL)
			.unwrap()
			.is_none()
	);
	assert_eq!(
		journal::read_optional(&replay.dir, "intent.json", MAX_SMALL)
			.unwrap()
			.unwrap(),
		intent_bytes
	);
	assert_eq!(
		journal::read_optional(&replay.dir, "completion.json", MAX_RECORD)
			.unwrap()
			.unwrap(),
		completion_bytes
	);
	assert!(replay.complete(&invocation_failure).is_err());
	drop(replay);
	let recovered = Entry::open(&original, &roots, &state, &admission)
		.await
		.unwrap();
	assert!(recovered.first_failure_sha256.is_none());
	assert_eq!(recovered.complete(&semantic).unwrap(), completion_sha);
	assert_eq!(
		journal::read_optional(&recovered.dir, "completion.json", MAX_RECORD)
			.unwrap()
			.unwrap(),
		completion_bytes
	);
}

#[tokio::test]
async fn oversized_first_failure_cannot_claim_a_durable_result() {
	let temp = tempfile::tempdir().unwrap();
	let state = temp.path().canonicalize().unwrap();
	let roots = vec![state.clone()];
	let admission = super::super::admission::anonymous_journal_fixture();
	let first = Entry::open(&params(), &roots, &state, &admission)
		.await
		.unwrap();
	assert!(first
		.first_failure(&json!({"complete_report":"x".repeat(MAX_SMALL)}))
		.is_err());
	assert!(
		journal::read_optional(&first.dir, "first_failure.json", MAX_SMALL)
			.unwrap()
			.is_none()
	);
	assert!(first
		.complete(&json!({"accepted":false,"first_failure_sha256":"9".repeat(64)}))
		.is_err());
	assert!(
		journal::read_optional(&first.dir, "completion.json", MAX_RECORD)
			.unwrap()
			.is_none()
	);
}

#[tokio::test]
async fn changed_first_failure_body_is_refused() {
	use std::io::Write;
	let temp = tempfile::tempdir().unwrap();
	let state = temp.path().canonicalize().unwrap();
	let roots = vec![state.clone()];
	let admission = super::super::admission::anonymous_journal_fixture();
	let original = params();
	let first = Entry::open(&original, &roots, &state, &admission)
		.await
		.unwrap();
	first
		.first_failure(&json!({"accepted":false,"error":"original"}))
		.unwrap();
	let raw = journal::read_optional(&first.dir, "first_failure.json", MAX_SMALL)
		.unwrap()
		.unwrap();
	let mut damaged: Value = serde_json::from_slice(&raw).unwrap();
	damaged["report"]["error"] = json!("changed without matching original body digest");
	let mut file = journal::open_at(
		&first.dir,
		"first_failure.json",
		libc::O_WRONLY | libc::O_TRUNC,
		0,
	)
	.unwrap();
	file.write_all(&serde_json::to_vec(&damaged).unwrap())
		.unwrap();
	file.sync_all().unwrap();
	drop(file);
	drop(first);
	assert!(Entry::open(&original, &roots, &state, &admission)
		.await
		.is_err());
}
