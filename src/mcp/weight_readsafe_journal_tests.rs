// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Real retained-byte inverses after controlled publication and crash boundaries.
//!
//! No neural result is mocked as passing. These controls stop before neural
//! work or supply invalid proof bytes and require rejection plus exact recovery.

use super::*;

struct Fixture {
	_temp: tempfile::TempDir,
	root: PathBuf,
	state: PathBuf,
	params: GuardParams,
	original: Vec<u8>,
	candidate: Vec<u8>,
}

async fn fixture() -> Fixture {
	let temp = tempfile::tempdir().unwrap();
	let root = temp.path().to_owned();
	let state = root.join("state");
	let mut builder = tokio::fs::DirBuilder::new();
	builder.mode(0o700);
	builder.create(&state).await.unwrap();
	let original_value = json!({"schema":"literal", "protected":-0.0,
		"network":{"w1":vec![vec![0.0;85];48],"b1":vec![0.0;48],"w2":vec![vec![0.0;48];4],"b2":vec![0.0;4]}});
	let original = serde_json::to_string_pretty(&original_value)
		.unwrap()
		.replace("0.0", "0e0")
		.into_bytes();
	let mut changed = original_value;
	changed["network"]["w2"][1][8] = json!(0.25);
	let candidate = serde_json::to_vec(&changed).unwrap();
	let old = root.join("original.json");
	let new = root.join("candidate.json");
	let invalid = root.join("invalid-proof.json");
	tokio::fs::write(&old, &original).await.unwrap();
	tokio::fs::write(&new, &candidate).await.unwrap();
	tokio::fs::write(&invalid, b"{}").await.unwrap();
	let pin = FilePin {
		path: invalid.to_string_lossy().into_owned(),
		sha256: weight_json_f64::digest(b"{}"),
	};
	let params = GuardParams {
		profile: weight_readsafe_guard::PROFILE.into(),
		expected_pipeline_source_sha256: weight_readsafe_guard::source_binding_sha256().unwrap(),
		patch: weight_artifact::json_f64::PatchParams {
			original_path: old.to_string_lossy().into_owned(),
			candidate_path: new.to_string_lossy().into_owned(),
			expected_original_sha256: weight_json_f64::digest(&original),
			expected_candidate_sha256: weight_json_f64::digest(&candidate),
		},
		public: pin.clone(),
		traces: pin.clone(),
		read_certificate: pin.clone(),
		ndu_graph_requests: [pin.clone(), pin],
	};
	Fixture {
		_temp: temp,
		root,
		state,
		params,
		original,
		candidate,
	}
}

struct FailureScope;
impl FailureScope {
	fn at(phase: &'static str) -> Self {
		TEST_FAILURE.with(|slot| {
			assert!(slot.replace(Some(phase)).is_none());
		});
		Self
	}
}
impl Drop for FailureScope {
	fn drop(&mut self) {
		TEST_FAILURE.with(|slot| slot.set(None));
	}
}

async fn run(fixture: &Fixture) -> Value {
	evaluate(
		fixture.params.clone(),
		std::slice::from_ref(&fixture.root),
		&fixture.state,
	)
	.await
	.unwrap()
}

async fn restored_bytes(result: &Value) -> Vec<u8> {
	let restored = &result["failure"]["restoration"];
	assert_eq!(restored["exact_original_byte_inverse_verified"], true);
	tokio::fs::read(restored["restoration"]["artifact_path"].as_str().unwrap())
		.await
		.unwrap()
}

#[tokio::test]
async fn a_failed_guard_restores_complete_original_bytes_and_retains_its_first_failure() {
	let fixture = fixture().await;
	let result = {
		let _scope = FailureScope::at("after_publish");
		run(&fixture).await
	};
	assert_eq!(result["accepted_in_supplied_frozen_graph_scope"], false);
	assert_eq!(result["this_failure_durably_retained"], true);
	assert_eq!(result["current_durable_completion"], false);
	assert_eq!(restored_bytes(&result).await, fixture.original);
	let journal = fixture
		.state
		.join(linux::ROOT_NAME)
		.join(result["journal_id"].as_str().unwrap());
	let first = tokio::fs::read(journal.join("first_failure.json"))
		.await
		.unwrap();
	let again = run(&fixture).await;
	assert_eq!(again["mode"], "interrupted_recovery");
	assert_eq!(again["admitted"], false);
	assert_eq!(restored_bytes(&again).await, fixture.original);
	assert_eq!(
		tokio::fs::read(journal.join("first_failure.json"))
			.await
			.unwrap(),
		first
	);
	assert!(!tokio::fs::try_exists(journal.join("completion.json"))
		.await
		.unwrap());
	assert_eq!(
		tokio::fs::read(&fixture.params.patch.original_path)
			.await
			.unwrap(),
		fixture.original
	);
}

#[tokio::test]
async fn durable_plan_precedes_publication_and_never_claims_an_unwritten_inverse() {
	let fixture = fixture().await;
	let result = {
		let _scope = FailureScope::at("after_plan");
		run(&fixture).await
	};
	assert_eq!(
		result["failure"]["restoration"]["published_candidate_present"],
		false
	);
	assert_eq!(
		result["failure"]["restoration"]["exact_original_byte_inverse_verified"],
		false
	);
	assert_eq!(result["this_failure_durably_retained"], true);
	let path = fixture
		.state
		.join(linux::ROOT_NAME)
		.join(result["journal_id"].as_str().unwrap())
		.join("candidate.json");
	let value: Value = serde_json::from_slice(&tokio::fs::read(path).await.unwrap()).unwrap();
	assert_eq!(value["published_before_this_record"], false);
	assert!(
		!tokio::fs::try_exists(fixture.state.join("weight-json-f64-artifacts-v1"))
			.await
			.unwrap()
	);
}

#[tokio::test]
async fn interruption_before_plan_has_no_candidate_effect_and_cannot_recover_into_acceptance() {
	let fixture = fixture().await;
	let result = {
		let _scope = FailureScope::at("after_intent");
		run(&fixture).await
	};
	assert_eq!(
		result["failure"]["restoration"]["candidate_publication_attempted"],
		false
	);
	let result = {
		let _scope = FailureScope::at("after_plan");
		run(&fixture).await
	};
	assert_eq!(result["mode"], "interrupted_recovery");
	assert_eq!(result["accepted_in_supplied_frozen_graph_scope"], false);
}

async fn prepare_interrupted(fixture: &Fixture) -> Value {
	let (state, _) = linux::absolute_directory(&fixture.state, true).unwrap();
	let (root, _) = linux::absolute_directory(&fixture.root, false).unwrap();
	let intent = canonical(&fixture.params, std::slice::from_ref(&root), &state).unwrap();
	let hash = linux::digest(&intent);
	let id = format!("wgj1_{hash}");
	let artifact = weight_artifact::json_f64::planned_id(
		&fixture.params.patch,
		&fixture.original,
		&fixture.candidate,
	)
	.unwrap();
	let journal = Journal::open(&state).await.unwrap();
	let (dir, new) = journal.entry(&id, &intent).unwrap();
	assert!(new);
	write_record(
		&journal,
		&dir,
		&state,
		&id,
		"candidate.json",
		&candidate_record(&id, &hash, &artifact, &fixture.params),
		MAX_SMALL_BYTES,
	)
	.unwrap();
	weight_artifact::json_f64::apply_with_roots(
		fixture.params.patch.clone(),
		std::slice::from_ref(&root),
		&state,
	)
	.await
	.unwrap()
}

#[tokio::test]
async fn original_input_changes_after_interruption_do_not_prevent_retained_byte_restore() {
	let fixture = fixture().await;
	prepare_interrupted(&fixture).await;
	tokio::fs::write(
		&fixture.params.patch.original_path,
		b"external source changed",
	)
	.await
	.unwrap();
	let result = run(&fixture).await;
	assert_eq!(result["mode"], "interrupted_recovery");
	assert_eq!(restored_bytes(&result).await, fixture.original);
	assert_eq!(
		tokio::fs::read(&fixture.params.patch.original_path)
			.await
			.unwrap(),
		b"external source changed"
	);
}

#[tokio::test]
async fn corrupt_inverse_is_reported_unverified_and_never_accepted() {
	let fixture = fixture().await;
	let published = prepare_interrupted(&fixture).await;
	tokio::fs::write(published["retained_inverse_path"].as_str().unwrap(), b"{}")
		.await
		.unwrap();
	let result = run(&fixture).await;
	assert_eq!(result["accepted_in_supplied_frozen_graph_scope"], false);
	assert_eq!(
		result["failure"]["restoration"]["exact_original_byte_inverse_verified"],
		false
	);
	assert!(result["failure"]["restoration"]["bounded_recovery_error"]
		.as_str()
		.is_some());
	assert_eq!(result["this_failure_durably_retained"], true);
}

#[tokio::test]
async fn wrong_compiled_source_binding_refuses_before_creating_any_journal() {
	let mut fixture = fixture().await;
	fixture.params.expected_pipeline_source_sha256 = "0".repeat(64);
	assert!(evaluate(
		fixture.params.clone(),
		std::slice::from_ref(&fixture.root),
		&fixture.state
	)
	.await
	.is_err());
	assert!(!tokio::fs::try_exists(fixture.state.join(linux::ROOT_NAME))
		.await
		.unwrap());
}

#[test]
fn reused_inverse_flag_is_observation_only_but_every_identity_and_result_remains_bound() {
	let original = json!({"exact_original_byte_inverse_verified":true,"restoration":{"artifact_id":"literal","sha256":"pin","reused":false}});
	let mut replay = original.clone();
	replay["restoration"]["reused"] = json!(true);
	assert_eq!(stable_inverse(&original), stable_inverse(&replay));
	replay["restoration"]["sha256"] = json!("different");
	assert_ne!(stable_inverse(&original), stable_inverse(&replay));
}
