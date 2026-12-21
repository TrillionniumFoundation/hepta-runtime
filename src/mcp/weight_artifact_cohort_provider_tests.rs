// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Original filesystem-owner controls with a synthetic effect probe.
//! No native worker, process, proof or slot lease is supplied by this fixture.
use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

struct Probe {
	binding: &'static str,
	body: u8,
	calls: Arc<AtomicUsize>,
}

impl Probe {
	fn new() -> Self {
		Self {
			binding: "synthetic-original",
			body: 1,
			calls: Arc::new(AtomicUsize::new(0)),
		}
	}
}

impl super::super::hia::Transform for Probe {
	fn binding_value(&self) -> Result<Value> {
		Ok(json!({"synthetic_effect_probe":self.binding}))
	}
	fn requires_intent(&self) -> bool {
		true
	}
	fn transform<'a>(
		&'a self,
		input: &'a mut tokio::fs::File,
		output: Option<&'a mut tokio::fs::File>,
		changes: &'a [ByteChange],
		source_size_bytes: u64,
		intent: Option<&'a TransformIntent>,
	) -> super::super::hia::TransformFuture<'a> {
		Box::pin(async move {
			let intent = intent.context("probe executed before original intent")?;
			if output.is_none() {
				bail!("effectful probe cannot be preflight");
			}
			for phase in [
				TransformRecord::AcquireRequest,
				TransformRecord::InvokeRequest,
			] {
				intent
					.record(
						phase,
						&json!({
							"synthetic_probe_only":true,"key":intent.key(phase),"body":self.body,
						}),
					)
					.await?;
			}
			self.calls.fetch_add(1, Ordering::SeqCst);
			let result = transform_changes(input, output, changes, source_size_bytes).await?;
			intent.record(TransformRecord::ReleaseRequest, &json!({
				"synthetic_probe_only":true,"key":intent.key(TransformRecord::ReleaseRequest),"body":self.body,
			})).await?;
			Ok(result)
		})
	}
}

fn model_bytes() -> Vec<u8> {
	let mut header = serde_json::to_vec(&json!({
		"weight":{"dtype":"F32","shape":[2],"data_offsets":[0,8]}
	}))
	.unwrap();
	while !header.len().is_multiple_of(8) {
		header.push(b' ');
	}
	let mut bytes = (header.len() as u64).to_le_bytes().to_vec();
	bytes.extend(header);
	bytes.extend(1_f32.to_le_bytes());
	bytes.extend(2_f32.to_le_bytes());
	bytes
}

async fn fixture() -> (tempfile::TempDir, PatchParams) {
	let temp = tempfile::tempdir().unwrap();
	let bytes = model_bytes();
	let path = temp.path().join("source.safetensors");
	tokio::fs::write(&path, &bytes).await.unwrap();
	let params = PatchParams {
		request_id: "a".repeat(64),
		path: path.to_string_lossy().into_owned(),
		expected_sha256: digest(&bytes),
		identity: Identity {
			code_sha256: "1".repeat(64),
			tensor_map_sha256: "2".repeat(64),
			data_manifest_sha256: "3".repeat(64),
			objective_sha256: "4".repeat(64),
			dependency_manifest_sha256: "5".repeat(64),
		},
		members: vec![Member {
			tensor_name: "weight".into(),
			maximum_update_l2_norm: 1.5,
			edits: vec![
				ExactElementEdit {
					index: 0,
					expected_hex: hex(&1_f32.to_le_bytes()),
					replacement_hex: hex(&2_f32.to_le_bytes()),
				},
				ExactElementEdit {
					index: 1,
					expected_hex: hex(&2_f32.to_le_bytes()),
					replacement_hex: hex(&3_f32.to_le_bytes()),
				},
			],
		}],
		maximum_update_l2_norm: 1.5,
		training: TrainingContract::InferenceOnly,
	};
	(temp, params)
}

async fn run(
	temp: &tempfile::TempDir,
	params: PatchParams,
	probe: &Probe,
	boundary: Boundary,
) -> Result<Value> {
	apply_with_roots_backend(
		params,
		&[temp.path().to_owned()],
		&temp.path().join("state"),
		None,
		None,
		boundary,
		Some(probe),
	)
	.await
}

async fn published(temp: &tempfile::TempDir) -> usize {
	let root = temp.path().join("state/weight-artifacts-v1");
	let Ok(mut entries) = tokio::fs::read_dir(root).await else {
		return 0;
	};
	let mut count = 0;
	while let Some(entry) = entries.next_entry().await.unwrap() {
		if valid_id(&entry.file_name().to_string_lossy()) {
			count += 1;
		}
	}
	count
}

fn journal(temp: &tempfile::TempDir, key: &str) -> PathBuf {
	temp.path().join("state/weight-cohort-journal-v1").join(key)
}

#[tokio::test]
async fn pure_preflight_precedes_intent_and_only_staged_transform_has_effects() {
	let (temp, params) = fixture().await;
	let probe = Probe::new();
	let result = run(&temp, params.clone(), &probe, Boundary::None)
		.await
		.unwrap();
	assert_eq!(probe.calls.load(Ordering::SeqCst), 1);
	assert_eq!(result["all_members_verified"], true);
	assert_eq!(result["production_eligible"], false);
	assert_eq!(tokio::fs::read(&params.path).await.unwrap(), model_bytes());
	let bytes = tokio::fs::read(result["artifact_path"].as_str().unwrap())
		.await
		.unwrap();
	assert_eq!(digest(&bytes), result["sha256"].as_str().unwrap());
	assert_ne!(digest(&bytes), params.expected_sha256);
	let again = run(&temp, params, &probe, Boundary::None).await.unwrap();
	assert_eq!(again["reused"], true);
	assert_eq!(probe.calls.load(Ordering::SeqCst), 1);
	assert_eq!(published(&temp).await, 1);
}

#[tokio::test]
async fn wrong_base_expected_bytes_and_norm_fail_before_remote_intent_or_effect() {
	for case in 0..3 {
		let (temp, mut params) = fixture().await;
		match case {
			0 => params.expected_sha256 = "b".repeat(64),
			1 => params.members[0].edits[0].expected_hex = hex(&1.25_f32.to_le_bytes()),
			2 => params.maximum_update_l2_norm = 1.4,
			_ => unreachable!(),
		}
		let probe = Probe::new();
		assert!(run(&temp, params.clone(), &probe, Boundary::None)
			.await
			.is_err());
		assert_eq!(probe.calls.load(Ordering::SeqCst), 0);
		assert_eq!(published(&temp).await, 0);
		assert!(!journal(&temp, &params.request_id).exists());
		assert_eq!(tokio::fs::read(&params.path).await.unwrap(), model_bytes());
	}
}

#[tokio::test]
async fn intent_boundary_executes_no_remote_effect_and_recovers_one_original_scope() {
	let (temp, params) = fixture().await;
	let probe = Probe::new();
	assert!(run(&temp, params.clone(), &probe, Boundary::Intent)
		.await
		.is_err());
	assert_eq!(probe.calls.load(Ordering::SeqCst), 0);
	let path = journal(&temp, &params.request_id);
	let original = tokio::fs::read(path.join("intent.json")).await.unwrap();
	assert!(!path.join("hia-acquire.request.json").exists());
	let result = run(&temp, params, &probe, Boundary::None).await.unwrap();
	assert_eq!(probe.calls.load(Ordering::SeqCst), 1);
	assert_eq!(
		tokio::fs::read(path.join("intent.json")).await.unwrap(),
		original
	);
	let phase: Value = serde_json::from_slice(
		&tokio::fs::read(path.join("hia-invoke.request.json"))
			.await
			.unwrap(),
	)
	.unwrap();
	assert_eq!(
		phase["key"],
		format!("cohort-hia-invoke-{}", digest(&original))
	);
	assert_eq!(result["all_members_verified"], true);
}

#[tokio::test]
async fn staged_published_and_completed_reentry_keep_original_phase_bytes() {
	for stop in [Boundary::Staged, Boundary::Published, Boundary::Completed] {
		let (temp, params) = fixture().await;
		let probe = Probe::new();
		assert!(run(&temp, params.clone(), &probe, stop).await.is_err());
		let path = journal(&temp, &params.request_id).join("hia-invoke.request.json");
		let original = tokio::fs::read(&path).await.unwrap();
		let recovered = run(&temp, params.clone(), &probe, Boundary::None)
			.await
			.unwrap();
		assert_eq!(tokio::fs::read(path).await.unwrap(), original);
		assert_eq!(recovered["all_members_verified"], true);
		assert_eq!(published(&temp).await, 1);
		let expected_calls = if stop == Boundary::Staged { 2 } else { 1 };
		// This counts synthetic local transformations. Real provider re-entry
		// observes the frozen original invoke key and is not another native run.
		assert_eq!(probe.calls.load(Ordering::SeqCst), expected_calls);
		assert_eq!(tokio::fs::read(&params.path).await.unwrap(), model_bytes());
	}
}

#[tokio::test]
async fn changed_selection_is_rejected_by_original_intent_before_effect() {
	let (temp, params) = fixture().await;
	let original = Probe::new();
	assert!(run(&temp, params.clone(), &original, Boundary::Intent)
		.await
		.is_err());
	let before = tokio::fs::read(journal(&temp, &params.request_id).join("intent.json"))
		.await
		.unwrap();
	let mut changed = Probe::new();
	changed.binding = "synthetic-replacement";
	assert!(run(&temp, params.clone(), &changed, Boundary::None)
		.await
		.is_err());
	assert_eq!(changed.calls.load(Ordering::SeqCst), 0);
	assert_eq!(published(&temp).await, 0);
	assert_eq!(
		tokio::fs::read(journal(&temp, &params.request_id).join("intent.json"))
			.await
			.unwrap(),
		before
	);
}

#[tokio::test]
async fn changed_phase_body_cannot_use_same_intent_to_dispatch_a_new_attempt() {
	let (temp, params) = fixture().await;
	let original = Probe::new();
	assert!(run(&temp, params.clone(), &original, Boundary::Staged)
		.await
		.is_err());
	let path = journal(&temp, &params.request_id).join("hia-acquire.request.json");
	let before = tokio::fs::read(&path).await.unwrap();
	let mut changed = Probe::new();
	changed.body = 2; // deliberately unchanged binding: original phase record must catch drift
	assert!(run(&temp, params.clone(), &changed, Boundary::None)
		.await
		.is_err());
	assert_eq!(changed.calls.load(Ordering::SeqCst), 0);
	assert_eq!(published(&temp).await, 0);
	assert_eq!(tokio::fs::read(path).await.unwrap(), before);
	let recovered = run(&temp, params, &original, Boundary::None).await.unwrap();
	assert_eq!(recovered["all_members_verified"], true);
	assert_eq!(published(&temp).await, 1);
}

#[tokio::test]
async fn same_owner_inverse_restore_recovers_full_original_model_and_source_remains_immutable() {
	let (temp, params) = fixture().await;
	let probe = Probe::new();
	let applied = run(&temp, params.clone(), &probe, Boundary::None)
		.await
		.unwrap();
	let inverse = restore_with_state_backend(
		RestoreCohortParams {
			request_id: "b".repeat(64),
			artifact_id: applied["artifact_id"].as_str().unwrap().into(),
		},
		&temp.path().join("state"),
		Some(&probe),
	)
	.await
	.unwrap();
	let restored = tokio::fs::read(inverse["artifact_path"].as_str().unwrap())
		.await
		.unwrap();
	assert_eq!(restored, model_bytes());
	assert_eq!(digest(&restored), params.expected_sha256);
	assert_eq!(inverse["training_contract"]["policy"], "inference_only");
	assert_eq!(inverse["production_eligible"], false);
	assert_eq!(probe.calls.load(Ordering::SeqCst), 2);
	assert_eq!(published(&temp).await, 2);
	assert_eq!(tokio::fs::read(&params.path).await.unwrap(), model_bytes());
}

#[tokio::test]
async fn phase_record_rechecks_original_intent_and_original_record_size_bound() {
	let (temp, params) = fixture().await;
	let probe = Probe::new();
	assert!(run(&temp, params.clone(), &probe, Boundary::Intent)
		.await
		.is_err());
	let directory = journal(&temp, &params.request_id);
	let bytes = tokio::fs::read(directory.join("intent.json"))
		.await
		.unwrap();
	let intent = TransformIntent {
		directory: directory.clone(),
		sha256: digest(&bytes),
		bytes,
	};
	let phase = TransformRecord::AcquireRequest;
	assert!(intent.read_record(phase).await.unwrap().is_none());
	assert!(intent
		.record(
			phase,
			&json!({"oversize":"x".repeat(MAX_MANIFEST_BYTES as usize)})
		)
		.await
		.is_err());
	assert!(!directory.join(phase.name()).exists());
	intent
		.record(phase, &json!({"synthetic_original":true}))
		.await
		.unwrap();
	assert_eq!(
		intent.read_record(phase).await.unwrap(),
		Some(json!({"synthetic_original":true}))
	);
	assert!(intent
		.record(phase, &json!({"synthetic_original":false}))
		.await
		.is_err());
	tokio::fs::write(directory.join("intent.json"), b"changed original intent")
		.await
		.unwrap();
	assert!(intent
		.record(TransformRecord::InvokeRequest, &json!({"synthetic":true}))
		.await
		.is_err());
	assert!(!directory
		.join(TransformRecord::InvokeRequest.name())
		.exists());
	assert_eq!(probe.calls.load(Ordering::SeqCst), 0);
}

/// Exercises ordinary owner ordering with local data only. This fixture never
/// calls a native helper, a provider, an Actor or a model evaluator.
struct BudgetProbe {
	inner: Probe,
	budget_calls: Arc<AtomicUsize>,
	admitted: bool,
}

impl BudgetProbe {
	fn new(admitted: bool) -> Self {
		Self {
			inner: Probe::new(),
			budget_calls: Arc::new(AtomicUsize::new(0)),
			admitted,
		}
	}
}

impl super::super::hia::Transform for BudgetProbe {
	fn binding_value(&self) -> Result<Value> {
		Ok(json!({
			"synthetic_budget_probe":self.admitted,
			"transform":super::super::hia::Transform::binding_value(&self.inner)?,
		}))
	}

	fn requires_intent(&self) -> bool {
		true
	}

	fn check_budget<'a>(
		&'a self,
		_changes: &'a [ByteChange],
		intent: &'a TransformIntent,
	) -> super::super::hia::BudgetFuture<'a> {
		Box::pin(async move {
			// A normal control of ordering, not a measurement or authority claim.
			assert_eq!(
				tokio::fs::read(intent.directory.join("intent.json")).await?,
				intent.bytes
			);
			self.budget_calls.fetch_add(1, Ordering::SeqCst);
			if !self.admitted {
				bail!("synthetic selected budget UNKNOWN");
			}
			Ok(())
		})
	}

	fn transform<'a>(
		&'a self,
		input: &'a mut tokio::fs::File,
		output: Option<&'a mut tokio::fs::File>,
		changes: &'a [ByteChange],
		source_size_bytes: u64,
		intent: Option<&'a TransformIntent>,
	) -> super::super::hia::TransformFuture<'a> {
		super::super::hia::Transform::transform(
			&self.inner,
			input,
			output,
			changes,
			source_size_bytes,
			intent,
		)
	}
}

async fn run_budget(
	temp: &tempfile::TempDir,
	params: PatchParams,
	probe: &BudgetProbe,
	boundary: Boundary,
) -> Result<Value> {
	apply_with_roots_backend(
		params,
		&[temp.path().to_owned()],
		&temp.path().join("state"),
		None,
		None,
		boundary,
		Some(probe),
	)
	.await
}

#[tokio::test]
async fn selected_budget_is_required_for_both_new_and_reused_artifacts() {
	let (temp, params) = fixture().await;
	let probe = BudgetProbe::new(true);
	let first = run_budget(&temp, params.clone(), &probe, Boundary::None)
		.await
		.unwrap();
	assert_eq!(first["reused"], false);
	assert_eq!(probe.budget_calls.load(Ordering::SeqCst), 1);
	let second = run_budget(&temp, params.clone(), &probe, Boundary::None)
		.await
		.unwrap();
	assert_eq!(second["reused"], true);
	assert_eq!(probe.budget_calls.load(Ordering::SeqCst), 2);
	assert_eq!(probe.inner.calls.load(Ordering::SeqCst), 1);
	assert_eq!(second["artifact_id"], first["artifact_id"]);
	assert_eq!(second["production_eligible"], false);
	assert_eq!(published(&temp).await, 1);
	assert_eq!(tokio::fs::read(&params.path).await.unwrap(), model_bytes());
}

#[tokio::test]
async fn unknown_selected_budget_retains_intent_without_creating_candidate() {
	let (temp, params) = fixture().await;
	let probe = BudgetProbe::new(false);
	assert!(run_budget(&temp, params.clone(), &probe, Boundary::None)
		.await
		.is_err());
	assert_eq!(probe.budget_calls.load(Ordering::SeqCst), 1);
	assert_eq!(probe.inner.calls.load(Ordering::SeqCst), 0);
	assert_eq!(published(&temp).await, 0);
	assert!(
		tokio::fs::metadata(journal(&temp, &params.request_id).join("intent.json"))
			.await
			.unwrap()
			.is_file()
	);
	assert!(
		tokio::fs::metadata(journal(&temp, &params.request_id).join("outcome.json"))
			.await
			.is_err()
	);
	assert_eq!(tokio::fs::read(&params.path).await.unwrap(), model_bytes());
}

#[tokio::test]
async fn original_preflight_and_intent_boundary_precede_selected_budget() {
	let (temp, params) = fixture().await;
	let probe = BudgetProbe::new(true);
	let mut invalid = params.clone();
	invalid.maximum_update_l2_norm = 1.4;
	assert!(run_budget(&temp, invalid, &probe, Boundary::None)
		.await
		.is_err());
	assert!(tokio::fs::metadata(journal(&temp, &params.request_id))
		.await
		.is_err());
	assert_eq!(probe.budget_calls.load(Ordering::SeqCst), 0);
	assert!(run_budget(&temp, params.clone(), &probe, Boundary::Intent)
		.await
		.is_err());
	assert!(
		tokio::fs::metadata(journal(&temp, &params.request_id).join("intent.json"))
			.await
			.unwrap()
			.is_file()
	);
	assert_eq!(probe.budget_calls.load(Ordering::SeqCst), 0);
	assert_eq!(probe.inner.calls.load(Ordering::SeqCst), 0);
	assert_eq!(published(&temp).await, 0);
	assert_eq!(tokio::fs::read(&params.path).await.unwrap(), model_bytes());
}
