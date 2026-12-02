// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Owned gauge authority, complete inverse and dropped-caller controls.

use super::*;
use crate::mcp::weight_confidence_gauge::tests::{fixture, request, source};
use std::sync::{Arc, Mutex, OnceLock};
use tokio::sync::Notify;
use tokio::time::{timeout, Duration};

type Hook = (PathBuf, Arc<Notify>, Arc<Notify>);
static HOOK: OnceLock<Mutex<Option<Hook>>> = OnceLock::new();

pub(in crate::mcp) async fn after_candidate(state: &Path) {
	let hook = HOOK
		.get_or_init(|| Mutex::new(None))
		.lock()
		.unwrap()
		.clone();
	if let Some((expected, reached, release)) = hook {
		if state == expected {
			reached.notify_one();
			release.notified().await;
			*HOOK.get().unwrap().lock().unwrap() = None;
		}
	}
}

async fn make_owned(old: &weight_confidence_gauge::Params, root: &Path, state: &Path) -> Params {
	// Match the public Runtime's pre-existing private-state contract.
	let mut state_builder = tokio::fs::DirBuilder::new();
	state_builder.mode(0o700);
	state_builder.create(state).await.unwrap();
	let created = neutral::create_with_roots(
		CreateParams {
			profile: neutral::PROFILE.into(),
			expected_implementation_sha256: creator_implementation_sha256(),
			base_path: old.base_path.clone(),
			expected_base_sha256: old.expected_base_sha256.clone(),
			checkpoint_json: old.checkpoint_json.clone(),
			expected_checkpoint_sha256: old.expected_checkpoint_sha256.clone(),
		},
		&[root.to_path_buf()],
		state,
	)
	.await
	.unwrap();
	Params {
		operation: old.operation,
		profile: PROFILE.into(),
		expected_implementation_sha256: implementation_sha256(),
		neutral_artifact_id: created["neutral_artifact_id"].as_str().unwrap().into(),
		base_path: old.base_path.clone(),
		expected_base_sha256: old.expected_base_sha256.clone(),
		checkpoint_json: old.checkpoint_json.clone(),
		expected_checkpoint_sha256: old.expected_checkpoint_sha256.clone(),
		candidate_checkpoint_json: old.candidate_checkpoint_json.clone(),
		expected_candidate_checkpoint_sha256: old.expected_candidate_checkpoint_sha256.clone(),
		worlds: old.worlds.clone(),
		maximum_update_l2_norm: old.maximum_update_l2_norm,
		declared_edit_cost: old.declared_edit_cost,
		minimum_net_gain: old.minimum_net_gain,
	}
}

fn install_runtime(root: &Path, state: &Path) {
	runtime::init_runtime(
		serde_json::from_value(json!({
			"state_dir":state,"controller_workspace_roots":[root],
			"hosts":{"unused":{"ssh_target":"unused.invalid","remote_state_dir":"/tmp/unused",
				"allow_execute":false,"allow_write":false,"allow_pty":false}}
		}))
		.unwrap(),
	)
	.unwrap();
}

#[tokio::test]
async fn owned_positive_negative_cost_and_numerical_error_all_recover_native_neutral() {
	for kind in 0..4 {
		let temp = tempfile::tempdir().unwrap();
		let state = temp.path().join("state");
		let old = if kind == 3 {
			let (mut a, mut b, w) = source(0.25);
			a["confusion"] = json!([[0.8, 0.5], [0.5, 0.5]]);
			b["confusion"] = a["confusion"].clone();
			request(temp.path(), a, b, w)
		} else {
			fixture(temp.path(), if kind == 1 { 0.75 } else { 0.25 })
		};
		let mut params = make_owned(&old, temp.path(), &state).await;
		if kind == 2 {
			params.declared_edit_cost = 2.;
		}
		let expected = tokio::fs::read(&old.path).await.unwrap();
		let base = tokio::fs::read(&old.base_path).await.unwrap();
		let result = run_with_roots(params, &[temp.path().to_path_buf()], &state)
			.await
			.unwrap();
		assert_eq!(result["accepted"], kind == 0, "{result}");
		assert_eq!(result["native_neutral_owner_verified"], true);
		assert_eq!(result["active_model_pointer_changed"], false);
		let inner = &result["result"];
		assert_eq!(inner["restored_neutral_bytes"], true);
		assert_eq!(inner["original_base_preserved"], true);
		assert_eq!(inner["budget"]["actual_changed_words"], 1);
		assert_eq!(inner["budget"]["generic_edit_limit_unchanged"], 1024);
		assert_eq!(inner["all_state_net_noninferiority_claimed"], false);
		let recovered = tokio::fs::read(inner["restoration"]["artifact_path"].as_str().unwrap())
			.await
			.unwrap();
		assert_eq!(recovered, expected);
		let candidate = tokio::fs::read(inner["candidate"]["artifact_path"].as_str().unwrap())
			.await
			.unwrap();
		let prefix = expected.len() - 49 * 8;
		assert_eq!(&candidate[..prefix], &expected[..prefix]);
		assert_eq!(tokio::fs::read(&old.base_path).await.unwrap(), base);
		if kind == 3 {
			assert_eq!(
				inner["quality"]["verdict"],
				"INCOMPLETE_OR_INVALID_EVALUATION"
			);
		}
	}
}

#[tokio::test]
async fn owned_plan_is_read_only_and_source_identity_cannot_be_rebound() {
	let temp = tempfile::tempdir().unwrap();
	let state = temp.path().join("state");
	let old = fixture(temp.path(), 0.25);
	let mut params = make_owned(&old, temp.path(), &state).await;
	params.operation = Operation::Plan;
	let plan = run_with_roots(params.clone(), &[temp.path().to_path_buf()], &state)
		.await
		.unwrap();
	assert_eq!(plan["accepted"], true);
	assert_eq!(plan["result"]["artifacts_published"], false);
	assert!(!state.join("weight-artifacts-v1").exists());
	let other = temp.path().join("same-bytes-other-path.safetensors");
	tokio::fs::copy(&params.base_path, &other).await.unwrap();
	params.base_path = other.display().to_string();
	assert!(
		run_with_roots(params.clone(), &[temp.path().to_path_buf()], &state)
			.await
			.is_err()
	);
	params.base_path = old.base_path;
	params.neutral_artifact_id = format!("wa1_{}", "0".repeat(64));
	assert!(run_with_roots(params, &[temp.path().to_path_buf()], &state)
		.await
		.is_err());
	assert!(!state.join("weight-artifacts-v1").exists());
}

#[tokio::test]
async fn workspace_guard_cannot_use_owned_private_path_without_native_capability() {
	let temp = tempfile::tempdir().unwrap();
	let state = temp.path().join("state");
	let mut old = fixture(temp.path(), 0.25);
	let owned = make_owned(&old, temp.path(), &state).await;
	let cap = neutral::pin(
		&owned.neutral_artifact_id,
		&state,
		&owned.base_path,
		&owned.expected_base_sha256,
		&owned.checkpoint_json,
		&owned.expected_checkpoint_sha256,
	)
	.await
	.unwrap();
	old.path = cap.path().display().to_string();
	old.expected_sha256 = cap.sha256().to_string();
	install_runtime(temp.path(), &state);
	let error = weight_confidence_gauge::evaluate(old).await.unwrap_err();
	assert!(format!("{error:#}").contains("workspace source"));
	assert!(!state.join("weight-artifacts-v1").exists());
}

#[tokio::test]
async fn dropped_owned_guard_caller_retains_candidate_to_inverse_completion() {
	let temp = tempfile::tempdir().unwrap();
	let state = temp.path().join("state");
	let old = fixture(temp.path(), 0.25);
	let params = make_owned(&old, temp.path(), &state).await;
	let expected = tokio::fs::read(&old.path).await.unwrap();
	install_runtime(temp.path(), &state);
	let reached = Arc::new(Notify::new());
	let release = Arc::new(Notify::new());
	*HOOK.get_or_init(|| Mutex::new(None)).lock().unwrap() =
		Some((state.clone(), reached.clone(), release.clone()));
	let caller = tokio::spawn(async move { evaluate(params).await });
	timeout(Duration::from_secs(10), reached.notified())
		.await
		.unwrap();
	caller.abort();
	assert!(caller.await.unwrap_err().is_cancelled());
	release.notify_one();
	let recovered = timeout(Duration::from_secs(10), async {
		loop {
			let mut entries = tokio::fs::read_dir(state.join("weight-artifacts-v1"))
				.await
				.unwrap();
			while let Some(entry) = entries.next_entry().await.unwrap() {
				if entry.file_name().to_string_lossy().starts_with(".pending-") {
					continue;
				}
				let manifest: Value = serde_json::from_slice(
					&tokio::fs::read(entry.path().join("manifest.json"))
						.await
						.unwrap(),
				)
				.unwrap();
				if manifest["kind"] == "restore" {
					return tokio::fs::read(entry.path().join("model.safetensors"))
						.await
						.unwrap();
				}
			}
			tokio::time::sleep(Duration::from_millis(20)).await;
		}
	})
	.await
	.unwrap();
	assert_eq!(recovered, expected);
}

#[test]
fn owned_schema_cannot_accept_private_paths_or_caller_authority() {
	let temp = tempfile::tempdir().unwrap();
	let old = fixture(temp.path(), 0.25);
	let mut value = serde_json::to_value(old).unwrap();
	let object = value.as_object_mut().unwrap();
	object.remove("path");
	object.remove("expected_sha256");
	object.insert(
		"neutral_artifact_id".into(),
		json!(format!("wgn1_{}", "0".repeat(64))),
	);
	for key in [
		"path",
		"roots",
		"authority",
		"private_root",
		"expected_sha256",
		"candidate_scores",
	] {
		let mut injected = value.clone();
		injected[key] = json!(null);
		assert!(serde_json::from_value::<Params>(injected).is_err());
	}
	assert!(serde_json::from_value::<Params>(value).is_ok());
}
