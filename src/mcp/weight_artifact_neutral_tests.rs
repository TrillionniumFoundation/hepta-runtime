// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Native neutral provenance, private inode, publication and cancellation controls.

use super::*;
use crate::mcp::{runtime, weight_confidence_gauge::tests::fixture, weight_confidence_gauge_owned};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::sync::{Arc, Mutex, OnceLock};
use tokio::sync::Notify;
use tokio::time::{timeout, Duration};

type Hook = (PathBuf, Arc<Notify>, Arc<Notify>);
static HOOK: OnceLock<Mutex<Option<Hook>>> = OnceLock::new();

fn install_hook(root: PathBuf) -> (Arc<Notify>, Arc<Notify>) {
	let reached = Arc::new(Notify::new());
	let release = Arc::new(Notify::new());
	*HOOK.get_or_init(|| Mutex::new(None)).lock().unwrap() =
		Some((root, reached.clone(), release.clone()));
	(reached, release)
}

pub(super) async fn before_publication(root: &Path) {
	let hook = HOOK
		.get_or_init(|| Mutex::new(None))
		.lock()
		.unwrap()
		.clone();
	if let Some((expected, reached, release)) = hook {
		if expected == root {
			reached.notify_one();
			release.notified().await;
			*HOOK.get().unwrap().lock().unwrap() = None;
		}
	}
}

fn request(root: &Path) -> (CreateParams, weight_confidence_gauge::Params) {
	let original = fixture(root, 0.25);
	let creator = CreateParams {
		profile: PROFILE.into(),
		expected_implementation_sha256: implementation_sha256(),
		base_path: original.base_path.clone(),
		expected_base_sha256: original.expected_base_sha256.clone(),
		checkpoint_json: original.checkpoint_json.clone(),
		expected_checkpoint_sha256: original.expected_checkpoint_sha256.clone(),
	};
	(creator, original)
}

async fn create_fixture(
	root: &Path,
	state: &Path,
) -> (CreateParams, weight_confidence_gauge::Params, Value) {
	let (params, original) = request(root);
	let receipt = create_with_roots(params.clone(), &[root.to_path_buf()], state)
		.await
		.unwrap();
	(params, original, receipt)
}

#[tokio::test]
async fn canonical_native_creation_is_exact_and_idempotent_without_forward() {
	let temp = tempfile::tempdir().unwrap();
	let state = temp.path().join("state");
	let (params, original, first) = create_fixture(temp.path(), &state).await;
	let model = Path::new(first["neutral_path"].as_str().unwrap());
	let actual = tokio::fs::read(model).await.unwrap();
	let expected = tokio::fs::read(&original.path).await.unwrap();
	let base = tokio::fs::read(&params.base_path).await.unwrap();
	assert_eq!(actual, expected);
	let base_offset = base.len() - 4324 * 8;
	let neutral_offset = actual.len() - 4373 * 8;
	assert_eq!(
		&actual[neutral_offset..neutral_offset + 4324 * 8],
		&base[base_offset..]
	);
	let mut copied = base[base_offset + 4272 * 8..base_offset + 4320 * 8].to_vec();
	copied.extend_from_slice(&base[base_offset + 4323 * 8..base_offset + 4324 * 8]);
	assert_eq!(&actual[neutral_offset + 4324 * 8..], copied);
	assert_eq!(first["native_construction"], true);
	assert_eq!(first["model_forward_calls"], 0);
	assert_eq!(first["reused"], false);
	assert_eq!(first["active_model_pointer_changed"], false);
	let again = create_with_roots(params.clone(), &[temp.path().to_path_buf()], &state)
		.await
		.unwrap();
	assert_eq!(again["neutral_artifact_id"], first["neutral_artifact_id"]);
	assert_eq!(again["reused"], true);
	assert_eq!(tokio::fs::read(&params.base_path).await.unwrap(), base);
	let cap = pin(
		first["neutral_artifact_id"].as_str().unwrap(),
		&state,
		&params.base_path,
		&params.expected_base_sha256,
		&params.checkpoint_json,
		&params.expected_checkpoint_sha256,
	)
	.await
	.unwrap();
	assert_eq!(cap.path(), model);
	assert!(cap.sha256() == sha(&actual));
}

#[tokio::test]
async fn original_identity_geometry_and_private_state_are_rejected_before_publication() {
	for kind in 0..6 {
		let temp = tempfile::tempdir().unwrap();
		let state = temp.path().join("state");
		let (mut params, _) = request(temp.path());
		match kind {
			0 => params.expected_base_sha256 = "0".repeat(64),
			1 => params.expected_checkpoint_sha256 = "0".repeat(64),
			2 => params.profile = "not-native-neutral".into(),
			3 => params.expected_implementation_sha256 = "0".repeat(64),
			4 => params.base_path = state.join("untrusted.safetensors").display().to_string(),
			_ => {
				let mut value: Value = serde_json::from_str(&params.checkpoint_json).unwrap();
				value["network"]["b1"] = json!([0.]);
				params.checkpoint_json = value.to_string();
				params.expected_checkpoint_sha256 = sha(params.checkpoint_json.as_bytes());
			}
		}
		assert!(
			create_with_roots(params, &[temp.path().to_path_buf()], &state)
				.await
				.is_err()
		);
		assert!(!state.exists());
	}
}

#[tokio::test]
async fn native_neutral_tampering_is_never_reused_or_overwritten() {
	for kind in 0..9 {
		let temp = tempfile::tempdir().unwrap();
		let state = temp.path().join("state");
		let (params, _, receipt) = create_fixture(temp.path(), &state).await;
		let model = PathBuf::from(receipt["neutral_path"].as_str().unwrap());
		let directory = model.parent().unwrap();
		let manifest = directory.join("manifest.json");
		match kind {
			0 => {
				let mut bytes = tokio::fs::read(&model).await.unwrap();
				*bytes.last_mut().unwrap() ^= 1;
				tokio::fs::write(&model, bytes).await.unwrap();
			}
			1 => {
				let mut value: Value =
					serde_json::from_slice(&tokio::fs::read(&manifest).await.unwrap()).unwrap();
				value["neutral_words"] = json!(4324);
				tokio::fs::write(&manifest, value.to_string())
					.await
					.unwrap();
			}
			2 => {
				tokio::fs::hard_link(&model, temp.path().join("extra-link"))
					.await
					.unwrap();
			}
			3 => {
				tokio::fs::rename(&model, temp.path().join("model-backup"))
					.await
					.unwrap();
				symlink(temp.path().join("model-backup"), &model).unwrap();
			}
			4 => tokio::fs::set_permissions(&model, std::fs::Permissions::from_mode(0o644))
				.await
				.unwrap(),
			5 => tokio::fs::set_permissions(&manifest, std::fs::Permissions::from_mode(0o644))
				.await
				.unwrap(),
			6 => tokio::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o755))
				.await
				.unwrap(),
			7 => {
				tokio::fs::write(directory.join("extra"), b"not permitted")
					.await
					.unwrap();
			}
			_ => {
				let bytes = tokio::fs::read_to_string(&manifest).await.unwrap();
				let duplicated = format!("{{\"schema\":\"{SCHEMA}\",{}", &bytes[1..]);
				tokio::fs::write(&manifest, duplicated).await.unwrap();
			}
		}
		let before = tokio::fs::read(&manifest).await.unwrap();
		assert!(
			create_with_roots(params.clone(), &[temp.path().to_path_buf()], &state)
				.await
				.is_err(),
			"case {kind}"
		);
		assert!(pin(
			receipt["neutral_artifact_id"].as_str().unwrap(),
			&state,
			&params.base_path,
			&params.expected_base_sha256,
			&params.checkpoint_json,
			&params.expected_checkpoint_sha256
		)
		.await
		.is_err());
		assert_eq!(tokio::fs::read(&manifest).await.unwrap(), before);
	}
}

#[tokio::test]
async fn symlinked_roots_and_hardlinked_originals_do_not_gain_native_ownership() {
	for kind in 0..3 {
		let temp = tempfile::tempdir().unwrap();
		let state = temp.path().join("state");
		let (params, _) = request(temp.path());
		if kind == 0 {
			tokio::fs::hard_link(&params.base_path, temp.path().join("base-link"))
				.await
				.unwrap();
		} else if kind == 1 {
			tokio::fs::create_dir(temp.path().join("other"))
				.await
				.unwrap();
			symlink(temp.path().join("other"), &state).unwrap();
		} else {
			tokio::fs::create_dir(&state).await.unwrap();
			tokio::fs::create_dir(temp.path().join("other"))
				.await
				.unwrap();
			symlink(temp.path().join("other"), state.join(STORE)).unwrap();
		}
		assert!(
			create_with_roots(params, &[temp.path().to_path_buf()], &state)
				.await
				.is_err()
		);
	}
}

#[tokio::test]
async fn pending_entries_count_toward_fixed_quota_without_cleanup_of_unknown_work() {
	let temp = tempfile::tempdir().unwrap();
	let state = temp.path().join("state");
	let (params, _) = request(temp.path());
	let root = store_root(&state).await.unwrap();
	assert!(quota(&root, MAX_STORE + 1).await.is_err());
	for index in 0..MAX_ENTRIES {
		private_directory(&root.join(format!(".pending-neutral-retained-{index}")))
			.await
			.unwrap();
	}
	let error = create_with_roots(params, &[temp.path().to_path_buf()], &state)
		.await
		.unwrap_err();
	assert!(error.to_string().contains("count budget"));
	let mut entries = tokio::fs::read_dir(&root).await.unwrap();
	let mut count = 0;
	while entries.next_entry().await.unwrap().is_some() {
		count += 1;
	}
	assert_eq!(count, 128);
}

#[tokio::test]
async fn publication_conflict_preserves_the_competing_final_directory() {
	let temp = tempfile::tempdir().unwrap();
	let state = temp.path().join("state");
	let root = state.join(STORE);
	let (params, _) = request(temp.path());
	let (reached, release) = install_hook(root.clone());
	let roots = vec![temp.path().to_path_buf()];
	let call_state = state.clone();
	let task = tokio::spawn(async move { create_with_roots(params, &roots, &call_state).await });
	timeout(Duration::from_secs(10), reached.notified())
		.await
		.unwrap();
	let mut entries = tokio::fs::read_dir(&root).await.unwrap();
	let stage = entries.next_entry().await.unwrap().unwrap().path();
	let m: Manifest =
		serde_json::from_slice(&tokio::fs::read(stage.join("manifest.json")).await.unwrap())
			.unwrap();
	let destination = root.join(&m.artifact_id);
	private_directory(&destination).await.unwrap();
	tokio::fs::write(destination.join("sentinel"), b"do not replace")
		.await
		.unwrap();
	release.notify_one();
	assert!(timeout(Duration::from_secs(10), task)
		.await
		.unwrap()
		.unwrap()
		.is_err());
	assert_eq!(
		tokio::fs::read(destination.join("sentinel")).await.unwrap(),
		b"do not replace"
	);
	assert!(!stage.exists());
}

#[tokio::test]
async fn source_mutation_before_publication_is_refused_and_only_own_stage_is_removed() {
	let temp = tempfile::tempdir().unwrap();
	let state = temp.path().join("state");
	let root = state.join(STORE);
	let (params, _) = request(temp.path());
	let source_path = params.base_path.clone();
	let (reached, release) = install_hook(root.clone());
	let roots = vec![temp.path().to_path_buf()];
	let call_state = state.clone();
	let task = tokio::spawn(async move { create_with_roots(params, &roots, &call_state).await });
	timeout(Duration::from_secs(10), reached.notified())
		.await
		.unwrap();
	let mut changed = tokio::fs::read(&source_path).await.unwrap();
	*changed.last_mut().unwrap() ^= 1;
	tokio::fs::write(&source_path, &changed).await.unwrap();
	release.notify_one();
	assert!(timeout(Duration::from_secs(10), task)
		.await
		.unwrap()
		.unwrap()
		.is_err());
	assert!(tokio::fs::read_dir(&root)
		.await
		.unwrap()
		.next_entry()
		.await
		.unwrap()
		.is_none());
	assert_eq!(tokio::fs::read(&source_path).await.unwrap(), changed);
}

#[tokio::test]
async fn dropped_creator_caller_still_finishes_the_native_publication_owner() {
	let temp = tempfile::tempdir().unwrap();
	let state = temp.path().join("state");
	let (params, _) = request(temp.path());
	let config: runtime::RuntimeConfig = serde_json::from_value(json!({
		"state_dir":state,"controller_workspace_roots":[temp.path()],
		"hosts":{"unused":{"ssh_target":"unused.invalid","remote_state_dir":"/tmp/unused",
			"allow_execute":false,"allow_write":false,"allow_pty":false}}
	}))
	.unwrap();
	runtime::init_runtime(config).unwrap();
	let (reached, release) = install_hook(state.join(STORE));
	let input = params.clone();
	let caller = tokio::spawn(async move { weight_confidence_gauge_owned::create(input).await });
	timeout(Duration::from_secs(10), reached.notified())
		.await
		.unwrap();
	caller.abort();
	assert!(caller.await.unwrap_err().is_cancelled());
	release.notify_one();
	let receipt = timeout(
		Duration::from_secs(10),
		create_with_roots(params, &[temp.path().to_path_buf()], &state),
	)
	.await
	.unwrap()
	.unwrap();
	assert_eq!(receipt["reused"], true);
	assert_eq!(receipt["native_construction"], true);
	assert_eq!(receipt["model_forward_calls"], 0);
}

#[test]
fn creator_schema_cannot_accept_arbitrary_bytes_paths_edits_or_scores() {
	let temp = tempfile::tempdir().unwrap();
	let (params, _) = request(temp.path());
	for name in [
		"path",
		"destination",
		"roots",
		"weights",
		"edits",
		"bytes",
		"candidate_checkpoint_json",
		"worlds",
	] {
		let mut value = serde_json::to_value(&params).unwrap();
		value[name] = json!(null);
		assert!(
			serde_json::from_value::<CreateParams>(value).is_err(),
			"{name}"
		);
	}
}
