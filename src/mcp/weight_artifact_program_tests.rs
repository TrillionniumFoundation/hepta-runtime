// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Complete-container, canonical manifest, tamper, quota and publication controls.

use super::*;
use crate::mcp::weight_confidence_gauge::tests::fixture;
use crate::mcp::weight_terminal_permutation::tests::creator;
use std::sync::{Arc, Mutex, OnceLock};
use tokio::sync::Notify;
use tokio::time::{timeout, Duration};

type Hook = (PathBuf, Arc<Notify>, Arc<Notify>);
static HOOK: OnceLock<Mutex<Option<Hook>>> = OnceLock::new();

pub(super) async fn before_publication(root: &Path) {
	let hook = HOOK
		.get_or_init(|| Mutex::new(None))
		.lock()
		.unwrap()
		.clone();
	if let Some((expected, reached, release)) = hook {
		if root == expected {
			reached.notify_one();
			release.notified().await;
			*HOOK.get().unwrap().lock().unwrap() = None;
		}
	}
}

#[tokio::test]
async fn pair_creation_and_reuse_preserve_the_complete_original_container() {
	use std::os::unix::fs::MetadataExt;
	let temp = tempfile::tempdir().unwrap();
	let state = temp.path().join("state");
	let old = fixture(temp.path(), 0.25);
	let source_bytes = tokio::fs::read(&old.base_path).await.unwrap();
	let params = creator(&old);
	let first = create_with_roots(params.clone(), &[temp.path().to_path_buf()], &state)
		.await
		.unwrap();
	let again = create_with_roots(params.clone(), &[temp.path().to_path_buf()], &state)
		.await
		.unwrap();
	assert_eq!(
		first["candidate_program_artifact_id"],
		again["candidate_program_artifact_id"]
	);
	assert_eq!(
		first["baseline_program_artifact_id"],
		again["baseline_program_artifact_id"]
	);
	assert_ne!(
		first["candidate_program_artifact_id"],
		first["baseline_program_artifact_id"]
	);
	assert_eq!(first["candidate_reused"], false);
	assert_eq!(again["candidate_reused"], true);
	assert_eq!(again["baseline_reused"], true);
	assert_eq!(first["changed_network_words"], 0);
	assert_eq!(first["model_forward_calls"], 0);
	for kind in ["candidate", "restoration"] {
		let path = Path::new(first[kind]["artifact_path"].as_str().unwrap());
		assert_eq!(tokio::fs::read(path).await.unwrap(), source_bytes);
		let meta = tokio::fs::symlink_metadata(path).await.unwrap();
		assert_eq!(meta.nlink(), 1);
		assert_eq!(meta.mode() & 0o777, 0o600);
		assert_eq!(
			tokio::fs::metadata(path.parent().unwrap())
				.await
				.unwrap()
				.mode() & 0o777,
			0o700
		);
		let raw = tokio::fs::read(first[kind]["manifest_path"].as_str().unwrap())
			.await
			.unwrap();
		let manifest: Manifest = serde_json::from_slice(&raw).unwrap();
		assert_eq!(manifest.artifact_id, id_for(&manifest).unwrap());
		assert_eq!(raw, serde_json::to_vec(&manifest).unwrap());
	}
	let source = capture_source(&params, &[temp.path().to_path_buf()], &state)
		.await
		.unwrap();
	pin_pair(
		first["candidate_program_artifact_id"].as_str().unwrap(),
		&state,
		&source,
	)
	.await
	.unwrap();
	assert_eq!(tokio::fs::read(&old.base_path).await.unwrap(), source_bytes);
}

#[tokio::test]
async fn existing_model_manifest_and_permission_tampering_never_reuses_an_artifact() {
	use std::os::unix::fs::PermissionsExt;
	for kind in 0..3 {
		let temp = tempfile::tempdir().unwrap();
		let state = temp.path().join("state");
		let old = fixture(temp.path(), 0.25);
		let params = creator(&old);
		let first = create_with_roots(params.clone(), &[temp.path().to_path_buf()], &state)
			.await
			.unwrap();
		let path = Path::new(
			first["candidate"][if kind == 1 {
				"manifest_path"
			} else {
				"artifact_path"
			}]
			.as_str()
			.unwrap(),
		);
		if kind == 2 {
			tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644))
				.await
				.unwrap();
		} else {
			let mut bytes = tokio::fs::read(path).await.unwrap();
			if kind == 0 {
				let last = bytes.len() - 1;
				bytes[last] ^= 1;
			} else {
				let mut manifest: Value = serde_json::from_slice(&bytes).unwrap();
				manifest["artifact_id"] = json!(format!("wsp1_{}", "0".repeat(64)));
				bytes = serde_json::to_vec(&manifest).unwrap();
			}
			tokio::fs::write(path, &bytes).await.unwrap();
		}
		assert!(
			create_with_roots(params, &[temp.path().to_path_buf()], &state)
				.await
				.is_err()
		);
	}
}

#[tokio::test]
async fn quota_reserves_both_pair_members_and_counts_pending_directories() {
	let temp = tempfile::tempdir().unwrap();
	let state = temp.path().join("state");
	let old = fixture(temp.path(), 0.25);
	let root = store_root(&state).await.unwrap();
	for i in 0..127 {
		private_directory(&root.join(format!(".pending-program-control-{i}")))
			.await
			.unwrap();
	}
	assert!(
		create_with_roots(creator(&old), &[temp.path().to_path_buf()], &state)
			.await
			.is_err()
	);
	assert!(quota(&root, 0, MAX_STORE + 1).await.is_err());
	let mut entries = tokio::fs::read_dir(&root).await.unwrap();
	let mut count = 0;
	while let Some(entry) = entries.next_entry().await.unwrap() {
		assert!(entry
			.file_name()
			.to_str()
			.unwrap()
			.starts_with(".pending-program-control-"));
		count += 1;
	}
	assert_eq!(count, 127);
}

#[tokio::test]
async fn private_workspace_escape_symlink_hardlink_and_identity_mismatch_are_rejected() {
	let temp = tempfile::tempdir().unwrap();
	let state = temp.path().join("state");
	let old = fixture(temp.path(), 0.25);
	let mut params = creator(&old);
	let original = params.base_path.clone();
	params.expected_base_sha256 = "0".repeat(64);
	assert!(
		capture_source(&params, &[temp.path().to_path_buf()], &state)
			.await
			.is_err()
	);
	params = creator(&old);
	let hard = temp.path().join("hard.safetensors");
	tokio::fs::hard_link(&original, &hard).await.unwrap();
	assert!(
		capture_source(&params, &[temp.path().to_path_buf()], &state)
			.await
			.is_err()
	);
	tokio::fs::remove_file(&hard).await.unwrap();
	let link = temp.path().join("link.safetensors");
	tokio::fs::symlink(&original, &link).await.unwrap();
	params.base_path = link.display().to_string();
	assert!(
		capture_source(&params, &[temp.path().to_path_buf()], &state)
			.await
			.is_err()
	);
	params = creator(&old);
	private_directory(&state).await.unwrap();
	let private = state.join("private.safetensors");
	tokio::fs::copy(&original, &private).await.unwrap();
	params.base_path = private.display().to_string();
	assert!(
		capture_source(&params, &[temp.path().to_path_buf()], &state)
			.await
			.is_err()
	);
}

#[tokio::test]
async fn source_change_during_publication_retains_no_false_complete_pair() {
	let temp = tempfile::tempdir().unwrap();
	let state = temp.path().join("state");
	let old = fixture(temp.path(), 0.25);
	let params = creator(&old);
	let reached = Arc::new(Notify::new());
	let release = Arc::new(Notify::new());
	*HOOK.get_or_init(|| Mutex::new(None)).lock().unwrap() =
		Some((state.join(STORE), reached.clone(), release.clone()));
	let roots = vec![temp.path().to_path_buf()];
	let task_state = state.clone();
	let task = tokio::spawn(async move { create_with_roots(params, &roots, &task_state).await });
	timeout(Duration::from_secs(5), reached.notified())
		.await
		.unwrap();
	let mut changed = tokio::fs::read(&old.base_path).await.unwrap();
	let last = changed.len() - 1;
	changed[last] ^= 1;
	tokio::fs::write(&old.base_path, changed).await.unwrap();
	release.notify_one();
	assert!(task.await.unwrap().is_err());
	assert!(tokio::fs::read_dir(state.join(STORE))
		.await
		.unwrap()
		.next_entry()
		.await
		.unwrap()
		.is_none());
}

#[tokio::test]
async fn a_competing_candidate_directory_is_never_replaced_and_keeps_the_verified_baseline_prefix()
{
	let temp = tempfile::tempdir().unwrap();
	let state = temp.path().join("state");
	let old = fixture(temp.path(), 0.25);
	let params = creator(&old);
	let source = capture_source(&params, &[temp.path().to_path_buf()], &state)
		.await
		.unwrap();
	let (baseline, candidate) = manifests(&source).unwrap();
	let reached = Arc::new(Notify::new());
	let release = Arc::new(Notify::new());
	*HOOK.get_or_init(|| Mutex::new(None)).lock().unwrap() =
		Some((state.join(STORE), reached.clone(), release.clone()));
	let roots = vec![temp.path().to_path_buf()];
	let task_state = state.clone();
	let task = tokio::spawn(async move { create_with_roots(params, &roots, &task_state).await });
	timeout(Duration::from_secs(5), reached.notified())
		.await
		.unwrap();
	let destination = state.join(STORE).join(&candidate.artifact_id);
	private_directory(&destination).await.unwrap();
	let marker = destination.join("foreign-marker");
	tokio::fs::write(&marker, b"unrelated-owned-prefix")
		.await
		.unwrap();
	release.notify_one();
	let error = task.await.unwrap().unwrap_err();
	assert!(format!("{error:#}").contains("verified baseline"));
	assert_eq!(
		tokio::fs::read(marker).await.unwrap(),
		b"unrelated-owned-prefix"
	);
	read_checked(&state.join(STORE), &baseline, &source)
		.await
		.unwrap();
}

#[tokio::test]
async fn a_dropped_creator_waiter_does_not_cancel_pair_publication() {
	let temp = tempfile::tempdir().unwrap();
	let state = temp.path().join("state");
	let old = fixture(temp.path(), 0.25);
	let params = creator(&old);
	let roots = vec![temp.path().to_path_buf()];
	let source = capture_source(&params, &roots, &state).await.unwrap();
	let (_, candidate) = manifests(&source).unwrap();
	crate::mcp::runtime::init_runtime(
		serde_json::from_value(json!({
			"state_dir":state,"controller_workspace_roots":roots,
			"hosts":{"unused":{"ssh_target":"unused.invalid","remote_state_dir":"/tmp/unused",
				"allow_execute":false,"allow_write":false,"allow_pty":false}}
		}))
		.unwrap(),
	)
	.unwrap();
	let reached = Arc::new(Notify::new());
	let release = Arc::new(Notify::new());
	*HOOK.get_or_init(|| Mutex::new(None)).lock().unwrap() =
		Some((state.join(STORE), reached.clone(), release.clone()));
	let waiter = tokio::spawn(async move { controller::create(params).await });
	timeout(Duration::from_secs(5), reached.notified())
		.await
		.unwrap();
	waiter.abort();
	assert!(crate::mcp::weight_semantic::acquire_shared_worker().is_err());
	release.notify_one();
	timeout(Duration::from_secs(5), async {
		loop {
			if let Ok(permit) = crate::mcp::weight_semantic::acquire_shared_worker() {
				drop(permit);
				break;
			}
			tokio::time::sleep(Duration::from_millis(10)).await;
		}
	})
	.await
	.unwrap();
	pin_pair(&candidate.artifact_id, &state, &source)
		.await
		.unwrap();
	verify_source(&source, &[temp.path().to_path_buf()], &state)
		.await
		.unwrap();
}
