// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Literal immutable-publication, complete-inverse and tamper counterexamples.

use super::*;

struct Fixture {
	_temp: tempfile::TempDir,
	workspace: PathBuf,
	state: PathBuf,
	params: PatchParams,
	original: Vec<u8>,
	candidate: Vec<u8>,
}

async fn fixture() -> Fixture {
	let temp = tempfile::tempdir().unwrap();
	let workspace = temp.path().join("workspace");
	let state = temp.path().join("state");
	tokio::fs::create_dir(&workspace).await.unwrap();
	let value = json!({"schema":"literal", "protected":{"cost":-0.0},
		"network":{"w1":vec![vec![0.0;85];48],"b1":vec![0.0;48],"w2":vec![vec![0.0;48];4],"b2":vec![0.0;4]}});
	let original = serde_json::to_string_pretty(&value)
		.unwrap()
		.replace("0.0", "0e0")
		.into_bytes();
	let mut changed = value;
	changed["network"]["w2"][1][8] = json!(0.25);
	changed["network"]["b2"][1] = json!(-0.5);
	let candidate = serde_json::to_vec(&changed).unwrap();
	let original_path = workspace.join("original.json");
	let candidate_path = workspace.join("candidate.json");
	tokio::fs::write(&original_path, &original).await.unwrap();
	tokio::fs::write(&candidate_path, &candidate).await.unwrap();
	let params = PatchParams {
		original_path: original_path.to_string_lossy().into_owned(),
		candidate_path: candidate_path.to_string_lossy().into_owned(),
		expected_original_sha256: weight_json_f64::digest(&original),
		expected_candidate_sha256: weight_json_f64::digest(&candidate),
	};
	Fixture {
		_temp: temp,
		workspace,
		state,
		params,
		original,
		candidate,
	}
}

async fn apply(fixture: &Fixture) -> Result<Value> {
	apply_with_roots(
		fixture.params.clone(),
		std::slice::from_ref(&fixture.workspace),
		&fixture.state,
	)
	.await
}

#[tokio::test]
async fn immutable_patch_idempotency_and_full_original_byte_inverse() {
	let fixture = fixture().await;
	let first = apply(&fixture).await.unwrap();
	assert_eq!(first["reused"], false);
	assert_eq!(first["admitted"], false);
	assert_eq!(first["live_pointer_changed"], false);
	assert_eq!(first["production_eligible"], false);
	let id = first["artifact_id"].as_str().unwrap();
	assert!(valid_id(id));
	assert_eq!(
		tokio::fs::read(first["artifact_path"].as_str().unwrap())
			.await
			.unwrap(),
		fixture.candidate
	);
	let second = apply(&fixture).await.unwrap();
	assert_eq!(second["artifact_id"], id);
	assert_eq!(second["reused"], true);
	let restored = super::super::restore_with_state(id, &fixture.state)
		.await
		.unwrap();
	assert_eq!(restored["parent_artifact_id"], id);
	assert_eq!(restored["sha256"], fixture.params.expected_original_sha256);
	assert_eq!(
		tokio::fs::read(restored["artifact_path"].as_str().unwrap())
			.await
			.unwrap(),
		fixture.original
	);
	let again = super::super::restore_with_state(id, &fixture.state)
		.await
		.unwrap();
	assert_eq!(again["artifact_id"], restored["artifact_id"]);
	assert_eq!(again["reused"], true);
	assert!(super::super::restore_with_state(
		restored["artifact_id"].as_str().unwrap(),
		&fixture.state
	)
	.await
	.is_err());
	assert_eq!(
		tokio::fs::read(&fixture.params.original_path)
			.await
			.unwrap(),
		fixture.original
	);
	assert_eq!(
		tokio::fs::read(&fixture.params.candidate_path)
			.await
			.unwrap(),
		fixture.candidate
	);
	let (mut file, before, expected) = super::super::open_pinned_artifact(id, &fixture.state)
		.await
		.unwrap();
	let mut raw = Vec::new();
	file.read_to_end(&mut raw).await.unwrap();
	assert_eq!(weight_json_f64::digest(&raw), expected);
	super::super::unchanged(&before, &file.metadata().await.unwrap()).unwrap();
}

#[tokio::test]
async fn protected_word_changes_are_rejected_before_any_store_publication() {
	let mut fixture = fixture().await;
	let mut value: Value = serde_json::from_slice(&fixture.candidate).unwrap();
	value["network"]["w2"][0][0] = json!(0.25);
	let raw = serde_json::to_vec(&value).unwrap();
	tokio::fs::write(&fixture.params.candidate_path, &raw)
		.await
		.unwrap();
	fixture.params.expected_candidate_sha256 = weight_json_f64::digest(&raw);
	assert!(apply(&fixture).await.is_err());
	assert!(!tokio::fs::try_exists(fixture.state.join(ROOT_NAME))
		.await
		.unwrap());
}

#[tokio::test]
async fn same_request_reauthenticates_current_input_and_retained_inverse_bytes() {
	let fixture = fixture().await;
	let receipt = apply(&fixture).await.unwrap();
	tokio::fs::write(&fixture.params.candidate_path, b"{}")
		.await
		.unwrap();
	assert!(apply(&fixture).await.is_err());
	tokio::fs::write(&fixture.params.candidate_path, &fixture.candidate)
		.await
		.unwrap();
	let inverse = receipt["retained_inverse_path"].as_str().unwrap();
	tokio::fs::write(inverse, b"{}").await.unwrap();
	assert!(apply(&fixture).await.is_err());
	assert!(
		restore_with_state(receipt["artifact_id"].as_str().unwrap(), &fixture.state)
			.await
			.is_err()
	);
}

#[tokio::test]
async fn retained_hardlinks_and_symlinks_do_not_bypass_private_inode_admission() {
	let fixture = fixture().await;
	let receipt = apply(&fixture).await.unwrap();
	let id = receipt["artifact_id"].as_str().unwrap();
	let model = Path::new(receipt["artifact_path"].as_str().unwrap());
	let hardlink = fixture.workspace.join("hardlink.json");
	tokio::fs::hard_link(model, &hardlink).await.unwrap();
	assert!(open_pinned(id, &fixture.state).await.is_err());
	tokio::fs::remove_file(&hardlink).await.unwrap();
	tokio::fs::remove_file(model).await.unwrap();
	tokio::fs::symlink(&fixture.params.candidate_path, model)
		.await
		.unwrap();
	assert!(open_pinned(id, &fixture.state).await.is_err());
	assert!(restore_with_state(id, &fixture.state).await.is_err());
}

#[tokio::test]
async fn complete_manifest_and_compiled_source_bindings_are_rechecked() {
	let fixture = fixture().await;
	let receipt = apply(&fixture).await.unwrap();
	let manifest = receipt["manifest_path"].as_str().unwrap();
	let mut value: Value =
		serde_json::from_slice(&tokio::fs::read(manifest).await.unwrap()).unwrap();
	value["named_source_sha256"]["representation"] = json!("0".repeat(64));
	tokio::fs::write(manifest, serde_json::to_vec(&value).unwrap())
		.await
		.unwrap();
	assert!(apply(&fixture).await.is_err());
	assert!(
		restore_with_state(receipt["artifact_id"].as_str().unwrap(), &fixture.state)
			.await
			.is_err()
	);
}

#[tokio::test]
async fn unexpected_staging_members_are_not_deleted_or_adopted() {
	let fixture = fixture().await;
	let root = store_root(&fixture.state).await.unwrap();
	let pending = root.join(".pending-interrupted-literal");
	super::super::private_directory(&pending).await.unwrap();
	let mut file = super::super::create_private(&pending.join("unknown.json"))
		.await
		.unwrap();
	file.write_all(b"private interrupted data").await.unwrap();
	file.sync_all().await.unwrap();
	assert!(apply(&fixture).await.is_err());
	assert_eq!(
		tokio::fs::read(pending.join("unknown.json")).await.unwrap(),
		b"private interrupted data"
	);
}

#[tokio::test]
async fn configured_root_and_complete_sha_are_required_for_both_inputs() {
	let mut fixture = fixture().await;
	assert!(
		apply_with_roots(fixture.params.clone(), &[], &fixture.state)
			.await
			.is_err()
	);
	fixture.params.expected_original_sha256 = "0".repeat(64);
	assert!(apply(&fixture).await.is_err());
	assert!(!tokio::fs::try_exists(fixture.state.join(ROOT_NAME))
		.await
		.unwrap());
	assert!(!valid_id(
		"wa1_0000000000000000000000000000000000000000000000000000000000000000"
	));
}

/// Tighten only the real store's caps, so literal boundary controls exercise
/// the production publication and restore paths without 512 MiB of fixtures.
struct QuotaLimit;
impl QuotaLimit {
	fn install(slots: usize, bytes: u64) -> Self {
		TEST_QUOTA_LIMITS.with(|value| {
			assert!(value.replace(Some((slots, bytes))).is_none());
		});
		Self
	}
}
impl Drop for QuotaLimit {
	fn drop(&mut self) {
		TEST_QUOTA_LIMITS.with(|value| value.set(None));
	}
}

async fn distinct_request(fixture: &Fixture, name: &str) -> PatchParams {
	let path = fixture.workspace.join(name);
	tokio::fs::write(&path, &fixture.candidate).await.unwrap();
	PatchParams {
		candidate_path: path.to_str().unwrap().into(),
		..fixture.params.clone()
	}
}

#[tokio::test(flavor = "current_thread")]
async fn every_admitted_patch_reserves_an_inverse_slot_under_the_same_count_cap() {
	let _limit = QuotaLimit::install(4, MAX_STORE_BYTES);
	let fixture = fixture().await;
	let root = store_root(&fixture.state).await.unwrap();
	let first = apply(&fixture).await.unwrap();
	let second_params = distinct_request(&fixture, "second.json").await;
	let second = apply_with_roots(
		second_params,
		std::slice::from_ref(&fixture.workspace),
		&fixture.state,
	)
	.await
	.unwrap();
	let (physical, _, reserved, _) = quota(&root, None).await.unwrap();
	assert_eq!((physical, reserved), (2, 4));
	let third = distinct_request(&fixture, "third.json").await;
	assert!(apply_with_roots(
		third,
		std::slice::from_ref(&fixture.workspace),
		&fixture.state
	)
	.await
	.is_err());
	for receipt in [first, second] {
		let restored = restore_with_state(receipt["artifact_id"].as_str().unwrap(), &fixture.state)
			.await
			.unwrap();
		assert_eq!(
			tokio::fs::read(restored["artifact_path"].as_str().unwrap())
				.await
				.unwrap(),
			fixture.original
		);
	}
	let (physical, _, reserved, _) = quota(&root, None).await.unwrap();
	assert_eq!((physical, reserved), (4, 4));
	// Reuse still authenticates the cap and does not allocate a fifth slot.
	assert_eq!(apply(&fixture).await.unwrap()["reused"], true);
}

#[tokio::test(flavor = "current_thread")]
async fn exact_inverse_bytes_are_reserved_before_patch_and_consumed_by_restore() {
	let fixture = fixture().await;
	let root = store_root(&fixture.state).await.unwrap();
	let manifest =
		plan_manifest(&fixture.params, &fixture.original, &fixture.candidate, None).unwrap();
	let inverse =
		inverse_manifest(&root, &manifest, &fixture.original, &fixture.candidate).unwrap();
	let patch_bytes = (fixture.original.len()
		+ fixture.candidate.len()
		+ serde_json::to_vec(&manifest).unwrap().len()) as u64;
	let inverse_bytes = (fixture.original.len()
		+ fixture.candidate.len()
		+ serde_json::to_vec(&inverse).unwrap().len()) as u64;
	let exact_cap = patch_bytes + inverse_bytes;
	{
		let _too_small = QuotaLimit::install(MAX_ARTIFACTS, exact_cap - 1);
		assert!(apply(&fixture).await.is_err());
		assert_eq!(quota(&root, None).await.unwrap(), (0, 0, 0, 0));
	}
	let _limit = QuotaLimit::install(MAX_ARTIFACTS, exact_cap);
	let published = apply(&fixture).await.unwrap();
	assert_eq!(
		quota(&root, None).await.unwrap(),
		(1, patch_bytes, 2, exact_cap)
	);
	let competing = distinct_request(&fixture, "competing.json").await;
	assert!(apply_with_roots(
		competing,
		std::slice::from_ref(&fixture.workspace),
		&fixture.state
	)
	.await
	.is_err());
	let restored = restore_with_state(published["artifact_id"].as_str().unwrap(), &fixture.state)
		.await
		.unwrap();
	assert_eq!(restored["artifact_id"], inverse.artifact_id);
	assert_eq!(
		tokio::fs::read(restored["artifact_path"].as_str().unwrap())
			.await
			.unwrap(),
		fixture.original
	);
	assert_eq!(
		quota(&root, None).await.unwrap(),
		(2, exact_cap, 2, exact_cap)
	);
}

#[tokio::test(flavor = "current_thread")]
async fn inverse_paths_must_be_valid_before_original_publication() {
	use std::os::unix::ffi::OsStringExt;
	let fixture = fixture().await;
	let manifest =
		plan_manifest(&fixture.params, &fixture.original, &fixture.candidate, None).unwrap();
	let oversized = PathBuf::from(format!("/{}", "a".repeat(4096)));
	assert!(
		inverse_manifest(&oversized, &manifest, &fixture.original, &fixture.candidate).is_err()
	);
	let non_utf8 = PathBuf::from(std::ffi::OsString::from_vec(vec![b'/', 0xff]));
	assert!(inverse_manifest(&non_utf8, &manifest, &fixture.original, &fixture.candidate).is_err());
	assert!(!tokio::fs::try_exists(fixture.state.join(ROOT_NAME))
		.await
		.unwrap());
}
