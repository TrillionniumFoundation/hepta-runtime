// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Actual owner-file mutation and final descriptor/path identity rejection controls.

use super::*;
use crate::mcp::weight_tensor::{ExactElementEdit, PatchTensorParams};
use std::time::Duration;

async fn fixture() -> (tempfile::TempDir, PathBuf, Vec<PathBuf>, Value) {
	let temp = tempfile::tempdir().unwrap();
	let root = temp.path().canonicalize().unwrap();
	let state = root.join("state");
	let source = root.join("baseline.safetensors");
	tokio::fs::write(&source, fixed_baseline()).await.unwrap();
	let params = PatchTensorParams {
		path: source.to_string_lossy().into_owned(),
		expected_sha256: BASELINE_SHA.into(),
		tensor_name: "reset_r".into(),
		edits: vec![ExactElementEdit {
			index: 0,
			expected_hex: "0000003f".into(),
			replacement_hex: "3767bd3f".into(),
		}],
	};
	let receipt =
		super::super::apply_with_roots(params, std::slice::from_ref(&root), &state, None, None)
			.await
			.unwrap();
	(temp, state, vec![root], receipt)
}

async fn capture(state: &Path, roots: &[PathBuf], receipt: &Value) -> Result<Snapshot> {
	snapshot(
		receipt["artifact_id"].as_str().unwrap(),
		receipt["sha256"].as_str().unwrap(),
		BASELINE_SHA,
		roots,
		state,
		Instant::now() + Duration::from_secs(30),
	)
	.await
}

#[tokio::test]
async fn corrupt_manifest_and_candidate_payload_are_rejected_by_owner_before_proof() {
	let (_temp, state, roots, receipt) = fixture().await;
	let manifest = PathBuf::from(receipt["manifest_path"].as_str().unwrap());
	let saved = tokio::fs::read(&manifest).await.unwrap();
	let mut value: Value = serde_json::from_slice(&saved).unwrap();
	value["source_sha256"] = json!("0".repeat(64));
	tokio::fs::write(&manifest, value.to_string())
		.await
		.unwrap();
	assert!(capture(&state, &roots, &receipt).await.is_err());
	tokio::fs::write(&manifest, saved).await.unwrap();
	let model = PathBuf::from(receipt["artifact_path"].as_str().unwrap());
	let mut bytes = tokio::fs::read(&model).await.unwrap();
	bytes[72] ^= 1;
	tokio::fs::write(&model, bytes).await.unwrap();
	assert!(capture(&state, &roots, &receipt)
		.await
		.err()
		.unwrap()
		.to_string()
		.contains("candidate bytes differ"));
}

#[tokio::test]
async fn final_recheck_rejects_same_bytes_at_a_replaced_source_path() {
	let (_temp, state, roots, receipt) = fixture().await;
	let mut pinned = capture(&state, &roots, &receipt).await.unwrap();
	let source = roots[0].join("baseline.safetensors");
	tokio::fs::rename(&source, roots[0].join("old.safetensors"))
		.await
		.unwrap();
	tokio::fs::write(&source, fixed_baseline()).await.unwrap();
	assert!(pinned
		.recheck(Instant::now() + Duration::from_secs(30))
		.await
		.is_err());
}

#[tokio::test]
async fn final_recheck_rejects_candidate_mutation_on_the_pinned_inode() {
	let (_temp, state, roots, receipt) = fixture().await;
	let mut pinned = capture(&state, &roots, &receipt).await.unwrap();
	let model = PathBuf::from(receipt["artifact_path"].as_str().unwrap());
	let mut bytes = tokio::fs::read(&model).await.unwrap();
	bytes[72] ^= 1;
	tokio::fs::write(&model, bytes).await.unwrap();
	assert!(pinned
		.recheck(Instant::now() + Duration::from_secs(30))
		.await
		.is_err());
}

#[tokio::test]
async fn original_source_mutation_and_hardlink_are_not_mistaken_for_bound_baseline() {
	let (_temp, state, roots, receipt) = fixture().await;
	let source = roots[0].join("baseline.safetensors");
	let mut bytes = fixed_baseline();
	bytes[72] = 1;
	tokio::fs::write(&source, bytes).await.unwrap();
	assert!(capture(&state, &roots, &receipt).await.is_err());
	tokio::fs::write(&source, fixed_baseline()).await.unwrap();
	tokio::fs::hard_link(&source, roots[0].join("alias.safetensors"))
		.await
		.unwrap();
	assert!(capture(&state, &roots, &receipt).await.is_err());
}

#[tokio::test]
async fn a_restore_artifact_cannot_be_reclassified_as_a_candidate_patch() {
	let (_temp, state, roots, receipt) = fixture().await;
	let restored =
		super::super::restore_with_state(receipt["artifact_id"].as_str().unwrap(), &state)
			.await
			.unwrap();
	assert!(capture(&state, &roots, &restored).await.is_err());
}
