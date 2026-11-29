// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Real owned stage and global-quota controls; these do not fabricate a successful model proposal.
use super::*;

#[tokio::test]
async fn shared_cosine_checkpoint_staging_preserves_foreign_files_and_rejects_hardlinks() {
	let temp = tempfile::tempdir().unwrap();
	let root = store_root(temp.path()).await.unwrap();
	let _lock = lock_store(&root).await.unwrap();
	let stage = root.join(".pending-shared-pt-control");
	let raw = br#"{"schema":"fixed-stage-control"}"#;
	reset(&stage, &root, raw).await.unwrap();
	let mut file = create_private(&stage.join("model.pt")).await.unwrap();
	file.write_all(b"partial private bytes").await.unwrap();
	file.sync_all().await.unwrap();
	drop(file);
	reset(&stage, &root, raw).await.unwrap();
	assert!(!stage.join("model.pt").exists());
	let foreign = temp.path().join("foreign");
	tokio::fs::write(&foreign, b"must remain").await.unwrap();
	tokio::fs::hard_link(&foreign, stage.join("model.pt"))
		.await
		.unwrap();
	assert!(reset(&stage, &root, raw).await.is_err());
	assert_eq!(tokio::fs::read(&foreign).await.unwrap(), b"must remain");
	tokio::fs::remove_file(stage.join("model.pt"))
		.await
		.unwrap();
	tokio::fs::write(stage.join("unowned"), b"must remain too")
		.await
		.unwrap();
	assert!(reset(&stage, &root, raw).await.is_err());
	assert_eq!(
		tokio::fs::read(stage.join("unowned")).await.unwrap(),
		b"must remain too"
	);
}

#[tokio::test]
async fn shared_cosine_checkpoint_reserves_two_existing_quota_slots() {
	let temp = tempfile::tempdir().unwrap();
	let root = store_root(temp.path()).await.unwrap();
	let _lock = lock_store(&root).await.unwrap();
	for index in 0..126 {
		private_directory(&root.join(format!("reserved-{index}")))
			.await
			.unwrap();
	}
	reserve_pair(&root).await.unwrap();
	private_directory(&root.join("reserved-126")).await.unwrap();
	assert!(reserve_pair(&root).await.is_err());
	// Existing generic limits are unchanged; a single remaining slot is insufficient for this trial.
	assert_eq!(MAX_ARTIFACTS, 128);
	assert_eq!(MAX_MANIFEST_BYTES, 512 * 1024);
}
