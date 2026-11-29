// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Real create-only files retain unknown charges; unrelated owners receive no saved attempt details.
use super::super::tests::synthetic_source;
use super::*;
use std::os::unix::fs::PermissionsExt;

#[tokio::test]
async fn shared_cosine_compiler_unknown_claim_is_durable_and_never_refunded() {
	let temp = tempfile::tempdir().unwrap();
	tokio::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700))
		.await
		.unwrap();
	let mut source = synthetic_source();
	let (id, semantic) = contract::semantic(&source).unwrap();
	let elf = "e".repeat(64);
	let input = "f".repeat(64);
	assert!(existing(temp.path(), &source, &id, &semantic, &elf)
		.await
		.unwrap()
		.is_none());
	let original = claim(temp.path(), &source, &id, &semantic, &elf, &input)
		.await
		.unwrap();
	assert!(claim(temp.path(), &source, &id, &semantic, &elf, &input)
		.await
		.is_err());
	let reopened = existing(temp.path(), &source, &id, &semantic, &elf)
		.await
		.unwrap()
		.unwrap();
	assert_eq!(reopened.claim, original.claim);
	let outcome = status(&reopened, &source).await.unwrap();
	assert_eq!(outcome["status"], "incomplete_failed_or_unknown");
	assert_eq!(outcome["budget_refunded"], false);
	assert!(read(&reopened, &source, true, 0, 32).await.is_err());
	assert!(checkpoint_proposal(&reopened, &source).await.is_err());
	failed(&original, &anyhow::anyhow!("test interruption"))
		.await
		.unwrap();
	assert_eq!(
		status(&reopened, &source).await.unwrap()["quality_gate_verified"],
		false
	);
	source.owner_sha256 = "1".repeat(64);
	let denied = existing(temp.path(), &source, &id, &semantic, &elf)
		.await
		.err()
		.unwrap()
		.to_string();
	assert_eq!(
		denied,
		"native compiler attempt unavailable or not authorized"
	);
	assert!(!denied.contains(&original.claim["owner_sha256"].to_string()));
	source.owner_sha256 = "c".repeat(64);
	source.policy_sha256 = "2".repeat(64);
	assert_eq!(
		existing(temp.path(), &source, &id, &semantic, &elf)
			.await
			.err()
			.unwrap()
			.to_string(),
		denied
	);
}

#[tokio::test]
async fn shared_cosine_compiler_incomplete_directory_cannot_be_relaunched() {
	let temp = tempfile::tempdir().unwrap();
	tokio::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700))
		.await
		.unwrap();
	let source = synthetic_source();
	let (id, semantic) = contract::semantic(&source).unwrap();
	let parent = root(temp.path(), true).await.unwrap();
	let directory = parent.join(&id);
	tokio::fs::create_dir(&directory).await.unwrap();
	tokio::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))
		.await
		.unwrap();
	assert!(
		existing(temp.path(), &source, &id, &semantic, &"e".repeat(64))
			.await
			.is_err()
	);
	assert!(claim(
		temp.path(),
		&source,
		&id,
		&semantic,
		&"e".repeat(64),
		&"f".repeat(64)
	)
	.await
	.is_err());
}
