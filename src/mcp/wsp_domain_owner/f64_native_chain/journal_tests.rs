// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Real small-file custody controls; no Runtime host or native process.
use super::*;
#[tokio::test]
async fn original_cannot_be_overwritten() {
	let t = tempfile::tempdir().unwrap();
	let root = t.path().join("claim");
	let _g = lock(&root).await.unwrap();
	retain(&root, "A", b"original", 16).await.unwrap();
	retain(&root, "A", b"original", 16).await.unwrap();
	assert!(retain(&root, "A", b"changed", 16).await.is_err());
	assert_eq!(read(&root.join("A"), 16).await.unwrap(), b"original");
}
#[tokio::test]
async fn same_namespace_concurrent_owner_is_rejected() {
	let t = tempfile::tempdir().unwrap();
	let root = t.path().join("claim");
	let _g = lock(&root).await.unwrap();
	assert!(lock(&root).await.is_err());
}
#[tokio::test]
async fn link_and_escape_do_not_become_original() {
	let t = tempfile::tempdir().unwrap();
	let root = t.path().join("claim");
	let _g = lock(&root).await.unwrap();
	assert!(retain(&root, "../escape", b"x", 1).await.is_err());
	retain(&root, "A", b"one", 16).await.unwrap();
	tokio::fs::hard_link(root.join("A"), root.join("B"))
		.await
		.unwrap();
	assert!(read(&root.join("A"), 16).await.is_err());
}
#[tokio::test]
async fn oversize_has_no_published_content() {
	let t = tempfile::tempdir().unwrap();
	let root = t.path().join("claim");
	let _g = lock(&root).await.unwrap();
	assert!(retain(&root, "A", b"too big", 2).await.is_err());
	assert!(!exists(&root.join("A")).await.unwrap());
}
