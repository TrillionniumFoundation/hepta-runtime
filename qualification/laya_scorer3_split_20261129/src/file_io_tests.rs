// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Owned temporary-file controls for exact input and create-only publication.

use super::*;
use std::os::unix::fs::symlink;
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn pinned_input_and_create_only_output() {
	let unique = SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.unwrap()
		.as_nanos();
	let root = std::env::temp_dir().join(format!("laya-s3-{}-{unique}", std::process::id()));
	fs::create_dir(&root).unwrap();
	let root = root.canonicalize().unwrap();
	let path = root.join("owned.bin");
	write_new(&path, b"original").unwrap();
	let expected = hex(&sha256(b"original"));
	assert_eq!(read_pinned(&path, &expected, 8).unwrap(), b"original");
	assert!(read_pinned(&path, &expected, 7).is_err());
	assert!(read_pinned(&path, &"0".repeat(64), 8).is_err());
	assert!(write_new(&path, b"replacement").is_err());
	let alias = root.join("symlink.bin");
	symlink(&path, &alias).unwrap();
	assert!(read_pinned(&alias, &expected, 8).is_err());
	fs::remove_file(alias).unwrap();
	let hard = root.join("hardlink.bin");
	fs::hard_link(&path, &hard).unwrap();
	assert!(read_pinned(&path, &expected, 8).is_err());
	fs::remove_file(hard).unwrap();
	fs::remove_file(path).unwrap();
	fs::remove_dir(root).unwrap();
}

#[test]
fn hashes_require_exact_lowercase_hex() {
	assert!(valid_sha(&"a".repeat(64)));
	assert!(!valid_sha(&"A".repeat(64)));
	assert!(!valid_sha(&"g".repeat(64)));
	assert!(!valid_sha(&"0".repeat(63)));
}
