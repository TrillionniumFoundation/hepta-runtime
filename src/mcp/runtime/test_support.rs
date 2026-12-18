// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Physical private fixture roots for tests that preserve no-symlink traversal.

pub(super) fn physical_tempdir() -> std::io::Result<tempfile::TempDir> {
	// macOS temp parents commonly start with the /var or /tmp aliases. Resolve
	// that parent before creation so the existing production guards still check
	// every component, while the returned TempDir retains cleanup ownership.
	let parent = std::env::temp_dir().canonicalize()?;
	tempfile::Builder::new().tempdir_in(parent)
}
