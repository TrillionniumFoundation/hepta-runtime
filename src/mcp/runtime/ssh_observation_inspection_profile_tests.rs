// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Retained descriptor and ELF boundary checks without executing fixtures.

use super::*;
use std::os::unix::fs::PermissionsExt;

fn private_file(path: &Path, bytes: &[u8]) {
	std::fs::write(path, bytes).unwrap();
	std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn scripts_short_headers_and_plain_text_do_not_enter_descriptor_execution() {
	let root = tempfile::tempdir().unwrap();
	for (index, bytes) in [b"#! /bin/sh\nexit 0\n".as_slice(), b"ELF", b"text"]
		.into_iter()
		.enumerate()
	{
		let path = root.path().join(format!("not-elf-{index}"));
		private_file(&path, bytes);
		assert!(inspection_elf(&File::open(path).unwrap()).is_err());
	}
	assert!(inspection_elf(&File::open("/usr/bin/ssh").unwrap()).is_ok());
}

#[test]
fn a_retained_descriptor_does_not_authorize_a_replaced_path() {
	let root = tempfile::tempdir().unwrap();
	let path = root.path().join("pin");
	private_file(&path, b"pinned complete bytes");
	let (pin, _) = PinnedFile::load(&path, None, 4096, true, false).unwrap();
	let file = pin.open_verified_checked(&|| Ok(())).unwrap();
	let held = InspectionExecutable { file, pin };
	held.verify_checked(&|| Ok(())).unwrap();
	std::fs::rename(&path, root.path().join("original")).unwrap();
	private_file(&path, b"pinned complete bytes");
	assert!(held.verify_checked(&|| Ok(())).is_err());
	let mut bytes = [0; 21];
	held.file.read_exact_at(&mut bytes, 0).unwrap();
	assert_eq!(&bytes, b"pinned complete bytes");
}

#[test]
fn a_retained_descriptor_keeps_single_link_and_complete_byte_checks() {
	let root = tempfile::tempdir().unwrap();
	let path = root.path().join("pin");
	private_file(&path, b"complete bytes");
	let (pin, _) = PinnedFile::load(&path, None, 4096, true, false).unwrap();
	let file = pin.open_verified_checked(&|| Ok(())).unwrap();
	let held = InspectionExecutable { file, pin };
	held.verify_checked(&|| Ok(())).unwrap();
	std::fs::hard_link(&path, root.path().join("extra-link")).unwrap();
	assert!(held.verify_checked(&|| Ok(())).is_err());
}
