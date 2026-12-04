// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Real Darwin filesystem privacy properties, without touching operator state.

use super::weight_atomic_publish::require_private_descriptor;
use std::fs::{self, File, OpenOptions};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::process::Command;

fn chmod_acl(path: &Path, specification: &str) {
	assert!(Command::new("/bin/chmod")
		.args(["+a", specification])
		.arg(path)
		.status()
		.unwrap()
		.success());
}

fn member(path: &Path) -> File {
	OpenOptions::new()
		.read(true)
		.write(true)
		.create_new(true)
		.mode(0o600)
		.open(path)
		.unwrap()
}

#[test]
fn absent_acl_private_file_and_directory_are_admitted() {
	let temp = tempfile::tempdir().unwrap();
	let file = member(&temp.path().join("member"));
	require_private_descriptor(&File::open(temp.path()).unwrap()).unwrap();
	require_private_descriptor(&file).unwrap();
}

#[test]
fn inherited_acl_is_rejected_even_when_bsd_modes_stay_private() {
	let temp = tempfile::tempdir().unwrap();
	chmod_acl(
		temp.path(),
		"everyone allow read,write,execute,file_inherit,directory_inherit",
	);
	let child = temp.path().join("child");
	fs::DirBuilder::new().mode(0o700).create(&child).unwrap();
	let file = member(&child.join("member"));
	let directory = File::open(&child).unwrap();
	assert_eq!(directory.metadata().unwrap().mode() & 0o777, 0o700);
	assert_eq!(file.metadata().unwrap().mode() & 0o777, 0o600);
	assert!(require_private_descriptor(&directory).is_err());
	assert!(require_private_descriptor(&file).is_err());
}

#[test]
fn zero_entry_acl_is_checked_against_its_actual_kernel_presence() {
	unsafe extern "C" {
		fn acl_init(count: libc::c_int) -> *mut libc::c_void;
		fn acl_set_fd_np(fd: libc::c_int, acl: *mut libc::c_void, kind: libc::c_int)
			-> libc::c_int;
		fn acl_free(acl: *mut libc::c_void) -> libc::c_int;
		fn acl_get_fd_np(fd: libc::c_int, kind: libc::c_int) -> *mut libc::c_void;
	}
	let temp = tempfile::tempdir().unwrap();
	let file = member(&temp.path().join("member"));
	let acl = unsafe { acl_init(0) };
	assert!(!acl.is_null());
	let result = unsafe { acl_set_fd_np(file.as_raw_fd(), acl, 0x100) };
	unsafe {
		acl_free(acl);
	}
	assert_eq!(result, 0);
	let observed = unsafe { acl_get_fd_np(file.as_raw_fd(), 0x100) };
	let observed_error = std::io::Error::last_os_error();
	if observed.is_null() {
		// APFS normalizes a zero-entry ACL to absence. Do not call that an
		// explicitly present property or ignore another ACL-query error.
		assert_eq!(observed_error.raw_os_error(), Some(libc::ENOENT));
		require_private_descriptor(&file).unwrap();
	} else {
		unsafe {
			acl_free(observed);
		}
		assert!(require_private_descriptor(&file).is_err());
	}
}

#[test]
fn actual_nonfilesystem_descriptor_error_is_refused() {
	let (socket, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
	let owned: OwnedFd = socket.into();
	assert!(require_private_descriptor(&File::from(owned)).is_err());
}
