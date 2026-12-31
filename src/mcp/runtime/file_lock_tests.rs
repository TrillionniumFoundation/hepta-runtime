// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Original-description exclusion, last-close release and kernel interoperability.
use super::*;
use std::fs::OpenOptions;

fn pair() -> (tempfile::TempDir, File, File) {
	let directory = tempfile::tempdir().unwrap();
	let path = directory.path().join("held.lock");
	let first = OpenOptions::new()
		.read(true)
		.write(true)
		.create_new(true)
		.open(&path)
		.unwrap();
	let second = OpenOptions::new()
		.read(true)
		.write(true)
		.open(path)
		.unwrap();
	(directory, first, second)
}

#[test]
fn separate_open_is_refused_until_the_original_file_is_dropped() {
	let (_directory, owner, contender) = pair();
	try_lock_exclusive(&owner).unwrap();
	assert!(matches!(
		try_lock_exclusive(&contender),
		Err(TryLockError::WouldBlock)
	));
	drop(owner);
	try_lock_exclusive(&contender).unwrap();
}

#[cfg(unix)]
#[test]
fn clone_holds_the_original_description_until_its_last_close() {
	let (_directory, owner, contender) = pair();
	try_lock_exclusive(&owner).unwrap();
	let held = owner.try_clone().unwrap();
	drop(owner);
	assert!(matches!(
		try_lock_exclusive(&contender),
		Err(TryLockError::WouldBlock)
	));
	drop(held);
	try_lock_exclusive(&contender).unwrap();
}

#[test]
fn independent_files_do_not_share_a_lock() {
	let (_first_directory, first, _) = pair();
	let (_second_directory, second, _) = pair();
	try_lock_exclusive(&first).unwrap();
	try_lock_exclusive(&second).unwrap();
}

#[cfg(any(target_os = "android", target_os = "linux", target_os = "macos"))]
#[test]
fn the_held_description_relocks_without_releasing_its_peer_fence() {
	let (_directory, owner, contender) = pair();
	try_lock_exclusive(&owner).unwrap();
	try_lock_exclusive(&owner).unwrap();
	assert!(matches!(
		try_lock_exclusive(&contender),
		Err(TryLockError::WouldBlock)
	));
}

#[cfg(any(target_os = "android", target_os = "linux", target_os = "macos"))]
#[test]
fn kernel_flock_and_the_runtime_exclude_each_other() {
	use std::os::fd::AsRawFd;
	let (_directory, owner, contender) = pair();
	assert_eq!(
		unsafe { libc::flock(owner.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
		0
	);
	assert!(matches!(
		try_lock_exclusive(&contender),
		Err(TryLockError::WouldBlock)
	));
	assert_eq!(unsafe { libc::flock(owner.as_raw_fd(), libc::LOCK_UN) }, 0);
	try_lock_exclusive(&contender).unwrap();
	assert_ne!(
		unsafe { libc::flock(owner.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
		0
	);
	assert_eq!(
		std::io::Error::last_os_error().kind(),
		std::io::ErrorKind::WouldBlock
	);
}
