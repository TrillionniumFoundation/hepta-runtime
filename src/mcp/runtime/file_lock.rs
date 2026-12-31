// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Nonblocking locks on an already admitted, held file description.
use std::fs::{File, TryLockError};

/// Android's Rust 1.95 standard library reports Unsupported without a syscall.
/// Use the same kernel flock protocol there; all other targets retain std.
pub(super) fn try_lock_exclusive(file: &File) -> Result<(), TryLockError> {
	#[cfg(target_os = "android")]
	{
		try_flock(file, libc::LOCK_EX)
	}
	#[cfg(not(target_os = "android"))]
	{
		file.try_lock()
	}
}

#[cfg(any(target_os = "android", all(test, unix)))]
pub(super) fn try_lock_shared(file: &File) -> Result<(), TryLockError> {
	#[cfg(target_os = "android")]
	{
		try_flock(file, libc::LOCK_SH)
	}
	#[cfg(not(target_os = "android"))]
	{
		file.try_lock_shared()
	}
}

#[cfg(target_os = "android")]
fn try_flock(file: &File, operation: libc::c_int) -> Result<(), TryLockError> {
	use std::os::fd::AsRawFd;
	// No retry, pathname reopen, lock-class substitution or unlocked fallback.
	if unsafe { libc::flock(file.as_raw_fd(), operation | libc::LOCK_NB) } == 0 {
		return Ok(());
	}
	let error = std::io::Error::last_os_error();
	if error.kind() == std::io::ErrorKind::WouldBlock {
		Err(TryLockError::WouldBlock)
	} else {
		Err(TryLockError::Error(error))
	}
}

#[cfg(any(target_os = "android", all(test, unix)))]
pub(super) fn unlock(file: &File) -> std::io::Result<()> {
	#[cfg(target_os = "android")]
	{
		use std::os::fd::AsRawFd;
		if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) } == 0 {
			Ok(())
		} else {
			Err(std::io::Error::last_os_error())
		}
	}
	#[cfg(not(target_os = "android"))]
	{
		file.unlock()
	}
}

#[cfg(test)]
#[path = "file_lock_tests.rs"]
mod file_lock_tests;
