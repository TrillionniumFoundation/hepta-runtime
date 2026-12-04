// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Exclusive publication only. No overwrite fallback and no live-pointer swap.

use std::ffi::CStr;
use std::io;
use std::os::fd::RawFd;

/// Publish one directory entry without replacing any existing destination.
///
/// Relative names are anchored by the supplied descriptors. Passing AT_FDCWD
/// preserves a caller's existing path-based semantics; it does not add confinement.
/// Unsupported filesystems fail closed. The caller still owns descriptor/path
/// validation, same-filesystem placement, locking, and all persistence barriers.
pub(crate) fn rename_exclusive_at(
	from_dir: RawFd,
	from: &CStr,
	to_dir: RawFd,
	to: &CStr,
) -> io::Result<()> {
	#[cfg(target_os = "linux")]
	let result = unsafe {
		libc::renameat2(
			from_dir,
			from.as_ptr(),
			to_dir,
			to.as_ptr(),
			libc::RENAME_NOREPLACE,
		)
	};
	#[cfg(target_os = "macos")]
	let result = unsafe {
		libc::renameatx_np(
			from_dir,
			from.as_ptr(),
			to_dir,
			to.as_ptr(),
			libc::RENAME_EXCL,
		)
	};
	#[cfg(not(any(target_os = "linux", target_os = "macos")))]
	{
		let _ = (from_dir, from, to_dir, to);
		return Err(io::Error::new(
			io::ErrorKind::Unsupported,
			"exclusive weight publication requires Linux or macOS",
		));
	}
	#[cfg(any(target_os = "linux", target_os = "macos"))]
	if result == 0 {
		Ok(())
	} else {
		Err(io::Error::last_os_error())
	}
}

/// Clear thread-local errno immediately before readdir, whose null result can
/// mean either end of stream or an error. Callers must read errno immediately.
pub(crate) fn clear_directory_errno() {
	#[cfg(target_os = "linux")]
	unsafe {
		*libc::__errno_location() = 0;
	}
	#[cfg(target_os = "macos")]
	unsafe {
		*libc::__error() = 0;
	}
}

/// Additional Darwin conditions for an already mode/owner-qualified private
/// inode. BSD mode bits do not mask extended ACL grants on Darwin, and a volume
/// mounted with ignored ownership cannot satisfy this admission contract.
/// Public checkpoint inputs do not use this additional private-storage check.
pub(crate) fn require_private_descriptor(file: &std::fs::File) -> io::Result<()> {
	#[cfg(target_os = "macos")]
	return darwin_privacy::check(file);
	#[cfg(not(target_os = "macos"))]
	{
		let _ = file;
		Ok(())
	}
}

#[cfg(target_os = "macos")]
mod darwin_privacy {
	use std::fs::{File, Metadata};
	use std::io;
	use std::os::fd::AsRawFd;
	use std::os::unix::fs::MetadataExt;

	// Public Darwin sys/stat.h filesec_property_t. These opaque filesec pointers
	// are managed only through the public LibSystem API, never dereferenced here.
	const FILESEC_ACL: libc::c_int = 5;
	unsafe extern "C" {
		fn filesec_init() -> *mut libc::c_void;
		fn filesec_free(security: *mut libc::c_void);
		#[cfg_attr(target_arch = "x86_64", link_name = "fstatx_np$INODE64")]
		fn fstatx_np(
			fd: libc::c_int,
			status: *mut libc::stat,
			security: *mut libc::c_void,
		) -> libc::c_int;
		fn filesec_query_property(
			security: *mut libc::c_void,
			property: libc::c_int,
			present: *mut libc::c_int,
		) -> libc::c_int;
	}

	struct Security(*mut libc::c_void);
	impl Drop for Security {
		fn drop(&mut self) {
			unsafe {
				filesec_free(self.0);
			}
		}
	}

	fn unchanged(before: &Metadata, after: &Metadata) -> bool {
		before.dev() == after.dev()
			&& before.ino() == after.ino()
			&& before.mode() == after.mode()
			&& before.uid() == after.uid()
			&& before.gid() == after.gid()
			&& before.nlink() == after.nlink()
			&& before.len() == after.len()
			&& before.mtime() == after.mtime()
			&& before.mtime_nsec() == after.mtime_nsec()
			&& before.ctime() == after.ctime()
			&& before.ctime_nsec() == after.ctime_nsec()
	}

	pub(super) fn check(file: &File) -> io::Result<()> {
		let before = file.metadata()?;
		let mut volume = std::mem::MaybeUninit::<libc::statfs>::uninit();
		if unsafe { libc::fstatfs(file.as_raw_fd(), volume.as_mut_ptr()) } != 0 {
			return Err(io::Error::last_os_error());
		}
		let volume = unsafe { volume.assume_init() };
		if volume.f_flags & libc::MNT_IGNORE_OWNERSHIP as u32 != 0 {
			return Err(io::Error::new(
				io::ErrorKind::PermissionDenied,
				"private weight storage rejects a volume with ignored ownership",
			));
		}
		let raw = unsafe { filesec_init() };
		if raw.is_null() {
			return Err(io::Error::last_os_error());
		}
		let security = Security(raw);
		let mut status = std::mem::MaybeUninit::<libc::stat>::uninit();
		let result = unsafe { fstatx_np(file.as_raw_fd(), status.as_mut_ptr(), security.0) };
		if result != 0 {
			// Capture errno before Security::drop can affect thread-local state.
			return Err(if result > 0 {
				io::Error::from_raw_os_error(result)
			} else {
				io::Error::last_os_error()
			});
		}
		let mut present = -1;
		if unsafe { filesec_query_property(security.0, FILESEC_ACL, &mut present) } != 0 {
			return Err(io::Error::last_os_error());
		}
		// A successful fstatx_np can leave a stale errno. Its explicit property
		// presence result distinguishes absent ACLs from all API failures. Even an
		// explicitly present empty ACL is outside this conservative profile.
		if present != 0 {
			return Err(io::Error::new(
				io::ErrorKind::PermissionDenied,
				"private weight storage rejects any extended ACL property",
			));
		}
		if !unchanged(&before, &file.metadata()?) {
			return Err(io::Error::other(
				"private inode changed during Darwin security qualification",
			));
		}
		Ok(())
	}
}
