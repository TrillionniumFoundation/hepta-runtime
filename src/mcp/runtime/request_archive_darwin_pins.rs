// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! A Mach fileport retains the original fileglob without reserving an FD slot.
//! This module is compiled only on macOS. Directory names are still checked by
//! Archive before and after every operation; a port never authorizes a new name.
use anyhow::{anyhow, bail, Result};
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::MetadataExt;
use std::sync::{Arc, Mutex, Weak};

// The 2 * 32 original-reader lanes run only with the online AuditStoreGuard
// (verify_usage_members -> verify_members_in_mode). It remains borrowed until
// every child has joined. That same exclusive STORE_LOCK guards the <= 32
// publication cohort, so these two descriptor sets cannot coexist. The online
// walk can retain one next shard in addition to its 64 admitted reader tasks.
//
// Mac cold verification is serial; the index database becomes available only
// after build/validation. Its separate directory-observation stage holds at
// most four shard Arcs: consumer, queued window, blocked send, and current walk.
// The two identity-join workers instead open one original at a time. Those
// stages can overlap a publication and its one temporary layout-fence shard,
// still below this window. Linux shared-page admission is unavailable on Mac.
// Root/legacy/cache descriptors are not counted here: this is a per-layout
// bound on materialized shard FDs, not a process-wide RLIMIT guarantee. Keep
// the window independent of the complete 256-inode pin set; never evict a live
// holder or silently omit a directory when admission is exhausted.
const MAX_ACTIVE_DESCRIPTORS: usize = 96;

unsafe extern "C" {
	fn fileport_makeport(fd: libc::c_int, port: *mut libc::c_uint) -> libc::c_int;
	fn fileport_makefd(port: libc::c_uint) -> libc::c_int;
	static mach_task_self_: libc::c_uint;
	fn mach_port_deallocate(task: libc::c_uint, port: libc::c_uint) -> libc::c_int;
}

pub(super) struct DirectoryPin {
	port: libc::c_uint,
	identity: (u64, u64),
}

impl DirectoryPin {
	pub(super) fn new(file: File) -> Result<Self> {
		let metadata = file.metadata()?;
		if !metadata.is_dir() {
			bail!("request archive directory pin requires a directory");
		}
		let mut port = 0;
		// The caller opened and validated this exact descriptor with O_NOFOLLOW.
		// makeport adds its own fileglob reference before this File can close.
		if unsafe { fileport_makeport(file.as_raw_fd(), &mut port) } < 0 {
			return Err(std::io::Error::last_os_error().into());
		}
		if port == 0 {
			bail!("request archive directory pin unavailable");
		}
		Ok(Self {
			port,
			identity: (metadata.dev(), metadata.ino()),
		})
	}

	fn materialize(&self) -> Result<File> {
		// This creates an FD for the retained fileglob, without a path lookup.
		// The original vnode remains pinned even while every FD has been closed.
		let descriptor = unsafe { fileport_makefd(self.port) };
		if descriptor < 0 {
			return Err(std::io::Error::last_os_error().into());
		}
		// Own the new FD immediately so every subsequent refusal closes it.
		let file = unsafe { File::from_raw_fd(descriptor) };
		let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
		if flags < 0 {
			return Err(std::io::Error::last_os_error().into());
		}
		let metadata = file.metadata()?;
		if flags & libc::FD_CLOEXEC == 0
			|| !metadata.is_dir()
			|| (metadata.dev(), metadata.ino()) != self.identity
		{
			bail!("request archive retained directory identity changed");
		}
		Ok(file)
	}
}

impl Drop for DirectoryPin {
	fn drop(&mut self) {
		// Exactly this value owns the send right returned by makeport. Releasing
		// it drops the last kernel pin when no materialized File remains alive.
		unsafe {
			mach_port_deallocate(mach_task_self_, self.port);
		}
	}
}

pub(super) struct Shards {
	pins: Vec<DirectoryPin>,
	active: Mutex<Vec<Weak<File>>>,
}

impl Shards {
	pub(super) fn new(pins: Vec<DirectoryPin>) -> Self {
		let active = (0..pins.len()).map(|_| Weak::new()).collect();
		Self {
			pins,
			active: Mutex::new(active),
		}
	}

	pub(super) fn get(&self, index: usize) -> Result<Arc<File>> {
		let pin = self
			.pins
			.get(index)
			.ok_or_else(|| anyhow!("request archive shard index unavailable"))?;
		let mut active = self
			.active
			.lock()
			.map_err(|_| anyhow!("request archive descriptor window unavailable"))?;
		if let Some(file) = active[index].upgrade() {
			return Ok(file);
		}
		if active
			.iter()
			.filter(|file| file.strong_count() != 0)
			.count() >= MAX_ACTIVE_DESCRIPTORS
		{
			bail!("request archive active descriptor window exhausted");
		}
		let file = Arc::new(pin.materialize()?);
		active[index] = Arc::downgrade(&file);
		Ok(file)
	}

	pub(super) fn index_of(&self, directory: &File) -> Result<Option<usize>> {
		let active = self
			.active
			.lock()
			.map_err(|_| anyhow!("request archive descriptor window unavailable"))?;
		Ok(active.iter().position(|file| {
			file.upgrade()
				.is_some_and(|file| file.as_raw_fd() == directory.as_raw_fd())
		}))
	}
}

#[cfg(test)]
#[path = "request_archive_darwin_pins_tests.rs"]
mod tests;
