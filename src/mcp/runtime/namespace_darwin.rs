// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! APFS directory-member epochs only; child payloads never earn content-cache authority.
use super::Version;
use anyhow::{anyhow, bail, Result};
use std::collections::VecDeque;
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

const MAX_WATCHES: usize = 128;
const MAX_DRAIN_READS: usize = 64;
const MAX_DRAIN_EVENTS: usize = 4096;
const NOTES: u32 = libc::NOTE_WRITE
	| libc::NOTE_EXTEND
	| libc::NOTE_ATTRIB
	| libc::NOTE_LINK
	| libc::NOTE_DELETE
	| libc::NOTE_RENAME
	| libc::NOTE_REVOKE;
const DEAD_NOTES: u32 = libc::NOTE_DELETE | libc::NOTE_RENAME | libc::NOTE_REVOKE;
static NEXT: AtomicU64 = AtomicU64::new(1);

fn serial() -> Result<u64> {
	NEXT.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
		next.checked_add(1)
			.filter(|value| *value < usize::MAX as u64)
	})
	.map_err(|_| anyhow!("Darwin namespace epoch exhausted"))
}

fn supported(directory: &File) -> Result<bool> {
	let mut filesystem: libc::statfs = unsafe { std::mem::zeroed() };
	if unsafe { libc::fstatfs(directory.as_raw_fd(), &mut filesystem) } < 0 {
		return Err(std::io::Error::last_os_error().into());
	}
	// Kqueue registration alone does not promise complete events on every FS.
	// The fast path is limited to the actual locally qualified APFS semantics.
	let name = &filesystem.f_fstypename;
	Ok(name.len() >= 5
		&& name[..5]
			.iter()
			.map(|byte| *byte as u8)
			.eq(b"apfs\0".iter().copied()))
}

fn event(fd: i32, flags: u16, id: u64) -> libc::kevent {
	libc::kevent {
		ident: fd as libc::uintptr_t,
		filter: libc::EVFILT_VNODE,
		flags,
		fflags: NOTES,
		data: 0,
		// Opaque scalar cookie only: it is never dereferenced as a pointer.
		udata: id as usize as *mut libc::c_void,
	}
}

struct Watch {
	// Register this owned FD, never a caller's short-lived descriptor number.
	pin: File,
	identity: (u64, u64),
	id: u64,
	generation: u64,
	dead: bool,
}

struct Watcher {
	queue: File,
	watches: VecDeque<Watch>,
	limit: usize,
	invalid: bool,
}

impl Watcher {
	fn new(limit: usize) -> Result<Self> {
		if limit == 0 || limit > MAX_WATCHES {
			bail!("invalid Darwin namespace watch limit");
		}
		let fd = unsafe { libc::kqueue() };
		if fd < 0 {
			return Err(std::io::Error::last_os_error().into());
		}
		let queue = unsafe { File::from_raw_fd(fd) };
		if unsafe { libc::fcntl(queue.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
			return Err(std::io::Error::last_os_error().into());
		}
		Ok(Self {
			queue,
			watches: VecDeque::new(),
			limit,
			invalid: false,
		})
	}

	fn change(&self, change: &libc::kevent) -> Result<()> {
		if unsafe {
			libc::kevent(
				self.queue.as_raw_fd(),
				change,
				1,
				std::ptr::null_mut(),
				0,
				std::ptr::null(),
			)
		} < 0
		{
			return Err(std::io::Error::last_os_error().into());
		}
		Ok(())
	}

	fn forget(&mut self, index: usize) -> Result<()> {
		let watch = self
			.watches
			.remove(index)
			.ok_or_else(|| anyhow!("Darwin namespace watch disappeared"))?;
		let result = self.change(&event(watch.pin.as_raw_fd(), libc::EV_DELETE, watch.id));
		match result {
			Err(error)
				if error
					.downcast_ref::<std::io::Error>()
					.is_some_and(|error| error.raw_os_error() == Some(libc::ENOENT)) =>
			{
				Ok(())
			}
			result => result,
		}
	}

	fn drain_with(
		&mut self,
		mut poll: impl FnMut(&File, &mut [libc::kevent]) -> std::io::Result<usize>,
	) -> Result<()> {
		let result = (|| {
			if self.invalid {
				bail!("Darwin namespace watcher is invalid");
			}
			let mut events: [libc::kevent; 64] = unsafe { std::mem::zeroed() };
			let mut processed = 0usize;
			for _ in 0..MAX_DRAIN_READS {
				let count = match poll(&self.queue, &mut events) {
					Ok(0) => return Ok(()),
					Ok(count) if count <= events.len() => count,
					Ok(_) => bail!("invalid Darwin namespace event length"),
					Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
					Err(error) => return Err(error.into()),
				};
				for observed in &events[..count] {
					if processed == MAX_DRAIN_EVENTS {
						bail!("Darwin namespace event drain budget exhausted");
					}
					processed += 1;
					if observed.flags & (libc::EV_ERROR | libc::EV_EOF) != 0
						|| observed.filter != libc::EVFILT_VNODE
						|| observed.fflags == 0
						|| observed.fflags & !NOTES != 0
					{
						bail!("Darwin namespace event stream lost authority");
					}
					let watch = self
						.watches
						.iter_mut()
						.find(|watch| {
							watch.pin.as_raw_fd() as libc::uintptr_t == observed.ident
								&& watch.id as usize == observed.udata as usize
						})
						.ok_or_else(|| anyhow!("unknown Darwin namespace event identity"))?;
					watch.generation = serial()?;
					watch.dead |= observed.fflags & DEAD_NOTES != 0;
				}
			}
			bail!("Darwin namespace event drain budget exhausted")
		})();
		if result.is_err() {
			self.invalid = true;
			self.watches.clear();
		}
		result
	}

	fn drain(&mut self) -> Result<()> {
		self.drain_with(|queue, events| {
			let timeout = libc::timespec {
				tv_sec: 0,
				tv_nsec: 0,
			};
			let count = unsafe {
				libc::kevent(
					queue.as_raw_fd(),
					std::ptr::null(),
					0,
					events.as_mut_ptr(),
					events.len() as i32,
					&timeout,
				)
			};
			if count < 0 {
				Err(std::io::Error::last_os_error())
			} else {
				Ok(count as usize)
			}
		})
	}

	fn version(&mut self, directory: &File) -> Result<Version> {
		self.drain()?;
		let metadata = directory.metadata()?;
		if !metadata.is_dir() {
			bail!("Darwin namespace descriptor is not a directory");
		}
		let identity = (metadata.dev(), metadata.ino());
		let existing = self
			.watches
			.iter()
			.position(|watch| watch.identity == identity);
		let id = if let Some(index) = existing.filter(|index| !self.watches[*index].dead) {
			let watch = self
				.watches
				.remove(index)
				.ok_or_else(|| anyhow!("Darwin namespace watch disappeared"))?;
			let id = watch.id;
			self.watches.push_back(watch);
			id
		} else {
			if let Some(index) = existing {
				self.forget(index)?;
			}
			if self.watches.len() >= self.limit {
				self.forget(0)?;
			}
			let pin = directory.try_clone()?;
			let id = serial()?;
			self.change(&event(pin.as_raw_fd(), libc::EV_ADD | libc::EV_CLEAR, id))?;
			self.watches.push_back(Watch {
				pin,
				identity,
				id,
				generation: id,
				dead: false,
			});
			id
		};
		// A new registration and every reused token get a final nonblocking
		// fence. Re-adding an existing watch would clear pending event state.
		self.drain()?;
		let watch = self
			.watches
			.iter()
			.find(|watch| watch.id == id && !watch.dead)
			.ok_or_else(|| anyhow!("Darwin namespace identity retired during observation"))?;
		Ok(Version::NamespaceWatch(watch.id, watch.generation))
	}
}

pub(super) fn version(directory: &File) -> Result<Version> {
	if !supported(directory)? {
		bail!("Darwin namespace watch is not qualified for this filesystem");
	}
	static WATCHER: OnceLock<Mutex<Option<Watcher>>> = OnceLock::new();
	let mut state = WATCHER
		.get_or_init(|| Mutex::new(None))
		.lock()
		.map_err(|_| anyhow!("Darwin namespace watcher unavailable"))?;
	if state.is_none() {
		*state = Some(Watcher::new(MAX_WATCHES)?);
	}
	let result = state
		.as_mut()
		.ok_or_else(|| anyhow!("Darwin namespace watcher unavailable"))?
		.version(directory);
	if result.is_err() {
		// Every rebuild gets globally fresh identities; no old cache generation
		// survives a lost stream, retired inode, cancellation, or queue failure.
		*state = None;
	}
	result
}

#[cfg(test)]
#[path = "namespace_darwin_tests.rs"]
mod tests;
