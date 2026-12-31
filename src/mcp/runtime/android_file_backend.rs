// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Android redb I/O on the original file, with mandatory whole-file exclusion.
use super::file_lock;
use redb::{BackendError, StorageBackend};
use std::fs::{File, TryLockError};
use std::io;
use std::ops::Bound;
use std::os::unix::fs::FileExt;
use std::sync::{Mutex, MutexGuard};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Mode {
	Exclusive,
	Shared,
}

#[derive(Debug)]
pub(super) struct AndroidFileBackend {
	file: File,
	held: Mutex<Option<Mode>>,
}

impl AndroidFileBackend {
	pub(super) fn new(file: File) -> Self {
		Self {
			file,
			held: Mutex::new(None),
		}
	}

	fn state(&self) -> io::Result<MutexGuard<'_, Option<Mode>>> {
		self.held
			.lock()
			.map_err(|_| io::Error::other("Android database lock state unavailable"))
	}

	fn whole(start: Bound<u64>, end: Bound<u64>) -> bool {
		matches!(start, Bound::Unbounded | Bound::Included(0)) && end == Bound::Unbounded
	}

	fn try_whole(
		&self,
		start: Bound<u64>,
		end: Bound<u64>,
		mode: Mode,
	) -> Result<bool, BackendError> {
		if !Self::whole(start, end) {
			return Err(BackendError::Unsupported);
		}
		let mut held = self.state().map_err(BackendError::Io)?;
		if let Some(original) = *held {
			// Never convert an existing lock: a failed conversion could drop it.
			if original != mode {
				return Err(BackendError::Io(io::Error::new(
					io::ErrorKind::InvalidInput,
					"overlapping Android database lock modes",
				)));
			}
			return Ok(true);
		}
		let result = match mode {
			Mode::Exclusive => file_lock::try_lock_exclusive(&self.file),
			Mode::Shared => file_lock::try_lock_shared(&self.file),
		};
		let acquired = os_lock_result(result)?;
		if acquired {
			*held = Some(mode);
		}
		Ok(acquired)
	}

	fn release(&self) -> io::Result<()> {
		let mut held = self.state()?;
		if held.is_some() {
			file_lock::unlock(&self.file)?;
			*held = None;
		}
		Ok(())
	}
}

fn os_lock_result(result: Result<(), TryLockError>) -> Result<bool, BackendError> {
	match result {
		Ok(()) => Ok(true),
		Err(TryLockError::WouldBlock) => Ok(false),
		// Never use From<io::Error>: it collapses Unsupported into redb's
		// optional-locking marker, which permits an unlocked database.
		Err(TryLockError::Error(error)) => Err(BackendError::Io(error)),
	}
}

impl StorageBackend for AndroidFileBackend {
	fn len(&self) -> io::Result<u64> {
		Ok(self.file.metadata()?.len())
	}
	fn read(&self, offset: u64, out: &mut [u8]) -> io::Result<()> {
		self.file.read_exact_at(out, offset)
	}
	fn set_len(&self, len: u64) -> io::Result<()> {
		self.file.set_len(len)
	}
	fn sync_data(&self) -> io::Result<()> {
		self.file.sync_data()
	}
	fn write(&self, offset: u64, data: &[u8]) -> io::Result<()> {
		self.file.write_all_at(data, offset)
	}
	fn try_lock_range(&self, start: Bound<u64>, end: Bound<u64>) -> Result<bool, BackendError> {
		self.try_whole(start, end, Mode::Exclusive)
	}
	fn try_lock_shared_range(
		&self,
		start: Bound<u64>,
		end: Bound<u64>,
	) -> Result<bool, BackendError> {
		self.try_whole(start, end, Mode::Shared)
	}
	fn unlock_range(&self, start: Bound<u64>, end: Bound<u64>) -> Result<(), BackendError> {
		if !Self::whole(start, end) {
			return Err(BackendError::Unsupported);
		}
		self.release().map_err(BackendError::Io)
	}
	fn close(&self) -> io::Result<()> {
		self.release()
	}
}

#[cfg(test)]
#[path = "android_file_backend_tests.rs"]
mod android_file_backend_tests;
