// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Process-local descriptor capacity for the immutable 256-shard archive layout.

use std::fmt;
use std::sync::Mutex;

use anyhow::Result;

// One layout retains at least 260 descriptors before ordinary runtime work or
// transient validation opens. This is an operating floor, not a concurrency
// bound or a claim that 1024 is the mathematical minimum for every process.
const MINIMUM_SOFT: libc::rlim_t = 1024;
static PREPARATION: Mutex<()> = Mutex::new(());

#[derive(Clone, Copy, Debug)]
enum Reason {
	CoordinationUnavailable,
	ReadFailed,
	HardLimitTooLow,
	RaiseFailed,
	ReadbackFailed,
	UnexpectedReadback,
}

impl Reason {
	fn label(self) -> &'static str {
		match self {
			Self::CoordinationUnavailable => "process-local coordination unavailable",
			Self::ReadFailed => "getrlimit failed",
			Self::HardLimitTooLow => "existing hard limit is below the operating floor",
			Self::RaiseFailed => "setrlimit failed within the existing hard limit",
			Self::ReadbackFailed => "getrlimit readback failed",
			Self::UnexpectedReadback => {
				"limit readback did not preserve the required soft/hard values"
			}
		}
	}
}

// Only fixed labels, numeric limits and errno can reach the public error path.
// Ordinary archive errors retain their existing path-hiding mappings.
#[derive(Clone, Copy, Debug)]
pub(super) struct CapacityError {
	reason: Reason,
	soft: Option<libc::rlim_t>,
	hard: Option<libc::rlim_t>,
	errno: Option<i32>,
}

impl CapacityError {
	fn new(reason: Reason, observed: Option<&libc::rlimit>, errno: Option<i32>) -> Self {
		Self {
			reason,
			soft: observed.map(|limits| limits.rlim_cur),
			hard: observed.map(|limits| limits.rlim_max),
			errno,
		}
	}
}

impl fmt::Display for CapacityError {
	fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
		write!(
			formatter,
			"request archive RLIMIT_NOFILE capacity unavailable: required_soft={MINIMUM_SOFT}, observed_soft={:?}, observed_hard={:?}, reason={}, errno={:?}; start this service with soft and hard limits of at least {MINIMUM_SOFT}; the runtime does not raise the hard limit",
			self.soft,
			self.hard,
			self.reason.label(),
			self.errno,
		)
	}
}

impl std::error::Error for CapacityError {}

fn read_limits(reason: Reason, previous: Option<&libc::rlimit>) -> Result<libc::rlimit> {
	let mut limits = libc::rlimit {
		rlim_cur: 0,
		rlim_max: 0,
	};
	// SAFETY: limits is a writable initialized rlimit of the platform's ABI.
	if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limits) } != 0 {
		return Err(CapacityError::new(
			reason,
			previous,
			std::io::Error::last_os_error().raw_os_error(),
		)
		.into());
	}
	Ok(limits)
}

pub(super) fn prepare() -> Result<()> {
	// Do not cache success or read limits before this lock. Every archive sees
	// the current process values, and no cooperating caller can overwrite a
	// newer soft/hard pair with a stale snapshot. Worker-specific setters run
	// in their own processes; this lock is never held across await or spawn.
	let _guard = PREPARATION
		.lock()
		.map_err(|_| CapacityError::new(Reason::CoordinationUnavailable, None, None))?;
	let before = read_limits(Reason::ReadFailed, None)?;
	if before.rlim_cur >= MINIMUM_SOFT {
		return Ok(());
	}
	if before.rlim_max < MINIMUM_SOFT {
		return Err(CapacityError::new(Reason::HardLimitTooLow, Some(&before), None).into());
	}
	let requested = libc::rlimit {
		rlim_cur: MINIMUM_SOFT,
		rlim_max: before.rlim_max,
	};
	// SAFETY: requested is a valid platform rlimit. Only this process's soft
	// limit is raised, within the freshly observed and unchanged hard limit.
	if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &requested) } != 0 {
		return Err(CapacityError::new(
			Reason::RaiseFailed,
			Some(&before),
			std::io::Error::last_os_error().raw_os_error(),
		)
		.into());
	}
	let after = read_limits(Reason::ReadbackFailed, Some(&before))?;
	if after.rlim_cur < MINIMUM_SOFT
		|| after.rlim_cur < before.rlim_cur
		|| after.rlim_max != before.rlim_max
	{
		return Err(CapacityError::new(Reason::UnexpectedReadback, Some(&after), None).into());
	}
	Ok(())
}

#[cfg(test)]
#[path = "request_archive_nofile_tests.rs"]
mod tests;
