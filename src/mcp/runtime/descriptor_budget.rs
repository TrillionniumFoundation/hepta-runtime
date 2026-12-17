// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Process-local capacity for the archive's retained directory descriptors.
//!
//! The snapshot includes every currently live archive and unrelated descriptor.
//! It is not a reservation against concurrent allocations. A later EMFILE still
//! follows the existing refusal/recovery path; no held identity is reopened.

use anyhow::{anyhow, bail, Context, Result};
use std::sync::Mutex;

pub(super) const ARCHIVE_SHARDS: usize = 256;
// One sibling root plus every shard, and Linux's optional content-watch stream.
const LAYOUT_PINS: usize = ARCHIVE_SHARDS + 1 + cfg!(target_os = "linux") as usize;
// Controller root/two locks, audit root/legacy/anchor, and result root/archive.
const STARTUP_ROOT_PINS: usize = 3 + 3 + 2;
// Shared work allowance for path walking, locks, anchor publication, directory
// iteration and record I/O. It is an explicit allowance, not a concurrency cap
// or a guarantee that other threads cannot consume the remaining descriptors.
const TRANSIENT_RESERVE: usize = 32;
// Complete enumeration is required. Refuse a larger/failed observation rather
// than treating a prefix or an enumeration error as the whole descriptor table.
const MAX_SNAPSHOT_ENTRIES: usize = 1 << 20;
static PREPARATION: Mutex<()> = Mutex::new(());

pub(super) fn prepare_startup() -> Result<()> {
	prepare(LAYOUT_PINS + STARTUP_ROOT_PINS, "runtime startup")
}

pub(super) fn prepare_archive_layout(stage: &str) -> Result<()> {
	prepare(LAYOUT_PINS, stage)
}

fn limits() -> Result<libc::rlimit> {
	let mut observed = libc::rlimit {
		rlim_cur: 0,
		rlim_max: 0,
	};
	if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut observed) } != 0 {
		return Err(std::io::Error::last_os_error())
			.context("cannot read runtime descriptor limits");
	}
	Ok(observed)
}

fn observed_descriptors() -> Result<usize> {
	#[cfg(any(target_os = "linux", target_os = "android"))]
	let path = "/proc/self/fd";
	#[cfg(not(any(target_os = "linux", target_os = "android")))]
	let path = "/dev/fd";
	let entries =
		std::fs::read_dir(path).context("cannot begin complete runtime descriptor observation")?;
	let mut count = 0usize;
	for entry in entries {
		let entry = entry.context("runtime descriptor observation was incomplete")?;
		let name = entry.file_name();
		let name = name
			.to_str()
			.context("runtime descriptor observation contained a non-UTF-8 name")?;
		let descriptor = name
			.parse::<u32>()
			.context("runtime descriptor observation contained a nonnumeric name")?;
		if descriptor > i32::MAX as u32 {
			bail!("runtime descriptor observation contained an invalid descriptor");
		}
		count += 1;
		if count > MAX_SNAPSHOT_ENTRIES {
			bail!("runtime descriptor observation exceeded {MAX_SNAPSHOT_ENTRIES} entries");
		}
	}
	// Keeping the enumerator's own descriptor in this count is conservative.
	Ok(count)
}

fn prepare(additional: usize, stage: &str) -> Result<()> {
	let _preparation = PREPARATION
		.lock()
		.map_err(|_| anyhow!("runtime descriptor preparation lock unavailable"))?;
	let before = limits()?;
	let observed = observed_descriptors().with_context(|| {
		format!(
			"descriptor budget unavailable at {stage}; soft={} hard={}",
			before.rlim_cur, before.rlim_max
		)
	})?;
	let required = observed
		.checked_add(additional)
		.and_then(|value| value.checked_add(TRANSIENT_RESERVE))
		.context("runtime descriptor budget overflow")?;
	let required =
		libc::rlim_t::try_from(required).context("runtime descriptor budget out of range")?;
	let detail = || {
		format!("descriptor budget at {stage}: observed_open={observed} additional={additional} transient_reserve={TRANSIENT_RESERVE} required={required} soft={} hard={}", before.rlim_cur, before.rlim_max)
	};
	if required > before.rlim_max {
		bail!(
			"{}; hard limit insufficient; no archive layout is created or resumed",
			detail()
		);
	}
	if required <= before.rlim_cur {
		return Ok(());
	}
	let requested = libc::rlimit {
		rlim_cur: required,
		rlim_max: before.rlim_max,
	};
	if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &requested) } != 0 {
		return Err(std::io::Error::last_os_error())
			.with_context(|| format!("{}; cannot raise this process's soft limit", detail()));
	}
	let after = limits().with_context(detail)?;
	if after.rlim_cur < required || after.rlim_max != before.rlim_max {
		bail!(
			"{}; limit readback changed: soft={} hard={}",
			detail(),
			after.rlim_cur,
			after.rlim_max
		);
	}
	Ok(())
}
