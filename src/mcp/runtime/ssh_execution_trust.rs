// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Administrator-selected trust for direct execution SSH. No connection cache is used.
use super::super::config::HostConfig;
use anyhow::{bail, Context, Result};
use std::fs::File;
use std::future::Future;
use tokio::process::Command;
use tokio::time::{timeout_at, Instant};

pub(super) struct Snapshot {
	_file: File,
	path: String,
}

impl Snapshot {
	pub(super) fn configure(&self, command: &mut Command) {
		command
			.args(["-F", "/dev/null"])
			.arg("-o")
			.arg(format!("UserKnownHostsFile={}", self.path))
			.args(["-o", "GlobalKnownHostsFile=/dev/null"])
			.args(["-o", "KnownHostsCommand=none"])
			.args(["-o", "VerifyHostKeyDNS=no"])
			.args(["-o", "UpdateHostKeys=no"])
			.args(["-o", "ControlMaster=no"])
			.args(["-o", "ControlPath=none"])
			.args(["-o", "ControlPersist=no"]);
	}
}

pub(super) async fn prepare(host: &HostConfig, deadline: Instant) -> Result<Option<Snapshot>> {
	within_deadline(deadline, prepare_selected(host)).await
}

// This is polled by the original request, not a spawned preparation task.
// Dropping the request drops its continuation: no SSH command is submitted.
// Tokio owns any already submitted filesystem operation until it completes.
async fn within_deadline<T>(deadline: Instant, work: impl Future<Output = Result<T>>) -> Result<T> {
	if Instant::now() >= deadline {
		bail!("execution SSH trust preparation exceeded original deadline");
	}
	let value = timeout_at(deadline, work)
		.await
		.context("execution SSH trust preparation exceeded original deadline")??;
	// An immediately-ready future can win timeout_at after its deadline.
	if Instant::now() >= deadline {
		bail!("execution SSH trust preparation exceeded original deadline");
	}
	Ok(value)
}

async fn prepare_selected(host: &HostConfig) -> Result<Option<Snapshot>> {
	match (&host.ssh_known_hosts_file, &host.ssh_known_hosts_sha256) {
		(None, None) => Ok(None),
		(Some(path), Some(expected)) => {
			super::super::config::validate_execution_ssh_trust(host)?;
			#[cfg(target_os = "linux")]
			{
				linux::snapshot(std::path::Path::new(path), expected)
					.await
					.map(Some)
			}
			#[cfg(not(target_os = "linux"))]
			{
				let _ = (path, expected);
				bail!("explicit execution SSH trust requires a Linux controller")
			}
		}
		_ => bail!("execution SSH known-hosts file and SHA256 must be paired"),
	}
}

#[cfg(target_os = "linux")]
mod linux {
	use super::*;
	use std::fs::Metadata;
	use std::io::SeekFrom;
	use std::os::fd::{AsRawFd, FromRawFd};
	use std::os::unix::fs::MetadataExt;
	use std::path::Path;
	use tokio::fs::{self, OpenOptions};
	use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

	const MAX_KNOWN_HOSTS_BYTES: u64 = 1024 * 1024;
	const SEALS: i32 =
		libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;

	#[derive(Debug, PartialEq, Eq)]
	struct Stamp {
		device: u64,
		inode: u64,
		uid: u32,
		mode: u32,
		nlink: u64,
		len: u64,
		mtime: (i64, i64),
		ctime: (i64, i64),
	}
	impl Stamp {
		fn new(metadata: &Metadata) -> Self {
			Self {
				device: metadata.dev(),
				inode: metadata.ino(),
				uid: metadata.uid(),
				mode: metadata.mode(),
				nlink: metadata.nlink(),
				len: metadata.len(),
				mtime: (metadata.mtime(), metadata.mtime_nsec()),
				ctime: (metadata.ctime(), metadata.ctime_nsec()),
			}
		}
	}

	fn sha256(bytes: &[u8]) -> String {
		ring::digest::digest(&ring::digest::SHA256, bytes)
			.as_ref()
			.iter()
			.map(|byte| format!("{byte:02x}"))
			.collect()
	}

	pub(super) async fn snapshot(path: &Path, expected: &str) -> Result<Snapshot> {
		let mut source = OpenOptions::new()
			.read(true)
			.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
			.open(path)
			.await
			.context("cannot open pinned execution SSH known-hosts file")?;
		let metadata = source.metadata().await?;
		let uid = unsafe { libc::geteuid() };
		if !metadata.is_file()
			|| (metadata.uid() != uid && metadata.uid() != 0)
			|| metadata.nlink() != 1
			|| metadata.mode() & 0o022 != 0
			|| metadata.len() == 0
			|| metadata.len() > MAX_KNOWN_HOSTS_BYTES
		{
			bail!("execution SSH known-hosts file has invalid ownership, mode, type, link count or size");
		}
		let stamp = Stamp::new(&metadata);
		if Stamp::new(&fs::symlink_metadata(path).await?) != stamp {
			bail!("execution SSH known-hosts path identity changed");
		}
		let mut bytes = Vec::with_capacity(metadata.len() as usize);
		(&mut source)
			.take(MAX_KNOWN_HOSTS_BYTES + 1)
			.read_to_end(&mut bytes)
			.await?;
		if bytes.len() as u64 != metadata.len()
			|| sha256(&bytes) != expected
			|| Stamp::new(&source.metadata().await?) != stamp
			|| Stamp::new(&fs::symlink_metadata(path).await?) != stamp
		{
			bail!("execution SSH known-hosts bytes or identity differ from the administrator pin");
		}
		// Await any Tokio file operation before releasing this same read descriptor.
		drop(source.into_std().await);
		let raw = unsafe {
			libc::memfd_create(
				c"hepta-execution-known-hosts".as_ptr(),
				libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
			)
		};
		if raw < 0 {
			return Err(std::io::Error::last_os_error())
				.context("cannot create immutable execution SSH trust snapshot");
		}
		// memfd_create returned a new owned descriptor, consumed exactly once.
		let file = unsafe { File::from_raw_fd(raw) };
		let mut file = tokio::fs::File::from_std(file);
		file.write_all(&bytes).await?;
		// Complete the asynchronous write before adding the immutable seals.
		file.flush().await?;
		file.seek(SeekFrom::Start(0)).await?;
		if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, SEALS) } != 0 {
			return Err(std::io::Error::last_os_error())
				.context("cannot seal execution SSH trust snapshot");
		}
		let actual_seals = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
		if actual_seals < 0 || actual_seals & SEALS != SEALS {
			bail!("execution SSH trust snapshot seals cannot be verified");
		}
		let mut copied = Vec::with_capacity(bytes.len());
		file.read_to_end(&mut copied).await?;
		if copied != bytes {
			bail!("execution SSH trust snapshot differs from pinned source bytes");
		}
		file.seek(SeekFrom::Start(0)).await?;
		file.flush().await?;
		// No asynchronous file operation remains when the child owner receives it.
		let file = file.into_std().await;
		// OpenSSH may close inherited descriptors. The original transport owner
		// retains this File while the child opens its parent's immutable fd path.
		let path = format!("/proc/{}/fd/{}", std::process::id(), file.as_raw_fd());
		Ok(Snapshot { _file: file, path })
	}
}

#[cfg(all(test, target_os = "linux"))]
#[path = "ssh_execution_trust_tests.rs"]
mod tests;
