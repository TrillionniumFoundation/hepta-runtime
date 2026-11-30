// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Bounded private storage for native-program intents and terminal artifacts.
//! Request intent and terminal publication are separate create-only barriers.
//! An incomplete intent is never silently re-executed or repaired.
use super::{MAX_RECEIPTS, MAX_STORE_BYTES};
use anyhow::{anyhow, bail, Context, Result};
use std::path::{Path, PathBuf};
use std::sync::{
	atomic::{AtomicU64, Ordering},
	Arc,
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;

pub(super) fn require_file(m: &std::fs::Metadata) -> Result<()> {
	#[cfg(unix)]
	{
		use std::os::unix::fs::MetadataExt;
		if !m.is_file()
			|| m.uid() != unsafe { libc::geteuid() }
			|| m.mode() & 0o777 != 0o600
			|| m.nlink() != 1
		{
			bail!("native program store requires owned private single-link regular files");
		}
		Ok(())
	}
	#[cfg(not(unix))]
	{
		let _ = m;
		bail!("native program private store requires Unix");
	}
}
pub(super) async fn require_directory(path: &Path) -> Result<()> {
	let m = tokio::fs::symlink_metadata(path).await?;
	if !m.is_dir() || m.file_type().is_symlink() {
		bail!("native program store directory is unavailable");
	}
	#[cfg(unix)]
	{
		use std::os::unix::fs::MetadataExt;
		if m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o077 != 0 {
			bail!("native program store directory is not private and owned");
		}
	}
	Ok(())
}
async fn create_directory(path: &Path) -> Result<()> {
	let mut b = tokio::fs::DirBuilder::new();
	#[cfg(unix)]
	b.mode(0o700);
	b.create(path).await?;
	require_directory(path).await
}
pub(super) async fn root(state: &Path, create: bool) -> Result<PathBuf> {
	if !state.is_absolute() {
		bail!("native program state must be an absolute administrator-configured path");
	}
	// Runtime initializes and canonicalizes its private state before tool dispatch.
	// This store must not silently create an administrator state hierarchy.
	require_directory(state).await?;
	if tokio::fs::canonicalize(state).await? != state {
		bail!("native program state must be the installed canonical directory");
	}
	let path = state.join("weight-program-receipts-v1");
	if path.ancestors().count() > 128 {
		bail!("native program durable directory ancestry exceeds its fixed bound");
	}
	if create {
		match create_directory(&path).await {
			Ok(()) => {}
			Err(e)
				if e.downcast_ref::<std::io::Error>()
					.is_some_and(|e| e.kind() == std::io::ErrorKind::AlreadyExists) => {}
			Err(e) => return Err(e),
		}
	}
	require_directory(&path).await?;
	// A visible mkdir is not yet a crash-durable parent directory entry.
	// Cover both the first creator and an observer of an existing new root,
	// including state ancestors freshly created by Runtime initialization.
	// Every open is O_DIRECTORY | O_NOFOLLOW and every fsync must succeed.
	for ancestor in path.ancestors() {
		sync_directory(ancestor).await?;
	}
	Ok(path)
}
pub(super) struct Lease<G> {
	directory: std::fs::File,
	_owner: G,
}
pub(super) async fn lock<G>(root: &Path, owner: G) -> Result<Arc<Lease<G>>> {
	let mut o = tokio::fs::OpenOptions::new();
	o.read(true);
	#[cfg(unix)]
	o.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW);
	let directory = o.open(root).await?.into_std().await;
	#[cfg(unix)]
	{
		use std::os::fd::AsRawFd;
		let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
		loop {
			if unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
				break;
			}
			let e = std::io::Error::last_os_error();
			if e.kind() != std::io::ErrorKind::WouldBlock {
				return Err(e.into());
			}
			if tokio::time::Instant::now() >= deadline {
				bail!("native program store is busy; reconcile the same request identity");
			}
			tokio::time::sleep(Duration::from_millis(20)).await;
		}
	}
	Ok(Arc::new(Lease {
		directory,
		_owner: owner,
	}))
}
pub(super) async fn stage(parent: &Path) -> Result<PathBuf> {
	static SEQUENCE: AtomicU64 = AtomicU64::new(0);
	let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
	let n = SEQUENCE.fetch_add(1, Ordering::Relaxed);
	let p = parent.join(format!(".stage-{}-{stamp:x}-{n:x}", std::process::id()));
	create_directory(&p).await?;
	Ok(p)
}
pub(super) async fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
	let mut o = tokio::fs::OpenOptions::new();
	o.write(true).create_new(true);
	#[cfg(unix)]
	o.mode(0o600).custom_flags(libc::O_NOFOLLOW);
	let mut f = o.open(path).await?;
	f.write_all(bytes).await?;
	f.sync_all().await?;
	require_file(&f.metadata().await?)
}
pub(super) async fn read_private(path: &Path, root: &Path, limit: u64) -> Result<Vec<u8>> {
	crate::mcp::rea_files::read_private_bounded(path, &[root.to_owned()], limit).await
}
pub(super) async fn exists_directory(path: &Path) -> Result<bool> {
	match require_directory(path).await {
		Ok(()) => Ok(true),
		Err(e)
			if e.downcast_ref::<std::io::Error>()
				.is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
		{
			Ok(false)
		}
		Err(e) => Err(e),
	}
}
/// Every pending stage counts. There is no automatic eviction or stale-intent repair.
pub(super) async fn quota(root: &Path, incoming: u64) -> Result<()> {
	let mut entries = tokio::fs::read_dir(root).await?;
	let mut count = 0usize;
	let mut bytes = 0u64;
	let mut files = 0usize;
	while let Some(entry) = entries.next_entry().await? {
		count += 1;
		if count >= MAX_RECEIPTS {
			bail!("native program receipt count budget exhausted");
		}
		let first = entry.path();
		require_directory(&first).await?;
		let mut dirs = vec![(first, 0usize)];
		while let Some((dir, depth)) = dirs.pop() {
			let mut members = tokio::fs::read_dir(dir).await?;
			while let Some(member) = members.next_entry().await? {
				files += 1;
				if files > MAX_RECEIPTS * 16 {
					bail!("native program store member budget exhausted");
				}
				let p = member.path();
				let m = tokio::fs::symlink_metadata(&p).await?;
				if m.is_dir() {
					if depth >= 1 {
						bail!("native program store has an unexpected nested directory");
					}
					require_directory(&p).await?;
					dirs.push((p, depth + 1));
				} else {
					require_file(&m)?;
					bytes = bytes
						.checked_add(m.len())
						.ok_or_else(|| anyhow!("native program quota overflow"))?;
					if bytes > MAX_STORE_BYTES {
						bail!("native program store byte budget exhausted");
					}
				}
			}
		}
	}
	if bytes
		.checked_add(incoming)
		.is_none_or(|v| v > MAX_STORE_BYTES)
	{
		bail!("native program reservation exceeds private store budget");
	}
	Ok(())
}
pub(super) async fn sync_directory(path: &Path) -> Result<()> {
	let mut o = tokio::fs::OpenOptions::new();
	o.read(true);
	#[cfg(unix)]
	o.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW);
	o.open(path).await?.sync_all().await?;
	Ok(())
}
/// The real blocking rename and fsync retain the same concurrency/effect lease.
/// Cancellation of its waiter cannot release admission before commit finishes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CommitPhase {
	BeforeRename,
	AfterParentSync,
}
pub(super) async fn publish<G: Send + Sync + 'static>(
	stage: &Path,
	destination: &Path,
	lease: Arc<Lease<G>>,
) -> Result<()> {
	publish_with_checkpoint(stage, destination, lease, |_| Ok(())).await
}
pub(super) async fn publish_with_checkpoint<G, C>(
	stage: &Path,
	destination: &Path,
	lease: Arc<Lease<G>>,
	checkpoint: C,
) -> Result<()>
where
	G: Send + Sync + 'static,
	C: Fn(CommitPhase) -> Result<()> + Send + 'static,
{
	#[cfg(target_os = "linux")]
	{
		if stage.parent() != destination.parent() {
			bail!("native program publication crosses its admitted parent");
		}
		let parent = stage
			.parent()
			.context("native program stage has no parent")?;
		require_directory(parent).await?;
		sync_directory(stage).await?;
		let mut o = tokio::fs::OpenOptions::new();
		o.read(true)
			.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW);
		let directory = o.open(parent).await?.into_std().await;
		let from = stage
			.file_name()
			.context("native program stage has no name")?
			.to_owned();
		let to = destination
			.file_name()
			.context("native program destination has no name")?
			.to_owned();
		tokio::task::spawn_blocking(move || -> Result<()> {
			use std::ffi::CString;
			use std::os::fd::AsRawFd;
			use std::os::unix::ffi::OsStrExt;
			let _lease = lease;
			let from = CString::new(from.as_bytes())?;
			let to = CString::new(to.as_bytes())?;
			checkpoint(CommitPhase::BeforeRename)?;
			if unsafe {
				libc::renameat2(
					directory.as_raw_fd(),
					from.as_ptr(),
					directory.as_raw_fd(),
					to.as_ptr(),
					libc::RENAME_NOREPLACE,
				)
			} != 0
			{
				return Err(std::io::Error::last_os_error())
					.context("native program create-only publication refused");
			}
			directory.sync_all()?;
			_lease.directory.sync_all()?;
			checkpoint(CommitPhase::AfterParentSync)?;
			Ok(())
		})
		.await
		.context("native program commit owner failed; original outcome is unconfirmed")?
		.context("native program commit durability unconfirmed; query only the original receipt")
	}
	#[cfg(not(target_os = "linux"))]
	{
		let _ = (stage, destination, lease, checkpoint);
		bail!("native program publication is qualified on Linux only");
	}
}
pub(super) async fn confirm<G: Send + Sync + 'static>(
	directory: &Path,
	lease: Arc<Lease<G>>,
) -> Result<()> {
	let mut o = tokio::fs::OpenOptions::new();
	o.read(true);
	#[cfg(unix)]
	o.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW);
	let directory = o.open(directory).await?.into_std().await;
	tokio::task::spawn_blocking(move || -> Result<()> {
		let lease = lease;
		directory.sync_all()?;
		lease.directory.sync_all()?;
		Ok(())
	})
	.await
	.context("native program durability confirmation owner failed")?
}

#[cfg(all(test, target_os = "linux"))]
#[path = "weight_program_store_tests.rs"]
mod tests;
