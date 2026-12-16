// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Private, bounded files and one cooperative writer lease per ModelStore.
use anyhow::{bail, Context, Result};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

static TEMP: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
#[derive(Default)]
pub(super) struct SyncProbe {
	pub fail_once: Option<PathBuf>,
	pub calls: Vec<PathBuf>,
}

#[cfg(test)]
tokio::task_local! {
	pub(super) static SYNC_PROBE: std::sync::Arc<std::sync::Mutex<SyncProbe>>;
}

pub(super) fn normalized(path: &Path) -> Result<()> {
	let rebuilt: PathBuf = path.components().collect();
	if !path.is_absolute()
		|| path.as_os_str() != rebuilt.as_os_str()
		|| path
			.components()
			.any(|c| !matches!(c, Component::RootDir | Component::Normal(_)))
	{
		bail!("absolute normalized private path required");
	}
	Ok(())
}

fn private(meta: &std::fs::Metadata, directory: bool) -> Result<()> {
	if meta.uid() != unsafe { libc::geteuid() }
		|| meta.permissions().mode() & 0o077 != 0
		|| (directory && !meta.is_dir())
		|| (!directory && (!meta.is_file() || meta.nlink() != 1))
	{
		bail!("private owner, regular single-link file or directory required");
	}
	Ok(())
}

pub(super) async fn directory(path: &Path, create: bool) -> Result<()> {
	normalized(path)?;
	if create {
		let mut builder = tokio::fs::DirBuilder::new();
		builder.mode(0o700);
		match builder.create(path).await {
			Ok(()) => (),
			Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
			Err(e) => return Err(e.into()),
		}
	}
	let meta = tokio::fs::symlink_metadata(path).await?;
	private(&meta, true)?;
	if tokio::fs::canonicalize(path).await? != path {
		bail!("private path contains a symlink or alias");
	}
	// A durable child intent also requires its directory entry and every newly
	// created ancestor to survive a crash. Repeat on an existing directory so
	// an earlier uncertain mkdir/fsync is completed before any native effect.
	if create {
		sync_dir(path).await?;
		sync_dir(path.parent().context("private directory parent")?).await?;
	}
	Ok(())
}

pub(super) async fn exists(path: &Path) -> Result<bool> {
	match tokio::fs::symlink_metadata(path).await {
		Ok(_) => Ok(true),
		Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
		Err(e) => Err(e.into()),
	}
}

pub(super) async fn read(path: &Path, cap: usize) -> Result<Vec<u8>> {
	normalized(path)?;
	let mut file = tokio::fs::OpenOptions::new()
		.read(true)
		.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
		.open(path)
		.await?;
	let before = file.metadata().await?;
	private(&before, false)?;
	if before.len() > cap as u64 {
		bail!("bounded private file exceeded");
	}
	let mut raw = Vec::new();
	(&mut file)
		.take(cap as u64 + 1)
		.read_to_end(&mut raw)
		.await?;
	let after = file.metadata().await?;
	if raw.len() != before.len() as usize
		|| raw.len() > cap
		|| (
			before.dev(),
			before.ino(),
			before.len(),
			before.mtime(),
			before.mtime_nsec(),
			before.ctime(),
			before.ctime_nsec(),
		) != (
			after.dev(),
			after.ino(),
			after.len(),
			after.mtime(),
			after.mtime_nsec(),
			after.ctime(),
			after.ctime_nsec(),
		) {
		bail!("private file changed while reading");
	}
	Ok(raw)
}

pub(super) async fn sync_dir(root: &Path) -> Result<()> {
	#[cfg(test)]
	if let Ok(result) = SYNC_PROBE.try_with(|probe| -> Result<()> {
		let mut probe = probe
			.lock()
			.map_err(|_| anyhow::anyhow!("sync probe poisoned"))?;
		probe.calls.push(root.to_owned());
		if probe.fail_once.as_deref() == Some(root) {
			probe.fail_once = None;
			bail!("injected directory-sync failure; durability unconfirmed");
		}
		Ok(())
	}) {
		result?;
	}
	tokio::fs::OpenOptions::new()
		.read(true)
		.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
		.open(root)
		.await?
		.sync_all()
		.await?;
	Ok(())
}

/// All calls require the caller's ModelLease. A temporary file is never an
/// authority record. Rename publishes one complete record; fsync precedes ACK.
pub(super) async fn publish(path: &Path, raw: &[u8], expected: Option<&[u8]>) -> Result<()> {
	let root = path.parent().context("private publication parent")?;
	let old = if exists(path).await? {
		Some(read(path, 16777216).await?)
	} else {
		None
	};
	if old.as_deref() == Some(raw) {
		sync_dir(root).await?;
		return Ok(());
	}
	if old.as_deref() != expected {
		bail!("private compare-and-swap differs");
	}
	let name = format!(
		".pending-{}-{}",
		std::process::id(),
		TEMP.fetch_add(1, Ordering::Relaxed)
	);
	let temp = root.join(name);
	let mut file = tokio::fs::OpenOptions::new()
		.write(true)
		.create_new(true)
		.mode(0o600)
		.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
		.open(&temp)
		.await?;
	file.write_all(raw).await?;
	file.sync_all().await?;
	drop(file);
	// The held lease excludes all supported writers; recheck after awaits.
	let current = if exists(path).await? {
		Some(read(path, 16777216).await?)
	} else {
		None
	};
	if current.as_deref() != expected {
		bail!("private compare-and-swap changed before rename");
	}
	tokio::fs::rename(&temp, path).await?;
	sync_dir(root).await?;
	if read(path, 16777216).await? != raw {
		bail!("private publication verification differs");
	}
	Ok(())
}

pub(super) async fn retain(root: &Path, name: &str, raw: &[u8]) -> Result<()> {
	if name.is_empty()
		|| name.len() > 120
		|| name
			.bytes()
			.any(|b| !(b.is_ascii_alphanumeric() || b"._-".contains(&b)))
	{
		bail!("private fixed record name required");
	}
	let path = root.join(name);
	if exists(&path).await? {
		if read(&path, 16777216).await? != raw {
			bail!("immutable record changed");
		}
		return Ok(());
	}
	publish(&path, raw, None).await
}

pub(super) struct ModelLease {
	file: std::fs::File,
	pub root: PathBuf,
	identity: (u64, u64),
	root_identity: (u64, u64),
}

impl ModelLease {
	pub async fn acquire(root: &Path) -> Result<Self> {
		directory(root, true).await?;
		let root_meta = tokio::fs::symlink_metadata(root).await?;
		let file = tokio::fs::OpenOptions::new()
			.read(true)
			.write(true)
			.create(true)
			.truncate(false)
			.mode(0o600)
			.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
			.open(root.join("WRITER.lock"))
			.await?;
		let meta = file.metadata().await?;
		private(&meta, false)?;
		let file = file.into_std().await;
		if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
			bail!("WSP_MODEL writer busy; observe the original transaction");
		}
		Ok(Self {
			file,
			root: root.to_owned(),
			identity: (meta.dev(), meta.ino()),
			root_identity: (root_meta.dev(), root_meta.ino()),
		})
	}

	/// Called synchronously at the existing Runtime's final spawn boundary.
	pub fn check(&self, files: &[(PathBuf, String)]) -> Result<()> {
		let m = self.file.metadata()?;
		let p = std::fs::symlink_metadata(self.root.join("WRITER.lock"))?;
		let root = std::fs::symlink_metadata(&self.root)?;
		private(&root, true)?;
		private(&m, false)?;
		if self.identity != (p.dev(), p.ino())
			|| self.identity != (m.dev(), m.ino())
			|| self.root_identity != (root.dev(), root.ino())
			|| std::fs::canonicalize(&self.root)?.as_os_str() != self.root.as_os_str()
		{
			bail!("ModelStore writer identity changed");
		}
		for (path, expected) in files {
			let mut f = std::fs::OpenOptions::new()
				.read(true)
				.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
				.open(path)?;
			private(&f.metadata()?, false)?;
			let mut raw = Vec::new();
			std::io::Read::read_to_end(&mut std::io::Read::take(&mut f, 262145), &mut raw)?;
			if raw.len() > 262144 || super::super::artifact::sha(&raw) != *expected {
				bail!("ModelStore final-use commitment differs");
			}
		}
		Ok(())
	}
}
