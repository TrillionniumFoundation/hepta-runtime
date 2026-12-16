// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Bounded immutable custody in a private cooperative single-writer namespace.
//! File/fsync failure is unresolved; an existing intent never authorizes relaunch.
use anyhow::{bail, Context, Result};
use serde::Serialize;
use std::os::unix::{
	fs::{MetadataExt, PermissionsExt},
	io::AsRawFd,
};
use std::path::{Component, Path};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(crate) const SMALL_CAP: usize = 65536;
pub(crate) struct Lock {
	_file: tokio::fs::File,
}
fn component(name: &str) -> Result<()> {
	if name.is_empty()
		|| name.len() > 120
		|| name == "."
		|| name == ".."
		|| !name
			.bytes()
			.all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
	{
		bail!("closed custody basename required")
	}
	Ok(())
}
pub(crate) async fn sync_dir(path: &Path) -> Result<()> {
	tokio::fs::File::open(path).await?.sync_all().await?;
	Ok(())
}
pub(crate) async fn lock(root: &Path) -> Result<Lock> {
	if !root.is_absolute()
		|| root
			.components()
			.any(|c| matches!(c, Component::ParentDir | Component::CurDir))
	{
		bail!("absolute normalized private namespace required")
	}
	let parent = root.parent().context("root parent required")?;
	if tokio::fs::canonicalize(parent).await? != parent {
		bail!("stable real parent required")
	}
	match tokio::fs::create_dir(root).await {
		Ok(()) => {
			tokio::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700)).await?;
			sync_dir(parent).await?;
		}
		Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
		Err(e) => return Err(e.into()),
	}
	let meta = tokio::fs::symlink_metadata(root).await?;
	if !meta.is_dir()
		|| meta.uid() != unsafe { libc::geteuid() }
		|| meta.mode() & 0o077 != 0
		|| tokio::fs::canonicalize(root).await? != root
	{
		bail!("owned private real namespace required")
	}
	let file = tokio::fs::OpenOptions::new()
		.read(true)
		.write(true)
		.create(true)
		.truncate(false)
		.mode(0o600)
		.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
		.open(root.join("OWNER.lock"))
		.await?;
	let meta = file.metadata().await?;
	if !meta.is_file()
		|| meta.nlink() != 1
		|| meta.uid() != unsafe { libc::geteuid() }
		|| meta.mode() & 0o077 != 0
	{
		bail!("private single-link lock required")
	}
	if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
		bail!("same-owner operation already active")
	}
	file.sync_all().await?;
	sync_dir(root).await?;
	Ok(Lock { _file: file })
}
pub(crate) async fn subdir(root: &Path, name: &str) -> Result<std::path::PathBuf> {
	component(name)?;
	let path = root.join(name);
	match tokio::fs::create_dir(&path).await {
		Ok(()) => {
			tokio::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).await?;
			sync_dir(root).await?
		}
		Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
		Err(e) => return Err(e.into()),
	}
	let m = tokio::fs::symlink_metadata(&path).await?;
	if !m.is_dir()
		|| m.uid() != unsafe { libc::geteuid() }
		|| m.mode() & 0o077 != 0
		|| tokio::fs::canonicalize(&path).await? != path
	{
		bail!("owned real subdirectory required")
	}
	Ok(path)
}
pub(crate) async fn read(path: &Path, cap: usize) -> Result<Vec<u8>> {
	let f = tokio::fs::OpenOptions::new()
		.read(true)
		.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
		.open(path)
		.await?;
	let before = f.metadata().await?;
	if !before.is_file() || before.nlink() != 1 || before.len() > cap as u64 {
		bail!("bounded single-link original required")
	}
	let mut data = Vec::with_capacity(before.len() as usize);
	let mut reader = f.take((cap + 1) as u64);
	reader.read_to_end(&mut data).await?;
	let f = reader.into_inner();
	let after = f.metadata().await?;
	if data.len() != before.len() as usize
		|| after.dev() != before.dev()
		|| after.ino() != before.ino()
		|| after.len() != before.len()
		|| after.mtime() != before.mtime()
		|| after.mtime_nsec() != before.mtime_nsec()
		|| after.ctime() != before.ctime()
		|| after.ctime_nsec() != before.ctime_nsec()
	{
		bail!("original changed while reading")
	}
	Ok(data)
}
pub(crate) async fn exists(path: &Path) -> Result<bool> {
	match tokio::fs::symlink_metadata(path).await {
		Ok(_) => Ok(true),
		Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
		Err(e) => Err(e.into()),
	}
}
pub(crate) async fn retain(root: &Path, name: &str, raw: &[u8], cap: usize) -> Result<()> {
	component(name)?;
	if raw.len() > cap {
		bail!("custody cap")
	}
	let path = root.join(name);
	match tokio::fs::OpenOptions::new()
		.write(true)
		.create_new(true)
		.mode(0o600)
		.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
		.open(&path)
		.await
	{
		Ok(mut f) => {
			f.write_all(raw).await?;
			f.sync_all().await?;
			sync_dir(root).await?
		}
		Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
			if read(&path, cap).await? != raw {
				bail!("retained original conflicts; never overwrite")
			}
		}
		Err(e) => return Err(e.into()),
	}
	Ok(())
}
pub(crate) async fn retain_json<T: Serialize>(root: &Path, name: &str, value: &T) -> Result<()> {
	let mut raw = serde_json::to_vec(value)?;
	raw.push(b'\n');
	retain(root, name, &raw, SMALL_CAP).await
}
#[cfg(test)]
#[path = "journal_tests.rs"]
mod tests;
