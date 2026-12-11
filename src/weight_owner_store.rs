// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Private directory storage for the isolated weight owner. All participating
//! writers use the directory lock. Descriptor-relative hostile same-user path
//! substitution and physical power-loss durability need separate qualification.

use super::{reject, sha256, valid_digest, Result, MAX_MODEL_BYTES};
use serde::de::DeserializeOwned;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static SEQUENCE: AtomicU64 = AtomicU64::new(0);
const MAX_RECORD_BYTES: usize = 65536;

pub(super) struct Store {
	root: PathBuf,
	identity: (u64, u64),
}

pub(super) struct OwnerLock(File);

impl Drop for OwnerLock {
	fn drop(&mut self) {
		// A simultaneous process spawn may inherit this open description until
		// exec closes it. Explicit unlock releases custody before descriptor close.
		let _ = self.0.unlock();
	}
}

impl Store {
	pub(super) fn create(root: &Path) -> Result<Self> {
		if !root.is_absolute() {
			return Err(reject("owner root must be absolute"));
		}
		fs::DirBuilder::new().mode(0o700).create(root)?;
		if let Some(parent) = root.parent() {
			File::open(parent)?.sync_all()?;
		}
		Self::open(root)
	}

	pub(super) fn open(root: &Path) -> Result<Self> {
		if !root.is_absolute() {
			return Err(reject("owner root must be absolute"));
		}
		let mut ancestor = PathBuf::new();
		for component in root.components() {
			if !matches!(component, Component::RootDir | Component::Normal(_)) {
				return Err(reject("invalid owner root component"));
			}
			ancestor.push(component.as_os_str());
			if fs::symlink_metadata(&ancestor)?.file_type().is_symlink() {
				return Err(reject("owner root contains symlink"));
			}
		}
		let meta = fs::symlink_metadata(root)?;
		if !meta.is_dir() || meta.mode() & 0o777 != 0o700 {
			return Err(reject("owner root must be a private directory"));
		}
		Ok(Self {
			root: root.to_owned(),
			identity: (meta.dev(), meta.ino()),
		})
	}

	fn root_unchanged(&self) -> Result<()> {
		let meta = fs::symlink_metadata(&self.root)?;
		if !meta.is_dir()
			|| meta.mode() & 0o777 != 0o700
			|| (meta.dev(), meta.ino()) != self.identity
		{
			return Err(reject("owner root identity changed"));
		}
		Ok(())
	}

	pub(super) fn lock(&self) -> Result<OwnerLock> {
		self.root_unchanged()?;
		let file = OpenOptions::new()
			.read(true)
			.custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
			.open(&self.root)?;
		let meta = file.metadata()?;
		if (meta.dev(), meta.ino()) != self.identity {
			return Err(reject("owner lock identity changed"));
		}
		file.try_lock().map_err(std::io::Error::other)?;
		self.root_unchanged()?;
		Ok(OwnerLock(file))
	}

	fn read(&self, name: &str, limit: usize) -> Result<Vec<u8>> {
		self.root_unchanged()?;
		let mut file = OpenOptions::new()
			.read(true)
			.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
			.open(self.root.join(name))?;
		let before = file.metadata()?;
		if !before.is_file()
			|| before.nlink() != 1
			|| before.mode() & 0o777 != 0o600
			|| before.len() > limit as u64
		{
			return Err(reject("invalid owner record type, permissions or size"));
		}
		let mut bytes = Vec::new();
		Read::by_ref(&mut file)
			.take((limit + 1) as u64)
			.read_to_end(&mut bytes)?;
		let after = file.metadata()?;
		if bytes.len() > limit
			|| before.len() != bytes.len() as u64
			|| before.mtime() != after.mtime()
			|| before.mtime_nsec() != after.mtime_nsec()
			|| before.ctime() != after.ctime()
			|| before.ctime_nsec() != after.ctime_nsec()
		{
			return Err(reject("owner record changed while reading"));
		}
		self.root_unchanged()?;
		Ok(bytes)
	}

	pub(super) fn json<T: DeserializeOwned>(&self, name: &str) -> Result<T> {
		serde_json::from_slice(&self.read(name, MAX_RECORD_BYTES)?).map_err(std::io::Error::other)
	}

	pub(super) fn exists(&self, name: &str) -> Result<bool> {
		self.root_unchanged()?;
		match fs::symlink_metadata(self.root.join(name)) {
			Ok(_) => Ok(true),
			Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
			Err(error) => Err(error),
		}
	}

	fn write_new(&self, name: &str, bytes: &[u8]) -> Result<()> {
		self.root_unchanged()?;
		let mut file = OpenOptions::new()
			.write(true)
			.create_new(true)
			.mode(0o600)
			.custom_flags(libc::O_NOFOLLOW)
			.open(self.root.join(name))?;
		file.write_all(bytes)?;
		file.sync_all()?;
		File::open(&self.root)?.sync_all()?;
		self.root_unchanged()
	}

	pub(super) fn immutable(&self, name: &str, bytes: &[u8]) -> Result<()> {
		if bytes.len() > MAX_RECORD_BYTES {
			return Err(reject("owner record exceeds limit"));
		}
		if self.exists(name)? {
			if self.read(name, MAX_RECORD_BYTES)? != bytes {
				return Err(reject("immutable owner record differs"));
			}
			return Ok(());
		}
		self.publish(name, bytes)
	}

	pub(super) fn atomic(&self, name: &str, bytes: &[u8]) -> Result<()> {
		if bytes.len() > MAX_RECORD_BYTES {
			return Err(reject("owner record exceeds limit"));
		}
		self.publish(name, bytes)
	}

	// All callers hold the directory lock (or create the directory exclusively).
	// Staging before rename keeps incomplete bytes out of immutable names after a
	// process dies during write. Orphan stage files are never trusted as records.
	fn publish(&self, name: &str, bytes: &[u8]) -> Result<()> {
		let temporary = loop {
			let candidate = format!(
				"stage-{}-{}",
				std::process::id(),
				SEQUENCE.fetch_add(1, Ordering::Relaxed)
			);
			match self.write_new(&candidate, bytes) {
				Ok(()) => break candidate,
				Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
				Err(error) => return Err(error),
			}
		};
		fs::rename(self.root.join(&temporary), self.root.join(name))?;
		File::open(&self.root)?.sync_all()?;
		self.root_unchanged()
	}

	pub(super) fn remove(&self, name: &str) -> Result<()> {
		self.root_unchanged()?;
		fs::remove_file(self.root.join(name))?;
		File::open(&self.root)?.sync_all()?;
		self.root_unchanged()
	}

	pub(super) fn put_model(&self, bytes: &[u8], identity: &str) -> Result<()> {
		valid_digest(identity)?;
		if bytes.is_empty() || bytes.len() > MAX_MODEL_BYTES || sha256(bytes) != identity {
			return Err(reject("model bytes differ from identity or exceed limit"));
		}
		let name = format!("model-{identity}");
		if self.exists(&name)? {
			if self.model(identity)? != bytes {
				return Err(reject("existing model differs"));
			}
			return Ok(());
		}
		self.publish(&name, bytes)
	}

	pub(super) fn model(&self, identity: &str) -> Result<Vec<u8>> {
		valid_digest(identity)?;
		let bytes = self.read(&format!("model-{identity}"), MAX_MODEL_BYTES)?;
		if sha256(&bytes) != identity {
			return Err(reject("immutable model digest mismatch"));
		}
		Ok(bytes)
	}
}
