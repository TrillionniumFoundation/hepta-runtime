// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Descriptor-confined Linux journal IO; no model, process or native execution.
use anyhow::{anyhow, bail, Context, Result};
use std::os::{
	fd::{AsRawFd, FromRawFd},
	unix::{ffi::OsStrExt, fs::MetadataExt},
};
use std::{
	ffi::CString,
	fs::{File, Metadata},
	io::{Read, Write},
	path::{Component, Path, PathBuf},
};
pub(super) struct Directory {
	file: File,
	path: PathBuf,
}
pub(super) struct Lease {
	pub(super) dir: Directory,
}
fn component(s: &str) -> Result<CString> {
	if s.is_empty()
		|| s.len() > 200
		|| s == "."
		|| s == ".."
		|| !s
			.bytes()
			.all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
	{
		bail!("closed journal component required")
	}
	Ok(CString::new(s)?)
}
fn private_dir(m: &Metadata) -> Result<()> {
	if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o7777 != 0o700 {
		bail!("journal directory must be owned 0700")
	}
	Ok(())
}
fn private_file(m: &Metadata) -> Result<()> {
	if !m.is_file()
		|| m.uid() != unsafe { libc::geteuid() }
		|| m.mode() & 0o7777 != 0o600
		|| m.nlink() != 1
	{
		bail!("journal record must be owned single-link 0600 regular file")
	}
	Ok(())
}
fn at(d: &File, n: &str, flags: i32, mode: u32) -> Result<File> {
	let n = component(n)?;
	let fd = unsafe {
		libc::openat(
			d.as_raw_fd(),
			n.as_ptr(),
			flags | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
			mode,
		)
	};
	if fd < 0 {
		return Err(std::io::Error::last_os_error().into());
	}
	Ok(unsafe { File::from_raw_fd(fd) })
}
impl Directory {
	pub(super) fn open(path: &Path) -> Result<Self> {
		if !path.is_absolute() || path.as_os_str().as_bytes().len() > 4096 {
			bail!("absolute bounded journal path required")
		}
		let mut f = File::open("/")?;
		let mut count = 0;
		for c in path.components() {
			match c {
				Component::RootDir => {}
				Component::Normal(s) => {
					count += 1;
					if count > 128 {
						bail!("journal path component budget")
					}
					let s = CString::new(s.as_bytes())?;
					let fd = unsafe {
						libc::openat(
							f.as_raw_fd(),
							s.as_ptr(),
							libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
						)
					};
					if fd < 0 {
						return Err(std::io::Error::last_os_error())
							.context("unsafe journal directory component");
					}
					f = unsafe { File::from_raw_fd(fd) };
				}
				_ => bail!("relative or special journal component"),
			}
		}
		private_dir(&f.metadata()?)?;
		Ok(Self {
			file: f,
			path: path.to_owned(),
		})
	}
	pub(super) fn recheck(&self) -> Result<()> {
		let f = Self::open(&self.path)?;
		let a = self.file.metadata()?;
		let b = f.file.metadata()?;
		if a.dev() != b.dev() || a.ino() != b.ino() {
			bail!("journal directory name changed")
		}
		Ok(())
	}
	pub(super) fn child(&self, n: &str, create: bool) -> Result<Self> {
		self.recheck()?;
		let name = component(n)?;
		if create && unsafe { libc::mkdirat(self.file.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
			let e = std::io::Error::last_os_error();
			if e.kind() != std::io::ErrorKind::AlreadyExists {
				return Err(e.into());
			}
		}
		let f = at(&self.file, n, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
		private_dir(&f.metadata()?)?;
		if create {
			self.file.sync_all()?
		}
		let d = Self {
			file: f,
			path: self.path.join(n),
		};
		d.recheck()?;
		Ok(d)
	}
	pub(super) fn lease(self) -> Result<Lease> {
		self.recheck()?;
		if unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
			return Err(std::io::Error::last_os_error())
				.context("journal writer busy; no queued mutation");
		}
		self.recheck()?;
		Ok(Lease { dir: self })
	}
	pub(super) fn read(&self, n: &str, max: usize) -> Result<Option<Vec<u8>>> {
		self.recheck()?;
		let mut f = match at(&self.file, n, libc::O_RDONLY, 0) {
			Ok(f) => f,
			Err(e)
				if e.downcast_ref::<std::io::Error>()
					.is_some_and(|x| x.kind() == std::io::ErrorKind::NotFound) =>
			{
				return Ok(None)
			}
			Err(e) => return Err(e),
		};
		let before = f.metadata()?;
		private_file(&before)?;
		if before.len() > max as u64 {
			bail!("journal record byte limit")
		}
		let mut b = Vec::new();
		(&mut f).take(max as u64 + 1).read_to_end(&mut b)?;
		if b.len() > max {
			bail!("journal record grew")
		}
		crate::mcp::rea_files::ensure_unchanged(&before, &f.metadata()?)?;
		let again = at(&self.file, n, libc::O_RDONLY, 0)?;
		crate::mcp::rea_files::ensure_unchanged(&before, &again.metadata()?)?;
		self.recheck()?;
		Ok(Some(b))
	}
	fn temporary(&self, b: &[u8]) -> Result<String> {
		// A partial write is retained; retries cannot accumulate new temporaries.
		let n = format!(".pending-{}", super::types::sha(b));
		if let Some(saved) = self.read(&n, b.len())? {
			if saved != b {
				bail!("incomplete journal temporary requires reconciliation")
			}
			at(&self.file, &n, libc::O_RDONLY, 0)?.sync_all()?;
			return Ok(n);
		}
		let mut f = at(
			&self.file,
			&n,
			libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
			0o600,
		)?;
		private_file(&f.metadata()?)?;
		f.write_all(b)?;
		f.sync_all()?;
		Ok(n)
	}
	pub(super) fn immutable(&self, n: &str, b: &[u8]) -> Result<()> {
		if let Some(old) = self.read(n, b.len())? {
			if old != b {
				bail!("immutable journal record conflicts")
			}
			return Ok(());
		}
		let from = component(&self.temporary(b)?)?;
		let to = component(n)?;
		self.recheck()?;
		if unsafe {
			libc::renameat2(
				self.file.as_raw_fd(),
				from.as_ptr(),
				self.file.as_raw_fd(),
				to.as_ptr(),
				libc::RENAME_NOREPLACE,
			)
		} != 0
		{
			return Err(std::io::Error::last_os_error()).context("exclusive journal publication");
		}
		self.file.sync_all()?;
		if self.read(n, b.len())?.as_deref() != Some(b) {
			bail!("journal record readback differs")
		}
		Ok(())
	}
	/// The model-directory flock covers this full before/after comparison.
	/// CURRENT is the reference commit point; artifacts themselves are immutable.
	pub(super) fn compare_replace(&self, n: &str, before: &[u8], after: &[u8]) -> Result<()> {
		let old = self
			.read(n, before.len().max(after.len()))?
			.ok_or_else(|| anyhow!("CAS target absent"))?;
		if old == after {
			return Ok(());
		}
		if old != before {
			bail!("journal CAS failed")
		}
		let from = component(&self.temporary(after)?)?;
		let to = component(n)?;
		self.recheck()?;
		if unsafe {
			libc::renameat(
				self.file.as_raw_fd(),
				from.as_ptr(),
				self.file.as_raw_fd(),
				to.as_ptr(),
			)
		} != 0
		{
			return Err(std::io::Error::last_os_error()).context("atomic journal CAS");
		}
		self.file.sync_all()?;
		if self.read(n, after.len())?.as_deref() != Some(after) {
			bail!("journal CAS readback differs")
		}
		Ok(())
	}
	pub(super) fn remove_exact(&self, n: &str, b: &[u8]) -> Result<()> {
		match self.read(n, b.len())? {
			None => return Ok(()),
			Some(x) if x == b => {}
			_ => bail!("refuse removing another pending intent"),
		}
		let n = component(n)?;
		if unsafe { libc::unlinkat(self.file.as_raw_fd(), n.as_ptr(), 0) } != 0 {
			return Err(std::io::Error::last_os_error().into());
		}
		self.file.sync_all()?;
		self.recheck()
	}
	pub(super) fn names(&self, max: usize) -> Result<Vec<String>> {
		self.recheck()?;
		let mut names = Vec::new();
		for e in std::fs::read_dir(format!("/proc/self/fd/{}", self.file.as_raw_fd()))? {
			let n = e?
				.file_name()
				.into_string()
				.map_err(|_| anyhow!("non-UTF8 journal entry"))?;
			component(&n)?;
			names.push(n);
			if names.len() > max {
				bail!("journal entry limit")
			}
		}
		names.sort();
		self.recheck()?;
		Ok(names)
	}
}
