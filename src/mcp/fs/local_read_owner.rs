// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Private ownership receipts for Mac readonly helpers. No source payload is stored.
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProcessIdentity {
	pub pid: u32,
	pub parent_pid: u32,
	pub pgid: u32,
	pub uid: u32,
	pub started_seconds: u64,
	pub started_microseconds: u64,
}

pub(super) fn identity(pid: u32) -> Result<Option<ProcessIdentity>> {
	let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::uninit();
	let size = std::mem::size_of::<libc::proc_bsdinfo>();
	let got = unsafe {
		libc::proc_pidinfo(
			pid as i32,
			libc::PROC_PIDTBSDINFO,
			0,
			info.as_mut_ptr().cast(),
			size as i32,
		)
	};
	if got == 0 {
		let error = std::io::Error::last_os_error();
		if error.raw_os_error() == Some(libc::ESRCH) {
			return Ok(None);
		}
		return Err(error).context("cannot inspect readonly helper process identity");
	}
	if got as usize != size {
		bail!("incomplete readonly helper process identity");
	}
	let info = unsafe { info.assume_init() };
	Ok(Some(ProcessIdentity {
		pid: info.pbi_pid,
		parent_pid: info.pbi_ppid,
		pgid: info.pbi_pgid,
		uid: info.pbi_uid,
		started_seconds: info.pbi_start_tvsec,
		started_microseconds: info.pbi_start_tvusec,
	}))
}

pub(super) fn same_process(one: &ProcessIdentity, other: &ProcessIdentity) -> bool {
	(
		one.pid,
		one.pgid,
		one.uid,
		one.started_seconds,
		one.started_microseconds,
	) == (
		other.pid,
		other.pgid,
		other.uid,
		other.started_seconds,
		other.started_microseconds,
	)
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Intent {
	pub version: u8,
	pub nonce: String,
	pub request_sha256: String,
	pub controller: ProcessIdentity,
	pub domain: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Unknown {
	pub version: u8,
	pub pid: u32,
	pub process: Option<ProcessIdentity>,
	pub kill_sent: bool,
	pub wait_confirmed: bool,
	pub request_replay_authorized: bool,
}

pub(super) struct Store {
	dir: File,
	access: File,
	path: PathBuf,
}

struct AccessGuard<'a>(&'a File);
impl Drop for AccessGuard<'_> {
	fn drop(&mut self) {
		unsafe {
			libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
		}
	}
}

fn cstring(value: &[u8]) -> Result<std::ffi::CString> {
	std::ffi::CString::new(value).context("invalid readonly ownership path")
}

fn directory(path: &Path) -> Result<File> {
	if !path.is_absolute() {
		bail!("readonly ownership root must be absolute");
	}
	let mut current = File::open("/")?;
	for component in path.components() {
		let Component::Normal(name) = component else {
			if matches!(component, Component::RootDir | Component::CurDir) {
				continue;
			}
			bail!("invalid readonly ownership ancestor");
		};
		let name = cstring(name.as_bytes())?;
		let fd = unsafe {
			libc::openat(
				current.as_raw_fd(),
				name.as_ptr(),
				libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
			)
		};
		if fd < 0 {
			return Err(std::io::Error::last_os_error())
				.context("cannot pin readonly ownership ancestor");
		}
		current = unsafe { File::from_raw_fd(fd) };
	}
	Ok(current)
}

impl Store {
	pub fn open(root: &Path) -> Result<Self> {
		let parent = directory(root)?;
		let name = cstring(b"mac-readonly-owners-v1")?;
		if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } != 0
			&& std::io::Error::last_os_error().raw_os_error() != Some(libc::EEXIST)
		{
			return Err(std::io::Error::last_os_error())
				.context("cannot create readonly ownership directory");
		}
		parent.sync_all()?;
		let fd = unsafe {
			libc::openat(
				parent.as_raw_fd(),
				name.as_ptr(),
				libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
			)
		};
		if fd < 0 {
			return Err(std::io::Error::last_os_error())
				.context("cannot open readonly ownership directory");
		}
		let dir = unsafe { File::from_raw_fd(fd) };
		let info = dir.metadata()?;
		if info.uid() != unsafe { libc::geteuid() } || info.mode() & 0o077 != 0 {
			bail!("readonly ownership directory is not private and owned");
		}
		let path = root.join("mac-readonly-owners-v1");
		let access_name = cstring(b"access.lock")?;
		let fd = unsafe {
			libc::openat(
				dir.as_raw_fd(),
				access_name.as_ptr(),
				libc::O_RDWR
					| libc::O_CREAT | libc::O_NOFOLLOW
					| libc::O_CLOEXEC
					| libc::O_NONBLOCK,
				0o600,
			)
		};
		if fd < 0 {
			return Err(std::io::Error::last_os_error())
				.context("cannot open readonly transaction lock");
		}
		let access = unsafe { File::from_raw_fd(fd) };
		let info = access.metadata()?;
		if !info.is_file()
			|| info.uid() != unsafe { libc::geteuid() }
			|| info.nlink() != 1
			|| info.mode() & 0o077 != 0
			|| info.len() != 0
		{
			bail!("invalid readonly ownership transaction lock");
		}
		access.sync_all()?;
		dir.sync_all()?;
		Ok(Self { dir, access, path })
	}

	/// The in-process owner mutex cannot serialize another controller's writes.
	/// Cover publication, namespace snapshots and retirement with the same held
	/// lock inode, so another process never interprets an in-progress stage file.
	pub fn transaction<T>(&self, operation: impl FnOnce(&Self) -> Result<T>) -> Result<T> {
		let started = std::time::Instant::now();
		loop {
			if unsafe { libc::flock(self.access.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
				break;
			}
			let error = std::io::Error::last_os_error();
			if error.kind() != std::io::ErrorKind::WouldBlock
				&& error.kind() != std::io::ErrorKind::Interrupted
			{
				return Err(error).context("cannot acquire readonly ownership transaction");
			}
			if started.elapsed() >= std::time::Duration::from_secs(2) {
				bail!("readonly ownership transaction exceeded its acquisition deadline");
			}
			std::thread::sleep(std::time::Duration::from_millis(5));
		}
		let _access = AccessGuard(&self.access);
		self.check_path()?;
		let held = self.access.metadata()?;
		let current = std::fs::symlink_metadata(self.path.join("access.lock"))?;
		if !current.is_file()
			|| (
				held.dev(),
				held.ino(),
				held.uid(),
				held.mode(),
				held.nlink(),
				held.len(),
			) != (
				current.dev(),
				current.ino(),
				current.uid(),
				current.mode(),
				current.nlink(),
				current.len(),
			) {
			bail!("readonly ownership transaction lock identity changed");
		}
		let result = operation(self);
		self.check_path()?;
		result
	}

	fn check_path(&self) -> Result<()> {
		let path = std::fs::symlink_metadata(&self.path)?;
		let held = self.dir.metadata()?;
		if !path.is_dir()
			|| (path.dev(), path.ino(), path.uid(), path.mode())
				!= (held.dev(), held.ino(), held.uid(), held.mode())
		{
			bail!("readonly ownership directory identity changed");
		}
		Ok(())
	}

	pub fn write<T: Serialize>(&self, name: &str, value: &T) -> Result<()> {
		self.check_path()?;
		let final_name = cstring(name.as_bytes())?;
		let temporary = cstring(format!(".{name}.stage").as_bytes())?;
		let fd = unsafe {
			libc::openat(
				self.dir.as_raw_fd(),
				temporary.as_ptr(),
				libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
				0o600,
			)
		};
		if fd < 0 {
			return Err(std::io::Error::last_os_error())
				.context("cannot create readonly ownership receipt");
		}
		let mut file = unsafe { File::from_raw_fd(fd) };
		let bytes = serde_json::to_vec(value)?;
		if bytes.len() > 16 * 1024 {
			bail!("readonly ownership receipt exceeds its bound");
		}
		file.write_all(&bytes)?;
		file.sync_all()?;
		if unsafe {
			libc::renameatx_np(
				self.dir.as_raw_fd(),
				temporary.as_ptr(),
				self.dir.as_raw_fd(),
				final_name.as_ptr(),
				libc::RENAME_EXCL,
			)
		} != 0
		{
			return Err(std::io::Error::last_os_error())
				.context("cannot publish readonly ownership receipt");
		}
		self.dir.sync_all()?;
		self.check_path()
	}

	fn read<T: for<'de> Deserialize<'de>>(&self, name: &str) -> Result<T> {
		let name = cstring(name.as_bytes())?;
		let fd = unsafe {
			libc::openat(
				self.dir.as_raw_fd(),
				name.as_ptr(),
				libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
			)
		};
		if fd < 0 {
			return Err(std::io::Error::last_os_error())
				.context("cannot open readonly ownership receipt");
		}
		let file = unsafe { File::from_raw_fd(fd) };
		let before = file.metadata()?;
		if !before.is_file()
			|| before.nlink() != 1
			|| before.uid() != unsafe { libc::geteuid() }
			|| before.mode() & 0o077 != 0
			|| before.len() > 16 * 1024
		{
			bail!("invalid readonly ownership receipt");
		}
		let mut bytes = Vec::new();
		(&file).take(16 * 1024 + 1).read_to_end(&mut bytes)?;
		let after = file.metadata()?;
		if (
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
		) || bytes.len() as u64 != before.len()
		{
			bail!("readonly ownership receipt changed during read");
		}
		Ok(serde_json::from_slice(&bytes)?)
	}

	pub fn retire(&self, nonce: &str) -> Result<()> {
		self.check_path()?;
		for suffix in ["unknown", "child", "intent"] {
			let name = cstring(format!("{nonce}.{suffix}.json").as_bytes())?;
			if unsafe { libc::unlinkat(self.dir.as_raw_fd(), name.as_ptr(), 0) } != 0
				&& std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOENT)
			{
				return Err(std::io::Error::last_os_error())
					.context("cannot retire readonly ownership receipt");
			}
		}
		self.dir.sync_all()?;
		self.check_path()
	}

	/// Existing live controllers keep their readers. An abandoned live helper or
	/// explicit unresolved retirement blocks the backend until its exact birth
	/// identity is observed gone. No historical helper is signalled here.
	pub fn reconcile(&self) -> Result<bool> {
		self.check_path()?;
		let names = std::fs::read_dir(&self.path)?
			.map(|entry| {
				entry?
					.file_name()
					.into_string()
					.map_err(|_| anyhow::anyhow!("invalid ownership receipt name"))
			})
			.collect::<Result<std::collections::HashSet<_>>>()?;
		let mut blocked = false;
		for name in &names {
			if name == "access.lock" {
				continue;
			}
			let Some(nonce) = name.strip_suffix(".intent.json") else {
				if !name.ends_with(".child.json") && !name.ends_with(".unknown.json") {
					bail!("incomplete or unexpected readonly ownership receipt");
				}
				continue;
			};
			if nonce.len() != 64
				|| !nonce
					.bytes()
					.all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
			{
				bail!("invalid readonly ownership nonce");
			}
			let intent: Intent = self.read(name)?;
			if intent.version != 1
				|| intent.nonce != nonce
				|| intent.domain != "mac-local-readonly"
				|| intent.request_sha256.len() != 64
			{
				bail!("readonly ownership identity mismatch");
			}
			let child_name = format!("{nonce}.child.json");
			let unknown_name = format!("{nonce}.unknown.json");
			let controller_live = identity(intent.controller.pid)?
				.is_some_and(|current| same_process(&current, &intent.controller));
			let unknown: Option<Unknown> = if names.contains(&unknown_name) {
				let value: Unknown = self.read(&unknown_name)?;
				if value.version != 1
					|| value.pid == 0
					|| value.wait_confirmed
					|| value.request_replay_authorized
				{
					bail!("invalid readonly unresolved-retirement receipt");
				}
				Some(value)
			} else {
				None
			};
			if names.contains(&child_name) {
				let child: ProcessIdentity = self.read(&child_name)?;
				if unknown.as_ref().is_some_and(|unknown| {
					unknown.pid != child.pid
						|| unknown
							.process
							.as_ref()
							.is_some_and(|process| !same_process(process, &child))
				}) {
					bail!("readonly unresolved-retirement identity mismatch");
				}
				if !identity(child.pid)?.is_some_and(|current| same_process(&current, &child)) {
					self.retire(nonce)?;
				} else if !controller_live || unknown.is_some() {
					let mut status = 0;
					let reaped = controller_live
						&& intent.controller.pid == std::process::id()
						&& unsafe { libc::waitpid(child.pid as i32, &mut status, libc::WNOHANG) }
							== child.pid as i32;
					if reaped {
						self.retire(nonce)?;
					} else {
						blocked = true;
					}
				}
			} else if let Some(unknown) = unknown {
				// No birth record was admitted, so never signal a PID from this
				// incomplete receipt. Conservatively retain it while the PID exists.
				if identity(unknown.pid)?.is_some() {
					blocked = true;
				} else {
					self.retire(nonce)?;
				}
			} else if !controller_live {
				// No admitted target request was sent before the durable child record.
				self.retire(nonce)?;
			}
		}
		for name in &names {
			if let Some(nonce) = name
				.strip_suffix(".child.json")
				.or_else(|| name.strip_suffix(".unknown.json"))
			{
				if !names.contains(&format!("{nonce}.intent.json")) {
					bail!("readonly helper has no original intent");
				}
			}
		}
		self.check_path()?;
		Ok(blocked)
	}
}
