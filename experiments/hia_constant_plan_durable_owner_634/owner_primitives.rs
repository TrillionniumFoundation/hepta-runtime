// Extracted original physical owner primitives; original copyright and SPDX:
 // Copyright 2026 Muvon Un Limited
 // Copyright 2026 TrillionniumFoundation
 // SPDX-License-Identifier: Apache-2.0
use anyhow::{bail,Context,Result};
use std::{fs::File,path::{Path,PathBuf},io::{Read,Write}};
use serde::{Serialize,de::DeserializeOwned};
use serde_json::Value;
const OWNER_DIRECTORY:&str="hia-constant-plan-local-owners";
const MAX_OWNER_BYTES:u64=4 << 20;
pub(crate) trait LocalRecord: Serialize+DeserializeOwned {
 fn owner_key(&self)->&str;
 fn validate_original(&self)->Result<()>;
 fn validate_current(&self)->Result<()>;
}
fn sha256(raw:&[u8])->String{super::sha(raw)}
pub(crate) fn canonical(value: &Value) -> Result<Vec<u8>> {
	fn write(value: &Value, out: &mut Vec<u8>) -> Result<()> {
		match value {
			Value::Object(object) => {
				out.push(b'{');
				let mut items: Vec<_> = object.iter().collect();
				items.sort_by_key(|(left, _)| *left);
				for (index, (key, value)) in items.into_iter().enumerate() {
					if index != 0 {
						out.push(b',');
					}
					serde_json::to_writer(&mut *out, key)?;
					out.push(b':');
					write(value, out)?;
				}
				out.push(b'}');
			}
			Value::Array(array) => {
				out.push(b'[');
				for (index, value) in array.iter().enumerate() {
					if index != 0 {
						out.push(b',');
					}
					write(value, out)?;
				}
				out.push(b']');
			}
			_ => serde_json::to_writer(out, value)?,
		}
		Ok(())
	}
	let mut out = Vec::new();
	write(value, &mut out)?;
	Ok(out)
}
pub(crate) fn is_sha256(value: &str) -> bool {
	value.len() == 64
		&& value
			.bytes()
			.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
#[derive(Debug)]
pub(crate) struct OwnerLock {
	root_path: PathBuf,
	root: File,
	directory: File,
	lock: File,
	key: String,
}

#[cfg(unix)]
fn open_at(parent: &File, name: &str, flags: i32, mode: u32) -> Result<File> {
	use std::ffi::CString;
	use std::os::fd::{AsRawFd, FromRawFd};
	let name = CString::new(name).context("invalid private HIA owner name")?;
	let descriptor = unsafe {
		libc::openat(
			parent.as_raw_fd(),
			name.as_ptr(),
			flags | libc::O_CLOEXEC | libc::O_NOFOLLOW,
			// C variadic arguments require promotion when mode_t is u16 (Darwin).
			mode as libc::c_uint,
		)
	};
	if descriptor < 0 {
		return Err(std::io::Error::last_os_error().into());
	}
	Ok(unsafe { File::from_raw_fd(descriptor) })
}

#[cfg(unix)]
fn private_kind(file: &File, directory: bool) -> Result<()> {
	use std::os::unix::fs::MetadataExt;
	let info = file.metadata()?;
	if (if directory {
		!info.is_dir()
	} else {
		!info.is_file()
	}) || info.uid() != unsafe { libc::geteuid() }
		|| info.mode() & 0o7777 != if directory { 0o700 } else { 0o600 }
		|| (!directory && info.nlink() != 1)
	{
		bail!("private HIA owner storage is not an ordinary owner-private object");
	}
	Ok(())
}

#[cfg(unix)]
fn same_file(left: &File, right: &File) -> Result<bool> {
	use std::os::unix::fs::MetadataExt;
	let (one, two) = (left.metadata()?, right.metadata()?);
	Ok(one.dev() == two.dev() && one.ino() == two.ino())
}

#[cfg(unix)]
fn missing(error: &anyhow::Error) -> bool {
	error
		.downcast_ref::<std::io::Error>()
		.is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound)
}

#[cfg(unix)]
fn acquire_at(root_path: &Path, key: &str, create: bool) -> Result<Option<OwnerLock>> {
	use std::ffi::CString;
	use std::os::fd::AsRawFd;
	use std::os::unix::fs::OpenOptionsExt;
	if !key.starts_with("hia-agent-")
		|| key.len() != 74
		|| !is_sha256(&key[10..])
	{
		bail!("invalid original HIA owner key");
	}
	let root = std::fs::OpenOptions::new()
		.read(true)
		.custom_flags(libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW)
		.open(root_path)?;
	private_kind(&root, true)?;
	let directory = match open_at(
		&root,
		OWNER_DIRECTORY,
		libc::O_RDONLY | libc::O_DIRECTORY,
		0,
	) {
		Ok(directory) => directory,
		Err(error) if missing(&error) && !create => return Ok(None),
		Err(error) if missing(&error) => {
			let name = CString::new(OWNER_DIRECTORY)?;
			if unsafe { libc::mkdirat(root.as_raw_fd(), name.as_ptr(), 0o700) } < 0 {
				let error = std::io::Error::last_os_error();
				if error.kind() != std::io::ErrorKind::AlreadyExists {
					return Err(error.into());
				}
			}
			root.sync_all()?;
			open_at(
				&root,
				OWNER_DIRECTORY,
				libc::O_RDONLY | libc::O_DIRECTORY,
				0,
			)?
		}
		Err(error) => return Err(error),
	};
	private_kind(&directory, true)?;
	let name = format!("{key}.lock");
	let lock = match open_at(
		&directory,
		&name,
		libc::O_RDWR | if create { libc::O_CREAT } else { 0 },
		0o600,
	) {
		Ok(lock) => lock,
		Err(error) if missing(&error) && !create => {
			match open_at(&directory, &format!("{key}.json"), libc::O_RDONLY, 0) {
				Err(other) if missing(&other) => return Ok(None),
				_ => bail!("original HIA owner lost its immutable lock; no new admission"),
			}
		}
		Err(error) => return Err(error),
	};
	private_kind(&lock, false)?;
	if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
		return Err(std::io::Error::last_os_error().into());
	}
	directory.sync_all()?;
	let result = OwnerLock {
		root_path: root_path.to_owned(),
		root,
		directory,
		lock,
		key: key.to_owned(),
	};
	result.verify()?;
	Ok(Some(result))
}


impl OwnerLock {
	#[cfg(unix)]
	fn verify(&self) -> Result<()> {
		use std::os::unix::fs::OpenOptionsExt;
		let current = std::fs::OpenOptions::new()
			.read(true)
			.custom_flags(libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW)
			.open(&self.root_path)?;
		let directory = open_at(
			&current,
			OWNER_DIRECTORY,
			libc::O_RDONLY | libc::O_DIRECTORY,
			0,
		)?;
		let lock = open_at(&directory, &format!("{}.lock", self.key), libc::O_RDWR, 0)?;
		private_kind(&current, true)?;
		private_kind(&directory, true)?;
		private_kind(&lock, false)?;
		if !same_file(&current, &self.root)?
			|| !same_file(&directory, &self.directory)?
			|| !same_file(&lock, &self.lock)?
		{
			bail!("private original HIA owner storage was replaced");
		}
		Ok(())
	}

	#[cfg(unix)]
	fn read_record_captured_with<T: LocalRecord>(
		&self,
		before_pin: impl FnOnce() -> Result<()>,
	) -> Result<Option<(T, String)>> {
		use std::os::unix::fs::MetadataExt;
		self.verify()?;
		let mut file = match open_at(
			&self.directory,
			&format!("{}.json", self.key),
			libc::O_RDONLY | libc::O_NONBLOCK,
			0,
		) {
			Ok(file) => file,
			Err(error) if missing(&error) => return Ok(None),
			Err(error) => return Err(error),
		};
		private_kind(&file, false)?;
		let before = file.metadata()?;
		if before.len() == 0 || before.len() > MAX_OWNER_BYTES {
			bail!("original HIA binding is partial or exceeds its retained bound");
		}
		let mut bytes = Vec::new();
		(&mut file)
			.take(MAX_OWNER_BYTES + 1)
			.read_to_end(&mut bytes)?;
		let after = file.metadata()?;
		if bytes.len() as u64 != before.len()
			|| before.len() != after.len()
			|| before.mtime() != after.mtime()
			|| before.mtime_nsec() != after.mtime_nsec()
			|| before.ctime() != after.ctime()
			|| before.ctime_nsec() != after.ctime_nsec()
		{
			bail!("original HIA binding changed while observed");
		}
		before_pin()?;
		// The pathname can change after the complete read. A replacement FIFO
		// must not block before its type and held identity can be refused.
		let pinned = open_at(
			&self.directory,
			&format!("{}.json", self.key),
			libc::O_RDONLY | libc::O_NONBLOCK,
			0,
		)?;
		private_kind(&pinned, false)?;
		if !same_file(&file, &pinned)? {
			bail!("original HIA binding pathname changed");
		}
		let value: T =
			serde_json::from_slice(&bytes).context("corrupt private original HIA binding")?;
		if value.owner_key() != self.key {
			bail!("private HIA owner key differs");
		}
		value.validate_original()?;
		self.verify()?;
		Ok(Some((value, sha256(&bytes))))
	}

	#[cfg(unix)]
	pub(crate) fn publish<T: LocalRecord>(&self, owner: &T) -> Result<()> {
		self.verify()?;
		owner.validate_current()?;
		if owner.owner_key() != self.key {
			bail!("original HIA publication key differs");
		}
		let raw = serde_json::to_vec(owner)?;
		if raw.len() as u64 > MAX_OWNER_BYTES {
			bail!("complete HIA binding exceeds its retained bound");
		}
		// An incomplete create remains a refusal tombstone. Never erase it and
		// never launch before both this complete file and its directory are durable.
		let mut file = open_at(
			&self.directory,
			&format!("{}.json", self.key),
			libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
			0o600,
		)?;
		file.write_all(&raw)?;
		file.sync_all()?;
		drop(file);
		self.directory.sync_all()?;
		self.verify()
	}

}
