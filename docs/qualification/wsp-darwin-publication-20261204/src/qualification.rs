// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Storage qualification with synthetic bytes, not a model-quality experiment.

use std::ffi::{CStr, CString};
use std::fs::{self, File, Metadata};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Component, Path};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::weight_atomic_publish::{
	clear_directory_errno, rename_exclusive_at, require_private_descriptor,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const MAX_BYTES: usize = 64 * 1024;

fn require(condition: bool, message: &str) -> Result<()> {
	if condition {
		Ok(())
	} else {
		Err(message.into())
	}
}

fn name(value: &str) -> Result<CString> {
	require(
		!value.is_empty() && !value.contains('/') && value != "..",
		"invalid single component",
	)?;
	Ok(CString::new(value)?)
}

fn open_at(dir: &File, component: &str, flags: i32) -> Result<File> {
	let component = name(component)?;
	let fd = unsafe {
		libc::openat(
			dir.as_raw_fd(),
			component.as_ptr(),
			flags | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
			0o600 as libc::c_int,
		)
	};
	if fd < 0 {
		return Err(io::Error::last_os_error().into());
	}
	Ok(unsafe { File::from_raw_fd(fd) })
}

fn owned_dir(file: &File) -> Result<()> {
	let m = file.metadata()?;
	require(
		m.is_dir() && m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o777 == 0o700,
		"directory must be owned mode 0700",
	)?;
	require_private_descriptor(file)?;
	Ok(())
}

fn owned_file(m: &Metadata) -> Result<()> {
	require(
		m.is_file()
			&& m.uid() == unsafe { libc::geteuid() }
			&& m.mode() & 0o777 == 0o600
			&& m.nlink() == 1,
		"file must be owned, regular, single-linked mode 0600",
	)
}

fn same_inode(a: &Metadata, b: &Metadata) -> bool {
	a.dev() == b.dev() && a.ino() == b.ino()
}

fn unchanged(a: &Metadata, b: &Metadata) -> Result<()> {
	require(
		same_inode(a, b)
			&& a.len() == b.len()
			&& a.mode() == b.mode()
			&& a.uid() == b.uid()
			&& a.gid() == b.gid()
			&& a.nlink() == b.nlink()
			&& a.mtime() == b.mtime()
			&& a.mtime_nsec() == b.mtime_nsec()
			&& a.ctime() == b.ctime()
			&& a.ctime_nsec() == b.ctime_nsec(),
		"source descriptor metadata changed",
	)
}

fn absolute_directory(path: &Path) -> Result<File> {
	require(
		path.is_absolute() && path.as_os_str().as_bytes().len() <= 4096,
		"bounded absolute path required",
	)?;
	let mut current = File::open("/")?;
	let mut count = 0;
	for component in path.components() {
		match component {
			Component::RootDir => {}
			Component::Normal(part) => {
				count += 1;
				require(count <= 128, "component limit exceeded")?;
				let part = part.to_str().ok_or("non-UTF8 qualification component")?;
				current = open_at(&current, part, libc::O_RDONLY | libc::O_DIRECTORY)?;
			}
			_ => return Err("special path component rejected".into()),
		}
	}
	owned_dir(&current)?;
	Ok(current)
}

fn check_root(path: &Path, pinned: &File) -> Result<()> {
	let current = absolute_directory(path)?;
	require(
		same_inode(&current.metadata()?, &pinned.metadata()?),
		"root pathname rebound",
	)
}

fn mkdir_at(dir: &File, component: &str) -> Result<File> {
	let c = name(component)?;
	let result = unsafe { libc::mkdirat(dir.as_raw_fd(), c.as_ptr(), 0o700) };
	if result != 0 {
		return Err(io::Error::last_os_error().into());
	}
	let file = open_at(dir, component, libc::O_RDONLY | libc::O_DIRECTORY)?;
	owned_dir(&file)?;
	Ok(file)
}

fn digest(bytes: &[u8]) -> String {
	Sha256::digest(bytes)
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect()
}

fn read_checked(dir: &File, component: &str) -> Result<(Vec<u8>, File, Metadata)> {
	let mut file = open_at(dir, component, libc::O_RDONLY)?;
	let before = file.metadata()?;
	owned_file(&before)?;
	require_private_descriptor(&file)?;
	require(
		before.len() <= MAX_BYTES as u64,
		"member exceeds byte quota",
	)?;
	let mut bytes = Vec::new();
	Read::by_ref(&mut file)
		.take(MAX_BYTES as u64 + 1)
		.read_to_end(&mut bytes)?;
	require(bytes.len() <= MAX_BYTES, "read exceeds byte quota")?;
	unchanged(&before, &file.metadata()?)?;
	let current = open_at(dir, component, libc::O_RDONLY)?;
	unchanged(&before, &current.metadata()?)?;
	Ok((bytes, file, before))
}

fn optional(dir: &File, component: &str) -> Result<Option<Vec<u8>>> {
	match read_checked(dir, component) {
		Ok((bytes, _, _)) => Ok(Some(bytes)),
		Err(error)
			if error
				.downcast_ref::<io::Error>()
				.is_some_and(|e| e.kind() == io::ErrorKind::NotFound) =>
		{
			Ok(None)
		}
		Err(error) => Err(error),
	}
}

fn checkpoint(point: &str) -> Result<()> {
	if std::env::var("Q_ERROR_AT").ok().as_deref() == Some(point) {
		let errno = if point == "rename" {
			libc::ENOTSUP
		} else {
			libc::EIO
		};
		return Err(io::Error::from_raw_os_error(errno).into());
	}
	if std::env::var("Q_KILL_AT").ok().as_deref() == Some(point) {
		unsafe {
			libc::kill(libc::getpid(), libc::SIGKILL);
		}
		return Err("SIGKILL unexpectedly returned".into());
	}
	if std::env::var("Q_PAUSE_AT").ok().as_deref() == Some(point) {
		println!("{}", json!({"paused": point}));
		io::stdout().flush()?;
		let mut line = String::new();
		io::stdin().read_line(&mut line)?;
		require(
			line.trim() == "resume",
			"qualification pause requires resume",
		)?;
	}
	Ok(())
}

fn sync(file: &File, point: &str) -> Result<()> {
	checkpoint(point)?;
	file.sync_all()?;
	Ok(())
}

fn rename(dir: &File, from: &str, to: &str) -> Result<()> {
	rename_exclusive_at(dir.as_raw_fd(), &name(from)?, dir.as_raw_fd(), &name(to)?)?;
	Ok(())
}

fn record(dir: &File, component: &str, bytes: &[u8]) -> Result<()> {
	if let Some(existing) = optional(dir, component)? {
		require(
			existing == bytes,
			"retained record differs from identical request",
		)?;
		dir.sync_all()?;
		return Ok(());
	}
	let pending = format!(".pending-{component}-{}", std::process::id());
	let mut file = open_at(dir, &pending, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL)?;
	owned_file(&file.metadata()?)?;
	file.write_all(bytes)?;
	file.sync_all()?;
	drop(file);
	rename(dir, &pending, component)?;
	dir.sync_all()?;
	require(
		optional(dir, component)?.as_deref() == Some(bytes),
		"record readback differs",
	)
}

fn names(dir: &File, limit: usize) -> Result<Vec<String>> {
	struct Stream(*mut libc::DIR);
	impl Drop for Stream {
		fn drop(&mut self) {
			unsafe {
				libc::closedir(self.0);
			}
		}
	}
	let fd = open_at(dir, ".", libc::O_RDONLY | libc::O_DIRECTORY)?.into_raw_fd();
	let raw = unsafe { libc::fdopendir(fd) };
	if raw.is_null() {
		let error = io::Error::last_os_error();
		unsafe {
			libc::close(fd);
		}
		return Err(error.into());
	}
	let stream = Stream(raw);
	let mut result = Vec::new();
	loop {
		clear_directory_errno();
		let entry = unsafe { libc::readdir(stream.0) };
		if entry.is_null() {
			let error = io::Error::last_os_error();
			if error.raw_os_error() != Some(0) {
				return Err(error.into());
			}
			break;
		}
		let component = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }
			.to_str()?
			.to_owned();
		if component == "." || component == ".." {
			continue;
		}
		result.push(component);
		require(result.len() <= limit, "directory count quota exceeded")?;
	}
	result.sort();
	Ok(result)
}

fn bytes(patched: bool) -> Vec<u8> {
	let mut data: Vec<u8> = (0..16384).map(|i| ((i * 73 + 19) % 256) as u8).collect();
	if patched {
		data[4096..4104].copy_from_slice(&[0, 0, 128, 63, 0, 0, 0, 64]);
	}
	data
}

pub(crate) fn prepare(path: &Path) -> Result<Value> {
	fs::DirBuilder::new().mode(0o700).create(path)?;
	let root = absolute_directory(path)?;
	let mut source = open_at(
		&root,
		"source.bin",
		libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
	)?;
	source.write_all(&bytes(false))?;
	source.sync_all()?;
	let artifacts = mkdir_at(&root, "artifacts")?;
	artifacts.sync_all()?;
	let journal = mkdir_at(&root, "journal")?;
	journal.sync_all()?;
	root.sync_all()?;
	Ok(
		json!({"prepared":true,"source_sha256":digest(&bytes(false)),"target_sha256":digest(&bytes(true)),"synthetic_storage_fixture":true}),
	)
}

fn verify_artifact(dir: &File, key: &str, manifest: &[u8], target: &[u8]) -> Result<()> {
	let artifact = open_at(dir, key, libc::O_RDONLY | libc::O_DIRECTORY)?;
	owned_dir(&artifact)?;
	require(
		names(&artifact, 2)? == ["manifest.json", "model.bin"],
		"unexpected artifact members",
	)?;
	require(
		optional(&artifact, "manifest.json")?.as_deref() == Some(manifest),
		"artifact manifest changed",
	)?;
	let (actual, _, _) = read_checked(&artifact, "model.bin")?;
	require(
		actual == target && digest(&actual) == digest(target),
		"artifact complete bytes/hash changed",
	)
}

pub(crate) fn transaction(path: &Path, restore: bool) -> Result<Value> {
	let root = absolute_directory(path)?;
	let artifacts = open_at(&root, "artifacts", libc::O_RDONLY | libc::O_DIRECTORY)?;
	let journal = open_at(&root, "journal", libc::O_RDONLY | libc::O_DIRECTORY)?;
	owned_dir(&artifacts)?;
	owned_dir(&journal)?;
	if unsafe { libc::flock(artifacts.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
		return Err(io::Error::last_os_error().into());
	}
	checkpoint("locked")?;
	require(
		names(&artifacts, 16)?.len() < 16,
		"artifact quota exhausted",
	)?;
	let source_dir = if restore {
		open_at(&artifacts, "patch-v1", libc::O_RDONLY | libc::O_DIRECTORY)?
	} else {
		root.try_clone()?
	};
	let source_name = if restore { "model.bin" } else { "source.bin" };
	let (source, source_fd, before) = read_checked(&source_dir, source_name)?;
	require(
		source == bytes(restore),
		"source hash differs from sealed synthetic fixture",
	)?;
	checkpoint("source_read")?;
	unchanged(&before, &source_fd.metadata()?)?;
	let target = bytes(!restore);
	let key = if restore { "restore-v1" } else { "patch-v1" };
	let manifest = serde_json::to_vec(
		&json!({"schema":"qualification.atomic.synthetic.v1","key":key,
		"source_sha256":digest(&source),"target_sha256":digest(&target),"bytes":target.len(),
		"edit_byte_range":[4096,4104],"restore":restore,"live_pointer_modified":false}),
	)?;
	let intent_name = format!("{key}-intent.json");
	let complete_name = format!("{key}-complete.json");
	record(&journal, &intent_name, &manifest)?;
	checkpoint("after_intent")?;
	let completed = optional(&journal, &complete_name)?.is_some();
	let existing = match open_at(&artifacts, key, libc::O_RDONLY | libc::O_DIRECTORY) {
		Ok(file) => {
			owned_dir(&file)?;
			true
		}
		Err(error)
			if error
				.downcast_ref::<io::Error>()
				.is_some_and(|e| e.kind() == io::ErrorKind::NotFound) =>
		{
			false
		}
		Err(error) => return Err(error),
	};
	require(
		!completed || existing,
		"completed artifact missing; recreation forbidden",
	)?;
	if existing {
		verify_artifact(&artifacts, key, &manifest, &target)?;
	} else {
		let stage_name = format!(".pending-{key}-{}", std::process::id());
		let stage = mkdir_at(&artifacts, &stage_name)?;
		let mut model = open_at(
			&stage,
			"model.bin",
			libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
		)?;
		model.write_all(&target)?;
		sync(&model, "model_sync")?;
		checkpoint("after_model")?;
		let mut file = open_at(
			&stage,
			"manifest.json",
			libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
		)?;
		file.write_all(&manifest)?;
		sync(&file, "manifest_sync")?;
		checkpoint("after_manifest")?;
		sync(&stage, "stage_sync")?;
		checkpoint("after_stage_sync")?;
		checkpoint("before_rename")?;
		check_root(path, &root)?;
		unchanged(&before, &source_fd.metadata()?)?;
		checkpoint("rename")?;
		rename(&artifacts, &stage_name, key)?;
		checkpoint("after_rename")?;
	}
	sync(&artifacts, "published_sync")?;
	checkpoint("after_publish_sync")?;
	verify_artifact(&artifacts, key, &manifest, &target)?;
	unchanged(&before, &source_fd.metadata()?)?;
	check_root(path, &root)?;
	let current_artifacts = open_at(&root, "artifacts", libc::O_RDONLY | libc::O_DIRECTORY)?;
	let current_journal = open_at(&root, "journal", libc::O_RDONLY | libc::O_DIRECTORY)?;
	require(
		same_inode(&artifacts.metadata()?, &current_artifacts.metadata()?)
			&& same_inode(&journal.metadata()?, &current_journal.metadata()?),
		"owner subdirectory rebound",
	)?;
	checkpoint("complete")?;
	record(&journal, &complete_name, &manifest)?;
	checkpoint("after_complete")?;
	Ok(
		json!({"ok":true,"artifact":key,"reused":existing,"recovered_publication":existing&&!completed,
		"source_sha256":digest(&source),"target_sha256":digest(&target),"restored_original":restore,
		"full_bytes_verified":true,"live_pointer_modified":false,"synthetic_storage_fixture":true}),
	)
}

fn create_bytes(dir: &File, component: &str, data: &[u8]) -> Result<()> {
	let mut file = open_at(
		dir,
		component,
		libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
	)?;
	file.write_all(data)?;
	file.sync_all()?;
	Ok(())
}

pub(crate) fn microtests(path: &Path) -> Result<Value> {
	fs::DirBuilder::new().mode(0o700).create(path)?;
	let root = absolute_directory(path)?;
	let mut checks = Vec::new();
	create_bytes(&root, "source", b"source remains")?;
	create_bytes(&root, "destination", b"destination remains")?;
	let error = rename(&root, "source", "destination")
		.err()
		.ok_or("existing file replaced")?;
	require(
		error
			.downcast_ref::<io::Error>()
			.and_then(|e| e.raw_os_error())
			== Some(libc::EEXIST),
		"collision did not return EEXIST",
	)?;
	require(
		read_checked(&root, "source")?.0 == b"source remains"
			&& read_checked(&root, "destination")?.0 == b"destination remains",
		"collision changed bytes",
	)?;
	checks.push("existing_file_EEXIST_both_hashes_preserved");
	let left = mkdir_at(&root, "left")?;
	let right = mkdir_at(&root, "right")?;
	create_bytes(&left, "member", b"left")?;
	create_bytes(&right, "member", b"right")?;
	let error = rename(&root, "left", "right")
		.err()
		.ok_or("existing directory replaced")?;
	require(
		error
			.downcast_ref::<io::Error>()
			.and_then(|e| e.raw_os_error())
			== Some(libc::EEXIST),
		"directory collision did not return EEXIST",
	)?;
	require(
		read_checked(&left, "member")?.0 == b"left"
			&& read_checked(&right, "member")?.0 == b"right",
		"directory collision changed bytes",
	)?;
	checks.push("existing_directory_EEXIST_contents_preserved");
	std::os::unix::fs::symlink("destination", path.join("symlink"))?;
	require(
		rename(&root, "source", "symlink").is_err(),
		"symlink destination replaced",
	)?;
	require(
		open_at(&root, "symlink", libc::O_RDONLY).is_err(),
		"symlink source followed",
	)?;
	require(
		read_checked(&root, "destination")?.0 == b"destination remains",
		"symlink target changed",
	)?;
	checks.push("symlink_source_and_existing_destination_rejected");
	std::os::unix::fs::symlink("left", path.join("symlinkdir"))?;
	require(
		absolute_directory(&path.join("symlinkdir")).is_err(),
		"directory component symlink followed",
	)?;
	checks.push("absolute_component_NOFOLLOW");
	fs::hard_link(path.join("source"), path.join("hardlink"))?;
	require(
		read_checked(&root, "source").is_err(),
		"hardlinked file admitted",
	)?;
	checks.push("hardlink_nlink_rejected");
	let pinned = mkdir_at(&root, "pinned")?;
	create_bytes(&pinned, "entry", b"pinned inode")?;
	rename(&root, "pinned", "moved")?;
	let replacement = mkdir_at(&root, "pinned")?;
	rename(&pinned, "entry", "published")?;
	require(
		read_checked(&pinned, "published")?.0 == b"pinned inode"
			&& optional(&replacement, "published")?.is_none(),
		"FD-relative publication escaped",
	)?;
	require(
		!same_inode(&pinned.metadata()?, &replacement.metadata()?),
		"replacement not detected",
	)?;
	checks.push("descriptor_relative_parent_replacement_isolated_and_detected");
	let first = names(&root, 64)?;
	let second = names(&root, 64)?;
	require(
		first == second && !first.is_empty() && names(&root, 1).is_err(),
		"independent bounded readdir failed",
	)?;
	checks.push("portable_errno_independent_readdir_and_count_bound");
	let weak = mkdir_at(&root, "weak")?;
	use std::os::unix::fs::PermissionsExt;
	fs::set_permissions(path.join("weak"), fs::Permissions::from_mode(0o755))?;
	require(owned_dir(&weak).is_err(), "nonprivate directory admitted")?;
	checks.push("weak_directory_mode_rejected");
	let mut large = open_at(
		&root,
		"oversize",
		libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
	)?;
	large.write_all(&vec![0; MAX_BYTES + 1])?;
	require(
		read_checked(&root, "oversize").is_err(),
		"oversized member admitted",
	)?;
	checks.push("file_read_byte_bound");
	root.sync_all()?;
	let filesystem = filesystem(&root)?;
	Ok(json!({"ok":true,"checks":checks,"filesystem":filesystem,"check_count":checks.len()}))
}

fn filesystem(file: &File) -> Result<Value> {
	let mut status = std::mem::MaybeUninit::<libc::statfs>::uninit();
	if unsafe { libc::fstatfs(file.as_raw_fd(), status.as_mut_ptr()) } != 0 {
		return Err(io::Error::last_os_error().into());
	}
	let status = unsafe { status.assume_init() };
	#[cfg(target_os = "macos")]
	return Ok(
		json!({"name":unsafe { CStr::from_ptr(status.f_fstypename.as_ptr()) }.to_str()?,"block_size":status.f_bsize,"flags":status.f_flags}),
	);
	#[cfg(not(target_os = "macos"))]
	Ok(json!({"type":status.f_type,"block_size":status.f_bsize}))
}

pub(crate) fn dispatch(operation: &str, path: &Path) -> Result<Value> {
	match operation {
		"privacy-socket" => {
			let (socket, _peer) = std::os::unix::net::UnixStream::pair()?;
			let owned: std::os::fd::OwnedFd = socket.into();
			let file = File::from(owned);
			let error = require_private_descriptor(&file)
				.err()
				.ok_or("socket admitted as private storage")?;
			Ok(
				json!({"api_failure_rejected":true,"errno":error.raw_os_error(),"error":error.to_string()}),
			)
		}
		"privacy" => {
			let file = File::open(path)?;
			let meta = file.metadata()?;
			if meta.is_dir() {
				owned_dir(&file)?;
			} else {
				owned_file(&meta)?;
			}
			require_private_descriptor(&file)?;
			Ok(json!({"accepted":true,"stat_size":std::mem::size_of::<libc::stat>()}))
		}
		"prepare" => prepare(path),
		"patch" => transaction(path, false),
		"restore" => transaction(path, true),
		"microtests" => microtests(path),
		"race" => {
			let root = absolute_directory(path)?;
			let source = std::env::var("Q_RACE_SOURCE")?;
			let (bytes, _, _) = read_checked(&root, &source)?;
			checkpoint("race_ready")?;
			rename(&root, &source, "winner")?;
			root.sync_all()?;
			Ok(json!({"won":source,"sha256":digest(&bytes)}))
		}
		_ => Err("unknown qualification operation".into()),
	}
}
