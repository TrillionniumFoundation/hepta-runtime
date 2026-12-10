// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Pinned Linux handoff to one installed HIA native worker image.
//!
//! This internal launcher stays inside the original durable process job. It
//! verifies its running image, captures the administrator-selected worker into
//! sealed memory, and execs it without creating another job or resetting the
//! supervisor deadline. The installed entry receives a read-only location anchor
//! as well as the exact original stdin; no Python worker or fallback is selected.

use anyhow::{bail, Result};
use clap::Args;

#[derive(Args, Clone, Debug)]
pub struct HiaNativeWorkerArgs {
	#[arg(long)]
	pub expected_launcher_sha256: String,
	#[arg(long)]
	pub image_path: String,
	#[arg(long)]
	pub expected_image_sha256: String,
	#[arg(long)]
	pub installation_root: String,
	#[arg(long)]
	pub state_root: String,
	#[arg(long)]
	pub expected_worker_sha256: String,
	#[arg(long)]
	pub expected_backend_sha256: String,
	#[arg(long)]
	pub expected_catalog_sha256: String,
	#[arg(long)]
	pub native_helpers_manifest: String,
	#[arg(long)]
	pub expected_native_helpers_sha256: String,
	#[arg(long = "artifact-root")]
	pub artifact_roots: Vec<String>,
	#[arg(long)]
	pub timeout_seconds: u64,
}

#[cfg(target_os = "linux")]
fn validate(args: &HiaNativeWorkerArgs) -> Result<()> {
	use super::rea_provider::{absolute_normal_path, is_sha256};
	use std::path::Path;
	for pin in [
		&args.expected_launcher_sha256,
		&args.expected_image_sha256,
		&args.expected_worker_sha256,
		&args.expected_backend_sha256,
		&args.expected_catalog_sha256,
		&args.expected_native_helpers_sha256,
	] {
		if !is_sha256(pin) {
			bail!("native HIA launcher requires every exact lowercase SHA256 pin");
		}
	}
	if args.expected_catalog_sha256
		!= super::hia_contract::catalog_sha256_for(super::hia_contract::CatalogKind::NativeWorker)
		|| !(1..=3600).contains(&args.timeout_seconds)
		|| args.artifact_roots.len() > 32
	{
		bail!("native HIA launcher catalog or resource bounds differ from the admitted route");
	}
	for path in [
		&args.image_path,
		&args.installation_root,
		&args.state_root,
		&args.native_helpers_manifest,
	]
	.into_iter()
	.chain(&args.artifact_roots)
	{
		if !absolute_normal_path(path) {
			bail!("native HIA launcher requires absolute normalized installation and state paths");
		}
	}
	let installation = Path::new(&args.installation_root);
	let state = Path::new(&args.state_root);
	if installation == Path::new("/")
		|| state == Path::new("/")
		|| state.starts_with(installation)
		|| installation.starts_with(state)
	{
		bail!("native HIA mutable state must be disjoint from its installed images");
	}
	for path in [&args.image_path, &args.native_helpers_manifest] {
		if Path::new(path) == installation || !Path::new(path).starts_with(installation) {
			bail!("native HIA image and helper manifest must belong to the exact installation");
		}
	}
	Ok(())
}

#[cfg(target_os = "linux")]
fn worker_arguments(args: &HiaNativeWorkerArgs) -> Vec<String> {
	// These are the installed native entry's existing compatibility arguments.
	// The executed image is an ELF snapshot; the prefix cannot select Python.
	let mut result = vec![
		"-B".into(),
		"-E".into(),
		"-s".into(),
		"-m".into(),
		"hepta.hia_agent_worker".into(),
		"--state-root".into(),
		args.state_root.clone(),
		"--expected-worker-sha256".into(),
		args.expected_worker_sha256.clone(),
		"--expected-backend-sha256".into(),
		args.expected_backend_sha256.clone(),
		"--expected-catalog-sha256".into(),
		args.expected_catalog_sha256.clone(),
	];
	for root in &args.artifact_roots {
		result.extend(["--artifact-root".into(), root.clone()]);
	}
	result.extend([
		"--native-helpers-manifest".into(),
		args.native_helpers_manifest.clone(),
		"--expected-native-helpers-sha256".into(),
		args.expected_native_helpers_sha256.clone(),
		"--request-json-stdin".into(),
	]);
	result
}

#[cfg(target_os = "linux")]
mod linux {
	use super::*;
	use anyhow::Context;
	use sha2::{Digest, Sha256};
	use std::ffi::CString;
	use std::fs::{File, Metadata};
	use std::io::{Read, Seek, SeekFrom, Write};
	use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
	use std::os::unix::ffi::OsStrExt;
	use std::os::unix::fs::MetadataExt;
	use std::path::{Component, Path};
	use std::time::{Duration, Instant};

	const MAX_LAUNCHER_BYTES: u64 = 2 * 1024 * 1024 * 1024;
	const MAX_IMAGE_BYTES: u64 = 2 * 1024 * 1024;
	const MAX_HELPER_MANIFEST_BYTES: u64 = 1024 * 1024;

	fn unchanged(a: &Metadata, b: &Metadata) -> bool {
		a.dev() == b.dev()
			&& a.ino() == b.ino()
			&& a.mode() == b.mode()
			&& a.uid() == b.uid()
			&& a.gid() == b.gid()
			&& a.nlink() == b.nlink()
			&& a.len() == b.len()
			&& a.mtime() == b.mtime()
			&& a.mtime_nsec() == b.mtime_nsec()
			&& a.ctime() == b.ctime()
			&& a.ctime_nsec() == b.ctime_nsec()
	}

	/// Every component is opened relative to the held parent; symlinks never
	/// choose another installation after the administrator's path admission.
	fn open_installed(path: &Path) -> Result<File> {
		let parts = path.components().collect::<Vec<_>>();
		if parts.first() != Some(&Component::RootDir) || parts.len() < 2 {
			bail!("native HIA installation member must be an absolute file path");
		}
		let mut parent = File::open("/")?;
		for (index, part) in parts.iter().enumerate().skip(1) {
			let Component::Normal(name) = part else {
				bail!("non-normal native HIA installation component");
			};
			let name = CString::new(name.as_bytes())?;
			let mut flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
			if index + 1 != parts.len() {
				flags |= libc::O_DIRECTORY;
			}
			let fd = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags) };
			if fd < 0 {
				return Err(std::io::Error::last_os_error())
					.context("cannot open the exact native HIA installation member");
			}
			parent = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
		}
		Ok(parent)
	}

	fn read_bound(
		file: &mut File,
		expected: &str,
		limit: u64,
		deadline: Instant,
		mut copy: Option<&mut File>,
	) -> Result<()> {
		let before = file.metadata()?;
		if !before.is_file() || before.len() == 0 || before.len() > limit {
			bail!("native HIA identity input exceeds its regular-file bound");
		}
		let mut hash = Sha256::new();
		let mut total = 0_u64;
		let mut buffer = [0_u8; 65536];
		loop {
			if Instant::now() >= deadline {
				bail!("original native HIA launch budget expired during image admission");
			}
			let count = file.read(&mut buffer)?;
			if count == 0 {
				break;
			}
			total = total
				.checked_add(count as u64)
				.context("native HIA size overflow")?;
			if total > limit {
				bail!("native HIA identity input grew beyond its byte bound");
			}
			hash.update(&buffer[..count]);
			if let Some(destination) = copy.as_mut() {
				destination.write_all(&buffer[..count])?;
			}
		}
		let actual: String = hash
			.finalize()
			.iter()
			.map(|byte| format!("{byte:02x}"))
			.collect();
		if total != before.len() || !unchanged(&before, &file.metadata()?) || actual != expected {
			bail!("native HIA installed bytes changed or differ from their required SHA256");
		}
		file.seek(SeekFrom::Start(0))?;
		Ok(())
	}

	fn require_installed_file(file: &File, executable: bool) -> Result<()> {
		let metadata = file.metadata()?;
		if !metadata.is_file()
			|| metadata.nlink() != 1
			|| (metadata.uid() != 0 && metadata.uid() != unsafe { libc::geteuid() })
			|| metadata.mode() & 0o022 != 0
			|| (executable && metadata.mode() & 0o111 == 0)
		{
			bail!("native HIA installation requires owned regular files without writable aliases");
		}
		Ok(())
	}

	pub(super) struct AdmittedImage {
		pub(super) image: File,
		pub(super) anchor: File,
	}

	pub(super) fn admit_image(
		args: &HiaNativeWorkerArgs,
		deadline: Instant,
	) -> Result<AdmittedImage> {
		let mut helpers = open_installed(Path::new(&args.native_helpers_manifest))?;
		require_installed_file(&helpers, false)?;
		read_bound(
			&mut helpers,
			&args.expected_native_helpers_sha256,
			MAX_HELPER_MANIFEST_BYTES,
			deadline,
			None,
		)?;
		let mut anchor = open_installed(Path::new(&args.image_path))?;
		require_installed_file(&anchor, true)?;
		let name = CString::new("hepta-hia-native-worker")?;
		let fd = unsafe {
			libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING)
		};
		if fd < 0 {
			return Err(std::io::Error::last_os_error())
				.context("native HIA sealed image unavailable");
		}
		let mut image = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
		read_bound(
			&mut anchor,
			&args.expected_image_sha256,
			MAX_IMAGE_BYTES,
			deadline,
			Some(&mut image),
		)?;
		image.seek(SeekFrom::Start(0))?;
		let mut magic = [0_u8; 4];
		image.read_exact(&mut magic)?;
		if magic != *b"\x7fELF" {
			bail!("native HIA entry must be the pinned ELF image; scripts are forbidden");
		}
		image.seek(SeekFrom::Start(0))?;
		let seals =
			libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
		if unsafe { libc::fchmod(image.as_raw_fd(), 0o500) } != 0
			|| unsafe { libc::fcntl(image.as_raw_fd(), libc::F_ADD_SEALS, seals) } != 0
		{
			return Err(std::io::Error::last_os_error()).context("native HIA image sealing failed");
		}
		require_installed_file(&anchor, true)?;
		Ok(AdmittedImage { image, anchor })
	}

	pub(super) fn run(args: HiaNativeWorkerArgs) -> Result<()> {
		super::validate(&args)?;
		let deadline = Instant::now() + Duration::from_secs(args.timeout_seconds);
		// This names the actual executing runtime, even after pathname replacement.
		let mut launcher = File::open("/proc/self/exe")?;
		read_bound(
			&mut launcher,
			&args.expected_launcher_sha256,
			MAX_LAUNCHER_BYTES,
			deadline,
			None,
		)?;
		let transport = std::env::var("HIA_TRANSPORT_ARGUMENTS_SHA256")
			.context("native HIA transport identity absent")?;
		if !super::super::rea_provider::is_sha256(&transport) {
			bail!("native HIA transport identity malformed");
		}
		let admitted = admit_image(&args, deadline)?;
		if Instant::now() >= deadline {
			bail!("original native HIA launch budget expired before worker entry");
		}
		// The native entry checks this read-only single-link anchor against its
		// running sealed bytes, derives the original installation, then removes
		// the selector before its own native handoff. It grants no caller path.
		if unsafe { libc::fcntl(admitted.anchor.as_raw_fd(), libc::F_SETFD, 0) } != 0 {
			return Err(std::io::Error::last_os_error())
				.context("native HIA anchor handoff failed");
		}
		let arguments = std::iter::once(args.image_path.clone())
			.chain(super::worker_arguments(&args))
			.map(CString::new)
			.collect::<std::result::Result<Vec<_>, _>>()?;
		let environment = [
			"LC_ALL=C.UTF-8".to_owned(),
			format!("HIA_TRANSPORT_ARGUMENTS_SHA256={transport}"),
			format!(
				"HEPTA_RUNTIME_WORKER_ENTRY_FD={}",
				admitted.anchor.as_raw_fd()
			),
		]
		.into_iter()
		.map(CString::new)
		.collect::<std::result::Result<Vec<_>, _>>()?;
		let argv = arguments
			.iter()
			.map(|value| value.as_ptr())
			.chain(std::iter::once(std::ptr::null()))
			.collect::<Vec<_>>();
		let envp = environment
			.iter()
			.map(|value| value.as_ptr())
			.chain(std::iter::once(std::ptr::null()))
			.collect::<Vec<_>>();
		// Enter only this sealed descriptor. No PATH lookup, interpreter
		// retry, libc exec-search fallback, or second process is admitted.
		unsafe {
			libc::execveat(
				admitted.image.as_raw_fd(),
				c"".as_ptr(),
				argv.as_ptr().cast(),
				envp.as_ptr().cast(),
				libc::AT_EMPTY_PATH,
			);
		}
		Err(std::io::Error::last_os_error())
			.context("pinned native HIA worker exec failed; no fallback")
	}
}

pub fn run(args: HiaNativeWorkerArgs) -> Result<()> {
	#[cfg(target_os = "linux")]
	{
		linux::run(args)
	}
	#[cfg(not(target_os = "linux"))]
	{
		let _ = args;
		bail!("native HIA image handoff requires Linux")
	}
}

#[cfg(all(test, target_os = "linux"))]
#[path = "hia_native_worker_tests.rs"]
mod tests;
