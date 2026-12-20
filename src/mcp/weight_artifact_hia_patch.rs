// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Opt-in HIA F32 packed-byte execution for the existing cohort owner.
//!
//! The trusted research installation supplies an immutable profile and ELF.
//! This module does not select models, parse tensor headers, grant admission,
//! own a second journal, or provide floating-point optimization. The caller
//! retains the original descriptor, norm, full-file and publication checks.

use super::{ByteChange, TensorPatch};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncSeekExt};

const MAX_EDITS: usize = 1024;
const MAX_WINDOW: usize = 1024 * 1024;
const MAX_MODEL: u64 = 2 * 1024 * 1024 * 1024;
const ABI: &str = "hepta.weight.hia-f32-packed-patch.v1";

fn digest(bytes: &[u8]) -> String {
	Sha256::digest(bytes)
		.iter()
		.map(|byte| format!("{byte:02x}"))
		.collect()
}

fn valid_sha(text: &str) -> bool {
	text.len() == 64
		&& text
			.bytes()
			.all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Profile {
	schema: String,
	abi: String,
	kernel_sha256: String,
	hia_source_sha256: String,
	compiler_closure_sha256: String,
	maximum_edits: usize,
	maximum_window_bytes: usize,
	/// Exact finite F32 bit words; no conversion from a binary64 bound is accepted.
	lower_f32_word: u32,
	upper_f32_word: u32,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct KernelIdentity {
	pub abi: String,
	pub profile_sha256: String,
	pub kernel_sha256: String,
	pub hia_source_sha256: String,
	pub compiler_closure_sha256: String,
	pub lower_f32_word: u32,
	pub upper_f32_word: u32,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Execution {
	pub schema: String,
	pub identity: KernelIdentity,
	pub batch_records: usize,
	pub snapshot_sha256: String,
	pub record_bytes_sha256: String,
	pub output_sha256: String,
	pub ffi_return_word: u64,
}

/// Configuration owned by the operator, never part of a tool request schema.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Installation {
	pub profile_path: PathBuf,
	pub profile_sha256: String,
	pub kernel_path: PathBuf,
}

impl Installation {
	pub(crate) fn validate(&self) -> Result<()> {
		if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
			bail!("configured HIA cohort patch requires Linux x86-64");
		}
		if !valid_sha(&self.profile_sha256) {
			bail!("configured HIA cohort requires an exact profile SHA256");
		}
		for path in [&self.profile_path, &self.kernel_path] {
			let text = path
				.to_str()
				.context("HIA installation path must be UTF-8")?;
			if !path.is_absolute()
				|| text.len() > 4096
				|| text.contains(['\0', '\n', '\r'])
				|| path
					.components()
					.any(|part| matches!(part, Component::ParentDir))
			{
				bail!("configured HIA cohort paths must be bounded absolute paths");
			}
		}
		Ok(())
	}

	/// Loading stays inside the existing retained owner task and its four slots.
	/// The bounded blocking read yields an immutable snapshot, without a second
	/// subprocess, transaction owner, mutable cache or unpinned fallback.
	pub(super) async fn load(&self) -> Result<Arc<InstalledKernel>> {
		self.validate()?;
		let installation = self.clone();
		tokio::task::spawn_blocking(move || {
			InstalledKernel::load(
				&installation.profile_path,
				&installation.profile_sha256,
				&installation.kernel_path,
			)
			.map(Arc::new)
		})
		.await
		.context("configured HIA cohort installation task failed")?
	}
}

/// A fixed operator installation or explicit research CLI installation.
/// Public MCP requests never select a native path, profile or execution backend.
#[derive(Clone)]
pub struct InstalledKernel {
	identity: KernelIdentity,
	bytes: Arc<[u8]>,
}

fn finite(word: u32) -> bool {
	word & 0x7f80_0000 != 0x7f80_0000
}

fn rank(word: u32) -> u32 {
	let value = if word & 0x7fff_ffff == 0 { 0 } else { word };
	if value & 0x8000_0000 != 0 {
		!value
	} else {
		value ^ 0x8000_0000
	}
}

#[cfg(target_os = "linux")]
pub(crate) fn require_memfd_seals(fd: libc::c_int, required: libc::c_int) -> Result<()> {
	let observed = unsafe { libc::fcntl(fd, libc::F_GET_SEALS) };
	if observed < 0 {
		return Err(std::io::Error::last_os_error().into());
	}
	if observed & required != required {
		bail!("HIA artifact snapshot was not fully sealed");
	}
	Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn read_installed(path: &Path, cap: usize, private: bool) -> Result<Vec<u8>> {
	use std::io::Read;
	use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
	if !path.is_absolute() || path.canonicalize()? != path {
		bail!("HIA installation paths must be canonical absolute paths");
	}
	let mut file = std::fs::OpenOptions::new()
		.read(true)
		.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
		.open(path)?;
	let before = file.metadata()?;
	if !before.is_file()
		|| before.nlink() != 1
		|| before.uid() != unsafe { libc::geteuid() }
		|| before.mode() & (if private { 0o077 } else { 0o022 }) != 0
		|| before.len() > cap as u64
	{
		bail!("HIA installation file ownership, mode or bounded extent rejected");
	}
	let mut bytes = Vec::new();
	std::io::Read::by_ref(&mut file)
		.take(cap as u64 + 1)
		.read_to_end(&mut bytes)?;
	let after = file.metadata()?;
	if bytes.len() > cap
		|| bytes.len() as u64 != before.len()
		|| (
			before.dev(),
			before.ino(),
			before.len(),
			before.mtime(),
			before.mtime_nsec(),
		) != (
			after.dev(),
			after.ino(),
			after.len(),
			after.mtime(),
			after.mtime_nsec(),
		) {
		bail!("HIA installation changed while its immutable snapshot was read");
	}
	Ok(bytes)
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn read_installed(_path: &Path, _cap: usize, _private: bool) -> Result<Vec<u8>> {
	bail!("HIA research patch installation requires Linux")
}

impl InstalledKernel {
	pub fn load(
		profile_path: &Path,
		expected_profile_sha256: &str,
		library_path: &Path,
	) -> Result<Self> {
		if !valid_sha(expected_profile_sha256) {
			bail!("exact HIA profile SHA256 is required");
		}
		let profile_bytes = read_installed(profile_path, 16 * 1024, true)?;
		if digest(&profile_bytes) != expected_profile_sha256 {
			bail!("HIA profile SHA256 mismatch");
		}
		let profile: Profile =
			serde_json::from_slice(&profile_bytes).context("typed HIA profile")?;
		if profile.schema != "hepta.weight.hia-f32-patch-profile.v1"
			|| profile.abi != ABI
			|| profile.maximum_edits != MAX_EDITS
			|| profile.maximum_window_bytes != MAX_WINDOW
			|| !valid_sha(&profile.kernel_sha256)
			|| !valid_sha(&profile.hia_source_sha256)
			|| !valid_sha(&profile.compiler_closure_sha256)
			|| !finite(profile.lower_f32_word)
			|| !finite(profile.upper_f32_word)
			|| rank(profile.lower_f32_word) > rank(profile.upper_f32_word)
		{
			bail!("HIA profile ABI, resource or exact-word range contract rejected");
		}
		let bytes = read_installed(library_path, MAX_WINDOW, false)?;
		if digest(&bytes) != profile.kernel_sha256 {
			bail!("HIA native artifact SHA256 mismatch");
		}
		let identity = KernelIdentity {
			abi: profile.abi,
			profile_sha256: expected_profile_sha256.to_owned(),
			kernel_sha256: profile.kernel_sha256,
			hia_source_sha256: profile.hia_source_sha256,
			compiler_closure_sha256: profile.compiler_closure_sha256,
			lower_f32_word: profile.lower_f32_word,
			upper_f32_word: profile.upper_f32_word,
		};
		Ok(Self {
			identity,
			bytes: bytes.into(),
		})
	}

	pub fn identity(&self) -> &KernelIdentity {
		&self.identity
	}

	/// Execute one complete batch after the original Rust descriptor and exact
	/// norm checks. Snapshot and record buffers are separate owned allocations;
	/// native code cannot alias its output with either immutable input.
	pub(super) async fn prepare_changes(
		&self,
		source: &mut tokio::fs::File,
		patches: &[TensorPatch],
		model_size: u64,
	) -> Result<(Vec<ByteChange>, Execution)> {
		if model_size == 0 || model_size > MAX_MODEL {
			bail!("HIA F32 batch model extent exceeds the existing owner limit");
		}
		let mut rows = Vec::new();
		for patch in patches {
			if patch.dtype != "F32" || patch.source_size_bytes != model_size {
				bail!("HIA batch only accepts admitted F32 tensor descriptors");
			}
			let end = patch
				.tensor_file_offset
				.checked_add(patch.tensor_byte_length)
				.ok_or_else(|| anyhow!("HIA tensor span overflow"))?;
			for change in &patch.changes {
				rows.push((change.clone(), patch.tensor_file_offset, end));
			}
		}
		if !(1..=MAX_EDITS).contains(&rows.len()) {
			bail!("HIA F32 batch requires 1..=1024 edits");
		}
		rows.sort_by_key(|(change, _, _)| change.file_offset);
		let mut snapshot = Vec::with_capacity(rows.len() * 4);
		let mut records = Vec::with_capacity(rows.len() * 40);
		for (change, begin, end) in &rows {
			let before = super::weight_tensor::unhex(&change.expected_hex)?;
			let after = super::weight_tensor::unhex(&change.replacement_hex)?;
			if before.len() != 4 || after.len() != 4 {
				bail!("HIA exact F32 words require exactly four bytes");
			}
			source
				.seek(std::io::SeekFrom::Start(change.file_offset))
				.await?;
			let mut actual = [0u8; 4];
			source.read_exact(&mut actual).await?;
			snapshot.extend_from_slice(&actual);
			for value in [*begin, *end, change.index, change.file_offset] {
				records.extend_from_slice(&value.to_le_bytes());
			}
			records.extend_from_slice(&before);
			records.extend_from_slice(&after);
		}
		let mut output = vec![0xa5u8; snapshot.len()];
		let status = self.call(&snapshot, &records, &mut output, model_size)?;
		if status != 0 {
			if output.iter().any(|byte| *byte != 0xa5) {
				bail!("HIA rejected batch modified its unpublished output buffer");
			}
			bail!("HIA F32 batch rejected with ABI/core status {status}");
		}
		let mut changes = Vec::with_capacity(rows.len());
		for (slot, (mut change, _, _)) in rows.into_iter().enumerate() {
			let returned = &output[slot * 4..slot * 4 + 4];
			if returned != super::weight_tensor::unhex(&change.replacement_hex)? {
				bail!("HIA output differs from the exact admitted replacement bytes");
			}
			// The owner consumes the real native output, not a second locally
			// generated replacement. Original stream/readback checks remain live.
			change.replacement_hex = returned.iter().map(|byte| format!("{byte:02x}")).collect();
			changes.push(change);
		}
		let execution = Execution {
			schema: "hepta.weight.hia-f32-batch-execution.v1".into(),
			identity: self.identity.clone(),
			batch_records: changes.len(),
			snapshot_sha256: digest(&snapshot),
			record_bytes_sha256: digest(&records),
			output_sha256: digest(&output),
			ffi_return_word: status,
		};
		Ok((changes, execution))
	}

	#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
	fn call(
		&self,
		snapshot: &[u8],
		records: &[u8],
		output: &mut [u8],
		model_size: u64,
	) -> Result<u64> {
		if [snapshot.len(), records.len(), output.len()]
			.into_iter()
			.any(|n| n > MAX_WINDOW)
		{
			bail!("HIA borrowed-byte range exceeds 1 MiB");
		}
		if digest(&self.bytes) != self.identity.kernel_sha256 {
			bail!("retained HIA native bytes no longer match their identity");
		}
		with_sealed_symbol(
			&self.bytes,
			&self.identity.kernel_sha256,
			"hia_f32_patch_batch_v1",
			|raw_symbol| {
				type Function = unsafe extern "C" fn(
					*const u8,
					u64,
					*const u8,
					u64,
					*mut u8,
					u64,
					u64,
					u32,
					u32,
				) -> u64;
				let function: Function = unsafe { std::mem::transmute(raw_symbol) };
				// All slices are live, correctly sized, and backed by disjoint owned Vecs.
				// The explicit native wrapper independently rejects numeric alias/extent
				// errors. Trusted code, loader, libc and hardware remain assumptions.
				let result = unsafe {
					function(
						snapshot.as_ptr(),
						snapshot.len() as u64,
						records.as_ptr(),
						records.len() as u64,
						output.as_mut_ptr(),
						output.len() as u64,
						model_size,
						self.identity.lower_f32_word,
						self.identity.upper_f32_word,
					)
				};
				Ok(result)
			},
		)
	}

	#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
	fn call(
		&self,
		_snapshot: &[u8],
		_records: &[u8],
		_output: &mut [u8],
		_model_size: u64,
	) -> Result<u64> {
		bail!("qualified HIA F32 patch ABI requires Linux x86-64")
	}
}

/// Reuse the original sealed-image owner for typed research ABIs. The caller
/// fixes the export and its function type; no request supplies a symbol name.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn with_sealed_symbol<T>(
	image: &[u8],
	expected_sha256: &str,
	export: &str,
	invoke: impl FnOnce(*mut std::ffi::c_void) -> Result<T>,
) -> Result<T> {
	use std::ffi::CString;
	use std::io::Write;
	use std::os::fd::{AsRawFd, FromRawFd};
	if image.is_empty() || image.len() > MAX_WINDOW || digest(image) != expected_sha256 {
		bail!("sealed HIA image differs from its immutable identity or bound");
	}
	let name = CString::new("hepta-hia-typed-patch")?;
	let fd =
		unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) };
	if fd < 0 {
		return Err(std::io::Error::last_os_error().into());
	}
	let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
	file.write_all(image)?;
	let seals = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
	if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) } != 0 {
		return Err(std::io::Error::last_os_error().into());
	}
	require_memfd_seals(file.as_raw_fd(), seals)?;
	let path = CString::new(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
	struct Handle(*mut libc::c_void);
	impl Drop for Handle {
		fn drop(&mut self) {
			unsafe {
				libc::dlclose(self.0);
			}
		}
	}
	let loaded = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
	if loaded.is_null() {
		bail!("sealed HIA artifact could not be loaded");
	}
	let handle = Handle(loaded);
	let symbol = CString::new(export)?;
	let address = unsafe { libc::dlsym(handle.0, symbol.as_ptr()) };
	if address.is_null() {
		bail!("HIA artifact lacks its fixed typed export");
	}
	let result = invoke(address);
	drop(handle);
	drop(file);
	result
}

#[cfg(all(test, target_os = "linux"))]
#[path = "weight_artifact_hia_patch_tests.rs"]
mod tests;
