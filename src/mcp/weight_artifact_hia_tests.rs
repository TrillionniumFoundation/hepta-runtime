// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Framing refusals plus explicitly selected actual-image qualification.
//!
//! The ignored native controls require an exact manifest hash. Missing input
//! fails them; it never turns a native qualification into a skipped success.

use super::*;

struct DeniedLease;

impl ImageLease for DeniedLease {
	fn check(&self, _binding: &ImageBinding) -> Result<()> {
		bail!("qualification image custody denied")
	}
}

fn binding() -> ImageBinding {
	ImageBinding {
		abi: ABI.into(),
		source_sha256: "01".repeat(32),
		core_sha256: "02".repeat(32),
		compiler_sha256: "03".repeat(32),
		object_sha256: "04".repeat(32),
		image_sha256: "05".repeat(32),
	}
}

unsafe extern "C" fn never_enter(
	_a: *const u8,
	_b: u64,
	_c: *mut u8,
	_d: u64,
	_e: *mut u8,
	_f: u64,
) -> u64 {
	panic!("denied native image was entered")
}

#[test]
fn selected_image_refusal_cannot_fall_back_or_enter() {
	let selected = unsafe {
		NativeTransform::from_qualified_entry(never_enter, binding(), Arc::new(DeniedLease))
	};
	assert!(selected.is_err());
}

#[test]
fn frame_preserves_exact_raw_words_and_original_total_cap() {
	let change = ByteChange {
		index: 37,
		file_offset: 255,
		expected_hex: "00000080".into(),
		replacement_hex: "01000000".into(),
	};
	let raw = frame(std::slice::from_ref(&change), 1024).unwrap();
	assert_eq!(&raw[..8], b"HCWPA001");
	assert_eq!(raw.len(), 96);
	assert_eq!(word(&raw, 8).unwrap(), 1024);
	assert_eq!(word(&raw, 32).unwrap(), 1);
	assert_eq!(word(&raw, 64).unwrap(), 255);
	assert_eq!(word(&raw, 72).unwrap(), 4);
	assert_eq!(word(&raw, 80).unwrap(), 0x8000_0000);
	assert_eq!(word(&raw, 88).unwrap(), 1);
	assert!(frame(&vec![change.clone(); 1025], 4096).is_err());
	assert!(frame(&[], 4096).is_err());
	assert!(frame(&[change], MAX_MODEL + 1).is_err());
}

// Admission rule mirrors Hepta native_mapping_identity.verify_loaded_symbols
// at 0e494f6ef72109fd58cd4db07af5b072f92d1dfe (blob
// 539c1c045803e185e925f48d7e9f2b816ea1dccd). The Python owner cannot
// inspect a Rust process's entry, so this check stays inside the existing
// test-only Rust loader. It adds no executable loader or production selector.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn verify_qualification_entry_mapping(
	file: &std::fs::File,
	address: usize,
	size: u64,
) -> Result<()> {
	use anyhow::Context;
	use std::io::Read;
	use std::os::fd::AsRawFd;
	use std::os::unix::fs::MetadataExt;

	const MAX_MAPS: u64 = 16 * 1024 * 1024;
	let required = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
	let before = file.metadata()?;
	let seals = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
	if address == 0
		|| size == 0
		|| !before.is_file()
		|| before.len() != size
		|| seals < 0
		|| seals & required != required
	{
		bail!("qualification entry lacks its exact sealed file object");
	}
	let mut raw = Vec::new();
	std::fs::File::open("/proc/self/maps")?
		.take(MAX_MAPS + 1)
		.read_to_end(&mut raw)?;
	if raw.len() as u64 > MAX_MAPS {
		bail!("qualification mapping inventory exceeds its bound");
	}
	let mut matches = 0_u32;
	for line in raw
		.split(|byte| *byte == b'\n')
		.filter(|line| !line.is_empty())
	{
		// Parse only the kernel fields; mapped pathnames need not be UTF-8.
		let fields = line
			.split(|byte| byte.is_ascii_whitespace())
			.filter(|word| !word.is_empty())
			.take(5)
			.collect::<Vec<_>>();
		if fields.len() != 5 {
			bail!("qualification mapping record is incomplete");
		}
		let range = std::str::from_utf8(fields[0])?;
		let (lower, upper) = range
			.split_once('-')
			.context("qualification mapping range is invalid")?;
		let lower = u64::from_str_radix(lower, 16)?;
		let upper = u64::from_str_radix(upper, 16)?;
		let offset = u64::from_str_radix(std::str::from_utf8(fields[2])?, 16)?;
		let device = std::str::from_utf8(fields[3])?;
		let (major, minor) = device
			.split_once(':')
			.context("qualification mapping device is invalid")?;
		let major = u64::from_str_radix(major, 16)?;
		let minor = u64::from_str_radix(minor, 16)?;
		let inode = std::str::from_utf8(fields[4])?.parse::<u64>()?;
		if lower >= upper {
			bail!("qualification mapping interval is empty or reversed");
		}
		let address = address as u64;
		if lower <= address && address < upper {
			if fields[1] != b"r-xp" {
				bail!("qualification entry is not in a private nonwritable executable mapping");
			}
			if major != libc::major(before.dev()) as u64
				|| minor != libc::minor(before.dev()) as u64
				|| inode != before.ino()
			{
				bail!("qualification entry maps a different sealed file object");
			}
			let at = offset
				.checked_add(address - lower)
				.context("qualification mapped file offset overflow")?;
			if at >= size {
				bail!("qualification entry lies outside the sealed image bytes");
			}
			matches = matches
				.checked_add(1)
				.context("qualification entry mapping count overflow")?;
		}
	}
	let after = file.metadata()?;
	let seals_after = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
	if matches != 1
		|| (before.dev(), before.ino(), before.len()) != (after.dev(), after.ino(), after.len())
		|| seals_after < 0
		|| seals_after & required != required
	{
		bail!("qualification entry has no unique retained sealed executable mapping");
	}
	Ok(())
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn qualification_mapping_refuses_an_entry_from_another_file_object() {
	use std::io::Write;
	use std::os::fd::{AsRawFd, FromRawFd};

	let name = std::ffi::CString::new("hepta-weight-mapping-refusal").unwrap();
	let fd =
		unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) };
	assert!(fd >= 0, "mapping refusal control requires Linux memfd");
	let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
	file.write_all(b"scope000").unwrap();
	let required = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
	assert_eq!(
		unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, required) },
		0
	);
	// Inspect a real function's mapping, without calling it through this lease.
	let address = libc::getpid as *const () as usize;
	let error = verify_qualification_entry_mapping(&file, address, 8).unwrap_err();
	assert!(
		error.to_string().contains("different sealed file object"),
		"unexpected mapping refusal: {error:#}"
	);
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(super) fn qualification_image() -> Result<NativeTransform> {
	use std::ffi::CString;
	use std::fs::File;
	use std::io::{Read, Write};
	use std::os::fd::{AsRawFd, FromRawFd};
	use std::os::unix::fs::OpenOptionsExt;
	use std::path::Path;

	#[derive(Deserialize)]
	#[serde(deny_unknown_fields)]
	struct Manifest {
		schema: String,
		image_path: String,
		entry: String,
		foreign_extent: u64,
		binding: ImageBinding,
	}

	struct SealedImage {
		binding: ImageBinding,
		file: File,
		handle: usize,
		entry_address: usize,
		size: u64,
	}

	impl ImageLease for SealedImage {
		fn check(&self, binding: &ImageBinding) -> Result<()> {
			let required =
				libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
			let observed = unsafe { libc::fcntl(self.file.as_raw_fd(), libc::F_GET_SEALS) };
			if binding != &self.binding
				|| observed < 0
				|| observed & required != required
				|| self.file.metadata()?.len() != self.size
				|| self.handle == 0
			{
				bail!("actual qualification image lost immutable custody");
			}
			verify_qualification_entry_mapping(&self.file, self.entry_address, self.size)
		}
	}

	impl Drop for SealedImage {
		fn drop(&mut self) {
			if self.handle != 0 {
				unsafe { libc::dlclose(self.handle as *mut libc::c_void) };
			}
		}
	}

	fn read(path: &Path, maximum: u64) -> Result<Vec<u8>> {
		if !path.is_absolute() {
			bail!("native qualification input must be absolute");
		}
		let file = std::fs::OpenOptions::new()
			.read(true)
			.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
			.open(path)?;
		let before = file.metadata()?;
		if !before.is_file() || before.len() > maximum {
			bail!("native qualification input exceeds its regular-file bound");
		}
		let mut bytes = Vec::new();
		file.take(maximum + 1).read_to_end(&mut bytes)?;
		if bytes.len() as u64 != before.len() {
			bail!("native qualification input extent changed");
		}
		Ok(bytes)
	}

	let path = std::env::var("HEPTA_TEST_WEIGHT_HIA_MANIFEST")?;
	let expected = std::env::var("HEPTA_TEST_WEIGHT_HIA_MANIFEST_SHA256")?;
	if !super::super::super::weight_config::valid_sha256(&expected) {
		bail!("native qualification requires the exact complete manifest SHA-256");
	}
	let raw = read(Path::new(&path), 16384)?;
	if super::super::hex(&Sha256::digest(&raw)) != expected {
		bail!("native qualification manifest changed");
	}
	let value = super::super::super::rea_evidence::parse_unique_json(&raw)?;
	let manifest: Manifest = serde_json::from_value(value)?;
	let expected_schema = match manifest.binding.profile()? {
		Profile::TensorV1 => "hepta.weight.hia-window-qualification-image.v1",
		Profile::HcsnF64V2 => "hepta.weight.hia-window-qualification-image.v2",
	};
	if manifest.schema != expected_schema
		|| manifest.entry != "f0"
		|| manifest.foreign_extent != MAX_WINDOW as u64
	{
		bail!("native qualification manifest ABI differs");
	}
	manifest.binding.validate()?;
	let image = read(Path::new(&manifest.image_path), 8 * 1024 * 1024)?;
	if !image.starts_with(b"\x7fELF")
		|| super::super::hex(&Sha256::digest(&image)) != manifest.binding.image_sha256
	{
		bail!("native qualification image changed");
	}
	let name = CString::new("hepta-weight-hia-qualification")?;
	let fd =
		unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) };
	if fd < 0 {
		return Err(std::io::Error::last_os_error().into());
	}
	let mut file = unsafe { File::from_raw_fd(fd) };
	file.write_all(&image)?;
	let required = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
	if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, required) } != 0 {
		return Err(std::io::Error::last_os_error().into());
	}
	let loader_path = CString::new(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
	let handle = unsafe { libc::dlopen(loader_path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
	if handle.is_null() {
		bail!("sealed native qualification ELF could not be loaded");
	}
	let symbol_name = CString::new("f0")?;
	let address = unsafe { libc::dlsym(handle, symbol_name.as_ptr()) };
	if address.is_null() {
		unsafe { libc::dlclose(handle) };
		bail!("native qualification f0 entry is missing");
	}
	let entry: NativeEntry = unsafe { std::mem::transmute(address) };
	let lease = Arc::new(SealedImage {
		binding: manifest.binding.clone(),
		file,
		handle: handle as usize,
		entry_address: address as usize,
		size: image.len() as u64,
	});
	// This is an opt-in fixture loader, not production image admission.
	unsafe { NativeTransform::from_qualified_entry(entry, manifest.binding, lease) }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[tokio::test]
#[ignore = "requires the frozen actual HIA image manifest and exact hash"]
async fn actual_hia_windows_match_original_transform_across_every_word_split() {
	let selected = tokio::task::spawn_blocking(qualification_image)
		.await
		.unwrap()
		.unwrap();
	for width in [2_usize, 4] {
		for split in 1..width {
			let temp = tempfile::tempdir().unwrap();
			let mut source = vec![0x3c_u8; 2 * MAX_WINDOW + 32];
			let at = MAX_WINDOW - split;
			let expected: Vec<_> = (0..width).map(|index| (index + 1) as u8).collect();
			let replacement: Vec<_> = (0..width).map(|index| (index + 17) as u8).collect();
			source[at..at + width].copy_from_slice(&expected);
			let change = ByteChange {
				index: 19,
				file_offset: at as u64,
				expected_hex: super::super::hex(&expected),
				replacement_hex: super::super::hex(&replacement),
			};
			let input = temp.path().join("source");
			tokio::fs::write(&input, &source).await.unwrap();
			let rust_path = temp.path().join("rust");
			let hia_path = temp.path().join("hia");
			let mut rust_input = tokio::fs::File::open(&input).await.unwrap();
			let mut hia_input = tokio::fs::File::open(&input).await.unwrap();
			let mut rust_output = tokio::fs::File::create(&rust_path).await.unwrap();
			let mut hia_output = tokio::fs::File::create(&hia_path).await.unwrap();
			let reference = super::super::transform_changes(
				&mut rust_input,
				Some(&mut rust_output),
				std::slice::from_ref(&change),
				source.len() as u64,
			)
			.await
			.unwrap();
			let actual = selected
				.transform(
					&mut hia_input,
					Some(&mut hia_output),
					&[change],
					source.len() as u64,
				)
				.await
				.unwrap();
			drop(rust_output);
			drop(hia_output);
			assert_eq!(actual, reference);
			assert_eq!(actual.2, width as u64);
			assert_eq!(
				tokio::fs::read(rust_path).await.unwrap(),
				tokio::fs::read(hia_path).await.unwrap()
			);
			assert_eq!(tokio::fs::read(input).await.unwrap(), source);
		}
	}
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
#[ignore = "requires the frozen actual HIA image manifest and exact hash"]
fn actual_hia_late_mismatch_and_malformed_frames_preserve_complete_window() {
	let selected = qualification_image().unwrap();
	let original = vec![0_u8; 4096];
	let mut changes = Vec::new();
	for index in 0..1024 {
		changes.push(ByteChange {
			index,
			file_offset: index * 4,
			expected_hex: "00000000".into(),
			replacement_hex: "0000803f".into(),
		});
	}
	let mut plan = frame(&changes, original.len() as u64).unwrap();
	put(&mut plan, 24, original.len() as u64);
	let mut window = original.clone();
	let changed = selected.apply_window(&plan, &mut window, &changes).unwrap();
	assert_eq!(changed, 2048);
	assert!(window.chunks_exact(4).all(|word| word == [0, 0, 128, 63]));
	changes[1023].expected_hex = "01000000".into();
	let mut bad = frame(&changes, original.len() as u64).unwrap();
	put(&mut bad, 24, original.len() as u64);
	let mut window = original.clone();
	assert!(selected.apply_window(&bad, &mut window, &changes).is_err());
	assert_eq!(window, original);
	for mutation in 0..5 {
		let mut malformed = plan.clone();
		match mutation {
			0 => put(&mut malformed, 48, 1),
			1 => put(&mut malformed, 32, 1025),
			2 => put(&mut malformed, 40, 24),
			3 => malformed.push(0),
			4 => put(&mut malformed, 64 + 32, 1),
			_ => unreachable!(),
		}
		let mut window = original.clone();
		let mut receipt = [0xa5_u8; 80];
		let observed = unsafe {
			(selected.entry)(
				malformed.as_ptr(),
				malformed.len() as u64,
				window.as_mut_ptr(),
				window.len() as u64,
				receipt.as_mut_ptr(),
				receipt.len() as u64,
			)
		};
		assert_eq!(observed, u64::from(u32::MAX));
		assert_eq!(window, original);
		assert_eq!(receipt, [0xa5; 80]);
	}
}
