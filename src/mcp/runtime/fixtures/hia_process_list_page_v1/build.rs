// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Copy one explicitly prepared, complete image tuple into Cargo's own output.
//!
//! This module starts no compiler, qualifier, Python, shell or network process.
//! The selected runtime verifies both complete executable bytes and source SHA
//! before its first call. The default build retains the original reference path.

use std::env;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

#[path = "../../jobs_inventory_native_contract.rs"]
mod contract;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const NAMES: [&str; 3] = ["cursor", "render", "wire"];

#[cfg(unix)]
fn identity(metadata: &fs::Metadata) -> [u64; 11] {
	use std::os::unix::fs::MetadataExt;
	[
		metadata.dev(),
		metadata.ino(),
		u64::from(metadata.mode()),
		metadata.nlink(),
		u64::from(metadata.uid()),
		u64::from(metadata.gid()),
		metadata.size(),
		metadata.mtime() as u64,
		metadata.mtime_nsec() as u64,
		metadata.ctime() as u64,
		metadata.ctime_nsec() as u64,
	]
}

#[cfg(not(unix))]
fn identity(metadata: &fs::Metadata) -> [u64; 11] {
	[metadata.len(), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
}

fn read_regular(path: &Path) -> Result<Vec<u8>> {
	println!("cargo:rerun-if-changed={}", path.display());
	let before = fs::symlink_metadata(path)?;
	if !before.file_type().is_file() {
		return Err(format!(
			"inventory image input is not an original regular file: {}",
			path.display()
		)
		.into());
	}
	let mut file = File::open(path)?;
	if identity(&before) != identity(&file.metadata()?) {
		return Err("inventory image input changed while opening".into());
	}
	let mut bytes = Vec::new();
	file.read_to_end(&mut bytes)?;
	if bytes.len() as u64 != before.len()
		|| identity(&before) != identity(&file.metadata()?)
		|| identity(&before) != identity(&fs::symlink_metadata(path)?)
	{
		return Err("inventory image input changed during its complete read".into());
	}
	Ok(bytes)
}

fn word(bytes: &[u8], at: usize) -> u64 {
	let mut out = [0; 8];
	out.copy_from_slice(&bytes[at..at + 8]);
	u64::from_le_bytes(out)
}

pub fn select() -> Result<()> {
	println!("cargo:rerun-if-env-changed=HEPTA_HIA_PROCESS_PAGE_PROFILE");
	println!("cargo:rerun-if-env-changed=HEPTA_HIA_PROCESS_PAGE_ARTIFACTS");
	println!("cargo:rustc-check-cfg=cfg(hia_process_list_page_native)");
	match env::var("HEPTA_HIA_PROCESS_PAGE_PROFILE") {
		Err(env::VarError::NotPresent) => return Ok(()),
		Ok(value) if value == "reference" => return Ok(()),
		Ok(value) if value == "native-process-page-v1"
			&& cfg!(all(target_os = "linux", target_arch = "x86_64", target_pointer_width = "64"))
			&& env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("x86_64")
			&& env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux")
			&& env::var("CARGO_CFG_TARGET_POINTER_WIDTH").as_deref() == Ok("64") => {},
		_ => return Err("HEPTA_HIA_PROCESS_PAGE_PROFILE must be absent, reference, or native-process-page-v1 on Linux x86_64 LP64".into()),
	}
	let root = env::var_os("CARGO_MANIFEST_DIR").ok_or("missing Cargo manifest directory")?;
	let root = Path::new(&root);
	let input = env::var_os("HEPTA_HIA_PROCESS_PAGE_ARTIFACTS")
		.ok_or("native-process-page-v1 requires the explicit complete qualified image tuple")?;
	let input = Path::new(&input).canonicalize()?;
	let manifest = read_regular(&input.join("manifest.bin"))?;
	if manifest.len() != contract::MANIFEST_BYTES
		|| &manifest[..8] != contract::MAGIC
		|| word(&manifest, 8) != 1
		|| word(&manifest, 16) != 3
		|| word(&manifest, 24) != 0
	{
		return Err("inventory image manifest header or extent differs".into());
	}
	let mut images = Vec::new();
	for (index, name) in NAMES.into_iter().enumerate() {
		let at = 32 + 112 * index;
		if word(&manifest, at) != contract::SOURCE_LENGTHS[index] as u64
			|| manifest[at + 8..at + 40] != contract::SOURCE_PINS[index]
			|| manifest[at + 48..at + 80].iter().all(|value| *value == 0)
			|| manifest[at + 80..at + 112].iter().all(|value| *value == 0)
		{
			return Err("inventory artifact source or image/report pin differs".into());
		}
		let leaf = format!("process_list_page_{name}_v1.hepta");
		let source = read_regular(
			&root
				.join("src/mcp/runtime/fixtures/hia_process_list_page_v1")
				.join(&leaf),
		)?;
		if source.len() != contract::SOURCE_LENGTHS[index] {
			return Err("inventory package source extent differs".into());
		}
		let canonical = root.join("hia/native").join(leaf);
		if canonical.exists() && read_regular(&canonical)? != source {
			return Err("inventory package source differs from its canonical HIA input".into());
		}
		let image = read_regular(&input.join(format!("{name}.bin")))?;
		if image.is_empty() || image.len() as u64 != word(&manifest, at + 40) {
			return Err("inventory native image extent differs".into());
		}
		images.push(image);
	}
	if read_regular(&input.join("manifest.bin"))? != manifest {
		return Err("inventory image manifest changed across the complete tuple read".into());
	}
	let out = env::var_os("OUT_DIR").ok_or("missing Cargo output directory")?;
	let out = Path::new(&out);
	for (name, image) in NAMES.into_iter().zip(images) {
		fs::write(out.join(format!("process-page-{name}.bin")), image)?;
	}
	fs::write(out.join("process-page-manifest.bin"), manifest)?;
	println!("cargo:rustc-cfg=hia_process_list_page_native");
	Ok(())
}
