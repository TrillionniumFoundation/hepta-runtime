// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Local research CLI around the pure fixed-source preparation adapter.

use hepta_shared_cosine_source_adapter::{Request, Result, prepare};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;

fn read(path: &str, maximum: usize) -> Result<Vec<u8>> {
	let metadata = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
	if !metadata.is_file() || metadata.len() > maximum as u64 {
		return Err("bounded regular source required".into());
	}
	let file = File::open(path).map_err(|e| e.to_string())?;
	let mut bytes = Vec::new();
	file.take(maximum as u64 + 1)
		.read_to_end(&mut bytes)
		.map_err(|e| e.to_string())?;
	if bytes.len() > maximum || bytes.len() as u64 != metadata.len() {
		return Err("source changed during bounded capture".into());
	}
	Ok(bytes)
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
	let mut file = OpenOptions::new()
		.write(true)
		.create_new(true)
		.mode(0o600)
		.open(path)
		.map_err(|e| e.to_string())?;
	file.write_all(bytes)
		.and_then(|()| file.sync_all())
		.map_err(|e| e.to_string())
}

fn run() -> Result<()> {
	let args: Vec<String> = std::env::args().collect();
	if args.len() != 9 {
		return Err("usage: source-adapter PARENT_PT HELD_NPZ CANDIDATE_F32 CANDIDATE_SHA SELECTION SELECTION_SHA GAIN NEW_OUTPUT_DIR".into());
	}
	let checkpoint = read(&args[1], 4 * 1024 * 1024)?;
	let held = read(&args[2], 1024 * 1024)?;
	let candidate = read(&args[3], 96 * 256 * 4)?;
	let selection = read(&args[5], 1024 * 1024)?;
	let prepared = prepare(Request {
		checkpoint: &checkpoint,
		held_npz: &held,
		candidate_f32: &candidate,
		expected_candidate_sha256: &args[4],
		selection: &selection,
		expected_selection_sha256: &args[6],
		declared_gain: args[7].parse::<f64>().map_err(|e| e.to_string())?,
	})?;
	// No directory or parameter artifact exists before all source and radius checks pass.
	let root = Path::new(&args[8]);
	fs::DirBuilder::new()
		.mode(0o700)
		.create(root)
		.map_err(|e| e.to_string())?;
	write_new(&root.join("bundle.bin"), &prepared.bundle)?;
	write_new(
		&root.join("PREPARED.json"),
		prepared.receipt_json.as_bytes(),
	)?;
	File::open(root)
		.and_then(|file| file.sync_all())
		.map_err(|e| e.to_string())?;
	println!("{}", prepared.receipt_json);
	Ok(())
}

fn main() {
	if let Err(error) = run() {
		eprintln!("{error}");
		std::process::exit(1);
	}
}
