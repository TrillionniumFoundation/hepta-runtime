// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Offline create-only .pt proposal and restoration; no model or production path.
#[path = "../checkpoint_writer.rs"]
mod checkpoint_writer;

use hepta_shared_cosine_source_adapter::sha256;
use std::{
	env,
	fs::{File, OpenOptions},
	io::{Read, Write},
	path::Path,
	process::ExitCode,
};
type Result<T> = std::result::Result<T, String>;

fn read(path: &Path, cap: usize) -> Result<Vec<u8>> {
	let before = std::fs::symlink_metadata(path).map_err(|e| e.to_string())?;
	if !before.is_file() || before.file_type().is_symlink() || before.len() > cap as u64 {
		return Err("bounded regular input file required".into());
	}
	let file = File::open(path).map_err(|e| e.to_string())?;
	if !file.metadata().map_err(|e| e.to_string())?.is_file() {
		return Err("opened input is not regular".into());
	}
	let mut bytes = Vec::new();
	file.take(cap as u64 + 1)
		.read_to_end(&mut bytes)
		.map_err(|e| e.to_string())?;
	if bytes.len() > cap {
		return Err("input exceeds its fixed limit".into());
	}
	Ok(bytes)
}
fn run() -> Result<()> {
	let args: Vec<String> = env::args().collect();
	if args.len() != 6 {
		return Err("usage: full_checkpoint_writer apply|restore PARENT.pt HEAD.f32|CHILD.pt NEW_OUTPUT.pt EXPECTED_INPUT_SHA256".into());
	}
	let operation = &args[1];
	if operation != "apply" && operation != "restore" {
		return Err("unknown fixed operation".into());
	}
	let original = read(Path::new(&args[2]), 4 * 1024 * 1024)?;
	let other = read(
		Path::new(&args[3]),
		if operation == "apply" {
			96 * 256 * 4
		} else {
			4 * 1024 * 1024
		},
	)?;
	let output = if operation == "apply" {
		checkpoint_writer::apply(&original, &other, &args[5])?
	} else {
		checkpoint_writer::restore(&original, &other, &args[5])?
	};
	let destination = Path::new(&args[4]);
	let parent = destination.parent().ok_or("output parent absent")?;
	if !parent.is_dir() {
		return Err("output directory must already exist".into());
	}
	let mut options = OpenOptions::new();
	options.write(true).create_new(true);
	#[cfg(unix)]
	{
		use std::os::unix::fs::OpenOptionsExt;
		options.mode(0o600);
	}
	let mut file = options.open(destination).map_err(|e| e.to_string())?;
	file.write_all(&output.bytes)
		.and_then(|_| file.sync_all())
		.map_err(|e| e.to_string())?;
	File::open(parent)
		.and_then(|f| f.sync_all())
		.map_err(|e| e.to_string())?;
	let readback = read(destination, 4 * 1024 * 1024)?;
	if readback != output.bytes {
		return Err("actual created checkpoint readback differs".into());
	}
	let mut receipt = output.receipt;
	receipt["actual_output_readback_sha256"] = sha256(&readback).into();
	receipt["create_only_output"] = true.into();
	receipt["original_file_modified"] = false.into();
	println!(
		"{}",
		serde_json::to_string(&receipt).map_err(|e| e.to_string())?
	);
	Ok(())
}
fn main() -> ExitCode {
	match run() {
		Ok(()) => ExitCode::SUCCESS,
		Err(error) => {
			eprintln!("{error}");
			ExitCode::FAILURE
		}
	}
}
