// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Offline source inspection. No session authority, compiler or inference entrypoint is called.
use hepta_shared_cosine_program_map::inspect;
use hepta_shared_cosine_source_adapter::sha256;
use serde_json::json;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::Instant;

fn bounded_read(path: &Path, limit: usize) -> Result<Vec<u8>, String> {
	let file = File::open(path).map_err(|e| e.to_string())?;
	let metadata = file.metadata().map_err(|e| e.to_string())?;
	if !metadata.is_file() || metadata.len() > limit as u64 {
		return Err("bounded regular source file required".into());
	}
	let mut bytes = Vec::with_capacity(metadata.len() as usize);
	file.take(limit as u64 + 1)
		.read_to_end(&mut bytes)
		.map_err(|e| e.to_string())?;
	if bytes.len() > limit || bytes.len() as u64 != metadata.len() {
		return Err("source file size changed or exceeded bound".into());
	}
	Ok(bytes)
}

fn run() -> Result<bool, String> {
	let args: Vec<_> = std::env::args_os().collect();
	if args.len() != 4 {
		return Err("usage: hepta-shared-cosine-program-map CHECKPOINT BASIS NEW_OUTPUT".into());
	}
	let mut output = OpenOptions::new()
		.write(true)
		.create_new(true)
		.mode(0o600)
		.open(&args[3])
		.map_err(|e| e.to_string())?;
	let started = Instant::now();
	let result = (|| {
		let checkpoint = bounded_read(Path::new(&args[1]), 4 * 1024 * 1024)?;
		let basis = bounded_read(Path::new(&args[2]), 8 * 1024 * 1024)?;
		inspect(&checkpoint, &basis)
	})();
	let success = result.is_ok();
	let record = match result {
		Ok(map) => json!({"status":"AUTHENTICATED_STATIC_PROGRAM_MAP","map":map}),
		Err(reason) => json!({"status":"REFUSED","reason":reason,"model_forward_calls":0,
			"gradient_calls":0,"weight_writes":0,"production_promotion":false}),
	};
	let bytes = serde_json::to_vec_pretty(&record).map_err(|e| e.to_string())?;
	output
		.write_all(&bytes)
		.and_then(|_| output.write_all(b"\n"))
		.and_then(|_| output.sync_all())
		.map_err(|e| e.to_string())?;
	let parent = Path::new(&args[3])
		.parent()
		.filter(|p| !p.as_os_str().is_empty())
		.unwrap_or_else(|| Path::new("."));
	File::open(parent)
		.and_then(|file| file.sync_all())
		.map_err(|e| e.to_string())?;
	let mut committed = bytes;
	committed.push(b'\n');
	println!(
		"{}",
		json!({"status":record["status"],"output_sha256":sha256(&committed),
		"read_parse_map_write_wall_seconds":started.elapsed().as_secs_f64(),
		"model_forward_calls":0,"gradient_calls":0,"weight_writes":0})
	);
	Ok(success)
}

fn main() {
	match run() {
		Ok(true) => {}
		Ok(false) => std::process::exit(2),
		Err(reason) => {
			eprintln!("{reason}");
			std::process::exit(2);
		}
	}
}
