// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Offline fixed-budget worker; callers must own its process and output directory.

use hepta_renewal_q147_active::{MAX_DIMENSION, MAX_ROWS, Work, solve};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::time::{Duration, Instant};

fn hash(bytes: &[u8]) -> String {
	Sha256::digest(bytes)
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect()
}

fn read_values(
	path: &str,
	words: usize,
	expected_sha: &str,
	work: &mut Work,
) -> Result<Vec<f64>, String> {
	let size = words.checked_mul(8).ok_or("input size overflow")?;
	if expected_sha.len() != 64
		|| !expected_sha
			.bytes()
			.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
	{
		return Err("lowercase SHA-256 required".into());
	}
	let file = File::open(path).map_err(|e| e.to_string())?;
	let metadata = file.metadata().map_err(|e| e.to_string())?;
	if !metadata.is_file() || metadata.len() != size as u64 {
		return Err("exact regular-file input length required".into());
	}
	let mut bytes = Vec::with_capacity(size);
	file.take(size as u64 + 1)
		.read_to_end(&mut bytes)
		.map_err(|e| e.to_string())?;
	*work.counts.entry("input_bytes_read").or_default() += bytes.len() as u64;
	if bytes.len() != size || hash(&bytes) != expected_sha {
		return Err("input SHA or length changed".into());
	}
	*work.counts.entry("input_hashes_checked").or_default() += 1;
	Ok(bytes
		.chunks_exact(8)
		.map(|c| f64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]))
		.collect())
}

fn execute(args: &[String], start: Instant) -> (Value, bool) {
	let mut io_work = Work::default();
	let mut work = Work::default();
	let mut budget = || {
		if start.elapsed() >= Duration::from_secs(120) {
			Err("whole-worker cooperative wall deadline".into())
		} else {
			Ok(())
		}
	};
	let result = (|| -> Result<Value, String> {
		let m = args[4].parse::<usize>().map_err(|e| e.to_string())?;
		let n = args[5].parse::<usize>().map_err(|e| e.to_string())?;
		if m == 0 || m > MAX_ROWS || n == 0 || n > MAX_DIMENSION {
			return Err("bounded input dimensions".into());
		}
		budget()?;
		let a = read_values(&args[1], m * n, &args[6], &mut io_work)?;
		let b = read_values(&args[2], m, &args[7], &mut io_work)?;
		budget()?;
		let solution = solve(&a, &b, n, &mut work, &mut budget)?;
		budget()?;
		Ok(json!({"point": solution.point, "multipliers": solution.multipliers}))
	})();
	let success = result.is_ok();
	let (status, solution, reason) = match result {
		Ok(value) => ("NUMERICAL_QP_ONLY", value, Value::Null),
		Err(reason) => ("ABSTAIN", Value::Null, Value::String(reason)),
	};
	(
		json!({"schema": "hepta-native-q147-active-v1", "status": status,
		"solution": solution, "reason": reason, "work": work.as_json(),
		"io_work": io_work.as_json(), "matrix_sha256": args[6], "rhs_sha256": args[7],
		"wall_seconds_before_output": start.elapsed().as_secs_f64(),
		"policy_and_exact_radius_validated": false, "neural_gradients": 0}),
		success,
	)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
	let start = Instant::now();
	let args: Vec<String> = std::env::args().collect();
	if args.len() != 8 {
		return Err(
			"usage: q147-active MATRIX.f64 RHS.f64 NEW_OUTPUT.json ROWS COLS MATRIX_SHA RHS_SHA"
				.into(),
		);
	}
	let mut options = OpenOptions::new();
	options.write(true).create_new(true);
	#[cfg(unix)]
	{
		use std::os::unix::fs::OpenOptionsExt;
		options.mode(0o600);
	}
	let mut output = options.open(&args[3])?;
	let (mut report, mut success) = execute(&args, start);
	let mut bytes = serde_json::to_vec(&report)?;
	if start.elapsed() >= Duration::from_secs(120) {
		report["status"] = json!("ABSTAIN");
		report["reason"] = json!("whole-worker deadline including serialization");
		report["solution"] = Value::Null;
		bytes = serde_json::to_vec(&report)?;
		success = false;
	}
	if bytes.len() > 32 * 1024 * 1024 {
		return Err("output cap".into());
	}
	output.write_all(&bytes)?;
	output.write_all(b"\n")?;
	output.sync_all()?;
	if !success {
		return Err("worker abstained; inspect owned output ledger".into());
	}
	Ok(())
}
