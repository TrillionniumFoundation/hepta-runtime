// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Create-only research proposal publication. No held input or production effect is accepted.

use hepta_shared_cosine_compiler::{compiler, source};
use hepta_shared_cosine_source_adapter::sha256;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

type Result<T> = std::result::Result<T, String>;

fn bounded_read(path: &Path, limit: usize) -> Result<Vec<u8>> {
	let metadata = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
	if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > limit as u64 {
		return Err("bounded regular input file required".into());
	}
	let input = File::open(path).map_err(|e| e.to_string())?;
	if !input.metadata().map_err(|e| e.to_string())?.is_file() {
		return Err("input changed type before read".into());
	}
	let mut bytes = Vec::new();
	input
		.take(limit as u64 + 1)
		.read_to_end(&mut bytes)
		.map_err(|e| e.to_string())?;
	if bytes.len() > limit {
		return Err("bounded input grew beyond its cap".into());
	}
	Ok(bytes)
}
fn sync_directory(path: &Path) -> Result<()> {
	File::open(path)
		.and_then(|f| f.sync_all())
		.map_err(|e| e.to_string())
}
fn publish(directory: &Path, name: &str, bytes: &[u8]) -> Result<String> {
	let mut file = OpenOptions::new()
		.write(true)
		.create_new(true)
		.open(directory.join(name))
		.map_err(|e| e.to_string())?;
	file.write_all(bytes)
		.and_then(|_| file.sync_all())
		.map_err(|e| e.to_string())?;
	sync_directory(directory)?;
	Ok(sha256(bytes))
}
fn pretty(value: &Value) -> Result<Vec<u8>> {
	let mut bytes = serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?;
	bytes.push(b'\n');
	Ok(bytes)
}
fn f64_bytes(values: &[f64]) -> Result<Vec<u8>> {
	if values.iter().any(|x| !x.is_finite()) {
		return Err("nonfinite compiler artifact".into());
	}
	Ok(values.iter().flat_map(|x| x.to_le_bytes()).collect())
}
fn implementation() -> Value {
	let sources: &[(&str, &[u8])] = &[
		("compiler/Cargo.toml", include_bytes!("../Cargo.toml")),
		("compiler/src/lib.rs", include_bytes!("lib.rs")),
		("compiler/src/main.rs", include_bytes!("main.rs")),
		("compiler/src/source.rs", include_bytes!("source.rs")),
		("compiler/src/compiler.rs", include_bytes!("compiler.rs")),
		("compiler/src/solver.rs", include_bytes!("solver.rs")),
		("compiler/src/selection.rs", include_bytes!("selection.rs")),
		(
			"metric/src/metric.rs",
			include_bytes!("../../shared_cosine_metric_20261129/src/metric.rs"),
		),
		(
			"metric/src/metric_differential.rs",
			include_bytes!("../../shared_cosine_metric_20261129/src/metric_differential.rs"),
		),
		(
			"source_adapter/src/lib.rs",
			include_bytes!("../../shared_cosine_source_adapter_20261129/src/lib.rs"),
		),
		(
			"source_adapter/src/profile.rs",
			include_bytes!("../../shared_cosine_source_adapter_20261129/src/profile.rs"),
		),
	];
	let hashes: BTreeMap<_, _> = sources
		.iter()
		.map(|(name, bytes)| (*name, sha256(bytes)))
		.collect();
	json!({
		"source_files":hashes,"package_version":env!("CARGO_PKG_VERSION"),
		"source_commit_build_claim":option_env!("HEPTA_COMPILER_SOURCE_COMMIT"),
		"cargo_lock_sha256_build_claim":option_env!("HEPTA_COMPILER_LOCK_SHA256"),
		"build_claims_are_external_provenance":true
	})
}
fn owned_directory(path: &Path) -> Result<()> {
	if !cfg!(unix) {
		return Err("research CLI requires Unix owned-directory semantics".into());
	}
	let mut builder = fs::DirBuilder::new();
	#[cfg(unix)]
	{
		use std::os::unix::fs::DirBuilderExt;
		builder.mode(0o700);
	}
	builder.create(path).map_err(|e| e.to_string())?;
	if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
		sync_directory(parent)?;
	}
	sync_directory(path)
}

fn run() -> Result<()> {
	let arguments: Vec<_> = std::env::args_os().skip(1).collect();
	if arguments.len() != 3 {
		return Err("usage: hepta-shared-cosine-compiler ORIGINAL_PARENT_PT ORIGINAL_BASIS_NPZ NEW_OUTPUT_DIRECTORY".into());
	}
	let parent = bounded_read(Path::new(&arguments[0]), 4 * 1024 * 1024)?;
	let basis = bounded_read(Path::new(&arguments[1]), 4 * 1024 * 1024)?;
	let data = source::load(&parent, &basis)?;
	let executable = std::env::current_exe().map_err(|e| e.to_string())?;
	let executable_sha = sha256(&bounded_read(&executable, 64 * 1024 * 1024)?);
	let source_identity = implementation();
	let directory = PathBuf::from(&arguments[2]);
	owned_directory(&directory)?;
	let started = SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.map_err(|e| e.to_string())?
		.as_secs();
	let intent = json!({
		"schema":"hepta.native-objective-compiler.intent.v1",
		"seed":data.seed,"source":data.source_binding,"implementation":source_identity,
		"executable_sha256":executable_sha,"started_unix_seconds":started,
		"charged_upper_bounds":{"train_score_contexts":1,"target_ce_gradients":1,
			"exact_two_sided_jvps":16,"svd":1,"symmetric_eigensolves":1,"dev_score_contexts":4,
			"held_score_contexts":0,"optimizer_updates":0,"encoder_forwards":0},
		"interruption_policy":"charged bounds persist; exact consumed prefix UNKNOWN without complete result",
		"budget_is_per_invocation":true,"production_session_ledger":false,
		"no_held_input":true,"promotion":false
	});
	let intent_hash = publish(&directory, "intent.json", &pretty(&intent)?)?;
	// Model work starts only after the claim is synced. This research directory is never reopened.
	let compiled = match compiler::compile(&data) {
		Ok(value) => value,
		Err(message) => {
			let failure = json!({
				"schema":"hepta.native-objective-compiler.failure.v1","intent_sha256":intent_hash,
				"error":message,"completed":false,"exact_consumed_prefix":"UNKNOWN",
				"charged_upper_bounds":intent["charged_upper_bounds"],"promotion":false
			});
			if let Ok(bytes) = pretty(&failure) {
				let _ = publish(&directory, "FAILURE.json", &bytes);
			}
			return Err(message);
		}
	};
	let mut artifacts = BTreeMap::new();
	for (name, bytes) in [
		("selected.f32", compiled.selected.clone()),
		("gradient.f64", f64_bytes(&compiled.gradient)?),
		("delta.f64", f64_bytes(&compiled.delta)?),
		(
			"selected-dev.scores.f64",
			f64_bytes(&compiled.selected_dev_scores)?,
		),
	] {
		artifacts.insert(name.to_owned(), publish(&directory, name, &bytes)?);
	}
	let directions: Vec<f64> = compiled
		.directions
		.iter()
		.flat_map(|m| m.values.iter().copied())
		.collect();
	artifacts.insert(
		"directions.f64".to_owned(),
		publish(&directory, "directions.f64", &f64_bytes(&directions)?)?,
	);
	for (index, bytes) in compiled.candidates.iter().enumerate() {
		let name = format!("candidate-{index}.f32");
		artifacts.insert(name.clone(), publish(&directory, &name, bytes)?);
	}
	let result = json!({
		"schema":"hepta.native-objective-compiler.bundle.v1",
		"completed":true,"intent_sha256":intent_hash,"intent":intent,
		"compilation":compiled.evidence,"artifacts":artifacts,
		"layout":{"gradient.f64":[96,256],"delta.f64":[96,256],"directions.f64":[16,96,256],
			"selected-dev.scores.f64":[1147,72],"selected.f32":[96,256],
			"byte_order":"little-endian","array_order":"C"},
		"publication_scope":"owned nonadversarial research directory; RESULT.json is the completion marker",
		"held_loaded":false,"promotion":false
	});
	let result_sha = publish(&directory, "RESULT.json", &pretty(&result)?)?;
	println!(
		"{}",
		json!({
			"completed":true,"seed":data.seed,"result_sha256":result_sha,
			"candidate_sha256":sha256(&compiled.selected),"promotion":false
		})
	);
	Ok(())
}

fn main() -> ExitCode {
	let arguments: Vec<_> = std::env::args_os().skip(1).collect();
	let result = if arguments.len() == 1 && arguments[0] == "--source-stdio-v1" {
		hepta_shared_cosine_compiler::worker::serve_once()
	} else if arguments.len() == 1 && arguments[0] == "--worker-isolation-probe-v1" {
		hepta_shared_cosine_compiler::worker::isolation_probe()
	} else {
		run()
	};
	match result {
		Ok(()) => ExitCode::SUCCESS,
		Err(error) => {
			eprintln!("{error}");
			ExitCode::FAILURE
		}
	}
}
