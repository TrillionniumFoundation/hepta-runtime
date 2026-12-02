// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Explicit-config access to the existing native inspect/patch/inverse owner.
//! This research example executes no network and makes no behavior, NDU or
//! serving-activation claim. One request contains at most one tensor patch.

use anyhow::{anyhow, bail, Context, Result};
use hepta_runtime::mcp::{rea_model, runtime, weight_artifact, weight_tensor};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::Path;
use tokio::io::AsyncReadExt;

const MAX_INPUT_BYTES: u64 = 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
	expected_implementation_sha256: String,
	operation: Operation,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Operation {
	Inspect {
		path: String,
		expected_sha256: String,
	},
	Roundtrip {
		params: weight_tensor::PatchTensorParams,
	},
}

fn implementation_sha256() -> String {
	let sources: &[(&str, &[u8])] = &[
		(
			"example",
			include_bytes!("weight-generic-artifact-research.rs"),
		),
		(
			"weight_tensor",
			include_bytes!("../src/mcp/weight_tensor.rs"),
		),
		(
			"weight_artifact",
			include_bytes!("../src/mcp/weight_artifact.rs"),
		),
		("rea_model", include_bytes!("../src/mcp/rea_model.rs")),
		(
			"rea_model_parser",
			include_bytes!("../src/mcp/rea_model_parser.rs"),
		),
		(
			"rea_model_worker",
			include_bytes!("../src/mcp/rea_model_worker.rs"),
		),
		("rea_files", include_bytes!("../src/mcp/rea_files.rs")),
		("Cargo.toml", include_bytes!("../Cargo.toml")),
		("Cargo.lock", include_bytes!("../Cargo.lock")),
	];
	let mut hash = Sha256::new();
	hash.update(b"hepta.generic-artifact.research-source.v1\0");
	for (name, raw) in sources {
		hash.update((name.len() as u64).to_le_bytes());
		hash.update(name.as_bytes());
		hash.update((raw.len() as u64).to_le_bytes());
		hash.update(raw);
	}
	hash.finalize()
		.iter()
		.map(|byte| format!("{byte:02x}"))
		.collect()
}

fn same_metadata(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
	#[cfg(unix)]
	{
		use std::os::unix::fs::MetadataExt;
		(
			a.dev(),
			a.ino(),
			a.len(),
			a.mode(),
			a.uid(),
			a.gid(),
			a.nlink(),
			a.mtime(),
			a.mtime_nsec(),
			a.ctime(),
			a.ctime_nsec(),
		) == (
			b.dev(),
			b.ino(),
			b.len(),
			b.mode(),
			b.uid(),
			b.gid(),
			b.nlink(),
			b.mtime(),
			b.mtime_nsec(),
			b.ctime(),
			b.ctime_nsec(),
		)
	}
	#[cfg(not(unix))]
	{
		let _ = (a, b);
		false
	}
}

async fn read_input(path: &str) -> Result<Vec<u8>> {
	if !Path::new(path).is_absolute() {
		bail!("research inputs require explicit absolute paths");
	}
	let mut options = tokio::fs::OpenOptions::new();
	options.read(true);
	#[cfg(unix)]
	options.custom_flags(libc::O_NOFOLLOW);
	let mut file = options.open(path).await?;
	let before = file.metadata().await?;
	let path_before = tokio::fs::symlink_metadata(path).await?;
	if !before.is_file() || before.len() > MAX_INPUT_BYTES || !same_metadata(&before, &path_before)
	{
		bail!("research input is not a stable bounded regular file");
	}
	#[cfg(unix)]
	{
		use std::os::unix::fs::MetadataExt;
		if before.nlink() != 1
			|| before.mode() & 0o777 != 0o600
			|| before.uid() != unsafe { libc::geteuid() }
		{
			bail!("research input must be private, owned and singly linked");
		}
	}
	let mut bytes = Vec::new();
	(&mut file)
		.take(MAX_INPUT_BYTES + 1)
		.read_to_end(&mut bytes)
		.await?;
	let after = file.metadata().await?;
	let path_after = tokio::fs::symlink_metadata(path).await?;
	if bytes.len() as u64 != before.len()
		|| bytes.len() as u64 > MAX_INPUT_BYTES
		|| !same_metadata(&before, &after)
		|| !same_metadata(&before, &path_after)
	{
		bail!("research input changed while being captured");
	}
	Ok(bytes)
}

async fn inspect(path: String, expected_sha256: String) -> Result<Value> {
	if expected_sha256.len() != 64
		|| !expected_sha256
			.bytes()
			.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
	{
		bail!("inspection requires a complete lowercase source SHA-256");
	}
	let report: Value = serde_json::from_str(
		&rea_model::inspect_model_artifact(rea_model::InspectModelArtifactParams {
			path,
			collection: rea_model::Collection::Tensors,
			offset: 0,
			limit: 256,
			hash: rea_model::HashMode::Full,
			expected_version: None,
			expected_header_sha256: None,
		})
		.await?,
	)?;
	if report["source"]["full_sha256"].as_str() != Some(expected_sha256.as_str()) {
		bail!("native inspection differs from the pinned complete source");
	}
	Ok(report)
}

async fn roundtrip(params: weight_tensor::PatchTensorParams) -> Result<Value> {
	let original_sha = params.expected_sha256.clone();
	let candidate: Value = serde_json::from_str(&weight_artifact::patch(params).await?)?;
	let id = candidate["artifact_id"]
		.as_str()
		.ok_or_else(|| anyhow!("native patch receipt omitted its artifact identity"))?;
	let inverse: Value = serde_json::from_str(
		&weight_artifact::restore(weight_artifact::RestoreParams {
			artifact_id: id.into(),
		})
		.await?,
	)?;
	if inverse["sha256"].as_str() != Some(original_sha.as_str())
		|| candidate["source_modified"] != false
		|| inverse["source_modified"] != false
		|| candidate["production_eligible"] != false
		|| inverse["production_eligible"] != false
		|| candidate["behavior_evaluated"] != false
		|| inverse["behavior_evaluated"] != false
	{
		bail!("native artifact roundtrip receipt exceeds its storage-only contract");
	}
	Ok(json!({
		"candidate":candidate, "inverse":inverse,
		"whole_source_sha256_restored":original_sha,
		"full_file_equality_independently_rechecked_by_driver":false,
		"artifact_owner_only":true,
		"new_model_forwards":0, "behavior_evaluated":false,
		"effective_lora_radius_verified_by_native_owner":false,
		"NDU_status":"Unpriced", "active_model_pointer_changed":false,
		"production_eligible":false
	}))
}

async fn run(args: &[String]) -> Result<()> {
	if args.len() != 3 {
		bail!("usage: weight-generic-artifact-research ABSOLUTE_CONFIG_JSON ABSOLUTE_REQUEST_JSON");
	}
	let config: runtime::RuntimeConfig = serde_json::from_slice(&read_input(&args[1]).await?)
		.context("invalid explicit research runtime configuration")?;
	config.validate()?;
	let request: Request = serde_json::from_slice(&read_input(&args[2]).await?)
		.context("invalid bounded generic-artifact research request")?;
	if request.expected_implementation_sha256 != implementation_sha256() {
		bail!("generic-artifact compiled implementation identity mismatch");
	}
	runtime::init_runtime(config)?;
	let (operation, result) = match request.operation {
		Operation::Inspect {
			path,
			expected_sha256,
		} => ("inspect", inspect(path, expected_sha256).await?),
		Operation::Roundtrip { params } => ("roundtrip", roundtrip(params).await?),
	};
	println!(
		"{}",
		serde_json::to_string(&json!({
			"schema":"hepta.generic-artifact.research.v1",
			"implementation_sha256":implementation_sha256(),
			"operation":operation, "result":result,
			"model_executed":false, "production_eligible":false
		}))?
	);
	Ok(())
}

fn main() -> Result<()> {
	let args: Vec<_> = std::env::args().collect();
	if args.len() == 4 && args[1] == "rea-model-worker" && args[2] == "--request" {
		return rea_model::serve_once(&args[3]);
	}
	if args.len() == 2 && args[1] == "--implementation-sha256" {
		println!("{}", implementation_sha256());
		return Ok(());
	}
	tokio::runtime::Builder::new_multi_thread()
		.worker_threads(2)
		.enable_all()
		.build()?
		.block_on(run(&args))
}

#[cfg(test)]
#[path = "weight-generic-artifact-research/tests.rs"]
mod tests;
