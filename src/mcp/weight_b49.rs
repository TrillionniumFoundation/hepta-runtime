// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Source-bound F64 B49 plans and reversible native full-policy qualification.
//!
//! The existing artifact owner performs every exact patch and inverse. Neither
//! mode adopts a model. A detached waiter cannot cancel the retained task before
//! its compensation; a process crash is not claimed to complete compensation.
//! The unchanged input and the artifact's durable inverse remain authoritative.

use anyhow::{ensure, Context, Result};
use num_bigint::BigInt;
use rmcp::schemars;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::{
	rea_evidence::parse_unique_json,
	rea_files, rea_model, runtime, weight_artifact,
	weight_certificate::exact::units,
	weight_config, weight_forward, weight_semantic,
	weight_semantic::core::b49,
	weight_tensor::{ExactElementEdit, PatchTensorParams},
};

const MAX_REQUEST_BYTES: usize = 3 * 1024 * 1024;
const MAX_CONTAINER_BYTES: u64 = 3 * 1024 * 1024;
const TENSOR: &str = "network.f64";

#[derive(Clone, Copy, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
	/// Read-only native value plan; publishes no artifact.
	Plan,
	/// Publish, evaluate and always restore, including a passing isolated candidate.
	Roundtrip,
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PublicSchedule {
	pub public_json: String,
	pub expected_public_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Params {
	pub operation: Operation,
	/// Exactly hepta.joint-renewal.b49-full-state-guard.v1.
	pub profile: String,
	/// SHA256 of the fixed ordered compiled-source identity described in B49_GUARD.md.
	pub expected_implementation_sha256: String,
	/// Workspace-local lossless F64 network overlay with its original full JSON in metadata.
	pub path: String,
	pub expected_sha256: String,
	pub checkpoint_json: String,
	pub expected_checkpoint_sha256: String,
	/// Full candidate JSON. Only w2[3][0..48] and b2[3] may differ.
	pub candidate_checkpoint_json: String,
	pub expected_candidate_checkpoint_sha256: String,
	/// All positive-support full causal states are enumerated for these 1..128 schedules.
	pub worlds: Vec<PublicSchedule>,
	/// Exact binary64 Euclidean radius for this 49-coefficient displacement.
	pub maximum_update_l2_norm: f64,
	/// Explicit research cost in task-utility units; not independently calibrated.
	pub declared_edit_cost: f64,
	/// Require strict uniform-cohort mean net lower gain above this nonnegative value.
	pub minimum_net_gain: f64,
}

const SOURCES: &[(&str, &[u8])] = &[
	("src/mcp/weight_b49.rs", include_bytes!("weight_b49.rs")),
	(
		"src/mcp/weight_semantic/b49.rs",
		include_bytes!("weight_semantic/b49.rs"),
	),
	(
		"src/mcp/weight_semantic/lib.rs",
		include_bytes!("weight_semantic/lib.rs"),
	),
	(
		"src/mcp/weight_semantic.rs",
		include_bytes!("weight_semantic.rs"),
	),
	(
		"src/mcp/weight_semantic/target_contract.json",
		include_bytes!("weight_semantic/target_contract.json"),
	),
	(
		"src/mcp/weight_certificate_exact.rs",
		include_bytes!("weight_certificate_exact.rs"),
	),
	(
		"src/mcp/weight_tensor.rs",
		include_bytes!("weight_tensor.rs"),
	),
	(
		"src/mcp/weight_artifact.rs",
		include_bytes!("weight_artifact.rs"),
	),
	(
		"src/mcp/weight_forward.rs",
		include_bytes!("weight_forward.rs"),
	),
	("src/mcp/rea_files.rs", include_bytes!("rea_files.rs")),
	("src/mcp/rea_model.rs", include_bytes!("rea_model.rs")),
	("Cargo.lock", include_bytes!("../../Cargo.lock")),
];

fn sha(bytes: &[u8]) -> String {
	Sha256::digest(bytes)
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect()
}

fn implementation_sha256() -> String {
	let mut hash = Sha256::new();
	hash.update(b"hepta.b49-guard-source.v1\0");
	for (path, bytes) in SOURCES {
		hash.update((path.len() as u64).to_le_bytes());
		hash.update(path.as_bytes());
		hash.update((bytes.len() as u64).to_le_bytes());
		hash.update(bytes);
	}
	hash.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn payload(values: &[f64]) -> Vec<u8> {
	values
		.iter()
		.flat_map(|value| value.to_le_bytes())
		.collect()
}

fn prepare(params: &Params) -> Result<(b49::Program, Vec<ExactElementEdit>, Value)> {
	ensure!(
		serde_json::to_vec(params)?.len() <= MAX_REQUEST_BYTES,
		"B49 request exceeds 3 MiB"
	);
	ensure!(
		params.profile == b49::PROFILE,
		"unsupported B49 semantic profile"
	);
	for value in [
		&params.expected_implementation_sha256,
		&params.expected_sha256,
		&params.expected_checkpoint_sha256,
		&params.expected_candidate_checkpoint_sha256,
	] {
		ensure!(
			weight_config::valid_sha256(value),
			"B49 requires full lowercase SHA256 identities"
		);
	}
	ensure!(
		params.expected_implementation_sha256 == implementation_sha256(),
		"B49 compiled implementation identity differs"
	);
	ensure!(
		params.checkpoint_json.len() <= 1024 * 1024
			&& params.candidate_checkpoint_json.len() <= 1024 * 1024,
		"B49 checkpoint exceeds 1 MiB"
	);
	ensure!(
		sha(params.checkpoint_json.as_bytes()) == params.expected_checkpoint_sha256
			&& sha(params.candidate_checkpoint_json.as_bytes())
				== params.expected_candidate_checkpoint_sha256,
		"B49 checkpoint identity differs"
	);
	ensure!(
		!params.worlds.is_empty() && params.worlds.len() <= 128,
		"B49 cohort size outside 1..128"
	);
	for world in &params.worlds {
		ensure!(
			world.public_json.len() <= 16 * 1024
				&& weight_config::valid_sha256(&world.expected_public_sha256)
				&& sha(world.public_json.as_bytes()) == world.expected_public_sha256,
			"B49 public schedule identity differs"
		);
		parse_unique_json(world.public_json.as_bytes())
			.context("duplicate or invalid public schedule fields")?;
	}
	ensure!(
		params.maximum_update_l2_norm.is_finite() && params.maximum_update_l2_norm >= 0.,
		"invalid exact F64 update radius"
	);
	ensure!(
		params.declared_edit_cost.is_finite()
			&& params.declared_edit_cost >= 0.
			&& params.minimum_net_gain.is_finite()
			&& params.minimum_net_gain >= 0.,
		"invalid value cost or threshold"
	);
	let program = b49::admit(
		parse_unique_json(params.checkpoint_json.as_bytes())?,
		parse_unique_json(params.candidate_checkpoint_json.as_bytes())?,
	)?;
	let mut square = BigInt::from(0_u8);
	let mut edits = Vec::new();
	for (index, (before, after)) in program.before.iter().zip(&program.after).enumerate() {
		if !b49::is_belief_index(index) {
			continue;
		}
		let difference = units(after.to_bits())? - units(before.to_bits())?;
		square += &difference * &difference;
		if before.to_bits() != after.to_bits() {
			edits.push(ExactElementEdit {
				index: index as u64,
				expected_hex: before
					.to_le_bytes()
					.iter()
					.map(|b| format!("{b:02x}"))
					.collect(),
				replacement_hex: after
					.to_le_bytes()
					.iter()
					.map(|b| format!("{b:02x}"))
					.collect(),
			});
		}
	}
	let radius = units(params.maximum_update_l2_norm.to_bits())?;
	ensure!(
		square <= &radius * &radius,
		"exact F64 B49 displacement exceeds radius"
	);
	ensure!(
		!edits.is_empty(),
		"B49 candidate contains no changed parameter words"
	);
	let budget = json!({"within_budget":true,"elements_checked":49,
		"squared_displacement_integer_hex":square.to_str_radix(16),"unit_binary_exponent":-2148,
		"maximum_update_l2_norm":params.maximum_update_l2_norm,
		"radius_f64_bits":format!("{:016x}",params.maximum_update_l2_norm.to_bits()),
		"arithmetic":"exact integer interpretation of binary64 pairs and exact radius square"});
	Ok((program, edits, budget))
}

async fn authenticate(
	file: &mut tokio::fs::File,
	expected_sha: &str,
	original_json: &str,
	expected_words: &[f64],
) -> Result<()> {
	let before = file.metadata().await?;
	ensure!(
		before.is_file() && (9..=MAX_CONTAINER_BYTES).contains(&before.len()),
		"B49 container is not a bounded regular file"
	);
	let report = rea_model::inspect_tensor_descriptor(file, TENSOR).await?;
	let tensor = &report["result"]["tensor"];
	let length = b49::NETWORK_WORDS * 8;
	ensure!(
		tensor["dtype"] == "F64"
			&& tensor["shape"] == json!([b49::NETWORK_WORDS.to_string()])
			&& tensor["byte_length"].as_u64() == Some(length as u64),
		"B49 requires the complete fixed F64 network vector"
	);
	let offset = tensor["file_offset"]
		.as_u64()
		.context("network extent missing")? as usize;
	let (full_sha, bytes) =
		weight_forward::capture(file, before.len(), 0, before.len() as usize).await?;
	#[cfg(unix)]
	rea_files::ensure_unchanged(&before, &file.metadata().await?)?;
	ensure!(
		full_sha == expected_sha,
		"B49 complete container SHA256 differs"
	);
	let header = u64::from_le_bytes(bytes[..8].try_into()?) as usize;
	ensure!(
		header <= bytes.len() - 8 && 8 + header == offset && offset + length == bytes.len(),
		"B49 fixed container extent differs"
	);
	let value = parse_unique_json(&bytes[8..offset])?;
	let map = value
		.as_object()
		.context("B49 container header must be an object")?;
	ensure!(
		map.len() == 2 && map.contains_key("__metadata__") && map.contains_key(TENSOR),
		"B49 container has an unbound tensor"
	);
	let metadata = &value["__metadata__"];
	ensure!(
		metadata["schema"] == "hepta.fit53.lossless-network-overlay.v1"
			&& metadata["original_checkpoint_json"] == original_json
			&& metadata["original_checkpoint_sha256"] == sha(original_json.as_bytes()),
		"F64 overlay is not bound to the complete immutable source checkpoint"
	);
	ensure!(
		bytes[offset..] == payload(expected_words),
		"F64 network payload differs from the bound checkpoint program"
	);
	Ok(())
}

async fn compare(program: b49::Program, params: &Params, deadline: Instant) -> Result<Value> {
	let worlds: Vec<_> = params
		.worlds
		.iter()
		.map(|w| (w.public_json.clone(), w.expected_public_sha256.clone()))
		.collect();
	let cost = params.declared_edit_cost;
	let minimum = params.minimum_net_gain;
	tokio::task::spawn_blocking(move || b49::compare(&program, &worlds, cost, minimum, deadline))
		.await
		.context("B49 numerical worker failed")?
}

async fn run_with_roots(params: Params, roots: &[PathBuf], state: &Path) -> Result<Value> {
	let start = Instant::now();
	let deadline = start + Duration::from_secs(30);
	let (program, edits, budget) = prepare(&params)?;
	ensure!(
		!Path::new(&params.path).starts_with(state),
		"B49 source must be a workspace input, not an artifact path"
	);
	let (mut file, _) = rea_files::open_confined(Path::new(&params.path), roots).await?;
	tokio::time::timeout(
		Duration::from_secs(60),
		authenticate(
			&mut file,
			&params.expected_sha256,
			&params.checkpoint_json,
			&program.before,
		),
	)
	.await
	.context("B49 source authentication exceeded 60 seconds")??;
	drop(file);
	let patch = PatchTensorParams {
		path: params.path.clone(),
		expected_sha256: params.expected_sha256.clone(),
		tensor_name: TENSOR.into(),
		edits,
	};
	let plan = serde_json::to_value(&patch)?;
	let mut result = json!({"schema":"hepta.weight.b49-semantic-guard.v1","profile":b49::PROFILE,
		"implementation_sha256":implementation_sha256(),"request_sha256":sha(&serde_json::to_vec(&params)?),
		"checkpoint_sha256":params.expected_checkpoint_sha256,"candidate_checkpoint_sha256":params.expected_candidate_checkpoint_sha256,
		"source_sha256":params.expected_sha256,"budget":budget,"derived_patch":plan,
		"source_modified":false,"production_eligible":false,"external_environment_authenticated":false,
		"process_crash_compensation_claimed":false,"independent_holdout_verified":false});
	if matches!(params.operation, Operation::Plan) {
		result["operation"] = json!("plan");
		result["quality"] = compare(program, &params, deadline).await?;
		result["accepted"] = result["quality"]["accepted"].clone();
		result["artifacts_published"] = json!(false);
		return Ok(result);
	}
	let before = program.before.clone();
	let after = program.after.clone();
	let candidate = weight_artifact::apply_with_roots(patch, roots, state, None, None).await?;
	let id = candidate["artifact_id"]
		.as_str()
		.context("candidate identity missing")?
		.to_string();
	// Once publication completes, every ordinary error is converted into a refused
	// evaluation followed by the same canonical inverse. No ? escapes this region.
	let quality = async {
		let (mut candidate_file, _, candidate_sha) =
			weight_artifact::open_pinned_artifact(&id, state).await?;
		authenticate(
			&mut candidate_file,
			&candidate_sha,
			&params.checkpoint_json,
			&after,
		)
		.await?;
		compare(program, &params, deadline).await
	}
	.await;
	let restoration = async {
		let receipt = weight_artifact::restore_with_state(&id, state).await?;
		let restored_id = receipt["artifact_id"]
			.as_str()
			.context("inverse identity missing")?;
		let (mut restored, _, restored_sha) =
			weight_artifact::open_pinned_artifact(restored_id, state).await?;
		ensure!(
			restored_sha == params.expected_sha256,
			"inverse did not reproduce the complete original source hash"
		);
		authenticate(
			&mut restored,
			&restored_sha,
			&params.checkpoint_json,
			&before,
		)
		.await?;
		Ok::<_, anyhow::Error>(receipt)
	}
	.await;
	result["operation"] = json!("roundtrip");
	result["artifacts_published"] = json!(true);
	result["candidate"] = candidate;
	result["quality"] = match quality {
		Ok(value) => value,
		Err(error) => {
			json!({"accepted":false,"verdict":"INCOMPLETE_OR_INVALID_EVALUATION","error":format!("{error:#}"),"full_requested_cohort_qualified":false})
		}
	};
	match restoration {
		Ok(receipt) => {
			result["restoration"] = receipt;
			result["restored_original_bytes"] = json!(true);
		}
		Err(error) => {
			result["restored_original_bytes"] = json!(false);
			result["restoration_error"] = json!(format!("{error:#}"));
		}
	}
	result["accepted"] =
		json!(result["quality"]["accepted"] == true && result["restored_original_bytes"] == true);
	result["wall_seconds"] = json!(start.elapsed().as_secs_f64());
	Ok(result)
}

pub async fn evaluate(params: Params) -> Result<String> {
	let worker = weight_semantic::acquire_shared_worker()?;
	let config = runtime::runtime_config()?;
	let roots = config.controller_workspace_roots.clone();
	let state = config.state_dir.clone();
	let admission = if matches!(params.operation, Operation::Roundtrip) {
		Some(runtime::effect_owner_fence::admit_new_effect().await?)
	} else {
		None
	};
	// This owner continues through compensation if its caller drops the waiter.
	tokio::spawn(async move {
		let _worker = worker;
		let _admission = admission;
		let value = run_with_roots(params, &roots, &state).await?;
		weight_semantic::encode_result(&value)
	})
	.await
	.context("B49 retained roundtrip owner failed")?
}

#[cfg(all(test, target_os = "linux"))]
#[path = "weight_b49_tests.rs"]
mod tests;
