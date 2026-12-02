// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Retained structural-program creation, normalized qualification and restoration.
//!
//! The original container and all 4324 network words stay unchanged. The
//! independent program owner binds a closed compiled decoder and its original
//! decoder restoration artifact. Neither mode controls a serving-model pointer.

use anyhow::{ensure, Context, Result};
use rmcp::schemars;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::{
	rea_evidence::parse_unique_json,
	runtime,
	weight_artifact::program as owner,
	weight_config,
	weight_policy::{Operation, PublicSchedule},
	weight_semantic,
	weight_semantic::core::{policy, terminal_permutation},
};

pub const PROFILE: &str = terminal_permutation::PROFILE;

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateParams {
	/// Exactly hepta.terminal-permutation.program-owner.v1.
	pub profile: String,
	pub expected_implementation_sha256: String,
	pub base_path: String,
	pub expected_base_sha256: String,
	pub checkpoint_json: String,
	pub expected_checkpoint_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Params {
	pub operation: Operation,
	pub profile: String,
	pub expected_implementation_sha256: String,
	/// Native wsp1_ identity; no caller-selected structural program or private path.
	pub candidate_program_artifact_id: String,
	pub base_path: String,
	pub expected_base_sha256: String,
	pub checkpoint_json: String,
	pub expected_checkpoint_sha256: String,
	pub worlds: Vec<PublicSchedule>,
	/// Declared task-utility cost, not an independently calibrated NDU price.
	pub declared_edit_cost: f64,
	pub minimum_net_gain: f64,
}

fn sha(bytes: &[u8]) -> String {
	Sha256::digest(bytes)
		.iter()
		.map(|byte| format!("{byte:02x}"))
		.collect()
}

pub fn implementation_sha256() -> String {
	let sources: &[(&str, &[u8])] = &[
		(
			"weight_terminal_permutation.rs",
			include_bytes!("weight_terminal_permutation.rs"),
		),
		(
			"weight_artifact_program.rs",
			include_bytes!("weight_artifact_program.rs"),
		),
		("weight_artifact.rs", include_bytes!("weight_artifact.rs")),
		(
			"weight_semantic/terminal_permutation.rs",
			include_bytes!("weight_semantic/terminal_permutation.rs"),
		),
		(
			"weight_semantic/policy.rs",
			include_bytes!("weight_semantic/policy.rs"),
		),
		(
			"weight_semantic/policy_interval.rs",
			include_bytes!("weight_semantic/policy_interval.rs"),
		),
		(
			"weight_semantic/policy_normalized.rs",
			include_bytes!("weight_semantic/policy_normalized.rs"),
		),
		(
			"weight_semantic/b49.rs",
			include_bytes!("weight_semantic/b49.rs"),
		),
		(
			"weight_semantic/lib.rs",
			include_bytes!("weight_semantic/lib.rs"),
		),
		(
			"weight_semantic/target_contract.json",
			include_bytes!("weight_semantic/target_contract.json"),
		),
		("weight_semantic.rs", include_bytes!("weight_semantic.rs")),
		("weight_policy.rs", include_bytes!("weight_policy.rs")),
		("weight_forward.rs", include_bytes!("weight_forward.rs")),
		("weight_config.rs", include_bytes!("weight_config.rs")),
		("rea_files.rs", include_bytes!("rea_files.rs")),
		("rea_evidence.rs", include_bytes!("rea_evidence.rs")),
		("Cargo.lock", include_bytes!("../../Cargo.lock")),
	];
	let mut digest = Sha256::new();
	digest.update(b"hepta.terminal-permutation.compiled-closure.v1\0");
	for (path, bytes) in sources {
		digest.update((path.len() as u64).to_le_bytes());
		digest.update(path.as_bytes());
		digest.update((bytes.len() as u64).to_le_bytes());
		digest.update(bytes);
	}
	digest
		.finalize()
		.iter()
		.map(|byte| format!("{byte:02x}"))
		.collect()
}

pub fn creator_implementation_sha256() -> String {
	owner::implementation_sha256()
}

fn source_params(params: &Params) -> CreateParams {
	CreateParams {
		profile: owner::PROFILE.into(),
		expected_implementation_sha256: creator_implementation_sha256(),
		base_path: params.base_path.clone(),
		expected_base_sha256: params.expected_base_sha256.clone(),
		checkpoint_json: params.checkpoint_json.clone(),
		expected_checkpoint_sha256: params.expected_checkpoint_sha256.clone(),
	}
}

fn prepare(params: &Params) -> Result<()> {
	ensure!(
		serde_json::to_vec(params)?.len() <= 3 * 1024 * 1024
			&& params.profile == PROFILE
			&& params.expected_implementation_sha256 == implementation_sha256(),
		"terminal program profile, compiled identity or request budget differs"
	);
	ensure!(
		!params.worlds.is_empty() && params.worlds.len() <= 128,
		"terminal cohort size outside 1..128"
	);
	let mut seen = HashSet::new();
	for world in &params.worlds {
		ensure!(
			world.public_json.len() <= 16 * 1024
				&& weight_config::valid_sha256(&world.expected_public_sha256)
				&& sha(world.public_json.as_bytes()) == world.expected_public_sha256
				&& seen.insert(&world.expected_public_sha256),
			"terminal public schedule identity or duplicate"
		);
		parse_unique_json(world.public_json.as_bytes())?;
	}
	ensure!(
		params.declared_edit_cost.is_finite()
			&& params.declared_edit_cost >= 0.
			&& params.minimum_net_gain.is_finite()
			&& params.minimum_net_gain >= 0.,
		"invalid terminal value cost or threshold"
	);
	Ok(())
}

pub async fn create(params: CreateParams) -> Result<String> {
	let worker = weight_semantic::acquire_shared_worker()?;
	let config = runtime::runtime_config()?;
	let roots = config.controller_workspace_roots.clone();
	let state = config.state_dir.clone();
	let admission = runtime::effect_owner_fence::admit_new_effect().await?;
	tokio::spawn(async move {
		let _worker = worker;
		let _admission = admission;
		let result = owner::create_with_roots(params, &roots, &state).await?;
		weight_semantic::encode_result(&result)
	})
	.await
	.context("structural program retained creator failed")?
}

pub(super) async fn run_with_roots(
	params: Params,
	roots: &[PathBuf],
	state: &Path,
) -> Result<Value> {
	let start = Instant::now();
	let deadline = start + Duration::from_secs(30);
	prepare(&params)?;
	let source = owner::capture_source(&source_params(&params), roots, state).await?;
	let pair = owner::pin_pair(&params.candidate_program_artifact_id, state, &source).await?;
	let program =
		policy::admit_terminal_permutation(parse_unique_json(source.checkpoint().as_bytes())?)?;
	ensure!(
		source.words().len() == policy::NETWORK_WORDS && program.before == program.after,
		"terminal structural network identity"
	);
	let worlds: Vec<_> = params
		.worlds
		.iter()
		.map(|world| {
			(
				world.public_json.clone(),
				world.expected_public_sha256.clone(),
			)
		})
		.collect();
	let cost = params.declared_edit_cost;
	let minimum = params.minimum_net_gain;
	#[cfg(all(test, target_os = "linux"))]
	tests::after_candidate(state).await;
	// Keep the restoration verification after every native quality outcome,
	// including a numerical error or a rejected strict-gain gate.
	let evaluation = tokio::task::spawn_blocking(move || {
		policy::compare_normalized(&program, &worlds, cost, minimum, deadline)
	})
	.await;
	let quality = match evaluation {
		Ok(Ok(value)) => value,
		Ok(Err(error)) => json!({"accepted":false,"verdict":"INCOMPLETE_OR_INVALID_EVALUATION",
			"error":format!("{error:#}"),"full_requested_cohort_qualified":false}),
		Err(error) => json!({"accepted":false,"verdict":"INCOMPLETE_OR_INVALID_EVALUATION",
			"error":format!("native worker join: {error}"),"full_requested_cohort_qualified":false}),
	};
	let checked = owner::pin_pair(pair.candidate_id(), state, &source).await
		.context("candidate/restoration program verification after evaluation failed; no serving model was activated")?;
	ensure!(
		checked.baseline_id() == pair.baseline_id(),
		"restoration program identity changed"
	);
	owner::verify_source(&source, roots, state).await?;
	Ok(json!({
		"schema":"hepta.weight.terminal-permutation-guard.v1","profile":PROFILE,
		"implementation_sha256":implementation_sha256(),"creator_implementation_sha256":creator_implementation_sha256(),
		"request_sha256":sha(&serde_json::to_vec(&params)?),"operation":params.operation,
		"candidate_program_artifact_id":pair.candidate_id(),"baseline_program_artifact_id":pair.baseline_id(),
		"candidate":pair.candidate_receipt(),"restoration":pair.restoration_receipt(),
		"accepted":quality["accepted"],"quality":quality,
		"base_sha256":params.expected_base_sha256,"checkpoint_sha256":params.expected_checkpoint_sha256,
		"source_container_bytes":source.bytes().len(),"changed_network_words":0,
		"control_arithmetic_profile":terminal_permutation::ARITHMETIC,
		"native_program_owner_verified":true,"program_restoration_artifact_verified":true,
		"original_model_bytes_preserved":true,"tensor_patch_used":false,"artifacts_published":false,
		"source_modified":false,"active_model_pointer_changed":false,"production_activation_supported":false,
		"production_eligible":false,"process_crash_compensation_claimed":false,
		"inference_cost_independently_calibrated":false,"all_state_net_noninferiority_claimed":false,
		"external_state_graph_accepted":false,"external_hidden_scores_or_bands_accepted":false,
		"wall_seconds":start.elapsed().as_secs_f64()
	}))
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
	tokio::spawn(async move {
		let _worker = worker;
		let _admission = admission;
		weight_semantic::encode_result(&run_with_roots(params, &roots, &state).await?)
	})
	.await
	.context("terminal program retained guard failed")?
}

/// Standalone bounded research export; not an MCP inventory or result-cap change.
pub async fn audit(params: Params) -> Result<String> {
	ensure!(
		matches!(params.operation, Operation::Plan) && params.worlds.len() == 1,
		"terminal research audit requires a read-only single schedule"
	);
	let worker = weight_semantic::acquire_shared_worker()?;
	let config = runtime::runtime_config()?;
	let roots = config.controller_workspace_roots.clone();
	let state = config.state_dir.clone();
	tokio::spawn(async move {
		let _worker = worker;
		let start = Instant::now();
		let deadline = start + Duration::from_secs(30);
		prepare(&params)?;
		let source = owner::capture_source(&source_params(&params), &roots, &state).await?;
		let pair = owner::pin_pair(&params.candidate_program_artifact_id, &state, &source).await?;
		let program = policy::admit_terminal_permutation(parse_unique_json(source.checkpoint().as_bytes())?)?;
		let world = params.worlds[0].clone();
		let rows = tokio::task::spawn_blocking(move || policy::replay_terminal_permutation(
			&program, &world.public_json, &world.expected_public_sha256, deadline,
		)).await.context("terminal audit native worker failed")??;
		owner::pin_pair(pair.candidate_id(), &state, &source).await?;
		owner::verify_source(&source, &roots, &state).await?;
		let result = json!({
			"schema":"hepta.weight.terminal-permutation-research.v1","mode":"audit","profile":PROFILE,
			"implementation_sha256":implementation_sha256(),"request_sha256":sha(&serde_json::to_vec(&params)?),
			"base_sha256":params.expected_base_sha256,"checkpoint_sha256":params.expected_checkpoint_sha256,
			"candidate_program_artifact_id":pair.candidate_id(),"baseline_program_artifact_id":pair.baseline_id(),
			"public_sha256":[params.worlds[0].expected_public_sha256],
			"control_arithmetic_profile":terminal_permutation::ARITHMETIC,
			"rows":rows,"state_key_encoding":"serde_json State bytes in state_key_hex; numeric words in *_f64_le_hex",
			"program_restoration_artifact_verified":true,"original_model_bytes_preserved":true,
			"changed_network_words":0,"artifacts_published":false,"active_model_pointer_changed":false,
			"inference_cost_independently_calibrated":false,"all_state_net_noninferiority_claimed":false,
			"external_state_graph_accepted":false,"external_hidden_scores_or_bands_accepted":false,
			"wall_seconds":start.elapsed().as_secs_f64()
		});
		let encoded = serde_json::to_string(&result)?;
		ensure!(encoded.len() <= 64 * 1024 * 1024, "terminal audit exceeds 64 MiB research output bound");
		Ok(encoded)
	}).await.context("terminal audit retained worker failed")?
}

#[cfg(all(test, target_os = "linux"))]
#[path = "weight_terminal_permutation_tests.rs"]
pub(super) mod tests;
