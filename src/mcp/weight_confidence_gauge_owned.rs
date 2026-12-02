// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Separate retained owners for canonical-neutral creation and owned gauge use.

use anyhow::{ensure, Context, Result};
use rmcp::schemars;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

use super::{
	runtime,
	weight_artifact::neutral,
	weight_confidence_gauge,
	weight_policy::{Operation, PublicSchedule},
	weight_semantic,
	weight_semantic::core::confidence_gauge as gauge,
};

pub const PROFILE: &str =
	"hepta.joint-renewal.confidence-gauge.owned-normalized-policy-delta-guard.v1";

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateParams {
	/// Exactly hepta.confidence-gauge.canonical-neutral-owner.v1.
	pub profile: String,
	pub expected_implementation_sha256: String,
	/// Original immutable 4324-word lossless overlay in configured workspace roots.
	pub base_path: String,
	pub expected_base_sha256: String,
	pub checkpoint_json: String,
	pub expected_checkpoint_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Params {
	pub operation: Operation,
	/// Exactly the owned-normalized-policy-delta-guard.v1 profile.
	pub profile: String,
	pub expected_implementation_sha256: String,
	/// Opaque native wgn1_ identity; no caller path or private root is accepted.
	pub neutral_artifact_id: String,
	pub base_path: String,
	pub expected_base_sha256: String,
	pub checkpoint_json: String,
	pub expected_checkpoint_sha256: String,
	pub candidate_checkpoint_json: String,
	pub expected_candidate_checkpoint_sha256: String,
	pub worlds: Vec<PublicSchedule>,
	/// Radius only for the appended 49-word displacement.
	pub maximum_update_l2_norm: f64,
	pub declared_edit_cost: f64,
	pub minimum_net_gain: f64,
}

fn sha(bytes: &[u8]) -> String {
	Sha256::digest(bytes)
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect()
}

pub fn creator_implementation_sha256() -> String {
	neutral::implementation_sha256()
}

pub fn implementation_sha256() -> String {
	let mut hash = Sha256::new();
	hash.update(b"hepta.owned-confidence-gauge-guard-source.v1\0");
	hash.update(neutral::implementation_sha256().as_bytes());
	hash.update(include_bytes!("weight_confidence_gauge_owned.rs"));
	hash.finalize().iter().map(|b| format!("{b:02x}")).collect()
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
		let result = neutral::create_with_roots(params, &roots, &state).await?;
		weight_semantic::encode_result(&result)
	})
	.await
	.context("native neutral retained owner failed")?
}

pub(super) async fn run_with_roots(
	params: Params,
	roots: &[PathBuf],
	state: &Path,
) -> Result<Value> {
	ensure!(
		serde_json::to_vec(&params)?.len() <= 3 * 1024 * 1024
			&& params.profile == PROFILE
			&& params.expected_implementation_sha256 == implementation_sha256(),
		"owned confidence-gauge profile, compiled identity or request budget differs"
	);
	let request_sha256 = sha(&serde_json::to_vec(&params)?);
	let capability = neutral::pin(
		&params.neutral_artifact_id,
		state,
		&params.base_path,
		&params.expected_base_sha256,
		&params.checkpoint_json,
		&params.expected_checkpoint_sha256,
	)
	.await?;
	let neutral_id = capability.id().to_string();
	let neutral_sha = capability.sha256().to_string();
	let inner = weight_confidence_gauge::Params {
		operation: params.operation,
		profile: gauge::PROFILE.into(),
		expected_implementation_sha256: weight_confidence_gauge::implementation_sha256(),
		base_path: params.base_path,
		expected_base_sha256: params.expected_base_sha256,
		path: capability.path().to_string_lossy().into_owned(),
		expected_sha256: neutral_sha.clone(),
		checkpoint_json: params.checkpoint_json,
		expected_checkpoint_sha256: params.expected_checkpoint_sha256,
		candidate_checkpoint_json: params.candidate_checkpoint_json,
		expected_candidate_checkpoint_sha256: params.expected_candidate_checkpoint_sha256,
		worlds: params.worlds,
		maximum_update_l2_norm: params.maximum_update_l2_norm,
		declared_edit_cost: params.declared_edit_cost,
		minimum_net_gain: params.minimum_net_gain,
	};
	let result = weight_confidence_gauge::run_with_owned(inner, roots, state, capability).await?;
	Ok(json!({
		"schema":"hepta.weight.owned-confidence-gauge-guard.v1",
		"profile":PROFILE,"implementation_sha256":implementation_sha256(),
		"request_sha256":request_sha256,"neutral_artifact_id":neutral_id,
		"neutral_sha256":neutral_sha,"native_neutral_owner_verified":true,
		"creator_implementation_sha256":creator_implementation_sha256(),
		"inner_mathematical_profile":gauge::PROFILE,
		"mathematical_source_sha256":{
			"confidence_gauge.rs":sha(include_bytes!("weight_semantic/confidence_gauge.rs")),
			"policy.rs":sha(include_bytes!("weight_semantic/policy.rs")),
			"policy_interval.rs":sha(include_bytes!("weight_semantic/policy_interval.rs")),
			"policy_normalized.rs":sha(include_bytes!("weight_semantic/policy_normalized.rs")),
			"lib.rs":sha(include_bytes!("weight_semantic/lib.rs"))
		},
		"accepted":result["accepted"],"result":result,
		"source_modified":false,"production_eligible":false,"active_model_pointer_changed":false,
		"production_activation_supported":false,"all_state_net_noninferiority_claimed":false,
		"inference_cost_independently_calibrated":false,"process_crash_compensation_claimed":false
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
		let result = run_with_roots(params, &roots, &state).await?;
		weight_semantic::encode_result(&result)
	})
	.await
	.context("owned confidence-gauge retained owner failed")?
}

#[cfg(all(test, target_os = "linux"))]
#[path = "weight_confidence_gauge_owned_tests.rs"]
pub(super) mod tests;
