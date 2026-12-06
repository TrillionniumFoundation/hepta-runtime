// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Single-worker, durable READ-only JSON/F64 research guard boundary.
//!
//! This named contract proves a finite supplied-graph milestone, never model
//! deployment or current-kernel probability-law provenance. The worker permit
//! remains owned through all file admission, native execution, journaling and
//! any required inverse, even if the asynchronous client stops waiting.

use anyhow::{ensure, Result};
use rmcp::schemars;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use super::weight_artifact::json_f64::PatchParams;

pub const PROFILE: &str = "hepta.readsafe192.guard.frozen-graph-json-f64.v1";

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FilePin {
	/// Absolute local file confined to configured controller workspace roots.
	pub path: String,
	/// Complete lowercase SHA-256 of the original file bytes.
	pub sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GuardParams {
	/// Exactly hepta.readsafe192.guard.frozen-graph-json-f64.v1.
	pub profile: String,
	/// Named compiled source-map digest returned by source_binding_sha256().
	/// It is not a complete compiler/executable closure or source authentication.
	pub expected_pipeline_source_sha256: String,
	pub patch: PatchParams,
	pub public: FilePin,
	/// Exactly 192 existing causal traces, ordered by source_row, not hidden vectors.
	pub traces: FilePin,
	pub read_certificate: FilePin,
	/// Fixed order: stored_normalized, fixed_reference; each includes every context.
	pub ndu_graph_requests: [FilePin; 2],
}

pub(crate) fn source_fingerprint() -> BTreeMap<&'static str, String> {
	[
		(
			"guard",
			include_bytes!("weight_readsafe_guard.rs").as_slice(),
		),
		(
			"journal",
			include_bytes!("weight_readsafe_journal.rs").as_slice(),
		),
		(
			"journal_storage",
			include_bytes!("weight_guard_journal.rs").as_slice(),
		),
		(
			"effect_owner_fence",
			include_bytes!("runtime/effect_owner_fence.rs").as_slice(),
		),
		("join", include_bytes!("weight_readsafe_join.rs").as_slice()),
		(
			"native_core",
			include_bytes!("weight_semantic/lib.rs").as_slice(),
		),
		(
			"native_inspector",
			include_bytes!("weight_semantic/policy_inspect.rs").as_slice(),
		),
		(
			"native_worker",
			include_bytes!("weight_semantic.rs").as_slice(),
		),
		(
			"target_contract",
			include_bytes!("weight_semantic/target_contract.json").as_slice(),
		),
		(
			"READ_certificate",
			include_bytes!("weight_readsafe_certificate.rs").as_slice(),
		),
		(
			"NDU_graph",
			include_bytes!("weight_ndu_graph.rs").as_slice(),
		),
		(
			"NDU_math",
			include_bytes!("weight_ndu_graph_math.rs").as_slice(),
		),
		(
			"exact_arithmetic",
			include_bytes!("weight_exact_rational.rs").as_slice(),
		),
		(
			"representation",
			include_bytes!("weight_json_f64.rs").as_slice(),
		),
		(
			"JSON_artifact",
			include_bytes!("weight_artifact_json_f64.rs").as_slice(),
		),
		(
			"artifact_helpers",
			include_bytes!("weight_artifact.rs").as_slice(),
		),
		("confined_files", include_bytes!("rea_files.rs").as_slice()),
		("unique_json", include_bytes!("rea_evidence.rs").as_slice()),
		(
			"cargo_manifest",
			include_bytes!("../../Cargo.toml").as_slice(),
		),
		("cargo_lock", include_bytes!("../../Cargo.lock").as_slice()),
	]
	.into_iter()
	.map(|(name, bytes)| (name, super::weight_json_f64::digest(bytes)))
	.collect()
}

/// Stable digest of named compiled source identities, without any execution claim.
pub fn source_binding_sha256() -> Result<String> {
	Ok(super::weight_json_f64::digest(&serde_json::to_vec(
		&source_fingerprint(),
	)?))
}

pub(crate) fn validate(params: &GuardParams) -> Result<()> {
	super::weight_artifact::json_f64::validate_params(&params.patch)?;
	ensure!(
		params.profile == PROFILE
			&& params.expected_pipeline_source_sha256 == source_binding_sha256()?,
		"READ guard profile or named compiled source binding differs"
	);
	for pin in [
		&params.public,
		&params.traces,
		&params.read_certificate,
		&params.ndu_graph_requests[0],
		&params.ndu_graph_requests[1],
	] {
		ensure!(
			!pin.path.is_empty()
				&& pin.path.len() <= 4096
				&& std::path::Path::new(&pin.path).is_absolute()
				&& super::weight_config::valid_sha256(&pin.sha256),
			"READ guard bounded file pin refused"
		);
	}
	ensure!(
		serde_json::to_vec(params)?.len() <= 64 * 1024,
		"READ guard request exceeds 64 KiB"
	);
	Ok(())
}

/// Evaluate one explicitly pinned isolated candidate; no live pointer is written.
pub async fn evaluate(params: GuardParams) -> Result<String> {
	run(params, None).await
}

pub(crate) async fn evaluate_with_view_cache(
	params: GuardParams,
	cache: std::sync::Arc<super::fs::delta::ViewCache>,
) -> Result<String> {
	run(params, Some(cache)).await
}

async fn run(
	params: GuardParams,
	cache: Option<std::sync::Arc<super::fs::delta::ViewCache>>,
) -> Result<String> {
	#[cfg(target_os = "linux")]
	{
		let config = super::runtime::runtime_config()?;
		let owner_admission = super::runtime::effect_owner_fence::admit_new_effect().await?;
		let handle = tokio::runtime::Handle::current();
		super::weight_semantic::run_shared_worker(move || {
			let _owner_admission = owner_admission;
			let work = async move {
				let value = super::weight_guard_journal::readsafe::evaluate(
					params,
					&config.controller_workspace_roots,
					&config.state_dir,
				)
				.await?;
				super::weight_semantic::encode_result(&value)
			};
			if let Some(cache) = cache {
				handle.block_on(super::request_ctx::with_request_context(cache, work))
			} else {
				handle.block_on(work)
			}
		})
		.await
	}
	#[cfg(not(target_os = "linux"))]
	{
		let _ = (params, cache);
		anyhow::bail!("durable native READ-only research guard currently requires Linux")
	}
}
