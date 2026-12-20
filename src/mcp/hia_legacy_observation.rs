// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Observation of ordinary predecessor jobs without new process or lease authority.

use super::{canonical, hia_contract, json, sha256, ContractView, HiaWorkerProfile};
use super::{
	Path, Platform, PreparedRequest, ProcessStartParams, RuntimeConfig, Value, WorkerRequest,
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::future::Future;

#[path = "hia_predecessor_observation.rs"]
mod predecessor;
pub use predecessor::FixedPredecessorObservationProfile;

pub(super) fn validate_fixed_predecessor_selection(config: &RuntimeConfig) -> Result<()> {
	predecessor::validate_selection(config)
}

/// Exact ten-field predecessor profile. No component overrides or recursion.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LegacyWorkerProfile {
	pub host: String,
	pub python_executable: String,
	pub working_directory: String,
	pub state_root: String,
	pub artifact_roots: Vec<String>,
	pub worker_sha256: String,
	pub backend_sha256: String,
	pub catalog_sha256: String,
	pub timeout_seconds: u64,
	pub memory_max_bytes: u64,
}

/// Administrator input, separate from the current Worker profile's serialization.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LegacyObservationProfile {
	pub schema: String,
	pub profile: LegacyWorkerProfile,
	pub profile_sha256: String,
}

pub(super) fn validate_selection(config: &RuntimeConfig) -> Result<()> {
	let Some(selection) = &config.hia_legacy_observation else {
		return Ok(());
	};
	let profile = &selection.profile;
	if selection.schema != "hepta.hia.legacy-observation-profile.v1"
		|| !super::valid_name(&profile.host)
		|| config.host(&profile.host)?.platform != Platform::Linux
	{
		bail!(
			"ordinary predecessor observation requires its fixed schema and configured Linux host"
		);
	}
	ContractView::for_legacy_observation(&profile.catalog_sha256)?;
	for digest in [
		&profile.worker_sha256,
		&profile.backend_sha256,
		&selection.profile_sha256,
	] {
		if !super::super::rea_provider::is_sha256(digest) {
			bail!(
				"ordinary predecessor observation requires exact lowercase source and profile pins"
			);
		}
	}
	if selection.profile_sha256 != sha256(&canonical(&serde_json::to_value(profile)?)?) {
		bail!("ordinary predecessor profile differs from its complete original pin");
	}
	if !(1..=3600).contains(&profile.timeout_seconds)
		|| !(64 * 1024 * 1024..=16 * 1024 * 1024 * 1024).contains(&profile.memory_max_bytes)
		|| profile.artifact_roots.len() > 32
	{
		bail!("ordinary predecessor profile exceeds its original resource bounds");
	}
	for path in [
		&profile.python_executable,
		&profile.working_directory,
		&profile.state_root,
	]
	.into_iter()
	.chain(&profile.artifact_roots)
	{
		if !super::super::rea_provider::absolute_normal_path(path) {
			bail!("ordinary predecessor profile contains a noncanonical original path");
		}
	}
	if profile.state_root == "/"
		|| Path::new(&profile.working_directory).starts_with(&profile.state_root)
		|| Path::new(&profile.state_root).starts_with(&profile.working_directory)
	{
		bail!("ordinary predecessor source and state roots are not disjoint");
	}
	// These paths are data for matching the original request; none is opened.
	// Existing job observation checks the original SSH destination, native state
	// namespace and execution mode. Its log-read authority is distinct from file
	// tool path policy. Revoked execution never grants replacement authority.
	Ok(())
}

pub(super) struct LegacyRequest {
	contract: ContractView,
	prepared: PreparedRequest,
	original_job: Option<Value>,
}

pub(super) fn prepare(
	config: &RuntimeConfig,
	tool: &str,
	original: &Value,
	workdir: &Path,
) -> Result<Option<LegacyRequest>> {
	if original["catalog_sha256"] == hia_contract::RETAINED_8B880_SHA256 {
		return predecessor::prepare(config, tool, original).map(Some);
	}
	if original["catalog_sha256"] != hia_contract::RETAINED_61325_SHA256 {
		return Ok(None);
	}
	let selection = config.hia_legacy_observation.as_ref().context(
		"ordinary predecessor observation requires its complete original administrator profile",
	)?;
	validate_selection(config)?;
	let contract = ContractView::for_legacy_observation(&selection.profile.catalog_sha256)?;
	contract.validate_input(tool, original)?;
	let profile: HiaWorkerProfile =
		serde_json::from_value(serde_json::to_value(&selection.profile)?)?;
	let transport_digest = sha256(&canonical(original)?);
	let mut arguments = original.clone();
	if tool == "hia_artifact" && arguments["source"]["kind"] == "path" {
		arguments["source"]["path"] = json!(super::capture_path_identity(
			original, workdir, &profile, config
		)?);
	}
	let body = json!({
		"schema":"hia-agent-worker-request-v1", "tool":tool, "arguments":arguments,
		"profile_sha256":selection.profile_sha256, "catalog_sha256":profile.catalog_sha256,
	});
	let request_sha256 = sha256(&canonical(&body)?);
	let worker = WorkerRequest {
		schema: "hia-agent-worker-request-v1".into(),
		tool: tool.into(),
		arguments,
		request_sha256: request_sha256.clone(),
		profile_sha256: selection.profile_sha256.clone(),
		catalog_sha256: profile.catalog_sha256.clone(),
	};
	let identity = match worker.arguments.get("request_key").and_then(Value::as_str) {
		Some(key) => json!({"tool":tool,"key":key}),
		None => json!({"tool":tool,"readonly_request_sha256":request_sha256}),
	};
	let key = format!("hia-agent-{}", sha256(&canonical(&identity)?));
	let params = super::process_params(&profile, &worker, &transport_digest, &key)?;
	let prepared = PreparedRequest {
		params,
		worker,
		profile,
	};
	prepared.validate_frozen_with_contract(tool, original, contract)?;
	Ok(Some(LegacyRequest {
		contract,
		prepared,
		original_job: None,
	}))
}

fn refusal(request: &LegacyRequest, code: &str, message: &str) -> Result<Value> {
	let response = json!({
		"contract_version":hia_contract::CONTRACT_VERSION,
		"request_id":format!("hia_{}", request.prepared.worker.request_sha256),
		"status":"rejected",
		"error":{"code":code,"phase":"runtime_observation","message":message,
			"retry_action":"observe_original","details_artifact":null}
	});
	request
		.contract
		.validate_output(&request.prepared.worker.tool, &response)?;
	Ok(response)
}

/// The dependency seam contains only existing-request lookup and terminal read.
/// No start, owner publication, repair, lease or terminal-consumer callback exists.
async fn observe_with<O, OF, T, TF>(request: LegacyRequest, lookup: O, terminal: T) -> Result<Value>
where
	O: FnOnce(ProcessStartParams) -> OF,
	OF: Future<Output = Result<Option<String>>>,
	T: FnOnce(ContractView, PreparedRequest, Value) -> TF,
	TF: Future<Output = Result<Value>>,
{
	let raw = match lookup(request.prepared.params.clone()).await {
		Ok(Some(raw)) => raw,
		Ok(None) => return refusal(&request, "HIA_ORIGINAL_BINDING_UNAVAILABLE",
			"No complete original request binding was observed in this namespace. Retain the original job identity; no replacement was admitted."),
		Err(_) => return refusal(&request, "HIA_ORIGINAL_OBSERVATION_REFUSED",
			"The original native binding could not be authenticated. Observe its original job; no replacement was admitted."),
	};
	let parsed: Value = match serde_json::from_str(&raw) {
		Ok(value) => value,
		Err(_) => {
			return refusal(
				&request,
				"HIA_ORIGINAL_OBSERVATION_REFUSED",
				"The original native observation was not a complete JSON envelope.",
			)
		}
	};
	if parsed["observation_only"] != true
		|| parsed["reused"] != true
		|| parsed["retried_launch"] != false
		|| !parsed["launch"].is_null()
		|| super::operation(&request.prepared, &parsed).is_err()
		|| request
			.original_job
			.as_ref()
			.is_some_and(|original| !predecessor::same_original_job(original, &parsed["job"]))
	{
		return refusal(&request, "HIA_ORIGINAL_OBSERVATION_REFUSED",
			"The original observation did not preserve its complete request identity and read-only scope.");
	}
	terminal(request.contract, request.prepared, parsed).await
}

pub(super) async fn observe(request: LegacyRequest) -> Result<Value> {
	observe_with(
		request,
		crate::native::observe_request,
		super::observe_prepared_with_contract,
	)
	.await
}

#[cfg(test)]
#[path = "hia_legacy_observation_tests.rs"]
mod tests;
