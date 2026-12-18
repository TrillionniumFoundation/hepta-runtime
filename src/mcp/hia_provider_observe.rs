// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Observation of an explicitly named original HIA operation, without admission.
//!
//! This is a controller route, not a new Worker command or catalog capability.
//! Its dependencies contain lookup and terminal observation only. A lost binding
//! cannot select a release, create a lease, or become a first execution.

use super::*;
use crate::mcp::runtime::hia_release_owner::{self, OwnerLock};
use crate::mcp::runtime::jobs;
use rmcp::schemars;
use std::future::Future;
use std::sync::Arc;

const OBSERVATION_SCHEMA: &str = "hepta.hia.observe-original.v1";

#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExpectedOperation {
	/// Original configured host from the accepted operation, not a new target.
	pub host: String,
	/// Exact original durable job ID; a different or absent binding is unknown.
	pub job_id: String,
	/// HIA Worker-request SHA256 from the original operation, not a process digest.
	pub request_sha256: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ObserveParams {
	/// Exact original HIA tool name from the configured Worker catalog.
	pub original_tool: String,
	/// Complete original arguments, including the unchanged request key.
	pub original_arguments: Value,
	/// All three identity fields from the original accepted or unknown operation.
	pub expected_operation: ExpectedOperation,
}

impl ObserveParams {
	fn validate(&self) -> Result<()> {
		if !hia_contract::TOOLS.contains(&self.original_tool.as_str())
			|| !self.original_arguments.is_object()
			|| !valid_name(&self.expected_operation.host)
			|| !valid_name(&self.expected_operation.job_id)
			|| self.expected_operation.host.len() > 256
			|| self.expected_operation.job_id.len() > 256
			|| !crate::mcp::rea_provider::is_sha256(&self.expected_operation.request_sha256)
			|| canonical(&self.original_arguments)?.len() > MAX_WORKER_BYTES
		{
			bail!("observation requires bounded original HIA arguments and an exact operation");
		}
		Ok(())
	}

	fn matches_prepared(&self, prepared: &PreparedRequest) -> bool {
		prepared.worker.tool == self.original_tool
			&& prepared.params.host == self.expected_operation.host
			&& prepared.worker.request_sha256 == self.expected_operation.request_sha256
			&& canonical(&self.original_arguments).is_ok_and(|bytes| {
				prepared.params.env.get("HIA_TRANSPORT_ARGUMENTS_SHA256") == Some(&sha256(&bytes))
			})
	}
}

struct Resolved {
	prepared: PreparedRequest,
	contract: ContractView,
	// Hold the existing owner lock until the observation ends. Never consume or
	// release its native lease as a side effect of this read-only route.
	_owner_lock: Option<Arc<OwnerLock>>,
}

async fn resolve(params: &ObserveParams, workdir: &Path) -> Result<Resolved> {
	let config = runtime_config()?;
	if let Some(key) = mutation_owner_key(&params.original_tool, &params.original_arguments)? {
		if let Some(lock) = hia_release_owner::acquire(&key, false).await? {
			if let Some(owner) = lock.read().await? {
				let contract = owner.observe_retained(
					&params.original_tool,
					&params.original_arguments,
					config,
				)?;
				if owner.job_id != params.expected_operation.job_id
					|| !params.matches_prepared(&owner.prepared)
				{
					bail!("retained HIA owner differs from the explicitly named operation");
				}
				return Ok(Resolved {
					prepared: owner.prepared,
					contract,
					_owner_lock: Some(lock),
				});
			}
		}
	}
	// Never select an installed release or create its missing complete owner.
	// Legacy preparation is purely local and must reproduce the original digest;
	// a changed/unavailable profile remains unknown, with no execution fallback.
	if config.hia_worker.as_ref().is_some_and(|profile| {
		profile.worker_release_manifest.is_some() || profile.worker_release_sha256.is_some()
	}) {
		bail!("complete original HIA owner unavailable");
	}
	let prepared = prepare_request(
		config,
		&params.original_tool,
		params.original_arguments.clone(),
		workdir,
	)?;
	if !params.matches_prepared(&prepared) {
		bail!("current preparation differs from the explicitly named HIA operation");
	}
	Ok(Resolved {
		prepared,
		contract: ContractView::current(),
		_owner_lock: None,
	})
}

fn unknown(params: &ObserveParams, binding: Value, code: &str, message: &str) -> Value {
	json!({
		"schema": OBSERVATION_SCHEMA,
		"status": "unknown",
		"observation_only": true,
		"new_execution_submitted": false,
		"retried_launch": false,
		"expected_operation": params.expected_operation,
		"native_binding": binding,
		"response": null,
		"error": {
			"code": code,
			"phase": "runtime_observation",
			"message": message,
			"retry_action": "observe_original"
		}
	})
}

fn original_binding(
	params: &ObserveParams,
	prepared: &PreparedRequest,
	raw: &Value,
) -> Result<Value> {
	if raw["observation_only"] != true
		|| raw["reused"] != true
		|| raw["retried_launch"] != false
		|| raw.get("launch") != Some(&Value::Null)
	{
		bail!("original observation did not preserve its no-launch contract");
	}
	let operation = operation(prepared, raw)?;
	if operation["job_id"] != params.expected_operation.job_id
		|| operation["host"] != params.expected_operation.host
		|| operation["request_sha256"] != params.expected_operation.request_sha256
		|| raw["status"]["job_id"] != params.expected_operation.job_id
	{
		bail!("original observation names a different HIA operation");
	}
	let mode = raw["job"]["execution_mode"]
		.as_str()
		.context("original execution mode unavailable")?;
	if !matches!(mode, "operator" | "isolated") {
		bail!("original execution mode is not a known owner mode");
	}
	let launch = raw["job"]["launch_state"]
		.as_str()
		.filter(|value| {
			!value.is_empty()
				&& value.len() <= 64
				&& value
					.bytes()
					.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
		})
		.context("original launch metadata unavailable")?;
	// operation() already compares all 256 native digest bits against the exact
	// prepared request. No argv, environment, stdin, private path or URI is exposed.
	Ok(json!({
		"scope": "retained_original_job_metadata",
		"host": params.expected_operation.host,
		"job_id": params.expected_operation.job_id,
		"hia_request_sha256": params.expected_operation.request_sha256,
		"process_request_digest": raw["job"]["request_digest"],
		"execution_mode": mode,
		"launch_state": launch,
		"status_authoritative": false,
		"historical_execution_inferred": false,
		"retirement_authorized": false
	}))
}

async fn observe_prepared_only<O, OF, T, TF>(
	params: &ObserveParams,
	resolved: &Resolved,
	lookup: O,
	terminal: T,
) -> Result<Value>
where
	O: FnOnce(ProcessStartParams, String) -> OF,
	OF: Future<Output = Result<Option<String>>>,
	T: FnOnce(ProcessStartParams, String) -> TF,
	TF: Future<Output = Result<Option<crate::native::NativeTerminalOutput>>>,
{
	let prepared = &resolved.prepared;
	if !params.matches_prepared(prepared)
		|| prepared
			.require_observation_contract(resolved.contract)
			.is_err()
	{
		return Ok(unknown(
			params,
			Value::Null,
			"HIA_OBSERVATION_BINDING_MISMATCH",
			"The original operation or its observation contract differs. No execution was submitted.",
		));
	}
	let raw = match lookup(
		prepared.params.clone(),
		params.expected_operation.job_id.clone(),
	)
	.await
	{
		Ok(Some(raw)) => raw,
		Ok(None) => {
			return Ok(unknown(
				params,
				Value::Null,
				"HIA_ORIGINAL_BINDING_UNAVAILABLE",
				"The original native binding is unavailable. Absence does not authorize admission.",
			));
		}
		Err(_) => {
			return Ok(unknown(
				params,
				Value::Null,
				"HIA_ORIGINAL_BINDING_UNAVAILABLE",
				"The exact original native binding could not be authenticated. No replay is permitted.",
			));
		}
	};
	let raw: Value = match serde_json::from_str(&raw) {
		Ok(value) => value,
		Err(_) => {
			return Ok(unknown(
				params,
				Value::Null,
				"HIA_ORIGINAL_BINDING_INVALID",
				"The original native observation was invalid. No execution was submitted.",
			));
		}
	};
	let binding = match original_binding(params, prepared, &raw) {
		Ok(binding) => binding,
		Err(_) => {
			return Ok(unknown(
				params,
				Value::Null,
				"HIA_OBSERVATION_BINDING_MISMATCH",
				"The native record does not authenticate this exact original operation.",
			));
		}
	};
	let observed = terminal(
		prepared.params.clone(),
		params.expected_operation.job_id.clone(),
	)
	.await;
	let response = finish_observation_with_contract(resolved.contract, prepared, raw, observed)?;
	Ok(json!({
		"schema": OBSERVATION_SCHEMA,
		"status": response["status"],
		"observation_only": true,
		"new_execution_submitted": false,
		"retried_launch": false,
		"expected_operation": params.expected_operation,
		"native_binding": binding,
		"response": response
	}))
}

/// Public controller observation. There is deliberately no execution callback,
/// first-admission fallback, release selection, lease consumer or repair path.
pub(crate) async fn observe(params: ObserveParams, workdir: &Path) -> Result<Value> {
	params.validate()?;
	let resolved = match resolve(&params, workdir).await {
		Ok(resolved) => resolved,
		Err(_) => {
			return Ok(unknown(
				&params,
				Value::Null,
				"HIA_ORIGINAL_BINDING_UNAVAILABLE",
				"The original owner, profile or operation cannot be authenticated. Retain the original identity.",
			));
		}
	};
	observe_prepared_only(
		&params,
		&resolved,
		|original, job_id| async move { jobs::observe_request_for_job(original, &job_id).await },
		|original, job_id| async move {
			crate::native::observe_terminal_output_for_job(&original, &job_id, MAX_WORKER_BYTES)
				.await
		},
	)
	.await
}

#[cfg(test)]
#[path = "hia_provider_observe_tests.rs"]
mod tests;
