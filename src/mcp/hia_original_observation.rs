// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Explicit observation of one current ordinary Worker operation, without an execution capability.

use std::future::Future;
use std::path::Path;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use rmcp::schemars::{self, JsonSchema};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::{operation, prepare_request, validate_report_with_contract, PreparedRequest};
use crate::mcp::hia_contract;
use crate::mcp::runtime::config::{runtime_config, valid_name, RuntimeConfig};
use crate::mcp::runtime::jobs::{ProcessReadParams, ProcessStartParams};

/// Identity obtained from the original HIA operation and authoritative process status.
#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct OriginalBinding {
	/// Original configured host. This cannot select a different Worker installation.
	pub host: String,
	/// Exact original durable job ID, never a replacement job.
	pub job_id: String,
	/// Original HIA Worker request SHA256, as returned in its operation.
	pub request_sha256: String,
	/// Exact 32 hexadecimal launch nonce from the original authoritative process status.
	pub launch_nonce: String,
}

/// A Runtime observation envelope; the Core HIA tool input remains unchanged inside arguments.
#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Params {
	/// Original advertised HIA tool name, with every original argument preserved.
	pub tool: String,
	/// Complete original HIA input, including its original request key and catalog.
	pub arguments: Value,
	pub original: OriginalBinding,
	/// Bound only this explicit read attempt. Callers must deduct it from their existing deadline.
	#[schemars(range(min = 1, max = 30))]
	pub timeout_seconds: u64,
}

fn lowercase_sha256(value: &str) -> bool {
	value.len() == 64
		&& value
			.bytes()
			.all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn require_current_observation(deadline: Instant, cancelled: &CancellationToken) -> Result<()> {
	if cancelled.is_cancelled() {
		bail!("original HIA observation cancelled; original job unchanged");
	}
	if Instant::now() >= deadline {
		bail!("original HIA observation deadline expired; original job unchanged");
	}
	Ok(())
}

fn prepare(config: &RuntimeConfig, input: &Params, workdir: &Path) -> Result<PreparedRequest> {
	if !(1..=30).contains(&input.timeout_seconds)
		|| !valid_name(&input.original.host)
		|| !valid_name(&input.original.job_id)
		|| !lowercase_sha256(&input.original.request_sha256)
		|| input.original.launch_nonce.len() != 32
		|| !input
			.original
			.launch_nonce
			.bytes()
			.all(|c| c.is_ascii_hexdigit())
		|| !super::selected_contract(config)?.contains_tool(&input.tool)
	{
		bail!("original HIA observation input is incomplete or outside its fixed bounds");
	}
	if super::explicit_request_key(&input.tool, &input.arguments).is_none_or(|key| key.is_empty()) {
		bail!("explicit original HIA request key is required; no key is allocated by observation");
	}
	// Selected release and NativeRead owners have different report/lease contracts.
	// They cannot be silently interpreted as an ordinary Worker operation.
	let profile = config
		.hia_worker
		.as_ref()
		.context("ordinary HIA Worker is not configured")?;
	if config.hia_native_read.is_some()
		|| profile.worker_release_manifest.is_some()
		|| profile.worker_release_sha256.is_some()
	{
		bail!("this observer requires the unchanged current ordinary HIA Worker profile");
	}
	// This pure function deterministically reconstructs the original stdin and key;
	// it publishes nothing and has no job, lease, registry or launch operation.
	let prepared = prepare_request(config, &input.tool, input.arguments.clone(), workdir)?;
	if prepared.params.host != input.original.host
		|| prepared.worker.request_sha256 != input.original.request_sha256
	{
		bail!("original HIA host or request hash differs from the complete original input");
	}
	prepared.require_observation_contract(super::profile_contract(&prepared.profile)?)?;
	Ok(prepared)
}

fn require_original(
	prepared: &PreparedRequest,
	original: &OriginalBinding,
	raw: &Value,
) -> Result<()> {
	if raw["observation_only"] != true
		|| raw["reused"] != true
		|| raw["retried_launch"] != false
		|| raw.get("launch") != Some(&Value::Null)
		|| operation(prepared, raw)?["job_id"] != original.job_id
		|| raw["status"]["job_id"] != original.job_id
		|| raw["status"]["launch_nonce"] != original.launch_nonce
	{
		bail!(
			"original HIA job or launch binding is unavailable or changed; no execution permitted"
		);
	}
	// Complete supplied observations are consumed directly by the shared native reader.
	// This prevents a second lookup from silently replacing an incomplete first witness.
	if !matches!(
		raw["status"]["state"].as_str(),
		Some("succeeded" | "failed" | "cancelled" | "timed_out")
	) || raw["status"]["terminal_publication_confirmed"] != true
		|| raw["status"]["output_complete"] != true
		|| raw["status"]["output_durable"] != true
	{
		bail!("original HIA terminal publication is not complete and durable");
	}
	Ok(())
}

/// The dependency boundary deliberately has only original lookup and page read.
/// Neither production nor tests can supply start, repair, reconcile, or lease consumption.
async fn observe_with<O, OF, R, RF>(
	config: &RuntimeConfig,
	input: Params,
	workdir: &Path,
	cancelled: CancellationToken,
	lookup: O,
	read: R,
) -> Result<Value>
where
	O: Fn(ProcessStartParams) -> OF + Sync,
	OF: Future<Output = Result<Option<String>>> + Send,
	R: Fn(ProcessReadParams) -> RF + Sync,
	RF: Future<Output = Result<String>> + Send,
{
	let deadline = Instant::now() + Duration::from_secs(input.timeout_seconds.min(30));
	let observe = async {
		let prepared = prepare(config, &input, workdir)?;
		require_current_observation(deadline, &cancelled)?;
		let checked_lookup = |params| {
			let lookup = &lookup;
			let prepared = &prepared;
			let original = &input.original;
			async move {
				let raw = lookup(params).await?.context(
					"original HIA binding is missing; no replacement execution permitted",
				)?;
				let value: Value = serde_json::from_str(&raw)?;
				require_original(prepared, original, &value)?;
				Ok(Some(raw))
			}
		};
		let initial: Value = serde_json::from_str(
			&checked_lookup(prepared.params.clone())
				.await?
				.context("original HIA lookup omitted its bound result")?,
		)?;
		let output = crate::native::observe_terminal_output_with_initial(
			&prepared.params,
			hia_contract::MAX_WORKER_BYTES,
			Some(&initial),
			|| config.host(&prepared.params.host),
			checked_lookup,
			read,
		)
		.await?
		.context("original HIA terminal result is unavailable")?;
		if !output.matches_request(&prepared.params)?
			|| output.job_id() != input.original.job_id
			|| output.outcome() != crate::native::NativeJobOutcome::Succeeded
		{
			bail!("original HIA worker did not publish a successful bound terminal result");
		}
		let exit_code = output.exit_code();
		let (stdout, _) = output.into_streams();
		let response = validate_report_with_contract(
			super::profile_contract(&prepared.profile)?,
			&prepared,
			&stdout,
			exit_code,
		)?;
		if response["status"] == "rejected"
			&& matches!(
				response["error"]["code"].as_str(),
				Some("E_HIA_REQUEST_UNKNOWN" | "E_HIA_TERMINATION_UNKNOWN")
			) {
			bail!("original HIA worker retained an uncertain intent; no execution permitted");
		}
		let response = json!({
			"schema":"hepta.hia.original-observation.v1",
			"observation_only":true,
			"tool":input.tool,
			"original":input.original,
			"status":response["status"],
			"response":response
		});
		// A single future poll can finish synchronous JSON/report validation after
		// its timer elapsed. Check the same absolute bound before publishing a result.
		require_current_observation(deadline, &cancelled)?;
		Ok(response)
	};
	// No detached task is created. Cancellation or this read deadline drops the
	// lookup/page futures, not the durable original job, and never starts another one.
	tokio::select! {
		biased;
		_ = cancelled.cancelled() => bail!("original HIA observation cancelled; original job unchanged"),
		value = tokio::time::timeout_at(deadline, observe) =>
			value.context("original HIA observation deadline expired; original job unchanged")?,
	}
}

pub(crate) async fn execute(
	input: Params,
	workdir: &Path,
	cancelled: CancellationToken,
) -> Result<Value> {
	observe_with(
		runtime_config()?,
		input,
		workdir,
		cancelled,
		crate::native::observe_request,
		crate::native::read,
	)
	.await
}

#[cfg(test)]
#[path = "hia_original_observation_tests.rs"]
mod tests;
