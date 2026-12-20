// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Two fixed historical requests, with existing-request observation authority only.

use super::{canonical, hia_contract, sha256, ContractView, HiaWorkerProfile};
use super::{
	LegacyRequest, LegacyWorkerProfile, PreparedRequest, RuntimeConfig, Value, WorkerRequest,
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::OnceLock;

pub(super) const PROFILE_SHA256: &str =
	"9aa23fc9d98a7ebf8db12cb8825d5d9ef5cba0233f4f71fa19a1d8c51907239b";
pub(super) const PROVENANCE_SHA256: &str =
	"94930bd4c63cd6276315bd7328c5a3a1b4167a76d42eee0224d5ff8fe8adc7de";
const PROVENANCE_BYTES: &[u8] = include_bytes!("hia_predecessor_8b880_requests_v1.json");

/// Opt in to an immutable pair of complete historical requests. This is not a
/// generic receipt loader or a claim about the old process's loaded configuration.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FixedPredecessorObservationProfile {
	pub schema: String,
	pub profile: LegacyWorkerProfile,
	pub profile_sha256: String,
	pub request_provenance_sha256: String,
}

fn provenance() -> &'static Value {
	static ORIGINAL: OnceLock<Value> = OnceLock::new();
	ORIGINAL.get_or_init(|| {
		assert_eq!(sha256(PROVENANCE_BYTES), PROVENANCE_SHA256);
		let original: Value = serde_json::from_slice(PROVENANCE_BYTES)
			.expect("embedded fixed predecessor provenance must parse");
		assert_eq!(
			original["schema"],
			"hepta.hia.fixed-predecessor-request-provenance.v1"
		);
		assert_eq!(original["profile_sha256"], PROFILE_SHA256);
		assert_eq!(
			sha256(&canonical(&original["profile"]).expect("embedded profile must encode")),
			PROFILE_SHA256
		);
		assert_eq!(
			original["catalog"]["sha256"],
			hia_contract::RETAINED_8B880_SHA256
		);
		assert_eq!(original["records"].as_array().unwrap().len(), 2);
		original
	})
}

pub(super) fn validate_selection(config: &RuntimeConfig) -> Result<()> {
	let Some(selection) = &config.hia_fixed_predecessor_observation else {
		return Ok(());
	};
	ContractView::for_fixed_predecessor_observation(&selection.profile.catalog_sha256)?;
	let original = provenance();
	if selection.schema != "hepta.hia.fixed-predecessor-observation.v1"
		|| selection.profile_sha256 != PROFILE_SHA256
		|| selection.request_provenance_sha256 != PROVENANCE_SHA256
		|| canonical(&serde_json::to_value(&selection.profile)?)?
			!= canonical(&original["profile"])?
	{
		bail!("fixed predecessor selector differs from its complete original request provenance");
	}
	let binding = &original["host_binding"];
	let host = config.host(&selection.profile.host)?;
	if host.platform != crate::mcp::runtime::config::Platform::Linux
		|| host.execution_mode != crate::mcp::runtime::config::ExecutionMode::Operator
		|| host.ssh_target != binding["ssh_target"].as_str().unwrap()
		|| host.remote_state_dir != binding["remote_state_dir"].as_str().unwrap()
		|| config.state_dir.as_path()
			!= Path::new(original["controller_state_dir"].as_str().unwrap())
	{
		bail!("fixed predecessor observation changed the original native namespace or destination");
	}
	// No execution/write/path permission is added or required. The fixed profile
	// is reconstructed from original request bytes, never from the current Worker.
	Ok(())
}

pub(super) fn prepare(
	config: &RuntimeConfig,
	tool: &str,
	arguments: &Value,
) -> Result<LegacyRequest> {
	let selection = config.hia_fixed_predecessor_observation.as_ref().context(
		"fixed predecessor observation requires its separately pinned original request selector",
	)?;
	validate_selection(config)?;
	let contract =
		ContractView::for_fixed_predecessor_observation(&selection.profile.catalog_sha256)?;
	contract.validate_input(tool, arguments)?;
	let original = provenance();
	for record in original["records"].as_array().unwrap() {
		let stdin = record["worker_stdin"].as_str().unwrap();
		let worker: WorkerRequest = serde_json::from_str(stdin)?;
		if worker.tool != tool || canonical(&worker.arguments)? != canonical(arguments)? {
			continue;
		}
		let profile: HiaWorkerProfile = serde_json::from_value(original["profile"].clone())?;
		let key = record["native_record"]["idempotency_key"].as_str().unwrap();
		let params =
			super::super::process_params(&profile, &worker, &sha256(&canonical(arguments)?), key)?;
		if params.stdin.as_deref() != Some(stdin)
			|| sha256(stdin.as_bytes()) != record["worker_stdin_sha256"].as_str().unwrap()
			|| crate::mcp::runtime::jobs::request_digest(&params)?
				!= record["request_digest"].as_str().unwrap()
		{
			bail!("fixed predecessor process differs from its complete original request bytes");
		}
		let prepared = PreparedRequest {
			params,
			worker,
			profile,
		};
		prepared.validate_frozen_with_contract(tool, arguments, contract)?;
		return Ok(LegacyRequest {
			contract,
			prepared,
			original_job: Some(record["native_record"].clone()),
		});
	}
	bail!("fixed predecessor request is not one of the two complete retained originals");
}

pub(super) fn same_original_job(original: &Value, observed: &Value) -> bool {
	// These are original immutable native-record fields. Launch diagnostics may
	// evolve; terminal state and cost are obtained only through the existing read.
	[
		"id",
		"host",
		"ssh_target",
		"execution_mode",
		"remote_job_dir",
		"executable",
		"args",
		"cwd",
		"env_keys",
		"idempotency_key",
		"request_fingerprint",
		"request_digest",
		"unit",
		"system_jobctl",
		"created_unix_ms",
	]
	.into_iter()
	.all(|field| original.get(field).is_some() && original.get(field) == observed.get(field))
}

#[cfg(test)]
#[path = "hia_predecessor_observation_tests.rs"]
mod tests;
