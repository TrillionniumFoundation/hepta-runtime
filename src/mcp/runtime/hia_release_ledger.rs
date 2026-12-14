// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! A fixed operator helper binds one already durable original owner.
//! No helper response authorizes a launch, retry, release or deletion.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use super::config::{HostConfig, RuntimeConfig};
use super::hia_release_owner::{Authority, FrozenOwner, ReleaseLeaseSubject};
use crate::mcp::hia_contract::sha256;
use crate::mcp::hia_provider::{canonical, HiaWorkerProfile};
use crate::mcp::hia_worker_release::{canonical_lf, WorkerReleaseSubject};

pub(crate) const CONFIG_SCHEMA: &str = "hepta.hia.installed-release-ledger-helper-config.v1";
pub(crate) const REQUEST_SCHEMA: &str = "hepta.hia.installed-release-ledger-helper-request.v1";
const RESULT_SCHEMA: &str = "hepta.hia.installed-release-ledger-helper-result.v1";
const TRANSPORT: &str = include_str!("hia_release_ledger_transport.py");
const MAX_CONFIG_BYTES: usize = 65536;
pub(crate) const MODULES: [&str; 7] = [
	"hepta.hia_loaded_source",
	"hepta.hia_native_admission_io",
	"hepta.hia_json_preflight_native",
	"hepta.hia_installed_release_ledger_protocol",
	"hepta.hia_installed_release_ledger_native",
	"hepta.hia_installed_release_journal",
	"hepta.hia_installed_release_helper_ops",
];

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct PinnedFile {
	pub path: String,
	pub sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct HelperConfig {
	pub schema: String,
	pub subject: PinnedFile,
	pub policy_image: PinnedFile,
	pub policy_source: PinnedFile,
	pub helper: PinnedFile,
	pub authority_sha256: String,
	pub journal_root: String,
	pub modules: BTreeMap<String, PinnedFile>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct LedgerCapture {
	pub config_path: String,
	pub config_sha256: String,
	pub config_json: String,
}

fn pin(value: &str) -> Result<()> {
	if !crate::mcp::rea_provider::is_sha256(value) || value.bytes().all(|byte| byte == b'0') {
		bail!("private release lease requires a complete nonzero digest");
	}
	Ok(())
}

fn absolute(path: &str) -> Result<()> {
	if !crate::mcp::rea_provider::absolute_normal_path(path) || path == "/" {
		bail!("private release lease requires a canonical absolute operator locator");
	}
	Ok(())
}

fn permitted_read(host: &HostConfig, path: &str) -> Result<()> {
	absolute(path)?;
	if !host
		.allowed_read_path_prefixes
		.iter()
		.any(|root| Path::new(path).starts_with(root))
		|| host
			.protected_path_prefixes
			.iter()
			.any(|root| Path::new(path).starts_with(root))
	{
		bail!("private release helper source is outside the operator read policy");
	}
	Ok(())
}

impl LedgerCapture {
	pub(crate) fn configuration(&self) -> Result<HelperConfig> {
		absolute(&self.config_path)?;
		pin(&self.config_sha256)?;
		if self.config_json.is_empty()
			|| self.config_json.len() > MAX_CONFIG_BYTES
			|| sha256(self.config_json.as_bytes()) != self.config_sha256
		{
			bail!("private release helper configuration bytes differ from its complete pin");
		}
		let value: HelperConfig = serde_json::from_str(&self.config_json)
			.context("invalid closed private release helper configuration")?;
		if canonical_lf(&serde_json::to_value(&value)?)? != self.config_json.as_bytes()
			|| value.schema != CONFIG_SCHEMA
		{
			bail!("private release helper configuration is not canonical or has the wrong schema");
		}
		pin(&value.authority_sha256)?;
		absolute(&value.journal_root)?;
		if value
			.modules
			.keys()
			.map(String::as_str)
			.collect::<BTreeSet<_>>()
			!= MODULES.into_iter().collect::<BTreeSet<_>>()
		{
			bail!("private release helper module closure differs");
		}
		let rows = [
			&value.subject,
			&value.policy_image,
			&value.policy_source,
			&value.helper,
		]
		.into_iter()
		.chain(value.modules.values());
		let mut paths = BTreeSet::new();
		for row in rows {
			absolute(&row.path)?;
			pin(&row.sha256)?;
			if !paths.insert(row.path.as_str())
				|| Path::new(&row.path).starts_with(&value.journal_root)
			{
				bail!("private release helper immutable sources overlap or are inside its journal");
			}
		}
		if Path::new(&self.config_path).starts_with(&value.journal_root)
			|| paths.contains(self.config_path.as_str())
		{
			bail!("private release helper configuration overlaps its immutable sources or journal");
		}
		Ok(value)
	}

	pub(crate) fn validate_binding(
		&self,
		profile: &HiaWorkerProfile,
		subject: &WorkerReleaseSubject,
		lease: &ReleaseLeaseSubject,
	) -> Result<HelperConfig> {
		let value = self.configuration()?;
		if profile.worker_release_ledger_config.as_deref() != Some(self.config_path.as_str())
			|| profile.worker_release_ledger_sha256.as_deref() != Some(self.config_sha256.as_str())
			|| value.subject.sha256 != lease.subject_sha256
			|| value.subject.path != profile.worker_release_manifest.as_deref().unwrap_or("")
			|| value.authority_sha256 != lease.authority_sha256
			|| subject.collection.sha256 != lease.collection_sha256
			|| subject.worker.inventory_sha256 != lease.inventory_sha256
			|| Path::new(&value.journal_root).starts_with(&subject.worker.installation_root)
			|| Path::new(&subject.worker.installation_root).starts_with(&value.journal_root)
		{
			bail!("private release helper differs from the complete original subject or authority");
		}
		Ok(value)
	}

	pub(crate) fn validate_admission_policy(&self, config: &RuntimeConfig) -> Result<()> {
		let profile = config.hia_worker.as_ref().context("HIA tools disabled")?;
		let host = config.host(&profile.host)?;
		let value = self.configuration()?;
		permitted_read(host, &self.config_path)?;
		for row in [
			&value.subject,
			&value.policy_image,
			&value.policy_source,
			&value.helper,
		]
		.into_iter()
		.chain(value.modules.values())
		{
			permitted_read(host, &row.path)?;
			if Path::new(&row.path).starts_with(&profile.state_root) {
				bail!("private release helper sources cannot be under mutable Worker state");
			}
		}
		if Path::new(&value.journal_root).starts_with(&profile.state_root)
			|| Path::new(&profile.state_root).starts_with(&value.journal_root)
			|| !host
				.allowed_write_path_prefixes
				.iter()
				.any(|root| Path::new(&value.journal_root).starts_with(root))
			|| host
				.protected_path_prefixes
				.iter()
				.any(|root| Path::new(&value.journal_root).starts_with(root))
		{
			bail!("private release journal is outside the operator write policy");
		}
		Ok(())
	}
}

pub(crate) async fn capture(
	config: &RuntimeConfig,
	subject: &WorkerReleaseSubject,
	subject_sha256: &str,
) -> Result<LedgerCapture> {
	let profile = config.hia_worker.as_ref().context("HIA tools disabled")?;
	let host = config.host(&profile.host)?;
	let path = profile
		.worker_release_ledger_config
		.as_ref()
		.context("selected Worker requires its fixed private ledger helper configuration")?;
	let expected = profile
		.worker_release_ledger_sha256
		.as_ref()
		.context("selected Worker requires its private ledger configuration pin")?;
	permitted_read(host, path)?;
	pin(expected)?;
	#[derive(Deserialize)]
	#[serde(deny_unknown_fields)]
	struct Captured {
		config_json: String,
	}
	let result: Captured = super::ssh::run_isolated_python_json(
		host,
		TRANSPORT,
		&serde_json::json!({"operation":"capture_config","path":path,"sha256":expected}),
		Duration::from_secs(profile.timeout_seconds.min(15)),
	)
	.await?;
	let captured = LedgerCapture {
		config_path: path.clone(),
		config_sha256: expected.clone(),
		config_json: result.config_json,
	};
	let authority = Authority::capture(config)?;
	let lease = ReleaseLeaseSubject {
		subject_sha256: subject_sha256.to_owned(),
		collection_sha256: subject.collection.sha256.clone(),
		inventory_sha256: subject.worker.inventory_sha256.clone(),
		authority_sha256: sha256(&canonical(&serde_json::to_value(authority)?)?),
	};
	captured.validate_binding(profile, subject, &lease)?;
	captured.validate_admission_policy(config)?;
	Ok(captured)
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct HelperRequest {
	pub schema: String,
	pub operation: String,
	pub subject_sha256: String,
	pub lease_sha256: String,
	pub body_sha256: String,
	pub job_sha256: String,
}

pub(crate) fn request(owner: &FrozenOwner) -> Result<HelperRequest> {
	owner.validate()?;
	let mut job = b"hepta.hia.worker-release-job.v1\0".to_vec();
	job.extend_from_slice(owner.job_id.as_bytes());
	let lease = serde_json::json!({
		"schema":"hepta.hia.worker-release-lease.v1","owner_key":owner.owner_key,
		"job_id":owner.job_id,"subject_sha256":owner.lease_subject.subject_sha256,
		"authority_sha256":owner.lease_subject.authority_sha256
	});
	Ok(HelperRequest {
		schema: REQUEST_SCHEMA.to_owned(),
		operation: "bind_first_owner".to_owned(),
		subject_sha256: owner.lease_subject.subject_sha256.clone(),
		lease_sha256: sha256(&canonical(&lease)?),
		body_sha256: super::jobs::request_digest(&owner.prepared.params)?,
		job_sha256: sha256(&job),
	})
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct RetainedLease {
	pub lease: String,
	pub body: String,
	pub job: String,
	pub receipt: String,
	pub state: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HelperResult {
	pub schema: String,
	pub operation: String,
	pub status: String,
	pub subject_sha256: String,
	pub collection_sha256: String,
	pub worker_inventory_sha256: String,
	pub authority_sha256: String,
	pub sequence: u64,
	pub phase: u64,
	pub current_reference: bool,
	pub rollback_reference: bool,
	pub state_sha256: String,
	pub state_bytes: u64,
	pub lease_sha256: String,
	pub body_sha256: String,
	pub job_sha256: String,
	pub retained_lease: RetainedLease,
	pub changed: bool,
	pub pending_intent: bool,
	pub recovered_original_update: bool,
	pub process_launch_authorized: bool,
	pub installed_release_deletion_authorized: bool,
	pub config_sha256: String,
	pub helper_sha256: String,
	pub policy_image_sha256: String,
	pub policy_source_sha256: String,
	pub module_sha256: BTreeMap<String, String>,
	pub captured_sources_rechecked: bool,
	pub native_policy: bool,
	pub private_helper_deadline_seconds: u64,
}

impl HelperResult {
	pub(crate) fn validate(&self, owner: &FrozenOwner, request: &HelperRequest) -> Result<()> {
		let config = owner.ledger.configuration()?;
		let expected_modules: BTreeMap<_, _> = config
			.modules
			.iter()
			.map(|(name, row)| (name.clone(), row.sha256.clone()))
			.collect();
		if self.schema != RESULT_SCHEMA
			|| self.operation != "bind_first_owner"
			|| self.status != "BOUND"
			|| self.subject_sha256 != owner.lease_subject.subject_sha256
			|| self.collection_sha256 != owner.lease_subject.collection_sha256
			|| self.worker_inventory_sha256 != owner.lease_subject.inventory_sha256
			|| self.authority_sha256 != owner.lease_subject.authority_sha256
			|| self.lease_sha256 != request.lease_sha256
			|| self.body_sha256 != request.body_sha256
			|| self.job_sha256 != request.job_sha256
			|| self.retained_lease.lease != request.lease_sha256
			|| self.retained_lease.body != request.body_sha256
			|| self.retained_lease.job != request.job_sha256
			|| self.retained_lease.state != 2
			|| self.phase != 1
			|| self.sequence < 2
			|| self.state_bytes < 464
			|| self.state_bytes > 320 + 144 * 4096
			|| !(self.state_bytes - 320).is_multiple_of(144)
			|| self.pending_intent
			|| self.recovered_original_update
			|| self.process_launch_authorized
			|| self.installed_release_deletion_authorized
			|| self.config_sha256 != owner.ledger.config_sha256
			|| self.helper_sha256 != config.helper.sha256
			|| self.policy_image_sha256 != config.policy_image.sha256
			|| self.policy_source_sha256 != config.policy_source.sha256
			|| self.module_sha256 != expected_modules
			|| !self.captured_sources_rechecked
			|| !self.native_policy
			|| self.private_helper_deadline_seconds != 15
		{
			bail!("private native lease receipt does not retain the exact original BOUND owner");
		}
		pin(&self.state_sha256)?;
		if !crate::mcp::rea_provider::is_sha256(&self.retained_lease.receipt) {
			bail!("private retained lease receipt field is malformed");
		}
		Ok(())
	}
}

pub(crate) async fn bind_first_owner(
	owner: &FrozenOwner,
	host: &HostConfig,
) -> Result<HelperResult> {
	let request = request(owner)?;
	let config = owner.ledger.configuration()?;
	let seconds = owner.prepared.profile.timeout_seconds.min(15);
	if seconds == 0 {
		bail!("original helper budget must be finite and nonzero");
	}
	#[derive(Deserialize)]
	#[serde(deny_unknown_fields)]
	struct TransportResult {
		result_json: String,
		elapsed_seconds: f64,
		child_exit_code: i32,
		child_reaped: bool,
		deadline_seconds: f64,
		worker_process_started: bool,
		process_launch_authorized: bool,
	}
	let output: TransportResult = super::ssh::run_isolated_python_json(
		host,
		TRANSPORT,
		&serde_json::json!({
			"operation":"invoke_bound","config_path":owner.ledger.config_path,
			"config_sha256":owner.ledger.config_sha256,"config_json":owner.ledger.config_json,
			"helper_path":config.helper.path,"helper_sha256":config.helper.sha256,
			"request_json":String::from_utf8(canonical_lf(&serde_json::to_value(&request)?)?)?,
			"timeout_seconds":seconds
		}),
		Duration::from_secs(seconds),
	)
	.await?;
	if output.child_exit_code != 0
		|| !output.child_reaped
		|| output.worker_process_started
		|| output.process_launch_authorized
		|| !output.elapsed_seconds.is_finite()
		|| output.elapsed_seconds < 0.0
		|| output.elapsed_seconds >= seconds as f64
		|| output.deadline_seconds != seconds as f64
		|| output.result_json.len() > 65536
	{
		bail!("private helper transport did not complete within its original deadline");
	}
	let result: HelperResult = serde_json::from_str(&output.result_json)?;
	if canonical_lf(&serde_json::to_value(&result)?)? != output.result_json.as_bytes() {
		bail!("private native lease result bytes are not the complete canonical result");
	}
	result.validate(owner, &request)?;
	Ok(result)
}

#[cfg(test)]
#[path = "hia_release_ledger_tests.rs"]
pub(crate) mod tests;
