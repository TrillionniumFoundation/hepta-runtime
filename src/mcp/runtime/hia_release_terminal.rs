// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Private consumption of retained Worker termination evidence.
//! The caller must hold the original OwnerLock and exact native job lane.
use super::config::HostConfig;
use super::hia_release_binding::{OriginalReleaseOwner, ReleaseVersion};
#[cfg(all(test, target_os = "linux"))]
use super::hia_release_owner::FrozenOwner;
use crate::mcp::hia_contract::sha256;
use crate::mcp::hia_worker_release::canonical_lf;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::time::Duration;

const SOURCE: &str = include_str!("hia_release_terminal.py");
const CGROUP: &str = include_str!("hia_worker_terminal.py");
const CAPTURE: &str = include_str!("hia_release_ledger_transport.py");

fn terminal_schema(version: ReleaseVersion, kind: &str) -> &'static str {
	match (version, kind) {
		(ReleaseVersion::LegacyV1, "request") => "hepta.hia.worker-release-terminal-request.v1",
		(ReleaseVersion::LegacyV1, "result") => "hepta.hia.worker-release-terminal-result.v1",
		(ReleaseVersion::LegacyV1, _) => "hepta.hia.worker-release-terminal-proof.v1",
		(ReleaseVersion::NativeReadV2, "request") => "hepta.hia.worker-release-terminal-request.v2",
		(ReleaseVersion::NativeReadV2, "result") => "hepta.hia.worker-release-terminal-result.v2",
		(ReleaseVersion::NativeReadV2, _) => "hepta.hia.worker-release-terminal-proof.v2",
	}
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Bindings {
	pub owner_key: String,
	pub owner_sha256: String,
	pub job_id: String,
	pub job_dir: String,
	pub unit: String,
	pub request_digest: String,
	pub subject_sha256: String,
	pub collection_sha256: String,
	pub inventory_sha256: String,
	pub authority_sha256: String,
	pub lease_sha256: String,
	pub job_sha256: String,
}

pub(super) fn bindings(
	owner: &impl OriginalReleaseOwner,
	owner_sha256: String,
	job_dir: String,
	unit: String,
) -> Result<Bindings> {
	let lease = super::hia_release_ledger::request(owner)?;
	digest(&owner_sha256)?;
	Ok(Bindings {
		owner_key: owner.owner_key().to_owned(),
		owner_sha256,
		job_id: owner.job_id().to_owned(),
		job_dir,
		unit,
		request_digest: lease.body_sha256,
		subject_sha256: owner.lease_subject().subject_sha256.clone(),
		collection_sha256: owner.lease_subject().collection_sha256.clone(),
		inventory_sha256: owner.lease_subject().inventory_sha256.clone(),
		authority_sha256: owner.lease_subject().authority_sha256.clone(),
		lease_sha256: lease.lease_sha256,
		job_sha256: lease.job_sha256,
	})
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Proof {
	schema: String,
	bindings: Bindings,
	request_sha256: String,
	started_sha256: String,
	evidence: Value,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Receipt {
	schema: String,
	status: String,
	bindings: Bindings,
	proof_json: String,
	pub proof_sha256: String,
	pub sequence: u64,
	phase: u64,
	current_reference: bool,
	rollback_reference: bool,
	state_sha256: String,
	state_bytes: u64,
	retained_lease: super::hia_release_ledger::RetainedLease,
	pub changed: bool,
	pending_intent: bool,
	recovered_original_update: bool,
	process_launch_authorized: bool,
	installed_release_deletion_authorized: bool,
	unit_cleanup_authorized: bool,
	business_effect_success_claimed: bool,
	config_sha256: String,
	helper_sha256: String,
	policy_image_sha256: String,
	policy_source_sha256: String,
	module_sha256: BTreeMap<String, String>,
	captured_sources_rechecked: bool,
	native_policy: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Transport {
	result_json: String,
	elapsed_seconds: f64,
	child_exit_code: i32,
	child_reaped: bool,
	deadline_seconds: f64,
	worker_process_started: bool,
	process_launch_authorized: bool,
}

fn digest(value: &str) -> Result<()> {
	if !crate::mcp::rea_provider::is_sha256(value) || value.bytes().all(|byte| byte == b'0') {
		bail!("private terminal evidence requires a complete nonzero digest");
	}
	Ok(())
}

impl Receipt {
	fn validate(&self, owner: &impl OriginalReleaseOwner, bindings: &Bindings) -> Result<()> {
		let config = owner.ledger_configuration()?;
		let modules: BTreeMap<_, _> = config
			.modules
			.iter()
			.map(|(name, row)| (name.clone(), row.sha256.clone()))
			.collect();
		if self.schema != terminal_schema(owner.version(), "result")
			|| self.status != "RELEASED"
			|| &self.bindings != bindings
			|| self.retained_lease.lease != bindings.lease_sha256
			|| self.retained_lease.body != bindings.request_digest
			|| self.retained_lease.job != bindings.job_sha256
			|| self.retained_lease.receipt != self.proof_sha256
			|| self.retained_lease.state != 3
			|| self.sequence < 3
			|| !matches!(self.phase, 1 | 2)
			|| self.state_bytes < 464
			|| self.state_bytes > 320 + 144 * 4096
			|| !(self.state_bytes - 320).is_multiple_of(144)
			|| self.pending_intent
			|| self.recovered_original_update
			|| self.process_launch_authorized
			|| self.installed_release_deletion_authorized
			|| self.unit_cleanup_authorized
			|| self.business_effect_success_claimed
			|| self.config_sha256 != owner.ledger().config_sha256
			|| self.helper_sha256 != config.helper.sha256
			|| self.policy_image_sha256 != config.policy_image.sha256
			|| self.policy_source_sha256 != config.policy_source.sha256
			|| self.module_sha256 != modules
			|| !self.captured_sources_rechecked
			|| !self.native_policy
		{
			bail!("private native terminal receipt differs from its original owner");
		}
		digest(&self.state_sha256)?;
		digest(&self.proof_sha256)?;
		if self.proof_json.len() > 32768 || sha256(self.proof_json.as_bytes()) != self.proof_sha256
		{
			bail!("complete private terminal proof bytes differ");
		}
		let proof: Proof = serde_json::from_str(&self.proof_json)?;
		if canonical_lf(&serde_json::to_value(&proof)?)? != self.proof_json.as_bytes()
			|| proof.schema != terminal_schema(owner.version(), "proof")
			|| proof.bindings != *bindings
		{
			bail!("private terminal proof has a different closed owner binding");
		}
		digest(&proof.request_sha256)?;
		digest(&proof.started_sha256)?;
		validate_evidence(&proof.evidence, bindings)
	}
}

fn validate_evidence(value: &Value, b: &Bindings) -> Result<()> {
	use std::collections::BTreeSet;
	let object = value
		.as_object()
		.context("private cgroup evidence is not an object")?;
	let fields: BTreeSet<_> = [
		"schema",
		"job_id",
		"launch_nonce",
		"unit",
		"invocation_id",
		"request_digest",
		"subject_sha256",
		"origin_sha256",
		"exit_sha256",
		"witness_sha256",
		"original_cgroup",
		"events_before",
		"events_after",
		"unit_before",
		"unit_after",
		"kernel_cgroup_empty",
		"observation_monotonic_ns",
		"lease_release_authorized",
		"installed_release_deletion_authorized",
		"business_effect_success_claimed",
		"hostile_operator_containment_claimed",
	]
	.into_iter()
	.collect();
	if object.keys().map(String::as_str).collect::<BTreeSet<_>>() != fields
		|| value["schema"] != "hepta.hia.worker-cgroup-observation.v1"
		|| value["job_id"] != b.job_id
		|| value["unit"] != format!("{}.service", b.unit)
		|| value["request_digest"] != b.request_digest
		|| value["subject_sha256"] != b.subject_sha256
		|| value["kernel_cgroup_empty"] != true
		|| value["observation_monotonic_ns"]
			.as_u64()
			.is_none_or(|x| x == 0)
	{
		bail!("private cgroup evidence does not retain the complete original identity");
	}
	for name in [
		"lease_release_authorized",
		"installed_release_deletion_authorized",
		"business_effect_success_claimed",
		"hostile_operator_containment_claimed",
	] {
		if value[name].as_bool() != Some(false) {
			bail!("private cgroup observation cannot confer independent authority");
		}
	}
	for name in ["origin_sha256", "exit_sha256", "witness_sha256"] {
		digest(
			value[name]
				.as_str()
				.context("private cgroup digest is absent")?,
		)?;
	}
	for name in ["launch_nonce", "invocation_id"] {
		let raw = value[name]
			.as_str()
			.context("private cgroup lifetime identity is absent")?;
		if raw.len() != 32
			|| !raw
				.bytes()
				.all(|x| x.is_ascii_digit() || (b'a'..=b'f').contains(&x))
		{
			bail!("private cgroup lifetime identity is invalid");
		}
	}
	// The pinned observer authenticates the kernel inode, namespace and all
	// systemd properties. These projections additionally bind its result here.
	for name in ["unit_before", "unit_after"] {
		if value[name]["ControlGroup"] != value["original_cgroup"]["path"]
			|| value[name]["Description"]
				!= format!(
					"Hepta Runtime job {} {}",
					b.job_id,
					value["launch_nonce"].as_str().unwrap_or("")
				) || value[name]["InvocationID"] != value["invocation_id"]
			|| value[name]["MainPID"] != "0"
			|| value[name]["ActiveState"] != "active"
			|| value[name]["SubState"] != "exited"
		{
			bail!("private terminal result is outside the retained successful-unit profile");
		}
	}
	for name in ["events_before", "events_after"] {
		let events = value[name]
			.as_str()
			.context("private cgroup event sample is absent")?;
		if events.lines().filter(|line| *line == "populated 0").count() != 1
			|| events
				.lines()
				.any(|line| line.starts_with("populated ") && line != "populated 0")
		{
			bail!("private cgroup sample does not retain an empty hierarchy");
		}
	}
	Ok(())
}

fn request(owner: &impl OriginalReleaseOwner, bindings: &Bindings) -> Value {
	json!({
		"schema":terminal_schema(owner.version(), "request"), "bindings":bindings,
		"config_path":owner.ledger().config_path, "config_sha256":owner.ledger().config_sha256,
		"config_json":owner.ledger().config_json,
		"timeout_seconds":owner.helper_timeout_seconds(),
	})
}

pub(super) async fn invoke(
	owner: &impl OriginalReleaseOwner,
	bindings: &Bindings,
	host: &HostConfig,
	deadline: tokio::time::Instant,
) -> Result<Receipt> {
	let seconds = owner.helper_timeout_seconds();
	if seconds == 0 {
		bail!("private original terminal budget must be finite");
	}
	let (capture, source) = match owner.version() {
		ReleaseVersion::LegacyV1 => (CAPTURE.to_owned(), SOURCE.to_owned()),
		ReleaseVersion::NativeReadV2 => (
			super::hia_native_read_sources::ledger_transport()?,
			super::hia_native_read_sources::release_terminal()?,
		),
	};
	let code = format!(
        "DIRECTORY_SOURCE = {}\nCGROUP_SOURCE = {}\nCAPTURE_SOURCE = {}\nTERMINAL_SOURCE = {}\nexec(compile(TERMINAL_SOURCE, '<compiled-runtime:terminal>', 'exec', dont_inherit=True, optimize=0), globals(), globals())\n",
        serde_json::to_string(super::jobs::PRIVATE_DIRECTORY_CODE)?,
        serde_json::to_string(CGROUP)?, serde_json::to_string(&capture)?,
        serde_json::to_string(&source)?);
	let query = request(owner, bindings);
	let remaining = deadline
		.checked_duration_since(tokio::time::Instant::now())
		.context("original terminal budget expired before fixed transport")?;
	let output: Transport = super::ssh::run_isolated_python_json(
		host,
		&code,
		&query,
		remaining.min(Duration::from_secs(seconds)),
	)
	.await?;
	if tokio::time::Instant::now() >= deadline
		|| output.child_exit_code != 0
		|| !output.child_reaped
		|| output.worker_process_started
		|| output.process_launch_authorized
		|| !output.elapsed_seconds.is_finite()
		|| output.elapsed_seconds < 0.0
		|| output.elapsed_seconds >= seconds as f64
		|| output.deadline_seconds != seconds as f64
		|| output.result_json.len() > 65536
	{
		bail!("private original terminal transport has no complete in-budget result");
	}
	let result: Receipt = serde_json::from_str(&output.result_json)?;
	if canonical_lf(&serde_json::to_value(&result)?)? != output.result_json.as_bytes() {
		bail!("private original terminal result bytes are not canonical");
	}
	result.validate(owner, bindings)?;
	Ok(result)
}

#[cfg(test)]
#[path = "hia_release_terminal_tests.rs"]
mod tests;
