// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! A fixed operator helper binds one already durable original owner.
//! No helper response authorizes a launch, retry, release or deletion.

use anyhow::{bail, Context, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use super::config::{HostConfig, RuntimeConfig};
use super::hia_release_binding::{OriginalReleaseOwner, ReleaseVersion};
#[cfg(test)]
use super::hia_release_owner::FrozenOwner;
use super::hia_release_owner::{Authority, ReleaseLeaseSubject};
use crate::mcp::hia_contract::sha256;
use crate::mcp::hia_provider::{canonical, HiaWorkerProfile};
use crate::mcp::hia_worker_release::{canonical_lf, WorkerReleaseSubject};

pub(crate) const CONFIG_SCHEMA: &str = "hepta.hia.installed-release-ledger-helper-config.v1";
pub(crate) const REQUEST_SCHEMA: &str = "hepta.hia.installed-release-ledger-helper-request.v1";
pub(crate) const RESULT_SCHEMA: &str = "hepta.hia.installed-release-ledger-helper-result.v1";
const TRANSPORT: &str = include_str!("hia_release_ledger_transport.py");
pub(crate) const NATIVE_READ_CONFIG_SCHEMA: &str =
	"hepta.hia.installed-release-ledger-helper-config.v2";
pub(crate) const NATIVE_READ_REQUEST_SCHEMA: &str =
	"hepta.hia.installed-release-ledger-helper-request.v2";
pub(crate) const NATIVE_READ_RESULT_SCHEMA: &str =
	"hepta.hia.installed-release-ledger-helper-result.v2";
pub(crate) const DECLARED_READ_CONFIG_SCHEMA: &str =
	"hepta.hia.installed-release-ledger-helper-config.v3";
pub(crate) const DECLARED_READ_REQUEST_SCHEMA: &str =
	"hepta.hia.installed-release-ledger-helper-request.v3";
pub(crate) const DECLARED_READ_RESULT_SCHEMA: &str =
	"hepta.hia.installed-release-ledger-helper-result.v3";
pub(crate) const NATIVE_READ_MODULES: [&str; 9] = [
	"hepta.hia_loaded_source",
	"hepta.hia_native_admission_io",
	"hepta.hia_json_preflight_native",
	"hepta.hia_installed_release_ledger_protocol",
	"hepta.hia_installed_release_ledger_native",
	"hepta.hia_installed_release_journal",
	"hepta.hia_native_read_release_subject",
	"hepta.hia_native_read_release_journal",
	"hepta.hia_native_read_release_helper_ops",
];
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
	#[serde(
		default,
		skip_serializing_if = "Option::is_none",
		deserialize_with = "crate::mcp::hia_native_read_contract::present_option"
	)]
	pub evidence_domain: Option<PinnedFile>,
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
		self.configuration_for(CONFIG_SCHEMA, &MODULES)
	}

	pub(crate) fn configuration_native_read(&self) -> Result<HelperConfig> {
		self.configuration_for(NATIVE_READ_CONFIG_SCHEMA, &NATIVE_READ_MODULES)
	}

	pub(crate) fn configuration_native_read_for_selection(
		&self,
		selection: &crate::mcp::hia_native_read_contract::NativeReadSelection,
	) -> Result<HelperConfig> {
		use crate::mcp::hia_native_read_contract::NativeReadProfileKind;
		selection.validate()?;
		let value = match selection.profile {
			NativeReadProfileKind::WordOperatorSnapshotV2 => self.configuration_native_read()?,
			NativeReadProfileKind::WordDeclaredOperatorSnapshotV2 => {
				self.configuration_for(DECLARED_READ_CONFIG_SCHEMA, &NATIVE_READ_MODULES)?
			}
		};
		match (&value.evidence_domain, &selection.evidence_domain) {
			(None, None) => {}
			(Some(configured), Some(selected))
				if configured.path == selected.path && configured.sha256 == selected.sha256 => {}
			_ => bail!(
				"native Read helper declaration differs from its independently selected original"
			),
		}
		Ok(value)
	}

	fn configuration_for(&self, schema: &str, modules: &[&str]) -> Result<HelperConfig> {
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
			|| value.schema != schema
		{
			bail!("private release helper configuration is not canonical or has the wrong schema");
		}
		if (schema == DECLARED_READ_CONFIG_SCHEMA) != value.evidence_domain.is_some() {
			bail!("private release helper declaration field differs from its closed schema");
		}
		pin(&value.authority_sha256)?;
		absolute(&value.journal_root)?;
		if value
			.modules
			.keys()
			.map(String::as_str)
			.collect::<BTreeSet<_>>()
			!= modules.iter().copied().collect::<BTreeSet<_>>()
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
		.chain(value.modules.values())
		.chain(value.evidence_domain.iter());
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
	#[serde(
		default,
		skip_serializing_if = "Option::is_none",
		deserialize_with = "crate::mcp::hia_native_read_contract::present_option"
	)]
	pub evidence_domain_sha256: Option<String>,
}

pub(crate) fn request(owner: &impl OriginalReleaseOwner) -> Result<HelperRequest> {
	owner.validate_current()?;
	let mut job = b"hepta.hia.worker-release-job.v1\0".to_vec();
	job.extend_from_slice(owner.job_id().as_bytes());
	let lease = serde_json::json!({
		"schema":"hepta.hia.worker-release-lease.v1","owner_key":owner.owner_key(),
		"job_id":owner.job_id(),"subject_sha256":owner.lease_subject().subject_sha256,
		"authority_sha256":owner.lease_subject().authority_sha256
	});
	Ok(HelperRequest {
		schema: owner.helper_request_schema().to_owned(),
		operation: "bind_first_owner".to_owned(),
		subject_sha256: owner.lease_subject().subject_sha256.clone(),
		lease_sha256: sha256(&canonical(&lease)?),
		body_sha256: super::jobs::request_digest(owner.params())?,
		job_sha256: sha256(&job),
		evidence_domain_sha256: owner.evidence_domain()?.map(|domain| domain.sha256),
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
pub(crate) struct HelperResult<Lease = RetainedLease> {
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
	pub retained_lease: Lease,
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
	#[serde(
		default,
		skip_serializing_if = "Option::is_none",
		deserialize_with = "crate::mcp::hia_native_read_contract::present_option"
	)]
	pub evidence_domain: Option<crate::mcp::hia_native_read_contract::Digest>,
}

impl<Lease> HelperResult<Lease> {
	fn validate_identity(
		&self,
		owner: &impl OriginalReleaseOwner,
		request: &HelperRequest,
	) -> Result<()> {
		let config = owner.ledger_configuration()?;
		let expected_domain = owner.evidence_domain()?;
		if self.evidence_domain != expected_domain
			|| request.schema != owner.helper_request_schema()
			|| request.evidence_domain_sha256.as_deref()
				!= expected_domain
					.as_ref()
					.map(|domain| domain.sha256.as_str())
		{
			bail!("private native lease receipt changed its independently pinned declaration");
		}
		let expected_modules: BTreeMap<_, _> = config
			.modules
			.iter()
			.map(|(name, row)| (name.clone(), row.sha256.clone()))
			.collect();
		if self.schema != owner.helper_result_schema()
			|| self.subject_sha256 != owner.lease_subject().subject_sha256
			|| self.collection_sha256 != owner.lease_subject().collection_sha256
			|| self.worker_inventory_sha256 != owner.lease_subject().inventory_sha256
			|| self.authority_sha256 != owner.lease_subject().authority_sha256
			|| self.lease_sha256 != request.lease_sha256
			|| self.body_sha256 != request.body_sha256
			|| self.job_sha256 != request.job_sha256
			|| self.state_bytes < 320
			|| self.state_bytes > 320 + 144 * 4096
			|| !(self.state_bytes - 320).is_multiple_of(144)
			|| self.pending_intent
			|| self.recovered_original_update
			|| self.process_launch_authorized
			|| self.installed_release_deletion_authorized
			|| self.config_sha256 != owner.ledger().config_sha256
			|| self.helper_sha256 != config.helper.sha256
			|| self.policy_image_sha256 != config.policy_image.sha256
			|| self.policy_source_sha256 != config.policy_source.sha256
			|| self.module_sha256 != expected_modules
			|| !self.captured_sources_rechecked
			|| !self.native_policy
			|| self.private_helper_deadline_seconds != 15
		{
			bail!("private native lease receipt differs from the complete original owner");
		}
		pin(&self.state_sha256)
	}
}

impl HelperResult {
	pub(crate) fn validate(
		&self,
		owner: &impl OriginalReleaseOwner,
		request: &HelperRequest,
	) -> Result<()> {
		self.validate_identity(owner, request)?;
		if self.operation != "bind_first_owner"
			|| self.status != "BOUND"
			|| self.retained_lease.lease != request.lease_sha256
			|| self.retained_lease.body != request.body_sha256
			|| self.retained_lease.job != request.job_sha256
			|| self.retained_lease.state != 2
			|| self.phase != 1
			|| self.sequence < 2
			|| self.state_bytes < 464
		{
			bail!("private native lease receipt does not retain the exact original BOUND owner");
		}
		if !crate::mcp::rea_provider::is_sha256(&self.retained_lease.receipt) {
			bail!("private retained lease receipt field is malformed");
		}
		Ok(())
	}
}

/// A captured snapshot for the original owner, never a process or release grant.
pub(crate) type HelperObservation = HelperResult<Option<RetainedLease>>;

impl HelperResult<Option<RetainedLease>> {
	fn validate_observation(
		&self,
		owner: &impl OriginalReleaseOwner,
		request: &HelperRequest,
	) -> Result<()> {
		self.validate_identity(owner, request)?;
		if request.operation != "observe"
			|| self.operation != "observe"
			|| self.changed
			|| self.sequence == 0
			|| !matches!(self.phase, 1..=4)
			|| (self.phase >= 3 && (self.current_reference || self.rollback_reference))
		{
			bail!("private original lease observation changed state or lacks its native sequence");
		}
		let Some(row) = &self.retained_lease else {
			if self.status != "ABSENT" {
				bail!("private original lease absence was not observed");
			}
			return Ok(());
		};
		if self.status != "OBSERVED"
			|| self.state_bytes < 464
			|| row.lease != request.lease_sha256
			|| row.body != request.body_sha256
			|| !crate::mcp::rea_provider::is_sha256(&row.job)
			|| !crate::mcp::rea_provider::is_sha256(&row.receipt)
		{
			bail!("private original lease observation has a different retained row");
		}
		let zero = "0".repeat(64);
		// The helper echoes the requested job at top level even for an unbound
		// reservation. Only the retained row states whether that job was bound.
		let original_job = row.job == request.job_sha256;
		let unbound = row.job == zero;
		let no_receipt = row.receipt == zero;
		let valid = match row.state {
			1 => unbound && no_receipt,
			2 => original_job && no_receipt,
			3 => original_job && !no_receipt,
			4 => (unbound || original_job) && no_receipt,
			5 => unbound && !no_receipt,
			_ => false,
		};
		if !valid || (self.phase >= 3 && !matches!(row.state, 3 | 5)) {
			bail!("private original lease state, job or receipt differs");
		}
		Ok(())
	}

	pub(crate) fn summary(&self) -> String {
		let (state, bound) = self
			.retained_lease
			.as_ref()
			.map_or(("ABSENT", false), |row| {
				let state = match row.state {
					1 => "RESERVED",
					2 => "BOUND",
					3 => "RELEASED",
					4 => "FENCED",
					5 => "UNLAUNCHED",
					_ => "INVALID",
				};
				(state, row.job == self.job_sha256)
			});
		format!(
			"Read-only installed-release observation: lease {state}, sequence {}, phase {}, original job bound {}; snapshot {}. This is not a no-effect or business-completion receipt.",
			self.sequence, self.phase, bound, self.state_sha256
		)
	}
}

fn decode_result<Lease: DeserializeOwned + Serialize>(raw: &str) -> Result<HelperResult<Lease>> {
	let result: HelperResult<Lease> = serde_json::from_str(raw)?;
	if canonical_lf(&serde_json::to_value(&result)?)? != raw.as_bytes() {
		bail!("private native lease result bytes are not the complete canonical result");
	}
	Ok(result)
}

/// Local read-only refusal categories contain no helper stderr or new authority.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ObservationRefusal {
	DeadlineExpired,
	RecordAppeared,
	OwnerChanged,
}

impl ObservationRefusal {
	pub(crate) fn diagnostic(&self) -> &'static str {
		match self {
			Self::DeadlineExpired => "original_observation_deadline_expired",
			Self::RecordAppeared => "original_job_record_appeared",
			Self::OwnerChanged => "original_owner_bytes_changed",
		}
	}
}

impl std::fmt::Display for ObservationRefusal {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.write_str(self.diagnostic())
	}
}

impl std::error::Error for ObservationRefusal {}

/// Check both original controller bindings around a read-only helper. A new
/// record, changed owner bytes or missed deadline invalidates the observation.
pub(crate) fn observe_unpublished_owner<T>(
	deadline: tokio::time::Instant,
	mut capture_owner: impl FnMut() -> Result<String>,
	mut record_present: impl FnMut() -> Result<bool>,
	observe: impl FnOnce() -> Result<T>,
) -> Result<T> {
	let check_deadline = || -> Result<()> {
		if tokio::time::Instant::now() >= deadline {
			bail!(ObservationRefusal::DeadlineExpired);
		}
		Ok(())
	};
	check_deadline()?;
	let original = capture_owner()?;
	if record_present()? {
		bail!(ObservationRefusal::RecordAppeared);
	}
	check_deadline()?;
	let result = observe()?;
	check_deadline()?;
	if capture_owner()? != original {
		bail!(ObservationRefusal::OwnerChanged);
	}
	if record_present()? {
		bail!(ObservationRefusal::RecordAppeared);
	}
	check_deadline()?;
	Ok(result)
}

async fn invoke_helper(
	owner: &impl OriginalReleaseOwner,
	host: &HostConfig,
	request: &HelperRequest,
	deadline: tokio::time::Instant,
) -> Result<String> {
	let config = owner.ledger_configuration()?;
	let seconds = owner.helper_timeout_seconds();
	if seconds == 0 {
		bail!("original helper budget must be finite and nonzero");
	}
	let operation = match request.operation.as_str() {
		"bind_first_owner" => "invoke_bound",
		"observe" => "observe_original",
		_ => bail!("unsupported fixed original-owner helper operation"),
	};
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
	let remaining = deadline
		.checked_duration_since(tokio::time::Instant::now())
		.context("original private helper deadline expired before transport")?;
	let transport = match owner.version() {
		ReleaseVersion::LegacyV1 => TRANSPORT.to_owned(),
		ReleaseVersion::NativeReadV2 => super::hia_native_read_sources::ledger_transport()?,
	};
	let output: TransportResult = super::ssh::run_isolated_python_json(
		host,
		&transport,
		&serde_json::json!({
			"operation":operation,"config_path":owner.ledger().config_path,
			"config_sha256":owner.ledger().config_sha256,"config_json":owner.ledger().config_json,
			"helper_path":config.helper.path,"helper_sha256":config.helper.sha256,
			"request_json":String::from_utf8(canonical_lf(&serde_json::to_value(request)?)?)?,
			"timeout_seconds":seconds
		}),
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
		bail!("private helper transport did not complete within its original deadline");
	}
	Ok(output.result_json)
}

pub(crate) async fn bind_first_owner(
	owner: &impl OriginalReleaseOwner,
	host: &HostConfig,
) -> Result<HelperResult> {
	let request = request(owner)?;
	let deadline =
		tokio::time::Instant::now() + Duration::from_secs(owner.helper_timeout_seconds());
	let raw = invoke_helper(owner, host, &request, deadline).await?;
	let result: HelperResult = decode_result(&raw)?;
	result.validate(owner, &request)?;
	Ok(result)
}

pub(crate) async fn observe_original(
	owner: &impl OriginalReleaseOwner,
	host: &HostConfig,
	deadline: tokio::time::Instant,
) -> Result<HelperObservation> {
	let mut request = request(owner)?;
	request.operation = "observe".to_owned();
	let raw = invoke_helper(owner, host, &request, deadline).await?;
	let result: HelperObservation = decode_result(&raw)?;
	result.validate_observation(owner, &request)?;
	Ok(result)
}

#[cfg(test)]
#[path = "hia_release_ledger_tests.rs"]
pub(crate) mod tests;
