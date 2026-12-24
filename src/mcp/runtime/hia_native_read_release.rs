// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Explicit native Read selection and retained owners in the original lock namespace.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use super::config::{ExecutionMode, HostConfig, Platform, RuntimeConfig};
use super::hia_release_binding::{OriginalReleaseOwner, ReleaseVersion};
use super::hia_release_ledger::{HelperConfig, LedgerCapture};
use super::hia_release_owner::{Authority, OwnerLock, ReleaseLeaseSubject};
use super::hia_release_terminal_profile::{Capture as TerminalCapture, ManagerScope};
use crate::mcp::hia_contract::{sha256, ContractView};
use crate::mcp::hia_native_read_contract::{
	AdmittedEvidenceDomain, Digest, NativeReadEntryContract, NativeReadProfile,
	NativeReadProfileKind, NativeReadSelection, NativeReadSubjectV2, ReadLimits, PROFILE_SCHEMA,
};
use crate::mcp::hia_native_read_request::PreparedNativeRead;
use crate::mcp::hia_provider::canonical;

const OWNER_SCHEMA: &str = "hepta.hia.worker-release-request-owner.v2";

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct NativeReadCapture {
	pub subject_json: String,
	pub subject_sha256: String,
	pub profile_json: String,
	pub entry_json: String,
	#[serde(
		default,
		skip_serializing_if = "Option::is_none",
		deserialize_with = "crate::mcp::hia_native_read_contract::present_option"
	)]
	pub domain_json: Option<String>,
}

impl NativeReadCapture {
	fn declaration(
		&self,
		selection: &NativeReadSelection,
	) -> Result<Option<AdmittedEvidenceDomain>> {
		selection.validate()?;
		match (&selection.evidence_domain, &self.domain_json) {
			(None, None) => Ok(None),
			(Some(locator), Some(raw)) => {
				Ok(Some(AdmittedEvidenceDomain::parse(raw, &locator.sha256)?))
			}
			_ => bail!("native Read captured declaration differs from the original selection mode"),
		}
	}

	fn subject(
		&self,
		selection: &NativeReadSelection,
		contract: ContractView,
	) -> Result<NativeReadSubjectV2> {
		self.declaration(selection)?;
		if self.subject_sha256 != selection.subject.sha256 {
			bail!("native Read capture differs from the independently selected subject pin");
		}
		match (&selection.evidence_domain, &self.domain_json) {
			(None, None) => NativeReadSubjectV2::parse_retained(
				&self.subject_json,
				&self.subject_sha256,
				contract,
			),
			(Some(locator), Some(raw)) => NativeReadSubjectV2::parse_retained_in_domain(
				&self.subject_json,
				&self.subject_sha256,
				raw,
				&locator.sha256,
				contract,
			),
			_ => bail!("native Read original declaration is unavailable"),
		}
	}
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NativeReadOwner {
	pub schema: String,
	pub owner_key: String,
	pub job_id: String,
	pub authority: Authority,
	pub tool: String,
	pub transport_arguments: Value,
	pub prepared: PreparedNativeRead,
	pub capture: NativeReadCapture,
	pub lease_subject: ReleaseLeaseSubject,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub terminal: Option<TerminalCapture>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub manager_scope: Option<ManagerScope>,
	#[serde(
		default,
		skip_serializing_if = "Option::is_none",
		deserialize_with = "crate::mcp::hia_native_read_contract::present_option"
	)]
	pub execution_protocol: Option<super::hia_native_read_sources::connected::Selection>,
	pub ledger: LedgerCapture,
}

fn lease_binding(
	subject: &NativeReadSubjectV2,
	authority: &Authority,
) -> Result<ReleaseLeaseSubject> {
	let parts = subject.lease_binding_parts()?;
	Ok(ReleaseLeaseSubject {
		subject_sha256: parts.subject_sha256,
		collection_sha256: parts.collection_sha256,
		inventory_sha256: parts.inventory_sha256,
		authority_sha256: sha256(&canonical(&serde_json::to_value(authority)?)?),
	})
}

pub(crate) fn validate_ledger_binding(
	ledger: &LedgerCapture,
	profile: &NativeReadProfile,
	subject: &NativeReadSubjectV2,
	lease: &ReleaseLeaseSubject,
) -> Result<HelperConfig> {
	let config = ledger.configuration_native_read_for_selection(&profile.selection)?;
	let external_inputs = [
		&subject.capsule,
		&subject.native_identity,
		&subject.evidence.installation.report,
		&subject.evidence.capsule.report,
		&subject.evidence.ordinary_read.report,
	];
	if profile.selection.ledger.path != ledger.config_path
		|| profile.selection.ledger.sha256 != ledger.config_sha256
		|| config.subject.path != profile.selection.subject.path
		|| config.subject.sha256 != profile.selection.subject.sha256
		|| config.subject.sha256 != lease.subject_sha256
		|| config.authority_sha256 != lease.authority_sha256
		|| subject.collection.sha256 != lease.collection_sha256
		|| subject.installation.inventory_sha256 != lease.inventory_sha256
		|| Path::new(&config.journal_root).starts_with(&subject.installation.root)
		|| Path::new(&subject.installation.root).starts_with(&config.journal_root)
		|| config
			.evidence_domain
			.as_ref()
			.is_some_and(|row| overlaps(&row.path, &config.journal_root))
		|| external_inputs
			.iter()
			.any(|row| overlaps(&row.path, &config.journal_root))
	{
		bail!("native Read ledger differs from the complete original subject or authority");
	}
	Ok(config)
}

impl NativeReadOwner {
	pub(crate) fn validate(&self) -> Result<()> {
		self.validate_with_contract(ContractView::current())
	}

	pub(crate) fn validate_retained(&self) -> Result<ContractView> {
		let contract =
			ContractView::for_retained_owner(&self.prepared.profile.identity.catalog_sha256)?;
		self.validate_with_contract(contract)?;
		Ok(contract)
	}

	fn validate_with_contract(&self, contract: ContractView) -> Result<()> {
		if self.schema != OWNER_SCHEMA
			|| !super::config::valid_name(&self.job_id)
			|| self.owner_key
				!= self
					.prepared
					.params
					.idempotency_key
					.as_deref()
					.unwrap_or("")
			|| self.authority.host != self.prepared.params.host
			|| self.authority.worker_state_root != self.prepared.profile.state_root
		{
			bail!("private native Read owner identity differs");
		}
		let subject = self
			.capture
			.subject(&self.prepared.profile.selection, contract)?;
		let entry: NativeReadEntryContract = serde_json::from_str(&self.capture.entry_json)
			.context("invalid closed retained native Read entry")?;
		if self.capture.profile_json.as_bytes()
			!= canonical(&serde_json::to_value(&self.prepared.profile)?)?
			|| self.capture.entry_json.as_bytes() != canonical(&serde_json::to_value(&entry)?)?
			|| self.capture.subject_sha256 != self.prepared.profile.selection.subject.sha256
			|| self.lease_subject != lease_binding(&subject, &self.authority)?
		{
			bail!("native Read owner differs from its complete frozen subject, entry or profile");
		}
		self.prepared.validate_frozen(
			&subject,
			&entry,
			&self.tool,
			&self.transport_arguments,
			contract,
		)?;
		validate_ledger_binding(
			&self.ledger,
			&self.prepared.profile,
			&subject,
			&self.lease_subject,
		)?;
		if let Some(terminal) = &self.terminal {
			terminal.configuration_for(ReleaseVersion::NativeReadV2)?;
		}
		if self.manager_scope
			!= self
				.terminal
				.as_ref()
				.and_then(|terminal| terminal.selection.profile.manager_scope())
		{
			bail!("native Read manager scope differs from its frozen terminal selection");
		}
		if let Some(protocol) = &self.execution_protocol {
			protocol.validate()?;
			if self.manager_scope.is_some() {
				bail!("NativeRead connected execution has no manager-scope qualification");
			}
		}
		Ok(())
	}

	pub(crate) fn observe_retained(
		&self,
		tool: &str,
		arguments: &Value,
		config: &RuntimeConfig,
	) -> Result<ContractView> {
		let contract = self.validate_retained()?;
		let profile = config
			.hia_native_read
			.as_ref()
			.context("native Read observation profile absent")?;
		if self.tool != tool
			|| canonical(&self.transport_arguments)? != canonical(arguments)?
			|| self.authority != Authority::capture_for(config, &profile.host, &profile.state_root)?
		{
			bail!("original native Read body, host or state namespace changed; retain its owner");
		}
		Ok(contract)
	}
}

impl OriginalReleaseOwner for NativeReadOwner {
	fn version(&self) -> ReleaseVersion {
		ReleaseVersion::NativeReadV2
	}
	fn validate_current(&self) -> Result<()> {
		self.validate()
	}
	fn validate_original(&self) -> Result<ContractView> {
		self.validate_retained()
	}
	fn owner_key(&self) -> &str {
		&self.owner_key
	}
	fn job_id(&self) -> &str {
		&self.job_id
	}
	fn authority(&self) -> &Authority {
		&self.authority
	}
	fn lease_subject(&self) -> &ReleaseLeaseSubject {
		&self.lease_subject
	}
	fn ledger(&self) -> &LedgerCapture {
		&self.ledger
	}
	fn params(&self) -> &super::jobs::ProcessStartParams {
		&self.prepared.params
	}
	fn ledger_configuration(&self) -> Result<HelperConfig> {
		self.ledger
			.configuration_native_read_for_selection(&self.prepared.profile.selection)
	}
	fn evidence_domain(&self) -> Result<Option<Digest>> {
		Ok(self
			.capture
			.declaration(&self.prepared.profile.selection)?
			.map(|domain| domain.digest()))
	}
	fn helper_request_schema(&self) -> &'static str {
		match self.prepared.profile.selection.profile {
			NativeReadProfileKind::WordOperatorSnapshotV2 => {
				super::hia_release_ledger::NATIVE_READ_REQUEST_SCHEMA
			}
			NativeReadProfileKind::WordDeclaredOperatorSnapshotV2 => {
				super::hia_release_ledger::DECLARED_READ_REQUEST_SCHEMA
			}
		}
	}
	fn helper_result_schema(&self) -> &'static str {
		match self.prepared.profile.selection.profile {
			NativeReadProfileKind::WordOperatorSnapshotV2 => {
				super::hia_release_ledger::NATIVE_READ_RESULT_SCHEMA
			}
			NativeReadProfileKind::WordDeclaredOperatorSnapshotV2 => {
				super::hia_release_ledger::DECLARED_READ_RESULT_SCHEMA
			}
		}
	}
	fn helper_timeout_seconds(&self) -> u64 {
		self.prepared.profile.limits.wall_seconds.min(15)
	}
	fn terminal(&self) -> Option<&TerminalCapture> {
		self.terminal.as_ref()
	}
	fn manager_scope(&self) -> Option<ManagerScope> {
		self.manager_scope
	}
	fn native_read_execution_protocol(
		&self,
	) -> Option<&super::hia_native_read_sources::connected::Selection> {
		self.execution_protocol.as_ref()
	}
	fn observe_current_authority(&self, config: &RuntimeConfig) -> Result<()> {
		self.observe_retained(&self.tool, &self.transport_arguments, config)?;
		Ok(())
	}
	fn validate_observation_policy(&self, config: &RuntimeConfig, terminal: bool) -> Result<()> {
		validate_ledger_policy(config, &self.prepared.profile, &self.ledger)?;
		if terminal {
			self.terminal
				.as_ref()
				.context("original terminal selection is absent")?
				.validate_native_read_admission_policy(
					config,
					&self.prepared.profile,
					&self.ledger,
				)?;
		}
		Ok(())
	}
}

fn overlaps(left: &str, right: &str) -> bool {
	Path::new(left).starts_with(right) || Path::new(right).starts_with(left)
}

fn readable(host: &HostConfig, path: &str, state: &str) -> Result<()> {
	if !crate::mcp::rea_provider::absolute_normal_path(path)
		|| path == "/"
		|| !host
			.allowed_read_path_prefixes
			.iter()
			.any(|root| Path::new(path).starts_with(root))
		|| host
			.protected_path_prefixes
			.iter()
			.any(|root| overlaps(path, root))
		|| overlaps(path, state)
	{
		bail!("native Read immutable input is outside its operator read policy");
	}
	Ok(())
}

fn writable_root(host: &HostConfig, root: &str) -> Result<()> {
	if !crate::mcp::rea_provider::absolute_normal_path(root)
		|| root == "/"
		|| !host
			.allowed_write_path_prefixes
			.iter()
			.any(|allowed| Path::new(root).starts_with(allowed))
		|| host
			.protected_path_prefixes
			.iter()
			.any(|protected| overlaps(root, protected))
	{
		bail!("native Read mutable root is outside its operator write policy");
	}
	Ok(())
}

/// Startup validation never reads a new subject or authorizes a new effect.
pub(crate) fn validate_config(config: &RuntimeConfig) -> Result<()> {
	let Some(profile) = &config.hia_native_read else {
		return Ok(());
	};
	if config.hia_worker.is_some() {
		bail!("select one explicit HIA implementation; legacy and native Read profiles conflict");
	}
	profile.selection.validate()?;
	let host = config.host(&profile.host)?;
	if profile.schema != PROFILE_SCHEMA
		|| !super::config::valid_name(&profile.host)
		|| profile.limits != ReadLimits::original()
		|| !profile.artifact_roots.is_empty()
		|| profile.identity.catalog_sha256 != ContractView::current().sha256()
		|| host.platform != Platform::Linux
		|| host.execution_mode != ExecutionMode::Operator
	{
		bail!("native Read requires its closed current Linux operator profile");
	}
	for pin in [
		&profile.identity.worker_sha256,
		&profile.identity.backend_sha256,
		&profile.identity.catalog_sha256,
		&profile.identity.native_helpers_sha256,
	] {
		if !crate::mcp::rea_provider::is_sha256(pin) || pin.bytes().all(|byte| byte == b'0') {
			bail!("native Read requires all complete original native identity domains");
		}
	}
	writable_root(host, &profile.state_root)?;
	readable(host, &profile.selection.subject.path, &profile.state_root)?;
	readable(host, &profile.selection.ledger.path, &profile.state_root)?;
	if let Some(domain) = &profile.selection.evidence_domain {
		readable(host, &domain.path, &profile.state_root)?;
	}
	Ok(())
}

pub(crate) fn validate_ledger_policy(
	config: &RuntimeConfig,
	profile: &NativeReadProfile,
	ledger: &LedgerCapture,
) -> Result<()> {
	let host = config.host(&profile.host)?;
	let value = ledger.configuration_native_read_for_selection(&profile.selection)?;
	readable(host, &ledger.config_path, &profile.state_root)?;
	for row in [
		&value.subject,
		&value.policy_image,
		&value.policy_source,
		&value.helper,
	]
	.into_iter()
	.chain(value.modules.values())
	.chain(value.evidence_domain.iter())
	{
		readable(host, &row.path, &profile.state_root)?;
	}
	if overlaps(&value.journal_root, &profile.state_root) {
		bail!("native Read journal overlaps its mutable Worker state");
	}
	writable_root(host, &value.journal_root)
}

#[derive(Clone, Debug)]
pub(crate) struct SelectedNativeRead {
	pub subject: NativeReadSubjectV2,
	pub profile: NativeReadProfile,
	pub capture: NativeReadCapture,
	pub ledger: LedgerCapture,
	pub terminal: Option<TerminalCapture>,
	pub execution_protocol: Option<super::hia_native_read_sources::connected::Selection>,
}

pub(crate) async fn select(config: &RuntimeConfig) -> Result<SelectedNativeRead> {
	validate_config(config)?;
	let profile = config
		.hia_native_read
		.as_ref()
		.context("native Read is disabled")?;
	let host = config.host(&profile.host)?;
	if !host.allow_execute || !host.allow_write {
		bail!("new native Read admission requires its configured execution and write permissions");
	}
	#[derive(Deserialize)]
	#[serde(deny_unknown_fields)]
	struct SubjectCapture {
		subject_json: String,
		#[serde(
			default,
			deserialize_with = "crate::mcp::hia_native_read_contract::present_option"
		)]
		domain_json: Option<String>,
	}
	let mut query = serde_json::json!({"path":profile.selection.subject.path,"sha256":profile.selection.subject.sha256});
	if let Some(domain) = &profile.selection.evidence_domain {
		query["evidence_domain"] = serde_json::to_value(domain)?;
	}
	let captured: SubjectCapture = super::ssh::run_isolated_python_json(
		host,
		&super::hia_native_read_sources::capture_subject()?,
		&query,
		Duration::from_secs(15),
	)
	.await?;
	let subject = match (&profile.selection.evidence_domain, &captured.domain_json) {
		(None, None) => {
			NativeReadSubjectV2::parse(&captured.subject_json, &profile.selection.subject.sha256)?
		}
		(Some(locator), Some(raw)) => NativeReadSubjectV2::parse_in_domain(
			&captured.subject_json,
			&profile.selection.subject.sha256,
			raw,
			&locator.sha256,
		)?,
		_ => bail!("native Read subject capture changed its explicit declaration mode"),
	};
	profile.validate(&subject)?;
	readable(host, &subject.installation.root, &profile.state_root)?;
	for row in [
		&subject.capsule,
		&subject.native_identity,
		&subject.evidence.installation.report,
		&subject.evidence.capsule.report,
		&subject.evidence.ordinary_read.report,
	] {
		readable(host, &row.path, &profile.state_root)?;
	}
	#[derive(Deserialize)]
	#[serde(deny_unknown_fields)]
	struct ConfigCapture {
		config_json: String,
	}
	let value: ConfigCapture = super::ssh::run_isolated_python_json(
		host,
		include_str!("hia_release_ledger_transport.py"),
		&serde_json::json!({"operation":"capture_config", "path":profile.selection.ledger.path,
			"sha256":profile.selection.ledger.sha256}),
		Duration::from_secs(15),
	)
	.await?;
	let ledger = LedgerCapture {
		config_path: profile.selection.ledger.path.clone(),
		config_sha256: profile.selection.ledger.sha256.clone(),
		config_json: value.config_json,
	};
	let authority = Authority::capture_for(config, &profile.host, &profile.state_root)?;
	validate_ledger_binding(
		&ledger,
		profile,
		&subject,
		&lease_binding(&subject, &authority)?,
	)?;
	validate_ledger_policy(config, profile, &ledger)?;
	let terminal =
		super::hia_release_terminal_profile::capture_native_read(config, profile, &ledger).await?;
	let entry = subject.entry_contract(profile)?;
	let capture = NativeReadCapture {
		domain_json: captured.domain_json,
		subject_json: captured.subject_json,
		subject_sha256: profile.selection.subject.sha256.clone(),
		profile_json: String::from_utf8(canonical(&serde_json::to_value(profile)?)?)?,
		entry_json: String::from_utf8(canonical(&serde_json::to_value(entry)?)?)?,
	};
	let execution_protocol =
		super::hia_native_read_sources::connected::first_admission(terminal.as_ref())?;
	Ok(SelectedNativeRead {
		subject,
		profile: profile.clone(),
		capture,
		ledger,
		terminal,
		execution_protocol,
	})
}

#[derive(Clone, Debug)]
pub(crate) struct NativeReadAdmission {
	pub lock: Arc<OwnerLock>,
	pub terminal: Option<TerminalCapture>,
	pub execution_protocol: Option<super::hia_native_read_sources::connected::Selection>,
	pub prepared: PreparedNativeRead,
	pub capture: NativeReadCapture,
	pub ledger: LedgerCapture,
	pub authority: Authority,
	pub tool: String,
	pub transport_arguments: Value,
}

impl NativeReadAdmission {
	pub(crate) fn frozen(&self, job_id: &str) -> Result<NativeReadOwner> {
		let subject = self
			.capture
			.subject(&self.prepared.profile.selection, ContractView::current())?;
		let owner = NativeReadOwner {
			schema: OWNER_SCHEMA.into(),
			owner_key: self
				.prepared
				.params
				.idempotency_key
				.clone()
				.context("native Read owner key absent")?,
			job_id: job_id.into(),
			authority: self.authority.clone(),
			tool: self.tool.clone(),
			transport_arguments: self.transport_arguments.clone(),
			prepared: self.prepared.clone(),
			capture: self.capture.clone(),
			ledger: self.ledger.clone(),
			terminal: self.terminal.clone(),
			execution_protocol: self.execution_protocol.clone(),
			manager_scope: self
				.terminal
				.as_ref()
				.and_then(|terminal| terminal.selection.profile.manager_scope()),
			lease_subject: lease_binding(&subject, &self.authority)?,
		};
		owner.validate()?;
		Ok(owner)
	}

	pub(crate) fn persist_first_owner(&self, job_id: &str) -> Result<()> {
		self.lock.publish(&self.frozen(job_id)?)
	}

	pub(crate) fn bind_and_persist_native_lease(
		&self,
		job_id: &str,
		handle: &tokio::runtime::Handle,
		host: &HostConfig,
	) -> Result<()> {
		let owner = self.frozen(job_id)?;
		self.lock.retained_original_sha256(&owner)?;
		if host.ssh_target != owner.authority.ssh_target
			|| host.remote_state_dir != owner.authority.remote_state_dir
			|| host.execution_mode != owner.authority.execution_mode
		{
			bail!("fixed native Read ledger cannot change the original transport authority");
		}
		let receipt = handle.block_on(super::hia_release_ledger::bind_first_owner(&owner, host))?;
		self.lock.publish_bound_lease(&owner, &receipt)
	}
}

#[cfg(test)]
#[path = "hia_native_read_release_tests.rs"]
pub(crate) mod tests;

#[cfg(test)]
#[path = "hia_native_read_declared_owner_tests.rs"]
mod declared_tests;
