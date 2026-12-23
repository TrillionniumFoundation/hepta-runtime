// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Shared original-owner bindings for explicit v1 and native Read v2 records.
//! Version selection comes from a closed retained owner, never a public tool field.

use anyhow::{Context, Result};
use serde::{de::DeserializeOwned, Serialize};

use super::hia_release_ledger::{HelperConfig, LedgerCapture};
use super::hia_release_owner::{Authority, FrozenOwner, ReleaseLeaseSubject};
use super::hia_release_terminal_profile::{Capture, ManagerScope};
use super::jobs::ProcessStartParams;
use crate::mcp::hia_contract::ContractView;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReleaseVersion {
	LegacyV1,
	NativeReadV2,
}

pub(crate) trait OriginalReleaseOwner:
	Serialize + DeserializeOwned + Send + Sync + 'static
{
	fn version(&self) -> ReleaseVersion;
	fn validate_current(&self) -> Result<()>;
	fn validate_original(&self) -> Result<ContractView>;
	fn owner_key(&self) -> &str;
	fn job_id(&self) -> &str;
	fn authority(&self) -> &Authority;
	fn lease_subject(&self) -> &ReleaseLeaseSubject;
	fn ledger(&self) -> &LedgerCapture;
	fn params(&self) -> &ProcessStartParams;
	fn helper_timeout_seconds(&self) -> u64;
	fn terminal(&self) -> Option<&Capture>;
	fn manager_scope(&self) -> Option<ManagerScope>;
	fn observe_current_authority(&self, config: &super::config::RuntimeConfig) -> Result<()>;
	fn validate_observation_policy(
		&self,
		config: &super::config::RuntimeConfig,
		terminal: bool,
	) -> Result<()>;

	fn evidence_domain(&self) -> Result<Option<crate::mcp::hia_native_read_contract::Digest>> {
		Ok(None)
	}

	fn ledger_configuration(&self) -> Result<HelperConfig> {
		match self.version() {
			ReleaseVersion::LegacyV1 => self.ledger().configuration(),
			ReleaseVersion::NativeReadV2 => self.ledger().configuration_native_read(),
		}
	}

	fn helper_request_schema(&self) -> &'static str {
		match self.version() {
			ReleaseVersion::LegacyV1 => super::hia_release_ledger::REQUEST_SCHEMA,
			ReleaseVersion::NativeReadV2 => super::hia_release_ledger::NATIVE_READ_REQUEST_SCHEMA,
		}
	}

	fn helper_result_schema(&self) -> &'static str {
		match self.version() {
			ReleaseVersion::LegacyV1 => super::hia_release_ledger::RESULT_SCHEMA,
			ReleaseVersion::NativeReadV2 => super::hia_release_ledger::NATIVE_READ_RESULT_SCHEMA,
		}
	}
}

impl OriginalReleaseOwner for FrozenOwner {
	fn version(&self) -> ReleaseVersion {
		ReleaseVersion::LegacyV1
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
	fn params(&self) -> &ProcessStartParams {
		&self.prepared.params
	}
	fn helper_timeout_seconds(&self) -> u64 {
		self.prepared.profile.timeout_seconds.min(15)
	}
	fn terminal(&self) -> Option<&Capture> {
		self.terminal.as_ref()
	}
	fn manager_scope(&self) -> Option<ManagerScope> {
		self.manager_scope
	}
	fn observe_current_authority(&self, config: &super::config::RuntimeConfig) -> Result<()> {
		self.observe(&self.tool, &self.transport_arguments, config)
	}
	fn validate_observation_policy(
		&self,
		config: &super::config::RuntimeConfig,
		terminal: bool,
	) -> Result<()> {
		let mut original = config.clone();
		original.hia_worker = Some(self.prepared.profile.clone());
		original.hia_native_read = None;
		self.ledger.validate_admission_policy(&original)?;
		if terminal {
			self.terminal
				.as_ref()
				.context("original terminal selection is absent")?
				.validate_admission_policy(&original, &self.prepared.profile, &self.ledger)?;
		}
		Ok(())
	}
}
