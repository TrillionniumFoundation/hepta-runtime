// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Explicit private entry formats share one physical job publication path.

use super::config::{HostConfig, RuntimeConfig};
use super::hia_native_read_release::NativeReadAdmission;
use super::hia_release_binding::{OriginalReleaseOwner, ReleaseVersion};
use super::hia_release_owner::{Admission, Authority, OwnerLock};
use super::hia_release_terminal_profile::{Capture, ManagerScope};
use super::jobs::ProcessStartParams;
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::sync::Arc;

#[path = "hia_worker_connected_sources.rs"]
pub(crate) mod connected;
#[path = "hia_worker_verity_sources.rs"]
pub(crate) mod verity;

#[derive(Debug)]
pub(crate) enum SelectedAdmission {
	Legacy(Arc<Admission>),
	NativeRead(Arc<NativeReadAdmission>),
}

fn add_terminal<O: OriginalReleaseOwner>(
	owner: &O,
	lock: &OwnerLock,
	request: &mut Value,
	job_dir: &str,
	unit: &str,
) -> Result<()> {
	if let Some(terminal) = owner.terminal() {
		let bindings = super::hia_release_terminal::bindings(
			owner,
			lock.retained_original_sha256(owner)?,
			job_dir.into(),
			unit.into(),
		)?;
		request["hia_worker_terminal"] =
			super::hia_release_terminal_profile::envelope(owner, &bindings)?;
		request["hia_worker_terminal_sources"] =
			super::hia_release_terminal_profile::source_bundle_for_version(
				terminal,
				owner.version(),
			)?;
	}
	Ok(())
}

/// Encode the complete compiled entry and supervisor as one bounded argument.
/// This changes only transport; frozen owners retain their execution protocol.
fn launch_source_transport(
	version: ReleaseVersion,
	legacy_connected: bool,
	complete: String,
) -> Result<String> {
	match (version, legacy_connected) {
		(ReleaseVersion::LegacyV1, false) => Ok(complete),
		(ReleaseVersion::LegacyV1, true) => connected::launch_transport(&complete),
		(ReleaseVersion::NativeReadV2, false) => {
			super::hia_native_read_sources::launch_transport(&complete)
		}
		(ReleaseVersion::NativeReadV2, true) => {
			bail!("native Read cannot select the Legacy connected execution protocol")
		}
	}
}

impl SelectedAdmission {
	pub(crate) fn verity_execution_protocol(&self) -> Option<&verity::Selection> {
		match self {
			Self::Legacy(owner) => owner.verity_protocol.as_ref(),
			Self::NativeRead(_) => None,
		}
	}

	pub(crate) fn execution_protocol(&self) -> Option<&connected::Selection> {
		match self {
			Self::Legacy(owner) => owner.execution_protocol.as_ref(),
			Self::NativeRead(_) => None,
		}
	}

	pub(crate) fn native_execution_protocol(
		&self,
	) -> Option<&super::hia_native_read_sources::connected::Selection> {
		match self {
			Self::Legacy(_) => None,
			Self::NativeRead(owner) => owner.execution_protocol.as_ref(),
		}
	}

	pub(crate) fn version(&self) -> ReleaseVersion {
		match self {
			Self::Legacy(_) => ReleaseVersion::LegacyV1,
			Self::NativeRead(_) => ReleaseVersion::NativeReadV2,
		}
	}
	pub(crate) fn params(&self) -> &ProcessStartParams {
		match self {
			Self::Legacy(owner) => &owner.prepared.params,
			Self::NativeRead(owner) => &owner.prepared.params,
		}
	}
	pub(crate) fn terminal(&self) -> Option<&Capture> {
		match self {
			Self::Legacy(owner) => owner.terminal.as_ref(),
			Self::NativeRead(owner) => owner.terminal.as_ref(),
		}
	}
	pub(crate) fn manager_scope(&self) -> Option<ManagerScope> {
		self.terminal()
			.and_then(|terminal| terminal.selection.profile.manager_scope())
	}
	pub(crate) fn validate_authority(&self, config: &RuntimeConfig) -> Result<()> {
		let (actual, expected) = match self {
			Self::Legacy(owner) => (&owner.authority, Authority::capture(config)?),
			Self::NativeRead(owner) => {
				let profile = config
					.hia_native_read
					.as_ref()
					.context("native Read selection absent")?;
				(
					&owner.authority,
					Authority::capture_for(config, &profile.host, &profile.state_root)?,
				)
			}
		};
		if actual != &expected {
			bail!("selected entry differs from its original configured authority");
		}
		Ok(())
	}
	pub(crate) fn persist_first_owner(&self, job_id: &str) -> Result<()> {
		match self {
			Self::Legacy(owner) => owner.persist_first_owner(job_id),
			Self::NativeRead(owner) => owner.persist_first_owner(job_id),
		}
	}
	pub(crate) fn bind_and_persist_native_lease(
		&self,
		job_id: &str,
		handle: &tokio::runtime::Handle,
		host: &HostConfig,
	) -> Result<()> {
		match self {
			Self::Legacy(owner) => owner.bind_and_persist_native_lease(job_id, handle, host),
			Self::NativeRead(owner) => owner.bind_and_persist_native_lease(job_id, handle, host),
		}
	}
	pub(crate) fn bind_launch(
		&self,
		request: &mut Value,
		job_id: &str,
		job_dir: &str,
		unit: &str,
	) -> Result<()> {
		request["hia_worker_cgroup_protocol"] = json!(1);
		match self {
			Self::Legacy(admission) => {
				request["hia_worker_release"] = serde_json::to_value(&admission.capture)?;
				let owner = admission.frozen(job_id)?;
				if let Some(protocol) = &owner.execution_protocol {
					protocol.validate()?;
					request["hia_worker_exec_protocol"] = serde_json::to_value(protocol)?;
				}
				if let Some(protocol) = &owner.verity_protocol {
					protocol.validate_terminal(owner.terminal.as_ref())?;
					request["hia_worker_verity_protocol"] = serde_json::to_value(protocol)?;
				}
				add_terminal(&owner, &admission.lock, request, job_dir, unit)
			}
			Self::NativeRead(admission) => {
				request["hia_worker_release"] = serde_json::to_value(&admission.capture)?;
				let owner = admission.frozen(job_id)?;
				if let Some(protocol) = &owner.execution_protocol {
					protocol.validate()?;
					request["hia_native_read_exec_protocol"] = serde_json::to_value(protocol)?;
				}
				add_terminal(&owner, &admission.lock, request, job_dir, unit)
			}
		}
	}
	pub(crate) fn launch_code(&self, original_start: &str) -> Result<String> {
		let connected_selection = match self {
			Self::Legacy(owner) => owner.execution_protocol.as_ref(),
			Self::NativeRead(_) => None,
		};
		if let Some(protocol) = connected_selection {
			protocol.validate()?;
		}
		let verity_selection = self.verity_execution_protocol();
		if let Some(protocol) = verity_selection {
			protocol.validate_terminal(self.terminal())?;
			if connected_selection.is_some() || self.manager_scope().is_some() {
				bail!("immutable-image execution conflicts with the original route");
			}
		}
		let native_selection = self.native_execution_protocol();
		if let Some(protocol) = native_selection {
			protocol.validate()?;
			if self.manager_scope().is_some() {
				bail!("NativeRead connected execution has no manager-scope qualification");
			}
		}
		let (entry, start) = match self.version() {
			ReleaseVersion::LegacyV1 if verity_selection.is_some() => {
				verity::launch_sources(original_start)?
			}
			ReleaseVersion::LegacyV1 if connected_selection.is_some() => {
				connected::launch_sources(original_start)?
			}
			ReleaseVersion::LegacyV1 => (
				include_str!("hia_worker_entry.py").to_owned(),
				original_start.to_owned(),
			),
			ReleaseVersion::NativeReadV2 if native_selection.is_some() => {
				super::hia_native_read_sources::connected::launch_sources(original_start)?
			}
			ReleaseVersion::NativeReadV2 => (
				super::hia_native_read_sources::entry_bundle()?,
				super::hia_native_read_sources::start_code(original_start)?,
			),
		};
		let start = if let Some(scope) = self.manager_scope() {
			super::hia_release_terminal_profile::manager_launch_code_for(&start, scope)?
		} else {
			start
		};
		let complete = if native_selection.is_some() {
			super::hia_native_read_sources::connected::complete_launch_source(
				&entry,
				include_str!("hia_worker_terminal.py"),
				&start,
			)?
		} else {
			format!(
				"HIA_WORKER_ENTRY_SOURCE = {}\nHIA_WORKER_TERMINAL_SOURCE = {}\n{}",
				serde_json::to_string(&entry)?,
				serde_json::to_string(include_str!("hia_worker_terminal.py"))?,
				start
			)
		};
		launch_source_transport(
			self.version(),
			connected_selection.is_some() || verity_selection.is_some(),
			complete,
		)
	}
}
