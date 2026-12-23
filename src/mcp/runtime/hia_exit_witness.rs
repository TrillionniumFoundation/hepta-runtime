// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Administrator-selected HIA exit-witness author for the original supervisor.
//!
//! The selection is part of the frozen Worker profile. It owns only witness
//! bytes; the existing supervisor retains exit barriers and durable publication.
use super::config::{ExecutionMode, Platform, RuntimeConfig};
use crate::mcp::hia_provider::HiaWorkerProfile;
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;

pub(crate) const SOURCE: &str = include_str!("hia_exit_witness.py");

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum Profile {
	#[serde(rename = "worker-prepare-exit-witness-v1")]
	WorkerPrepareV1,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Selection {
	pub profile: Profile,
	pub executable: String,
	pub sha256: String,
}

impl Selection {
	pub(crate) fn validate(&self) -> Result<()> {
		if !crate::mcp::rea_provider::absolute_normal_path(&self.executable)
			|| self.executable == "/"
			|| self.executable.len() > 4096
			|| !crate::mcp::rea_provider::is_sha256(&self.sha256)
			|| self.sha256.bytes().all(|byte| byte == b'0')
		{
			bail!("native exit witness requires an absolute image and a complete nonzero pin");
		}
		Ok(())
	}

	pub(crate) fn outside_journal(&self, journal_root: &str) -> Result<()> {
		self.validate()?;
		if Path::new(&self.executable).starts_with(journal_root) {
			bail!("native exit witness image overlaps the mutable original release journal");
		}
		Ok(())
	}
}

pub(crate) fn validate_profile(config: &RuntimeConfig, worker: &HiaWorkerProfile) -> Result<()> {
	let Some(selection) = &worker.exit_witness_encoder else {
		return Ok(());
	};
	selection.validate()?;
	let host = config.host(&worker.host)?;
	if host.platform != Platform::Linux
		|| host.execution_mode != ExecutionMode::Operator
		|| worker.worker_release_manifest.is_none()
		|| worker.worker_release_sha256.is_none()
		|| worker.worker_release_ledger_config.is_none()
		|| worker.worker_release_ledger_sha256.is_none()
	{
		bail!("native exit witness requires an original Linux operator Worker release and ledger");
	}
	let path = Path::new(&selection.executable);
	if !host
		.allowed_read_path_prefixes
		.iter()
		.any(|root| path.starts_with(root))
		|| host
			.protected_path_prefixes
			.iter()
			.any(|root| path.starts_with(root))
		|| path.starts_with(&worker.state_root)
	{
		bail!("native exit witness image is outside the immutable operator read policy");
	}
	Ok(())
}

#[cfg(test)]
#[path = "hia_exit_witness_tests.rs"]
mod tests;
