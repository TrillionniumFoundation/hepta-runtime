// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! One installed Legacy terminal selection for the original child's four outcomes.
//!
//! The HIA policy classifies observed terminal bytes. The frozen owner selects
//! this complete source closure before launch and keeps it for later observation.
use crate::mcp::hia_contract::sha256;
use anyhow::{bail, Context, Result};
use serde::Deserialize;

pub(crate) const PROFILE: &str =
	"same-boot-legacy-worker-system-manager-installed-gateway-terminal-development-v1";
pub(crate) const MANAGER_SCOPE: &str = "system-manager-installed-gateway-legacy-terminal-v1";
pub(crate) const INSTALLATION_PROFILE: &str =
	"same-boot-system-manager-installed-gateway-development-v1";
pub(crate) const MANIFEST_SCHEMA: &str = "hepta.hia.worker-terminal-outcome-native-manifest.v1";
pub(crate) const REQUEST_SCHEMA: &str = "hepta.hia.worker-terminal-outcome-custody-request.v1";
pub(crate) const PROOF_SCHEMA: &str = "hepta.hia.worker-terminal-outcome-custody-proof.v1";
pub(crate) const RESULT_SCHEMA: &str = "hepta.hia.worker-terminal-outcome-custody-result.v1";
pub(crate) const POLICY_SOURCE_SHA256: &str =
	include_str!("hia_worker_installed_terminal_policy.source.sha256");
pub(crate) const POLICY_IMAGE_SHA256: &str =
	include_str!("hia_worker_installed_terminal_policy.image.sha256");
pub(crate) const START_SHA256: &str =
	"3873f73de457fef78ad467a429952455fde16f229cd950105a23320499042173";
const DECLARATION: &str = include_str!("hia_worker_installed_terminal.projection.json");
const SCHEMA: &str = "hepta.hia.legacy-installed-terminal-source-projection.v1";
const MAX_SOURCE_BYTES: usize = 1 << 20;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Patch {
	before: String,
	after: String,
	count: usize,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Projection {
	source_bytes: usize,
	source_sha256: String,
	output_bytes: usize,
	output_sha256: String,
	patches: Vec<Patch>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Sources {
	protocol: Projection,
	manager: Projection,
	native: Projection,
	custody: Projection,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Declaration {
	schema: String,
	profile: String,
	manager_scope: String,
	installation_profile: String,
	policy_source_sha256: String,
	policy_image_sha256: String,
	start: Projection,
	sources: Sources,
}

fn declaration(raw: &str) -> Result<Declaration> {
	if raw.len() > 65536 {
		bail!("installed terminal source declaration exceeds its closed bound");
	}
	let declared: Declaration = serde_json::from_str(raw)
		.context("invalid closed installed terminal source declaration")?;
	if declared.schema != SCHEMA
		|| declared.profile != PROFILE
		|| declared.manager_scope != MANAGER_SCOPE
		|| declared.installation_profile != INSTALLATION_PROFILE
		|| declared.policy_source_sha256 != POLICY_SOURCE_SHA256
		|| declared.policy_image_sha256 != POLICY_IMAGE_SHA256
		|| declared.start.output_sha256 != START_SHA256
	{
		bail!("installed terminal source selection differs");
	}
	Ok(declared)
}

fn project(original: &str, selected: &Projection) -> Result<String> {
	if original.is_empty()
		|| original.len() > MAX_SOURCE_BYTES
		|| original.len() != selected.source_bytes
		|| sha256(original.as_bytes()) != selected.source_sha256
		|| selected.output_bytes == 0
		|| selected.output_bytes > MAX_SOURCE_BYTES
		|| selected.patches.is_empty()
		|| selected.patches.len() > 32
	{
		bail!("installed terminal requires complete original source bytes");
	}
	let mut output = original.to_owned();
	for patch in &selected.patches {
		if patch.before.is_empty()
			|| patch.after.is_empty()
			|| !(1..=4).contains(&patch.count)
			|| patch.before.len() > MAX_SOURCE_BYTES
			|| patch.after.len() > MAX_SOURCE_BYTES
			|| output.matches(patch.before.as_str()).count() != patch.count
			|| output.contains(patch.after.as_str())
		{
			bail!("installed terminal source projection boundary differs");
		}
		output = output.replace(patch.before.as_str(), patch.after.as_str());
		if output.len() > MAX_SOURCE_BYTES {
			bail!("installed terminal projected source exceeds its bound");
		}
	}
	if output.len() != selected.output_bytes || sha256(output.as_bytes()) != selected.output_sha256
	{
		bail!("installed terminal complete projected source identity differs");
	}
	let mut inverse = output.clone();
	for patch in selected.patches.iter().rev() {
		if inverse.matches(patch.after.as_str()).count() != patch.count {
			bail!("installed terminal inverse projection boundary differs");
		}
		inverse = inverse.replace(patch.after.as_str(), patch.before.as_str());
	}
	if inverse != original {
		bail!("installed terminal original source inverse differs");
	}
	Ok(output)
}

pub(crate) fn manager_source() -> Result<String> {
	let selected = declaration(DECLARATION)?;
	project(
		include_str!("hia_worker_system_manager.py"),
		&selected.sources.manager,
	)
}

/// Retain every eligible observed outcome under the one original supervisor.
pub(crate) fn start_code(original: &str) -> Result<String> {
	let selected = declaration(DECLARATION)?;
	project(original, &selected.start)
}

fn original_bundle() -> serde_json::Value {
	serde_json::json!({
		"protocol": include_str!("../../../hia/authoring/worker_terminal_failure_v1/protocol.py"),
		"native": include_str!("hia_worker_terminal_native.py"),
		"capture": include_str!("hia_release_ledger_transport.py"),
		"terminal": include_str!("hia_release_terminal.py"),
		"directory": super::jobs::PRIVATE_DIRECTORY_CODE,
		"custody": format!("{}\n{}", include_str!("hia_worker_terminal_custody.py"),
			include_str!("hia_worker_system_manager_custody.py")),
		"manager": include_str!("hia_worker_system_manager.py"),
	})
}

pub(crate) fn source_bundle() -> Result<serde_json::Value> {
	let selected = declaration(DECLARATION)?;
	let mut original = original_bundle();
	for (name, projection) in [
		("protocol", &selected.sources.protocol),
		("manager", &selected.sources.manager),
		("native", &selected.sources.native),
		("custody", &selected.sources.custody),
	] {
		let raw = original[name]
			.as_str()
			.context("original terminal source member is absent")?;
		original[name] = serde_json::Value::String(project(raw, projection)?);
	}
	Ok(original)
}

#[cfg(test)]
#[path = "hia_worker_installed_terminal_tests.rs"]
mod tests;
