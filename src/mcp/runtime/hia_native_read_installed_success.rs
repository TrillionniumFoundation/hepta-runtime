// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Explicit installed authority for the original NativeRead success algorithms.
//!
//! Only this new terminal selection uses the projection. The existing sudo
//! success and Legacy installed closures retain their complete original bytes.
use crate::mcp::hia_contract::sha256;
use anyhow::{bail, Context, Result};
use serde::Deserialize;

pub(crate) const PROFILE: &str =
	"same-boot-native-read-system-manager-installed-gateway-success-development-v1";
pub(crate) const MANAGER_SCOPE: &str = "system-manager-installed-gateway-success-v1";
pub(crate) const INSTALLATION_PROFILE: &str =
	"same-boot-system-manager-installed-gateway-development-v1";
const DECLARATION: &str = include_str!("hia_native_read_installed_success.projection.json");
const SCHEMA: &str = "hepta.hia.native-read-installed-success-source-projection.v1";
const MAX_SOURCE_BYTES: usize = 1 << 20;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Patch {
	before: String,
	after: String,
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
	sources: Sources,
}

fn declaration(raw: &str) -> Result<Declaration> {
	if raw.len() > 65536 {
		bail!("installed success source declaration exceeds its closed bound");
	}
	let declared: Declaration =
		serde_json::from_str(raw).context("invalid closed installed success source declaration")?;
	if declared.schema != SCHEMA
		|| declared.profile != PROFILE
		|| declared.manager_scope != MANAGER_SCOPE
		|| declared.installation_profile != INSTALLATION_PROFILE
	{
		bail!("installed success source selection differs");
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
		|| selected.patches.len() > 16
	{
		bail!("installed success requires complete original source bytes");
	}
	let mut output = original.to_owned();
	for patch in &selected.patches {
		if patch.before.is_empty()
			|| patch.after.is_empty()
			|| patch.before.len() > MAX_SOURCE_BYTES
			|| patch.after.len() > MAX_SOURCE_BYTES
			|| output.matches(patch.before.as_str()).count() != 1
			|| output.contains(patch.after.as_str())
		{
			bail!("installed success source projection boundary differs");
		}
		output = output.replacen(patch.before.as_str(), patch.after.as_str(), 1);
		if output.len() > MAX_SOURCE_BYTES {
			bail!("installed success projected source exceeds its bound");
		}
	}
	if output.len() != selected.output_bytes || sha256(output.as_bytes()) != selected.output_sha256
	{
		bail!("installed success complete projected source identity differs");
	}
	let mut inverse = output.clone();
	for patch in selected.patches.iter().rev() {
		if inverse.matches(patch.after.as_str()).count() != 1 {
			bail!("installed success inverse projection boundary differs");
		}
		inverse = inverse.replacen(patch.after.as_str(), patch.before.as_str(), 1);
	}
	if inverse != original {
		bail!("installed success projection does not preserve the original algorithm");
	}
	Ok(output)
}

pub(crate) fn manager_source() -> Result<String> {
	let selected = declaration(DECLARATION)?;
	project(
		include_str!("hia_native_read_success_manager.py"),
		&selected.sources.manager,
	)
}

pub(crate) fn source_bundle() -> Result<serde_json::Value> {
	let selected = declaration(DECLARATION)?;
	let mut original = super::hia_native_read_success_contract::source_bundle();
	// The four unchanged protocol/capture/terminal/directory members and the
	// original exact seven-key namespace remain owned by the same source code.
	for (name, projection) in [
		("manager", &selected.sources.manager),
		("native", &selected.sources.native),
		("custody", &selected.sources.custody),
	] {
		let raw = original[name]
			.as_str()
			.context("original success source member is absent")?;
		original[name] = serde_json::Value::String(project(raw, projection)?);
	}
	Ok(original)
}

#[cfg(test)]
#[path = "hia_native_read_installed_success_tests.rs"]
mod tests;
