// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Explicit ordinary Mac scalar selection and correlated finite results.
//!
//! The operator chooses the mode, compiler and SDK. A catalog is source
//! availability, not an installed-image observation or a Linux sandbox claim.

use super::{canonical, inside, sha256, ContractView, HiaWorkerProfile};
use crate::mcp::hia_contract;
use crate::mcp::runtime::config::{ExecutionMode, Platform, RuntimeConfig};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::Path;

pub(super) const MODE: &str = "macos-arm64-scalar-executable";
const MAX_GENERATION: u64 = i64::MAX as u64;

/// Closed operator-only execution selection; omitted fields retain old bytes.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum OrdinaryExecutionMode {
	#[serde(rename = "macos-arm64-scalar-executable")]
	MacosArm64ScalarExecutable,
	#[serde(rename = "linux-owned-native-v1")]
	LinuxOwnedNativeV1,
}

impl OrdinaryExecutionMode {
	pub(crate) fn as_str(self) -> &'static str {
		match self {
			Self::MacosArm64ScalarExecutable => MODE,
			Self::LinuxOwnedNativeV1 => super::linux_owned::MODE,
		}
	}
}

pub(super) fn contract(profile: &HiaWorkerProfile) -> Result<ContractView> {
	match (
		profile.execution_mode,
		profile.macos_clang.as_deref(),
		profile.macos_sdk.as_deref(),
	) {
		(None, None, None) => Ok(ContractView::current()),
		(Some(OrdinaryExecutionMode::MacosArm64ScalarExecutable), Some(clang), Some(sdk))
			if !clang.is_empty() && !sdk.is_empty() =>
		{
			if hia_contract::C703_CONTRACT_SELECTED {
				bail!("the c703-native-v1 build does not admit an ordinary Mac execution mode");
			}
			// A fixed allowlist also refuses future optional producer fields until
			// this mode explicitly reviews their compatibility.
			let value = serde_json::to_value(profile)?;
			for field in value
				.as_object()
				.context("HIA profile is not an object")?
				.keys()
			{
				if !matches!(
					field.as_str(),
					"host"
						| "python_executable"
						| "working_directory"
						| "state_root" | "artifact_roots"
						| "worker_sha256" | "backend_sha256"
						| "catalog_sha256" | "timeout_seconds"
						| "memory_max_bytes"
						| "execution_mode" | "macos_clang"
						| "macos_sdk"
				) {
					bail!("ordinary Mac execution is exclusive with other Worker selections");
				}
			}
			Ok(ContractView::macos_scalar())
		}
		_ => bail!("ordinary Mac execution requires mode, compiler and SDK together"),
	}
}

pub(super) fn validate_host(config: &RuntimeConfig, profile: &HiaWorkerProfile) -> Result<()> {
	if !contract(profile)?.is_macos_scalar() {
		return Ok(());
	}
	let host = config.host(&profile.host)?;
	if host.platform != Platform::Macos
		|| host.execution_mode != ExecutionMode::Operator
		|| !host.allow_execute
		|| !host.allow_write
		|| !host.allow_detached_fallback
		|| !host.allow_job_network
		|| config.hia_native_read.is_some()
		|| config.hia_legacy_observation.is_some()
		|| config.hia_worker_terminal.is_some()
	{
		bail!("ordinary Mac execution requires its explicit writable Mac operator host without other HIA owners");
	}
	for path in [&profile.macos_clang, &profile.macos_sdk] {
		let path = path
			.as_deref()
			.context("ordinary Mac tool path is missing")?;
		if !super::super::rea_provider::absolute_normal_path(path)
			|| !inside(path, &host.allowed_read_path_prefixes)
			|| inside(path, &host.protected_path_prefixes)
			|| Path::new(path).starts_with(&profile.state_root)
		{
			bail!(
				"ordinary Mac compiler and SDK require fixed permitted paths outside mutable state"
			);
		}
	}
	Ok(())
}

fn execution_profile() -> Result<Value> {
	let value = hia_contract::macos_scalar_declaration();
	if value["execution_mode"] != MODE
		|| value["host"] != json!({"system":"Darwin","machine":"arm64"})
		|| value["registry_grants_execution"] != false
		|| !value["limits"]["address_space_bytes"].is_null()
		|| value["limits"]["max_generation"].as_u64() != Some(MAX_GENERATION)
	{
		bail!("embedded ordinary Mac declaration differs from the finite adapter");
	}
	Ok(json!({"id":MODE, "sha256":sha256(&canonical(value)?)}))
}

fn decimal(value: &Value, maximum: u64, label: &str) -> Result<u64> {
	let text = value
		.as_str()
		.context("ordinary scalar decimal must be text")?;
	let number = text
		.parse::<u64>()
		.with_context(|| format!("invalid {label} decimal"))?;
	if text != number.to_string() || number > maximum {
		bail!("ordinary scalar {label} exceeds its canonical range");
	}
	Ok(number)
}

fn current(value: &Value) -> Result<(u64, u64)> {
	Ok((
		decimal(&value["generation"], MAX_GENERATION, "generation")?,
		decimal(&value["epoch"], MAX_GENERATION, "epoch")?,
	))
}

pub(super) fn validate_input(
	tool: &str,
	arguments: &Value,
	profile: &HiaWorkerProfile,
) -> Result<()> {
	if !contract(profile)?.is_macos_scalar() || tool != "hia_scalar_slot" {
		return Ok(());
	}
	if arguments["execution_profile"] != execution_profile()? {
		bail!("ordinary Mac input differs from the selected complete execution declaration");
	}
	if let Some(expected) = arguments.get("expected_current") {
		current(expected)?;
	}
	if let Some(values) = arguments.get("arguments") {
		for value in values
			.as_array()
			.context("ordinary scalar arguments must be an array")?
		{
			decimal(value, u64::MAX, "argument")?;
		}
	}
	Ok(())
}

pub(super) fn validate_result(
	tool: &str,
	arguments: &Value,
	response: &Value,
	profile: &HiaWorkerProfile,
) -> Result<()> {
	if !contract(profile)?.is_macos_scalar() || response["status"] != "completed" {
		return Ok(());
	}
	validate_input(tool, arguments, profile)?;
	let result = &response["result"];
	if tool == "hia_describe" {
		if result["backend_profiles"] != json!([execution_profile()?]) {
			bail!("ordinary Mac discovery changed its selected execution declaration");
		}
		return Ok(());
	}
	if tool != "hia_scalar_slot" {
		return Ok(());
	}
	if result["execution_mode"] != MODE || result["action"] != arguments["action"] {
		bail!("ordinary scalar result changed the selected mode or action");
	}
	let action = arguments["action"]
		.as_str()
		.context("ordinary scalar action missing")?;
	if result["state"] == "uninstalled" {
		if action != "status"
			|| [
				"current",
				"core_sha256",
				"image_sha256",
				"receipt",
				"native_result",
			]
			.iter()
			.any(|field| !result[*field].is_null())
			|| result["native_termination_confirmed"] != false
		{
			bail!("uninstalled ordinary scalar state cannot attest execution or a selection");
		}
		return Ok(());
	}
	if result["state"] != "selected"
		|| result["core_sha256"].is_null()
		|| result["image_sha256"].is_null()
	{
		bail!("ordinary scalar selected state lacks complete Core and image identities");
	}
	let (generation, epoch) = current(&result["current"])?;
	if action == "invoke" {
		if result["current"] != arguments["expected_current"]
			|| result["native_termination_confirmed"] != true
			|| result["receipt"].is_null()
		{
			bail!(
				"ordinary scalar invocation lacks its exact selected version and terminal receipt"
			);
		}
		decimal(&result["native_result"], u64::MAX, "native result")?;
	} else if !result["native_result"].is_null() || result["native_termination_confirmed"] != false
	{
		bail!("ordinary scalar non-invocation result introduced a native execution");
	}
	match action {
		"install" if generation != 0 || epoch != 0 || result["receipt"].is_null() => {
			bail!("ordinary scalar installation did not publish the immutable baseline");
		}
		"publish" => {
			let (previous, old_epoch) = current(&arguments["expected_current"])?;
			if generation <= previous
				|| old_epoch.checked_add(1) != Some(epoch)
				|| result["receipt"].is_null()
			{
				bail!("ordinary scalar publication changed its generation/epoch CAS");
			}
		}
		"rollback" => {
			let (previous, old_epoch) = current(&arguments["expected_current"])?;
			if generation != 0
				|| if previous == 0 {
					epoch != old_epoch
				} else {
					old_epoch.checked_add(1) != Some(epoch)
				} || (previous != 0 && result["receipt"].is_null())
				|| (previous == 0 && !result["receipt"].is_null())
			{
				bail!(
					"ordinary scalar rollback did not select the original baseline and exact epoch"
				);
			}
		}
		"recover" | "status" if !result["receipt"].is_null() => {
			bail!("ordinary scalar observation or recovery introduced an execution receipt");
		}
		_ => {}
	}
	Ok(())
}
