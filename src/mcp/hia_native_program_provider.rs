// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Closed administrator R50 compilation selection. No execution ABI is enabled.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{hia_contract, ContractView, HiaWorkerProfile};

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum NativeProgramProfile {
	#[serde(rename = "r50-gemm2x128-f32lifted-rne-v1")]
	R50Gemm2x128F32LiftedRneV1,
}

impl NativeProgramProfile {
	pub(super) fn as_str(self) -> &'static str {
		match self {
			Self::R50Gemm2x128F32LiftedRneV1 => "r50-gemm2x128-f32lifted-rne-v1",
		}
	}
}

pub(super) fn validate_selection(profile: &HiaWorkerProfile, contract: ContractView) -> Result<()> {
	if profile.native_program_profile.is_none() {
		return Ok(());
	}
	if hia_contract::C703_CONTRACT_SELECTED
		|| contract.sha256() != hia_contract::catalog_sha256()
		|| contract.is_linux_owned()
		|| contract.is_macos_scalar()
	{
		bail!("R50 compilation requires the current ordinary Linux catalog");
	}
	// A positive allowlist also rejects partial competing selections. Future
	// administrator fields require an explicit compatibility review here.
	let value = serde_json::to_value(profile)?;
	for key in value
		.as_object()
		.context("HIA profile is not an object")?
		.keys()
	{
		if !matches!(
			key.as_str(),
			"host"
				| "python_executable"
				| "working_directory"
				| "state_root"
				| "artifact_roots"
				| "worker_sha256"
				| "backend_sha256"
				| "catalog_sha256"
				| "timeout_seconds"
				| "memory_max_bytes"
				| "native_program_profile"
		) {
			bail!("R50 compilation cannot mix administrator selection {key}");
		}
	}
	Ok(())
}

pub(super) fn tool_permitted(profile: &HiaWorkerProfile, tool: &str) -> bool {
	profile.native_program_profile.is_none()
		|| matches!(
			tool,
			"hia_describe"
				| "hia_artifact"
				| "hia_read" | "hia_resource_read"
				| "hia_context"
				| "hia_candidate"
				| "hia_inspect"
				| "hia_verify"
				| "hia_emit"
		)
}

pub(super) fn validate_request(
	profile: &HiaWorkerProfile,
	tool: &str,
	arguments: &Value,
) -> Result<()> {
	if profile.native_program_profile.is_none() {
		return Ok(());
	}
	if !tool_permitted(profile, tool) {
		bail!("R50 compilation grants no execution, activation, slot or lease capability");
	}
	if tool == "hia_emit"
		&& (arguments["codegen"]["kind"] != "canonical"
			|| !matches!(arguments["output_kind"].as_str(), Some("object" | "shared")))
	{
		bail!("R50 compilation requires canonical object/shared output and rejects machine plans");
	}
	if tool == "hia_context" && !arguments["baseline_program"].is_null() {
		bail!("R50 compile-only contexts have no execution baseline");
	}
	if tool == "hia_verify" {
		let core = arguments["subject"]["kind"] == "core"
			&& arguments["claims"] == serde_json::json!(["core_admission"]);
		let encoding = arguments["subject"]["kind"] == "native_artifact"
			&& arguments["claims"] == serde_json::json!(["encoding_check"]);
		if !(core || encoding) || !arguments["base_program"].is_null() {
			bail!(
				"R50 supports Core admission or same-backend encoding checks, not execution proof"
			);
		}
	}
	Ok(())
}

pub(super) fn validate_result(
	profile: &HiaWorkerProfile,
	tool: &str,
	arguments: &Value,
	response: &Value,
) -> Result<()> {
	if profile.native_program_profile.is_none() || response["status"] != "completed" {
		return Ok(());
	}
	validate_request(profile, tool, arguments)?;
	if tool == "hia_emit" {
		let result = &response["result"];
		if result["codegen_backend"] != "hia-direct"
			|| result["native_execution_observed"] != false
			|| result["adopted"] != false
			|| result["llvm_codegen_used"] != false
			|| result["external_assembler_used"] != false
			|| result["linker_used"] != (arguments["output_kind"] == "shared")
		{
			bail!("R50 result differs from compile-only direct emission");
		}
	}
	Ok(())
}
