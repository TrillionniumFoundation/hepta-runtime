// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Read-only discovery of one saved-output HIA contract, not a native execution route.
//!
//! The qualified kernel operates on three caller-owned byte buffers. Neither the
//! Rust artifact owner nor the current scalar/slot HIA provider is that ABI.

use anyhow::{bail, Context, Result};
use rmcp::schemars;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const PROFILE: &str = "hepta.weight.saved-output-owned.v1";
pub const KERNEL_SHA256: &str =
	"9f0488e204838c4703f738a7e79068cc834faf82b76e116a194d09ae058f9799";
pub const KERNEL_BYTES: &[u8] =
	include_bytes!("weight_saved_output/w3a_saved_output_transaction_v1.hepta");
const ABI_BYTES: &[u8] = include_bytes!("weight_saved_output/ABI.v1.json");
const MAX_DESCRIPTION_BYTES: usize = 128 * 1024;

#[derive(Debug, Clone, Default, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DescribeParams {
	/// Include the exact bounded UTF-8 HIA source; false returns its identity only.
	#[serde(default)]
	pub include_kernel_source: bool,
}

fn hex_digest(bytes: &[u8]) -> String {
	let mut text = String::with_capacity(64);
	const HEX: &[u8; 16] = b"0123456789abcdef";
	for byte in Sha256::digest(bytes) {
		text.push(HEX[(byte >> 4) as usize] as char);
		text.push(HEX[(byte & 15) as usize] as char);
	}
	text
}

/// Describe compiled-in data only. This function has no I/O, loader, or dispatch.
pub fn describe(params: DescribeParams) -> Result<String> {
	if KERNEL_BYTES.len() != 35464 || hex_digest(KERNEL_BYTES) != KERNEL_SHA256 {
		bail!("embedded saved-output kernel identity mismatch");
	}
	let abi: Value = serde_json::from_slice(ABI_BYTES).context("saved-output ABI data")?;
	if abi["profile"] != PROFILE
		|| abi["abi_version"] != 1
		|| abi["kernel"]["sha256"] != KERNEL_SHA256
		|| abi["kernel"]["bytes"] != KERNEL_BYTES.len()
		|| abi["execution"]["registered_mcp_execution"] != false
		|| abi["scope"]["full_quality_established"] != false
		|| abi["scope"]["automatic_adoption"] != false
	{
		bail!("embedded saved-output ABI contract mismatch");
	}
	let source = if params.include_kernel_source {
		Some(std::str::from_utf8(KERNEL_BYTES).context("saved-output kernel UTF-8")?)
	} else {
		None
	};
	let response = serde_json::to_string(&json!({
		"schema": "hepta.weight.saved-output-description.v1",
		"status": "DESCRIBED_NOT_EXECUTED",
		"abi_sha256": hex_digest(ABI_BYTES),
		"contract": abi,
		"kernel_source_utf8": source,
		"native_invocations": 0,
		"current_host_qualification_established": false,
		"current_provider_buffer_execution_available": false,
		"full_quality_established": false,
		"automatic_adoption": false,
		"production_eligible": false,
		"side_effects": "none; ordinary Runtime request auditing remains in force"
	}))?;
	if response.len() > MAX_DESCRIPTION_BYTES
		|| response.len() > crate::utils::truncation::MAX_RESULT_BYTES
	{
		bail!("saved-output description exceeds its fixed response budget");
	}
	Ok(response)
}

#[cfg(test)]
#[path = "weight_saved_output_tests.rs"]
mod weight_saved_output_tests;
