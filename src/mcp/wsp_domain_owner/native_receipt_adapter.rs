// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Runtime-native observation adapter for a future qualified WSP owner runner.
//! This module cannot allocate jobs, edit weights, synthesize HIA evidence, or
//! make model quality true. It consumes the current opaque native job witness.

#[cfg(any(target_os = "linux", test))]
use anyhow::{bail, Context, Result};
#[cfg(any(target_os = "linux", test))]
use serde::Deserialize;
#[cfg(any(target_os = "linux", test))]
use sha2::{Digest, Sha256};
#[cfg(target_os = "linux")]
use std::time::Duration;

#[cfg(any(target_os = "linux", test))]
use super::owner_contract::{decimal, digest};
#[cfg(target_os = "linux")]
use crate::mcp::runtime::jobs::ProcessStartParams;
#[cfg(target_os = "linux")]
use crate::native::{self, NativeJobOutcome};

/// Constructed only from the operator-resolved immutable closure and durable
/// intent. It is not Deserialize and never comes from the MCP model request.
#[derive(Clone)]
pub struct ExpectedGateReturn {
	pub(crate) protocol_sha256: String,
	pub(crate) qualified_image_sha256: String,
	pub(crate) before_state_sha256: String,
	pub(crate) event_sha256: String,
	pub(crate) event_manifest_sha256: String,
	pub(crate) original_request_digest: String,
	pub(crate) controller_authority_sha256: String,
	pub(crate) ndu_authority_sha256: String,
}

/// Closed one-call runner stdout contract; booleans named passed are disallowed.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg(any(target_os = "linux", test))]
struct RawGateReturn {
	schema: String,
	protocol_sha256: String,
	qualified_image_sha256: String,
	entry: String,
	before_state_sha256: String,
	event_sha256: String,
	event_manifest_sha256: String,
	controller_authority_sha256: String,
	ndu_authority_sha256: String,
	native_calls: String,
	full_u64_return: String,
	state_after_hex: String,
	state_after_sha256: String,
}

/// Only the original completed native transport and full byte binding construct
/// this value. It is a gate return, not a model-quality or crash-recovery proof.
#[cfg(any(target_os = "linux", test))]
pub struct VerifiedGateReturn {
	#[cfg(target_os = "linux")]
	call_binding: ExpectedGateReturn,
	job_id: String,
	status: u64,
	after: [u8; 1024],
	#[cfg(target_os = "linux")]
	after_sha256: String,
}

#[cfg(any(target_os = "linux", test))]
impl VerifiedGateReturn {
	#[cfg(target_os = "linux")]
	pub(crate) fn call_binding(&self) -> &ExpectedGateReturn {
		&self.call_binding
	}
	#[cfg(target_os = "linux")]
	pub(crate) fn returned_state(&self) -> &[u8; 1024] {
		&self.after
	}
	pub fn job_id(&self) -> &str {
		&self.job_id
	}
	pub fn full_u64_return(&self) -> u64 {
		self.status
	}
	/// A complete successful state transition, including risk FAIL/UNRESOLVED.
	/// Callers must validate operation and full state; this is not risk acceptance.
	// Fixture convenience only; production joins full frame semantics instead.
	#[cfg(test)]
	pub fn accepted_state(&self) -> Option<&[u8; 1024]> {
		(self.status == 1024).then_some(&self.after)
	}
	#[cfg(target_os = "linux")]
	pub fn after_sha256(&self) -> &str {
		&self.after_sha256
	}
}

#[cfg(any(target_os = "linux", test))]
fn bytes_1024(hex: &str) -> Result<[u8; 1024]> {
	if hex.len() != 2048 {
		bail!("fixed full state extent required");
	}
	let mut out = [0u8; 1024];
	let value = |byte: u8| -> Result<u8> {
		match byte {
			b'0'..=b'9' => Ok(byte - b'0'),
			b'a'..=b'f' => Ok(byte - b'a' + 10),
			_ => bail!("canonical lower-case byte hex required"),
		}
	};
	for (dst, pair) in out.iter_mut().zip(hex.as_bytes().chunks_exact(2)) {
		*dst = value(pair[0])? * 16 + value(pair[1])?;
	}
	Ok(out)
}

#[cfg(any(target_os = "linux", test))]
fn sha(raw: &[u8]) -> String {
	Sha256::digest(raw)
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect()
}

#[cfg(any(target_os = "linux", test))]
fn decode_bound(
	job_id: String,
	stdout: &[u8],
	stderr: &[u8],
	expected: &ExpectedGateReturn,
) -> Result<VerifiedGateReturn> {
	if stdout.len() > 16_384 || !stderr.is_empty() {
		bail!("bounded, single closed runner result required");
	}
	let r: RawGateReturn = serde_json::from_slice(stdout).context("closed gate result schema")?;
	for pin in [
		&expected.protocol_sha256,
		&expected.qualified_image_sha256,
		&expected.before_state_sha256,
		&expected.event_sha256,
		&expected.event_manifest_sha256,
		&expected.original_request_digest,
		&expected.controller_authority_sha256,
		&expected.ndu_authority_sha256,
	] {
		digest(pin)?;
	}
	if r.schema != "hepta-wsp-domain-gate-return-v1"
		|| r.entry != "wspdomv1_f9"
		|| r.protocol_sha256 != expected.protocol_sha256
		|| r.qualified_image_sha256 != expected.qualified_image_sha256
		|| r.before_state_sha256 != expected.before_state_sha256
		|| r.event_sha256 != expected.event_sha256
		|| r.event_manifest_sha256 != expected.event_manifest_sha256
		|| r.controller_authority_sha256 != expected.controller_authority_sha256
		|| r.ndu_authority_sha256 != expected.ndu_authority_sha256
		|| decimal(&r.native_calls)? != 1
	{
		bail!("original qualified call or retained authority binding differs");
	}
	let status = decimal(&r.full_u64_return)?;
	let after = bytes_1024(&r.state_after_hex)?;
	if sha(&after) != r.state_after_sha256 {
		bail!("complete state bytes differ");
	}
	if status != 1024 && after.iter().any(|b| *b != 0xa5) {
		bail!("refused call modified its distinct output buffer");
	}
	Ok(VerifiedGateReturn {
		#[cfg(target_os = "linux")]
		call_binding: expected.clone(),
		job_id,
		status,
		after,
		#[cfg(target_os = "linux")]
		after_sha256: r.state_after_sha256,
	})
}

/// Bounded read only. Timeout/None/error leaves the original intent pending.
/// An authenticated stderr/exit failure is preserved and cannot mint a handle.
#[cfg(target_os = "linux")]
pub async fn observe_original(
	original: &ProcessStartParams,
	expected: &ExpectedGateReturn,
	observation_timeout_ms: u32,
) -> Result<Option<VerifiedGateReturn>> {
	if !(1..=30_000).contains(&observation_timeout_ms)
		|| crate::mcp::runtime::jobs::request_digest(original)? != expected.original_request_digest
	{
		bail!("fixed original request or observation budget differs");
	}
	let observed = tokio::time::timeout(
		Duration::from_millis(u64::from(observation_timeout_ms)),
		native::observe_terminal_output(original, 16_384),
	)
	.await
	.context("observation timeout; original effect remains pending")??;
	let Some(output) = observed else {
		return Ok(None);
	};
	if !output.matches_request(original)?
		|| output.outcome() != NativeJobOutcome::Succeeded
		|| output.exit_code() != 0
	{
		bail!("original terminal not successful; retain its failure, never replay");
	}
	let job_id = output.job_id().to_owned();
	let (stdout, stderr) = output.into_streams();
	decode_bound(job_id, &stdout, &stderr, expected).map(Some)
}

#[cfg(test)]
#[path = "native_receipt_adapter_tests.rs"]
mod tests;
