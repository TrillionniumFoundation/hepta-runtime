// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Fresh witnesses are constructed only from Runtime's original opaque terminal.
//! Pure byte diagnostics below cannot be promoted to an observed native result.
use super::super::native_domain_verify::{PreparedVerify, Semantics};
use super::super::native_receipt_adapter::ExpectedGateReturn;
#[cfg(test)]
use super::artifact::hex;
use super::{
	artifact::{decimal, digest, sha, unhex, Pin},
	journal,
};
use crate::mcp::runtime::jobs::{self, ProcessStartParams};
use crate::native::{self, NativeJobOutcome};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::{path::Path, time::Duration};

pub(crate) const OUTPUT_CAP: usize = 16384;
pub(crate) const PATCH_SHA: &str =
	"a84a6279b54d13f8f1248710d105f5a113e282278f6f90e8904b86b0bb295225";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ObservationRecord {
	pub original_request_digest: String,
	pub job_id: String,
	pub stdout: Pin,
	pub stderr: Pin,
	pub full_u64_return: String,
	pub output: Pin,
}
struct Original {
	request_digest: String,
	job: String,
	stdout: Vec<u8>,
	stderr: Vec<u8>,
}
async fn original(request: &ProcessStartParams, directory: &Path) -> Result<Option<Original>> {
	let value = tokio::time::timeout(
		Duration::from_secs(30),
		native::observe_terminal_output(request, OUTPUT_CAP),
	)
	.await
	.context("observation deadline; keep the original request, never relaunch")??;
	let Some(value) = value else {
		return Ok(None);
	};
	if !value.matches_request(request)? {
		bail!("opaque terminal belongs to a different original");
	}
	let request_digest = jobs::request_digest(request)?;
	let job = value.job_id().to_owned();
	let outcome = value.outcome();
	let exit = value.exit_code();
	let (stdout, stderr) = value.into_streams();
	// Even authenticated worker failure remains an original, not a successful gate.
	journal::retain(directory, "STDOUT.original", &stdout, OUTPUT_CAP).await?;
	journal::retain(directory, "STDERR.original", &stderr, OUTPUT_CAP).await?;
	journal::retain_json(
		directory,
		"TERMINAL.original.json",
		&serde_json::json!({
			"schema":"wsp-f64-original-terminal.v1","original_request_digest":request_digest,
			"job_id":job,"succeeded":outcome==NativeJobOutcome::Succeeded,"exit_code":exit,
			"stdout":Pin::of(&stdout),"stderr":Pin::of(&stderr),
			"authority":"crate::native::observe_terminal_output; complete original output"
		}),
	)
	.await?;
	if outcome != NativeJobOutcome::Succeeded || exit != 0 {
		bail!("original native worker failed; preserve exact terminal and reconcile, no new call");
	}
	Ok(Some(Original {
		request_digest,
		job,
		stdout,
		stderr,
	}))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchReturn {
	schema: String,
	qualified_image_sha256: String,
	entry: String,
	native_calls: String,
	input_payload_sha256: String,
	patch_sha256: String,
	input_after_sha256: String,
	patch_after_sha256: String,
	full_u64_return: String,
	output_hex: String,
	output_sha256: String,
	call_spec_sha256: String,
}
#[derive(Clone)]
pub(crate) struct PatchExpected {
	pub payload: Vec<u8>,
	pub patch: Vec<u8>,
	pub target: Vec<u8>,
	pub spec_sha256: String,
}
pub(crate) struct PatchDiagnostic {
	pub status: u64,
	pub output: Vec<u8>,
}
pub(crate) fn analyse_patch(
	raw: &[u8],
	stderr: &[u8],
	expected: &PatchExpected,
) -> Result<PatchDiagnostic> {
	if raw.len() > OUTPUT_CAP
		|| !stderr.is_empty()
		|| expected.payload.len() != 1568
		|| expected.target.len() != 1568
		|| expected.patch.is_empty()
		|| expected.patch.len() > 72
		|| !expected.patch.len().is_multiple_of(24)
	{
		bail!("closed bounded physical F64 patch required")
	}
	digest(&expected.spec_sha256)?;
	let parsed = crate::mcp::rea_evidence::parse_unique_json(raw)?;
	let r: PatchReturn = serde_json::from_value(parsed)?;
	if r.schema != "hepta-wsp-f64-patch-return-v1"
		|| r.qualified_image_sha256 != PATCH_SHA
		|| r.entry != "wsp18_patch_f0"
		|| decimal(&r.native_calls)? != 1
		|| r.input_payload_sha256 != sha(&expected.payload)
		|| r.patch_sha256 != sha(&expected.patch)
		|| r.input_after_sha256 != sha(&expected.payload)
		|| r.patch_after_sha256 != sha(&expected.patch)
		|| r.call_spec_sha256 != expected.spec_sha256
	{
		bail!("exact original patch input/image differs")
	}
	let status = decimal(&r.full_u64_return)?;
	let output = unhex(&r.output_hex, 1568)?;
	if sha(&output) != r.output_sha256 {
		bail!("full patch output commitment differs")
	}
	if status == 1568 {
		if output != expected.target {
			bail!("full196 target words differ")
		}
	} else if output.iter().any(|b| *b != 0xa5) {
		bail!("refused patch changed distinct output")
	}
	Ok(PatchDiagnostic { status, output })
}
/// Not Clone/Deserialize. Synthetic diagnostics cannot construct this witness.
pub(crate) struct ObservedPatch {
	output: Vec<u8>,
	record: ObservationRecord,
}
impl ObservedPatch {
	pub(crate) fn output(&self) -> &[u8] {
		&self.output
	}
	pub(crate) fn record(&self) -> &ObservationRecord {
		&self.record
	}
}
pub(crate) async fn observe_patch(
	request: &ProcessStartParams,
	expected: &PatchExpected,
	directory: &Path,
) -> Result<Option<ObservedPatch>> {
	let Some(o) = original(request, directory).await? else {
		return Ok(None);
	};
	let analysed = analyse_patch(&o.stdout, &o.stderr, expected)?;
	let record = ObservationRecord {
		original_request_digest: o.request_digest,
		job_id: o.job,
		stdout: Pin::of(&o.stdout),
		stderr: Pin::of(&o.stderr),
		full_u64_return: analysed.status.to_string(),
		output: Pin::of(&analysed.output),
	};
	journal::retain_json(directory, "RETURN_DECODED.json", &record).await?;
	if analysed.status != 1568 {
		bail!("full-width native patch refusal; original retained and no replay")
	}
	Ok(Some(ObservedPatch {
		output: analysed.output,
		record,
	}))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GateReturn {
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
pub(crate) struct GateDiagnostic {
	pub status: u64,
	pub output: Vec<u8>,
	pub semantics: Semantics,
}
fn gate_output(raw: &[u8], stderr: &[u8], expected: &ExpectedGateReturn) -> Result<(u64, Vec<u8>)> {
	if raw.len() > OUTPUT_CAP || !stderr.is_empty() {
		bail!("single complete gate packet required")
	}
	let r: GateReturn = serde_json::from_value(crate::mcp::rea_evidence::parse_unique_json(raw)?)?;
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
		bail!("closed native gate authority differs")
	}
	let status = decimal(&r.full_u64_return)?;
	let output = unhex(&r.state_after_hex, 1024)?;
	if sha(&output) != r.state_after_sha256 {
		bail!("complete native gate output differs")
	}
	Ok((status, output))
}
pub(crate) fn analyse_gate(
	raw: &[u8],
	stderr: &[u8],
	expected: &ExpectedGateReturn,
	prepared: &PreparedVerify,
) -> Result<GateDiagnostic> {
	let (status, output) = gate_output(raw, stderr, expected)?;
	let diagnosis = prepared.inspect_retained_output(status, &output)?;
	Ok(GateDiagnostic {
		status,
		output,
		semantics: diagnosis.semantics,
	})
}
/// This is fresh gate/frame evidence. The retained scientific authority remains
/// explicitly historical; it is not a new forward or a production adoption.
pub(crate) struct ObservedGate {
	record: ObservationRecord,
	semantics: Semantics,
	after: Vec<u8>,
}
impl ObservedGate {
	pub(crate) fn record(&self) -> &ObservationRecord {
		&self.record
	}
	pub(crate) fn semantics(&self) -> &Semantics {
		&self.semantics
	}
	pub(crate) fn after(&self) -> &[u8] {
		&self.after
	}
}
pub(crate) async fn observe_gate(
	request: &ProcessStartParams,
	expected: &ExpectedGateReturn,
	prepared: &PreparedVerify,
	directory: &Path,
) -> Result<Option<ObservedGate>> {
	if jobs::request_digest(request)? != expected.original_request_digest {
		bail!("original gate request changed")
	}
	let Some(o) = original(request, directory).await? else {
		return Ok(None);
	};
	let a = analyse_gate(&o.stdout, &o.stderr, expected, prepared)?;
	let record = ObservationRecord {
		original_request_digest: o.request_digest,
		job_id: o.job,
		stdout: Pin::of(&o.stdout),
		stderr: Pin::of(&o.stderr),
		full_u64_return: a.status.to_string(),
		output: Pin::of(&a.output),
	};
	journal::retain_json(directory, "RETURN_DECODED.json", &record).await?;
	if a.status != 1024 {
		bail!("protocol refused; byte-state did not transition; no automatic new owner")
	}
	Ok(Some(ObservedGate {
		record,
		semantics: a.semantics,
		after: a.output,
	}))
}

/// Constructible only from the same original process witness and whole state.
pub(crate) struct ObservedRollback {
	record: ObservationRecord,
	after: Vec<u8>,
}
impl ObservedRollback {
	pub(crate) fn record(&self) -> &ObservationRecord {
		&self.record
	}
	pub(crate) fn after(&self) -> &[u8] {
		&self.after
	}
}
pub(crate) async fn observe_rollback(
	request: &ProcessStartParams,
	expected: &ExpectedGateReturn,
	prepared: &super::rollback::PreparedRollback,
	directory: &Path,
) -> Result<Option<ObservedRollback>> {
	if jobs::request_digest(request)? != expected.original_request_digest {
		bail!("rollback original request changed")
	}
	let Some(o) = original(request, directory).await? else {
		return Ok(None);
	};
	let (status, output) = gate_output(&o.stdout, &o.stderr, expected)?;
	prepared.inspect(status, &output)?;
	let record = ObservationRecord {
		original_request_digest: o.request_digest,
		job_id: o.job,
		stdout: Pin::of(&o.stdout),
		stderr: Pin::of(&o.stderr),
		full_u64_return: status.to_string(),
		output: Pin::of(&output),
	};
	journal::retain_json(directory, "RETURN_DECODED.json", &record).await?;
	if status != 1024 {
		bail!("original rollback refused; keep its key and quarantined view")
	}
	Ok(Some(ObservedRollback {
		record,
		after: output,
	}))
}

/// Pure complete-output validation for the separately labelled root-MCP boundary.
/// This does not construct ObservedRollback or an opaque Runtime witness.
pub(crate) fn analyse_rollback(
	raw: &[u8],
	stderr: &[u8],
	expected: &ExpectedGateReturn,
	prepared: &super::rollback::PreparedRollback,
) -> Result<(u64, Vec<u8>)> {
	let (status, output) = gate_output(raw, stderr, expected)?;
	prepared.inspect(status, &output)?;
	Ok((status, output))
}

/// The explicit two-coordinate admission has its own closed packet and does not
/// reuse a domain/native192 disposition or a boolean quality claim.
#[derive(Clone)]
pub(crate) struct LocalExpected {
	pub image_sha256: String,
	pub protocol_sha256: String,
	pub spec_sha256: String,
	pub input0: Vec<u8>,
	pub input1: Vec<u8>,
	pub target: Vec<u8>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalReturn {
	schema: String,
	qualified_image_sha256: String,
	protocol_sha256: String,
	entry: String,
	native_calls: String,
	input0_sha256: String,
	input1_sha256: String,
	input0_after_sha256: String,
	input1_after_sha256: String,
	full_u64_return: String,
	output_hex: String,
	output_sha256: String,
	call_spec_sha256: String,
}
pub(crate) fn analyse_local(
	raw: &[u8],
	stderr: &[u8],
	expected: &LocalExpected,
) -> Result<PatchDiagnostic> {
	if raw.len() > OUTPUT_CAP
		|| !stderr.is_empty()
		|| expected.input0.len() != 3136
		|| expected.input1.len() != 128
		|| expected.target.len() != 256
	{
		bail!("complete bounded two-coordinate native packet required");
	}
	for value in [
		&expected.image_sha256,
		&expected.protocol_sha256,
		&expected.spec_sha256,
	] {
		digest(value)?;
	}
	let r: LocalReturn = serde_json::from_value(crate::mcp::rea_evidence::parse_unique_json(raw)?)?;
	if r.schema != "hepta-wsp-two-coordinate-admission-return-v1"
		|| r.entry != "wspq60_f17"
		|| r.qualified_image_sha256 != expected.image_sha256
		|| r.protocol_sha256 != expected.protocol_sha256
		|| r.call_spec_sha256 != expected.spec_sha256
		|| decimal(&r.native_calls)? != 1
		|| r.input0_sha256 != sha(&expected.input0)
		|| r.input1_sha256 != sha(&expected.input1)
		|| r.input0_after_sha256 != sha(&expected.input0)
		|| r.input1_after_sha256 != sha(&expected.input1)
	{
		bail!("qualified local call, context or unchanged model frame differs");
	}
	let status = decimal(&r.full_u64_return)?;
	let output = unhex(&r.output_hex, 256)?;
	if sha(&output) != r.output_sha256 {
		bail!("complete local native receipt commitment differs");
	}
	if status == 256 {
		if output != expected.target {
			bail!("full local native receipt differs from exact Q120 semantics");
		}
	} else if output.iter().any(|b| *b != 0xa5) {
		bail!("local native refusal modified its distinct output buffer");
	}
	Ok(PatchDiagnostic { status, output })
}
/// Only an opaque original Runtime terminal can construct this local witness.
pub(crate) struct ObservedLocal {
	record: ObservationRecord,
}
impl ObservedLocal {
	pub(crate) fn record(&self) -> &ObservationRecord {
		&self.record
	}
}
pub(crate) async fn observe_local(
	request: &ProcessStartParams,
	expected: &LocalExpected,
	directory: &Path,
) -> Result<Option<ObservedLocal>> {
	let Some(o) = original(request, directory).await? else {
		return Ok(None);
	};
	let a = analyse_local(&o.stdout, &o.stderr, expected)?;
	let record = ObservationRecord {
		original_request_digest: o.request_digest,
		job_id: o.job,
		stdout: Pin::of(&o.stdout),
		stderr: Pin::of(&o.stderr),
		full_u64_return: a.status.to_string(),
		output: Pin::of(&a.output),
	};
	journal::retain_json(directory, "RETURN_DECODED.json", &record).await?;
	if a.status != 256 {
		bail!("full-width Q60 native admission refused; retain original and do not patch");
	}
	Ok(Some(ObservedLocal { record }))
}

#[cfg(test)]
#[path = "packet_tests.rs"]
mod tests;
