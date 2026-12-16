// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Root-authenticated MCP transport records; these are not opaque Runtime witnesses.
//! The caller authenticates the original H replies. This module verifies their
//! exact request, job, publication and lossless-output joins without a new host policy.
use super::artifact::{digest, hex, sha, unhex, Pin};
use crate::mcp::runtime::jobs::{self, ProcessStartParams};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub(crate) const TOOL_BODY_CAP: usize = 131072;
pub(crate) const STREAM_CAP: usize = 16384;
pub(crate) const BUNDLE_CAP: usize = 393216;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct McpBodies {
	pub start: String,
	pub terminal: String,
	pub read: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TransportReview {
	pub schema: String,
	pub namespace: String,
	pub owner_nonce: String,
	pub ordinal: String,
	pub intent_sha256: String,
	pub plan_sha256: String,
	pub original_request_digest: String,
	pub start: Pin,
	pub terminal: Pin,
	pub read: Pin,
	pub authenticated_mcp_origin_reviewed: bool,
	pub authority: String,
	pub new_policy_created: bool,
	pub new_authentication_created: bool,
	pub automatic_retry: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct McpBundle {
	pub schema: String,
	pub bodies: McpBodies,
	pub review: TransportReview,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct McpRecord {
	pub schema: &'static str,
	pub original_request_digest: String,
	pub job_id: String,
	pub launch_nonce: String,
	pub owner_nonce: String,
	pub ordinal: String,
	pub intent_sha256: String,
	pub bundle: Pin,
	pub original_start: Pin,
	pub original_terminal: Pin,
	pub original_read: Pin,
	pub stdout: Pin,
	pub stderr: Pin,
	pub root_transport_authority: &'static str,
	pub opaque_runtime_witness: bool,
}

pub(crate) struct ReviewedMcpOriginal {
	pub record: McpRecord,
	pub stdout: Vec<u8>,
	pub stderr: Vec<u8>,
}

fn object(raw: &[u8]) -> Result<Value> {
	if raw.is_empty() || raw.len() > TOOL_BODY_CAP {
		bail!("bounded complete original MCP body required");
	}
	let value = crate::mcp::rea_evidence::parse_unique_json(raw)?;
	if !value.is_object() {
		bail!("original MCP result must be an object");
	}
	Ok(value)
}

fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
	value
		.get(key)
		.and_then(Value::as_str)
		.with_context(|| format!("original string {key} required"))
}

fn nonce(value: &str, bytes: usize) -> Result<()> {
	let raw = unhex(value, bytes)?;
	if raw.iter().all(|x| *x == 0) {
		bail!("nonzero original nonce required");
	}
	Ok(())
}

pub(crate) fn validate_owner_nonce(value: &str) -> Result<()> {
	nonce(value, 16)
}

pub(crate) fn tool_arguments(request: &ProcessStartParams) -> Result<Value> {
	let mut value = serde_json::to_value(request)?;
	let map = value.as_object_mut().context("process request object")?;
	map.retain(|_, value| !value.is_null());
	let roundtrip: ProcessStartParams = serde_json::from_value(value.clone())?;
	if serde_json::to_value(roundtrip)? != serde_json::to_value(request)? {
		bail!("MCP omission of null options changed the frozen request");
	}
	Ok(value)
}

fn stream(value: &Value, expected_size: u64) -> Result<Vec<u8>> {
	let map = value.as_object().context("complete stream object")?;
	let expected = ["offset", "next_offset", "size", "eof", "text", "bytes_hex"];
	if map.len() != expected.len()
		|| expected.iter().any(|key| !map.contains_key(*key))
		|| value["offset"].as_u64() != Some(0)
		|| value["size"].as_u64() != Some(expected_size)
		|| value["next_offset"].as_u64() != Some(expected_size)
		|| value["eof"] != true
		|| expected_size > STREAM_CAP as u64
	{
		bail!("one complete original stream from byte zero required");
	}
	let data = unhex(text(value, "bytes_hex")?, expected_size as usize)?;
	// These qualified workers emit UTF-8 JSON only. No replacement decoding,
	// ignored suffix, truncation or conversion through floating-point words.
	if std::str::from_utf8(&data)? != text(value, "text")? {
		bail!("original text/byte output differs");
	}
	Ok(data)
}

#[derive(Clone, Copy)]
pub(crate) struct ExpectedMcp<'a> {
	pub request: &'a ProcessStartParams,
	pub namespace: &'a str,
	pub owner_nonce: &'a str,
	pub ordinal: usize,
	pub intent_sha: &'a str,
	pub plan_sha: &'a str,
}

pub(crate) fn review_original(
	raw: &[u8],
	approved_sha: &str,
	expected: &ExpectedMcp<'_>,
) -> Result<ReviewedMcpOriginal> {
	let ExpectedMcp {
		request,
		namespace,
		owner_nonce,
		ordinal,
		intent_sha,
		plan_sha,
	} = *expected;
	digest(approved_sha)?;
	digest(intent_sha)?;
	digest(plan_sha)?;
	nonce(owner_nonce, 16)?;
	if raw.len() > BUNDLE_CAP || sha(raw) != approved_sha || !(1..=4).contains(&ordinal) {
		bail!("root-approved exact bounded MCP bundle required");
	}
	let bundle: McpBundle =
		serde_json::from_value(crate::mcp::rea_evidence::parse_unique_json(raw)?)?;
	let review = &bundle.review;
	let request_digest = jobs::request_digest(request)?;
	if bundle.schema != "wsp-f64-root-reviewed-mcp-bundle.v1"
		|| review.schema != "wsp-f64-root-mcp-original-review.v1"
		|| review.namespace != namespace
		|| review.owner_nonce != owner_nonce
		|| review.ordinal != ordinal.to_string()
		|| review.intent_sha256 != intent_sha
		|| review.plan_sha256 != plan_sha
		|| review.original_request_digest != request_digest
		|| !review.authenticated_mcp_origin_reviewed
		|| review.authority != "ROOT_CURRENT_AUTHORIZED_H_MCP"
		|| review.new_policy_created
		|| review.new_authentication_created
		|| review.automatic_retry
	{
		bail!("exact root transport provenance and same owner required");
	}
	let start_raw = bundle.bodies.start.as_bytes();
	let terminal_raw = bundle.bodies.terminal.as_bytes();
	let read_raw = bundle.bodies.read.as_bytes();
	review.start.check(start_raw, TOOL_BODY_CAP)?;
	review.terminal.check(terminal_raw, TOOL_BODY_CAP)?;
	review.read.check(read_raw, TOOL_BODY_CAP)?;
	let start = object(start_raw)?;
	let terminal = object(terminal_raw)?;
	let read = object(read_raw)?;
	let job = start.get("job").context("original managed job record")?;
	let id = text(job, "id")?;
	if id.is_empty()
		|| id.len() > 128
		|| !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
		|| start["audit_recorded"] != true
		|| !start["reused"].is_boolean()
		|| text(job, "host")? != request.host
		|| text(job, "request_digest")? != request_digest
		|| text(job, "idempotency_key")?
			!= request.idempotency_key.as_deref().context("fixed key")?
		|| text(job, "executable")? != request.executable
		|| job["args"] != serde_json::to_value(&request.args)?
		|| job["cwd"] != serde_json::to_value(&request.cwd)?
		|| job["env_keys"] != serde_json::to_value(request.env.keys().collect::<Vec<_>>())?
	{
		bail!("original MCP start belongs to another frozen request");
	}
	if text(&terminal, "job_id")? != id
		|| text(&read, "job_id")? != id
		|| text(&terminal, "state")? != "succeeded"
		|| terminal["exit_code"].as_i64() != Some(0)
		|| terminal["terminal_publication_protocol"].as_u64() != Some(1)
		|| terminal["terminal_publication_confirmed"] != true
		|| terminal["output_complete"] != true
		|| terminal["output_durable"] != true
		|| terminal["audit_recorded"] != true
		|| read["audit_recorded"] != true
		|| terminal["automatic_retry"] != false
		|| terminal["cancelled"] != false
		|| terminal["timed_out"] != false
	{
		bail!("complete authoritative original successful terminal required");
	}
	let launch_nonce = text(&terminal, "launch_nonce")?;
	nonce(launch_nonce, 16)?;
	let mut sizes = Vec::new();
	for name in ["stdout", "stderr"] {
		for table in ["log_bytes", "log_truncated", "log_synced", "log_errors"] {
			if !terminal
				.get(table)
				.and_then(Value::as_object)
				.is_some_and(|fields| fields.contains_key(name))
			{
				bail!("explicit original output accounting fields required");
			}
		}
		let bytes = &terminal["log_bytes"][name];
		let seen = bytes["seen"]
			.as_u64()
			.context("original seen output extent")?;
		if bytes["stored"].as_u64() != Some(seen)
			|| seen > STREAM_CAP as u64
			|| terminal["log_truncated"][name] != false
			|| terminal["log_synced"][name] != true
			|| !terminal["log_errors"][name].is_null()
		{
			bail!("all original bytes must be stored, synced and untruncated");
		}
		sizes.push(seen);
	}
	let stdout = stream(&read["stdout"], sizes[0])?;
	let stderr = stream(&read["stderr"], sizes[1])?;
	let record = McpRecord {
		schema: "wsp-f64-root-authenticated-mcp-original.v1",
		original_request_digest: request_digest,
		job_id: id.to_owned(),
		launch_nonce: launch_nonce.to_owned(),
		owner_nonce: owner_nonce.to_owned(),
		ordinal: ordinal.to_string(),
		intent_sha256: intent_sha.to_owned(),
		bundle: Pin::of(raw),
		original_start: Pin::of(start_raw),
		original_terminal: Pin::of(terminal_raw),
		original_read: Pin::of(read_raw),
		stdout: Pin::of(&stdout),
		stderr: Pin::of(&stderr),
		root_transport_authority: "ROOT_CURRENT_AUTHORIZED_H_MCP",
		opaque_runtime_witness: false,
	};
	Ok(ReviewedMcpOriginal {
		record,
		stdout,
		stderr,
	})
}

pub(crate) fn ticket(
	owner_nonce: &str,
	plan_sha: &str,
	ordinal: usize,
	request_sha: &str,
) -> Result<String> {
	nonce(owner_nonce, 16)?;
	digest(plan_sha)?;
	digest(request_sha)?;
	if !(1..=4).contains(&ordinal) {
		bail!("four fixed calls only");
	}
	let value = serde_json::json!({"owner_nonce":owner_nonce,"plan_sha256":plan_sha,
		"ordinal":ordinal.to_string(),"original_request_digest":request_sha});
	Ok(sha(&serde_json::to_vec(&value)?))
}

pub(crate) fn fresh_owner_nonce() -> Result<String> {
	use ring::rand::SecureRandom;
	let mut bytes = [0u8; 16];
	ring::rand::SystemRandom::new()
		.fill(&mut bytes)
		.map_err(|_| anyhow::anyhow!("control ownership nonce unavailable"))?;
	let value = hex(&bytes);
	nonce(&value, 16)?;
	Ok(value)
}

#[cfg(test)]
#[path = "mcp_contract_tests.rs"]
mod tests;
