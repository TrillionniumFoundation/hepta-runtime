// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Observe one already-admitted weight call without starting or reconciling it.
//!
//! The complete small stdout frame is bound to the original native client,
//! private session records and witnessed durable process terminal. This proves
//! custody of a configured producer's bytes, not the truth of its measurements.

use anyhow::{anyhow, bail, Context, Result};
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::path::{Path, PathBuf};

use super::{
	call_intent_name, call_name, check_request_id, check_session_id, client_start, digest,
	intent_name, sha, worker_name, JobBinding, SessionIntent,
};
use crate::mcp::rea_evidence::parse_unique_json;
use crate::mcp::rea_files::read_private_bounded;
use crate::mcp::runtime::config::runtime_config;
use crate::mcp::runtime::jobs::{self, ProcessReadParams};
use crate::mcp::weight_config::valid_sha256;

const MAX_RECEIPT_BYTES: u64 = 16 * 1024;

pub(in crate::mcp) struct CompletedCall {
	pub request: Value,
	pub response: Value,
	pub response_sha256: String,
	pub request_sha256: String,
	pub profile_sha256: String,
	pub worker_sha256: String,
	pub worker_package_sha256: String,
	pub native_client_sha256: String,
	pub provider: String,
	pub memory_bytes: u64,
	pub cpu_threads: u64,
	pub job_id: String,
	pub job_request_sha256: String,
	pub job_created_unix_ms: u64,
	pub terminal_unix_ms: u64,
	pub original_launch_state: String,
	pub observation_sha256: String,
}

fn envelope<T: DeserializeOwned>(raw: &[u8]) -> Result<T> {
	let wrapper = parse_unique_json(raw)?;
	let object = wrapper
		.as_object()
		.ok_or_else(|| anyhow!("original weight record is not an envelope"))?;
	if object.len() != 2
		|| !object.contains_key("payload")
		|| wrapper["sha256"] != digest(&wrapper["payload"])?
	{
		bail!("original weight record envelope differs");
	}
	Ok(serde_json::from_value(wrapper["payload"].clone())?)
}

async fn capture(path: &Path, state: &Path) -> Result<Vec<u8>> {
	read_private_bounded(path, &[state.to_owned()], super::MAX_RECORD_BYTES as u64).await
}

fn number(value: &Value, name: &str) -> Result<u64> {
	value[name]
		.as_u64()
		.ok_or_else(|| anyhow!("original weight observation lacks {name}"))
}

fn terminal(observation: &Value, binding: &JobBinding) -> Result<()> {
	let job = &observation["job"];
	let status = &observation["status"];
	if observation["observation_only"] != true
		|| observation["reused"] != true
		|| observation["retried_launch"] != false
		|| observation.get("launch") != Some(&Value::Null)
		|| job["id"] != binding.job_id
		|| job["host"] != binding.host
		|| status["job_id"] != binding.job_id
		|| status["state"] != "succeeded"
		|| status["exit_code"] != 0
		|| status["terminal_publication_confirmed"] != true
		|| status["terminal_publication_protocol"] != 1
		|| status["automatic_retry"] != false
		|| status["timed_out"] != false
		|| status["cancelled"] != false
		|| status["output_complete"] != true
		|| status["output_durable"] != true
		|| status["effect_outcome"] == "unknown"
		|| status["status_authoritative"] == false
	{
		bail!("original evaluator terminal is incomplete, unsupported or unknown; no replay");
	}
	for name in ["stdout", "stderr"] {
		if status["log_truncated"][name] != false
			|| status["log_errors"].get(name) != Some(&Value::Null)
			|| status["log_synced"][name] != true
		{
			bail!("original evaluator output was incomplete or not durable");
		}
		let bytes = &status["log_bytes"][name];
		let size = number(bytes, "stored")?;
		if number(bytes, "seen")? != size || size > MAX_RECEIPT_BYTES {
			bail!("original evaluator output exceeds one complete bounded frame");
		}
	}
	let created = number(job, "created_unix_ms")?;
	let completed = number(status, "at_unix_ms")?;
	if created == 0 || completed < created {
		bail!("original evaluator terminal time is inconsistent");
	}
	job["request_digest"]
		.as_str()
		.filter(|value| valid_sha256(value))
		.ok_or_else(|| anyhow!("original evaluator has no complete job request digest"))?;
	Ok(())
}

fn stream(raw: &Value, status: &Value, name: &str) -> Result<Vec<u8>> {
	let part = &raw[name];
	let size = number(part, "size")?;
	let hex = part["bytes_hex"]
		.as_str()
		.ok_or_else(|| anyhow!("original evaluator stream has no lossless byte encoding"))?;
	if size > MAX_RECEIPT_BYTES
		|| number(part, "offset")? != 0
		|| number(part, "next_offset")? != size
		|| part["eof"] != true
		|| number(&status["log_bytes"][name], "stored")? != size
		|| hex.len() as u64 != size * 2
		|| !hex
			.bytes()
			.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
	{
		bail!("original evaluator stream is partial or differs from its terminal");
	}
	hex.as_bytes()
		.chunks_exact(2)
		.map(|pair| {
			let text = std::str::from_utf8(pair)?;
			Ok(u8::from_str_radix(text, 16)?)
		})
		.collect()
}

/// The only process APIs here are original-request observation and original
/// output read. In particular, neither parent weight::call nor start_job is used.
pub(in crate::mcp) async fn observe(
	session_id: &str,
	request_id: &str,
	expected_response_sha256: &str,
) -> Result<CompletedCall> {
	tokio::time::timeout(
		std::time::Duration::from_secs(60),
		observe_inner(session_id, request_id, expected_response_sha256),
	)
	.await
	.context("original evaluator observation deadline exceeded; retain its identity, no replay")?
}

async fn observe_inner(
	session_id: &str,
	request_id: &str,
	expected_response_sha256: &str,
) -> Result<CompletedCall> {
	check_session_id(session_id)?;
	check_request_id(request_id)?;
	if matches!(request_id, "open" | "close") || !valid_sha256(expected_response_sha256) {
		bail!("a non-reserved original call and complete response SHA are required");
	}
	let config = runtime_config()?;
	let state = config.state_dir.clone();
	let root = state.join("weight-sessions-v1");
	let paths: Vec<PathBuf> = [
		intent_name(session_id),
		worker_name(session_id),
		call_intent_name(session_id, request_id),
		call_name(session_id, request_id),
	]
	.into_iter()
	.map(|name| root.join(name))
	.collect();
	let mut records = Vec::with_capacity(paths.len());
	for path in &paths {
		records.push(capture(path, &state).await?);
	}
	let intent: SessionIntent = envelope(&records[0])?;
	let worker: JobBinding = envelope(&records[1])?;
	let request: Value = envelope(&records[2])?;
	let binding: JobBinding = envelope(&records[3])?;
	if intent.schema != "hepta.weight.session.v1"
		|| intent.session_id != session_id
		|| intent.profile_digest != digest(&intent.profile)?
		|| config.weight_workers.get(&intent.profile_name) != Some(&intent.profile)
		|| request["session_id"] != session_id
		|| request["id"] != request_id
		|| request["op"] != "analyze"
		|| binding.schema != "hepta.weight.job-binding.v1"
		|| binding.session_id != session_id
		|| binding.host != intent.profile.host
		|| binding.request_digest != digest(&request)?
		|| worker.schema != "hepta.weight.job-binding.v1"
		|| worker.session_id != session_id
		|| worker.host != intent.profile.host
		|| worker.request_digest != digest(&intent.worker_request)?
	{
		bail!("original evaluator session, request or configured profile changed");
	}
	let package = intent
		.profile
		.worker_package_sha256
		.as_ref()
		.filter(|value| valid_sha256(value))
		.ok_or_else(|| anyhow!("evaluator requires a complete configured worker package pin"))?;
	let client =
		intent.profile.native_client.as_ref().ok_or_else(|| {
			anyhow!("evaluator requires the existing pinned native weight client")
		})?;
	let timeout = number(&request["params"], "timeout_ms")?;
	if !(1000..=intent.profile.max_request_ms).contains(&timeout) {
		bail!("original evaluator request has an invalid retained timeout");
	}
	let original = client_start(&intent, &request, request_id, timeout)?;
	let before = jobs::observe_request(original.clone())
		.await?
		.ok_or_else(|| anyhow!("original evaluator owner is unavailable; no replay"))?;
	let before = parse_unique_json(before.as_bytes())?;
	terminal(&before, &binding)?;
	let read = jobs::read_job(ProcessReadParams {
		host: binding.host.clone(),
		job_id: binding.job_id.clone(),
		stdout_offset: Some(0),
		stderr_offset: Some(0),
		limit: Some(MAX_RECEIPT_BYTES),
	})
	.await?;
	let read = parse_unique_json(read.as_bytes())?;
	if read["job_id"] != binding.job_id || read["audit_recorded"] != true {
		bail!("original evaluator read did not retain its audited original identity");
	}
	let stdout = stream(&read, &before["status"], "stdout")?;
	if stdout.is_empty() || !stream(&read, &before["status"], "stderr")?.is_empty() {
		bail!("paired evaluator receipt requires complete nonempty stdout and empty stderr");
	}
	if sha(&stdout) != expected_response_sha256 {
		bail!("complete original evaluator response SHA differs");
	}
	let response = parse_unique_json(&stdout)?;
	if response.as_object().map(|object| object.len()) != Some(3)
		|| response["id"] != request_id
		|| response["ok"] != true
		|| !response["result"].is_object()
	{
		bail!("original evaluator response is not its successful weight-protocol frame");
	}
	let after = jobs::observe_request(original)
		.await?
		.ok_or_else(|| anyhow!("original evaluator owner disappeared; no replay"))?;
	let after = parse_unique_json(after.as_bytes())?;
	terminal(&after, &binding)?;
	if before != after {
		bail!("original evaluator owner or terminal changed during receipt capture");
	}
	for (path, raw) in paths.iter().zip(&records) {
		if capture(path, &state).await? != *raw {
			bail!("original evaluator private record changed during observation");
		}
	}
	let provider = intent.worker_request["params"]["provider"]
		.as_str()
		.context("original evaluator provider missing")?;
	Ok(CompletedCall {
		request,
		response,
		response_sha256: expected_response_sha256.into(),
		request_sha256: binding.request_digest,
		profile_sha256: intent.profile_digest,
		worker_sha256: intent.profile.worker_sha256.clone(),
		worker_package_sha256: package.clone(),
		native_client_sha256: client.sha256.clone(),
		provider: provider.into(),
		memory_bytes: number(&intent.worker_request["params"], "max_memory_bytes")?,
		cpu_threads: number(&intent.worker_request["params"], "cpu_threads")?,
		job_id: binding.job_id,
		job_request_sha256: before["job"]["request_digest"]
			.as_str()
			.context("original evaluator job request missing")?
			.into(),
		job_created_unix_ms: number(&before["job"], "created_unix_ms")?,
		terminal_unix_ms: number(&before["status"], "at_unix_ms")?,
		original_launch_state: before["job"]["launch_state"]
			.as_str()
			.context("original evaluator launch observation missing")?
			.into(),
		observation_sha256: digest(&before)?,
	})
}

#[cfg(test)]
#[path = "weight_receipt_tests.rs"]
mod tests;
