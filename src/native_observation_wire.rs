// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Strict native observations using the durable jobs owner's canonical binding.
//! Terminal publication and lossless page checks originate in the qualified
//! native bridge; the request digest is owned by jobs, not recomputed here.

use crate::mcp::runtime::jobs::ProcessStartParams;
use crate::mcp::runtime::HostConfig;
use anyhow::{bail, Context, Result};
use serde_json::Value;

pub(super) fn validate_job(
	envelope: &Value,
	params: &ProcessStartParams,
	host: &HostConfig,
) -> Result<String> {
	let job = envelope
		.get("job")
		.context("runtime original job record missing")?;
	let id = job["id"]
		.as_str()
		.context("runtime original job ID missing")?;
	let expected_directory = format!("{}/jobs/{id}", host.remote_state_dir.trim_end_matches('/'));
	if !crate::mcp::runtime::config::valid_name(id)
		|| job["host"] != params.host
		|| job["idempotency_key"] != params.idempotency_key.as_deref().unwrap_or("")
		|| job["request_digest"] != super::jobs::request_digest(params)?
		|| job["ssh_target"] != host.ssh_target
		|| job["remote_job_dir"] != expected_directory
		|| job["execution_mode"] != serde_json::to_value(host.execution_mode)?
		|| job["executable"] != params.executable
		|| job["args"] != serde_json::to_value(&params.args)?
		|| job["cwd"] != serde_json::to_value(&params.cwd)?
		|| job["env_keys"] != serde_json::to_value(params.env.keys().collect::<Vec<_>>())?
	{
		bail!("runtime record is not bound to the original host and full request");
	}
	Ok(id.to_owned())
}

pub(super) fn validate_observation_envelope(envelope: &Value) -> Result<()> {
	if envelope["observation_only"] != true
		|| envelope["reused"] != true
		|| envelope["retried_launch"] != false
		|| envelope.get("launch") != Some(&Value::Null)
	{
		bail!("runtime request observation did not preserve its no-launch contract");
	}
	Ok(())
}

pub(super) fn require_job_id(value: &Value, job_id: &str) -> Result<()> {
	if value["job_id"].as_str() != Some(job_id) {
		bail!("runtime observation does not identify the original job");
	}
	Ok(())
}

#[derive(Debug, Eq, PartialEq)]
pub(super) struct PrelaunchProof {
	pub(super) request_digest: String,
	pub(super) fence_nonce: String,
	job_dir: String,
	unit: String,
}

/// A fence is a distinct publication: no process, exit status or log stream
/// existed. Never pass these flags through the real-process terminal decoder.
pub(super) fn prelaunch_proof(status: &Value, job: &Value) -> Result<Option<PrelaunchProof>> {
	let claims_prelaunch = status.get("cancel_protocol").is_some()
		|| status["result"] == "cancelled_before_launch"
		|| status["workload_submitted"] == false;
	if !claims_prelaunch {
		return Ok(None);
	}
	let job_id = job["id"].as_str().context("original job ID missing")?;
	require_job_id(status, job_id)?;
	let digest = job["request_digest"]
		.as_str()
		.context("original full request digest missing")?;
	let job_dir = job["remote_job_dir"]
		.as_str()
		.context("original job directory missing")?;
	let unit = job["unit"].as_str().context("original job unit missing")?;
	let nonce = status["fence_nonce"]
		.as_str()
		.context("prelaunch fence nonce missing")?;
	let lowercase_hex = |value: &str, size: usize| {
		value.len() == size
			&& value
				.bytes()
				.all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
	};
	if job["system_jobctl"] != false
		|| !super::jobs::supported_prelaunch_producer(
			job["start_protocol"].as_str(),
			job["start_template_sha256"].as_str(),
		) || unit != format!("hepta-runtime-job-{job_id}")
		|| !lowercase_hex(digest, 64)
		|| !lowercase_hex(nonce, 32)
		|| status["request_digest"].as_str() != Some(digest)
		|| status["job_dir"].as_str() != Some(job_dir)
		|| status["unit"].as_str() != Some(unit)
		|| status["cancel_protocol"] != "hepta.cancel-before-launch.v1"
		|| status["result"] != "cancelled_before_launch"
		|| status["state"] != "cancelled"
		|| status["outcome"] != "cancelled"
		|| status["effect_outcome"] == "unknown"
		|| status["status_authoritative"] != true
		|| status["terminal_publication_confirmed"] != true
		|| status["termination_confirmed"] != true
		|| status["workload_submitted"] != false
		|| status["automatic_retry"] != false
		|| [
			"exit_code",
			"launch_nonce",
			"terminal_publication_protocol",
			"output_complete",
			"output_durable",
			"log_bytes",
			"log_errors",
			"timed_out",
			"cancelled",
			"at_unix_ms",
			"log_synced",
			"log_truncated",
			"scratch_cleanup",
		]
		.iter()
		.any(|field| status.get(*field).is_some())
	{
		bail!("prelaunch cancellation is not a complete, separate original-job fence");
	}
	Ok(Some(PrelaunchProof {
		request_digest: digest.to_owned(),
		fence_nonce: nonce.to_owned(),
		job_dir: job_dir.to_owned(),
		unit: unit.to_owned(),
	}))
}

#[derive(Debug, Eq, PartialEq)]
pub(super) struct TerminalProof {
	pub(super) state: String,
	pub(super) exit_code: i32,
	launch_nonce: String,
	at_unix_ms: u64,
	pub(super) stdout_bytes: u64,
	pub(super) stderr_bytes: u64,
	pub(super) scratch_cleanup: Option<Value>,
}

pub(super) fn terminal_proof(status: &Value, job_id: &str) -> Result<Option<TerminalProof>> {
	require_job_id(status, job_id)?;
	let state = status["state"]
		.as_str()
		.context("runtime status state missing")?;
	if !matches!(state, "succeeded" | "failed" | "cancelled" | "timed_out")
		|| status["status_authoritative"] == false
		|| status["effect_outcome"] == "unknown"
		|| status["outcome"] == "unknown"
	{
		return Ok(None);
	}
	if status["terminal_publication_protocol"] != 1
		|| status["terminal_publication_confirmed"] != true
		|| status["output_complete"] != true
		|| status["output_durable"] != true
	{
		bail!("runtime terminal output has no complete durable publication witness");
	}
	let nonce = status["launch_nonce"]
		.as_str()
		.context("runtime launch nonce missing")?;
	if nonce.len() != 32 || !nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
		bail!("runtime terminal launch nonce invalid");
	}
	let exit_code = i32::try_from(
		status["exit_code"]
			.as_i64()
			.context("terminal exit code missing")?,
	)?;
	let timed_out = status["timed_out"]
		.as_bool()
		.context("terminal timeout flag missing")?;
	let cancelled = status["cancelled"]
		.as_bool()
		.context("terminal cancellation flag missing")?;
	let expected_state = if timed_out {
		"timed_out"
	} else if cancelled {
		"cancelled"
	} else if exit_code == 0 {
		"succeeded"
	} else {
		"failed"
	};
	if state != expected_state {
		bail!("runtime terminal state and original exit outcome disagree");
	}
	let stream_bytes = |name: &str| -> Result<u64> {
		let bytes = status["log_bytes"][name]["stored"]
			.as_u64()
			.context("terminal stored-byte count missing")?;
		if status["log_bytes"][name]["seen"].as_u64() != Some(bytes)
			|| status["log_truncated"][name] != false
			|| status["log_errors"].get(name) != Some(&Value::Null)
			|| status["log_synced"][name] != true
		{
			bail!("runtime terminal stream is incomplete, truncated or not durable");
		}
		Ok(bytes)
	};
	Ok(Some(TerminalProof {
		state: state.to_owned(),
		exit_code,
		launch_nonce: nonce.to_owned(),
		at_unix_ms: status["at_unix_ms"]
			.as_u64()
			.context("terminal publication time missing")?,
		stdout_bytes: stream_bytes("stdout")?,
		stderr_bytes: stream_bytes("stderr")?,
		scratch_cleanup: scratch_cleanup(status, job_id, nonce)?,
	}))
}

fn scratch_cleanup(status: &Value, job_id: &str, nonce: &str) -> Result<Option<Value>> {
	let Some(value) = status
		.get("scratch_cleanup")
		.filter(|value| !value.is_null())
	else {
		return Ok(None);
	};
	let removed = value["removed"]
		.as_bool()
		.context("scratch removal flag absent")?;
	let durable = value["durable"]
		.as_bool()
		.context("scratch durability flag absent")?;
	let group_stopped = value["original_process_group_stopped"]
		.as_bool()
		.context("scratch original-group observation absent")?;
	let reaped = value["original_child_reaped"]
		.as_bool()
		.context("scratch original-child wait absent")?;
	let state = value["state"]
		.as_str()
		.context("scratch cleanup state absent")?;
	if value["schema"] != "hepta.rea.engine-scratch-cleanup.v1"
		|| value["job_id"] != job_id
		|| value["launch_nonce"] != nonce
		|| value["directory"] != "engine-scratch"
		|| value["device"].as_u64().is_none()
		|| value["inode"].as_u64().is_none_or(|n| n == 0)
		|| value["worker_adopted"].as_bool().is_none()
		|| !matches!(state, "removed" | "retained" | "incomplete")
		|| (removed && !(group_stopped && reaped))
		|| (durable && !removed)
		|| (state == "removed" && !(removed && durable && group_stopped && reaped))
		|| (state == "retained" && (removed || durable))
		|| (state == "incomplete" && (!(group_stopped && reaped) || durable))
	{
		bail!("engine scratch receipt is not bound to the original owner and stopped group");
	}
	Ok(Some(value.clone()))
}

pub(super) struct ReadPage {
	pub(super) bytes: Vec<u8>,
	pub(super) next_offset: u64,
	pub(super) eof: bool,
}

pub(super) fn decode_page(
	value: &Value,
	offset: u64,
	expected_size: u64,
	limit: u64,
) -> Result<ReadPage> {
	let next_offset = value["next_offset"]
		.as_u64()
		.context("runtime output cursor missing")?;
	let eof = value["eof"]
		.as_bool()
		.context("runtime output EOF flag missing")?;
	let count = next_offset
		.checked_sub(offset)
		.context("runtime output cursor moved backward")?;
	let encoded = value["bytes_hex"]
		.as_str()
		.context("runtime lossless output bytes missing")?;
	if value["offset"].as_u64() != Some(offset)
		|| value["size"].as_u64() != Some(expected_size)
		|| next_offset > expected_size
		|| count > limit
		|| encoded.len() as u128 != u128::from(count) * 2
		|| eof != (next_offset == expected_size)
		|| (!eof && count == 0)
	{
		bail!("runtime output page does not preserve its original byte cursor and length");
	}
	let digit = |b: u8| -> Result<u8> {
		match b {
			b'0'..=b'9' => Ok(b - b'0'),
			b'a'..=b'f' => Ok(b - b'a' + 10),
			b'A'..=b'F' => Ok(b - b'A' + 10),
			_ => bail!("runtime lossless output contains invalid hex"),
		}
	};
	let bytes = encoded
		.as_bytes()
		.as_chunks::<2>()
		.0
		.iter()
		.map(|pair| Ok((digit(pair[0])? << 4) | digit(pair[1])?))
		.collect::<Result<Vec<_>>>()?;
	Ok(ReadPage {
		bytes,
		next_offset,
		eof,
	})
}

#[cfg(test)]
#[path = "native_scratch_tests.rs"]
mod scratch_tests;
