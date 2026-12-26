// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Explicit private namespace children and observation of original durable jobs.
//!
//! The default server retains its existing policy. A v4 child has a closed MCP
//! surface; the recovery child cannot allocate business effects. A route journal
//! and qualified legacy-key authority remain responsibilities of its gateway.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;
use std::time::Duration;

use super::{config, jobs, ssh};

const OBSERVER: &str = "process_observe_original_v4";
const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_REQUEST_BYTES: usize = 64 * 1024;
const MAX_BINDING_BYTES: usize = 8 * 1024;
const REMOTE_IDENTITY: &str = include_str!("operator_namespace_identity_v4.py");
static ROLE: OnceLock<Role> = OnceLock::new();

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Role {
	#[default]
	Ordinary,
	Production,
	Recovery,
}

impl Role {
	pub fn parse(value: Option<&str>) -> Result<Self> {
		match value {
			None => Ok(Self::Ordinary),
			Some("production") => Ok(Self::Production),
			Some("recovery") => Ok(Self::Recovery),
			_ => bail!("unknown operator namespace v4 role"),
		}
	}

	pub fn allows_tool(self, name: &str) -> bool {
		match self {
			Self::Ordinary => name != OBSERVER,
			Self::Production => matches!(
				name,
				"process_start" | OBSERVER | "process_status" | "process_read" | "process_wait"
			),
			Self::Recovery => matches!(
				name,
				OBSERVER | "process_status" | "process_read" | "process_wait"
			),
		}
	}

	pub fn as_str(self) -> &'static str {
		match self {
			Self::Ordinary => "ordinary",
			Self::Production => "production",
			Self::Recovery => "recovery",
		}
	}
}

/// Called once at startup, before a transport is exposed. No runtime request can
/// alter the role or transfer controller ownership to another process.
pub fn install_role(value: Option<&str>) -> Result<()> {
	let role = Role::parse(value)?;
	if role != Role::Ordinary {
		controller_identity()?;
	}
	ROLE.set(role)
		.map_err(|_| anyhow::anyhow!("operator namespace role already installed"))
}

pub fn role() -> Role {
	ROLE.get().copied().unwrap_or_default()
}

pub fn restricted() -> bool {
	role() != Role::Ordinary
}

pub fn admit_tool(name: &str) -> Result<()> {
	if !role().allows_tool(name) {
		bail!("operator namespace v4 closed dispatch allowlist refused this method");
	}
	Ok(())
}

pub fn admit_resources() -> Result<()> {
	if restricted() {
		bail!("operator namespace v4 exposes no resources or subscriptions");
	}
	Ok(())
}

#[cfg(unix)]
fn controller_identity() -> Result<Value> {
	use std::os::unix::fs::MetadataExt;
	let root = &config::runtime_config()?.state_dir;
	if !config::inventory_owner_is_current(root)? {
		bail!("original controller namespace owner is unavailable");
	}
	let metadata = std::fs::symlink_metadata(root)?;
	if !metadata.is_dir() || metadata.file_type().is_symlink() {
		bail!("controller namespace path changed");
	}
	if !config::inventory_owner_is_current(root)? {
		bail!("controller namespace owner changed during observation");
	}
	let value = json!({
		"path":root,"device":metadata.dev(),"inode":metadata.ino(),
		"uid":metadata.uid(),"mode":metadata.mode() & 0o7777
	});
	if serde_json::to_vec(&value)?.len() > MAX_BINDING_BYTES {
		bail!("controller identity exceeds its fixed binding capacity");
	}
	Ok(value)
}

#[cfg(not(unix))]
fn controller_identity() -> Result<Value> {
	bail!("operator namespace v4 requires Unix descriptor-bound ownership")
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct DirectoryId {
	device: u64,
	inode: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct RemoteIdentity {
	schema: String,
	platform: String,
	boot_session: String,
	path: String,
	device: u64,
	inode: u64,
	uid: u32,
	mode: u32,
	ancestors: Vec<DirectoryId>,
}

fn validate_remote_identity(
	value: &RemoteIdentity,
	path: &str,
	platform: config::Platform,
) -> Result<()> {
	let platform = match platform {
		config::Platform::Linux => "linux",
		config::Platform::Macos => "darwin",
	};
	if value.schema != "hepta.operator.remote-namespace.v4"
		|| value.platform != platform
		|| value.path != path
		|| value.mode != 0o700
		|| value.inode == 0
		|| value.boot_session.len() != 36
		|| value.ancestors.is_empty()
		|| value.ancestors.len() > 33
		|| serde_json::to_vec(value)?.len() > 16 * 1024
		|| value.ancestors.last()
			!= Some(&DirectoryId {
				device: value.device,
				inode: value.inode,
			}) || !value.boot_session.bytes().enumerate().all(|(index, byte)| {
		if matches!(index, 8 | 13 | 18 | 23) {
			byte == b'-'
		} else {
			byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
		}
	}) {
		bail!("unbound remote namespace identity");
	}
	Ok(())
}

async fn remote_identity(host: &config::HostConfig, path: &str) -> Result<RemoteIdentity> {
	let value: RemoteIdentity = ssh::run_isolated_python_json(
		host,
		REMOTE_IDENTITY,
		&json!({"path":path}),
		Duration::from_secs(10),
	)
	.await?;
	validate_remote_identity(&value, path, host.platform)?;
	Ok(value)
}

fn bounded_name(value: &str) -> bool {
	!value.is_empty()
		&& value.len() <= 128
		&& value != "."
		&& value != ".."
		&& value
			.bytes()
			.next()
			.is_some_and(|byte| byte.is_ascii_alphanumeric())
		&& value
			.bytes()
			.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn bound_job(
	params: &jobs::ProcessStartParams,
	host: &config::HostConfig,
	id: &str,
) -> Result<Value> {
	if !bounded_name(id) {
		bail!("bounded original native job identity required");
	}
	let job = json!({"id":id,"host":params.host,"ssh_target":host.ssh_target,
		"remote_job_dir":format!("{}/jobs/{id}",host.remote_state_dir.trim_end_matches('/')),
		"idempotency_key":params.idempotency_key,"request_digest":jobs::request_digest(params)?});
	if serde_json::to_vec(&job)?.len() > MAX_BINDING_BYTES - 1024 {
		bail!("original native job identity exceeds its fixed receipt capacity");
	}
	Ok(job)
}

fn validate_request_capacity(
	params: &jobs::ProcessStartParams,
	host: &config::HostConfig,
) -> Result<()> {
	let key = params
		.idempotency_key
		.as_deref()
		.context("original operation key required")?;
	let root = format!("{}/jobs", host.remote_state_dir.trim_end_matches('/'));
	if !bounded_name(key)
		|| !bounded_name(&params.host)
		|| serde_json::to_vec(params)?.len() > MAX_REQUEST_BYTES
		|| host.ssh_target.len() > 256
		|| serde_json::to_vec(&root)?.len() > 4096
		|| !root.starts_with('/')
		|| root.split('/').count() > 33
		|| root
			.split('/')
			.skip(1)
			.any(|part| part.is_empty() || part == "." || part == "..")
	{
		bail!("original v4 request or namespace exceeds its fixed input capacity");
	}
	// Reserve the full maximum job-id width before any native start. Receipt
	// capacity is independent of argv, environment and stdin echo amplification.
	bound_job(params, host, &"x".repeat(128))?;
	Ok(())
}

fn digest_hex(bytes: &[u8]) -> String {
	let mut hex = String::with_capacity(64);
	const HEX: &[u8; 16] = b"0123456789abcdef";
	for byte in bytes {
		hex.push(HEX[(byte >> 4) as usize] as char);
		hex.push(HEX[(byte & 15) as usize] as char);
	}
	hex
}

fn compact_receipt(
	params: &jobs::ProcessStartParams,
	host: &config::HostConfig,
	raw: &str,
	observation_only: bool,
) -> Result<Value> {
	if raw.len() > 4 * 1024 * 1024 {
		bail!("original native receipt exceeds the local parsing bound");
	}
	let value: Value = serde_json::from_str(raw)?;
	let original = value
		.get("job")
		.and_then(Value::as_object)
		.context("original native job required")?;
	let id = original
		.get("id")
		.and_then(Value::as_str)
		.context("original native job id required")?;
	let job = bound_job(params, host, id)?;
	for (field, expected) in job.as_object().context("bound job object required")? {
		if original.get(field) != Some(expected) {
			bail!("inner original native job identity differs");
		}
	}
	if original.get("executable") != Some(&json!(params.executable))
		|| original.get("args") != Some(&json!(params.args))
		|| original.get("cwd") != Some(&json!(params.cwd))
		|| original.get("env_keys") != Some(&json!(params.env.keys().collect::<Vec<_>>()))
		|| value
			.get("retried_launch")
			.is_some_and(|field| field != &json!(false))
		|| value.get("reused").is_some_and(|field| !field.is_boolean())
		|| observation_only
			&& (value.get("observation_only") != Some(&json!(true))
				|| value.get("launch") != Some(&Value::Null))
	{
		bail!("original native request fields or observation semantics differ");
	}
	let receipt = json!({"schema":"hepta.operator.bound-receipt.v4","job":job,
		"native_result_sha256":digest_hex(&Sha256::digest(raw.as_bytes())),
		"binding_only":true,"execution_state_included":false,"observation_only":observation_only,
		"reused":value.get("reused").and_then(Value::as_bool).unwrap_or(false),
		"retried_launch":false,"launch":null});
	if serde_json::to_vec(&receipt)?.len() > MAX_BINDING_BYTES {
		bail!("compact original receipt exceeds its fixed bound");
	}
	Ok(receipt)
}

pub async fn start_original(params: jobs::ProcessStartParams) -> Result<String> {
	if role() != Role::Production {
		bail!("original v4 start requires its explicit private production child");
	}
	let host = config::runtime_config()?.host(&params.host)?;
	validate_request_capacity(&params, host)?;
	let before = tokio::task::spawn_blocking(controller_identity).await??;
	// This existing entry never relaunches an existing uncertain binding. The
	// separate journal must still admit legacy key ownership before calling it.
	let raw = jobs::start_job_with_entry(params.clone(), |_| Ok(())).await?;
	let compact = compact_receipt(&params, host, &raw, false)?;
	let after = tokio::task::spawn_blocking(controller_identity).await??;
	if before != after {
		bail!("original controller changed after start; acceptance remains unknown");
	}
	Ok(serde_json::to_string(&compact)?)
}

async fn observe_inner(params: jobs::ProcessStartParams) -> Result<String> {
	let current_role = role();
	if current_role == Role::Ordinary {
		bail!("original-route observation requires an explicit private v4 child");
	}
	let host = config::runtime_config()?.host(&params.host)?;
	validate_request_capacity(&params, host)?;
	let key = params
		.idempotency_key
		.as_deref()
		.context("original operation key required")?;
	let before = tokio::task::spawn_blocking(controller_identity).await??;
	let remote_path = format!("{}/jobs", host.remote_state_dir.trim_end_matches('/'));
	let remote_before = remote_identity(host, &remote_path).await?;
	let digest = jobs::request_digest(&params)?;
	// The existing observer explicitly sets retry_launch=false. A missing record
	// is not authority to start, replay, select a new key or change generation.
	let original = jobs::observe_request(params.clone()).await?;
	let observed = original
		.map(|raw| compact_receipt(&params, host, &raw, true))
		.transpose()?;
	let remote_after = remote_identity(host, &remote_path).await?;
	let after = tokio::task::spawn_blocking(controller_identity).await??;
	if before != after || remote_before != remote_after {
		bail!("original route namespace changed during observation");
	}
	let response = serde_json::to_string(&json!({
		"schema":"hepta.operator.original-observation.v4",
		"role":current_role.as_str(),"host":params.host,"ssh_target":host.ssh_target,
		"request_key":key,"request_digest":digest,"controller_state":before,
		"remote_namespace":remote_before,"observation":observed,
		"observation_only":true,"absence_authorizes_replay":false
	}))?;
	if response.len() > MAX_RESPONSE_BYTES {
		bail!("original-route observation exceeds its fixed response bound");
	}
	Ok(response)
}

pub async fn observe_original(params: jobs::ProcessStartParams) -> Result<String> {
	tokio::time::timeout(Duration::from_secs(30), observe_inner(params))
		.await
		.context("original-route observation deadline expired; acceptance remains unknown")?
}

#[cfg(test)]
#[path = "operator_namespace_v4_tests.rs"]
mod tests;
