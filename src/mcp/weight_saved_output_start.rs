// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! One narrow host route to the frozen three-buffer bridge.
//!
//! The existing durable process owner retains execution policy, fencing, logs,
//! cancellation and idempotency. This module does not load or evaluate HIA.

use std::collections::BTreeMap;
use std::future::Future;

use anyhow::{bail, Result};
use rmcp::schemars;
use serde::Deserialize;

use super::runtime::{config, jobs, Platform};
use super::weight_config::{absolute_normal_path, valid_sha256};

const BOOTSTRAP: &str = include_str!("weight_saved_output/start_bootstrap_v1.py");
const BRIDGE_RELATIVE: &str = "qualification/weight_saved_output_v1/bridge_once.py";
const BUNDLE_RELATIVE: &str = "qualification/weight_saved_output_v1/BUNDLE.json";
const BUNDLE_MEMBERS: &[&str] = &[
	BRIDGE_RELATIVE,
	"qualification/weight_saved_output_v1/contract.py",
	"qualification/weight_saved_output_v1/native_observer.py",
	"qualification/weight_saved_output_v1/qualified_v412.image.bin",
	"qualification/weight_saved_output_v1/reference.py",
	"qualification/weight_saved_output_v1/verify_buffers.py",
	"src/mcp/weight_saved_output/ABI.v1.json",
	"src/mcp/weight_saved_output/w3a_saved_output_transaction_v1.hepta",
];
const CACHE_NAME: &str = ".saved-output-source-cache-disabled-v1";
const MAX_PATH_BYTES: usize = 4096;
const WALL_SECONDS: u64 = 180;
const MEMORY_BYTES: u64 = 768 * 1024 * 1024;

#[derive(Debug, Clone, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StartParams {
	/// Configured Linux host name, never a raw SSH address.
	pub host: String,
	/// Explicit absolute interpreter, admitted by the existing host policy.
	/// Its resolved identity must also match the independently prepared host context.
	/// This wrapper is not a pre-execution authenticator of an arbitrary executable.
	pub python_executable: String,
	/// Absolute, independently staged checkout containing the exact frozen v415 bundle.
	pub repository_root: String,
	/// Absolute existing REQUEST.json in an owned mode-0700 event-parent directory.
	/// The bridge creates only its new event/ child; no existing event may be retried.
	pub request_path: String,
	/// Complete lowercase SHA-256 of REQUEST.json, frozen before this call.
	pub expected_request_sha256: String,
	/// Stable key for this exact logical event. An uncertain launch is observed using
	/// process_status/read; this route never relaunches an existing owner binding.
	pub idempotency_key: String,
}

fn remote_absolute(path: &str) -> bool {
	absolute_normal_path(path)
		&& path.len() <= MAX_PATH_BYTES
		&& path.starts_with('/')
		&& path != "/"
		&& path
			.split('/')
			.skip(1)
			.all(|part| !part.is_empty() && part != "." && part != "..")
		&& !path.bytes().any(|byte| byte.is_ascii_control())
}

fn under(path: &str, root: &str) -> bool {
	path == root || path.starts_with(&format!("{root}/"))
}

/// Construct the complete owner request without I/O or execution.
fn process_params(params: &StartParams) -> Result<jobs::ProcessStartParams> {
	if !config::valid_name(&params.host) {
		bail!("saved-output start requires a configured host name");
	}
	for path in [
		&params.python_executable,
		&params.repository_root,
		&params.request_path,
	] {
		if !remote_absolute(path) {
			bail!("saved-output paths must be bounded absolute canonical spellings");
		}
	}
	let job_root = params
		.request_path
		.strip_suffix("/REQUEST.json")
		.filter(|root| remote_absolute(root))
		.ok_or_else(|| anyhow::anyhow!("saved-output request basename must be REQUEST.json"))?;
	if under(job_root, &params.repository_root)
		|| under(&params.repository_root, job_root)
		|| under(&params.python_executable, job_root)
	{
		bail!("saved-output writable job root must not overlap its source or interpreter");
	}
	if !valid_sha256(&params.expected_request_sha256)
		|| params
			.expected_request_sha256
			.bytes()
			.all(|byte| byte == b'0')
	{
		bail!("saved-output request requires a nonzero complete lowercase SHA-256");
	}
	if params.idempotency_key.trim().is_empty()
		|| params.idempotency_key.len() > 256
		|| params
			.idempotency_key
			.bytes()
			.any(|byte| byte.is_ascii_control())
	{
		bail!("saved-output idempotency key must contain 1..256 nonblank non-control bytes");
	}
	Ok(jobs::ProcessStartParams {
		host: params.host.clone(),
		executable: params.python_executable.clone(),
		args: vec![
			"-I".into(),
			"-S".into(),
			"-B".into(),
			"-X".into(),
			format!("pycache_prefix={job_root}/{CACHE_NAME}"),
			"-c".into(),
			BOOTSTRAP.into(),
			params.repository_root.clone(),
			params.request_path.clone(),
			params.expected_request_sha256.clone(),
		],
		cwd: Some(job_root.to_owned()),
		env: BTreeMap::from([("LANG".into(), "C".into()), ("LC_ALL".into(), "C".into())]),
		stdin: None,
		timeout_seconds: Some(WALL_SECONDS),
		idempotency_key: Some(params.idempotency_key.clone()),
		nice: Some(10),
		cpu_quota_percent: Some(100),
		memory_max_bytes: Some(MEMORY_BYTES),
	})
}

fn fixed_read_paths(
	params: &StartParams,
	process: &jobs::ProcessStartParams,
) -> Result<Vec<String>> {
	let cwd = process
		.cwd
		.as_deref()
		.ok_or_else(|| anyhow::anyhow!("saved-output prepared cwd missing"))?;
	let mut paths: Vec<_> = BUNDLE_MEMBERS
		.iter()
		.copied()
		.chain(std::iter::once(BUNDLE_RELATIVE))
		.map(|relative| format!("{}/{relative}", params.repository_root))
		.collect();
	paths.extend(
		[
			"REQUEST.json",
			"packet.bin",
			"PACKET_CUSTODY.json",
			"HOST_CONTEXT.json",
		]
		.into_iter()
		.map(|name| format!("{cwd}/{name}")),
	);
	Ok(paths)
}

fn protected_output_descendant(event: &str, protected: &[String]) -> bool {
	protected.iter().any(|prefix| under(prefix, event))
}

fn check_route_policy(params: &StartParams, process: &jobs::ProcessStartParams) -> Result<()> {
	let host = config::runtime_config()?.host(&params.host)?;
	if host.platform != Platform::Linux {
		bail!("saved-output owned-buffer bridge requires a configured Linux host");
	}
	// Preserve process policy and additionally check every fixed package/input
	// path. Dynamic system files in HOST_CONTEXT retain the independently admitted
	// process/host-context scope; this is not a per-path controller audit of them.
	config::check_execution(
		&params.host,
		&process.executable,
		&process.args,
		process.cwd.as_deref(),
		false,
	)?;
	config::check_environment(&params.host, &process.env)?;
	for path in fixed_read_paths(params, process)? {
		config::check_remote_path(&params.host, &path, false, false, false)?;
	}
	let cwd = process
		.cwd
		.as_deref()
		.ok_or_else(|| anyhow::anyhow!("saved-output prepared cwd missing"))?;
	let event = format!("{cwd}/event");
	config::check_remote_write(&params.host, &event)?;
	// Parent-directory admission must not bypass a separately protected output
	// descendant. Refuse the entire event before asking the owner to launch.
	if protected_output_descendant(&event, &host.protected_path_prefixes) {
		bail!("saved-output event contains a protected output subtree");
	}
	Ok(())
}

/// The FnOnce seam permits a no-process functional test of one delegation and
/// exact return/error preservation. It never interprets the owner's receipt.
async fn delegate_once<F, Fut>(params: jobs::ProcessStartParams, owner: F) -> Result<String>
where
	F: FnOnce(jobs::ProcessStartParams) -> Fut,
	Fut: Future<Output = Result<String>>,
{
	owner(params).await
}

/// Return the original durable-owner response, not a native completion verdict.
pub async fn start(params: StartParams) -> Result<String> {
	let process = process_params(&params)?;
	check_route_policy(&params, &process)?;
	delegate_once(process, |request| {
		// Existing owner enforces original identity and disables relaunch of an
		// uncertain binding. No alternative transport, fallback or new supervisor.
		jobs::start_job_with_entry(request, |_| Ok(()))
	})
	.await
}

#[cfg(test)]
#[path = "weight_saved_output_start_tests.rs"]
mod tests;
