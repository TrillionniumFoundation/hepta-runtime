// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Target-owned operator PTYs with durable controller references and full archives.
use super::config::{runtime_config, ExecutionMode};
use super::pty::{
	require_pty_intent, retain_pty_after_audit, unknown_pty_outcome, validate_source_identity,
	LaunchMetadata, PtyReadParams, PtyRefParams, PtySourceIdentity, PtyStartParams, PtyWriteParams,
};
use super::ssh::run_python_json;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as MapMutex, OnceLock, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

static SERIAL: AtomicU64 = AtomicU64::new(1);
static START_LOCKS: OnceLock<TerminalStartLocks> = OnceLock::new();
const START_LOCK_CLEANUP_THRESHOLD: usize = 1024;
const SOURCE: &str = include_str!("terminal_host.py");

#[derive(Default)]
struct TerminalStartLocks {
	locks: MapMutex<HashMap<String, Weak<Mutex<()>>>>,
}

impl TerminalStartLocks {
	fn get(&self, id: &str) -> Result<Arc<Mutex<()>>> {
		let mut locks = self
			.locks
			.lock()
			.map_err(|_| anyhow::anyhow!("terminal start locks unavailable"))?;
		// Waiting requests own an Arc, so pruning cannot split an active identity.
		// Also prune on hot lookups after a burst, and release excessive peak capacity.
		if locks.len() >= START_LOCK_CLEANUP_THRESHOLD {
			locks.retain(|_, lock| lock.strong_count() > 0);
			let retained_capacity = locks.len().max(START_LOCK_CLEANUP_THRESHOLD);
			if locks.capacity() > retained_capacity.saturating_mul(4) {
				locks.shrink_to(retained_capacity);
			}
		}
		if let Some(lock) = locks.get(id).and_then(Weak::upgrade) {
			return Ok(lock);
		}
		let lock = Arc::new(Mutex::new(()));
		locks.insert(id.to_owned(), Arc::downgrade(&lock));
		Ok(lock)
	}
}

#[derive(Debug, Serialize, Deserialize)]
struct TerminalRecord {
	session_id: String,
	host: String,
	ssh_target: String,
	remote_state_dir: String,
	job_dir: String,
	request: Value,
	// Missing historical values remain unknown; caller source claims and the
	// measured terminal implementation identity are independent fields.
	#[serde(default)]
	created_unix_ms: Option<u128>,
	#[serde(default)]
	source_identity: Option<PtySourceIdentity>,
	#[serde(default)]
	terminal_source_sha256: Option<String>,
	#[serde(default)]
	terminal_source_scope: Option<String>,
}

const LEGACY_TERMINAL_SOURCE_SCOPE: &str = "terminal.rs+pty.rs+terminal_host.py";
const TERMINAL_SOURCE_SCOPE: &str = "terminal.rs+pty.rs+pty_inventory.rs+terminal_host.py";

fn terminal_source_digest() -> &'static str {
	static DIGEST: OnceLock<String> = OnceLock::new();
	DIGEST.get_or_init(|| {
		let mut digest = Sha256::new();
		digest.update(b"hepta-terminal-implementation-v2\0");
		for (name, bytes) in [
			("terminal.rs", include_bytes!("terminal.rs").as_slice()),
			("pty.rs", include_bytes!("pty.rs").as_slice()),
			(
				"pty_inventory.rs",
				include_bytes!("pty_inventory.rs").as_slice(),
			),
			("terminal_host.py", SOURCE.as_bytes()),
		] {
			digest.update((name.len() as u64).to_le_bytes());
			digest.update(name.as_bytes());
			digest.update((bytes.len() as u64).to_le_bytes());
			digest.update(bytes);
		}
		digest
			.finalize()
			.iter()
			.map(|byte| format!("{byte:02x}"))
			.collect()
	})
}

fn summary(record: &TerminalRecord, include_launch_metadata: bool) -> Result<Value> {
	if record.terminal_source_sha256.as_ref().is_some_and(|value| {
		value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit())
	}) {
		bail!("invalid persistent terminal source identity");
	}
	let source_scope = match (
		&record.terminal_source_sha256,
		&record.terminal_source_scope,
	) {
		(Some(_), None) => Some(LEGACY_TERMINAL_SOURCE_SCOPE),
		(Some(_), Some(scope))
			if scope == TERMINAL_SOURCE_SCOPE || scope == LEGACY_TERMINAL_SOURCE_SCOPE =>
		{
			Some(scope.as_str())
		}
		(None, None) => None,
		_ => bail!("invalid persistent terminal source measurement scope"),
	};
	let executable = include_launch_metadata
		.then(|| record.request["executable"].as_str())
		.flatten();
	let executable_bytes = executable.map_or(0, str::len);
	let executable = executable.map(|value| {
		let mut end = value.len().min(256);
		while !value.is_char_boundary(end) {
			end -= 1;
		}
		&value[..end]
	});
	let request_sha256: String = Sha256::digest(serde_json::to_vec(&record.request)?)
		.iter()
		.map(|byte| format!("{byte:02x}"))
		.collect();
	Ok(json!({
		"session_id":record.session_id, "host":record.host,
		"persistent_across_runtime_restart":true,
		"controller_intent_retained":true,
		"status":{"state":"inspect_with_pty_read"}, "status_authoritative":false,
		"created_unix_ms":record.created_unix_ms,
		"created_time_scope":record.created_unix_ms.map(|_| "controller_intent"),
		"created_time_basis":record.created_unix_ms.map(|_| "controller_launch_intent"),
		"executable":executable, "executable_truncated":executable_bytes > 256,
		"argument_count":record.request["args"].as_array().map(Vec::len),
		"request_sha256":request_sha256,
		"terminal_source_sha256":record.terminal_source_sha256,
		"source_identity_scope":source_scope,
		"arguments_included":include_launch_metadata
	}))
}

fn directory() -> Result<PathBuf> {
	Ok(runtime_config()?.state_dir.join("terminals"))
}

fn record_path(id: &str) -> Result<PathBuf> {
	if !id.starts_with("dpty-")
		|| id.len() > 96
		|| !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
	{
		bail!("invalid persistent terminal identity");
	}
	Ok(directory()?.join(format!("{id}.json")))
}

async fn load(host_name: &str, id: &str) -> Result<TerminalRecord> {
	let record: TerminalRecord = serde_json::from_slice(
		&tokio::fs::read(record_path(id)?)
			.await
			.context("unknown persistent terminal")?,
	)?;
	if record.session_id != id {
		bail!("persistent terminal identity differs from the requested receipt");
	}
	let host = runtime_config()?.host(host_name)?;
	if record.host != host_name
		|| record.ssh_target != host.ssh_target
		|| record.remote_state_dir != host.remote_state_dir
		|| host.execution_mode != ExecutionMode::Operator
	{
		bail!("terminal authority binding changed or wrong host");
	}
	Ok(record)
}

async fn rpc(record: &TerminalRecord, mut input: Value) -> Result<Value> {
	let host = runtime_config()?.host(&record.host)?;
	input["job_dir"] = json!(record.job_dir);
	input["session_id"] = json!(record.session_id);
	let code = format!(
		"HEPTA_HELPER_SOURCE = {}\nexec(HEPTA_HELPER_SOURCE)",
		serde_json::to_string(SOURCE)?
	);
	let mut output: Value = run_python_json(host, &code, &input, Duration::from_secs(25)).await?;
	if !output.is_object() {
		bail!("invalid terminal acknowledgement");
	}
	output["session_id"] = json!(record.session_id);
	output["host"] = json!(record.host);
	output["persistent_across_runtime_restart"] = json!(true);
	Ok(output)
}

fn retain_terminal_outcome(
	record: &TerminalRecord,
	operation: &str,
	remote: Result<Value>,
	requested_bytes: Option<usize>,
) -> Value {
	let mut value = match remote {
		Ok(value) if value.is_object() => value,
		_ => return unknown_pty_outcome(&record.host, &record.session_id, operation, true),
	};
	let valid = match operation {
		"start" => {
			value["reused"].is_boolean()
				&& matches!(
					value["status"]["state"].as_str(),
					Some("running" | "exited" | "lost" | "launch_unknown")
				) && value["status"]["output_complete"].is_boolean()
		}
		"write" => {
			value["bytes_written"]
				.as_u64()
				.zip(requested_bytes)
				.is_some_and(|(written, requested)| {
					written <= requested as u64
						&& value["complete"].as_bool() == Some(written == requested as u64)
				}) && value["reused"].is_boolean()
		}
		"close" => matches!(
			value["result"].as_str(),
			Some("close_requested" | "already_exited")
		),
		_ => false,
	};
	if !valid || value.get("error").is_some() {
		return unknown_pty_outcome(&record.host, &record.session_id, operation, true);
	}
	// These bindings come from the locally authorized record, never a remote ACK.
	value["host"] = json!(record.host);
	value["session_id"] = json!(record.session_id);
	value["persistent_across_runtime_restart"] = json!(true);
	value["automatic_retry"] = json!(false);
	if operation == "start"
		&& matches!(
			value["status"]["state"].as_str(),
			Some("lost" | "launch_unknown")
		) {
		value["result"] = json!("pty_outcome_unknown");
		value["outcome"] = json!("unknown");
		value["reconcile_warning"] = json!("Terminal launch acknowledgement is unavailable. Inspect this same session identity; do not create another terminal automatically.");
	}
	if operation == "close" {
		value["termination_confirmed"] = json!(false);
		if value["result"] == "already_exited" {
			// The current helper also uses this ACK for lost/launch_unknown state.
			// It is not proof that the target child actually exited.
			value["outcome"] = json!("unknown");
			value["reconcile_warning"] = json!("Terminal owner is not accepting close. Inspect this session's exit status; this acknowledgement does not confirm termination.");
		}
	}
	value
}

async fn dispatch_operation(
	record: &TerminalRecord,
	operation: &str,
	input: Value,
	requested_bytes: Option<usize>,
) -> Result<String> {
	require_pty_intent(
		super::jobs::audit_async(
			&format!("persistent_pty_{operation}_intent"),
			&record.host,
			&record.session_id,
			&json!({"phase":"intent","bytes":requested_bytes,"remote_operation_submitted":false}),
		)
		.await,
	)?;
	let result =
		retain_terminal_outcome(record, operation, rpc(record, input).await, requested_bytes);
	let completion = super::jobs::audit_async(
		&format!("persistent_pty_{operation}"),
		&record.host,
		&record.session_id,
		&json!({"phase":"result","outcome_unknown":result["outcome"]=="unknown",
			"bytes_written":result["bytes_written"],"close_requested":result["result"]=="close_requested"}),
	)
	.await;
	Ok(serde_json::to_string(&retain_pty_after_audit(
		result, completion,
	))?)
}

pub async fn start(params: &PtyStartParams) -> Result<String> {
	validate_source_identity(params.source_identity.as_ref())?;
	let host = runtime_config()?.host(&params.host)?;
	if host.execution_mode != ExecutionMode::Operator {
		bail!("persistent terminal requires an operator host");
	}
	let request = json!({"allow_detached_fallback":host.allow_detached_fallback,"executable":params.executable,"args":params.args,"cwd":params.cwd,"env":params.env,
        "rows":params.rows.unwrap_or(24).clamp(1,500), "cols":params.cols.unwrap_or(120).clamp(1,1000)});
	let id = if let Some(key) = &params.idempotency_key {
		if key.is_empty() || key.len() > 256 {
			bail!("PTY idempotency key must contain 1..256 bytes");
		}
		format!(
			"dpty-{}",
			Sha256::digest(format!("{}\0{key}", params.host).as_bytes())
				.iter()
				.map(|b| format!("{b:02x}"))
				.collect::<String>()
		)
	} else {
		let t = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
		format!(
			"dpty-{t:x}-{:x}-{:x}",
			std::process::id(),
			SERIAL.fetch_add(1, Ordering::Relaxed)
		)
	};
	// Serialize only this durable identity. A slow target must not stall starts
	// on unrelated hosts or terminals; equal keys still share the full intent/RPC.
	let start_lock = START_LOCKS
		.get_or_init(TerminalStartLocks::default)
		.get(&id)?;
	let _guard = start_lock.lock().await;
	let path = record_path(&id)?;
	if tokio::fs::try_exists(&path).await? {
		let record = load(&params.host, &id).await?;
		let mut compare = request.clone();
		compare["session_id"] = json!(id);
		validate_start_retry(&record, &compare, &params.source_identity)?;
		return dispatch_operation(
			&record,
			"start",
			json!({"op":"start","request":record.request}),
			None,
		)
		.await;
	}
	tokio::fs::create_dir_all(directory()?).await?;
	let mut req = request;
	req["session_id"] = json!(id);
	let record = TerminalRecord {
		session_id: id.clone(),
		host: params.host.clone(),
		ssh_target: host.ssh_target.clone(),
		remote_state_dir: host.remote_state_dir.clone(),
		job_dir: format!("{}/terminals/{id}", host.remote_state_dir),
		request: req,
		created_unix_ms: Some(
			u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())
				.context("terminal creation time exceeds JSON range")?
				.into(),
		),
		source_identity: params.source_identity.clone(),
		terminal_source_sha256: Some(terminal_source_digest().to_owned()),
		terminal_source_scope: Some(TERMINAL_SOURCE_SCOPE.to_owned()),
	};
	// Durable intent precedes remote effects. A transport failure can be reconciled
	// using the same key rather than creating a second terminal.
	use tokio::io::AsyncWriteExt;
	let mut file = tokio::fs::OpenOptions::new()
		.write(true)
		.create_new(true)
		.open(&path)
		.await?;
	#[cfg(unix)]
	{
		use std::os::unix::fs::PermissionsExt;
		file.set_permissions(std::fs::Permissions::from_mode(0o600))
			.await?;
	}
	file.write_all(&serde_json::to_vec(&record)?).await?;
	file.sync_all().await?;
	dispatch_operation(
		&record,
		"start",
		json!({"op":"start","request":record.request}),
		None,
	)
	.await
}

fn validate_start_retry(
	record: &TerminalRecord,
	request: &Value,
	source_identity: &Option<PtySourceIdentity>,
) -> Result<()> {
	if *request != record.request || *source_identity != record.source_identity {
		bail!("terminal key is already bound to a different request or source identity");
	}
	Ok(())
}

fn retain_read_outcome(record: &TerminalRecord, remote: Result<Value>) -> Result<Value> {
	match remote {
		Ok(mut value)
			if value.is_object()
				&& value.get("error").is_none()
				&& value["text"].is_string()
				&& value["output_complete"].is_boolean()
				&& value["offset"]
					.as_u64()
					.zip(value["next_offset"].as_u64())
					.is_some_and(|(offset, next)| next >= offset)
				&& matches!(
					value["status"]["state"].as_str(),
					Some("running" | "exited" | "lost" | "launch_unknown")
				) =>
		{
			value["host"] = json!(record.host);
			value["session_id"] = json!(record.session_id);
			value["controller_intent_retained"] = json!(true);
			Ok(value)
		}
		_ => {
			// The controller writes its intent before dispatch. Discovery can
			// therefore precede target creation, or survive a missing target ACK.
			// Preserve that known identity without guessing whether launch occurred.
			let mut value = unknown_pty_outcome(&record.host, &record.session_id, "read", true);
			value["controller_intent_retained"] = json!(true);
			value["status_authoritative"] = json!(false);
			value["status"] = json!({"state":"target_observation_unavailable"});
			value["output_complete"] = json!(false);
			value["reconcile_warning"] = json!("The controller retains this launch intent, but the target terminal could not be observed. Keep this host and session identity; inspect again or reconcile the exact original start request. This result does not confirm that a target process was created or exited.");
			// Keep the existing tool-error result; the JSON body adds a stable
			// identity and unknown observation without turning a failed read
			// into a successful empty page.
			Err(anyhow::anyhow!(serde_json::to_string(&value)?))
		}
	}
}

pub async fn read(params: &PtyReadParams) -> Result<String> {
	let record = load(&params.host, &params.session_id).await?;
	let remote = rpc(
		&record,
		json!({"op":"read","offset":params.offset,"limit":params.limit,"raw_bytes":params.raw_bytes}),
	)
	.await;
	Ok(serde_json::to_string(&retain_read_outcome(
		&record, remote,
	)?)?)
}

pub async fn write(params: &PtyWriteParams) -> Result<String> {
	if params.data.len() > 65536 {
		bail!("PTY input exceeds 64 KiB");
	}
	if params
		.request_id
		.as_ref()
		.is_some_and(|key| key.is_empty() || key.chars().count() > 128)
	{
		bail!("invalid PTY input request identity");
	}
	let record = load(&params.host, &params.session_id).await?;
	dispatch_operation(
		&record,
		"write",
		json!({"op":"write","data":params.data,"request_id":params.request_id}),
		Some(params.data.len()),
	)
	.await
}

pub async fn close(params: &PtyRefParams) -> Result<String> {
	let record = load(&params.host, &params.session_id).await?;
	dispatch_operation(&record, "close", json!({"op":"close"}), None).await
}

pub async fn list(
	host_name: Option<&str>,
	after: Option<&str>,
	limit: usize,
	include_launch_metadata: bool,
) -> Result<(Vec<Value>, bool)> {
	if !tokio::fs::try_exists(directory()?).await? {
		return Ok((Vec::new(), false));
	}
	let mut entries = tokio::fs::read_dir(directory()?).await?;
	let mut ids = Vec::new();
	while let Some(entry) = entries.next_entry().await? {
		let name = entry.file_name().to_string_lossy().into_owned();
		if let Some(id) = name.strip_suffix(".json") {
			if after.is_none_or(|a| id > a) {
				ids.push(id.to_owned());
			}
		}
	}
	ids.sort();
	let mut values = Vec::new();
	for id in ids {
		let record: TerminalRecord =
			serde_json::from_slice(&tokio::fs::read(record_path(&id)?).await?)?;
		if record.session_id != id {
			bail!("persistent terminal record identity mismatch");
		}
		if host_name.is_some_and(|h| h != record.host) {
			continue;
		}
		if values.len() == limit {
			return Ok((values, true));
		}
		if record.session_id != id {
			bail!("persistent terminal inventory identity does not match its record");
		}
		// Discovery stays local: disconnected hosts cannot stall listing.
		values.push(inventory_row(&record, include_launch_metadata)?);
	}
	Ok((values, false))
}

fn inventory_row(record: &TerminalRecord, include_launch_metadata: bool) -> Result<Value> {
	let mut row = summary(record, include_launch_metadata)?;
	if include_launch_metadata {
		// Project named fields: the request also holds environment secrets, and
		// private target paths must never be returned with command metadata.
		let metadata = LaunchMetadata {
			executable: record.request["executable"]
				.as_str()
				.context("persistent terminal executable unavailable")?
				.to_owned(),
			args: serde_json::from_value(record.request["args"].clone())
				.context("persistent terminal arguments unavailable")?,
			cwd: serde_json::from_value(record.request["cwd"].clone())
				.context("persistent terminal cwd unavailable")?,
			source_identity: record.source_identity.clone(),
		};
		row["launch_metadata"] = metadata.projection();
	}
	Ok(row)
}

#[cfg(test)]
#[path = "terminal_tests.rs"]
mod tests;
