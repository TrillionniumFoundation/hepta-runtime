// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Durable original native results for three reviewed credential-free DTO tools.
//! Request parameters, caller-selected identities, arbitrary output and errors are never stored.
use crate::utils::json_size::serialized_json_size;
use anyhow::{anyhow, bail, Result};
use rmcp::{
	model::{CallToolResponse, CallToolResult, ErrorData, MetaObject},
	schemars,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
	collections::{HashSet, VecDeque},
	fs::File,
	io::{Read, Write},
	path::{Path, PathBuf},
	sync::{Arc, Condvar, Mutex, OnceLock},
};

use super::{
	config::runtime_config,
	request_audit::{self, trace, RequestIdentity},
};

#[cfg(test)]
const MAX_GLOBAL: usize = 512;
const MAX_RESULT_BYTES: usize = 64 * 1024;
const MAX_RECORD_BYTES: usize = 96 * 1024;
const MAX_PAGE_BYTES: usize = 64 * 1024;
const STORE_NAME: &str = "request-results";
const ARCHIVE_STORE_NAME: &str = "request-results-v2";
const ARCHIVE_NAME: &str = "archive";
const ARCHIVE_ANCHOR: &str = ".request-results-v2-anchor.json";
const ARCHIVE_MARKER: &str = ".request-results-v2.json";
pub const ID_META: &str = "io.hepta.runtime/request-v8";
pub const ACK_META: &str = "io.hepta.runtime/retention-v8";
static STORE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
#[cfg(unix)]
static ARCHIVE_PUBLICATION_LOCK: OnceLock<std::sync::RwLock<()>> = OnceLock::new();
static RECORD_LOCKS: OnceLock<RecordLocks> = OnceLock::new();
type AnchorCache = VecDeque<(AnchorStamp, Arc<CachedAnchor>)>;
static ANCHOR_CACHE: OnceLock<Mutex<AnchorCache>> = OnceLock::new();
static POLICY_BINDING: OnceLock<String> = OnceLock::new();

#[derive(Debug, Clone, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RequestStatusParams {
	/// Exact server-generated request id from response metadata or owned history.
	pub request_id: String,
}
#[derive(Debug, Clone, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RequestResultParams {
	/// Exact server-generated request id; never a process id or caller-selected owner.
	pub request_id: String,
	/// Independent byte offset into the immutable original native result JSON; default 0.
	#[serde(default)]
	pub offset: Option<u32>,
	/// At most 16384 original bytes per page; default 16384.
	#[serde(default)]
	pub limit: Option<u16>,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum ResultState {
	Unknown,
	Stored,
	Overflow,
	RefusedDto,
	NotCompleted,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Record {
	request_id: String,
	owner: String,
	tool_name: String,
	accepted_unix_ms: u128,
	policy_binding: String,
	state: ResultState,
	payload_base64: Option<String>,
	payload_bytes: Option<usize>,
	payload_sha256: Option<String>,
}
pub struct ResultIntent {
	directory: File,
	store: File,
	root: PathBuf,
	record: Record,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct DirectoryIdentity {
	device: u64,
	inode: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ArchiveAnchor {
	schema: u8,
	root: DirectoryIdentity,
	legacy: DirectoryIdentity,
	store: DirectoryIdentity,
	archive: DirectoryIdentity,
	shards: Vec<DirectoryIdentity>,
}

struct ArchiveStore {
	archive: File,
	anchor: Arc<CachedAnchor>,
}

struct CachedAnchor {
	anchor: ArchiveAnchor,
	sha256: String,
}

#[derive(PartialEq, Eq)]
struct AnchorStamp {
	device: u64,
	inode: u64,
	length: u64,
	modified: (i64, i64),
	changed: (i64, i64),
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ArchiveMarker {
	schema: u8,
	anchor_sha256: String,
}

pub fn eligible(tool: &str) -> bool {
	matches!(tool, "host_list" | "host_health" | "effective_config")
}
fn valid_id(value: &str) -> bool {
	value.len() == 64
		&& value
			.bytes()
			.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn valid_tool(value: &str) -> bool {
	matches!(value, "host_list" | "host_health" | "effective_config")
}
fn store_lock() -> Result<std::sync::MutexGuard<'static, ()>> {
	STORE_LOCK
		.get_or_init(|| Mutex::new(()))
		.lock()
		.map_err(|_| anyhow!("result state unavailable"))
}
// Readers must not observe the final marker before its bytes are durable, or
// the anchor while its temporary hard link still exists. These guards cover
// only metadata publication; independent result records retain their own locks.
// Release every read guard before acquiring STORE_LOCK. Writers never call a
// guarded reader while holding the publication write guard.
#[cfg(unix)]
fn archive_publication_read() -> Result<std::sync::RwLockReadGuard<'static, ()>> {
	ARCHIVE_PUBLICATION_LOCK
		.get_or_init(|| std::sync::RwLock::new(()))
		.read()
		.map_err(|_| anyhow!("result archive publication unavailable"))
}
#[cfg(unix)]
fn archive_publication_write() -> Result<std::sync::RwLockWriteGuard<'static, ()>> {
	ARCHIVE_PUBLICATION_LOCK
		.get_or_init(|| std::sync::RwLock::new(()))
		.write()
		.map_err(|_| anyhow!("result archive publication unavailable"))
}

#[derive(Default)]
struct RecordLockState {
	active: HashSet<String>,
	poisoned: HashSet<String>,
}
#[derive(Default)]
struct RecordLocks {
	state: Mutex<RecordLockState>,
	changed: Condvar,
}
struct RecordGuard {
	locks: &'static RecordLocks,
	id: String,
}
impl Drop for RecordGuard {
	fn drop(&mut self) {
		let mut state = self
			.locks
			.state
			.lock()
			.unwrap_or_else(std::sync::PoisonError::into_inner);
		state.active.remove(&self.id);
		if std::thread::panicking() {
			state.poisoned.insert(self.id.clone());
		}
		drop(state);
		self.locks.changed.notify_all();
	}
}
fn record_lock(id: &str) -> Result<RecordGuard> {
	if !valid_id(id) {
		bail!("invalid retained result identity");
	}
	trace::measure("result_record_lock", 1, None, || {
		let locks = RECORD_LOCKS.get_or_init(RecordLocks::default);
		let mut state = locks
			.state
			.lock()
			.map_err(|_| anyhow!("result state unavailable"))?;
		loop {
			if state.poisoned.contains(id) {
				bail!("result state unavailable");
			}
			if !state.active.contains(id) {
				state.active.insert(id.to_owned());
				return Ok(RecordGuard {
					locks,
					id: id.to_owned(),
				});
			}
			state = locks
				.changed
				.wait(state)
				.map_err(|_| anyhow!("result state unavailable"))?;
		}
	})
}

fn new_id() -> Result<String> {
	let mut data = [0u8; 32];
	File::open("/dev/urandom")?.read_exact(&mut data)?;
	Ok(data.iter().map(|b| format!("{b:02x}")).collect())
}
fn digest(data: &[u8]) -> String {
	Sha256::digest(data)
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect()
}
fn policy_binding_for<T: Serialize + ?Sized>(config: &T) -> Result<String> {
	let mut hash = Sha256::new();
	hash.update(b"hepta-runtime/result-policy/v1\0");
	hash.update(serde_json::to_vec(config)?);
	Ok(hash.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

fn cached_policy_binding(
	cache: &OnceLock<String>,
	compute: impl FnOnce() -> Result<String>,
) -> Result<String> {
	if let Some(binding) = cache.get() {
		return Ok(binding.clone());
	}
	// A failure leaves the cell empty. Racing first successes are equivalent
	// because the production configuration is immutable for this process.
	let binding = compute()?;
	Ok(cache.get_or_init(|| binding).clone())
}

pub(crate) fn policy_binding() -> Result<String> {
	// RuntimeConfig is held in a OnceLock and has no reload or mutation path.
	// Cache only its successful digest; all storage/identity checks still run.
	let config = runtime_config()?;
	cached_policy_binding(&POLICY_BINDING, || policy_binding_for(config))
}
fn base64(data: &[u8]) -> String {
	const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
	for row in data.chunks(3) {
		let n = ((row[0] as u32) << 16)
			| ((row.get(1).copied().unwrap_or(0) as u32) << 8)
			| row.get(2).copied().unwrap_or(0) as u32;
		out.push(ALPHABET[((n >> 18) & 63) as usize] as char);
		out.push(ALPHABET[((n >> 12) & 63) as usize] as char);
		out.push(if row.len() > 1 {
			ALPHABET[((n >> 6) & 63) as usize] as char
		} else {
			'='
		});
		out.push(if row.len() > 2 {
			ALPHABET[(n & 63) as usize] as char
		} else {
			'='
		});
	}
	out
}
fn unbase64(text: &str) -> Result<Vec<u8>> {
	if text.len() > MAX_RESULT_BYTES.div_ceil(3) * 4 || !text.len().is_multiple_of(4) {
		bail!("retained bytes refused");
	}
	fn value(b: u8) -> Option<u32> {
		match b {
			b'A'..=b'Z' => Some((b - b'A') as u32),
			b'a'..=b'z' => Some((b - b'a' + 26) as u32),
			b'0'..=b'9' => Some((b - b'0' + 52) as u32),
			b'+' => Some(62),
			b'/' => Some(63),
			_ => None,
		}
	}
	let mut output = Vec::new();
	for row in text.as_bytes().as_chunks::<4>().0 {
		let a = value(row[0]).ok_or_else(|| anyhow!("retained bytes refused"))?;
		let b = value(row[1]).ok_or_else(|| anyhow!("retained bytes refused"))?;
		let c = if row[2] == b'=' {
			0
		} else {
			value(row[2]).ok_or_else(|| anyhow!("retained bytes refused"))?
		};
		let d = if row[3] == b'=' {
			0
		} else {
			value(row[3]).ok_or_else(|| anyhow!("retained bytes refused"))?
		};
		let n = (a << 18) | (b << 12) | (c << 6) | d;
		output.push((n >> 16) as u8);
		if row[2] != b'=' {
			output.push((n >> 8) as u8);
		}
		if row[3] != b'=' {
			output.push(n as u8);
		}
	}
	if output.len() > MAX_RESULT_BYTES || base64(&output) != text {
		bail!("retained bytes refused");
	}
	Ok(output)
}
fn keys(value: &Value, expected: &[&str]) -> bool {
	value.as_object().is_some_and(|m| {
		m.len() == expected.len() && expected.iter().all(|key| m.contains_key(*key))
	})
}
fn safe_configured_module_capabilities(value: &Value) -> bool {
	use crate::mcp::hia_provider::SelfhostModuleProfile;
	value.as_array().is_some_and(|profiles| {
		profiles.iter().all(|profile| {
			keys(
				profile,
				&[
					"profile",
					"available_in_current_source_pair",
					"unavailable_reason",
					"installed_identity_verified",
					"target_probe_performed",
				],
			)
		}) && serde_json::to_value(SelfhostModuleProfile::source_capabilities())
			.is_ok_and(|expected| value == &expected)
	})
}

fn safe_configured_ordinary_execution(value: &Value, mode: &str) -> bool {
	let tools_match = match mode {
		"macos-arm64-scalar-executable" => {
			value["tools"] == json!(crate::mcp::hia_contract::MACOS_SCALAR_TOOLS)
		}
		"linux-owned-native-v1" => {
			value["tools"] == json!(crate::mcp::hia_contract::LINUX_OWNED_TOOLS)
				|| value["tools"]
					== json!([
						"hia_describe",
						"hia_read",
						"hia_slot_status",
						"hia_owned_observe"
					])
		}
		_ => false,
	};
	keys(
		value,
		&[
			"execution_mode",
			"tools",
			"source_availability_only",
			"linux_cgroup_limits",
			"detached_descendant_containment",
			"native_execution_qualified",
		],
	) && tools_match
		&& value["execution_mode"] == mode
		&& value["source_availability_only"] == true
		&& value["linux_cgroup_limits"] == false
		&& value["detached_descendant_containment"] == false
		&& value["native_execution_qualified"] == false
}

fn safe_configured_hia_shape(hia: &Value) -> bool {
	use crate::mcp::hia_provider::SelfhostModuleProfile;
	let terminal = hia.get("terminal_deployment");
	let ordinary = hia.get("ordinary_execution");
	let mut allowed = vec![
		"scope",
		"host",
		"registered_contract",
		"worker_probe_performed",
		"installed_identity_verified",
		"selected_profiles",
	];
	if ordinary.is_some() {
		allowed.push("ordinary_execution");
	} else {
		allowed.push("module_profiles");
	}
	if terminal.is_some() {
		allowed.push("terminal_deployment");
	}
	let contract_matches = match hia["registered_contract"].as_str() {
		Some("default" | "c703-native-v1") => {
			ordinary.is_none() && safe_configured_module_capabilities(&hia["module_profiles"])
		}
		Some(mode @ ("macos-arm64-scalar-executable" | "linux-owned-native-v1")) => {
			!crate::mcp::hia_contract::C703_CONTRACT_SELECTED
				&& terminal.is_none()
				&& ordinary.is_some_and(|value| safe_configured_ordinary_execution(value, mode))
				&& [
					"worker_release",
					"native_helpers",
					"selfhost_compiler",
					"selfhost_delivery",
					"selfhost_execution",
				]
				.iter()
				.all(|field| hia["selected_profiles"][*field] == false)
				&& [
					"selfhost_module",
					"scalar_call_execution",
					"typed_scalar_workspace",
					"complete_pipeline_source",
					"hosted_scalar_object",
					"hosted_scalar_object_owner",
					"hosted_scalar_object_proof",
				]
				.iter()
				.all(|field| hia["selected_profiles"][*field].is_null())
		}
		_ => false,
	};
	keys(hia, &allowed)
		&& contract_matches
		&& serde_json::from_value::<Option<SelfhostModuleProfile>>(
			hia["selected_profiles"]["selfhost_module"].clone(),
		)
		.is_ok()
		&& terminal.is_none_or(|selection| {
			hia["selected_profiles"]["worker_release"] == true
				&& safe_configured_terminal_shape(selection)
		}) && hia["scope"] == "configured_profile_only"
		&& hia["worker_probe_performed"] == false
		&& hia["installed_identity_verified"] == false
		&& keys(
			&hia["selected_profiles"],
			&[
				"worker_release",
				"native_helpers",
				"selfhost_compiler",
				"selfhost_module",
				"selfhost_delivery",
				"selfhost_execution",
				"scalar_call_execution",
				"typed_scalar_workspace",
				"complete_pipeline_source",
				"hosted_scalar_object",
				"hosted_scalar_object_owner",
				"hosted_scalar_object_proof",
			],
		)
}

fn safe_configured_android_shape(value: &Value) -> bool {
	keys(
		value,
		&[
			"profile",
			"mode",
			"scope",
			"default_hia_contract_changed",
			"device_execution_qualified",
			"restart_business_retry",
		],
	) && value["profile"] == super::android_scalar_runtime::PROFILE
		&& matches!(
			value["mode"].as_str(),
			Some("fresh" | "observe_only" | "resume_one_call")
		) && value["scope"] == "configured_finite_device_adapter_only"
		&& value["default_hia_contract_changed"] == false
		&& value["device_execution_qualified"] == false
		&& value["restart_business_retry"] == false
}

fn safe_configured_native_read_shape(value: &Value) -> bool {
	use crate::mcp::hia_native_read_contract::ReadLimits;
	let terminal = value.get("terminal_deployment");
	let limits = ReadLimits::original();
	let mut allowed = vec![
		"scope",
		"host",
		"implementation",
		"subject_schema",
		"tools",
		"artifact_resource_read",
		"request_bytes",
		"native_process_seconds",
		"worker_probe_performed",
		"installed_identity_verified",
	];
	if terminal.is_some() {
		allowed.push("terminal_deployment");
	}
	keys(value, &allowed)
		&& value["scope"] == "configured_profile_only"
		&& value["host"]
			.as_str()
			.is_some_and(super::config::valid_name)
		&& value["implementation"] == "native-hia-read"
		&& value["subject_schema"] == "hepta.hia.worker-release-subject.v2"
		&& value["tools"] == json!(["hia_read"])
		&& value["artifact_resource_read"] == true
		&& value["request_bytes"] == limits.request_bytes
		&& value["native_process_seconds"] == limits.native_process_seconds
		&& value["worker_probe_performed"] == false
		&& value["installed_identity_verified"] == false
		&& terminal.is_none_or(safe_configured_terminal_shape)
}

fn safe_configured_terminal_shape(value: &Value) -> bool {
	use super::hia_release_terminal_profile::Profile;
	let Ok(profile) = serde_json::from_value::<Profile>(value["profile"].clone()) else {
		return false;
	};
	let scope = profile.manager_scope();
	keys(
		value,
		&[
			"scope",
			"profile",
			"manager_scope",
			"required_platform",
			"required_architecture",
			"required_execution_mode",
			"immutable_worker_release_required",
			"original_release_ledger_required",
			"same_boot_only",
			"installed_gateway_required",
			"job_observation_pool_compatible",
			"lsm_execution_permission_required",
			"target_prerequisites_observed",
			"sealed_execution_qualified",
			"whole_business_worker_qualified",
		],
	) && value["scope"] == "configured_terminal_requirements_only"
		&& serde_json::to_value(scope).is_ok_and(|expected| value["manager_scope"] == expected)
		&& value["required_platform"] == "linux"
		&& value["required_architecture"] == "x86_64"
		&& value["required_execution_mode"] == "operator"
		&& value["immutable_worker_release_required"] == true
		&& value["original_release_ledger_required"] == true
		&& value["same_boot_only"] == true
		&& value["installed_gateway_required"] == profile.requires_installed_gateway()
		&& value["job_observation_pool_compatible"] == scope.is_none()
		&& value["lsm_execution_permission_required"] == true
		&& value["target_prerequisites_observed"] == false
		&& value["sealed_execution_qualified"] == false
		&& value["whole_business_worker_qualified"] == false
}

// Retention compares the full result with the production projection before shape checks.
// A configured profile never proves a worker probe, deployment, or installed identity.
pub(super) fn safe_effective_config_summary(parsed: &Value, expected: &Value) -> bool {
	let hia = parsed.get("hia_worker");
	let native_read = parsed.get("hia_native_read");
	let android = parsed.get("android_scalar");
	let mut summary_keys = vec![
		"schema",
		"scope",
		"semantics",
		"redaction",
		"policy_mutation_supported",
		"target_probe_performed",
		"controller",
		"hosts",
		"limits",
	];
	if hia.is_some() {
		summary_keys.push("hia_worker");
	}
	if native_read.is_some() {
		summary_keys.push("hia_native_read");
	}
	if android.is_some() {
		summary_keys.push("android_scalar");
	}
	if parsed != expected
		|| (hia.is_some() && native_read.is_some())
		|| !hia.is_none_or(safe_configured_hia_shape)
		|| !native_read.is_none_or(safe_configured_native_read_shape)
		|| !android.is_none_or(safe_configured_android_shape)
		|| !keys(parsed, &summary_keys)
		|| !keys(
			&parsed["controller"],
			&["workspace_root_count", "file_workspace_roots_configured"],
		) || !keys(
		&parsed["limits"],
		&[
			"concurrent_execution",
			"maximum_summary_host_entries",
			"maximum_summary_response_bytes",
		],
	) {
		return false;
	}
	parsed["hosts"].as_array().is_some_and(|hosts| {
		hosts.len() <= 256
			&& hosts.iter().all(|h| {
				keys(
					h,
					&[
						"alias",
						"platform",
						"execution_mode",
						"permissions",
						"file_api",
						"named_privileged_action_count",
						"checkpoint_pin_configured",
					],
				) && keys(
					&h["permissions"],
					&[
						"allow_execute",
						"allow_pty",
						"allow_write",
						"allow_job_network",
						"allow_detached_fallback",
					],
				) && keys(
					&h["file_api"],
					&[
						"read_root_count",
						"write_root_count",
						"read_paths_configured",
						"write_paths_authorized_and_configured",
					],
				)
			})
	})
}

fn safe_dto(tool: &str, result: &CallToolResult) -> Result<bool> {
	let wire = serde_json::to_value(result)?;
	if result.is_error == Some(true)
		|| result.structured_content.is_some()
		|| result.content.len() != 1
	{
		return Ok(false);
	}
	if !wire["_meta"]
		.as_object()
		.is_some_and(|m| m.len() == 1 && m.contains_key(ID_META))
	{
		return Ok(false);
	}
	let marker = &wire["_meta"][ID_META];
	if !keys(
		marker,
		&["request_id", "automatic_retry", "delivery_proven"],
	) || marker["request_id"].as_str().is_none_or(|id| !valid_id(id))
		|| marker["automatic_retry"] != false
		|| marker["delivery_proven"] != false
	{
		return Ok(false);
	}
	let content = &wire["content"][0];
	if !keys(content, &["type", "text"]) || content["type"] != "text" {
		return Ok(false);
	}
	let Some(text) = content["text"].as_str() else {
		return Ok(false);
	};
	let parsed: Value = serde_json::from_str(text)?;
	match tool {
		"host_list" => {
			let expected: Value = serde_json::from_str(&super::inspect::host_list()?)?;
			Ok(parsed == expected
				&& keys(&parsed, &["hosts"])
				&& parsed["hosts"].as_array().is_some_and(|hosts| {
					hosts.len() <= 256
						&& hosts.iter().all(|h| {
							keys(
								h,
								&[
									"name",
									"platform",
									"execution_mode",
									"operator_tools",
									"allow_execute",
									"allow_pty",
									"allow_write",
									"privileged_actions",
								],
							)
						})
				}))
		}
		"effective_config" => {
			let expected: Value = serde_json::from_str(
				&super::effective_config::effective_config(Default::default())?,
			)?;
			Ok(safe_effective_config_summary(&parsed, &expected))
		}
		"host_health" => {
			let Some(alias) = parsed["host"].as_str() else {
				return Ok(false);
			};
			let Ok(host) = runtime_config()?.host(alias) else {
				return Ok(false);
			};
			let healthy = parsed["status"] == "healthy";
			Ok(keys(
				&parsed,
				&[
					"schema",
					"host",
					"platform",
					"transport",
					"status",
					"reachable",
					"authenticated",
					"ssh_roundtrip_ms",
					"timeout_ms",
					"measurement",
					"diagnostics_redacted",
				],
			) && parsed["schema"] == "hepta-host-health-v1"
				&& parsed["transport"] == "ssh"
				&& parsed["platform"] == serde_json::to_value(host.platform)?
				&& [
					"healthy",
					"ssh_failed",
					"invalid_response",
					"transport_error",
					"timeout",
				]
				.iter()
				.any(|v| parsed["status"] == *v)
				&& parsed["reachable"] == healthy
				&& parsed["authenticated"] == healthy
				&& parsed["diagnostics_redacted"] == true
				&& parsed["timeout_ms"] == 10000
				&& parsed["ssh_roundtrip_ms"]
					.as_f64()
					.is_some_and(|v| v.is_finite() && (0.0..=60000.0).contains(&v))
				&& parsed["measurement"]
					== "SSH invocation roundtrip including connection setup or reuse, authentication, remote shell startup and fixed response; not ICMP RTT.")
		}
		_ => Ok(false),
	}
}

fn identity_value(id: &str) -> Value {
	json!({"request_id":id,"automatic_retry":false,"delivery_proven":false})
}
pub fn exposes_identity(tool: &str) -> bool {
	eligible(tool)
		|| matches!(
			tool,
			"request_status" | "request_result" | "request_start" | "request_cancel"
		)
}
/// Preview the largest fixed acknowledgement before any result is retained.
/// DTO methods are read-only; an over-cap result becomes an explicit same-id refusal.
pub fn reserve_final_wire(result: &mut Result<CallToolResponse, ErrorData>, tool: &str, id: &str) {
	let cap = match tool {
		"effective_config" => 256 * 1024,
		"request_status" | "request_result" | "request_start" | "request_cancel" => 64 * 1024,
		_ => return,
	};
	let mut candidate = result.clone();
	attach_ack(&mut candidate, "durability_unknown_not_dispatched", false);
	let too_large = match candidate {
		Ok(CallToolResponse::Complete(ref value)) => {
			serialized_json_size(value).map_or(true, |size| size > cap)
		}
		_ => false,
	};
	if too_large {
		*result = Err(ErrorData::internal_error(
			"read-only original result exceeds final wire budget; original result was not retained",
			None,
		));
		attach_identity(result, id);
	}
}
pub fn attach_identity(result: &mut Result<CallToolResponse, ErrorData>, id: &str) {
	let mut marker = identity_value(id);
	match result {
		Ok(CallToolResponse::Complete(value)) => {
			let meta = value.meta.get_or_insert_with(MetaObject::new);
			if let Some(original) = meta.remove(ID_META) {
				marker["original_metadata"] = original;
			}
			meta.insert(ID_META.into(), marker);
		}
		Err(error) => {
			let original = error.data.take();
			let mut data = match original {
				Some(Value::Object(mut value)) => {
					if let Some(prior) = value.remove(ID_META) {
						marker["original_metadata"] = prior;
					}
					Value::Object(value)
				}
				Some(value) => json!({"original_error_data":value}),
				None => json!({}),
			};
			data[ID_META] = marker;
			error.data = Some(data);
		}
		_ => {}
	}
}
pub fn attach_ack(
	result: &mut Result<CallToolResponse, ErrorData>,
	state: &str,
	audit_durable: bool,
) {
	let ack = json!({"result_state":state,"audit_completion_durable":audit_durable,
		"semantics":"native_generated_result_before_retention_ack_and_transport_normalization; delivery unproven","automatic_retry":false});
	match result {
		Ok(CallToolResponse::Complete(value)) => {
			let meta = value.meta.get_or_insert_with(MetaObject::new);
			let mut ack = ack;
			if let Some(original) = meta.remove(ACK_META) {
				ack["original_metadata"] = original;
			}
			meta.insert(ACK_META.into(), ack);
		}
		Err(error) => {
			let mut ack = ack;
			let mut data = match error.data.take() {
				Some(Value::Object(mut value)) => {
					if let Some(original) = value.remove(ACK_META) {
						ack["original_metadata"] = original;
					}
					Value::Object(value)
				}
				Some(value) => json!({"original_error_data":value}),
				None => json!({}),
			};
			data[ACK_META] = ack;
			error.data = Some(data);
		}
		_ => {}
	}
}

#[cfg(unix)]
fn name(value: &str) -> Result<std::ffi::CString> {
	std::ffi::CString::new(value).map_err(|_| anyhow!("invalid private metadata component"))
}

#[cfg(unix)]
fn open_at(directory: &File, component: &str, flags: i32, mode: u32) -> Result<File> {
	use std::os::fd::{AsRawFd, FromRawFd};
	let component = name(component)?;
	let descriptor = unsafe {
		libc::openat(
			directory.as_raw_fd(),
			component.as_ptr(),
			flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
			mode,
		)
	};
	if descriptor < 0 {
		return Err(std::io::Error::last_os_error().into());
	}
	Ok(unsafe { File::from_raw_fd(descriptor) })
}

#[cfg(unix)]
fn private_directory(directory: &File) -> Result<()> {
	use std::os::unix::fs::MetadataExt;
	let metadata = directory.metadata()?;
	if !metadata.is_dir()
		|| metadata.uid() != unsafe { libc::geteuid() }
		|| metadata.mode() & 0o7777 != 0o700
	{
		bail!("private request audit directory refused");
	}
	Ok(())
}

#[cfg(all(unix, not(target_os = "android")))]
fn open_root(root: &Path) -> Result<File> {
	use std::os::fd::FromRawFd;
	let raw = root
		.to_str()
		.ok_or_else(|| anyhow!("request audit root is not UTF-8"))?;
	if !root.is_absolute() || raw.split('/').any(|part| part == "." || part == "..") {
		bail!("invalid request audit root");
	}
	let slash = name("/")?;
	let descriptor = unsafe {
		libc::open(
			slash.as_ptr(),
			libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
		)
	};
	if descriptor < 0 {
		return Err(std::io::Error::last_os_error().into());
	}
	let mut base = unsafe { File::from_raw_fd(descriptor) };
	for component in raw.split('/').filter(|part| !part.is_empty()) {
		base = open_at(&base, component, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
	}
	Ok(base)
}

#[cfg(any(target_os = "android", all(test, target_os = "linux")))]
fn android_open_root(root: &Path) -> Result<File> {
	use std::os::fd::FromRawFd;
	let raw = root
		.to_str()
		.ok_or_else(|| anyhow!("request audit root is not UTF-8"))?;
	if !root.is_absolute() || raw.split('/').any(|part| part == "." || part == "..") {
		bail!("invalid request audit root");
	}
	let mut components = raw.split('/').filter(|part| !part.is_empty()).peekable();
	// Ancestors need search permission; the final directory still needs read access.
	let flags = if components.peek().is_some() {
		libc::O_PATH
	} else {
		libc::O_RDONLY
	};
	let slash = std::ffi::CString::new("/")?;
	let descriptor = unsafe {
		libc::open(
			slash.as_ptr(),
			flags | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
		)
	};
	if descriptor < 0 {
		return Err(std::io::Error::last_os_error().into());
	}
	let mut base = unsafe { File::from_raw_fd(descriptor) };
	while let Some(component) = components.next() {
		let flags = if components.peek().is_some() {
			libc::O_PATH
		} else {
			libc::O_RDONLY
		};
		base = open_at(&base, component, flags | libc::O_DIRECTORY, 0)?;
	}
	Ok(base)
}

#[cfg(target_os = "android")]
fn open_root(root: &Path) -> Result<File> {
	android_open_root(root)
}

#[cfg(any(target_os = "android", all(test, target_os = "linux")))]
fn rename_without_replacement(
	directory: &File,
	pending_name: &std::ffi::CStr,
	final_name: &std::ffi::CStr,
) -> std::io::Result<()> {
	use std::os::fd::AsRawFd;
	let result = unsafe {
		libc::syscall(
			libc::SYS_renameat2,
			directory.as_raw_fd(),
			pending_name.as_ptr(),
			directory.as_raw_fd(),
			final_name.as_ptr(),
			libc::RENAME_NOREPLACE,
		)
	};
	if result == 0 {
		Ok(())
	} else {
		// Preserve refusal on ENOSYS/EACCES; no link, overwrite, or copy fallback.
		Err(std::io::Error::last_os_error())
	}
}

#[cfg(unix)]
fn open_store(root: &Path) -> Result<File> {
	use std::os::fd::AsRawFd;
	let base = open_root(root)?;
	// Once the archive is anchored, a missing legacy directory is lost history.
	if !is_absent(&base, ARCHIVE_ANCHOR)? {
		let directory = open_at(&base, STORE_NAME, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
		private_directory(&directory)?;
		return Ok(directory);
	}
	let folder = name(STORE_NAME)?;
	let made = unsafe { libc::mkdirat(base.as_raw_fd(), folder.as_ptr(), 0o700) };
	if made < 0 {
		let error = std::io::Error::last_os_error();
		if error.kind() != std::io::ErrorKind::AlreadyExists {
			return Err(error.into());
		}
	} else {
		base.sync_all()?;
	}
	let directory = open_at(&base, STORE_NAME, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
	private_directory(&directory)?;
	Ok(directory)
}

#[cfg(unix)]
fn is_not_found(error: &anyhow::Error) -> bool {
	error
		.downcast_ref::<std::io::Error>()
		.is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound)
}

#[cfg(unix)]
fn is_absent(directory: &File, component: &str) -> Result<bool> {
	match open_at(directory, component, libc::O_RDONLY | libc::O_NONBLOCK, 0) {
		Ok(_) => Ok(false),
		Err(error) if is_not_found(&error) => Ok(true),
		Err(error) => Err(error),
	}
}

#[cfg(unix)]
fn directory_identity(directory: &File, require_private: bool) -> Result<DirectoryIdentity> {
	use std::os::unix::fs::MetadataExt;
	if require_private {
		private_directory(directory)?;
	}
	let metadata = directory.metadata()?;
	Ok(DirectoryIdentity {
		device: metadata.dev(),
		inode: metadata.ino(),
	})
}

#[cfg(unix)]
fn make_directory(parent: &File, component: &str) -> Result<File> {
	use std::os::fd::AsRawFd;
	let name = name(component)?;
	if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } < 0 {
		return Err(std::io::Error::last_os_error().into());
	}
	parent.sync_all()?;
	let directory = open_at(parent, component, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
	private_directory(&directory)?;
	Ok(directory)
}

#[cfg(unix)]
fn read_anchor(root: &File) -> Result<Arc<CachedAnchor>> {
	use std::os::unix::fs::MetadataExt;
	let _publication = archive_publication_read()?;
	let mut file = open_at(root, ARCHIVE_ANCHOR, libc::O_RDONLY | libc::O_NONBLOCK, 0)?;
	validate_file(&file)?;
	let metadata = file.metadata()?;
	let stamp = AnchorStamp {
		device: metadata.dev(),
		inode: metadata.ino(),
		length: metadata.len(),
		modified: (metadata.mtime(), metadata.mtime_nsec()),
		changed: (metadata.ctime(), metadata.ctime_nsec()),
	};
	let cache = ANCHOR_CACHE.get_or_init(|| Mutex::new(VecDeque::new()));
	let mut bytes = Vec::new();
	Read::by_ref(&mut file)
		.take((MAX_RECORD_BYTES + 1) as u64)
		.read_to_end(&mut bytes)?;
	if bytes.len() > MAX_RECORD_BYTES {
		bail!("result archive anchor size refused");
	}
	let after = file.metadata()?;
	if after.dev() != stamp.device
		|| after.ino() != stamp.inode
		|| after.len() != stamp.length
		|| (after.mtime(), after.mtime_nsec()) != stamp.modified
		|| (after.ctime(), after.ctime_nsec()) != stamp.changed
	{
		bail!("result archive anchor changed during read");
	}
	// The file can be edited in place without advancing a coarse filesystem
	// timestamp. Cache parsed identities only after checking the actual bytes.
	let sha256 = digest(&bytes);
	if let Some(anchor) = cache
		.lock()
		.map_err(|_| anyhow!("result anchor cache unavailable"))?
		.iter()
		.find(|(existing, _)| *existing == stamp)
		.map(|(_, anchor)| Arc::clone(anchor))
	{
		if anchor.sha256 != sha256 {
			bail!("result archive anchor bytes changed; history never repaired automatically");
		}
		return Ok(anchor);
	}
	let anchor: ArchiveAnchor = serde_json::from_slice(&bytes)?;
	if anchor.schema != 2 || anchor.shards.len() != 256 {
		bail!("result archive anchor schema refused");
	}
	let anchor = Arc::new(CachedAnchor { sha256, anchor });
	let mut cache = cache
		.lock()
		.map_err(|_| anyhow!("result anchor cache unavailable"))?;
	// This bound limits cache memory only. Eviction never refuses admission,
	// evicts history, changes ownership, or bypasses filesystem validation.
	if cache.len() >= 16 {
		cache.pop_front();
	}
	cache.push_back((stamp, Arc::clone(&anchor)));
	Ok(anchor)
}

#[cfg(unix)]
fn read_archive_marker(legacy: &File) -> Result<Option<ArchiveMarker>> {
	let _publication = archive_publication_read()?;
	let mut file = match open_at(legacy, ARCHIVE_MARKER, libc::O_RDONLY | libc::O_NONBLOCK, 0) {
		Ok(file) => file,
		Err(error) if is_not_found(&error) => return Ok(None),
		Err(error) => return Err(error),
	};
	validate_file(&file)?;
	let mut bytes = Vec::new();
	Read::by_ref(&mut file).take(1025).read_to_end(&mut bytes)?;
	if bytes.len() > 1024 {
		bail!("result archive marker size refused");
	}
	let marker: ArchiveMarker = serde_json::from_slice(&bytes)?;
	if marker.schema != 2 || !valid_id(&marker.anchor_sha256) {
		bail!("result archive marker schema refused");
	}
	Ok(Some(marker))
}

#[cfg(unix)]
fn ensure_archive_marker(legacy: &File, expected: &str) -> Result<()> {
	if let Some(marker) = read_archive_marker(legacy)? {
		if marker.anchor_sha256 != expected {
			bail!("result archive marker binding changed");
		}
		return Ok(());
	}
	let _initialization = store_lock()?;
	if let Some(marker) = read_archive_marker(legacy)? {
		if marker.anchor_sha256 != expected {
			bail!("result archive marker binding changed");
		}
		return Ok(());
	}
	let _publication = archive_publication_write()?;
	// This marker is independent of the new archive namespace. Losing both the
	// archive and its anchor must not look like first-time empty initialization.
	let mut file = open_at(
		legacy,
		ARCHIVE_MARKER,
		libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
		0o600,
	)?;
	file.write_all(&serde_json::to_vec(&ArchiveMarker {
		schema: 2,
		anchor_sha256: expected.into(),
	})?)?;
	file.sync_all()?;
	legacy.sync_all()?;
	Ok(())
}

#[cfg(unix)]
fn publish_anchor(root: &File, anchor: &ArchiveAnchor) -> Result<()> {
	use std::os::fd::AsRawFd;
	let _publication = archive_publication_write()?;
	let temporary = format!(".result-anchor-{}.tmp", new_id()?);
	let mut file = open_at(
		root,
		&temporary,
		libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
		0o600,
	)?;
	let result = (|| -> Result<()> {
		let bytes = serde_json::to_vec(anchor)?;
		if bytes.len() > MAX_RECORD_BYTES {
			bail!("result archive anchor size refused");
		}
		file.write_all(&bytes)?;
		file.sync_all()?;
		let source = name(&temporary)?;
		let target = name(ARCHIVE_ANCHOR)?;
		#[cfg(target_os = "android")]
		rename_without_replacement(root, &source, &target)?;
		#[cfg(not(target_os = "android"))]
		{
			if unsafe {
				libc::linkat(
					root.as_raw_fd(),
					source.as_ptr(),
					root.as_raw_fd(),
					target.as_ptr(),
					0,
				)
			} < 0
			{
				return Err(std::io::Error::last_os_error().into());
			}
			if unsafe { libc::unlinkat(root.as_raw_fd(), source.as_ptr(), 0) } < 0 {
				return Err(std::io::Error::last_os_error().into());
			}
		}
		root.sync_all()?;
		Ok(())
	})();
	if result.is_err() {
		if let Ok(component) = name(&temporary) {
			unsafe { libc::unlinkat(root.as_raw_fd(), component.as_ptr(), 0) };
		}
	}
	result
}

/// Only initialization owns the global lock. Each call opens the pinned root
/// and its exact shard; completed history and unrelated shards are never scanned.
#[cfg(unix)]
fn open_archive_store(root: &Path, legacy: &File, create: bool) -> Result<Option<ArchiveStore>> {
	let base = open_root(root)?;
	let cached = match read_anchor(&base) {
		Ok(anchor) => anchor,
		Err(error) if is_not_found(&error) => {
			let _initialization = store_lock()?;
			// Another stripe may have finished first-time initialization while this
			// caller waited. Never interpret its newly anchored state as empty.
			match read_anchor(&base) {
				Ok(anchor) => anchor,
				Err(error) if is_not_found(&error) => {
					if read_archive_marker(legacy)?.is_some() {
						bail!(
							"result archive anchor missing; history never recreated automatically"
						);
					}
					if !is_absent(&base, ARCHIVE_STORE_NAME)? {
						bail!(
							"unanchored result archive refused; history never recreated automatically"
						);
					}
					if !create {
						return Ok(None);
					}
					let store = make_directory(&base, ARCHIVE_STORE_NAME)?;
					let archive = make_directory(&store, ARCHIVE_NAME)?;
					let mut shards = Vec::with_capacity(256);
					for index in 0..256 {
						let directory = make_directory(&archive, &format!("{index:02x}"))?;
						shards.push(directory_identity(&directory, true)?);
					}
					let anchor = ArchiveAnchor {
						schema: 2,
						root: directory_identity(&base, false)?,
						legacy: directory_identity(legacy, true)?,
						store: directory_identity(&store, true)?,
						archive: directory_identity(&archive, true)?,
						shards,
					};
					publish_anchor(&base, &anchor)?;
					read_anchor(&base)?
				}
				Err(error) => return Err(error),
			}
		}
		Err(error) => return Err(error),
	};
	let anchor = &cached.anchor;
	let store = open_at(
		&base,
		ARCHIVE_STORE_NAME,
		libc::O_RDONLY | libc::O_DIRECTORY,
		0,
	)?;
	let archive = open_at(&store, ARCHIVE_NAME, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
	if anchor.root != directory_identity(&base, false)?
		|| anchor.legacy != directory_identity(legacy, true)?
		|| anchor.store != directory_identity(&store, true)?
		|| anchor.archive != directory_identity(&archive, true)?
	{
		bail!("result archive directory binding changed; history never recreated automatically");
	}
	// Every original parent/archive identity check above still runs while its
	// original descriptor is held. Neither parent is used by marker validation
	// or the returned archive; release both before that independent file read.
	drop(store);
	drop(base);
	ensure_archive_marker(legacy, &cached.sha256)?;
	Ok(Some(ArchiveStore {
		archive,
		anchor: cached,
	}))
}

#[cfg(unix)]
fn shard(archive: &ArchiveStore, id: &str) -> Result<File> {
	if !valid_id(id) {
		bail!("invalid result archive identity");
	}
	let directory = open_at(
		&archive.archive,
		&id[..2],
		libc::O_RDONLY | libc::O_DIRECTORY,
		0,
	)?;
	let index = u8::from_str_radix(&id[..2], 16)? as usize;
	if archive.anchor.anchor.shards.get(index) != Some(&directory_identity(&directory, true)?) {
		bail!("result archive shard binding changed; history never recreated automatically");
	}
	Ok(directory)
}

/// Build the existing256-shard layout before readiness, then verify every pin.
/// An anchored missing/replaced directory remains a refusal, never a repair.
#[cfg(unix)]
pub(crate) fn prepare_at(root: &Path) -> Result<()> {
	let directory = open_store(root)?;
	let archive = open_archive_store(root, &directory, true)?
		.ok_or_else(|| anyhow!("result archive preparation unavailable"))?;
	for index in 0..256 {
		let id = format!("{index:02x}{}", "0".repeat(62));
		shard(&archive, &id)?;
	}
	Ok(())
}
#[cfg(not(unix))]
pub(crate) fn prepare_at(_root: &Path) -> Result<()> {
	bail!("private result retention requires Unix")
}

#[cfg(unix)]
fn validate_file(file: &File) -> Result<()> {
	use std::os::unix::fs::MetadataExt;
	let metadata = file.metadata()?;
	if !metadata.is_file()
		|| metadata.uid() != unsafe { libc::geteuid() }
		|| metadata.mode() & 0o7777 != 0o600
		|| metadata.nlink() != 1
		|| metadata.len() > MAX_RECORD_BYTES as u64
	{
		bail!("private request audit inode refused");
	}
	Ok(())
}

#[cfg(unix)]
fn read_record(directory: &File, filename: &str) -> Result<Record> {
	let id = filename
		.strip_suffix(".json")
		.filter(|id| valid_id(id))
		.ok_or_else(|| anyhow!("invalid retained result filename"))?;
	cleanup_target_staging(directory, id)?;
	let mut file = open_at(directory, filename, libc::O_RDONLY | libc::O_NONBLOCK, 0)?;
	validate_file(&file)?;
	let mut bytes = Vec::new();
	Read::by_ref(&mut file)
		.take((MAX_RECORD_BYTES + 1) as u64)
		.read_to_end(&mut bytes)?;
	if bytes.len() > MAX_RECORD_BYTES {
		bail!("request audit metadata size refused");
	}
	let record: Record = serde_json::from_slice(&bytes)?;
	if !valid_id(&record.request_id)
		|| !valid_id(&record.owner)
		|| !valid_tool(&record.tool_name)
		|| !valid_id(&record.policy_binding)
		|| filename != format!("{}.json", record.request_id)
	{
		bail!("request audit metadata identity refused");
	}
	match record.state {
		ResultState::Stored => {
			let payload = unbase64(
				record
					.payload_base64
					.as_deref()
					.ok_or_else(|| anyhow!("retained result refused"))?,
			)?;
			if record.payload_bytes != Some(payload.len())
				|| record.payload_sha256.as_deref() != Some(digest(&payload).as_str())
			{
				bail!("retained result integrity refused");
			}
		}
		_ if record.payload_base64.is_some()
			|| record.payload_bytes.is_some()
			|| record.payload_sha256.is_some() =>
		{
			bail!("retained result state refused")
		}
		_ => {}
	}
	Ok(record)
}

#[cfg(all(test, unix))]
fn directory_scan_result(has_entry: bool, error: i32) -> Result<bool> {
	if has_entry {
		return Ok(true);
	}
	if error != 0 {
		return Err(std::io::Error::from_raw_os_error(error).into());
	}
	Ok(false)
}

#[cfg(all(test, unix))]
fn scan_errno(reset: bool) -> Result<i32> {
	#[cfg(target_os = "linux")]
	{
		let pointer = unsafe { libc::__errno_location() };
		if reset {
			unsafe { *pointer = 0 };
		}
		Ok(unsafe { *pointer })
	}
	#[cfg(target_os = "macos")]
	{
		let pointer = unsafe { libc::__error() };
		if reset {
			unsafe { *pointer = 0 };
		}
		Ok(unsafe { *pointer })
	}
	#[cfg(not(any(target_os = "linux", target_os = "macos")))]
	{
		let _ = reset;
		bail!("private audit directory scan is unavailable on this platform")
	}
}

#[cfg(all(test, unix))]
fn entries(directory: &File) -> Result<Vec<Record>> {
	entries_with_marker(directory, true)
}

#[cfg(all(test, unix))]
fn entries_with_marker(directory: &File, allow_marker: bool) -> Result<Vec<Record>> {
	use std::os::fd::AsRawFd;
	// A fresh directory file description avoids a shared seek cursor between snapshots.
	let scan = open_at(directory, ".", libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
	let duplicate = unsafe { libc::dup(scan.as_raw_fd()) };
	if duplicate < 0 {
		return Err(std::io::Error::last_os_error().into());
	}
	let pointer = unsafe { libc::fdopendir(duplicate) };
	if pointer.is_null() {
		unsafe { libc::close(duplicate) };
		return Err(std::io::Error::last_os_error().into());
	}
	struct DirectoryStream(*mut libc::DIR);
	impl Drop for DirectoryStream {
		fn drop(&mut self) {
			unsafe { libc::closedir(self.0) };
		}
	}
	let stream = DirectoryStream(pointer);
	let mut names = Vec::new();
	loop {
		scan_errno(true)?;
		let item = unsafe { libc::readdir(stream.0) };
		if !directory_scan_result(!item.is_null(), scan_errno(false)?)? {
			break;
		}
		let filename = unsafe { std::ffi::CStr::from_ptr((*item).d_name.as_ptr()) }.to_str()?;
		if filename == "." || filename == ".." {
			continue;
		}
		if names.len() >= MAX_GLOBAL + 32 {
			bail!("request audit retention invariant exceeded");
		}
		names.push(filename.to_owned());
	}
	// Remove only verified private staging inodes after an interrupted publication.
	// This cannot remove an active writer because all mutations use STORE_LOCK.
	for filename in names.iter().filter(|value| {
		value.starts_with('.') && (!allow_marker || value.as_str() != ARCHIVE_MARKER)
	}) {
		cleanup_staging(directory, filename)?;
	}
	if names.iter().any(|value| value == ARCHIVE_MARKER) {
		read_archive_marker(directory)?
			.ok_or_else(|| anyhow!("result archive marker disappeared"))?;
	}
	let mut result = Vec::new();
	for filename in names.iter().filter(|value| !value.starts_with('.')) {
		if result.len() >= MAX_GLOBAL || !filename.ends_with(".json") {
			bail!("unexpected private request audit entry");
		}
		result.push(read_record(directory, filename)?);
	}
	result.sort_by(|left, right| {
		(left.accepted_unix_ms, &left.request_id).cmp(&(right.accepted_unix_ms, &right.request_id))
	});
	Ok(result)
}

#[cfg(unix)]
fn cleanup_staging(directory: &File, filename: &str) -> Result<()> {
	use std::os::fd::AsRawFd;
	use std::os::unix::fs::MetadataExt;
	let value = filename
		.strip_prefix('.')
		.and_then(|value| value.strip_suffix(".tmp"))
		.ok_or_else(|| anyhow!("unexpected private audit staging entry"))?;
	let (id, nonce) = value
		.split_once('-')
		.ok_or_else(|| anyhow!("unexpected private audit staging identity"))?;
	if !valid_id(id) || !valid_id(nonce) {
		bail!("unexpected private audit staging identity");
	}
	let file = open_at(directory, filename, libc::O_RDONLY | libc::O_NONBLOCK, 0)?;
	let metadata = file.metadata()?;
	if !metadata.is_file()
		|| metadata.uid() != unsafe { libc::geteuid() }
		|| metadata.mode() & 0o7777 != 0o600
		|| !(1..=2).contains(&metadata.nlink())
		|| metadata.len() > MAX_RECORD_BYTES as u64
	{
		bail!("audit staging inode refused");
	}
	if metadata.nlink() == 2 {
		let published = open_at(
			directory,
			&format!("{id}.json"),
			libc::O_RDONLY | libc::O_NONBLOCK,
			0,
		)?;
		let target = published.metadata()?;
		if target.dev() != metadata.dev() || target.ino() != metadata.ino() {
			bail!("audit staging hard-link binding refused");
		}
	}
	let component = name(filename)?;
	if unsafe { libc::unlinkat(directory.as_raw_fd(), component.as_ptr(), 0) } < 0 {
		return Err(std::io::Error::last_os_error().into());
	}
	directory.sync_all()?;
	Ok(())
}

/// Deterministic private staging makes interrupted link publication recoverable
/// by exact id, including in an archive shard whose history is never enumerated.
#[cfg(unix)]
fn cleanup_target_staging(directory: &File, id: &str) -> Result<()> {
	let filename = format!(".{id}-{id}.tmp");
	if is_absent(directory, &filename)? {
		return Ok(());
	}
	cleanup_staging(directory, &filename)
}

#[cfg(unix)]
fn save(directory: &File, record: &Record, replacing: bool) -> Result<()> {
	trace::measure("result_save", 1, None, || {
		save_inner(directory, record, replacing)
	})
}

#[cfg(unix)]
fn save_inner(directory: &File, record: &Record, replacing: bool) -> Result<()> {
	use std::os::fd::AsRawFd;
	private_directory(directory)?;
	cleanup_target_staging(directory, &record.request_id)?;
	let filename = format!("{}.json", record.request_id);
	if replacing {
		let existing = trace::measure("result_read_existing", 1, None, || {
			read_record(directory, &filename)
		})?;
		if existing.owner != record.owner
			|| existing.tool_name != record.tool_name
			|| existing.accepted_unix_ms != record.accepted_unix_ms
			|| existing.policy_binding != record.policy_binding
		{
			bail!("request audit receipt binding changed");
		}
		if existing.state != ResultState::Unknown {
			if existing != *record {
				bail!("completed original result is immutable");
			}
			return Ok(());
		}
	}
	let bytes = serde_json::to_vec(record)?;
	if bytes.len() > MAX_RECORD_BYTES {
		bail!("request audit record size refused");
	}
	let temporary = format!(".{}-{}.tmp", record.request_id, record.request_id);
	let mut file = trace::measure("result_open_temporary", 1, None, || {
		open_at(
			directory,
			&temporary,
			libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
			0o600,
		)
	})?;
	validate_file(&file)?;
	let persisted = (|| -> Result<()> {
		trace::measure("result_file_write", 1, None, || {
			file.write_all(&bytes)?;
			Ok(())
		})?;
		trace::measure("result_file_sync", 1, None, || {
			file.sync_all()?;
			Ok(())
		})?;
		drop(file);
		let temp = name(&temporary)?;
		let target = name(&filename)?;
		let publication = trace::Span::new("result_publish", 1, None);
		if replacing {
			if unsafe {
				libc::renameat(
					directory.as_raw_fd(),
					temp.as_ptr(),
					directory.as_raw_fd(),
					target.as_ptr(),
				)
			} < 0
			{
				return Err(std::io::Error::last_os_error().into());
			}
		} else {
			#[cfg(target_os = "android")]
			rename_without_replacement(directory, &temp, &target)?;
			#[cfg(not(target_os = "android"))]
			{
				if unsafe {
					libc::linkat(
						directory.as_raw_fd(),
						temp.as_ptr(),
						directory.as_raw_fd(),
						target.as_ptr(),
						0,
					)
				} < 0
				{
					return Err(std::io::Error::last_os_error().into());
				}
				if unsafe { libc::unlinkat(directory.as_raw_fd(), temp.as_ptr(), 0) } < 0 {
					return Err(std::io::Error::last_os_error().into());
				}
			}
		}
		publication.record(None);
		trace::measure("result_directory_sync", 1, None, || {
			directory.sync_all()?;
			Ok(())
		})?;
		Ok(())
	})();
	if persisted.is_err() {
		if let Ok(temp) = name(&temporary) {
			unsafe { libc::unlinkat(directory.as_raw_fd(), temp.as_ptr(), 0) };
		}
	}
	persisted
}

#[cfg(unix)]
fn optional_record(directory: &File, id: &str) -> Result<Option<Record>> {
	match read_record(directory, &format!("{id}.json")) {
		Ok(record) => Ok(Some(record)),
		Err(error) if is_not_found(&error) => Ok(None),
		Err(error) => Err(error),
	}
}

#[cfg(unix)]
fn admit_synchronous_at(
	root: &Path,
	identity: RequestIdentity,
	binding: String,
) -> Result<Option<ResultIntent>> {
	if !valid_id(&identity.request_id)
		|| !valid_id(&identity.owner)
		|| !eligible(&identity.tool_name)
		|| !valid_id(&binding)
	{
		bail!("result admission unavailable");
	}
	let _guard = record_lock(&identity.request_id)?;
	let directory = open_store(root)?;
	request_audit::validate_identity_at(root, &identity)?;
	if optional_record(&directory, &identity.request_id)?.is_some() {
		bail!("result identity already retained; never recreate admission");
	}
	let archive = open_archive_store(root, &directory, true)?
		.ok_or_else(|| anyhow!("result archive unavailable"))?;
	let target = shard(&archive, &identity.request_id)?;
	// The selected descriptor is already checked against the complete anchor.
	// Retain that exact target and legacy store through publication and later
	// completion; its parent archive has no further use in this admission.
	drop(archive);
	if optional_record(&target, &identity.request_id)?.is_some() {
		bail!("result identity already retained; never recreate admission");
	}
	let record = Record {
		request_id: identity.request_id,
		owner: identity.owner,
		tool_name: identity.tool_name,
		accepted_unix_ms: identity.accepted_unix_ms,
		policy_binding: binding,
		state: ResultState::Unknown,
		payload_base64: None,
		payload_bytes: None,
		payload_sha256: None,
	};
	// This immutable identity is durable before dispatch. History size and old
	// unknown receipts never consume admission slots or authorize redispatch.
	save(&target, &record, false)?;
	Ok(Some(ResultIntent {
		directory: target,
		store: directory,
		root: root.into(),
		record,
	}))
}
#[cfg(not(unix))]
fn admit_synchronous_at(
	_root: &Path,
	_identity: RequestIdentity,
	_binding: String,
) -> Result<Option<ResultIntent>> {
	bail!("private result retention requires Unix");
}

fn admit_at(root: &Path, identity: RequestIdentity, binding: String) -> Result<ResultIntent> {
	admit_synchronous_at(root, identity, binding)?
		.ok_or_else(|| anyhow!("result admission unavailable"))
}

/// Explicit async requests require a durable result slot before dispatch.
pub(crate) async fn admit(identity: RequestIdentity) -> Result<ResultIntent> {
	let total = trace::Span::new("result_admit_total", 1, None);
	let root = runtime_config()?.state_dir.clone();
	let binding = policy_binding()?;
	let result = tokio::task::spawn_blocking(move || {
		trace::measure("result_admit_blocking", 1, None, || {
			admit_at(&root, identity, binding)
		})
	})
	.await
	.map_err(|_| anyhow!("result admission unavailable; dispatch refused"))
	.and_then(|result| result);
	let result = total.finish(result);
	trace::flush();
	result
}
#[cfg(unix)]
fn complete_sync(mut intent: ResultIntent, result: Option<CallToolResult>) -> Result<&'static str> {
	use std::os::unix::fs::MetadataExt;
	let _guard = record_lock(&intent.record.request_id)?;
	let current = open_store(&intent.root)?;
	let old = intent.store.metadata()?;
	let fresh = current.metadata()?;
	if old.dev() != fresh.dev() || old.ino() != fresh.ino() {
		bail!("result storage changed; existing request identity retained");
	}
	let archive = open_archive_store(&intent.root, &current, false)?
		.ok_or_else(|| anyhow!("result archive unavailable"))?;
	let live = shard(&archive, &intent.record.request_id)?;
	if directory_identity(&live, true)? != directory_identity(&intent.directory, true)? {
		bail!("result storage changed; existing request identity retained");
	}
	let state = if let Some(result) = result {
		let bytes = serde_json::to_vec(&result)?;
		let mut final_preview = Ok(result.clone().into());
		attach_ack(&mut final_preview, "stored", false);
		let final_bytes = match final_preview {
			Ok(CallToolResponse::Complete(value)) => serialized_json_size(&value)?,
			_ => MAX_RESULT_BYTES + 1,
		};
		if bytes.len() > MAX_RESULT_BYTES || final_bytes > MAX_RESULT_BYTES {
			intent.record.state = ResultState::Overflow;
			"overflow"
		} else if result
			.meta
			.as_ref()
			.and_then(|m| m.get(ID_META))
			.and_then(|v| v.get("request_id"))
			.and_then(Value::as_str)
			!= Some(intent.record.request_id.as_str())
			|| !safe_dto(&intent.record.tool_name, &result).unwrap_or(false)
		{
			intent.record.state = ResultState::RefusedDto;
			"not_retained_dto"
		} else {
			intent.record.payload_bytes = Some(bytes.len());
			intent.record.payload_sha256 = Some(digest(&bytes));
			intent.record.payload_base64 = Some(base64(&bytes));
			intent.record.state = ResultState::Stored;
			"stored"
		}
	} else {
		intent.record.state = ResultState::NotCompleted;
		"not_completed"
	};
	save(&intent.directory, &intent.record, true)?;
	Ok(state)
}
#[cfg(not(unix))]
fn complete_sync(_intent: ResultIntent, _result: Option<CallToolResult>) -> Result<&'static str> {
	bail!("private result retention requires Unix");
}
pub(crate) async fn complete(
	intent: ResultIntent,
	result: Option<CallToolResult>,
) -> Result<&'static str> {
	let total = trace::Span::new("result_complete_total", 1, None);
	let result = tokio::task::spawn_blocking(move || {
		trace::measure("result_complete_blocking", 1, None, || {
			complete_sync(intent, result)
		})
	})
	.await
	.map_err(|_| {
		anyhow!("result completion durability unknown; original request identity retained")
	})
	.and_then(|result| result);
	let result = total.finish(result);
	trace::flush();
	result
}
fn page(value: Value) -> Result<String> {
	let text = serde_json::to_string(&value)?;
	let wire = CallToolResult::success(vec![rmcp::model::ContentBlock::text(&text)]);
	if serde_json::to_vec(&wire)?.len() > MAX_PAGE_BYTES {
		bail!("request receipt page exceeds wire limit");
	}
	Ok(text)
}
#[cfg(unix)]
fn lookup_at(root: &Path, identity: &RequestIdentity, binding: &str) -> Result<Option<Record>> {
	let _guard = record_lock(&identity.request_id)?;
	let directory = open_store(root)?;
	let archive = open_archive_store(root, &directory, false)
		.map_err(|_| anyhow!("request result unavailable to this scope or current policy"))?;
	let legacy = optional_record(&directory, &identity.request_id)
		.map_err(|_| anyhow!("request result unavailable to this scope or current policy"))?;
	let archived = if let Some(archive) = &archive {
		optional_record(&shard(archive, &identity.request_id)?, &identity.request_id)
			.map_err(|_| anyhow!("request result unavailable to this scope or current policy"))?
	} else {
		None
	};
	if legacy.is_some() && archived.is_some() {
		bail!("request result unavailable to this scope or current policy");
	}
	let Some(record) = legacy.or(archived) else {
		return Ok(None);
	};
	if record.owner != identity.owner
		|| record.tool_name != identity.tool_name
		|| record.accepted_unix_ms != identity.accepted_unix_ms
		|| record.policy_binding != binding
	{
		bail!("request result unavailable to this scope or current policy");
	}
	Ok(Some(record))
}
#[cfg(not(unix))]
fn lookup_at(_root: &Path, _identity: &RequestIdentity, _binding: &str) -> Result<Option<Record>> {
	bail!("private result retention requires Unix");
}
fn result_state(record: Option<&Record>, tool: &str) -> &'static str {
	match record.map(|r| &r.state) {
		Some(ResultState::Stored) => "stored",
		Some(ResultState::Unknown) => "unknown",
		Some(ResultState::Overflow) => "overflow",
		Some(ResultState::RefusedDto) => "not_retained_dto",
		Some(ResultState::NotCompleted) => "not_completed",
		None if eligible(tool) => "not_retained_legacy_or_unavailable",
		None => "not_retained_policy",
	}
}

async fn run_result_read(
	read: impl FnOnce() -> Result<Option<Record>> + Send + 'static,
) -> Result<Option<Record>> {
	tokio::task::spawn_blocking(move || {
		// A dropped caller cannot stop a submitted blocking lookup. The closure
		// owns the original I/O and per-record guard through actual completion.
		read()
	})
	.await
	.map_err(|_| anyhow!("request result unavailable to this scope or current policy"))?
}

pub async fn request_status(owner: &str, params: RequestStatusParams) -> Result<String> {
	let observation = request_audit::observation(owner, &params.request_id).await?;
	let identity = observation.identity;
	let tool = identity.tool_name.clone();
	let root = runtime_config()?.state_dir.clone();
	let binding = policy_binding()?;
	let record = run_result_read(move || lookup_at(&root, &identity, &binding)).await?;
	page(
		json!({"request_id":params.request_id,"tool_name":tool,"dispatch_state":observation.state,
		"elapsed_ms":observation.elapsed_ms,"result_state":result_state(record.as_ref(),&tool),
		"result_bytes":record.as_ref().and_then(|r|r.payload_bytes),
		"retained_tools":["host_list","host_health","effective_config"],
		"metadata_lookup_does_not_prove_delivery_or_business_success":true,
		"automatic_retry":false,"early_return_async_start_supported":false}),
	)
}
pub async fn request_result(owner: &str, params: RequestResultParams) -> Result<String> {
	let limit = params.limit.unwrap_or(16384) as usize;
	if !(1..=16384).contains(&limit) {
		bail!("request result page limit must be 1..16384");
	}
	let observation = request_audit::observation(owner, &params.request_id).await?;
	let identity = observation.identity;
	let root = runtime_config()?.state_dir.clone();
	let binding = policy_binding()?;
	let record = run_result_read(move || lookup_at(&root, &identity, &binding))
		.await?
		.ok_or_else(|| anyhow!("original result was not retained; never replay automatically"))?;
	if record.state != ResultState::Stored {
		bail!("original result unavailable in retained state; never replay automatically");
	}
	let bytes = unbase64(
		record
			.payload_base64
			.as_deref()
			.ok_or_else(|| anyhow!("retained result refused"))?,
	)?;
	if record.payload_bytes != Some(bytes.len())
		|| record.payload_sha256.as_deref() != Some(digest(&bytes).as_str())
	{
		bail!("retained result integrity refused");
	}
	let offset = params.offset.unwrap_or(0) as usize;
	if offset > bytes.len() {
		bail!("request result offset exceeds retained length");
	}
	let end = offset.saturating_add(limit).min(bytes.len());
	page(
		json!({"request_id":params.request_id,"offset":offset,"next_offset":end,"total_bytes":bytes.len(),
		"eof":end==bytes.len(),"data_base64":base64(&bytes[offset..end]),"result_sha256":record.payload_sha256,
		"format":"serialized_native_CallToolResult_with_request_identity_before_retention_ack_and_transport_normalization",
		"immutable_snapshot":true,"automatic_retry":false,"delivery_proven":false}),
	)
}

#[cfg(all(test, unix))]
#[path = "request_results_tests.rs"]
mod tests;

#[cfg(all(test, unix))]
#[path = "request_results_growth_tests.rs"]
mod growth_tests;

#[cfg(test)]
#[path = "request_results_policy_tests.rs"]
mod policy_tests;

#[cfg(all(test, unix))]
#[path = "request_results_read_workers_tests.rs"]
mod read_workers_tests;
