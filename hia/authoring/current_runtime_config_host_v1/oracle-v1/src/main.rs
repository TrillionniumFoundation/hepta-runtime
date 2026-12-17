// Copyright 2026 Muvon Un Limited; Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#![allow(dead_code)]
extern crate self as rmcp;
pub use schemars;
use serde::{Deserialize,Serialize};
use serde_json::{json,Value};
use std::io::{self,BufRead,Write};
mod mcp {
pub mod runtime { pub mod config {
use anyhow::{anyhow,bail,Context,Result};
use serde::{Deserialize,Serialize};
use std::collections::BTreeMap;
use std::path::{Component,Path,PathBuf};
std::thread_local! { pub static REGEX_CALLS: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) }; }
struct Regex;
impl Regex { fn new(pattern: &str) -> std::result::Result<regex::Regex,regex::Error> {
    REGEX_CALLS.with(|v|v.borrow_mut().push(pattern.to_owned()));
    regex::Regex::new(pattern)
} }
#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
	#[default]
	Linux,
	Macos,
}

/// Administrator-selected trust boundary, never supplied by a tool invocation.
#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionMode {
	#[default]
	Isolated,
	/// Full authority of the configured SSH login, including its existing sudo rights.
	Operator,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PrivilegedAction {
	pub executable: String,
	#[serde(default)]
	pub fixed_args: Vec<String>,
	#[serde(default)]
	pub allow_extra_args: bool,
	/// One full-match regex per accepted extra argument. Empty means none.
	#[serde(default)]
	pub extra_arg_patterns: Vec<String>,
	#[serde(default = "default_action_timeout")]
	pub timeout_seconds: u64,
}

fn default_action_timeout() -> u64 {
	30
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct HostConfig {
	/// Optional administrator-pinned CRIU executable. Disabled when absent.
	#[serde(default)]
	pub checkpoint_binary: Option<String>,
	/// Exact SHA256 for the configured CRIU artifact, never supplied by tool callers.
	#[serde(default)]
	pub checkpoint_binary_sha256: Option<String>,
	#[serde(default)]
	pub execution_mode: ExecutionMode,
	/// OpenSSH config alias or user@host target. Never supplied by a tool call.
	pub ssh_target: String,
	#[serde(default)]
	pub platform: Platform,
	/// Absolute per-host directory holding durable job state and logs.
	pub remote_state_dir: String,
	#[serde(default)]
	pub allow_execute: bool,
	#[serde(default)]
	pub allow_pty: bool,
	#[serde(default)]
	pub allow_write: bool,
	/// Allow AF_INET/AF_INET6 from durable jobs. Default false creates a fail-closed
	/// private network namespace restricted to AF_UNIX.
	#[serde(default)]
	pub allow_job_network: bool,
	/// Allow a detached supervisor when user-systemd cannot create the unit.
	/// Keep false on production Linux hosts; macOS requires true in v0.1.
	#[serde(default)]
	pub allow_detached_fallback: bool,
	/// Optional absolute cwd allowlist. Empty means any cwd reachable by the SSH identity.
	#[serde(default)]
	pub allowed_cwd_prefixes: Vec<String>,
	/// Absolute remote read roots for inherited SFTP tools. Empty denies reads.
	#[serde(default)]
	pub allowed_read_path_prefixes: Vec<String>,
	/// Absolute remote write roots. Empty denies writes even when allow_write is true.
	#[serde(default)]
	pub allowed_write_path_prefixes: Vec<String>,
	#[serde(default)]
	pub protected_path_prefixes: Vec<String>,
	#[serde(default)]
	pub protected_argument_substrings: Vec<String>,
	#[serde(default)]
	pub denied_executables: Vec<String>,
	#[serde(default)]
	pub allowed_dangerous_executables: Vec<String>,
	#[serde(default)]
	pub privileged_actions: BTreeMap<String, PrivilegedAction>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RuntimeConfig {
	#[serde(default = "default_state_dir")]
	pub state_dir: PathBuf,
	/// Absolute roots exposed through the inherited Octofs local file tools.
	/// Empty denies local file access while runtime mode is enabled.
	#[serde(default)]
	pub controller_workspace_roots: Vec<PathBuf>,
	#[serde(default)]
	pub hosts: BTreeMap<String, HostConfig>,
	/// Named administrator-owned model workers; absent disables all weight tools.
	#[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
	pub weight_workers: BTreeMap<String, crate::mcp::weight_config::WeightWorkerProfile>,
	/// Fixed read-only static analyzers, pinned by executable, version and SHA-256.
	#[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
	pub rea_static_profiles: BTreeMap<String, crate::mcp::rea_provider::ReaStaticProfile>,
	/// Pinned HIA installation and private operator artifact namespace; absent disables HIA.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub hia_worker: Option<crate::mcp::hia_provider::HiaWorkerProfile>,
}

fn default_state_dir() -> PathBuf {
	if let Some(path) = std::env::var_os("HEPTA_RUNTIME_STATE_DIR") {
		return PathBuf::from(path);
	}
	if let Some(path) = std::env::var_os("XDG_STATE_HOME") {
		return PathBuf::from(path).join("hepta-runtime");
	}
	std::env::var_os("HOME")
		.map(PathBuf::from)
		.unwrap_or_else(std::env::temp_dir)
		.join(".local/state/hepta-runtime")
}

impl RuntimeConfig {
	pub fn validate(&self) -> Result<()> {
		if !self.state_dir.is_absolute() {
			bail!("controller state directory must be absolute");
		}
		if self.hosts.is_empty() {
			bail!("runtime config must declare at least one host");
		}
		for root in &self.controller_workspace_roots {
			if !root.is_absolute() {
				bail!(
					"controller workspace root `{}` must be absolute",
					root.display()
				);
			}
		}
		for (name, host) in &self.hosts {
			match (&host.checkpoint_binary, &host.checkpoint_binary_sha256) {
				(None, None) => {}
				(Some(binary), Some(sha)) => {
					if host.execution_mode != ExecutionMode::Operator
						|| host.platform != Platform::Linux
						|| !host.allow_execute
					{
						bail!("checkpoint pin requires an executable Linux operator host `{name}`");
					}
					if !Path::new(binary).is_absolute()
						|| binary.contains(['\0', '\n', '\r'])
						|| Path::new(binary)
							.components()
							.any(|c| matches!(c, Component::ParentDir))
						|| sha.len() != 64 || !sha
						.bytes()
						.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
					{
						bail!("invalid checkpoint executable or SHA256 on `{name}`");
					}
				}
				_ => bail!("checkpoint executable and SHA256 must be paired on `{name}`"),
			}
			if host.execution_mode == ExecutionMode::Operator {
				if !host.protected_path_prefixes.is_empty()
					|| !host.protected_argument_substrings.is_empty()
					|| !host.denied_executables.is_empty()
					|| !host.allowed_cwd_prefixes.is_empty()
					|| !host.allowed_dangerous_executables.is_empty()
				{
					bail!("operator host `{name}` cannot claim command/path sandboxing; use isolated mode or OS permissions");
				}
				if (host.allow_execute || host.allow_pty) && !host.allow_job_network {
					bail!("operator host `{name}` requires explicit allow_job_network=true");
				}
			}
			if !valid_name(name) {
				bail!("invalid host name `{name}`; use letters, digits, dot, underscore or dash");
			}
			if host.ssh_target.trim().is_empty()
				|| host.ssh_target.starts_with('-')
				|| host.ssh_target.contains(['\0', '\n', '\r'])
			{
				bail!("host `{name}` has an invalid ssh_target");
			}
			if host.allow_execute || host.allow_pty {
				let state = Path::new(&host.remote_state_dir);
				if !state.is_absolute() {
					bail!("host `{name}` remote_state_dir must be absolute");
				}
			}
			if host.platform == Platform::Macos && host.allow_execute {
				if !host.allow_detached_fallback {
					bail!("macOS host `{name}` requires allow_detached_fallback for durable jobs");
				}
				if !host.allow_job_network {
					bail!("macOS host `{name}` cannot enforce the Linux private-network sandbox; allow_job_network must be true");
				}
			}
			for prefix in host
				.allowed_cwd_prefixes
				.iter()
				.chain(host.allowed_read_path_prefixes.iter())
				.chain(host.allowed_write_path_prefixes.iter())
				.chain(host.protected_path_prefixes.iter())
			{
				if !Path::new(prefix).is_absolute() {
					bail!("host `{name}` path policy prefix `{prefix}` must be absolute");
				}
			}
			for (action_name, action) in &host.privileged_actions {
				if !valid_name(action_name) || !Path::new(&action.executable).is_absolute() {
					bail!("host `{name}` has invalid privileged action `{action_name}`");
				}
				if action.timeout_seconds == 0 || action.timeout_seconds > 300 {
					bail!("host `{name}` privileged action `{action_name}` timeout must be 1..300 seconds");
				}
				if action.allow_extra_args == action.extra_arg_patterns.is_empty() {
					bail!("host `{name}` privileged action `{action_name}` must pair allow_extra_args with explicit extra_arg_patterns");
				}
				if action.extra_arg_patterns.len() > 32 {
					bail!("host `{name}` privileged action `{action_name}` has too many argument patterns");
				}
				for pattern in &action.extra_arg_patterns {
					Regex::new(&format!(r"\A(?:{pattern})\z")).with_context(|| {
						format!("host `{name}` privileged action `{action_name}` has invalid argument regex")
					})?;
				}
			}
		}
		crate::mcp::weight_config::validate_profiles(self)?;
		crate::mcp::rea_provider::validate_profiles(self)?;
		crate::mcp::hia_provider::validate_profile(self)?;
		Ok(())
	}
	pub fn host(&self, name: &str) -> Result<&HostConfig> {
		self.hosts
			.get(name)
			.ok_or_else(|| anyhow!("unknown host `{name}`; call host_list for configured names"))
	}

}
pub fn valid_name(value: &str) -> bool {
	!value.is_empty()
		&& value.len() <= 128
		&& value
			.bytes()
			.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@'))
}
}}
pub mod weight_config { use serde::{Deserialize,Serialize};
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WeightWorkerProfile {
	pub host: String,
	pub python_executable: String,
	pub worker_path: String,
	pub worker_sha256: String,
	/// Whole package identity in addition to the mandatory entry-point identity.
	#[serde(default)]
	pub worker_package_sha256: Option<String>,
	/// Explicit installation on the worker host; never infer the controller path.
	/// Omission preserves the historical profile serialization and Python client.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub native_client: Option<WeightNativeClientProfile>,
	pub session_root: String,
	pub input_roots: Vec<String>,
	pub allowed_providers: Vec<String>,
	#[serde(default = "default_memory")]
	pub max_memory_bytes: u64,
	#[serde(default = "default_threads")]
	pub max_cpu_threads: u8,
	#[serde(default = "default_lifetime")]
	pub max_lifetime_seconds: u64,
	#[serde(default = "default_request")]
	pub max_request_ms: u64,
	/// Legacy identity field retained for existing profile digests; no concurrency cap is applied.
	#[serde(default = "default_sessions")]
	pub max_active_sessions: usize,
	#[serde(default = "default_calls")]
	pub max_requests_per_session: usize,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WeightNativeClientProfile {
	pub executable: String,
	pub sha256: String,
}

fn default_memory() -> u64 {
	4 * 1024 * 1024 * 1024
}
fn default_threads() -> u8 {
	2
}
fn default_lifetime() -> u64 {
	1800
}
fn default_request() -> u64 {
	120_000
}
fn default_sessions() -> usize {
	1
}
fn default_calls() -> usize {
	128
}


pub fn validate_profiles(_: &super::runtime::config::RuntimeConfig) -> anyhow::Result<()> { anyhow::bail!("__HOST_PREFIX_COMPLETE__") }
}
pub mod rea_engine_profile { use serde::{Deserialize,Serialize}; use std::collections::BTreeMap;
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GhidraEngineProfile {
	/// Absent and revision 2 retain Ghidra 12.2; revisions 3 and 4 select fixed 12.1.4.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub bridge_revision: Option<u32>,
	pub java_home: String,
	pub installation_root: String,
	pub manifest_path: String,
	pub manifest_sha256: String,
	pub engine_version: String,
	pub release_archive_sha256: String,
	pub runtime_files: BTreeMap<String, String>,
}


}
pub mod rea_provider { use rmcp::schemars; use serde::{Deserialize,Serialize}; use std::collections::BTreeMap; use super::rea_engine_profile::GhidraEngineProfile;
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum StaticProvider {
	GnuReadelf,
	GnuObjdump,
	Jadx,
	Ghidra,
}

#[derive(
	Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum StaticOperation {
	Headers,
	Sections,
	Symbols,
	Notes,
	Relocations,
	Classes,
	Sources,
	Inventory,
	Functions,
	Function,
	Decompile,
	Xrefs,
	/// Complete selected-function Ghidra Listing; refuses over-budget windows instead of truncating them.
	Instructions,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct JavaEngineProfile {
	pub java_home: String,
	pub jar_path: String,
	pub jar_sha256: String,
	pub engine_version: String,
	/// Distribution provenance, independently verified when the admin installs it.
	pub release_archive_sha256: String,
	/// Exact relative JRE files and their pins; system shared libraries remain outside this set.
	pub runtime_files: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReaStaticProfile {
	pub host: String,
	pub runtime_executable: String,
	pub runtime_sha256: String,
	pub provider: StaticProvider,
	pub backend_executable: String,
	pub backend_sha256: String,
	/// Exact first line of the admitted backend's `--version` output under LC_ALL=C.
	pub backend_version: String,
	pub working_directory: String,
	pub input_roots: Vec<String>,
	pub allowed_operations: Vec<StaticOperation>,
	#[serde(default = "default_artifact_bytes")]
	pub max_artifact_bytes: u64,
	#[serde(default = "default_output_bytes")]
	pub max_output_bytes: usize,
	#[serde(default = "default_timeout")]
	pub timeout_seconds: u64,
	#[serde(default = "default_memory")]
	pub memory_max_bytes: u64,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub java_engine: Option<JavaEngineProfile>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub ghidra_engine: Option<GhidraEngineProfile>,
}

fn default_artifact_bytes() -> u64 {
	64 * 1024 * 1024
}
fn default_output_bytes() -> usize {
	32 * 1024
}
fn default_timeout() -> u64 {
	30
}
fn default_memory() -> u64 {
	512 * 1024 * 1024
}


pub fn validate_profiles(_: &super::runtime::config::RuntimeConfig) -> anyhow::Result<()> { anyhow::bail!("__UNREACHABLE_REA_DELEGATE__") }
}
pub mod hia_provider { use serde::{Deserialize,Serialize};
/// Compile-only Typed workspace delivery, explicitly selected by the administrator.
/// This selection grants neither generated ELF execution nor a machine-code proof.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum TypedScalarWorkspaceProfile {
	#[serde(rename = "hepta.hia.agent.typed-scalar-workspace-elf.v1")]
	ThreeOwnerElfV1,
}

impl TypedScalarWorkspaceProfile {
	fn as_str(self) -> &'static str {
		match self {
			Self::ThreeOwnerElfV1 => "hepta.hia.agent.typed-scalar-workspace-elf.v1",
		}
	}
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HiaWorkerProfile {
	pub host: String,
	pub python_executable: String,
	/// Trusted installed Hepta source root. No caller-controlled PYTHONPATH is accepted.
	pub working_directory: String,
	/// Private store shared by this configured operator authority across sessions.
	pub state_root: String,
	#[serde(default)]
	pub artifact_roots: Vec<String>,
	/// Exact sorted source inventory returned by the installed worker's manifest command.
	pub worker_sha256: String,
	pub backend_sha256: String,
	pub catalog_sha256: String,
	/// Optional administrator-selected manifest for pinned native helper images.
	/// Omitted legacy fields must not change durable profile/request identities.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub native_helpers_manifest: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub native_helpers_sha256: Option<String>,
	/// Select an administrator-pinned producer, independently of native helpers.
	/// Explicit leaf delivery requires the leaf manifest; other profiles keep the compiler manifest.
	/// The digest pins the exact manifest bytes; the selected manifest pins its native image.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub selfhost_compiler_manifest: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub selfhost_compiler_sha256: Option<String>,
	/// Explicit finite shared delivery; absence preserves the canonical object producer.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub selfhost_delivery_profile: Option<String>,
	/// Execution is a separate administrator capability; omission preserves existing identities.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub selfhost_execution_profile: Option<String>,
	/// The fixed graph/object/linker composition is seven fields, all present or all absent.
	/// Omitted fields preserve the old profile and durable request serialization.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub typed_scalar_workspace_profile: Option<TypedScalarWorkspaceProfile>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub typed_scalar_workspace_graph_manifest: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub typed_scalar_workspace_graph_manifest_sha256: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub typed_scalar_workspace_object_manifest: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub typed_scalar_workspace_object_manifest_sha256: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub typed_scalar_workspace_linker_manifest: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub typed_scalar_workspace_linker_manifest_sha256: Option<String>,
	#[serde(default = "default_timeout")]
	pub timeout_seconds: u64,
	#[serde(default = "default_memory")]
	pub memory_max_bytes: u64,
}

fn default_timeout() -> u64 {
	120
}
fn default_memory() -> u64 {
	1024 * 1024 * 1024
}


pub fn validate_profile(_: &super::runtime::config::RuntimeConfig) -> anyhow::Result<()> { anyhow::bail!("__UNREACHABLE_HIA_DELEGATE__") }
}
}
#[derive(Deserialize)] struct Request { label:String, payload:String, default_state_dir:String }
#[derive(Serialize)] struct HostPolicy<'a> {
 name:&'a str, platform:mcp::runtime::config::Platform, allow_execute:bool, allow_write:bool,
 allowed_read_path_prefixes:&'a Vec<String>, protected_path_prefixes:&'a Vec<String>,
 allowed_write_path_prefixes:&'a Vec<String>, allowed_cwd_prefixes:&'a Vec<String>,
}
#[derive(Serialize)] struct Projection<'a> { profile:Option<&'a mcp::hia_provider::HiaWorkerProfile>, host_policy:Option<HostPolicy<'a>> }
fn evaluate(request:&Request)->Value {
 if request.default_state_dir.contains('\0') { return json!({"phase":"harness_refusal","reason":"environment projection contains NUL"}); }
 std::env::set_var("HEPTA_RUNTIME_STATE_DIR",&request.default_state_dir);
 mcp::runtime::config::REGEX_CALLS.with(|v|v.borrow_mut().clear());
 let config:mcp::runtime::config::RuntimeConfig=match serde_json::from_str(&request.payload) {
   Ok(v)=>v,Err(e)=>return json!({"phase":"deserialize","accepted":false,"error":e.to_string()})
 };
 let canonical=serde_json::to_string(&config).expect("scalar UTF8 PathBuf projection");
 let prefix_error=config.validate().unwrap_err().to_string();
 let prefix_ok=prefix_error=="__HOST_PREFIX_COMPLETE__";
 let profile=config.hia_worker.as_ref();
 let selected=profile.and_then(|p|config.hosts.get_key_value(&p.host));
 let policy=selected.map(|(name,h)|HostPolicy { name,platform:h.platform,allow_execute:h.allow_execute,
    allow_write:h.allow_write,allowed_read_path_prefixes:&h.allowed_read_path_prefixes,
    protected_path_prefixes:&h.protected_path_prefixes,allowed_write_path_prefixes:&h.allowed_write_path_prefixes,
    allowed_cwd_prefixes:&h.allowed_cwd_prefixes });
 let projection=serde_json::to_string(&Projection{profile,host_policy:policy}).unwrap();
 let regex_calls=mcp::runtime::config::REGEX_CALLS.with(|v|v.borrow().clone());
 json!({"phase":"host_prefix","deserialized":true,"canonical":canonical,"host_prefix_ok":prefix_ok,
        "host_error":if prefix_ok {Value::Null} else {json!(prefix_error)},"regex_calls":regex_calls,
        "projection":projection,"post_host_validators_executed":false})
}
fn main(){ let stdin=io::stdin();let mut out=io::BufWriter::new(io::stdout().lock());
 for line in stdin.lock().lines(){let line=line.unwrap();let request:Request=serde_json::from_str(&line).unwrap();
  let result=evaluate(&request);serde_json::to_writer(&mut out,&json!({"label":request.label,"result":result})).unwrap();
  out.write_all(b"\n").unwrap();out.flush().unwrap();}
}
