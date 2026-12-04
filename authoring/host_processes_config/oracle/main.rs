// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
// Generated from exact original function/type fragments; see SOURCE.json.
use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;

mod original {
use super::*;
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

/// One administrator-selected installed role. Tool callers cannot supply these pins.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeJobPin {
	pub executable: String,
	pub sha256: String,
}

/// Presence selects the complete native-only Linux job transport profile.
/// Missing roles fail deserialization; failed admission never selects Python.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeJobEntries {
	pub entry: NativeJobPin,
	pub submit: NativeJobPin,
	pub observation: NativeJobPin,
	pub cancel: NativeJobPin,
	pub launcher: NativeJobPin,
}

impl NativeJobEntries {
	pub(super) fn roles(&self) -> [(&'static str, &NativeJobPin); 5] {
		[
			("hia-job-entry", &self.entry),
			("hia-job-submit", &self.submit),
			("hia-job-observation", &self.observation),
			("hia-job-cancel", &self.cancel),
			("hia-job-launch", &self.launcher),
		]
	}

	pub(super) fn validate(&self) -> Result<()> {
		for (role, pin) in self.roles() {
			let path = Path::new(&pin.executable);
			if !path.is_absolute()
				|| pin.executable.len() > 4096
				|| pin.executable.chars().any(char::is_control)
				|| pin
					.executable
					.split('/')
					.skip(1)
					.any(|part| part.is_empty() || part == "." || part == "..")
				|| path.file_name().and_then(|name| name.to_str()) != Some(role)
				|| pin.sha256.len() != 64
				|| !pin
					.sha256
					.bytes()
					.all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
			{
				bail!(
					"invalid native job role {role}: expected a normalized absolute installed role path and lowercase SHA256"
				);
			}
		}
		Ok(())
	}
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct HostConfig {
	/// Complete administrator-bound native job bundle; absence retains legacy configuration identity.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub native_jobs: Option<NativeJobEntries>,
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
	/// Optional initial cwd allowlist, also enforced in operator mode.
	/// Empty means any cwd reachable by the SSH identity. This admission check
	/// does not confine the program's later filesystem access or chdir calls.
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


#[derive(Deserialize)]
pub struct RuntimeConfig {
    #[serde(default)]
    hosts: BTreeMap<String, HostConfig>,
}
impl RuntimeConfig {
	pub fn host(&self, name: &str) -> Result<&HostConfig> {
		self.hosts
			.get(name)
			.ok_or_else(|| anyhow!("unknown host `{name}`; call host_list for configured names"))
	}
}
struct InstalledRuntimeConfig { config: RuntimeConfig }
static RUNTIME_CONFIG: OnceLock<InstalledRuntimeConfig> = OnceLock::new();
pub fn runtime_config() -> Result<&'static RuntimeConfig> {
	RUNTIME_CONFIG
		.get()
		.map(|installed| &installed.config)
		.ok_or_else(|| anyhow!("runtime tools are disabled; start with --runtime-config <file>"))
}
fn operator_host(name: &str) -> Result<&'static HostConfig> {
	let host = runtime_config()?.host(name)?;
	if host.execution_mode != ExecutionMode::Operator {
		bail!(
			"host `{name}` is isolated; operator authority must be configured by its administrator"
		);
	}
	Ok(host)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostProcessesParams {
	pub host: String,
	#[serde(default)]
	pub after_pid: Option<u32>,
	/// At most 128 process records per response.
	#[serde(default)]
	pub limit: Option<u16>,
}
pub fn policy(params: HostProcessesParams) -> Result<Value> {

	let host = operator_host(&params.host)?;
	if !host.allow_execute {
		bail!("operator process inspection is disabled");
	}

    Ok(json!({"target": host.ssh_target,
              "platform": if host.platform == Platform::Linux { 0 } else { 1 }}))
}
pub fn observe(input: Value) -> Value {
    if input["installed"].as_bool().unwrap_or(true) {
        let config: RuntimeConfig = serde_json::from_value(input["config"].clone()).unwrap();
        assert!(RUNTIME_CONFIG.set(InstalledRuntimeConfig { config }).is_ok());
    }
    let results: Vec<Value> = input["names"].as_array().unwrap().iter().map(|name| {
        let params = HostProcessesParams { host: name.as_str().unwrap().to_owned(), after_pid: None, limit: None };
        match policy(params) {
            Ok(value) => json!({"ok": true, "value": value}),
            Err(error) => json!({"ok": false, "error": error.to_string()}),
        }
    }).collect();
    json!({"results": results})
}
}
fn main() -> Result<()> {
    let mut text = String::new();
    std::io::stdin().read_to_string(&mut text)?;
    let result = original::observe(serde_json::from_str(&text)?);
    println!("{}", serde_json::to_string(&result)?);
    Ok(())
}
