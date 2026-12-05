// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Exact original typed host/native-job observations; SOURCE.json states the boundary.
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::BufRead;
use std::path::{Path, PathBuf};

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


// Exact original first three fields; later RuntimeConfig fields are outside this fixture.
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
    pub fn validate_native_prefix(&self) -> Result<&str> {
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
			if let Some(native) = &host.native_jobs {
				if host.platform != Platform::Linux {
					bail!("native job transport requires Linux on host `{name}`");
				}
				native
					.validate()
					.with_context(|| format!("native job profile for host `{name}`"))?;
			}

            // This is the observation boundary, not the original checkpoint body.
            // Return on the first sorted host: later hosts follow its checkpoint
            // and all its remaining validation in the actual original function.
            return Ok(name.as_str());
        }
        bail!("oracle invariant: nonempty host map did not yield a first host")
    }
}
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    id: String,
    mode: String,
    source: String,
    #[serde(default)]
    tags: Vec<String>,
}

fn serde_error(error: serde_json::Error) -> Value {
    json!({"display": error.to_string(), "full_chain": error.to_string(),
           "chain": [error.to_string()], "line": error.line(),
           "column": error.column(), "class": format!("{:?}", error.classify())})
}

fn validation_error(error: anyhow::Error) -> Value {
    let chain: Vec<String> = error.chain().map(|part| part.to_string()).collect();
    json!({"display": error.to_string(), "full_chain": format!("{:#}", error),
           "chain": chain})
}

fn observe(request: &Request) -> Result<Value> {
    let value = match request.mode.as_str() {
        "host" => match serde_json::from_str::<original::HostConfig>(&request.source) {
            Ok(host) => json!({"stage": "host_deserialize", "parsed": true,
                "host_compact": serde_json::to_string(&host)?,
                "semantic_validation_executed": false,
                "whole_startup_qualified": false}),
            Err(error) => json!({"stage": "host_deserialize", "parsed": false,
                "error": serde_error(error), "semantic_validation_executed": false,
                "whole_startup_qualified": false}),
        },
        "pin" => match serde_json::from_str::<original::NativeJobPin>(&request.source) {
            Ok(pin) => json!({"stage": "native_job_pin_deserialize", "parsed": true,
                "pin_compact": serde_json::to_string(&pin)?,
                "semantic_validation_executed": false,
                "whole_startup_qualified": false}),
            Err(error) => json!({"stage": "native_job_pin_deserialize", "parsed": false,
                "error": serde_error(error), "semantic_validation_executed": false,
                "whole_startup_qualified": false}),
        },
        "native_jobs" => match serde_json::from_str::<original::NativeJobEntries>(&request.source) {
            Ok(entries) => {
                let serialized = serde_json::to_string(&entries)?;
                match entries.validate() {
                    Ok(()) => json!({"stage": "native_jobs_validate", "parsed": true,
                        "native_jobs_compact": serialized, "native_jobs_valid": true,
                        "whole_startup_qualified": false}),
                    Err(error) => json!({"stage": "native_jobs_validate", "parsed": true,
                        "native_jobs_compact": serialized, "native_jobs_valid": false,
                        "error": validation_error(error), "whole_startup_qualified": false}),
                }
            }
            Err(error) => json!({"stage": "native_jobs_deserialize", "parsed": false,
                "error": serde_error(error), "semantic_validation_executed": false,
                "whole_startup_qualified": false}),
        },
        "prefix" => match serde_json::from_str::<original::RuntimeConfig>(&request.source) {
            Ok(config) => {
                let fixture_compact = serde_json::to_string(&config)?;
                let hosts: BTreeMap<String, String> = config.hosts.iter()
                    .map(|(name, host)| Ok((name.clone(), serde_json::to_string(host)?)))
                    .collect::<Result<_>>()?;
                match config.validate_native_prefix() {
                    Ok(name) => json!({"stage": "startup_prefix", "parsed": true,
                        "runtime_container": "three-field-fixture", "runtime_fixture_compact": fixture_compact,
                        "host_compact": hosts, "reached_before_checkpoint": true,
                        "boundary_host": name, "checkpoint_executed": false,
                        "later_host_semantics_executed": false,
                        "whole_startup_qualified": false}),
                    Err(error) => json!({"stage": "startup_prefix", "parsed": true,
                        "runtime_container": "three-field-fixture", "runtime_fixture_compact": fixture_compact,
                        "host_compact": hosts, "reached_before_checkpoint": false,
                        "error": validation_error(error), "checkpoint_executed": false,
                        "later_host_semantics_executed": false,
                        "whole_startup_qualified": false}),
                }
            }
            Err(error) => json!({"stage": "runtime_fixture_deserialize", "parsed": false,
                "runtime_container": "three-field-fixture", "error": serde_error(error),
                "semantic_validation_executed": false, "whole_startup_qualified": false}),
        },
        _ => bail!("unknown oracle mode: {}", request.mode),
    };
    Ok(json!({"schema": "hepta.runtime.config-native-jobs.original-observation.v1",
        "id": request.id, "mode": request.mode, "tags": request.tags,
        "source_bytes": request.source.len(), "observation": value}))
}

fn main() -> Result<()> {
    for line in std::io::stdin().lock().lines() {
        let line = line?;
        let value = match serde_json::from_str::<Request>(&line) {
            Ok(request) => match observe(&request) {
                Ok(value) => value,
                Err(error) => json!({"schema": "hepta.runtime.config-native-jobs.harness-error.v1",
                    "id": request.id, "error": validation_error(error),
                    "observation_produced": false}),
            },
            Err(error) => json!({"schema": "hepta.runtime.config-native-jobs.harness-error.v1",
                "error": serde_error(error), "observation_produced": false}),
        };
        println!("{}", serde_json::to_string(&value)?);
    }
    Ok(())
}
