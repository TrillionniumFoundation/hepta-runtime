// Copyright 2026 Muvon Un Limited
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//! Runtime command-line transport, policy and optional durability settings.

use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(name = "hepta-runtime")]
#[command(version, author = "TrillionniumFoundation")]
#[command(about = "Policy-enforced multi-host MCP runtime", long_about = None)]
pub struct Cli {
	#[command(subcommand)]
	pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
	/// Internal fixed-FD, read-only local filesystem worker.
	#[cfg(target_os = "macos")]
	#[command(hide = true)]
	LocalReadWorker,
	/// Start MCP server exposing filesystem tools (view, text_editor, batch_edit, shell, workdir, extract_lines)
	Mcp {
		/// Working directory for filesystem operations (default: current directory).
		/// Supports ssh:// or sftp:// paths for remote filesystem access.
		#[arg(long, value_name = "PATH")]
		path: Option<PathBuf>,

		/// Serve authenticated HTTP on loopback instead of stdio (e.g., "127.0.0.1:12345")
		#[arg(long, value_name = "HOST:PORT")]
		bind: Option<String>,

		/// Path to SSH private key for remote filesystem access
		#[arg(long, value_name = "FILE")]
		ssh_key: Option<String>,

		/// SSH connection timeout in seconds for remote filesystem access
		#[arg(long, value_name = "SECS")]
		ssh_timeout: Option<u64>,

		/// Hepta Runtime host/policy JSON. Enables multi-host process, PTY, inspection and exact privileged-action tools.
		#[arg(long, value_name = "FILE")]
		runtime_config: Option<PathBuf>,

		/// Admit a complete pinned HIA controller release before serving any request.
		#[arg(long, value_name = "FILE", requires_all = ["runtime_config", "hia_controller_sha256"])]
		hia_controller_manifest: Option<PathBuf>,

		/// Exact SHA-256 of the installed HIA controller manifest.
		#[arg(long, value_name = "SHA256", requires = "hia_controller_manifest")]
		hia_controller_sha256: Option<String>,

		/// Privately retain same-read configuration identity after successful installation (Unix).
		/// Does not expose policy digests through MCP or certify service readiness.
		#[arg(long, requires = "runtime_config")]
		runtime_private_config_receipt: bool,

		/// File containing the X-Hepta-Runtime-Token value for HTTP MCP requests.
		#[arg(long, value_name = "FILE")]
		auth_token_file: Option<PathBuf>,

		/// Prepare verified private audit/result stores before accepting requests.
		#[arg(long, requires = "runtime_config")]
		runtime_prewarm: bool,

		/// Batch at most 32 already queued audit operations, without a gather timer.
		#[arg(long, requires = "runtime_config")]
		runtime_audit_group_commit: bool,

		/// Explicit private profile authorizing bounded cached SSH authentication for job observations.
		#[arg(long, value_name = "FILE", requires = "runtime_config")]
		runtime_observation_pool_profile: Option<PathBuf>,

		/// Also use the explicitly configured observation pool for file_info and binary_read.
		#[arg(long, requires_all = ["runtime_config", "runtime_observation_pool_profile"])]
		runtime_file_observation_pool: bool,
	},
	/// Internal, stdin-only REA analysis worker. Does not open any artifact path.
	#[command(hide = true)]
	ReaWorker {
		/// Display-only path; bytes are provided on stdin, not read by this worker.
		#[arg(long)]
		selected_path: String,
		/// Internal test proving syscall denials after worker input admission.
		#[arg(long, hide = true)]
		sandbox_probe: bool,
	},
	/// Internal model parser. Reads one admitted read-only regular-file descriptor.
	#[command(hide = true)]
	ReaModelWorker {
		#[arg(long)]
		request: String,
	},
	/// Evaluate a finite acyclic policy graph read from standard input.
	WeightPolicy {
		/// Bounds for one common settlement fee multiplier.
		#[arg(long, value_names = ["MIN", "MAX"], num_args = 2, conflicts_with = "uncertainty")]
		fee_band: Vec<f64>,
		/// Bounds for independent fees and ordered branch-probability tilts.
		#[arg(long, value_names = ["MIN", "MAX", "RADIUS"], num_args = 3)]
		uncertainty: Vec<f64>,
		/// Plan a shared WAIT/READ/REPAIR readout-bias shift from a graph and frozen scores.
		#[arg(long, value_names = ["MIN", "MAX", "RADIUS"], num_args = 3, conflicts_with_all = ["fee_band", "uncertainty"])]
		plan_q_bias: Vec<f64>,
		/// Verify the actual reopened candidate actions against KEEP at both fee limits.
		#[arg(long, value_names = ["MIN", "MAX"], num_args = 2, conflicts_with_all = ["fee_band", "uncertainty", "plan_q_bias"])]
		verify_q_bias: Vec<f64>,
		/// Retain a bounded candidate plan including the best original interior shift.
		#[arg(long, value_names = ["MIN", "MAX", "RADIUS", "LIMIT"], num_args = 4, conflicts_with_all = ["fee_band", "uncertainty", "plan_q_bias", "verify_q_bias"])]
		plan_q_bias_candidates: Vec<f64>,
		/// Select by actual reopened actions, or KEEP, for every regenerated plan member.
		#[arg(long, value_names = ["MIN", "MAX", "RADIUS", "LIMIT"], num_args = 4, conflicts_with_all = ["fee_band", "uncertainty", "plan_q_bias", "verify_q_bias", "plan_q_bias_candidates"])]
		select_q_bias_candidates: Vec<f64>,
	},
	/// Internal pinned native transport for an existing weight worker job.
	#[command(hide = true)]
	WeightClient(hepta_runtime::mcp::weight_native::WeightClientArgs),
	/// Internal pinned static-provider worker. Reads one structured request on stdin.
	#[command(hide = true)]
	ReaStaticWorker,
	/// Internal bounded JS/TS AST parser over controller-admitted source bytes.
	#[command(hide = true)]
	ReaJavascriptWorker,
	/// Internal bounded source-map parser over controller-admitted bytes.
	#[command(hide = true)]
	ReaSourceMapWorker,
	/// Internal isolated ELF note parser.
	#[command(hide = true)]
	ReaElfNotesWorker,
	/// Internal recorded-core decoder over one digest-bound captured stdin frame.
	#[command(hide = true)]
	ReaRecordedCoreWorker,
	/// Internal native weight program over one bounded digest-bound stdin frame.
	#[command(hide = true)]
	WeightProgramWorker,
	/// Internal bounded APK signature verifier over captured stdin bytes.
	#[command(hide = true)]
	ReaApkSignatureWorker,
	/// Internal bounded static APK report over controller-admitted bytes.
	#[command(hide = true)]
	ReaApkStaticWorker,
	/// Fixed local-resource capture under an existing durable process job (Linux).
	ReaBrowserCapture(hepta_runtime::mcp::rea_browser::BrowserCaptureArgs),
	/// Internal bounded ASAR parser over one admitted read-only descriptor.
	#[command(hide = true)]
	ReaAsarWorker {
		#[arg(long)]
		request: String,
	},
	/// Internal ZIP directory parser over one admitted read-only descriptor.
	#[command(hide = true)]
	ReaArchiveWorker {
		#[arg(long)]
		request: String,
	},
}

#[cfg(test)]
#[path = "cli_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "cli_recorded_core_tests.rs"]
mod recorded_core_tests;

#[cfg(test)]
#[path = "cli_config_receipt_tests.rs"]
mod config_receipt_tests;
