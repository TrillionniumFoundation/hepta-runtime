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
//! Runtime tools, native analysis workers and per-session context.

//! MCP tool modules and per-call workspace context.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::PathBuf;
use std::sync::OnceLock;

pub mod fs;
mod hia_contract;
#[cfg(target_os = "linux")]
mod hia_helper_process;
pub mod hia_provider;
#[cfg(target_os = "linux")]
mod hia_request_prepare;
pub mod rea;
mod rea_analysis_view;
mod rea_analysis_view_mcp_input;
pub mod rea_apk_evidence;
mod rea_apk_mcp_input;
pub mod rea_apk_signature;
pub mod rea_application;
pub mod rea_artifact_zip;
pub mod rea_asar;
pub mod rea_binary;
pub mod rea_browser;
mod rea_contract;
mod rea_response_encoding;
mod rea_response_frame;
mod rea_response_order;
mod rea_structured_wire;
pub use rea_response_frame::ReaFramedService;
#[cfg(target_os = "linux")]
mod hia_wire_candidate;
pub mod rea_elf_notes;
pub mod rea_evidence;
mod rea_evidence_checkpoint;
mod rea_evidence_export;
mod rea_evidence_file;
mod rea_evidence_import;
mod rea_evidence_readback;
mod rea_evidence_session;
mod rea_evidence_source;
pub mod rea_files;
mod rea_inline_order;
pub mod rea_javascript;
pub mod rea_javascript_graph;
mod rea_mcp_input;
#[cfg(target_os = "linux")]
pub use hia_wire_candidate::capture_hia_resource_http;
#[cfg(target_os = "linux")]
pub mod hia_controller_release;
#[cfg(target_os = "linux")]
mod hia_job_receipt;
mod rea_mcp_transport;
pub use rea_mcp_transport::ReaMcpTransport;
pub mod rea_model;
pub mod rea_provider;
mod rea_recorded_core_parser;
pub mod rea_recorded_core_worker;
pub mod rea_seccomp;
pub mod rea_source_map;
pub mod rea_static;
pub mod rea_store;
pub mod rea_web;
pub mod rea_worker;
mod rea_worker_transport;
pub mod request_ctx;
pub mod runtime;
pub mod server;
pub mod weight;
pub mod weight_affine;
pub mod weight_analytic_terminal;
pub mod weight_artifact;
pub mod weight_b49;
pub mod weight_bellman;
pub mod weight_bellman_selector;
pub mod weight_binary_choice;
pub mod weight_certificate;
pub mod weight_circuit;
pub mod weight_compile_config;
pub mod weight_conditional_compile;
pub mod weight_conditional_compile_mcp;
pub mod weight_confidence_gauge;
pub mod weight_confidence_gauge_owned;
pub mod weight_config;
pub mod weight_exact_rank;
pub mod weight_f16_proposal;
pub mod weight_forward;
pub mod weight_guard;
pub mod weight_guard_journal;
pub mod weight_hidden_scope;
pub mod weight_native;
pub mod weight_norm;
pub mod weight_partial_row;
pub mod weight_policy;
pub mod weight_program;
pub mod weight_program_worker;
mod weight_renewal_bias_compile;
mod weight_renewal_bias_kernel;
mod weight_renewal_fixed_b_compile;
mod weight_renewal_q147;
pub mod weight_ridge;
mod weight_scalenet_pt;
pub mod weight_semantic;
pub mod weight_semantic_certificate;
pub mod weight_session;
pub mod weight_smallhcsn;
pub mod weight_smallhcsn_ndu;
pub mod weight_smallhcsn_proposal;
pub mod weight_span;
pub mod weight_span_artifact;
pub mod weight_tensor;
pub mod weight_terminal_permutation;

// Session working directory is now stored per-server-instance (see server.rs).
// This module only provides helper functions for the session root directory.

static SESSION_ROOT: OnceLock<PathBuf> = OnceLock::new();

/// Set the session root directory (set once at startup from CLI).
/// This is the default workdir for new server instances.
pub fn set_session_root_directory(path: PathBuf) {
	SESSION_ROOT.set(path).ok();
}

/// Get the session root directory (default for new sessions).
pub fn get_session_root_directory() -> PathBuf {
	SESSION_ROOT
		.get()
		.cloned()
		.unwrap_or_else(|| std::env::current_dir().unwrap_or_default())
}

/// MCP tool call with per-session working directory context.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpToolCall {
	pub tool_name: String,
	pub parameters: Value,
	#[serde(default)]
	pub tool_id: String,
	/// Per-session working directory for this call.
	pub workdir: PathBuf,
}

impl McpToolCall {
	/// Create a test call with default working directory.
	#[cfg(test)]
	pub fn test_call(tool_name: &str, parameters: Value) -> Self {
		Self {
			tool_name: tool_name.to_string(),
			parameters,
			tool_id: "test".to_string(),
			workdir: std::env::current_dir().unwrap_or_default(),
		}
	}
}
