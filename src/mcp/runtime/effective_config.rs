// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Read-only capability projection of loaded policy without secret-bearing values.
use anyhow::{anyhow, bail, Result};
use rmcp::schemars;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

use super::config::{runtime_config, ExecutionMode, Platform, RuntimeConfig};
use crate::mcp::hia_provider::{
	CompletePipelineSourceProfile, HostedScalarObjectOwnerProfile, HostedScalarObjectProfile,
	HostedScalarObjectProofProfile, ScalarCallExecutionProfile, SelfhostModuleProfile,
	TypedScalarWorkspaceProfile,
};
use crate::utils::json_size::serialized_json_size;

const MAX_HOST_ENTRIES: usize = 256;
const MAX_SUMMARY_BYTES: usize = 256 * 1024;
const UNAVAILABLE: &str = "effective runtime configuration is unavailable";
static EFFECTIVE_SUMMARY: OnceLock<String> = OnceLock::new();

#[derive(Debug, Clone, Default, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EffectiveConfigParams {}

#[derive(Serialize)]
struct EffectiveConfigSummary<'a> {
	schema: &'static str,
	scope: &'static str,
	semantics: &'static str,
	redaction: &'static str,
	policy_mutation_supported: bool,
	target_probe_performed: bool,
	controller: ControllerSummary,
	hosts: Vec<HostSummary<'a>>,
	#[serde(skip_serializing_if = "Option::is_none")]
	hia_worker: Option<HiaWorkerSummary<'a>>,
	limits: SummaryLimits,
}

#[derive(Serialize)]
struct HiaWorkerSummary<'a> {
	scope: &'static str,
	host: &'a str,
	registered_contract: &'static str,
	compiled_tool_contract: &'static HiaToolContractSummary,
	worker_probe_performed: bool,
	installed_identity_verified: bool,
	selected_profiles: HiaProfileSummary,
}

#[derive(Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct HiaToolContractSummary {
	scope: String,
	catalog_sha256: String,
	tool_names: Vec<String>,
	candidate_import_formats: Vec<String>,
	client_projection_verified: bool,
}

pub(super) fn registered_hia_contract() -> &'static str {
	if crate::mcp::hia_contract::C703_CONTRACT_SELECTED {
		"c703-native-v1"
	} else {
		"default"
	}
}

fn compiled_hia_tool_contract() -> &'static HiaToolContractSummary {
	static SUMMARY: OnceLock<HiaToolContractSummary> = OnceLock::new();
	SUMMARY.get_or_init(|| {
		use crate::mcp::hia_contract;
		let candidate = hia_contract::input_schema("hia_candidate");
		let mut imports = candidate["properties"]["change"]["oneOf"]
			.as_array()
			.expect("embedded HIA candidate change alternatives")
			.iter()
			.filter(|change| change["properties"]["kind"]["const"] == "import");
		let import = imports.next().expect("embedded HIA candidate import");
		assert!(imports.next().is_none(), "ambiguous HIA candidate import");
		let candidate_import_formats = import["properties"]["format"]["enum"]
			.as_array()
			.expect("embedded HIA candidate import formats")
			.iter()
			.map(|format| {
				format
					.as_str()
					.expect("embedded HIA candidate import format")
					.to_owned()
			})
			.collect();
		HiaToolContractSummary {
			scope: "compiled_catalog_only".into(),
			// This digest is solely of public include_bytes! catalog data. It
			// never hashes the loaded profile, a hidden pin or a worker file.
			catalog_sha256: hia_contract::catalog_sha256(),
			tool_names: hia_contract::catalog_tool_names(),
			candidate_import_formats,
			client_projection_verified: false,
		}
	})
}

pub(super) fn safe_compiled_hia_tool_contract(value: &serde_json::Value) -> bool {
	// Independently enforce the finite DTO and this binary's exact public
	// contract, even if a future renderer passes its own changed projection.
	serde_json::from_value::<HiaToolContractSummary>(value.clone())
		.is_ok_and(|summary| summary == *compiled_hia_tool_contract())
}

#[derive(Serialize)]
struct HiaProfileSummary {
	worker_release: bool,
	native_helpers: bool,
	selfhost_compiler: bool,
	#[serde(skip_serializing_if = "Option::is_none")]
	selfhost_module: Option<SelfhostModuleProfile>,
	selfhost_delivery: bool,
	selfhost_execution: bool,
	scalar_call_execution: Option<ScalarCallExecutionProfile>,
	typed_scalar_workspace: Option<TypedScalarWorkspaceProfile>,
	complete_pipeline_source: Option<CompletePipelineSourceProfile>,
	hosted_scalar_object: Option<HostedScalarObjectProfile>,
	hosted_scalar_object_owner: Option<HostedScalarObjectOwnerProfile>,
	hosted_scalar_object_proof: Option<HostedScalarObjectProofProfile>,
}

#[derive(Serialize)]
struct ControllerSummary {
	workspace_root_count: usize,
	file_workspace_roots_configured: bool,
}

#[derive(Serialize)]
struct HostSummary<'a> {
	alias: &'a str,
	platform: Platform,
	execution_mode: ExecutionMode,
	permissions: PermissionSummary,
	file_api: FileApiSummary,
	named_privileged_action_count: usize,
	checkpoint_pin_configured: bool,
}

#[derive(Serialize)]
struct PermissionSummary {
	allow_execute: bool,
	allow_pty: bool,
	allow_write: bool,
	allow_job_network: bool,
	allow_detached_fallback: bool,
}

#[derive(Serialize)]
struct FileApiSummary {
	read_root_count: usize,
	write_root_count: usize,
	read_paths_configured: bool,
	write_paths_authorized_and_configured: bool,
}

#[derive(Serialize)]
struct SummaryLimits {
	concurrent_execution: &'static str,
	maximum_summary_host_entries: usize,
	maximum_summary_response_bytes: usize,
}

fn render_effective_config(config: Result<&RuntimeConfig>) -> Result<String> {
	// Retrieval and validation errors can contain secret paths, target identities
	// or raw policy fragments. Preserve none of the underlying error chain.
	let config = config.map_err(|_| anyhow!(UNAVAILABLE))?;
	if config.hosts.len() > MAX_HOST_ENTRIES {
		bail!("effective configuration exceeds the bounded host summary limit");
	}
	config.validate().map_err(|_| anyhow!(UNAVAILABLE))?;
	let hosts = config
		.hosts
		.iter()
		.map(|(alias, host)| HostSummary {
			alias,
			platform: host.platform,
			execution_mode: host.execution_mode,
			permissions: PermissionSummary {
				allow_execute: host.allow_execute,
				allow_pty: host.allow_pty,
				allow_write: host.allow_write,
				allow_job_network: host.allow_job_network,
				allow_detached_fallback: host.allow_detached_fallback,
			},
			file_api: FileApiSummary {
				read_root_count: host.allowed_read_path_prefixes.len(),
				write_root_count: host.allowed_write_path_prefixes.len(),
				read_paths_configured: !host.allowed_read_path_prefixes.is_empty(),
				write_paths_authorized_and_configured: host.allow_write
					&& !host.allowed_write_path_prefixes.is_empty(),
			},
			named_privileged_action_count: host.privileged_actions.len(),
			checkpoint_pin_configured: host.checkpoint_binary.is_some()
				&& host.checkpoint_binary_sha256.is_some(),
		})
		.collect();
	// Config validation has already bound the alias and complete selections.
	// Observe no files or workers here: this path must remain usable while
	// HIA execution/discovery is unavailable. Hidden paths and pins stay hidden.
	let hia_worker = config.hia_worker.as_ref().map(|profile| HiaWorkerSummary {
		scope: "configured_profile_only",
		host: &profile.host,
		registered_contract: registered_hia_contract(),
		compiled_tool_contract: compiled_hia_tool_contract(),
		worker_probe_performed: false,
		installed_identity_verified: false,
		selected_profiles: HiaProfileSummary {
			worker_release: profile.worker_release_manifest.is_some(),
			native_helpers: profile.native_helpers_manifest.is_some(),
			selfhost_compiler: profile.selfhost_compiler_manifest.is_some(),
			selfhost_module: profile.selfhost_module_profile,
			selfhost_delivery: profile.selfhost_delivery_profile.is_some(),
			selfhost_execution: profile.selfhost_execution_profile.is_some(),
			scalar_call_execution: profile.scalar_call_execution_profile,
			typed_scalar_workspace: profile.typed_scalar_workspace_profile,
			complete_pipeline_source: profile.complete_pipeline_source_profile,
			hosted_scalar_object: profile.hosted_scalar_object_profile,
			hosted_scalar_object_owner: profile.hosted_scalar_object_owner_profile,
			hosted_scalar_object_proof: profile.hosted_scalar_object_proof_profile,
		},
	});
	// This DTO is an allowlist. Serializing RuntimeConfig and removing selected
	// keys would expose new configuration fields by default. No private policy
	// digest is offered: hashing hidden values can expose low-entropy secrets.
	// The compiled public catalog digest above is independent of that policy.
	let summary = EffectiveConfigSummary {
		schema: "hepta-effective-config-v1",
		scope: "loaded_runtime_policy_capabilities",
		semantics: "Configured flags and counts only; target reachability, path availability, specific argument authorization and existing sudo authorization are not verified.",
		redaction: "capabilities_and_counts_only",
		policy_mutation_supported: false,
		target_probe_performed: false,
		controller: ControllerSummary {
			workspace_root_count: config.controller_workspace_roots.len(),
			file_workspace_roots_configured: !config.controller_workspace_roots.is_empty(),
		},
		hosts,
		hia_worker,
		limits: SummaryLimits {
			concurrent_execution: "unbounded_by_runtime",
			maximum_summary_host_entries: MAX_HOST_ENTRIES,
			maximum_summary_response_bytes: MAX_SUMMARY_BYTES,
		},
	};
	let text = serde_json::to_string_pretty(&summary)?;
	let wire =
		rmcp::model::CallToolResult::success(vec![rmcp::model::ContentBlock::text(text.clone())]);
	if serialized_json_size(&wire)? > MAX_SUMMARY_BYTES {
		bail!("effective configuration exceeds the bounded response limit");
	}
	Ok(text)
}

fn cached_effective_config(
	cache: &OnceLock<String>,
	compute: impl FnOnce() -> Result<String>,
) -> Result<String> {
	if let Some(summary) = cache.get() {
		return Ok(summary.clone());
	}
	// Only immutable loaded policy reaches the production cache. Failed
	// validation or rendering leaves the cell empty; racing successes agree.
	let summary = compute()?;
	Ok(cache.get_or_init(|| summary).clone())
}

pub fn effective_config(_params: EffectiveConfigParams) -> Result<String> {
	let config = runtime_config().map_err(|_| anyhow!(UNAVAILABLE))?;
	// The loaded RuntimeConfig has no reload or mutation path. Retain just the
	// bounded redacted summary, avoiding repeated private regex compilation.
	cached_effective_config(&EFFECTIVE_SUMMARY, || render_effective_config(Ok(config)))
}

#[cfg(test)]
#[path = "effective_config_tests.rs"]
mod tests;
