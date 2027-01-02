// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Read-only capability projection of loaded policy without secret-bearing values.
use anyhow::{anyhow, bail, Result};
use rmcp::schemars;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

use super::config::{runtime_config, ExecutionMode, Platform, RuntimeConfig};
use super::hia_release_terminal_profile::{ManagerScope, Profile as TerminalProfile};
use crate::mcp::hia_provider::{
	CompletePipelineSourceProfile, HostedScalarObjectOwnerProfile, HostedScalarObjectProfile,
	HostedScalarObjectProofProfile, ModuleSourceCapabilities, OrdinaryExecutionMode,
	ScalarCallExecutionProfile, SelfhostModuleProfile, TypedScalarWorkspaceProfile,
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
	#[serde(skip_serializing_if = "Option::is_none")]
	hia_native_read: Option<HiaNativeReadSummary<'a>>,
	#[serde(skip_serializing_if = "Option::is_none")]
	android_scalar: Option<AndroidScalarSummary>,
	limits: SummaryLimits,
}

#[derive(Serialize)]
struct AndroidScalarSummary {
	profile: &'static str,
	mode: &'static str,
	scope: &'static str,
	default_hia_contract_changed: bool,
	device_execution_qualified: bool,
	restart_business_retry: bool,
}

#[derive(Serialize)]
struct HiaNativeReadSummary<'a> {
	scope: &'static str,
	host: &'a str,
	implementation: &'static str,
	subject_schema: &'static str,
	tools: [&'static str; 1],
	artifact_resource_read: bool,
	request_bytes: u64,
	native_process_seconds: u64,
	worker_probe_performed: bool,
	installed_identity_verified: bool,
	#[serde(skip_serializing_if = "Option::is_none")]
	terminal_deployment: Option<HiaTerminalDeploymentSummary>,
}

#[derive(Serialize)]
struct HiaWorkerSummary<'a> {
	scope: &'static str,
	host: &'a str,
	registered_contract: &'static str,
	worker_probe_performed: bool,
	installed_identity_verified: bool,
	selected_profiles: HiaProfileSummary,
	#[serde(skip_serializing_if = "Option::is_none")]
	module_profiles: Option<ModuleSourceCapabilities>,
	#[serde(skip_serializing_if = "Option::is_none")]
	ordinary_execution: Option<HiaOrdinaryExecutionSummary>,
	#[serde(skip_serializing_if = "Option::is_none")]
	terminal_deployment: Option<HiaTerminalDeploymentSummary>,
}

/// The explicit source view is discovery only. It neither probes a target nor
/// grants a current-process lease or Linux containment on a Mac host.
#[derive(Serialize)]
struct HiaOrdinaryExecutionSummary {
	execution_mode: &'static str,
	tools: Vec<&'static str>,
	source_availability_only: bool,
	linux_cgroup_limits: bool,
	detached_descendant_containment: bool,
	native_execution_qualified: bool,
}

/// Configuration requirements only. No target, installation or authority is
/// probed by this summary, and no configured selection qualifies execution.
#[derive(Serialize)]
struct HiaTerminalDeploymentSummary {
	scope: &'static str,
	profile: TerminalProfile,
	manager_scope: Option<ManagerScope>,
	required_platform: Platform,
	required_architecture: &'static str,
	required_execution_mode: ExecutionMode,
	immutable_worker_release_required: bool,
	original_release_ledger_required: bool,
	same_boot_only: bool,
	installed_gateway_required: bool,
	job_observation_pool_compatible: bool,
	lsm_execution_permission_required: bool,
	target_prerequisites_observed: bool,
	sealed_execution_qualified: bool,
	whole_business_worker_qualified: bool,
}

impl HiaTerminalDeploymentSummary {
	fn new(profile: TerminalProfile) -> Self {
		let manager_scope = profile.manager_scope();
		Self {
			scope: "configured_terminal_requirements_only",
			profile,
			manager_scope,
			required_platform: Platform::Linux,
			required_architecture: "x86_64",
			required_execution_mode: ExecutionMode::Operator,
			immutable_worker_release_required: true,
			original_release_ledger_required: true,
			same_boot_only: true,
			installed_gateway_required: profile.requires_installed_gateway(),
			job_observation_pool_compatible: manager_scope.is_none(),
			lsm_execution_permission_required: true,
			target_prerequisites_observed: false,
			sealed_execution_qualified: false,
			whole_business_worker_qualified: false,
		}
	}
}

#[derive(Serialize)]
struct HiaProfileSummary {
	worker_release: bool,
	native_helpers: bool,
	selfhost_compiler: bool,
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
		registered_contract: if let Some(mode) = profile.execution_mode {
			mode.as_str()
		} else if crate::mcp::hia_contract::C703_CONTRACT_SELECTED {
			"c703-native-v1"
		} else {
			"default"
		},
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
		module_profiles: profile
			.execution_mode
			.is_none()
			.then(SelfhostModuleProfile::source_capabilities),
		ordinary_execution: profile
			.execution_mode
			.map(|mode| HiaOrdinaryExecutionSummary {
				execution_mode: mode.as_str(),
				tools: match mode {
					OrdinaryExecutionMode::MacosArm64ScalarExecutable => {
						crate::mcp::hia_contract::MACOS_SCALAR_TOOLS
					}
					OrdinaryExecutionMode::LinuxOwnedNativeV1 => {
						crate::mcp::hia_contract::LINUX_OWNED_TOOLS
					}
				}
				.iter()
				.copied()
				.filter(|tool| crate::mcp::hia_provider::tool_enabled(config, tool))
				.collect(),
				source_availability_only: true,
				linux_cgroup_limits: false,
				detached_descendant_containment: false,
				native_execution_qualified: false,
			}),
		terminal_deployment: config
			.hia_worker_terminal
			.as_ref()
			.map(|selection| HiaTerminalDeploymentSummary::new(selection.profile)),
	});
	let hia_native_read = config
		.hia_native_read
		.as_ref()
		.map(|profile| HiaNativeReadSummary {
			scope: "configured_profile_only",
			host: &profile.host,
			implementation: "native-hia-read",
			subject_schema: "hepta.hia.worker-release-subject.v2",
			tools: ["hia_read"],
			artifact_resource_read: true,
			request_bytes: profile.limits.request_bytes,
			native_process_seconds: profile.limits.native_process_seconds,
			worker_probe_performed: false,
			installed_identity_verified: false,
			terminal_deployment: config
				.hia_worker_terminal
				.as_ref()
				.map(|selection| HiaTerminalDeploymentSummary::new(selection.profile)),
		});
	// This DTO is an allowlist. Serializing RuntimeConfig and removing selected
	// keys would expose new configuration fields by default. No digest is offered:
	// even a hash of hidden policy can become an oracle for low-entropy secrets.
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
		hia_native_read,
		android_scalar: config.android_scalar.as_ref().map(|selection| AndroidScalarSummary {
			profile: super::android_scalar_runtime::PROFILE,
			mode: selection.mode.as_str(),
			scope: "configured_finite_device_adapter_only",
			default_hia_contract_changed: false,
			device_execution_qualified: false,
			restart_business_retry: false,
		}),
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

#[cfg(test)]
#[path = "effective_config_macos_tests.rs"]
mod macos_tests;

#[cfg(test)]
#[path = "effective_config_profile_retention_tests.rs"]
mod profile_retention_tests;
