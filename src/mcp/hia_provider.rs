// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Pinned HIA tools over the existing durable native process owner.
//!
//! The administrator selects one installation and private operator namespace.
//! Model arguments never select an executable, host, storage root or authority.
//! Exact retries observe the original job. Even a first-call race uses native's
//! no-relaunch entry path; a timeout or incomplete report cannot become success.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use super::hia_contract::{self, sha256, ContractView, MAX_WORKER_BYTES};
use super::runtime::config::{runtime_config, valid_name, Platform, RuntimeConfig};
use super::runtime::jobs::ProcessStartParams;

const SELFHOST_SCALAR_SHARED_DELIVERY: &str = "selfhost-scalar-shared-v1";
const SELFHOST_SCALAR_SHARED_EXECUTION: &str = "selfhost-scalar-shared-execution-v1";
const SELFHOST_SCALAR_LEAF_DELIVERY: &str = "selfhost-scalar-leaf-v1";
const SELFHOST_SCALAR_LEAF_EXECUTION: &str = "selfhost-scalar-leaf-execution-v1";

const HOSTED_ARM64_SUPPLIED_OBJECT_METHOD: &str = "arm64-scalar-supplied-object-smt-v1";
const HOSTED_ARM64_SUPPLIED_OBJECT_CHECKER: &str = "hepta.hia_arm64_object_validation._validate";

/// Finite hosted object producers selected by the operator, never by a tool caller.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum HostedScalarObjectProfile {
	#[serde(rename = "hepta.hia.program.macos-arm64-scalar-object-hosted.v1")]
	MacosArm64ScalarV1,
	#[serde(rename = "hepta.hia.program.android-arm64-scalar-object-hosted.v1")]
	AndroidArm64ScalarV1,
}

impl HostedScalarObjectProfile {
	fn as_str(self) -> &'static str {
		match self {
			Self::MacosArm64ScalarV1 => "hepta.hia.program.macos-arm64-scalar-object-hosted.v1",
			Self::AndroidArm64ScalarV1 => "hepta.hia.program.android-arm64-scalar-object-hosted.v1",
		}
	}

	fn target_triple(self) -> &'static str {
		match self {
			Self::MacosArm64ScalarV1 => "arm64-apple-macos13",
			Self::AndroidArm64ScalarV1 => "aarch64-linux-android",
		}
	}

	fn object_format(self) -> &'static str {
		match self {
			Self::MacosArm64ScalarV1 => "MACHO64",
			Self::AndroidArm64ScalarV1 => "ELF64",
		}
	}
}

/// Versioned HIA component owners, selected only by the operator.
/// The v3 raw-intake path is distinct from already hosted dict/Program snapshots.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum HostedScalarObjectOwnerProfile {
	#[serde(rename = "hepta.hia.program.arm64-scalar-hia-lowering-object.v1")]
	NativeLoweringV1,
	#[serde(rename = "hepta.hia.program.arm64-scalar-hia-lowering-object.v2")]
	NativeCoreLoweringV2,
	#[serde(rename = "hepta.hia.program.arm64-scalar-hia-lowering-object.v3")]
	NativeJsonCorePacketLoweringV3,
}

impl HostedScalarObjectOwnerProfile {
	fn as_str(self) -> &'static str {
		match self {
			Self::NativeLoweringV1 => "hepta.hia.program.arm64-scalar-hia-lowering-object.v1",
			Self::NativeCoreLoweringV2 => "hepta.hia.program.arm64-scalar-hia-lowering-object.v2",
			Self::NativeJsonCorePacketLoweringV3 => {
				"hepta.hia.program.arm64-scalar-hia-lowering-object.v3"
			}
		}
	}
}

/// Optional finite supplied-object semantics, distinct from Core-only delivery.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum HostedScalarObjectProofProfile {
	#[serde(rename = "hepta.hia.arm64-scalar-supplied-object-semantics.v1")]
	SuppliedObjectSemanticsV1,
}

impl HostedScalarObjectProofProfile {
	fn as_str(self) -> &'static str {
		match self {
			Self::SuppliedObjectSemanticsV1 => {
				"hepta.hia.arm64-scalar-supplied-object-semantics.v1"
			}
		}
	}
}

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

/// Independent compile-only resource workspace selection. The private resource
/// ABI is retained as data; it grants no live buffer ownership or target execution.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum ResourceWorkspaceProfile {
	#[serde(rename = "hepta.hia.agent.resource-workspace-elf.v1")]
	FourOwnerElfV1,
}

impl ResourceWorkspaceProfile {
	fn as_str(self) -> &'static str {
		match self {
			Self::FourOwnerElfV1 => "hepta.hia.agent.resource-workspace-elf.v1",
		}
	}
}

/// Source-export compilation of the fixed original f0 compiler. This profile
/// neither aliases an installed worker nor enables compiler or generated ELF execution.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum CompilerOwnedSourceProfile {
	#[serde(rename = "hepta.hia.agent.compiler-owned-rww-source.v1")]
	FixedF0RwwV1,
}

impl CompilerOwnedSourceProfile {
	fn as_str(self) -> &'static str {
		match self {
			Self::FixedF0RwwV1 => "hepta.hia.agent.compiler-owned-rww-source.v1",
		}
	}
}

/// Explicit source-export object pipeline; selection never authorizes generated code.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum CompletePipelineSourceProfile {
	#[serde(rename = "hepta.hia.agent.complete-pipeline-source-object.v1")]
	ObjectV1,
}

impl CompletePipelineSourceProfile {
	fn as_str(self) -> &'static str {
		match self {
			Self::ObjectV1 => "hepta.hia.agent.complete-pipeline-source-object.v1",
		}
	}
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HiaWorkerProfile {
	pub host: String,
	/// Operator-only immutable native Worker subject. Never a public tool input.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub worker_release_manifest: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub worker_release_sha256: Option<String>,
	/// Fixed private native lease helper; never selected by a tool caller.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub worker_release_ledger_config: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub worker_release_ledger_sha256: Option<String>,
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
	/// Hosted, object-only cross-target delivery. Absence preserves existing identities.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub hosted_scalar_object_profile: Option<HostedScalarObjectProfile>,
	/// Optional HIA native lowering/container pair; omitted fields preserve legacy selection shape.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub hosted_scalar_object_owner_profile: Option<HostedScalarObjectOwnerProfile>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub hosted_scalar_object_lowering_manifest: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub hosted_scalar_object_lowering_manifest_sha256: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub hosted_scalar_object_container_manifest: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub hosted_scalar_object_container_manifest_sha256: Option<String>,
	/// Core owner selected by v2/v3; absent for v1 and defaults.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub hosted_scalar_object_core_admission_manifest: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub hosted_scalar_object_core_admission_manifest_sha256: Option<String>,
	/// v3 selects all three additional pairs; absence preserves default/v1/v2 bytes.
	/// Raw artifact intake uses JSON owners; emission uses the admitted canonical
	/// Core with the packet owner. A selected identity is not an entry observation.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub hosted_scalar_object_json_decode_manifest: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub hosted_scalar_object_json_decode_manifest_sha256: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub hosted_scalar_object_json_canonical_manifest: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub hosted_scalar_object_json_canonical_manifest_sha256: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub hosted_scalar_object_packet_manifest: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub hosted_scalar_object_packet_manifest_sha256: Option<String>,
	/// Explicit object semantics checker; omitted profiles remain Core-only.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub hosted_scalar_object_proof_profile: Option<HostedScalarObjectProofProfile>,
	/// The fixed graph/object/linker/frontend composition is nine fields, all present or all absent.
	/// Omitted fields preserve the old profile and durable request serialization.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub resource_workspace_profile: Option<ResourceWorkspaceProfile>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub resource_workspace_graph_manifest: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub resource_workspace_graph_manifest_sha256: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub resource_workspace_object_manifest: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub resource_workspace_object_manifest_sha256: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub resource_workspace_linker_manifest: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub resource_workspace_linker_manifest_sha256: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub resource_workspace_frontend_manifest: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub resource_workspace_frontend_manifest_sha256: Option<String>,
	/// Ten source-export fields, all present or absent; no installed-worker alias.
	/// Omission preserves every existing profile and durable request identity.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub compiler_owned_source_profile: Option<CompilerOwnedSourceProfile>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub compiler_owned_source_root: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub compiler_owned_source_graph_manifest: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub compiler_owned_source_graph_manifest_sha256: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub compiler_owned_source_object_manifest: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub compiler_owned_source_object_manifest_sha256: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub compiler_owned_source_linker_manifest: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub compiler_owned_source_linker_manifest_sha256: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub compiler_owned_source_frontend_manifest: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub compiler_owned_source_frontend_manifest_sha256: Option<String>,
	/// Six operator-only source/pipeline/cold fields, all present or absent.
	/// Absence preserves existing serialization and request ownership.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub complete_pipeline_source_profile: Option<CompletePipelineSourceProfile>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub complete_pipeline_source_root: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub complete_pipeline_source_manifest: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub complete_pipeline_source_manifest_sha256: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub complete_pipeline_source_cold_report: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub complete_pipeline_source_cold_report_sha256: Option<String>,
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

fn inside(path: &str, roots: &[String]) -> bool {
	roots.iter().any(|root| Path::new(path).starts_with(root))
}

pub(super) fn validate_profile(config: &RuntimeConfig) -> Result<()> {
	let Some(profile) = &config.hia_worker else {
		return Ok(());
	};
	if !valid_name(&profile.host) {
		bail!("invalid HIA worker host alias");
	}
	let host = config.host(&profile.host)?;
	let release_selected =
		profile.worker_release_manifest.is_some() || profile.worker_release_sha256.is_some();
	// Old-owner observation does not require permission for a new execution.
	if host.platform != Platform::Linux
		|| (!release_selected && (!host.allow_execute || !host.allow_write))
	{
		bail!("HIA worker requires an executing, writable configured Linux host");
	}
	match (
		&profile.worker_release_manifest,
		&profile.worker_release_sha256,
	) {
		(None, None) => {}
		(Some(path), Some(digest)) => {
			if !super::rea_provider::is_sha256(digest)
				|| !super::rea_provider::absolute_normal_path(path)
				|| !inside(path, &host.allowed_read_path_prefixes)
				|| inside(path, &host.protected_path_prefixes)
				|| Path::new(path).starts_with(&profile.state_root)
			{
				bail!("Worker release selection requires a pinned immutable permitted manifest");
			}
			if host.execution_mode != super::runtime::config::ExecutionMode::Operator {
				bail!(
					"selected Worker image capture is unavailable in the isolated execution lane"
				);
			}
			let selected = serde_json::to_value(profile)?;
			if selected
				.as_object()
				.context("HIA profile is not an object")?
				.keys()
				.any(|key| key.starts_with("selfhost_") || key.starts_with("hosted_scalar_"))
			{
				bail!("native Worker release selection does not admit hosted or selfhost component overrides");
			}
			if selected
				.as_object()
				.context("HIA profile is not an object")?
				.keys()
				.any(|key| key.starts_with("typed_scalar_workspace_"))
			{
				bail!("native Worker release selection does not admit Typed workspace component overrides");
			}
			if selected
				.as_object()
				.context("HIA profile is not an object")?
				.keys()
				.any(|key| {
					key.starts_with("resource_workspace_")
						|| key.starts_with("compiler_owned_source_")
						|| key.starts_with("complete_pipeline_source_")
				}) {
				bail!("native Worker release selection does not admit resource or compiler source component overrides");
			}
		}
		_ => bail!("Worker release manifest and exact digest must be configured together"),
	}
	match (&profile.worker_release_ledger_config, &profile.worker_release_ledger_sha256) {
        (None,None) if !release_selected => {}
        (Some(path),Some(digest)) if release_selected => {
            if !super::rea_provider::is_sha256(digest)
                || !super::rea_provider::absolute_normal_path(path)
                || !inside(path,&host.allowed_read_path_prefixes)
                || inside(path,&host.protected_path_prefixes)
                || Path::new(path).starts_with(&profile.state_root) {
                bail!("selected Worker requires its pinned fixed private lease helper configuration");
            }
        }
        _ => bail!("Worker release and its complete private ledger helper selection must be configured together"),
    }
	if ![
		&profile.worker_sha256,
		&profile.backend_sha256,
		&profile.catalog_sha256,
	]
	.into_iter()
	.all(|digest| super::rea_provider::is_sha256(digest))
	{
		bail!("HIA worker requires exact lowercase SHA256 installation pins");
	}
	if profile.catalog_sha256 != hia_contract::catalog_sha256() {
		bail!("HIA worker catalog differs from the runtime's registered tool contract");
	}
	// A separately built contract cannot advertise or admit the other branch's owners.
	// The build-selected catalog is fixed; omitted operator fields keep their old shape.
	if hia_contract::C703_CONTRACT_SELECTED
		&& (profile.hosted_scalar_object_profile.is_some()
			|| profile.hosted_scalar_object_owner_profile.is_some()
			|| profile.hosted_scalar_object_proof_profile.is_some()
			|| profile.selfhost_delivery_profile.as_deref() == Some(SELFHOST_SCALAR_LEAF_DELIVERY)
			|| profile.selfhost_execution_profile.as_deref()
				== Some(SELFHOST_SCALAR_LEAF_EXECUTION))
	{
		bail!("the c703-native-v1 build contract does not admit leaf or ARM operator profiles");
	}
	let typed_pairs = match (
		profile.typed_scalar_workspace_profile,
		profile.typed_scalar_workspace_graph_manifest.as_deref(),
		profile
			.typed_scalar_workspace_graph_manifest_sha256
			.as_deref(),
		profile.typed_scalar_workspace_object_manifest.as_deref(),
		profile
			.typed_scalar_workspace_object_manifest_sha256
			.as_deref(),
		profile.typed_scalar_workspace_linker_manifest.as_deref(),
		profile
			.typed_scalar_workspace_linker_manifest_sha256
			.as_deref(),
	) {
		(None, None, None, None, None, None, None) => Vec::new(),
		(
			Some(TypedScalarWorkspaceProfile::ThreeOwnerElfV1),
			Some(graph),
			Some(graph_sha),
			Some(object),
			Some(object_sha),
			Some(linker),
			Some(linker_sha),
		) => vec![
			(graph, graph_sha),
			(object, object_sha),
			(linker, linker_sha),
		],
		_ => bail!("HIA Typed workspace delivery requires all seven fixed administrator fields"),
	};
	if !typed_pairs.is_empty() {
		if hia_contract::C703_CONTRACT_SELECTED {
			bail!("the c703-native-v1 build contract does not admit Typed workspace operator profiles");
		}
		let selected = serde_json::to_value(profile)?;
		if release_selected
			|| profile.worker_release_ledger_config.is_some()
			|| profile.worker_release_ledger_sha256.is_some()
			|| selected
				.as_object()
				.context("HIA profile is not an object")?
				.keys()
				.any(|key| {
					key.starts_with("hosted_scalar_")
						|| key.starts_with("resource_workspace_")
						|| key.starts_with("compiler_owned_source_")
						|| key.starts_with("complete_pipeline_source_")
				}) || profile.native_helpers_manifest.is_some()
			|| profile.native_helpers_sha256.is_some()
			|| profile.selfhost_compiler_manifest.is_some()
			|| profile.selfhost_compiler_sha256.is_some()
			|| profile.selfhost_delivery_profile.is_some()
			|| profile.selfhost_execution_profile.is_some()
		{
			bail!("HIA Typed workspace delivery excludes other helpers, producers, execution profiles and Worker releases");
		}
		let paths: BTreeSet<_> = typed_pairs.iter().map(|(path, _)| *path).collect();
		if paths.len() != 3 {
			bail!("HIA Typed workspace owners require three distinct manifest paths");
		}
		for (path, digest) in typed_pairs {
			if !super::rea_provider::is_sha256(digest)
				|| !super::rea_provider::absolute_normal_path(path)
				|| !inside(path, &host.allowed_read_path_prefixes)
				|| inside(path, &host.protected_path_prefixes)
				|| Path::new(path).starts_with(&profile.state_root)
			{
				bail!("HIA Typed workspace owners require exact manifest digests and permitted installation paths outside mutable state");
			}
		}
	}
	match (
		&profile.native_helpers_manifest,
		&profile.native_helpers_sha256,
	) {
		(None, None) => {}
		(Some(path), Some(digest)) => {
			if !super::rea_provider::is_sha256(digest)
				|| !super::rea_provider::absolute_normal_path(path)
				|| !inside(path, &host.allowed_read_path_prefixes)
				|| inside(path, &host.protected_path_prefixes)
				|| Path::new(path).starts_with(&profile.state_root)
			{
				bail!("HIA native helpers require an exact digest and permitted installation path outside mutable state");
			}
		}
		_ => bail!("HIA native helper manifest and digest must be configured together"),
	}
	match (
		&profile.selfhost_compiler_manifest,
		&profile.selfhost_compiler_sha256,
	) {
		(None, None) => {}
		(Some(path), Some(digest)) => {
			if !super::rea_provider::is_sha256(digest)
				|| !super::rea_provider::absolute_normal_path(path)
				|| !inside(path, &host.allowed_read_path_prefixes)
				|| inside(path, &host.protected_path_prefixes)
				|| Path::new(path).starts_with(&profile.state_root)
			{
				bail!("HIA selfhost compiler requires an exact manifest digest and permitted installation path outside mutable state");
			}
		}
		_ => bail!("HIA selfhost compiler manifest and digest must be configured together"),
	}
	if let Some(delivery) = &profile.selfhost_delivery_profile {
		if !matches!(
			delivery.as_str(),
			SELFHOST_SCALAR_SHARED_DELIVERY | SELFHOST_SCALAR_LEAF_DELIVERY
		) || profile.selfhost_compiler_manifest.is_none()
			|| profile.selfhost_compiler_sha256.is_none()
		{
			bail!(
				"HIA shared delivery requires the admitted scalar profile and paired compiler pins"
			);
		}
	}
	if let Some(execution) = &profile.selfhost_execution_profile {
		if !matches!(
			(
				profile.selfhost_delivery_profile.as_deref(),
				execution.as_str()
			),
			(
				Some(SELFHOST_SCALAR_SHARED_DELIVERY),
				SELFHOST_SCALAR_SHARED_EXECUTION
			) | (
				Some(SELFHOST_SCALAR_LEAF_DELIVERY),
				SELFHOST_SCALAR_LEAF_EXECUTION
			)
		) || profile.selfhost_compiler_manifest.is_none()
			|| profile.selfhost_compiler_sha256.is_none()
		{
			bail!("HIA scalar shared execution requires its explicit profile, shared delivery and paired compiler pins");
		}
	}
	if profile.hosted_scalar_object_profile.is_some()
		&& (profile.native_helpers_manifest.is_some()
			|| profile.native_helpers_sha256.is_some()
			|| profile.selfhost_compiler_manifest.is_some()
			|| profile.selfhost_compiler_sha256.is_some()
			|| profile.selfhost_delivery_profile.is_some()
			|| profile.selfhost_execution_profile.is_some())
	{
		bail!("HIA hosted scalar object delivery excludes selected native helpers and selfhost producers");
	}
	if profile.hosted_scalar_object_proof_profile.is_some()
		&& profile.hosted_scalar_object_profile.is_none()
	{
		bail!("HIA supplied ARM object proof requires an explicitly selected hosted scalar target");
	}
	let owner_pairs = match (
		profile.hosted_scalar_object_owner_profile,
		profile.hosted_scalar_object_lowering_manifest.as_deref(),
		profile
			.hosted_scalar_object_lowering_manifest_sha256
			.as_deref(),
		profile.hosted_scalar_object_container_manifest.as_deref(),
		profile
			.hosted_scalar_object_container_manifest_sha256
			.as_deref(),
		profile
			.hosted_scalar_object_core_admission_manifest
			.as_deref(),
		profile
			.hosted_scalar_object_core_admission_manifest_sha256
			.as_deref(),
		profile.hosted_scalar_object_json_decode_manifest.as_deref(),
		profile
			.hosted_scalar_object_json_decode_manifest_sha256
			.as_deref(),
		profile
			.hosted_scalar_object_json_canonical_manifest
			.as_deref(),
		profile
			.hosted_scalar_object_json_canonical_manifest_sha256
			.as_deref(),
		profile.hosted_scalar_object_packet_manifest.as_deref(),
		profile
			.hosted_scalar_object_packet_manifest_sha256
			.as_deref(),
	) {
		(None, None, None, None, None, None, None, None, None, None, None, None, None) => {
			Vec::new()
		}
		(
			Some(HostedScalarObjectOwnerProfile::NativeLoweringV1),
			Some(lowering),
			Some(lowering_sha),
			Some(container),
			Some(container_sha),
			None,
			None,
			None,
			None,
			None,
			None,
			None,
			None,
		) => vec![(lowering, lowering_sha), (container, container_sha)],
		(
			Some(HostedScalarObjectOwnerProfile::NativeCoreLoweringV2),
			Some(lowering),
			Some(lowering_sha),
			Some(container),
			Some(container_sha),
			Some(core),
			Some(core_sha),
			None,
			None,
			None,
			None,
			None,
			None,
		) => vec![
			(lowering, lowering_sha),
			(container, container_sha),
			(core, core_sha),
		],
		(
			Some(HostedScalarObjectOwnerProfile::NativeJsonCorePacketLoweringV3),
			Some(lowering),
			Some(lowering_sha),
			Some(container),
			Some(container_sha),
			Some(core),
			Some(core_sha),
			Some(decode),
			Some(decode_sha),
			Some(canonical),
			Some(canonical_sha),
			Some(packet),
			Some(packet_sha),
		) => vec![
			(lowering, lowering_sha),
			(container, container_sha),
			(core, core_sha),
			(decode, decode_sha),
			(canonical, canonical_sha),
			(packet, packet_sha),
		],
		_ => bail!(
			"HIA native ARM owners require their complete version-specific manifest selection"
		),
	};
	if !owner_pairs.is_empty() {
		if profile.hosted_scalar_object_profile.is_none() {
			bail!("HIA native ARM owners require an explicitly selected hosted scalar target");
		}
		for (path, digest) in owner_pairs {
			if !super::rea_provider::is_sha256(digest)
				|| !super::rea_provider::absolute_normal_path(path)
				|| !inside(path, &host.allowed_read_path_prefixes)
				|| inside(path, &host.protected_path_prefixes)
				|| Path::new(path).starts_with(&profile.state_root)
			{
				bail!("HIA native ARM owners require exact manifest digests and permitted installation paths outside mutable state");
			}
		}
	}
	let resource_pairs = match (
		profile.resource_workspace_profile,
		profile.resource_workspace_graph_manifest.as_deref(),
		profile.resource_workspace_graph_manifest_sha256.as_deref(),
		profile.resource_workspace_object_manifest.as_deref(),
		profile.resource_workspace_object_manifest_sha256.as_deref(),
		profile.resource_workspace_linker_manifest.as_deref(),
		profile.resource_workspace_linker_manifest_sha256.as_deref(),
		profile.resource_workspace_frontend_manifest.as_deref(),
		profile
			.resource_workspace_frontend_manifest_sha256
			.as_deref(),
	) {
		(None, None, None, None, None, None, None, None, None) => Vec::new(),
		(
			Some(ResourceWorkspaceProfile::FourOwnerElfV1),
			Some(graph),
			Some(graph_sha),
			Some(object),
			Some(object_sha),
			Some(linker),
			Some(linker_sha),
			Some(frontend),
			Some(frontend_sha),
		) => vec![
			(graph, graph_sha),
			(object, object_sha),
			(linker, linker_sha),
			(frontend, frontend_sha),
		],
		_ => bail!("HIA resource workspace delivery requires all nine fixed administrator fields"),
	};
	if !resource_pairs.is_empty() {
		if hia_contract::C703_CONTRACT_SELECTED {
			bail!("the c703-native-v1 build contract does not admit resource workspace operator profiles");
		}
		if profile.native_helpers_manifest.is_some()
			|| profile.native_helpers_sha256.is_some()
			|| profile.selfhost_compiler_manifest.is_some()
			|| profile.selfhost_compiler_sha256.is_some()
			|| profile.selfhost_delivery_profile.is_some()
			|| profile.selfhost_execution_profile.is_some()
			|| profile.typed_scalar_workspace_profile.is_some()
		{
			bail!("HIA resource workspace delivery excludes Typed, helpers, other producers and execution profiles");
		}
		let paths: BTreeSet<_> = resource_pairs.iter().map(|(path, _)| *path).collect();
		if paths.len() != 4 {
			bail!("HIA resource workspace owners require four distinct manifest paths");
		}
		for (path, digest) in resource_pairs {
			if !super::rea_provider::is_sha256(digest)
				|| !super::rea_provider::absolute_normal_path(path)
				|| !inside(path, &host.allowed_read_path_prefixes)
				|| inside(path, &host.protected_path_prefixes)
				|| Path::new(path).starts_with(&profile.state_root)
			{
				bail!("HIA resource workspace owners require exact manifest digests and permitted installation paths outside mutable state");
			}
		}
	}
	let pipeline_pairs = match (
		profile.complete_pipeline_source_profile,
		profile.complete_pipeline_source_root.as_deref(),
		profile.complete_pipeline_source_manifest.as_deref(),
		profile.complete_pipeline_source_manifest_sha256.as_deref(),
		profile.complete_pipeline_source_cold_report.as_deref(),
		profile
			.complete_pipeline_source_cold_report_sha256
			.as_deref(),
	) {
		(None, None, None, None, None, None) => Vec::new(),
		(
			Some(CompletePipelineSourceProfile::ObjectV1),
			Some(root),
			Some(manifest),
			Some(manifest_sha),
			Some(cold),
			Some(cold_sha),
		) => {
			if root != profile.working_directory || manifest == cold {
				bail!("HIA complete pipeline requires the exact source cwd and distinct original records");
			}
			vec![(manifest, manifest_sha), (cold, cold_sha)]
		}
		_ => bail!("HIA complete pipeline requires all six fixed administrator fields"),
	};
	if !pipeline_pairs.is_empty() {
		if hia_contract::C703_CONTRACT_SELECTED {
			bail!("the c703-native-v1 build contract does not admit complete pipeline source profiles");
		}
		let selected = serde_json::to_value(profile)?;
		if selected
			.as_object()
			.context("HIA profile is not an object")?
			.keys()
			.any(|key| {
				key.starts_with("native_helpers_")
					|| key.starts_with("selfhost_")
					|| key.starts_with("hosted_scalar_")
					|| key.starts_with("typed_scalar_workspace_")
					|| key.starts_with("resource_workspace_")
					|| key.starts_with("compiler_owned_source_")
					|| key.starts_with("worker_release_")
			}) {
			bail!("HIA complete pipeline excludes every other producer, helper and Worker release selection");
		}
		for (path, digest) in pipeline_pairs {
			if !super::rea_provider::is_sha256(digest)
				|| !super::rea_provider::absolute_normal_path(path)
				|| !inside(path, &host.allowed_read_path_prefixes)
				|| inside(path, &host.protected_path_prefixes)
				|| Path::new(path).starts_with(&profile.state_root)
			{
				bail!("HIA complete pipeline original records require exact SHA256 and permitted paths outside mutable state");
			}
		}
		let executable = Path::new(profile.complete_pipeline_source_manifest.as_ref().unwrap())
			.parent()
			.context("pipeline manifest lacks a parent")?
			.join("hia-workspace-compile");
		let executable = executable
			.to_str()
			.context("pipeline executable path is not UTF-8")?;
		if !inside(executable, &host.allowed_read_path_prefixes)
			|| inside(executable, &host.protected_path_prefixes)
			|| Path::new(executable).starts_with(&profile.state_root)
		{
			bail!("HIA complete pipeline executable exceeds the existing host read policy");
		}
	}
	let compiler_pairs = match (
		profile.compiler_owned_source_profile,
		profile.compiler_owned_source_root.as_deref(),
		profile.compiler_owned_source_graph_manifest.as_deref(),
		profile
			.compiler_owned_source_graph_manifest_sha256
			.as_deref(),
		profile.compiler_owned_source_object_manifest.as_deref(),
		profile
			.compiler_owned_source_object_manifest_sha256
			.as_deref(),
		profile.compiler_owned_source_linker_manifest.as_deref(),
		profile
			.compiler_owned_source_linker_manifest_sha256
			.as_deref(),
		profile.compiler_owned_source_frontend_manifest.as_deref(),
		profile
			.compiler_owned_source_frontend_manifest_sha256
			.as_deref(),
	) {
		(None, None, None, None, None, None, None, None, None, None) => Vec::new(),
		(
			Some(CompilerOwnedSourceProfile::FixedF0RwwV1),
			Some(source_root),
			Some(graph),
			Some(graph_sha),
			Some(object),
			Some(object_sha),
			Some(linker),
			Some(linker_sha),
			Some(frontend),
			Some(frontend_sha),
		) => {
			if source_root != profile.working_directory.as_str() {
				bail!("HIA compiler source export must be the exact configured working directory");
			}
			vec![
				(graph, graph_sha),
				(object, object_sha),
				(linker, linker_sha),
				(frontend, frontend_sha),
			]
		}
		_ => bail!("HIA compiler source export requires all ten fixed administrator fields"),
	};
	if !compiler_pairs.is_empty() {
		if hia_contract::C703_CONTRACT_SELECTED {
			bail!("the c703-native-v1 build contract does not admit compiler source operator profiles");
		}
		if profile.native_helpers_manifest.is_some()
			|| profile.native_helpers_sha256.is_some()
			|| profile.selfhost_compiler_manifest.is_some()
			|| profile.selfhost_compiler_sha256.is_some()
			|| profile.selfhost_delivery_profile.is_some()
			|| profile.selfhost_execution_profile.is_some()
			|| profile.typed_scalar_workspace_profile.is_some()
			|| profile.resource_workspace_profile.is_some()
		{
			bail!("HIA compiler source export excludes all installed producers, helpers and execution profiles");
		}
		let paths: BTreeSet<_> = compiler_pairs.iter().map(|(path, _)| *path).collect();
		if paths.len() != 4 {
			bail!("HIA compiler source export requires four distinct owner manifest paths");
		}
		for (path, digest) in compiler_pairs {
			if !super::rea_provider::is_sha256(digest)
				|| !super::rea_provider::absolute_normal_path(path)
				|| !inside(path, &host.allowed_read_path_prefixes)
				|| inside(path, &host.protected_path_prefixes)
				|| Path::new(path).starts_with(&profile.state_root)
			{
				bail!("HIA compiler source owners require exact manifest digests and permitted paths outside mutable state");
			}
		}
	}
	if profile.hosted_scalar_object_profile.is_some()
		&& (profile.resource_workspace_profile.is_some()
			|| profile.compiler_owned_source_profile.is_some())
	{
		bail!("HIA hosted ARM and resource/compiler workspaces require separate administrator profiles");
	}
	if !(1..=3600).contains(&profile.timeout_seconds)
		|| !(64 * 1024 * 1024..=16 * 1024 * 1024 * 1024).contains(&profile.memory_max_bytes)
		|| profile.artifact_roots.len() > 32
	{
		bail!("HIA worker resource limits exceed the admitted profile bounds");
	}
	for path in [
		&profile.python_executable,
		&profile.working_directory,
		&profile.state_root,
	]
	.into_iter()
	.chain(&profile.artifact_roots)
	{
		if !super::rea_provider::absolute_normal_path(path)
			|| !inside(path, &host.allowed_read_path_prefixes)
			|| inside(path, &host.protected_path_prefixes)
		{
			bail!("HIA profile path exceeds the configured host read policy");
		}
	}
	if profile.state_root == "/"
		|| !inside(&profile.state_root, &host.allowed_write_path_prefixes)
		|| Path::new(&profile.working_directory).starts_with(&profile.state_root)
		|| Path::new(&profile.state_root).starts_with(&profile.working_directory)
	{
		bail!("HIA state requires a writable private root disjoint from the installed source");
	}
	if !host.allowed_cwd_prefixes.is_empty()
		&& !inside(&profile.working_directory, &host.allowed_cwd_prefixes)
	{
		bail!("HIA installation exceeds its host execution roots");
	}
	Ok(())
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WorkerRequest {
	schema: String,
	tool: String,
	arguments: Value,
	request_sha256: String,
	profile_sha256: String,
	catalog_sha256: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkerReport {
	schema: String,
	tool: String,
	request_sha256: String,
	profile_sha256: String,
	catalog_sha256: String,
	worker_sha256: String,
	backend_sha256: String,
	#[serde(default)]
	native_helpers_sha256: Option<String>,
	complete: bool,
	response: Value,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PreparedRequest {
	pub(crate) params: ProcessStartParams,
	worker: WorkerRequest,
	pub(crate) profile: HiaWorkerProfile,
}

/// Sort every object, independently of serde_json's optional map-order feature.
pub(crate) fn canonical(value: &Value) -> Result<Vec<u8>> {
	fn write(value: &Value, out: &mut Vec<u8>) -> Result<()> {
		match value {
			Value::Object(object) => {
				out.push(b'{');
				let mut items: Vec<_> = object.iter().collect();
				items.sort_by_key(|(left, _)| *left);
				for (index, (key, value)) in items.into_iter().enumerate() {
					if index != 0 {
						out.push(b',');
					}
					serde_json::to_writer(&mut *out, key)?;
					out.push(b':');
					write(value, out)?;
				}
				out.push(b'}');
			}
			Value::Array(array) => {
				out.push(b'[');
				for (index, value) in array.iter().enumerate() {
					if index != 0 {
						out.push(b',');
					}
					write(value, out)?;
				}
				out.push(b']');
			}
			_ => serde_json::to_writer(out, value)?,
		}
		Ok(())
	}
	let mut out = Vec::new();
	write(value, &mut out)?;
	Ok(out)
}

fn normalize_capture_path(
	arguments: &mut Value,
	workdir: &Path,
	profile: &HiaWorkerProfile,
	config: &RuntimeConfig,
) -> Result<()> {
	if arguments["source"]["kind"] != "path" {
		return Ok(());
	}
	let path = arguments["source"]["path"]
		.as_str()
		.context("artifact path missing")?;
	let resolved = super::fs::remote::resolve_path_source(path, workdir);
	let (alias, selected, user_explicit, port_explicit) = match resolved {
		super::fs::PathSource::Remote {
			host,
			path,
			user_explicit,
			port_explicit,
			..
		} => (host, path, user_explicit, port_explicit),
		super::fs::PathSource::Local(path) => {
			// Bare absolute paths are on the configured worker host. A relative
			// controller workdir must never silently select a different machine.
			if !arguments["source"]["path"]
				.as_str()
				.is_some_and(|path| path.starts_with('/'))
			{
				bail!("HIA capture requires an absolute worker path or its registered SSH URI");
			}
			(
				profile.host.clone(),
				path.to_str()
					.context("HIA capture path is not UTF-8")?
					.to_owned(),
				false,
				false,
			)
		}
	};
	let (name, host) = config
		.host_by_alias(&alias)
		.context("HIA capture host is not configured")?;
	if name != profile.host
		|| user_explicit
		|| port_explicit
		|| !super::rea_provider::absolute_normal_path(&selected)
		|| !inside(&selected, &profile.artifact_roots)
		|| !inside(&selected, &host.allowed_read_path_prefixes)
		|| inside(&selected, &host.protected_path_prefixes)
	{
		bail!("HIA capture path is outside its fixed worker and artifact policy");
	}
	arguments["source"]["path"] = json!(selected);
	Ok(())
}

/// A request outside the selected Typed workspace's finite scope.
#[derive(Debug)]
struct TypedWorkspaceScopeError(&'static str);

impl std::fmt::Display for TypedWorkspaceScopeError {
	fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		formatter.write_str(self.0)
	}
}

impl std::error::Error for TypedWorkspaceScopeError {}

/// Reject known out-of-scope Typed operations before constructing a worker
/// request or durable owner. The other build/profile paths retain their admission.
fn validate_typed_request_scope(
	tool: &str,
	arguments: &Value,
	profile: &HiaWorkerProfile,
) -> Result<()> {
	if profile.typed_scalar_workspace_profile.is_none() {
		return Ok(());
	}
	match tool {
		"hia_evaluate" | "hia_adopt" | "hia_rollback" => {
			bail!(TypedWorkspaceScopeError(
				"HIA Typed workspace request does not admit execution or activation"
			));
		}
		"hia_candidate"
			if arguments["change"]["kind"] != "import"
				|| arguments["change"]["format"] != "core-workspace-json.v1" =>
		{
			bail!(TypedWorkspaceScopeError(
				"HIA Typed workspace request requires a canonical workspace import"
			));
		}
		"hia_verify"
			if arguments["subject"] != json!({"kind":"core"})
				|| arguments["claims"] != json!(["core_admission"])
				|| !arguments["base_program"].is_null() =>
		{
			bail!(TypedWorkspaceScopeError("HIA Typed workspace request admits only Core admission without base or machine claims"));
		}
		"hia_emit"
			if arguments["output_kind"] != "executable"
				|| arguments["codegen"]["kind"] != "canonical"
				|| arguments["verification_receipts"]
					.as_array()
					.is_none_or(|receipts| receipts.is_empty()) =>
		{
			bail!(TypedWorkspaceScopeError("HIA Typed workspace request requires canonical executable emission with verification receipts"));
		}
		_ => {}
	}
	Ok(())
}

pub(super) fn prepare_request(
	config: &RuntimeConfig,
	tool: &str,
	mut arguments: Value,
	workdir: &Path,
) -> Result<PreparedRequest> {
	validate_profile(config)?;
	if let Some(profile) = &config.hia_worker {
		let host = config.host(&profile.host)?;
		if !host.allow_execute || !host.allow_write {
			bail!("new HIA admission requires execution and write permissions");
		}
	}
	hia_contract::validate_input(tool, &arguments)?;
	let transport_arguments_sha256 = sha256(&canonical(&arguments)?);
	let profile = config
		.hia_worker
		.as_ref()
		.context("HIA tools are disabled; configure a pinned HIA worker")?
		.clone();
	if tool != "hia_describe"
		&& tool != "hia_resource_read"
		&& arguments["catalog_sha256"] != profile.catalog_sha256
	{
		bail!("HIA catalog changed; discover the current contract before creating a request");
	}
	validate_typed_request_scope(tool, &arguments, &profile)?;
	if tool == "hia_artifact" {
		normalize_capture_path(&mut arguments, workdir, &profile, config)?;
	}
	let profile_sha256 = sha256(&canonical(&serde_json::to_value(&profile)?)?);
	let body = json!({
		"schema":"hia-agent-worker-request-v1", "tool":tool, "arguments":arguments,
		"profile_sha256":profile_sha256, "catalog_sha256":profile.catalog_sha256,
	});
	let request_sha256 = sha256(&canonical(&body)?);
	let worker = WorkerRequest {
		schema: "hia-agent-worker-request-v1".into(),
		tool: tool.into(),
		arguments,
		request_sha256: request_sha256.clone(),
		profile_sha256,
		catalog_sha256: profile.catalog_sha256.clone(),
	};
	// Payload and profile are deliberately absent for mutations: an altered
	// request with the same tool/key must collide in the durable owner.
	let identity = match worker.arguments.get("request_key").and_then(Value::as_str) {
		Some(key) => json!({"tool":tool,"key":key}),
		None => json!({"tool":tool,"readonly_request_sha256":request_sha256}),
	};
	let key = format!("hia-agent-{}", sha256(&canonical(&identity)?));
	let params = process_params(&profile, &worker, &transport_arguments_sha256, &key)?;
	Ok(PreparedRequest {
		params,
		worker,
		profile,
	})
}

fn process_params(
	profile: &HiaWorkerProfile,
	worker: &WorkerRequest,
	transport_arguments_sha256: &str,
	key: &str,
) -> Result<ProcessStartParams> {
	let mut args = if let Some(root) = profile.complete_pipeline_source_root.as_deref() {
		vec![
			"-I".into(),
			"-B".into(),
			Path::new(root)
				.join("tools/run_hia_complete_pipeline_source_worker.py")
				.to_str()
				.context("HIA complete pipeline launcher path is not UTF-8")?
				.into(),
		]
	} else if let Some(root) = profile.compiler_owned_source_root.as_deref() {
		vec![
			"-I".into(),
			"-B".into(),
			Path::new(root)
				.join("tools/run_hia_compiler_owned_source_worker.py")
				.to_str()
				.context("HIA compiler source launcher path is not UTF-8")?
				.into(),
		]
	} else {
		vec![
			"-B".into(),
			"-E".into(),
			"-s".into(),
			"-m".into(),
			"hepta.hia_agent_worker".into(),
		]
	};
	args.extend([
		"--state-root".into(),
		profile.state_root.clone(),
		"--expected-worker-sha256".into(),
		profile.worker_sha256.clone(),
		"--expected-backend-sha256".into(),
		profile.backend_sha256.clone(),
		"--expected-catalog-sha256".into(),
		profile.catalog_sha256.clone(),
	]);
	for root in &profile.artifact_roots {
		args.extend(["--artifact-root".into(), root.clone()]);
	}
	if let (Some(manifest), Some(digest)) = (
		&profile.native_helpers_manifest,
		&profile.native_helpers_sha256,
	) {
		args.extend([
			"--native-helpers-manifest".into(),
			manifest.clone(),
			"--expected-native-helpers-sha256".into(),
			digest.clone(),
		]);
	}
	if let (Some(manifest), Some(digest)) = (
		&profile.selfhost_compiler_manifest,
		&profile.selfhost_compiler_sha256,
	) {
		args.extend([
			"--selfhost-compiler-manifest".into(),
			manifest.clone(),
			"--selfhost-compiler-sha256".into(),
			digest.clone(),
		]);
	}
	if let Some(delivery) = &profile.selfhost_delivery_profile {
		args.extend(["--selfhost-delivery-profile".into(), delivery.clone()]);
	}
	if let Some(execution) = &profile.selfhost_execution_profile {
		args.extend(["--selfhost-execution-profile".into(), execution.clone()]);
	}
	if let Some(hosted) = profile.hosted_scalar_object_profile {
		args.extend([
			"--hosted-scalar-object-profile".into(),
			hosted.as_str().into(),
		]);
	}
	if let Some(proof) = profile.hosted_scalar_object_proof_profile {
		args.extend([
			"--hosted-scalar-object-proof-profile".into(),
			proof.as_str().into(),
		]);
	}
	if let (Some(owner), Some(lowering), Some(lowering_sha), Some(container), Some(container_sha)) = (
		profile.hosted_scalar_object_owner_profile,
		&profile.hosted_scalar_object_lowering_manifest,
		&profile.hosted_scalar_object_lowering_manifest_sha256,
		&profile.hosted_scalar_object_container_manifest,
		&profile.hosted_scalar_object_container_manifest_sha256,
	) {
		args.extend([
			"--hosted-scalar-object-owner-profile".into(),
			owner.as_str().into(),
			"--hosted-scalar-object-lowering-manifest".into(),
			lowering.clone(),
			"--hosted-scalar-object-lowering-manifest-sha256".into(),
			lowering_sha.clone(),
			"--hosted-scalar-object-container-manifest".into(),
			container.clone(),
			"--hosted-scalar-object-container-manifest-sha256".into(),
			container_sha.clone(),
		]);
	}
	if let (Some(manifest), Some(digest)) = (
		&profile.hosted_scalar_object_core_admission_manifest,
		&profile.hosted_scalar_object_core_admission_manifest_sha256,
	) {
		args.extend([
			"--hosted-scalar-object-core-admission-manifest".into(),
			manifest.clone(),
			"--hosted-scalar-object-core-admission-manifest-sha256".into(),
			digest.clone(),
		]);
	}
	for (flag, manifest, digest) in [
		(
			"hosted-scalar-object-json-decode-manifest",
			&profile.hosted_scalar_object_json_decode_manifest,
			&profile.hosted_scalar_object_json_decode_manifest_sha256,
		),
		(
			"hosted-scalar-object-json-canonical-manifest",
			&profile.hosted_scalar_object_json_canonical_manifest,
			&profile.hosted_scalar_object_json_canonical_manifest_sha256,
		),
		(
			"hosted-scalar-object-packet-manifest",
			&profile.hosted_scalar_object_packet_manifest,
			&profile.hosted_scalar_object_packet_manifest_sha256,
		),
	] {
		if let (Some(manifest), Some(digest)) = (manifest, digest) {
			args.extend([
				format!("--{flag}"),
				manifest.clone(),
				format!("--{flag}-sha256"),
				digest.clone(),
			]);
		}
	}
	if let Some(typed) = profile.typed_scalar_workspace_profile {
		args.extend([
			"--typed-scalar-workspace-profile".into(),
			typed.as_str().into(),
		]);
	}
	if let Some(resource) = profile.resource_workspace_profile {
		args.extend([
			"--resource-workspace-profile".into(),
			resource.as_str().into(),
		]);
	}
	if let Some(pipeline) = profile.complete_pipeline_source_profile {
		args.extend([
			"--complete-pipeline-source-profile".into(),
			pipeline.as_str().into(),
			"--complete-pipeline-source-root".into(),
			profile
				.complete_pipeline_source_root
				.as_ref()
				.context("pipeline source root is missing")?
				.clone(),
			"--complete-pipeline-source-manifest".into(),
			profile
				.complete_pipeline_source_manifest
				.as_ref()
				.context("pipeline manifest is missing")?
				.clone(),
			"--complete-pipeline-source-manifest-sha256".into(),
			profile
				.complete_pipeline_source_manifest_sha256
				.as_ref()
				.context("pipeline manifest SHA256 is missing")?
				.clone(),
			"--complete-pipeline-source-cold-report".into(),
			profile
				.complete_pipeline_source_cold_report
				.as_ref()
				.context("pipeline cold report is missing")?
				.clone(),
			"--complete-pipeline-source-cold-report-sha256".into(),
			profile
				.complete_pipeline_source_cold_report_sha256
				.as_ref()
				.context("pipeline cold report SHA256 is missing")?
				.clone(),
		]);
	}
	if let Some(compiler) = profile.compiler_owned_source_profile {
		args.extend([
			"--compiler-owned-source-profile".into(),
			compiler.as_str().into(),
			"--compiler-owned-source-root".into(),
			profile
				.compiler_owned_source_root
				.as_ref()
				.context("HIA compiler source root is missing")?
				.clone(),
		]);
	}
	for (flag, manifest, digest) in [
		(
			"typed-scalar-workspace-graph-manifest",
			&profile.typed_scalar_workspace_graph_manifest,
			&profile.typed_scalar_workspace_graph_manifest_sha256,
		),
		(
			"typed-scalar-workspace-object-manifest",
			&profile.typed_scalar_workspace_object_manifest,
			&profile.typed_scalar_workspace_object_manifest_sha256,
		),
		(
			"typed-scalar-workspace-linker-manifest",
			&profile.typed_scalar_workspace_linker_manifest,
			&profile.typed_scalar_workspace_linker_manifest_sha256,
		),
		(
			"resource-workspace-graph-manifest",
			&profile.resource_workspace_graph_manifest,
			&profile.resource_workspace_graph_manifest_sha256,
		),
		(
			"resource-workspace-object-manifest",
			&profile.resource_workspace_object_manifest,
			&profile.resource_workspace_object_manifest_sha256,
		),
		(
			"resource-workspace-linker-manifest",
			&profile.resource_workspace_linker_manifest,
			&profile.resource_workspace_linker_manifest_sha256,
		),
		(
			"resource-workspace-frontend-manifest",
			&profile.resource_workspace_frontend_manifest,
			&profile.resource_workspace_frontend_manifest_sha256,
		),
		(
			"compiler-owned-source-graph-manifest",
			&profile.compiler_owned_source_graph_manifest,
			&profile.compiler_owned_source_graph_manifest_sha256,
		),
		(
			"compiler-owned-source-object-manifest",
			&profile.compiler_owned_source_object_manifest,
			&profile.compiler_owned_source_object_manifest_sha256,
		),
		(
			"compiler-owned-source-linker-manifest",
			&profile.compiler_owned_source_linker_manifest,
			&profile.compiler_owned_source_linker_manifest_sha256,
		),
		(
			"compiler-owned-source-frontend-manifest",
			&profile.compiler_owned_source_frontend_manifest,
			&profile.compiler_owned_source_frontend_manifest_sha256,
		),
	] {
		if let (Some(manifest), Some(digest)) = (manifest, digest) {
			args.extend([
				format!("--{flag}"),
				manifest.clone(),
				format!("--{flag}-sha256"),
				digest.clone(),
			]);
		}
	}
	args.push("--request-json-stdin".into());
	let mut stdin = String::from_utf8(canonical(&serde_json::to_value(worker)?)?)?;
	stdin.push('\n');
	if stdin.len() > MAX_WORKER_BYTES {
		bail!("HIA worker request exceeds 512 KiB");
	}
	Ok(ProcessStartParams {
		host: profile.host.clone(),
		executable: profile.python_executable.clone(),
		args,
		cwd: Some(profile.working_directory.clone()),
		env: BTreeMap::from([
			("LC_ALL".into(), "C.UTF-8".into()),
			// Preserve the original caller spelling even when path resolution
			// normalizes a registered SSH URI before sending it to the worker.
			(
				"HIA_TRANSPORT_ARGUMENTS_SHA256".into(),
				transport_arguments_sha256.to_owned(),
			),
		]),
		stdin: Some(stdin),
		timeout_seconds: Some(profile.timeout_seconds),
		idempotency_key: Some(key.to_owned()),
		nice: Some(0),
		cpu_quota_percent: Some(100),
		memory_max_bytes: Some(profile.memory_max_bytes),
	})
}

pub(crate) fn mutation_owner_key(tool: &str, arguments: &Value) -> Result<Option<String>> {
	arguments
		.get("request_key")
		.and_then(Value::as_str)
		.map(|key| {
			Ok(format!(
				"hia-agent-{}",
				sha256(&canonical(&json!({"tool":tool,"key":key}))?)
			))
		})
		.transpose()
}

impl PreparedRequest {
	pub(crate) fn validate_frozen(&self, tool: &str, original: &Value) -> Result<()> {
		self.validate_frozen_with_contract(tool, original, ContractView::current())
	}

	pub(crate) fn validate_frozen_with_contract(
		&self,
		tool: &str,
		original: &Value,
		contract: ContractView,
	) -> Result<()> {
		contract.validate_input(tool, original)?;
		contract.validate_input(tool, &self.worker.arguments)?;
		if !contract.is_current()
			&& serde_json::to_value(&self.profile)?
				.as_object()
				.context("frozen HIA profile is not an object")?
				.keys()
				.any(|name| {
					(contract.is_pre_typed_retained()
						&& name.starts_with("typed_scalar_workspace_"))
						|| name.starts_with("resource_workspace_")
						|| name.starts_with("compiler_owned_source_")
						|| name.starts_with("complete_pipeline_source_")
				}) {
			bail!("historical HIA owner introduced a profile absent from its reviewed catalogue");
		}
		if self.worker.schema != "hia-agent-worker-request-v1"
			|| self.worker.tool != tool
			|| self.worker.catalog_sha256 != self.profile.catalog_sha256
			|| self.profile.catalog_sha256 != contract.sha256()
			|| self.worker.profile_sha256
				!= sha256(&canonical(&serde_json::to_value(&self.profile)?)?)
		{
			bail!("frozen HIA request profile or tool differs");
		}
		let body = json!({"schema":self.worker.schema,"tool":tool,"arguments":self.worker.arguments,
            "profile_sha256":self.worker.profile_sha256,"catalog_sha256":self.worker.catalog_sha256});
		if self.worker.request_sha256 != sha256(&canonical(&body)?) {
			bail!("frozen HIA request digest differs");
		}
		let mut caller = original.clone();
		let mut worker_arguments = self.worker.arguments.clone();
		if tool == "hia_artifact"
			&& caller["source"]["kind"] == "path"
			&& worker_arguments["source"]["kind"] == "path"
		{
			// The admitted path was resolved once. Observation never resolves
			// or reopens the current caller's path.
			caller["source"]["path"] = Value::Null;
			worker_arguments["source"]["path"] = Value::Null;
		}
		if canonical(&caller)? != canonical(&worker_arguments)? {
			bail!("frozen HIA worker body differs from original transport arguments");
		}
		let identity = match self
			.worker
			.arguments
			.get("request_key")
			.and_then(Value::as_str)
		{
			Some(key) => json!({"tool":tool,"key":key}),
			None => json!({"tool":tool,"readonly_request_sha256":self.worker.request_sha256}),
		};
		let key = format!("hia-agent-{}", sha256(&canonical(&identity)?));
		let expected = process_params(
			&self.profile,
			&self.worker,
			&sha256(&canonical(original)?),
			&key,
		)?;
		if canonical(&serde_json::to_value(&expected)?)?
			!= canonical(&serde_json::to_value(&self.params)?)?
		{
			bail!("frozen HIA process differs from its complete original request");
		}
		Ok(())
	}

	fn require_observation_contract(&self, contract: ContractView) -> Result<()> {
		if self.profile.catalog_sha256 != contract.sha256()
			|| self.worker.catalog_sha256 != self.profile.catalog_sha256
		{
			bail!("original HIA observation differs from its reviewed catalogue");
		}
		Ok(())
	}
}

fn validate_result_bindings(
	tool: &str,
	arguments: &Value,
	response: &Value,
	profile: &HiaWorkerProfile,
) -> Result<()> {
	if response["status"] != "completed" {
		return Ok(());
	}
	if profile.hosted_scalar_object_profile.is_some()
		&& matches!(tool, "hia_evaluate" | "hia_adopt" | "hia_rollback")
	{
		bail!("HIA hosted scalar object delivery does not admit completed execution or activation");
	}
	if profile.typed_scalar_workspace_profile.is_some()
		&& matches!(tool, "hia_evaluate" | "hia_adopt" | "hia_rollback")
	{
		bail!("HIA Typed workspace delivery does not admit completed execution or activation");
	}
	if profile.resource_workspace_profile.is_some()
		&& matches!(tool, "hia_evaluate" | "hia_adopt" | "hia_rollback")
	{
		bail!("HIA resource workspace delivery does not admit completed execution or activation");
	}
	if profile.resource_workspace_profile.is_some()
		&& tool == "hia_inspect"
		&& arguments["view"] == "lowering"
	{
		bail!("HIA resource workspace inspection does not enter an unselected direct emitter");
	}
	if profile.compiler_owned_source_profile.is_some()
		&& (matches!(tool, "hia_evaluate" | "hia_adopt" | "hia_rollback")
			|| (tool == "hia_inspect" && arguments["view"] == "lowering"))
	{
		bail!(
			"HIA compiler source export admits neither execution, activation nor a direct emitter"
		);
	}
	if profile.complete_pipeline_source_profile.is_some()
		&& (matches!(tool, "hia_evaluate" | "hia_adopt" | "hia_rollback")
			|| (tool == "hia_inspect" && arguments["view"] == "lowering"))
	{
		bail!("HIA complete pipeline source objects admit no execution, activation or direct-emitter inspection");
	}
	let result = &response["result"];
	if matches!(tool, "hia_emit" | "hia_verify") {
		match profile.complete_pipeline_source_profile {
			Some(pipeline)
				if result["complete_pipeline_source_profile"] != pipeline.as_str()
					|| result["target_triple"] != "x86_64-unknown-linux-gnu"
					|| result["object_format"] != "elf" =>
			{
				bail!("HIA result differs from the selected complete pipeline source profile or target");
			}
			None if result.get("complete_pipeline_source_profile").is_some() => {
				bail!("HIA result introduced an unselected complete pipeline source producer");
			}
			_ => {}
		}
	} else if result.get("complete_pipeline_source_profile").is_some() {
		bail!("HIA result introduced a complete pipeline marker outside emission or verification");
	}
	// Verification has no emission-profile marker in the unchanged public schema.
	// Keep the main-line refusal while adding separately selected ARM result fields.
	if tool == "hia_verify" && result.get("hosted_scalar_object_profile").is_some() {
		bail!("HIA verification introduced an unsupported emitted-target marker");
	}
	if matches!(tool, "hia_emit" | "hia_verify") {
		match profile.typed_scalar_workspace_profile {
			Some(typed)
				if result["typed_scalar_workspace_profile"] != typed.as_str()
					|| result["target_triple"] != "x86_64-unknown-linux-gnu"
					|| result["object_format"] != "elf" =>
			{
				bail!("HIA result differs from the selected Typed workspace profile or target");
			}
			None if result.get("typed_scalar_workspace_profile").is_some() => {
				bail!("HIA result introduced an unselected Typed workspace producer");
			}
			_ => {}
		}
	} else if result.get("typed_scalar_workspace_profile").is_some() {
		bail!("HIA result introduced a Typed workspace marker outside emission or verification");
	}
	if matches!(tool, "hia_emit" | "hia_verify") {
		match profile.resource_workspace_profile {
			Some(resource)
				if result["resource_workspace_profile"] != resource.as_str()
					|| result["target_triple"] != "x86_64-unknown-linux-gnu"
					|| result["object_format"] != "elf" =>
			{
				bail!("HIA result differs from the selected resource workspace profile or target");
			}
			None if result.get("resource_workspace_profile").is_some() => {
				bail!("HIA result introduced an unselected resource workspace producer");
			}
			_ => {}
		}
	} else if result.get("resource_workspace_profile").is_some() {
		bail!("HIA result introduced a resource workspace marker outside emission or verification");
	}
	if matches!(tool, "hia_emit" | "hia_verify") {
		match profile.compiler_owned_source_profile {
			Some(compiler)
				if result["compiler_owned_source_profile"] != compiler.as_str()
					|| result["target_triple"] != "x86_64-unknown-linux-gnu"
					|| result["object_format"] != "elf" =>
			{
				bail!("HIA result differs from the selected compiler source profile or target");
			}
			None if result.get("compiler_owned_source_profile").is_some() => {
				bail!("HIA result introduced an unselected compiler source producer");
			}
			_ => {}
		}
	} else if result.get("compiler_owned_source_profile").is_some() {
		bail!("HIA result introduced a compiler source marker outside emission or verification");
	}
	if matches!(tool, "hia_emit" | "hia_verify") {
		match profile.hosted_scalar_object_owner_profile {
			Some(owner) => {
				let target = profile
					.hosted_scalar_object_profile
					.context("HIA native ARM owner result lost its selected target")?;
				if result["hosted_scalar_object_owner_profile"] != owner.as_str()
					|| result["target_triple"] != target.target_triple()
					|| result["object_format"] != target.object_format()
				{
					bail!("HIA result differs from the selected native ARM owners or target");
				}
			}
			None if result.get("hosted_scalar_object_owner_profile").is_some() => {
				bail!("HIA result introduced unselected native ARM owners");
			}
			_ => {}
		}
	} else if result.get("hosted_scalar_object_owner_profile").is_some() {
		bail!("HIA result introduced a native ARM owner marker outside emission or verification");
	}
	if matches!(tool, "hia_emit" | "hia_verify") {
		if let Some(proof) = profile.hosted_scalar_object_proof_profile {
			let target = profile
				.hosted_scalar_object_profile
				.context("HIA supplied ARM object proof lost its selected target")?;
			if result["hosted_scalar_object_proof_profile"] != proof.as_str()
				|| result["target_triple"] != target.target_triple()
				|| result["object_format"] != target.object_format()
			{
				bail!("HIA result differs from the selected supplied ARM object proof profile or target");
			}
		} else if result.get("hosted_scalar_object_proof_profile").is_some()
			|| (tool == "hia_verify"
				&& profile.hosted_scalar_object_owner_profile.is_none()
				&& profile.typed_scalar_workspace_profile.is_none()
				&& profile.resource_workspace_profile.is_none()
				&& profile.compiler_owned_source_profile.is_none()
				&& profile.complete_pipeline_source_profile.is_none()
				&& ["target_triple", "object_format"]
					.iter()
					.any(|field| result.get(*field).is_some()))
		{
			bail!("HIA result introduced an unselected supplied ARM object proof profile");
		}
	}
	let fields: &[&str] = match tool {
		"hia_read" => &["artifact"],
		"hia_context" => &["compiler_profile", "target_profile"],
		"hia_inspect" => &["program"],
		"hia_verify" => &["candidate", "subject"],
		"hia_emit" => &["candidate", "backend_profile"],
		"hia_evaluate" => &["baseline_artifact", "candidate_artifact"],
		"hia_adopt" | "hia_rollback" => &["target_slot"],
		_ => &[],
	};
	for field in fields {
		if result[field] != arguments[field] {
			bail!("HIA result is bound to a different {field}");
		}
	}
	if tool == "hia_emit" {
		let selfhost = profile.selfhost_compiler_manifest.is_some();
		let expected = if profile.complete_pipeline_source_profile.is_some() {
			"hia-native-complete-pipeline-source"
		} else if profile.compiler_owned_source_profile.is_some() {
			"hia-native-compiler-owned-source"
		} else if profile.resource_workspace_profile.is_some() {
			"hia-native-resource-modules"
		} else if profile.typed_scalar_workspace_profile.is_some() {
			"hia-native-typed-modules"
		} else if profile.hosted_scalar_object_owner_profile.is_some() {
			"hia-native-arm64"
		} else if selfhost {
			"hia-selfhost"
		} else {
			"hia-direct"
		};
		if result["codegen_backend"] != expected {
			bail!("HIA emission changed the administrator-selected producer");
		}
		if profile.typed_scalar_workspace_profile.is_some()
			&& (arguments["output_kind"] != "executable"
				|| arguments["codegen"]["kind"] != "canonical"
				|| arguments["verification_receipts"]
					.as_array()
					.is_none_or(|items| items.is_empty())
				|| result["linker_used"] != true
				|| result["native_execution_observed"] != false
				|| result["adopted"] != false
				|| result["llvm_codegen_used"] != false
				|| result["external_assembler_used"] != false)
		{
			bail!("HIA Typed workspace emission differs from its canonical unexecuted ELF scope");
		}
		if profile.resource_workspace_profile.is_some()
			&& (arguments["output_kind"] != "executable"
				|| arguments["codegen"]["kind"] != "canonical"
				|| arguments["verification_receipts"]
					.as_array()
					.is_none_or(|items| items.is_empty())
				|| result["linker_used"] != true
				|| result["native_execution_observed"] != false
				|| result["adopted"] != false
				|| result["llvm_codegen_used"] != false
				|| result["external_assembler_used"] != false)
		{
			bail!(
				"HIA resource workspace emission differs from its canonical unexecuted ELF scope"
			);
		}
		if profile.compiler_owned_source_profile.is_some()
			&& (arguments["output_kind"] != "executable"
				|| arguments["codegen"]["kind"] != "canonical"
				|| arguments["verification_receipts"]
					.as_array()
					.is_none_or(|items| items.is_empty())
				|| result["linker_used"] != true
				|| result["native_execution_observed"] != false
				|| result["adopted"] != false
				|| result["llvm_codegen_used"] != false
				|| result["external_assembler_used"] != false)
		{
			bail!("HIA compiler source emission differs from its canonical unexecuted ELF scope");
		}
		if profile.typed_scalar_workspace_profile.is_none()
			&& profile.resource_workspace_profile.is_none()
			&& profile.compiler_owned_source_profile.is_none()
			&& arguments["output_kind"] == "executable"
		{
			bail!("HIA executable delivery requires an explicit compile-only workspace producer");
		}
		if profile.complete_pipeline_source_profile.is_some()
			&& (arguments["output_kind"] != "object"
				|| arguments["codegen"]["kind"] != "canonical"
				|| arguments["verification_receipts"]
					.as_array()
					.is_none_or(|items| items.is_empty())
				|| result["linker_used"] != false
				|| result["native_execution_observed"] != false
				|| result["adopted"] != false
				|| result["llvm_codegen_used"] != false
				|| result["external_assembler_used"] != false)
		{
			bail!(
				"HIA complete pipeline emission differs from its canonical unexecuted object scope"
			);
		}
		let delivery = profile.selfhost_delivery_profile.as_deref();
		if selfhost {
			let kind = if delivery.is_some() {
				"shared"
			} else {
				"object"
			};
			let codegen = if delivery == Some(SELFHOST_SCALAR_LEAF_DELIVERY) {
				"explicit_scalar_leaf"
			} else {
				"canonical"
			};
			if arguments["output_kind"] != kind
				|| arguments["codegen"]["kind"] != codegen
				|| result["linker_used"] != json!(delivery.is_some())
			{
				bail!(
					"HIA selfhost emission differs from the selected delivery and codegen profile"
				);
			}
		}
		match delivery {
			Some(selected) if result["selfhost_delivery_profile"] == selected => {}
			None if result.get("selfhost_delivery_profile").is_none() => {}
			_ => bail!("HIA emission changed the administrator-selected delivery profile"),
		}
		if let Some(hosted) = profile.hosted_scalar_object_profile {
			if result["hosted_scalar_object_profile"] != hosted.as_str()
				|| result["target_triple"] != hosted.target_triple()
				|| result["object_format"] != hosted.object_format()
				|| arguments["output_kind"] != "object"
				|| arguments["codegen"]["kind"] != "canonical"
				|| result["linker_used"] != false
				|| result["native_execution_observed"] != false
				|| result["adopted"] != false
			{
				bail!(
					"HIA hosted scalar emission differs from its selected object target and scope"
				);
			}
		} else if result.get("hosted_scalar_object_profile").is_some()
			|| (profile.typed_scalar_workspace_profile.is_none()
				&& profile.resource_workspace_profile.is_none()
				&& profile.compiler_owned_source_profile.is_none()
				&& profile.complete_pipeline_source_profile.is_none()
				&& ["target_triple", "object_format"]
					.iter()
					.any(|field| result.get(*field).is_some()))
		{
			bail!("HIA emission introduced an unselected hosted scalar target");
		}
	}
	if tool == "hia_verify" {
		let claims = arguments["claims"]
			.as_array()
			.context("HIA verification request omitted its claims")?;
		let hosted_core = arguments["subject"]["kind"] == "core"
			&& claims.iter().all(|claim| claim == "core_admission");
		let hosted_native_proof = profile.hosted_scalar_object_profile.is_some()
			&& profile.hosted_scalar_object_proof_profile.is_some()
			&& arguments["subject"]["kind"] == "native_artifact"
			&& claims.len() == 1
			&& claims[0] == "lowering_refinement";
		if profile.hosted_scalar_object_profile.is_some() && !hosted_core && !hosted_native_proof {
			bail!("HIA hosted scalar verification differs from its explicit Core or supplied-object proof scope");
		}
		if profile.typed_scalar_workspace_profile.is_some()
			&& (arguments["subject"] != json!({"kind":"core"})
				|| claims.len() != 1
				|| claims[0] != "core_admission"
				|| !arguments["base_program"].is_null())
		{
			bail!("HIA Typed workspace verification admits only its canonical Core, without machine or equivalence claims");
		}
		if profile.resource_workspace_profile.is_some()
			&& (arguments["subject"] != json!({"kind":"core"})
				|| claims.len() != 1
				|| claims[0] != "core_admission"
				|| !arguments["base_program"].is_null())
		{
			bail!("HIA resource workspace verification admits only its canonical Core, without ownership, machine or equivalence claims");
		}
		if profile.compiler_owned_source_profile.is_some()
			&& (arguments["subject"] != json!({"kind":"core"})
				|| claims.len() != 1
				|| claims[0] != "core_admission"
				|| !arguments["base_program"].is_null())
		{
			bail!("HIA compiler source verification admits only Core admission without machine, compiler or ownership claims");
		}
		if profile.complete_pipeline_source_profile.is_some()
			&& (arguments["subject"] != json!({"kind":"core"})
				|| claims.len() != 1
				|| claims[0] != "core_admission"
				|| !arguments["base_program"].is_null())
		{
			bail!("HIA complete pipeline verification admits only Core admission");
		}
		let checks = result["checks"]
			.as_array()
			.context("HIA verification result omitted its scoped checks")?;
		if checks.len() != claims.len()
			|| claims.iter().any(|claim| {
				checks
					.iter()
					.filter(|check| check["claim"] == *claim)
					.count() != 1
			}) {
			bail!("HIA verification result changed its requested claims");
		}
		let subject = arguments["subject"]
			.as_object()
			.context("HIA verification request omitted its subject")?;
		let mut installation = json!({
			"worker_sha256":profile.worker_sha256,
			"backend_sha256":profile.backend_sha256,
			"catalog_sha256":profile.catalog_sha256
		});
		if let Some(digest) = &profile.native_helpers_sha256 {
			installation["native_helpers_sha256"] = json!(digest);
		}
		// Bind the proof selection to the admitted bundle, including its absence.
		// A valid digest string alone does not identify the configured checker.
		let native_selection_sha256 = sha256(&canonical(&json!({
			"schema":"hepta.hia.agent.proof-native-selection.v1",
			"native_helpers_sha256":profile.native_helpers_sha256
		}))?);
		for check in checks {
			if profile.complete_pipeline_source_profile.is_some()
				&& (check["claim"] != "core_admission"
					|| check["checker"]["method"] != "core_admission")
			{
				bail!("HIA complete pipeline changed its Core-only checker method");
			}
			if profile.typed_scalar_workspace_profile.is_some()
				&& (check["claim"] != "core_admission"
					|| check["checker"]["method"] != "core_admission")
			{
				bail!("HIA Typed workspace admission changed its Core-only checker method");
			}
			if profile.resource_workspace_profile.is_some()
				&& (check["claim"] != "core_admission"
					|| check["checker"]["method"] != "core_admission")
			{
				bail!("HIA resource workspace admission changed its Core-only checker method");
			}
			if profile.compiler_owned_source_profile.is_some()
				&& (check["claim"] != "core_admission"
					|| check["checker"]["method"] != "core_admission")
			{
				bail!("HIA compiler source admission changed its Core-only checker method");
			}
			let selected_method = match profile.selfhost_delivery_profile.as_deref() {
				Some(SELFHOST_SCALAR_SHARED_DELIVERY) => {
					Some("independent_selfhost_scalar_shared_validation")
				}
				Some(SELFHOST_SCALAR_LEAF_DELIVERY) => {
					Some("independent_selfhost_scalar_leaf_validation")
				}
				_ => None,
			};
			let method = check["checker"]["method"].as_str();
			let selfhost_method = matches!(
				method,
				Some("independent_selfhost_scalar_shared_validation")
					| Some("independent_selfhost_scalar_leaf_validation")
			);
			if selfhost_method && method != selected_method
				|| selected_method.is_some()
					&& check["claim"] == "lowering_refinement"
					&& check["status"] == "proved"
					&& subject.get("kind") == Some(&json!("native_artifact"))
					&& method != selected_method
			{
				bail!("HIA proof method differs from the selected scalar shared delivery");
			}
			if (check["checker"]["method"] == HOSTED_ARM64_SUPPLIED_OBJECT_METHOD)
				!= hosted_native_proof
			{
				bail!("HIA supplied ARM object proof method differs from its explicit selection");
			}
			if hosted_native_proof
				&& check["checker"]["name"] != HOSTED_ARM64_SUPPLIED_OBJECT_CHECKER
			{
				bail!("HIA supplied ARM object proof changed its identified checker entry");
			}
			if profile.hosted_scalar_object_proof_profile.is_some()
				&& hosted_core
				&& check["checker"]["method"] != "core_admission"
			{
				bail!("HIA selected ARM Core admission changed its checker method");
			}
			if hosted_native_proof && matches!(check["status"].as_str(), Some("proved" | "refuted"))
			{
				let checker = &check["checker"];
				let solver = &checker["solver"];
				if !checker["auxiliary_checker_sha256"]
					.as_str()
					.is_some_and(super::rea_provider::is_sha256)
					|| solver["name"] != "Z3"
					|| solver["version"] != "4.15.4"
					|| !["binding_sha256", "library_sha256"].iter().all(|field| {
						solver[field]
							.as_str()
							.is_some_and(super::rea_provider::is_sha256)
					}) {
					bail!("HIA supplied ARM object conclusion lacks its exact checker and pinned solver identity");
				}
			}
			for (field, value) in subject {
				if check["subject"][field] != *value {
					bail!("HIA proof scope changed its selected {field}");
				}
			}
			for field in ["candidate", "base_program", "context"] {
				if check["subject"][field] != arguments[field] {
					bail!("HIA proof scope is bound to a different {field}");
				}
			}
			if check["subject"]["base_core_sha256"].is_null() != arguments["base_program"].is_null()
			{
				bail!("HIA proof scope changed whether a base Core was selected");
			}
			if check["property"]["id"] != check["claim"]
				|| check["profile"] != arguments["validation_profile"]
				|| check["validator"] != arguments["validation_profile"]
			{
				bail!("HIA proof property or validation profile differs from its request");
			}
			if check["checker"]["installation"] != installation {
				bail!("HIA proof checker differs from the admitted installation");
			}
			if check["checker"]["native_selection_sha256"].as_str()
				!= Some(native_selection_sha256.as_str())
			{
				bail!("HIA proof native selection differs from the admitted installation");
			}
		}
	}
	if matches!(tool, "hia_evaluate" | "hia_adopt") {
		match profile.selfhost_execution_profile.as_deref() {
			Some(selected)
				if matches!(
					selected,
					SELFHOST_SCALAR_SHARED_EXECUTION | SELFHOST_SCALAR_LEAF_EXECUTION
				) && result["selfhost_execution_profile"] == selected => {}
			None if result.get("selfhost_execution_profile").is_none() => {}
			_ => bail!("HIA result differs from the administrator-selected execution profile"),
		}
		if profile.selfhost_delivery_profile.is_some()
			&& !matches!(
				profile.selfhost_execution_profile.as_deref(),
				Some(SELFHOST_SCALAR_SHARED_EXECUTION) | Some(SELFHOST_SCALAR_LEAF_EXECUTION)
			) {
			bail!("HIA scalar shared delivery does not support evaluation or adoption");
		}
	}
	if tool == "hia_describe" && result["catalog_sha256"] != profile.catalog_sha256 {
		bail!("HIA discovery changed the admitted catalog identity");
	}
	if tool == "hia_resource_read" && result["artifact"]["uri"] != arguments["uri"] {
		bail!("HIA resource result changed its exact issued URI");
	}
	if tool == "hia_candidate" {
		if profile.complete_pipeline_source_profile.is_some()
			&& (arguments["change"]["kind"] != "import"
				|| arguments["change"]["format"] != "core-json")
		{
			bail!("HIA complete pipeline candidate requires explicit Core JSON import");
		}
		let workspace_import = arguments["change"]["kind"] == "import"
			&& arguments["change"]["format"] == "core-workspace-json.v1";
		let selected_workspace = profile.typed_scalar_workspace_profile.is_some()
			|| profile.resource_workspace_profile.is_some()
			|| profile.compiler_owned_source_profile.is_some();
		if selected_workspace != workspace_import {
			bail!("HIA candidate changed the administrator-selected workspace import scope");
		}
		let base = if arguments["change"]["kind"] == "patch" {
			&arguments["change"]["base_program"]
		} else {
			&Value::Null
		};
		if result["base_program"] != *base {
			bail!("HIA candidate result changed its selected base");
		}
	}
	if matches!(tool, "hia_adopt" | "hia_rollback") {
		if result["previous"] != arguments["expected_current"] {
			bail!("HIA version result changed its compare-and-swap predecessor");
		}
		// A matching predecessor alone cannot authenticate a transition: an
		// old epoch would allow an ABA replay even with valid request pins.
		let next_epoch = arguments["expected_current"]["epoch"]
			.as_str()
			.and_then(|epoch| epoch.parse::<u64>().ok())
			.and_then(|epoch| epoch.checked_add(1))
			.context("HIA completed version result cannot advance its u64 epoch")?
			.to_string();
		if result["current"]["epoch"].as_str() != Some(next_epoch.as_str()) {
			bail!("HIA version result did not advance the expected epoch exactly once");
		}
		if tool == "hia_rollback"
			&& result["current"]["generation"] != arguments["retained_generation"]
		{
			bail!("HIA rollback result changed its selected retained generation");
		}
		if tool == "hia_adopt" {
			let previous = arguments["expected_current"]["generation"]
				.as_str()
				.context("HIA adoption predecessor omitted its generation")?
				.parse::<u64>()?;
			let current = result["current"]["generation"]
				.as_str()
				.context("HIA adoption result omitted its generation")?
				.parse::<u64>()?;
			// After rollback, retained versions can exceed the active version.
			// The owner allocates above all of them, not necessarily previous+1.
			if current <= previous {
				bail!("HIA adoption result did not allocate a fresh generation");
			}
		}
	}
	if tool == "hia_adopt" && result["active_artifact"] != arguments["candidate_artifact"] {
		bail!("HIA adoption result changed its selected native artifact");
	}
	Ok(())
}

#[cfg(test)]
fn validate_report(prepared: &PreparedRequest, stdout: &[u8], exit_code: i32) -> Result<Value> {
	validate_report_with_contract(ContractView::current(), prepared, stdout, exit_code)
}

fn validate_report_with_contract(
	contract: ContractView,
	prepared: &PreparedRequest,
	stdout: &[u8],
	exit_code: i32,
) -> Result<Value> {
	prepared.require_observation_contract(contract)?;
	if stdout.len() > MAX_WORKER_BYTES {
		bail!("HIA worker report exceeds its retention bound");
	}
	let report: WorkerReport =
		serde_json::from_slice(stdout).context("HIA worker omitted a complete typed report")?;
	let request = &prepared.worker;
	if exit_code != 0
		|| report.schema != "hia-agent-worker-report-v1"
		|| !report.complete
		|| report.tool != request.tool
		|| report.request_sha256 != request.request_sha256
		|| report.profile_sha256 != request.profile_sha256
		|| report.catalog_sha256 != request.catalog_sha256
		|| report.worker_sha256 != prepared.profile.worker_sha256
		|| report.backend_sha256 != prepared.profile.backend_sha256
		|| report.native_helpers_sha256 != prepared.profile.native_helpers_sha256
	{
		bail!("HIA terminal report does not match the exact admitted request and installed code");
	}
	if !matches!(
		report.response["status"].as_str(),
		Some("completed" | "rejected")
	) {
		bail!("HIA worker report did not publish a terminal domain result");
	}
	contract.validate_output(&request.tool, &report.response)?;
	validate_result_bindings(
		&request.tool,
		&request.arguments,
		&report.response,
		&prepared.profile,
	)?;
	Ok(report.response)
}

fn operation(prepared: &PreparedRequest, raw: &Value) -> Result<Value> {
	let job = raw
		.get("job")
		.context("native owner omitted original job record")?;
	let id = job["id"]
		.as_str()
		.context("native owner omitted original job identity")?;
	if !valid_name(id)
		|| job["host"] != prepared.params.host
		|| job["idempotency_key"].as_str() != prepared.params.idempotency_key.as_deref()
		|| job["request_digest"] != super::runtime::jobs::request_digest(&prepared.params)?
	{
		bail!("native owner record differs from the admitted HIA job");
	}
	Ok(json!({"host":prepared.params.host,"job_id":id,
		"request_sha256":prepared.worker.request_sha256,"report_artifact":null}))
}

#[cfg(test)]
fn pending(
	prepared: &PreparedRequest,
	operation: Value,
	error: Option<(&str, &str)>,
) -> Result<Value> {
	pending_with_contract(ContractView::current(), prepared, operation, error)
}

fn pending_with_contract(
	contract: ContractView,
	prepared: &PreparedRequest,
	operation: Value,
	error: Option<(&str, &str)>,
) -> Result<Value> {
	prepared.require_observation_contract(contract)?;
	let mut response = json!({"contract_version":hia_contract::CONTRACT_VERSION,
		"request_id":format!("hia_{}",prepared.worker.request_sha256),
		"status":if error.is_some() { "unknown" } else { "accepted" },"operation":operation});
	if let Some((code, message)) = error {
		response["error"] = json!({"code":code,"phase":"runtime_observation","message":message,
			"retry_action":"observe_original","details_artifact":null});
	}
	contract.validate_output(&prepared.worker.tool, &response)?;
	Ok(response)
}

#[cfg(test)]
fn worker_terminated(
	prepared: &PreparedRequest,
	operation: Value,
	exit_code: i32,
) -> Result<Value> {
	worker_terminated_with_contract(ContractView::current(), prepared, operation, exit_code)
}

fn worker_terminated_with_contract(
	contract: ContractView,
	prepared: &PreparedRequest,
	operation: Value,
	exit_code: i32,
) -> Result<Value> {
	let message = format!(
		"Original worker terminated with exit code {exit_code} without a successful bound domain report. This describes the retained original job, not the current installation. Its operation remains available through process_status/read; do not relaunch it."
	);
	pending_with_contract(
		contract,
		prepared,
		operation,
		Some(("HIA_WORKER_TERMINATED", &message)),
	)
}

#[cfg(test)]
fn observation_unavailable(
	prepared: &PreparedRequest,
	operation: Value,
	error: &anyhow::Error,
) -> Result<Value> {
	observation_unavailable_with_contract(ContractView::current(), prepared, operation, error)
}

fn observation_unavailable_with_contract(
	contract: ContractView,
	prepared: &PreparedRequest,
	operation: Value,
	error: &anyhow::Error,
) -> Result<Value> {
	let diagnostic = crate::native::observation_failure_diagnostic(error);
	// Neither the source error nor request stdin is safe to print here. The
	// diagnostic contains only fixed labels and bounded numeric observations.
	tracing::warn!(
		host = %prepared.params.host,
		job_id = operation["job_id"].as_str().unwrap_or("unavailable"),
		request_sha256 = %prepared.worker.request_sha256,
		diagnostic = %diagnostic,
		"Original HIA output observation failed"
	);
	let message = format!(
		"Complete terminal output could not be authenticated. {diagnostic}. Any owner-reported failure describes the retained original job, not the current installation. Observe this original operation; no retry was submitted."
	);
	pending_with_contract(
		contract,
		prepared,
		operation,
		Some(("HIA_OBSERVATION_UNAVAILABLE", &message)),
	)
}

fn admission_failure(
	tool: &str,
	arguments: &Value,
	config: &RuntimeConfig,
	error: &anyhow::Error,
) -> Result<Value> {
	let catalog_changed = !matches!(tool, "hia_describe" | "hia_resource_read")
		&& config
			.hia_worker
			.as_ref()
			.is_some_and(|profile| arguments["catalog_sha256"] != profile.catalog_sha256);
	let digest = sha256(&canonical(&json!({"tool":tool,"arguments":arguments}))?);
	let message: String = error.to_string().chars().take(2048).collect();
	let response = json!({"contract_version":hia_contract::CONTRACT_VERSION,
		"request_id":format!("hia_{digest}"),"status":"rejected",
		"error":{"code":if catalog_changed { "HIA_CATALOG_CHANGED" }
			else if error.downcast_ref::<TypedWorkspaceScopeError>().is_some() { "E_HIA_TYPED_WORKSPACE_PROFILE" }
			else { "HIA_ADMISSION_REFUSED" },
			"phase":"runtime_admission","message":message,
			"retry_action":if catalog_changed { "refresh_context" } else { "correct_input" },"details_artifact":null}});
	hia_contract::validate_output(tool, &response)?;
	Ok(response)
}

/// Existing bindings never enter an execution path, including after cancellation.
async fn execute_legacy(tool: &str, arguments: Value, workdir: &Path) -> Result<Value> {
	let config = runtime_config()?;
	let prepared = match prepare_request(config, tool, arguments.clone(), workdir) {
		Ok(prepared) => prepared,
		Err(error) => return admission_failure(tool, &arguments, config, &error),
	};
	let original = crate::native::observe_request(prepared.params.clone()).await?;
	let raw = match original {
		Some(raw) => raw,
		None => {
			// This variant forbids relaunch of an uncertain binding even if a
			// simultaneous request wins the owner lock after our observation.
			crate::native::execute_or_observe_with_entry(prepared.params.clone(), |_| Ok(()))
				.await?
		}
	};
	let raw: Value =
		serde_json::from_str(&raw).context("native owner returned an invalid observation")?;
	observe_prepared(prepared, raw).await
}

async fn observe_prepared(prepared: PreparedRequest, raw: Value) -> Result<Value> {
	observe_prepared_with_contract(ContractView::current(), prepared, raw).await
}

async fn observe_prepared_with_contract(
	contract: ContractView,
	prepared: PreparedRequest,
	raw: Value,
) -> Result<Value> {
	prepared.require_observation_contract(contract)?;
	let original_operation = operation(&prepared, &raw)?;
	match crate::native::observe_terminal_output(&prepared.params, MAX_WORKER_BYTES).await {
		Ok(Some(output)) => {
			if !output.matches_request(&prepared.params)?
				|| output.job_id() != original_operation["job_id"]
			{
				return pending_with_contract(contract, &prepared, original_operation, Some(("HIA_OWNER_BINDING_MISMATCH", "Original native output binding changed; keep this request unchanged and observe it.")));
			}
			let exit_code = output.exit_code();
			let succeeded = output.outcome() == crate::native::NativeJobOutcome::Succeeded;
			let (stdout, _stderr) = output.into_streams();
			if !succeeded {
				return worker_terminated_with_contract(
					contract,
					&prepared,
					original_operation,
					exit_code,
				);
			}
			match validate_report_with_contract(contract, &prepared, &stdout, exit_code) {
				Ok(response) if response["status"] == "rejected"
					&& matches!(response["error"]["code"].as_str(), Some("E_HIA_REQUEST_UNKNOWN" | "E_HIA_TERMINATION_UNKNOWN")) => {
					pending_with_contract(contract, &prepared, original_operation, Some(("HIA_REQUEST_UNKNOWN", "The worker retained an uncertain durable intent or could not confirm native-child termination. Its original operation is preserved; do not repeat the effect with a new key.")))
				}
				Ok(response) => Ok(response),
				Err(_) => pending_with_contract(contract, &prepared, original_operation, Some(("HIA_REPORT_INVALID", "Original worker report is incomplete, mismatched or outside the declared schema. No domain success is admitted; retain and inspect this original job."))),
			}
		}
		Ok(None) => {
			let uncertain = raw["status"]["effect_outcome"] == "unknown"
				|| raw["status"]["outcome"] == "unknown"
				|| raw["job"]["launch_state"] == "unknown";
			pending_with_contract(contract, &prepared, original_operation, uncertain.then_some(("HIA_OPERATION_UNKNOWN", "The original job has no confirmed terminal outcome. Observe this same tool and request key; do not allocate a replacement.")))
		}
		Err(error) => {
			observation_unavailable_with_contract(contract, &prepared, original_operation, &error)
		}
	}
}

fn retained_operation(owner: &super::runtime::hia_release_owner::FrozenOwner) -> Value {
	json!({"host":owner.prepared.params.host,"job_id":owner.job_id,
           "request_sha256":owner.prepared.worker.request_sha256,"report_artifact":null})
}

async fn observe_frozen(
	owner: super::runtime::hia_release_owner::FrozenOwner,
	lock: std::sync::Arc<super::runtime::hia_release_owner::OwnerLock>,
	tool: &str,
	arguments: &Value,
	config: &RuntimeConfig,
) -> Result<Value> {
	let contract = owner.observe_retained(tool, arguments, config)?;
	let operation = retained_operation(&owner);
	match crate::native::observe_request(owner.prepared.params.clone()).await {
        Ok(Some(raw)) => {
            let raw: Value = serde_json::from_str(&raw).context("native original-owner observation is invalid")?;
            if raw["job"]["id"] != owner.job_id {
                return pending_with_contract(contract, &owner.prepared, operation, Some(("HIA_OWNER_BINDING_MISMATCH",
                    "The retained original owner has a different native job identity; do not execute or allocate another owner.")));
            }
            let response = observe_prepared_with_contract(contract, owner.prepared.clone(), raw).await?;
            if response["status"] == "completed" && contract.is_current() {
                // Historical observation never obtains terminal-consumer authority.
                // Domain success does not itself authorize lease release. The
                // private consumer independently binds original owner bytes,
                // native job identity, kernel quiescence and durable proof.
                if super::runtime::jobs::consume_hia_release_terminal(owner, lock).await.is_err() {
                    tracing::debug!("Original HIA terminal lease remains unconfirmed; retain its owner and evidence");
                }
            }
            Ok(response)
        }
        Ok(None) => pending_with_contract(contract, &owner.prepared, operation, Some(("HIA_ORIGINAL_JOB_UNAVAILABLE",
            "The complete original binding remains reserved but its native job record is unavailable. Keep this owner and observe it; no replacement execution is permitted."))),
        Err(error) => observation_unavailable_with_contract(contract, &owner.prepared, operation, &error),
    }
}

async fn execute_selected(
	tool: &str,
	arguments: Value,
	workdir: &Path,
	config: &RuntimeConfig,
	mutation_lock: Option<std::sync::Arc<super::runtime::hia_release_owner::OwnerLock>>,
) -> Result<Value> {
	use super::runtime::hia_release_owner::{self, Admission, Authority};
	// A complete existing mutation binding was already checked by execute().
	// Only a previously unbound request may read the operator's new manifest.
	if let Some(key) = mutation_owner_key(tool, &arguments)? {
		if super::runtime::jobs::hia_owner_present_any_host(&key).await? {
			bail!("an original HIA owner predates the complete release binding; retain that original job and key, not a replacement release");
		}
	}
	let selected = match super::hia_worker_release::select(config).await {
		Ok(selected) => selected,
		Err(error) => return admission_failure(tool, &arguments, config, &error),
	};
	let mut selected_config = config.clone();
	selected_config.hia_worker = Some(selected.profile);
	let prepared = match prepare_request(&selected_config, tool, arguments.clone(), workdir) {
		Ok(prepared) => prepared,
		Err(error) => return admission_failure(tool, &arguments, config, &error),
	};
	let key = prepared
		.params
		.idempotency_key
		.as_deref()
		.context("selected HIA owner key missing")?;
	let lock = match mutation_lock {
		Some(lock) => lock,
		None => hia_release_owner::acquire(key, true)
			.await?
			.context("selected HIA owner lock unavailable")?,
	};
	if let Some(owner) = lock.read().await? {
		return observe_frozen(owner, lock.clone(), tool, &arguments, config).await;
	}
	let admission = std::sync::Arc::new(Admission {
		lock: lock.clone(),
		prepared: prepared.clone(),
		capture: selected.capture,
		ledger: selected.ledger,
		authority: Authority::capture(config)?,
		tool: tool.to_owned(),
		transport_arguments: arguments.clone(),
	});
	let started = crate::native::execute_hia_release(prepared.params.clone(), admission).await;
	// A partial physical publication keeps the reserved ID. It must never be
	// reported as a clean pre-admission failure followed by another execution.
	let owner = lock.read().await?;
	match (started, owner) {
		(_, Some(owner)) => observe_frozen(owner, lock.clone(), tool, &arguments, config).await,
		(Ok(_), None) => bail!(
			"native job publication lost its complete original HIA owner; no replacement execution"
		),
		(Err(error), None) => admission_failure(tool, &arguments, config, &error),
	}
}

/// A selected mutation first consults its durable original owner. A new
/// operator manifest cannot change the old stdin, profile, host or effect.
pub(super) async fn execute(tool: &str, arguments: Value, workdir: &Path) -> Result<Value> {
	let config = runtime_config()?;
	let selected = config.hia_worker.as_ref().is_some_and(|profile| {
		profile.worker_release_manifest.is_some() || profile.worker_release_sha256.is_some()
	});
	let mutation = mutation_owner_key(tool, &arguments)?;
	let mut held = None;
	if let Some(key) = mutation {
		held = super::runtime::hia_release_owner::acquire(&key, selected).await?;
		if let Some(lock) = &held {
			if let Some(owner) = lock.read().await? {
				return observe_frozen(owner, lock.clone(), tool, &arguments, config).await;
			}
		}
	}
	if !selected {
		return execute_legacy(tool, arguments, workdir).await;
	}
	if let Err(error) = hia_contract::validate_input(tool, &arguments) {
		return admission_failure(tool, &arguments, config, &error);
	}
	execute_selected(tool, arguments, workdir, config, held).await
}

#[cfg(test)]
#[path = "hia_provider_tests.rs"]
mod tests;

#[cfg(all(test, not(hia_c703_native_contract)))]
#[path = "hia_provider_retained_tests.rs"]
pub(crate) mod retained_tests;
