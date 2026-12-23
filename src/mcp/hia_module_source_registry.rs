// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Immutable projection of the selected Core's original module declarations.
//!
//! Source support never observes installation or grants execution authority.
//! Retained owners continue to use their original independent contracts.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use anyhow::{bail, ensure, Result};
use serde::Deserialize;

use super::{sha256, SelfhostModuleProfile};

pub(super) const REGISTRY: &[u8] = include_bytes!("hia_core_language_registry.json");
const SOURCE_PAIR: &[u8] = include_bytes!("../../config/hia-source-pair.json");
const RELEASE_PAIR: &[u8] = include_bytes!("../../deploy/contracts/hia-release-pair.json");
type Availability = [bool; SelfhostModuleProfile::ALL.len()];

#[derive(Deserialize)]
struct Registry {
	schema: String,
	module_build_profiles: ModuleProfiles,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ModuleProfiles {
	schema: String,
	declaration_source: String,
	worker_selector: String,
	legacy_worker_profiles: Vec<String>,
	ordinary_build_core_profiles: bool,
	registry_grants_admission: bool,
	registry_grants_execution: bool,
	source_support_implies_installation_or_qualification: bool,
	profiles: Vec<ModuleProfile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ModuleProfile {
	profile: SelfhostModuleProfile,
	key: String,
	producer_module: String,
	producer_class: String,
	scope_function: String,
	worker_dispatch: String,
	core_schemas: Vec<String>,
	target: String,
	kinds: Vec<String>,
	codegen_kinds: Vec<String>,
	available_in_current_source: bool,
	native_core_admission: bool,
	native_json_intake: bool,
	requires_operator_manifest: bool,
	default_selected: bool,
	execution_authority: bool,
	general_refinement_proved: bool,
	installed_identity_verified: bool,
	target_probe_performed: bool,
	release_qualified: bool,
	whole_worker_self_hosted: bool,
}

#[derive(Deserialize)]
struct SourcePair {
	schema: String,
	hepta_repository: String,
	hepta_source_sha: String,
	language_registry_sha256: String,
	production_activated: bool,
}

#[derive(Deserialize)]
struct ReleasePair {
	schema: String,
	profile: String,
	core: CoreIdentity,
	runtime: RuntimeIdentity,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CoreIdentity {
	repository: String,
	commit: String,
	tree: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeIdentity {
	repository: String,
	revision: String,
}

fn lowercase_hex(value: &str, length: usize) -> bool {
	value.len() == length
		&& value
			.bytes()
			.all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn identifier(value: &str) -> bool {
	value
		.bytes()
		.next()
		.is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
		&& value
			.bytes()
			.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

pub(super) fn validate_projection(
	registry_raw: &[u8],
	source_pair_raw: &[u8],
	release_pair_raw: &[u8],
) -> Result<Availability> {
	let pair: SourcePair = serde_json::from_slice(source_pair_raw)?;
	let release: ReleasePair = serde_json::from_slice(release_pair_raw)?;
	ensure!(
		pair.schema == "hepta.runtime.source-pair.v1"
			&& pair.hepta_repository == "TrillionniumFoundation/Hepta"
			&& lowercase_hex(&pair.hepta_source_sha, 40)
			&& lowercase_hex(&pair.language_registry_sha256, 64)
			&& !pair.production_activated,
		"invalid module source-pair identity or scope"
	);
	ensure!(
		release.schema == "hepta.runtime.release-pair.v1"
			&& release.profile == "linux-x86_64-core-runtime.v1"
			&& release.core.repository == pair.hepta_repository
			&& release.core.commit == pair.hepta_source_sha
			&& lowercase_hex(&release.core.tree, 40)
			&& release.runtime.repository == "TrillionniumFoundation/hepta-runtime"
			&& release.runtime.revision == "workflow-source",
		"module declaration and release select different sources"
	);
	ensure!(
		sha256(registry_raw) == pair.language_registry_sha256,
		"original Core registry bytes differ from the selected source pair"
	);
	let registry: Registry = serde_json::from_slice(registry_raw)?;
	let table = registry.module_build_profiles;
	ensure!(
		registry.schema == "hepta.hia.language-registry.v1"
			&& table.schema == "hepta.hia.module-build-profiles.v1"
			&& table.declaration_source == "hepta.hia_current_module_sources"
			&& table.worker_selector == "--selfhost-module-profile"
			&& table.legacy_worker_profiles == ["module-built-classic-object-development-v1"]
			&& !table.ordinary_build_core_profiles
			&& !table.registry_grants_admission
			&& !table.registry_grants_execution
			&& !table.source_support_implies_installation_or_qualification,
		"module declaration schema or authority differs"
	);
	ensure!(
		table.profiles.len() == SelfhostModuleProfile::ALL.len(),
		"module source and Runtime selector domains differ"
	);
	let mut available = [false; SelfhostModuleProfile::ALL.len()];
	let mut modules = BTreeSet::new();
	let mut scopes = BTreeSet::new();
	let mut classes = BTreeSet::new();
	for (index, (selected, row)) in SelfhostModuleProfile::ALL
		.into_iter()
		.zip(table.profiles)
		.enumerate()
	{
		let core = matches!(
			selected,
			SelfhostModuleProfile::ClassicV9NativeCoreObjectDevelopmentV1
				| SelfhostModuleProfile::ClassicV9GenerationalNativeCoreObjectDevelopmentV1
				| SelfhostModuleProfile::ClassicV9GenerationalNativeJsonCoreObjectDevelopmentV1
		);
		let json = selected
			== SelfhostModuleProfile::ClassicV9GenerationalNativeJsonCoreObjectDevelopmentV1;
		ensure!(
			row.profile == selected
				&& format!("module-built-{}-object-development-v1", row.key) == selected.as_str()
				&& row.native_core_admission == core
				&& row.native_json_intake == json
				&& row.worker_dispatch
					== (if core {
						"paired-native-core"
					} else {
						"ordinary"
					}) && row.core_schemas == ["hepta.hia.program.v8", "hepta.hia.program.v9"]
				&& row.target == "x86_64-unknown-linux-gnu"
				&& row.kinds == ["object"]
				&& row.codegen_kinds == ["canonical"]
				&& row.requires_operator_manifest
				&& identifier(&row.producer_module)
				&& identifier(&row.producer_class)
				&& identifier(&row.scope_function),
			"module selector does not match its original declaration"
		);
		ensure!(
			!row.default_selected
				&& !row.execution_authority
				&& !row.general_refinement_proved
				&& !row.installed_identity_verified
				&& !row.target_probe_performed
				&& !row.release_qualified
				&& !row.whole_worker_self_hosted,
			"source declaration cannot grant installation or execution qualification"
		);
		if !modules.insert(row.producer_module)
			|| !classes.insert(row.producer_class)
			|| !scopes.insert(row.scope_function)
		{
			bail!("duplicate module producer declaration");
		}
		available[index] = row.available_in_current_source;
	}
	Ok(available)
}

pub(super) fn unavailability(profile: SelfhostModuleProfile) -> Option<&'static str> {
	static DECLARED: OnceLock<std::result::Result<Availability, ()>> = OnceLock::new();
	let declared = DECLARED
		.get_or_init(|| validate_projection(REGISTRY, SOURCE_PAIR, RELEASE_PAIR).map_err(|_| ()));
	let Ok(available) = declared else {
		return Some("invalid_current_core_module_source_projection");
	};
	let Some(index) = SelfhostModuleProfile::ALL
		.iter()
		.position(|entry| *entry == profile)
	else {
		return Some("unregistered_runtime_module_profile");
	};
	(!available[index]).then_some("not_available_in_current_core_source")
}

#[cfg(test)]
#[path = "hia_module_source_registry_tests.rs"]
mod tests;
