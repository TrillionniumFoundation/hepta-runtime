// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Allowlist, hidden-policy noninterference and fail-closed configuration tests.
use super::*;
use serde_json::{json, Value};

fn config() -> RuntimeConfig {
	serde_json::from_value(json!({
		"state_dir": "/SECRET_CONTROLLER_STATE",
		"controller_workspace_roots": ["/SECRET_CONTROLLER_ROOT"],
		"hosts": {
			"primary": {
				"ssh_target": "SECRET_SSH_USER@SECRET_SSH_TARGET",
				"remote_state_dir": "/SECRET_REMOTE_STATE",
				"platform": "linux", "execution_mode": "isolated",
				"allow_execute": true, "allow_pty": false, "allow_write": true,
				"allow_job_network": false, "allow_detached_fallback": false,
				"allowed_cwd_prefixes": ["/SECRET_CWD_ROOT"],
				"allowed_read_path_prefixes": ["/SECRET_READ_ROOT_A", "/SECRET_READ_ROOT_B"],
				"allowed_write_path_prefixes": ["/SECRET_WRITE_ROOT"],
				"protected_path_prefixes": ["/SECRET_PROTECTED_PATH"],
				"protected_argument_substrings": ["SECRET_ARGUMENT_VALUE"],
				"denied_executables": ["SECRET_DENIED_EXECUTABLE"],
				"allowed_dangerous_executables": ["SECRET_ALLOWED_EXECUTABLE"],
				"privileged_actions": {"SECRET_ACTION_NAME": {
					"executable": "/SECRET_PRIVILEGED_EXECUTABLE",
					"fixed_args": ["SECRET_CREDENTIAL_ARGUMENT"],
					"allow_extra_args": true,
					"extra_arg_patterns": ["SECRET_PRIVATE_REGEX"],
					"timeout_seconds": 45
				}}
			},
			"gpu": {
				"ssh_target": "SECRET_GPU_TARGET",
				"remote_state_dir": "/SECRET_GPU_STATE",
				"execution_mode": "operator", "platform": "linux",
				"allow_execute": true, "allow_pty": true, "allow_write": false,
				"allow_job_network": true, "allow_detached_fallback": true,
				"allowed_write_path_prefixes": ["/SECRET_INACTIVE_WRITE_ROOT"],
				"checkpoint_binary": "/SECRET_CHECKPOINT_BINARY",
				"checkpoint_binary_sha256": "0000000000000000000000000000000000000000000000000000000000000000"
			}
		}
	}))
	.unwrap()
}

fn result(config: &RuntimeConfig) -> Value {
	serde_json::from_str(&render_effective_config(Ok(config)).unwrap()).unwrap()
}

fn configuration_without_compiled_hia_contract(summary: &Value) -> String {
	// Remove only the exactly admitted public contract before applying the
	// original configuration-only bans on digests and private metadata.
	let mut configuration_only = summary.clone();
	let public_contract = configuration_only["hia_worker"]
		.as_object_mut()
		.unwrap()
		.remove("compiled_tool_contract")
		.unwrap();
	assert!(safe_compiled_hia_tool_contract(&public_contract));
	assert_eq!(
		public_contract["catalog_sha256"],
		crate::mcp::hia_contract::catalog_sha256()
	);
	serde_json::to_string(&configuration_only).unwrap()
}

fn hia_config() -> RuntimeConfig {
	let mut config = config();
	let host = config.hosts.get_mut("primary").unwrap();
	host.allowed_cwd_prefixes = vec!["/SECRET_HIA_ROOT".into()];
	host.allowed_read_path_prefixes = vec!["/SECRET_HIA_ROOT".into()];
	host.allowed_write_path_prefixes = vec!["/SECRET_HIA_ROOT".into()];
	config.hia_worker = Some(
		serde_json::from_value(json!({
			"host": "primary",
			"python_executable": "/SECRET_HIA_ROOT/python",
			"working_directory": "/SECRET_HIA_ROOT/install",
			"state_root": "/SECRET_HIA_ROOT/state",
			"artifact_roots": ["/SECRET_HIA_ROOT/input"],
			"worker_sha256": "a".repeat(64),
			"backend_sha256": "b".repeat(64),
			"catalog_sha256": crate::mcp::hia_contract::catalog_sha256()
		}))
		.unwrap(),
	);
	config
}

fn module_hia_config(selection: SelfhostModuleProfile) -> RuntimeConfig {
	let mut config = hia_config();
	let host = config.hosts.get_mut("primary").unwrap();
	host.execution_mode = ExecutionMode::Operator;
	host.allow_job_network = true;
	host.allowed_cwd_prefixes.clear();
	host.protected_path_prefixes.clear();
	host.protected_argument_substrings.clear();
	host.denied_executables.clear();
	host.allowed_dangerous_executables.clear();
	let profile = config.hia_worker.as_mut().unwrap();
	profile.selfhost_compiler_manifest = Some("/SECRET_HIA_ROOT/module.json".into());
	profile.selfhost_compiler_sha256 = Some("c".repeat(64));
	profile.selfhost_module_profile = Some(selection);
	profile.selfhost_module_native_helpers_sha256 = match selection {
		SelfhostModuleProfile::ClassicV9ObjectDevelopmentV1
		| SelfhostModuleProfile::ClassicV9GenerationalObjectDevelopmentV1 => None,
		SelfhostModuleProfile::ClassicV9NativeCoreObjectDevelopmentV1
		| SelfhostModuleProfile::ClassicV9GenerationalNativeCoreObjectDevelopmentV1
		| SelfhostModuleProfile::ClassicV9GenerationalNativeJsonCoreObjectDevelopmentV1 => {
			Some("d".repeat(64))
		}
	};
	config
}

#[test]
fn effective_config_compiled_hia_catalog_matches_selected_bytes_and_registration() {
	use crate::mcp::hia_contract;
	use sha2::{Digest, Sha256};

	let summary = result(&hia_config());
	let hia = &summary["hia_worker"];
	let compiled = &hia["compiled_tool_contract"];
	let catalog: Value = serde_json::from_slice(hia_contract::CATALOG_BYTES).unwrap();
	let mut names: Vec<&str> = catalog["tools"]
		.as_array()
		.unwrap()
		.iter()
		.map(|tool| tool["name"].as_str().unwrap())
		.collect();
	names.sort_unstable();
	let mut registered = hia_contract::TOOLS.to_vec();
	registered.sort_unstable();
	assert_eq!(names, registered);
	assert_eq!(compiled["tool_names"], json!(names));
	let digest = format!("{:x}", Sha256::digest(hia_contract::CATALOG_BYTES));
	assert_eq!(compiled["catalog_sha256"], digest);
	assert_eq!(compiled["scope"], "compiled_catalog_only");
	assert_eq!(compiled["client_projection_verified"], false);
	assert_eq!(hia["worker_probe_performed"], false);
	assert_eq!(hia["installed_identity_verified"], false);
	let (selection, expected_count, expected_formats) = if hia_contract::C703_CONTRACT_SELECTED {
		(
			"c703-native-v1",
			11,
			json!([
				"hia-asm.v1",
				"core-json",
				"typed-workspace-json.v3",
				"typed-workspace-json.v6"
			]),
		)
	} else {
		(
			"default",
			12,
			json!([
				"hia-asm.v1",
				"hia-asm.v2",
				"core-json",
				"core-workspace-json.v1",
				"module-workspace-json.v1"
			]),
		)
	};
	assert_eq!(hia["registered_contract"], selection);
	assert_eq!(compiled["tool_names"].as_array().unwrap().len(), expected_count);
	assert_eq!(compiled["candidate_import_formats"], expected_formats);
	assert_eq!(
		compiled["tool_names"]
			.as_array()
			.unwrap()
			.contains(&json!("hia_slot_status")),
		!hia_contract::C703_CONTRACT_SELECTED
	);
	assert!(super::super::request_results::safe_effective_config_summary(
		&summary, &summary
	));
	assert!(serde_json::to_vec(compiled).unwrap().len() < 2048);
}

#[test]
fn effective_config_compiled_hia_catalog_retention_refuses_projection_drift() {
	use super::super::request_results::safe_effective_config_summary;
	let expected = result(&hia_config());
	for (field, value) in [
		("scope", json!("installed_catalog")),
		("catalog_sha256", Value::Null),
		("catalog_sha256", json!("0".repeat(64))),
		("tool_names", json!(["hia_describe"])),
		("tool_names", json!([7])),
		("candidate_import_formats", json!(["hia-asm.v1"])),
		("candidate_import_formats", json!([true])),
		("candidate_import_formats", Value::Null),
		("client_projection_verified", json!(true)),
		("client_projection_verified", json!(0)),
	] {
		let mut changed = expected.clone();
		changed["hia_worker"]["compiled_tool_contract"][field] = value;
		assert!(!safe_effective_config_summary(&changed, &expected));
		// The independent contract allowlist must also refuse a renderer that
		// accidentally supplies the same malformed object as its expectation.
		assert!(!safe_effective_config_summary(&changed, &changed));
	}
	for replacement in [Value::Null, json!([]), json!("default")] {
		let mut changed = expected.clone();
		changed["hia_worker"]["compiled_tool_contract"] = replacement;
		assert!(!safe_effective_config_summary(&changed, &changed));
	}
	let mut extra = expected.clone();
	extra["hia_worker"]["compiled_tool_contract"]["private_manifest"] =
		json!("/SECRET_HIA_ROOT/manifest.json");
	assert!(!safe_effective_config_summary(&extra, &extra));
	let mut foreign = expected.clone();
	let foreign_contract = if crate::mcp::hia_contract::C703_CONTRACT_SELECTED {
		"default"
	} else {
		"c703-native-v1"
	};
	foreign["hia_worker"]["registered_contract"] = json!(foreign_contract);
	assert!(!safe_effective_config_summary(&foreign, &foreign));
	let mut missing = expected.clone();
	missing["hia_worker"]
		.as_object_mut()
		.unwrap()
		.remove("compiled_tool_contract");
	assert!(!safe_effective_config_summary(&missing, &expected));
	assert!(!safe_effective_config_summary(&expected, &missing));
	assert!(!safe_effective_config_summary(&missing, &missing));
	// An unconfigured HIA profile retains its original, absent-field shape.
	let unconfigured = result(&config());
	assert!(unconfigured.get("hia_worker").is_none());
	assert!(safe_effective_config_summary(&unconfigured, &unconfigured));
}

#[test]
fn effective_config_compiled_hia_catalog_is_independent_of_private_pins() {
	let original = hia_config();
	let before = render_effective_config(Ok(&original)).unwrap();
	let mut changed = original.clone();
	let profile = changed.hia_worker.as_mut().unwrap();
	profile.worker_sha256 = "c".repeat(64);
	profile.backend_sha256 = "d".repeat(64);
	profile.python_executable = "/SECRET_HIA_ROOT/DIFFERENT_PRIVATE_PYTHON".into();
	profile.working_directory = "/SECRET_HIA_ROOT/DIFFERENT_PRIVATE_INSTALL".into();
	profile.state_root = "/SECRET_HIA_ROOT/DIFFERENT_PRIVATE_STATE".into();
	profile.artifact_roots = vec!["/SECRET_HIA_ROOT/DIFFERENT_PRIVATE_INPUT".into()];
	changed.validate().unwrap();
	assert_eq!(before, render_effective_config(Ok(&changed)).unwrap());
	for hidden in ["SECRET_", &"c".repeat(64), &"d".repeat(64)] {
		assert!(!before.contains(hidden));
	}
}

#[test]
fn effective_config_module_profiles_are_distinct_without_worker_or_installation_claims() {
	use super::super::request_results::safe_effective_config_summary;
	let ordinary = result(&hia_config());
	assert!(ordinary["hia_worker"]["selected_profiles"]
		.get("selfhost_module")
		.is_none());
	assert!(safe_effective_config_summary(&ordinary, &ordinary));
	for (selection, name) in [
		(
			SelfhostModuleProfile::ClassicV9ObjectDevelopmentV1,
			"module-built-classic-v9-object-development-v1",
		),
		(
			SelfhostModuleProfile::ClassicV9NativeCoreObjectDevelopmentV1,
			"module-built-classic-v9-native-core-object-development-v1",
		),
		(
			SelfhostModuleProfile::ClassicV9GenerationalObjectDevelopmentV1,
			"module-built-classic-v9-generational-object-development-v1",
		),
		(
			SelfhostModuleProfile::ClassicV9GenerationalNativeCoreObjectDevelopmentV1,
			"module-built-classic-v9-generational-native-core-object-development-v1",
		),
		(
			SelfhostModuleProfile::ClassicV9GenerationalNativeJsonCoreObjectDevelopmentV1,
			"module-built-classic-v9-generational-native-json-core-object-development-v1",
		),
	] {
		let configured = module_hia_config(selection);
		if crate::mcp::hia_contract::C703_CONTRACT_SELECTED {
			assert_eq!(
				render_effective_config(Ok(&configured))
					.unwrap_err()
					.to_string(),
				UNAVAILABLE
			);
			continue;
		}
		let encoded = render_effective_config(Ok(&configured)).unwrap();
		let summary: Value = serde_json::from_str(&encoded).unwrap();
		assert_eq!(
			summary["hia_worker"]["selected_profiles"]["selfhost_module"],
			name
		);
		assert_eq!(summary["hia_worker"]["worker_probe_performed"], false);
		assert_eq!(summary["hia_worker"]["installed_identity_verified"], false);
		assert_eq!(summary["target_probe_performed"], false);
		assert!(safe_effective_config_summary(&summary, &summary));
		assert!(!safe_effective_config_summary(&summary, &ordinary));
		assert!(!safe_effective_config_summary(&ordinary, &summary));
		let configuration_encoded = configuration_without_compiled_hia_contract(&summary);
		for forbidden in [
			"SECRET_",
			"sha256",
			"manifest",
			"lineage",
			"python_executable",
		] {
			assert!(!configuration_encoded.contains(forbidden), "{forbidden}");
		}
		let profile = configured.hia_worker.as_ref().unwrap();
		for digest in [
			Some(profile.worker_sha256.as_str()),
			Some(profile.backend_sha256.as_str()),
			profile.selfhost_compiler_sha256.as_deref(),
			profile.selfhost_module_native_helpers_sha256.as_deref(),
		]
		.into_iter()
		.flatten()
		{
			assert!(!encoded.contains(digest));
		}
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn effective_config_module_private_pins_are_redacted_and_revoked_permissions_fail_closed() {
	let mut configured = module_hia_config(
		SelfhostModuleProfile::ClassicV9GenerationalNativeJsonCoreObjectDevelopmentV1,
	);
	let original = render_effective_config(Ok(&configured)).unwrap();
	let profile = configured.hia_worker.as_mut().unwrap();
	profile.selfhost_compiler_manifest = Some("/SECRET_HIA_ROOT/other-module.json".into());
	profile.selfhost_compiler_sha256 = Some("e".repeat(64));
	profile.selfhost_module_native_helpers_sha256 = Some("f".repeat(64));
	assert_eq!(original, render_effective_config(Ok(&configured)).unwrap());
	let summary = result(&configured);
	assert_eq!(
		summary["hia_worker"]["selected_profiles"]["selfhost_module"],
		"module-built-classic-v9-generational-native-json-core-object-development-v1"
	);
	assert_eq!(summary["hia_worker"]["worker_probe_performed"], false);
	assert_eq!(summary["hia_worker"]["installed_identity_verified"], false);
	// Module profiles require both grants at configuration validation. The
	// retained Worker-release observation exception does not apply to them.
	for (allow_execute, allow_write) in [(false, true), (true, false), (false, false)] {
		let mut withdrawn = configured.clone();
		let host = withdrawn.hosts.get_mut("primary").unwrap();
		host.allow_execute = allow_execute;
		host.allow_write = allow_write;
		assert_eq!(
			render_effective_config(Ok(&withdrawn))
				.unwrap_err()
				.to_string(),
			UNAVAILABLE
		);
	}
	// Remove only the helper pin from the still-valid configuration, so a
	// permission refusal cannot accidentally satisfy this independent control.
	configured
		.hia_worker
		.as_mut()
		.unwrap()
		.selfhost_module_native_helpers_sha256 = None;
	assert_eq!(
		render_effective_config(Ok(&configured))
			.unwrap_err()
			.to_string(),
		UNAVAILABLE
	);
}

#[test]
fn effective_config_module_retention_rejects_unknown_names_and_foreign_contracts() {
	use super::super::request_results::safe_effective_config_summary;
	let ordinary = result(&hia_config());
	for invalid in [
		Value::Null,
		json!(true),
		json!({"private_path": "/SECRET_HIA_ROOT/module.json"}),
		json!({"module-built-classic-v9-object-development-v1": null}),
		json!("module-built-classic-v10-object-development-v1"),
		json!("/SECRET_HIA_ROOT/module.json"),
	] {
		let mut changed = ordinary.clone();
		changed["hia_worker"]["selected_profiles"]["selfhost_module"] = invalid;
		assert!(!safe_effective_config_summary(&changed, &ordinary));
		assert!(!safe_effective_config_summary(&changed, &changed));
	}
	let mut foreign = ordinary.clone();
	foreign["hia_worker"]["registered_contract"] = json!("c703-native-v1");
	foreign["hia_worker"]["selected_profiles"]["selfhost_module"] =
		json!("module-built-classic-v9-generational-object-development-v1");
	assert!(!safe_effective_config_summary(&foreign, &foreign));
	if crate::mcp::hia_contract::C703_CONTRACT_SELECTED {
		return;
	}
	let expected = result(&module_hia_config(
		SelfhostModuleProfile::ClassicV9GenerationalObjectDevelopmentV1,
	));
	let mut changed = expected.clone();
	changed["hia_worker"]["selected_profiles"]["selfhost_module"] =
		json!("module-built-classic-v9-object-development-v1");
	assert!(!safe_effective_config_summary(&changed, &expected));
	changed["hia_worker"]["selected_profiles"]
		.as_object_mut()
		.unwrap()
		.remove("selfhost_module");
	assert!(!safe_effective_config_summary(&changed, &expected));
}

#[test]
fn effective_config_hia_reports_configuration_without_probing_installation() {
	let config = hia_config();
	config.validate().unwrap();
	let encoded = render_effective_config(Ok(&config)).unwrap();
	let summary: Value = serde_json::from_str(&encoded).unwrap();
	let hia = &summary["hia_worker"];
	assert_eq!(hia["scope"], "configured_profile_only");
	assert_eq!(hia["host"], "primary");
	assert_eq!(
		hia["registered_contract"],
		if crate::mcp::hia_contract::C703_CONTRACT_SELECTED {
			"c703-native-v1"
		} else {
			"default"
		}
	);
	assert_eq!(hia["worker_probe_performed"], false);
	assert_eq!(hia["installed_identity_verified"], false);
	assert_eq!(
		hia["selected_profiles"],
		json!({
			"worker_release": false,
			"native_helpers": false,
			"selfhost_compiler": false,
			"selfhost_delivery": false,
			"selfhost_execution": false,
			"scalar_call_execution": null,
			"typed_scalar_workspace": null,
			"complete_pipeline_source": null,
			"hosted_scalar_object": null,
			"hosted_scalar_object_owner": null,
			"hosted_scalar_object_proof": null
		})
	);
	// The sole newly public digest is bound to the compiled catalog above.
	// Keep the original configuration-only redaction assertions intact, and
	// still refuse private Worker/backend pins across the complete response.
	let configuration_encoded = configuration_without_compiled_hia_contract(&summary);
	for forbidden in [
		"SECRET_",
		"sha256",
		"fingerprint",
		"python_executable",
		"working_directory",
		"state_root",
		"artifact_roots",
	] {
		assert!(
			!configuration_encoded.contains(forbidden),
			"unexpected {forbidden}"
		);
	}
	let profile = config.hia_worker.as_ref().unwrap();
	for digest in [
		&profile.worker_sha256,
		&profile.backend_sha256,
		&profile.catalog_sha256,
	] {
		assert!(!configuration_encoded.contains(digest.as_str()));
	}
	for private_digest in [&profile.worker_sha256, &profile.backend_sha256] {
		assert!(!encoded.contains(private_digest.as_str()));
	}
}

#[test]
fn effective_config_hia_hidden_installation_values_do_not_change_projection() {
	let mut original = hia_config();
	let profile = original.hia_worker.as_mut().unwrap();
	profile.native_helpers_manifest = Some("/SECRET_HIA_ROOT/helpers.json".into());
	profile.native_helpers_sha256 = Some("c".repeat(64));
	profile.selfhost_compiler_manifest = Some("/SECRET_HIA_ROOT/compiler.json".into());
	profile.selfhost_compiler_sha256 = Some("d".repeat(64));
	profile.selfhost_delivery_profile = Some("selfhost-scalar-shared-v1".into());
	profile.selfhost_execution_profile = Some("selfhost-scalar-shared-execution-v1".into());
	original.validate().unwrap();
	let before = render_effective_config(Ok(&original)).unwrap();
	let mut changed = original.clone();
	let profile = changed.hia_worker.as_mut().unwrap();
	profile.python_executable = "/SECRET_HIA_ROOT/other-python".into();
	profile.working_directory = "/SECRET_HIA_ROOT/other-install".into();
	profile.state_root = "/SECRET_HIA_ROOT/other-state".into();
	profile.artifact_roots = vec!["/SECRET_HIA_ROOT/other-input".into()];
	profile.worker_sha256 = "e".repeat(64);
	profile.backend_sha256 = "f".repeat(64);
	profile.native_helpers_manifest = Some("/SECRET_HIA_ROOT/other-helpers.json".into());
	profile.native_helpers_sha256 = Some("0".repeat(64));
	profile.selfhost_compiler_manifest = Some("/SECRET_HIA_ROOT/other-compiler.json".into());
	profile.selfhost_compiler_sha256 = Some("1".repeat(64));
	changed.validate().unwrap();
	assert_eq!(before, render_effective_config(Ok(&changed)).unwrap());
	let summary = result(&changed);
	let selected = &summary["hia_worker"]["selected_profiles"];
	for name in [
		"native_helpers",
		"selfhost_compiler",
		"selfhost_delivery",
		"selfhost_execution",
	] {
		assert_eq!(selected[name], true);
	}
}

#[test]
fn effective_config_hia_native_selection_does_not_grant_execution_permission() {
	let mut config = hia_config();
	let host = config.hosts.get_mut("primary").unwrap();
	host.execution_mode = ExecutionMode::Operator;
	// Operator fixtures cannot inherit isolated command/path sandbox claims.
	host.allowed_cwd_prefixes.clear();
	host.protected_path_prefixes.clear();
	host.protected_argument_substrings.clear();
	host.denied_executables.clear();
	host.allowed_dangerous_executables.clear();
	host.allow_execute = false;
	host.allow_write = false;
	let profile = config.hia_worker.as_mut().unwrap();
	profile.worker_release_manifest = Some("/SECRET_HIA_ROOT/release.json".into());
	profile.worker_release_sha256 = Some("c".repeat(64));
	profile.worker_release_ledger_config = Some("/SECRET_HIA_ROOT/ledger.json".into());
	profile.worker_release_ledger_sha256 = Some("d".repeat(64));
	config.validate().unwrap();
	let summary = result(&config);
	assert_eq!(
		summary["hia_worker"]["selected_profiles"]["worker_release"],
		true
	);
	assert_eq!(summary["hia_worker"]["worker_probe_performed"], false);
	assert_eq!(summary["hia_worker"]["installed_identity_verified"], false);
	let permissions = &summary["hosts"][1]["permissions"];
	assert_eq!(permissions["allow_execute"], false);
	assert_eq!(permissions["allow_write"], false);
	assert_eq!(summary["policy_mutation_supported"], false);
}

#[test]
fn effective_config_hia_arm_profiles_are_finite_configuration_selections() {
	for (target, expected) in [
		(
			HostedScalarObjectProfile::MacosArm64ScalarV1,
			"hepta.hia.program.macos-arm64-scalar-object-hosted.v1",
		),
		(
			HostedScalarObjectProfile::AndroidArm64ScalarV1,
			"hepta.hia.program.android-arm64-scalar-object-hosted.v1",
		),
	] {
		let mut config = hia_config();
		let profile = config.hia_worker.as_mut().unwrap();
		profile.hosted_scalar_object_profile = Some(target);
		profile.hosted_scalar_object_proof_profile =
			Some(HostedScalarObjectProofProfile::SuppliedObjectSemanticsV1);
		profile.hosted_scalar_object_owner_profile =
			Some(HostedScalarObjectOwnerProfile::NativeLoweringV1);
		profile.hosted_scalar_object_lowering_manifest =
			Some("/SECRET_HIA_ROOT/lowering.json".into());
		profile.hosted_scalar_object_lowering_manifest_sha256 = Some("c".repeat(64));
		profile.hosted_scalar_object_container_manifest =
			Some("/SECRET_HIA_ROOT/container.json".into());
		profile.hosted_scalar_object_container_manifest_sha256 = Some("d".repeat(64));
		if crate::mcp::hia_contract::C703_CONTRACT_SELECTED {
			assert_eq!(
				render_effective_config(Ok(&config))
					.unwrap_err()
					.to_string(),
				UNAVAILABLE
			);
		} else {
			config.validate().unwrap();
			let summary = result(&config);
			let hia = &summary["hia_worker"];
			assert_eq!(hia["selected_profiles"]["hosted_scalar_object"], expected);
			assert_eq!(
				hia["selected_profiles"]["hosted_scalar_object_owner"],
				"hepta.hia.program.arm64-scalar-hia-lowering-object.v1"
			);
			assert_eq!(
				hia["selected_profiles"]["hosted_scalar_object_proof"],
				"hepta.hia.arm64-scalar-supplied-object-semantics.v1"
			);
			assert_eq!(hia["worker_probe_performed"], false);
			assert_eq!(hia["installed_identity_verified"], false);
		}
	}
}

#[test]
fn effective_config_hia_typed_selection_requires_complete_validated_profile() {
	let mut config = hia_config();
	let profile = config.hia_worker.as_mut().unwrap();
	profile.typed_scalar_workspace_profile = Some(TypedScalarWorkspaceProfile::ThreeOwnerElfV1);
	assert_eq!(
		render_effective_config(Ok(&config))
			.unwrap_err()
			.to_string(),
		UNAVAILABLE
	);
	let profile = config.hia_worker.as_mut().unwrap();
	profile.typed_scalar_workspace_graph_manifest = Some("/SECRET_HIA_ROOT/graph.json".into());
	profile.typed_scalar_workspace_graph_manifest_sha256 = Some("c".repeat(64));
	profile.typed_scalar_workspace_object_manifest = Some("/SECRET_HIA_ROOT/object.json".into());
	profile.typed_scalar_workspace_object_manifest_sha256 = Some("d".repeat(64));
	profile.typed_scalar_workspace_linker_manifest = Some("/SECRET_HIA_ROOT/linker.json".into());
	profile.typed_scalar_workspace_linker_manifest_sha256 = Some("e".repeat(64));
	if crate::mcp::hia_contract::C703_CONTRACT_SELECTED {
		assert_eq!(
			render_effective_config(Ok(&config))
				.unwrap_err()
				.to_string(),
			UNAVAILABLE
		);
	} else {
		config.validate().unwrap();
		let summary = result(&config);
		assert_eq!(
			summary["hia_worker"]["selected_profiles"]["typed_scalar_workspace"],
			"hepta.hia.agent.typed-scalar-workspace-elf.v1"
		);
		assert_eq!(summary["hia_worker"]["installed_identity_verified"], false);
	}
}

#[test]
fn effective_config_hia_incomplete_private_selection_is_redacted() {
	let mut config = hia_config();
	config.hia_worker.as_mut().unwrap().native_helpers_manifest =
		Some("/SECRET_HIA_ROOT/INCOMPLETE_MANIFEST.json".into());
	let error = render_effective_config(Ok(&config)).unwrap_err();
	assert_eq!(error.to_string(), UNAVAILABLE);
	assert!(!format!("{error:?}").contains("SECRET_"));
}

#[test]
fn effective_config_hia_retention_checks_actual_projection_and_exact_identity() {
	use super::super::request_results::safe_effective_config_summary;
	let expected = result(&hia_config());
	assert!(safe_effective_config_summary(&expected, &expected));
	let legacy = result(&config());
	assert!(safe_effective_config_summary(&legacy, &legacy));
	for (pointer, value) in [
		("/hia_worker/host", json!("gpu")),
		("/hia_worker/registered_contract", json!("different")),
		("/hia_worker/worker_probe_performed", json!(true)),
		("/hia_worker/installed_identity_verified", json!(true)),
		("/hia_worker/selected_profiles/worker_release", json!(true)),
		("/hia_worker", Value::Null),
	] {
		let mut changed = expected.clone();
		*changed.pointer_mut(pointer).unwrap() = value;
		assert!(!safe_effective_config_summary(&changed, &expected));
	}
	assert!(!safe_effective_config_summary(&legacy, &expected));
	assert!(!safe_effective_config_summary(&expected, &legacy));
	// Independent allowlists still fail closed if a future projection adds a
	// private field; matching the cached projection alone does not admit it.
	for pointer in ["", "/hia_worker", "/hia_worker/selected_profiles"] {
		let mut changed = expected.clone();
		changed
			.pointer_mut(pointer)
			.unwrap()
			.as_object_mut()
			.unwrap()
			.insert("private_path".into(), json!("/SECRET_HIA_ROOT/hidden"));
		assert!(!safe_effective_config_summary(&changed, &changed));
	}
}

#[test]
fn effective_config_parameters_accept_only_empty_object() {
	assert!(serde_json::from_value::<EffectiveConfigParams>(json!({})).is_ok());
	for name in [
		"host",
		"path",
		"policy",
		"env",
		"include_secrets",
		"fingerprint",
		"write",
	] {
		let mut params = json!({});
		params[name] = json!("SECRET_INPUT");
		assert!(serde_json::from_value::<EffectiveConfigParams>(params).is_err());
	}
	let schema = serde_json::to_value(schemars::schema_for!(EffectiveConfigParams)).unwrap();
	assert_eq!(schema["additionalProperties"], false);
	if let Some(properties) = schema.get("properties") {
		assert!(properties.as_object().unwrap().is_empty());
	}
}

#[test]
fn effective_config_preserves_flags_counts_and_alias_order() {
	let config = config();
	config.validate().unwrap();
	let summary = result(&config);
	assert_eq!(summary["schema"], "hepta-effective-config-v1");
	assert_eq!(
		summary["limits"]["concurrent_execution"],
		"unbounded_by_runtime"
	);
	assert_eq!(summary["controller"]["workspace_root_count"], 1);
	assert_eq!(summary["hosts"][0]["alias"], "gpu");
	assert_eq!(summary["hosts"][1]["alias"], "primary");
	let gpu = &summary["hosts"][0];
	assert_eq!(gpu["platform"], "linux");
	assert_eq!(gpu["execution_mode"], "operator");
	assert_eq!(gpu["permissions"]["allow_execute"], true);
	assert_eq!(gpu["permissions"]["allow_write"], false);
	assert_eq!(gpu["file_api"]["write_root_count"], 1);
	assert_eq!(
		gpu["file_api"]["write_paths_authorized_and_configured"],
		false
	);
	assert_eq!(gpu["checkpoint_pin_configured"], true);
	let primary = &summary["hosts"][1];
	assert_eq!(primary["file_api"]["read_root_count"], 2);
	assert_eq!(
		primary["file_api"]["write_paths_authorized_and_configured"],
		true
	);
	assert_eq!(primary["named_privileged_action_count"], 1);
	assert_eq!(summary["policy_mutation_supported"], false);
	assert_eq!(summary["target_probe_performed"], false);
	assert!(summary["limits"].get("maximum_tool_result_bytes").is_none());
	assert_eq!(
		summary["limits"]["maximum_summary_host_entries"],
		MAX_HOST_ENTRIES
	);
	assert_eq!(
		summary["limits"]["maximum_summary_response_bytes"],
		MAX_SUMMARY_BYTES
	);
}

#[test]
fn effective_config_never_serializes_secret_fields_or_policy_digests() {
	let config = config();
	let encoded = render_effective_config(Ok(&config)).unwrap();
	assert!(!encoded.contains("SECRET_"));
	assert!(!encoded.contains("0000000000000000000000000000000000000000000000000000000000000000"));
	for forbidden in [
		"ssh_target",
		"remote_state_dir",
		"state_dir",
		"controller_workspace_roots",
		"allowed_cwd_prefixes",
		"protected_path_prefixes",
		"protected_argument_substrings",
		"denied_executables",
		"allowed_dangerous_executables",
		"fixed_args",
		"extra_arg_patterns",
		"checkpoint_binary",
		"sha256",
		"fingerprint",
	] {
		assert!(
			!encoded.contains(forbidden),
			"unexpected serialized field {forbidden}"
		);
	}
	let summary: Value = serde_json::from_str(&encoded).unwrap();
	let keys: std::collections::BTreeSet<_> = summary
		.as_object()
		.unwrap()
		.keys()
		.map(String::as_str)
		.collect();
	assert_eq!(
		keys,
		[
			"schema",
			"scope",
			"semantics",
			"redaction",
			"policy_mutation_supported",
			"target_probe_performed",
			"controller",
			"hosts",
			"limits"
		]
		.into_iter()
		.collect()
	);
}

#[test]
fn effective_config_has_no_hidden_policy_or_secret_hash_oracle() {
	let original = config();
	let before = render_effective_config(Ok(&original)).unwrap();
	let mut changed = original.clone();
	changed.state_dir = "/DIFFERENT_SECRET_STATE".into();
	changed.controller_workspace_roots[0] = "/DIFFERENT_SECRET_ROOT".into();
	for host in changed.hosts.values_mut() {
		host.ssh_target = "DIFFERENT_USER@DIFFERENT_TARGET".into();
		host.remote_state_dir = "/DIFFERENT_REMOTE_STATE".into();
		for root in host
			.allowed_read_path_prefixes
			.iter_mut()
			.chain(host.allowed_write_path_prefixes.iter_mut())
			.chain(host.allowed_cwd_prefixes.iter_mut())
			.chain(host.protected_path_prefixes.iter_mut())
		{
			*root = "/DIFFERENT_PRIVATE_ROOT".into();
		}
		if host.checkpoint_binary.is_some() {
			host.checkpoint_binary = Some("/DIFFERENT_CHECKPOINT".into());
			host.checkpoint_binary_sha256 = Some("1".repeat(64));
		}
		for action in host.privileged_actions.values_mut() {
			action.executable = "/DIFFERENT_EXECUTABLE".into();
			action.fixed_args = vec!["DIFFERENT_SECRET_ARGUMENT".into()];
			action.extra_arg_patterns = vec!["DIFFERENT_REGEX".into()];
		}
	}
	changed.validate().unwrap();
	assert_eq!(before, render_effective_config(Ok(&changed)).unwrap());
}

#[test]
fn effective_config_hides_retrieval_and_validation_failure_details() {
	let error = render_effective_config(Err(anyhow!(
		"cannot open /SECRET_CONFIG_PATH; SECRET_TOKEN; SECRET_USER@SECRET_TARGET"
	)))
	.unwrap_err();
	assert_eq!(error.to_string(), UNAVAILABLE);
	assert!(!format!("{error:?}").contains("SECRET_"));
	let mut invalid = config();
	invalid.controller_workspace_roots = vec!["SECRET_INVALID_RELATIVE_ROOT".into()];
	let error = render_effective_config(Ok(&invalid)).unwrap_err();
	assert_eq!(error.to_string(), UNAVAILABLE);
	assert!(!format!("{error:?}").contains("SECRET_"));
}

#[test]
fn effective_config_empty_roots_never_claim_file_access_or_policy_grants() {
	let mut config = config();
	config.controller_workspace_roots.clear();
	for host in config.hosts.values_mut() {
		host.allowed_read_path_prefixes.clear();
		host.allowed_write_path_prefixes.clear();
	}
	let summary = result(&config);
	assert_eq!(
		summary["controller"]["file_workspace_roots_configured"],
		false
	);
	for host in summary["hosts"].as_array().unwrap() {
		assert_eq!(host["file_api"]["read_paths_configured"], false);
		assert_eq!(
			host["file_api"]["write_paths_authorized_and_configured"],
			false
		);
	}
}

#[test]
fn effective_config_bounds_host_count_and_serialized_response() {
	let mut config = config();
	let template = config.hosts["primary"].clone();
	config.hosts.clear();
	for i in 0..MAX_HOST_ENTRIES {
		config
			.hosts
			.insert(format!("host-{i:03}-{}", "a".repeat(119)), template.clone());
	}
	let encoded = render_effective_config(Ok(&config)).unwrap();
	let summary: Value = serde_json::from_str(&encoded).unwrap();
	assert!(summary["limits"].get("maximum_tool_result_bytes").is_none());
	let wire = rmcp::model::CallToolResult::success(vec![rmcp::model::ContentBlock::text(encoded)]);
	assert!(serde_json::to_vec(&wire).unwrap().len() <= MAX_SUMMARY_BYTES);
	config.hosts.insert("one-more-host".into(), template);
	let error = render_effective_config(Ok(&config))
		.unwrap_err()
		.to_string();
	assert_eq!(
		error,
		"effective configuration exceeds the bounded host summary limit"
	);
}

#[test]
fn effective_config_bounds_the_actual_mcp_wire_envelope() {
	let mut config = config();
	let host = config.hosts.values().next().unwrap().clone();
	config.hosts.clear();
	for index in 0..MAX_HOST_ENTRIES {
		config
			.hosts
			.insert(format!("host_{index:03}_{}", "a".repeat(40)), host.clone());
	}
	let text = render_effective_config(Ok(&config)).unwrap();
	let wire =
		rmcp::model::CallToolResult::success(vec![rmcp::model::ContentBlock::text(text.clone())]);
	let bytes = serde_json::to_vec(&wire).unwrap().len();
	assert!(bytes > text.len());
	assert!(bytes <= MAX_SUMMARY_BYTES);
}

#[test]
fn effective_config_cache_reuses_exact_summary_and_returns_independent_strings() {
	let config = config();
	let expected = render_effective_config(Ok(&config)).unwrap();
	let cache = OnceLock::new();
	let mut first =
		cached_effective_config(&cache, || render_effective_config(Ok(&config))).unwrap();
	assert_eq!(first, expected);
	first.clear();
	let next = cached_effective_config(&cache, || panic!("warm summary was recomputed")).unwrap();
	assert_eq!(next, expected);
	assert_eq!(cache.get(), Some(&expected));
}

#[test]
fn effective_config_cache_does_not_retain_failed_validation_or_rendering() {
	let cache = OnceLock::new();
	let mut invalid = config();
	invalid.controller_workspace_roots = vec!["SECRET_RELATIVE_ROOT".into()];
	assert_eq!(
		cached_effective_config(&cache, || render_effective_config(Ok(&invalid)))
			.unwrap_err()
			.to_string(),
		UNAVAILABLE
	);
	assert!(cache.get().is_none());
	let mut oversized = config();
	let template = oversized.hosts["primary"].clone();
	for index in 0..MAX_HOST_ENTRIES {
		oversized
			.hosts
			.insert(format!("extra-{index}"), template.clone());
	}
	assert!(cached_effective_config(&cache, || render_effective_config(Ok(&oversized))).is_err());
	assert!(cache.get().is_none());
	let valid = config();
	assert_eq!(
		cached_effective_config(&cache, || render_effective_config(Ok(&valid))).unwrap(),
		render_effective_config(Ok(&valid)).unwrap()
	);
}

#[test]
fn effective_config_concurrent_first_readers_receive_identical_redacted_output() {
	let config = config();
	let expected = render_effective_config(Ok(&config)).unwrap();
	let cache = OnceLock::new();
	let barrier = std::sync::Barrier::new(8);
	std::thread::scope(|scope| {
		let readers: Vec<_> = (0..8)
			.map(|_| {
				scope.spawn(|| {
					barrier.wait();
					cached_effective_config(&cache, || render_effective_config(Ok(&config)))
						.unwrap()
				})
			})
			.collect();
		for reader in readers {
			assert_eq!(reader.join().unwrap(), expected);
		}
	});
	assert!(!cache.get().unwrap().contains("SECRET_"));
}

fn benchmark_config(host_count: usize, large: bool) -> RuntimeConfig {
	let mut config = config();
	let mut template = config.hosts["primary"].clone();
	if large {
		for index in 0..64 {
			template.allowed_read_path_prefixes.push(format!(
				"/SECRET_READ_ROOT_{index}/{}",
				"private-policy-component/".repeat(8)
			));
		}
		let mut action = template.privileged_actions.values().next().unwrap().clone();
		action.extra_arg_patterns = (0..4)
			.map(|index| format!("SECRET_PRIVATE_{index}_[a-zA-Z0-9_.-]{{1,64}}"))
			.collect();
		for index in 0..4 {
			template
				.privileged_actions
				.insert(format!("private-{index}"), action.clone());
		}
	}
	config.hosts.clear();
	for index in 0..host_count {
		config
			.hosts
			.insert(format!("host-{index:03}"), template.clone());
	}
	config
}

#[test]
#[ignore = "manual immutable-summary CPU microbenchmark; not native HTTP or process-start TPS"]
fn effective_config_cache_microbenchmark_six_and_256_hosts() {
	use std::hint::black_box;
	use std::time::Instant;
	let measure = |iterations: usize, compute: &dyn Fn() -> String| {
		let started = Instant::now();
		for _ in 0..iterations {
			black_box(compute());
		}
		started.elapsed().as_secs_f64() * 1_000_000.0 / iterations as f64
	};
	for (host_count, large) in [(6, false), (6, true), (256, false), (256, true)] {
		let config = benchmark_config(host_count, large);
		let expected = render_effective_config(Ok(&config)).unwrap();
		let cache = OnceLock::new();
		let cold_started = Instant::now();
		assert_eq!(
			cached_effective_config(&cache, || render_effective_config(Ok(&config))).unwrap(),
			expected
		);
		let cold_initialization_us = cold_started.elapsed().as_secs_f64() * 1_000_000.0;
		let old_iterations = if host_count == 256 { 2 } else { 32 };
		let warm_iterations = 4096;
		let old = || render_effective_config(Ok(black_box(&config))).unwrap();
		let warm = || {
			cached_effective_config(black_box(&cache), || render_effective_config(Ok(&config)))
				.unwrap()
		};
		let (mut old_round_us, mut warm_round_us) = (Vec::new(), Vec::new());
		for round in 0..6 {
			if round % 2 == 0 {
				old_round_us.push(measure(old_iterations, &old));
				warm_round_us.push(measure(warm_iterations, &warm));
			} else {
				warm_round_us.push(measure(warm_iterations, &warm));
				old_round_us.push(measure(old_iterations, &old));
			}
		}
		let mut old_sorted = old_round_us.clone();
		let mut warm_sorted = warm_round_us.clone();
		old_sorted.sort_by(f64::total_cmp);
		warm_sorted.sort_by(f64::total_cmp);
		let old_median_us = (old_sorted[2] + old_sorted[3]) / 2.0;
		let warm_median_us = (warm_sorted[2] + warm_sorted[3]) / 2.0;
		println!(
			"{}",
			json!({
				"schema":"hepta-effective-config-cache-microbenchmark/v1",
				"hosts":host_count,"large_configuration":large,
				"serialized_config_bytes":serde_json::to_vec(&config).unwrap().len(),
				"summary_bytes":expected.len(),"cold_initialization_us":cold_initialization_us,
				"old_iterations_per_round":old_iterations,"warm_iterations_per_round":warm_iterations,
				"rounds":6,"old_uncached_median_us":old_median_us,"warm_cache_median_us":warm_median_us,
				"speedup":old_median_us/warm_median_us,"old_uncached_round_us":old_round_us,
				"warm_cache_round_us":warm_round_us,"alternating_order":true,
				"first_round_order":"old_then_warm","measurement":"CPU_only",
				"allocations_measured":false,"native_tps_measured":false
			})
		);
	}
}

#[test]
fn effective_config_hia_complete_source_selection_keeps_private_inputs_redacted() {
	use crate::mcp::hia_provider::CompletePipelineSourceProfile;
	let mut config = hia_config();
	let profile = config.hia_worker.as_mut().unwrap();
	profile.complete_pipeline_source_profile = Some(CompletePipelineSourceProfile::SourceObjectV1);
	profile.complete_pipeline_source_root = Some(profile.working_directory.clone());
	profile.complete_pipeline_source_manifest = Some("/SECRET_HIA_ROOT/pipeline/build.json".into());
	profile.complete_pipeline_source_manifest_sha256 = Some("c".repeat(64));
	profile.complete_pipeline_source_cold_report = Some("/SECRET_HIA_ROOT/cold.json".into());
	profile.complete_pipeline_source_cold_report_sha256 = Some("d".repeat(64));
	if crate::mcp::hia_contract::C703_CONTRACT_SELECTED {
		assert_eq!(
			render_effective_config(Ok(&config))
				.unwrap_err()
				.to_string(),
			UNAVAILABLE
		);
		return;
	}
	config.validate().unwrap();
	let encoded = render_effective_config(Ok(&config)).unwrap();
	let summary: Value = serde_json::from_str(&encoded).unwrap();
	assert_eq!(
		summary["hia_worker"]["selected_profiles"]["complete_pipeline_source"],
		"hepta.hia.agent.complete-pipeline-source-object.v1"
	);
	assert_eq!(summary["hia_worker"]["installed_identity_verified"], false);
	assert_eq!(summary["hia_worker"]["worker_probe_performed"], false);
	assert!(!encoded.contains("SECRET_"));
	assert!(!encoded.contains(&"c".repeat(64)));
	assert!(!encoded.contains(&"d".repeat(64)));
	assert!(!encoded.contains("source_manifest"));
	assert!(!encoded.contains("cold_report"));
	assert!(super::super::request_results::safe_effective_config_summary(&summary, &summary));
}

#[test]
fn effective_config_scalar_call_execution_reports_selection_without_installation_claims() {
	use super::super::request_results::safe_effective_config_summary;
	let mut config = hia_config();
	let host = config.hosts.get_mut("primary").unwrap();
	// This is an explicit operator fixture; it claims no isolated command policy.
	host.execution_mode = ExecutionMode::Operator;
	host.allow_job_network = true;
	host.allowed_cwd_prefixes.clear();
	host.protected_path_prefixes.clear();
	host.protected_argument_substrings.clear();
	host.denied_executables.clear();
	host.allowed_dangerous_executables.clear();
	config
		.hia_worker
		.as_mut()
		.unwrap()
		.scalar_call_execution_profile = Some(ScalarCallExecutionProfile::LoadedExecutionV1);
	if crate::mcp::hia_contract::C703_CONTRACT_SELECTED {
		assert_eq!(
			render_effective_config(Ok(&config))
				.unwrap_err()
				.to_string(),
			UNAVAILABLE
		);
		return;
	}
	config.validate().unwrap();
	let encoded = render_effective_config(Ok(&config)).unwrap();
	let summary: Value = serde_json::from_str(&encoded).unwrap();
	assert_eq!(
		summary["hia_worker"]["selected_profiles"]["scalar_call_execution"],
		"scalar-call-loaded-execution-v1"
	);
	assert_eq!(summary["hia_worker"]["worker_probe_performed"], false);
	assert_eq!(summary["hia_worker"]["installed_identity_verified"], false);
	assert_eq!(summary["target_probe_performed"], false);
	assert!(safe_effective_config_summary(&summary, &summary));
	let configuration_encoded = configuration_without_compiled_hia_contract(&summary);
	for forbidden in [
		"SECRET_",
		"sha256",
		"fingerprint",
		"python_executable",
		"state_root",
		"artifact_roots",
	] {
		assert!(!configuration_encoded.contains(forbidden), "{forbidden}");
	}
	let profile = config.hia_worker.as_ref().unwrap();
	for private_digest in [&profile.worker_sha256, &profile.backend_sha256] {
		assert!(!encoded.contains(private_digest.as_str()));
	}
	let mut changed = summary.clone();
	changed["hia_worker"]["selected_profiles"]["scalar_call_execution"] = Value::Null;
	assert!(!safe_effective_config_summary(&changed, &summary));
	config
		.hia_worker
		.as_mut()
		.unwrap()
		.scalar_call_execution_profile = None;
	let ordinary = result(&config);
	assert!(ordinary["hia_worker"]["selected_profiles"]["scalar_call_execution"].is_null());
	assert!(safe_effective_config_summary(&ordinary, &ordinary));
	assert!(!safe_effective_config_summary(&summary, &ordinary));
}
