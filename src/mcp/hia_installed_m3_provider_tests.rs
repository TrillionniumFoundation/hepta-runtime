// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Offline administrator controls for the separate installed M3 object profile.

use super::*;

const INSTALLED_M3: &str = "installed-module-m3-native-core-object-v1";

fn installed_config() -> RuntimeConfig {
	let mut config = selfhost_config();
	let host = config.hosts.get_mut("worker").unwrap();
	host.execution_mode = crate::mcp::runtime::config::ExecutionMode::Operator;
	host.allow_job_network = true;
	host.allowed_cwd_prefixes.clear();
	let profile = config.hia_worker.as_mut().unwrap();
	profile.selfhost_module_profile = Some(SelfhostModuleProfile::InstalledM3NativeCoreObjectV1);
	profile.selfhost_compiler_manifest =
		Some("/srv/hia-install/m3/installed-m3-manifest.json".into());
	profile.selfhost_module_native_helpers_sha256 = Some("e".repeat(64));
	config
}

#[cfg(not(hia_c703_native_contract))]
fn installed_report(prepared: &PreparedRequest) -> Value {
	let mut report = rejected_report(prepared);
	report["native_helpers_sha256"] = json!("e".repeat(64));
	report
}

#[test]
fn installed_profile_has_a_separate_exact_name_and_no_implicit_legacy_selection() {
	let profile = SelfhostModuleProfile::InstalledM3NativeCoreObjectV1;
	assert_eq!(profile.as_str(), INSTALLED_M3);
	assert_eq!(serde_json::to_value(profile).unwrap(), json!(INSTALLED_M3));
	assert_eq!(
		serde_json::from_value::<SelfhostModuleProfile>(json!(INSTALLED_M3)).unwrap(),
		profile
	);
	for invalid in [
		json!("installed-module-m3-native-core-object-v2"),
		json!("installed-primitive-v8-object-v1"),
		json!("module-built-classic-v9-generational-native-core-object-installed-v1"),
		json!(true),
		json!(null),
	] {
		assert!(serde_json::from_value::<SelfhostModuleProfile>(invalid).is_err());
	}
	let legacy = serde_json::to_value(selfhost_config().hia_worker.unwrap()).unwrap();
	assert!(legacy.get("selfhost_module_profile").is_none());
	assert!(legacy
		.get("selfhost_module_native_helpers_sha256")
		.is_none());
}

#[test]
fn installed_profile_remains_excluded_from_the_c703_build_contract() {
	let config = installed_config();
	if hia_contract::C703_CONTRACT_SELECTED {
		assert!(config.validate().is_err());
	} else {
		config.validate().unwrap();
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn installed_profile_needs_original_operator_and_immutable_manifest_admission() {
	installed_config().validate().unwrap();
	for field in [
		"missing_manifest",
		"missing_manifest_pin",
		"malformed_manifest_pin",
		"relative_manifest",
		"outside_read_policy",
		"manifest_in_state",
		"isolated",
		"network_disabled",
		"cwd_sandbox",
	] {
		let mut selected = installed_config();
		let profile = selected.hia_worker.as_mut().unwrap();
		match field {
			"missing_manifest" => profile.selfhost_compiler_manifest = None,
			"missing_manifest_pin" => profile.selfhost_compiler_sha256 = None,
			"malformed_manifest_pin" => profile.selfhost_compiler_sha256 = Some("F".repeat(64)),
			"relative_manifest" => {
				profile.selfhost_compiler_manifest = Some("m3/manifest.json".into())
			}
			"outside_read_policy" => {
				profile.selfhost_compiler_manifest = Some("/foreign/manifest.json".into())
			}
			"manifest_in_state" => {
				profile.selfhost_compiler_manifest = Some("/srv/hia-state/manifest.json".into())
			}
			"isolated" => {
				selected.hosts.get_mut("worker").unwrap().execution_mode =
					crate::mcp::runtime::config::ExecutionMode::Isolated
			}
			"network_disabled" => {
				selected.hosts.get_mut("worker").unwrap().allow_job_network = false
			}
			"cwd_sandbox" => selected
				.hosts
				.get_mut("worker")
				.unwrap()
				.allowed_cwd_prefixes
				.push("/srv/hepta".into()),
			_ => unreachable!(),
		}
		assert!(selected.validate().is_err(), "{field}");
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn installed_internal_bundle_requires_its_own_well_formed_pin() {
	for pin in [
		None,
		Some("".to_owned()),
		Some("e".repeat(63)),
		Some("E".repeat(64)),
		Some("g".repeat(64)),
	] {
		let mut config = installed_config();
		config
			.hia_worker
			.as_mut()
			.unwrap()
			.selfhost_module_native_helpers_sha256 = pin;
		assert!(config.validate().is_err());
	}
	let config = installed_config();
	assert_eq!(
		selected_native_helpers_sha256(config.hia_worker.as_ref().unwrap()).unwrap(),
		Some("e".repeat(64).as_str())
	);
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn installed_internal_bundle_never_admits_partial_or_complete_external_helpers() {
	for (path, pin) in [
		(Some("/srv/helpers.json".into()), None),
		(None, Some("e".repeat(64))),
		(Some("/srv/helpers.json".into()), Some("e".repeat(64))),
		(Some("".into()), Some("".into())),
	] {
		let mut config = installed_config();
		let profile = config.hia_worker.as_mut().unwrap();
		profile.native_helpers_manifest = path;
		profile.native_helpers_sha256 = pin;
		assert!(selected_native_helpers_sha256(profile).is_err());
		assert!(config.validate().is_err());
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn installed_object_profile_never_combines_with_another_effect_or_producer() {
	let alternatives = [
		("worker_release_manifest", json!("/srv/release.json")),
		("worker_release_sha256", json!("c".repeat(64))),
		("worker_release_ledger_config", json!("/srv/ledger.json")),
		("worker_release_ledger_sha256", json!("c".repeat(64))),
		(
			"selfhost_delivery_profile",
			json!(SELFHOST_SCALAR_SHARED_DELIVERY),
		),
		(
			"selfhost_execution_profile",
			json!(SELFHOST_SCALAR_SHARED_EXECUTION),
		),
		(
			"scalar_call_execution_profile",
			json!(ScalarCallExecutionProfile::LoadedExecutionV1),
		),
		(
			"typed_scalar_workspace_profile",
			json!(TypedScalarWorkspaceProfile::ThreeOwnerElfV1),
		),
		(
			"typed_scalar_workspace_graph_manifest",
			json!("/srv/graph.json"),
		),
		(
			"complete_pipeline_source_profile",
			json!(CompletePipelineSourceProfile::SourceObjectV1),
		),
		("complete_pipeline_source_root", json!("/srv/source")),
		(
			"hosted_scalar_object_profile",
			json!(HostedScalarObjectProfile::MacosArm64ScalarV1),
		),
		(
			"hosted_scalar_object_proof_profile",
			json!(HostedScalarObjectProofProfile::SuppliedObjectSemanticsV1),
		),
		(
			"hosted_scalar_object_lowering_manifest",
			json!("/srv/lowering.json"),
		),
	];
	for (name, value) in alternatives {
		let mut wire = serde_json::to_value(installed_config()).unwrap();
		wire["hia_worker"][name] = value;
		let config: RuntimeConfig = serde_json::from_value(wire).unwrap();
		assert!(config.validate().is_err(), "{name}");
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn installed_selection_uses_original_worker_arguments_without_external_scope() {
	let selected = prepare_request(
		&installed_config(),
		"hia_artifact",
		artifact_request("installed exact request"),
		Path::new("/controller"),
	)
	.unwrap();
	assert_eq!(
		selected.profile.selfhost_module_profile,
		Some(SelfhostModuleProfile::InstalledM3NativeCoreObjectV1)
	);
	for expected in [
		["--selfhost-module-profile", INSTALLED_M3],
		[
			"--selfhost-compiler-manifest",
			"/srv/hia-install/m3/installed-m3-manifest.json",
		],
	] {
		assert!(selected.params.args.windows(2).any(|pair| pair == expected));
	}
	assert!(!selected
		.params
		.args
		.iter()
		.any(|arg| arg.contains("native-helpers")));
	assert!(!selected
		.params
		.env
		.keys()
		.any(|name| name.starts_with("HEPTA_HIA_")));
	let repeat = prepare_request(
		&installed_config(),
		"hia_artifact",
		artifact_request("installed exact request"),
		Path::new("/controller"),
	)
	.unwrap();
	assert_eq!(selected.params.stdin, repeat.params.stdin);
	assert_eq!(
		selected.params.idempotency_key,
		repeat.params.idempotency_key
	);
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn installed_manifest_and_bundle_changes_bind_the_full_original_process_request() {
	let config = installed_config();
	let original = prepare_request(
		&config,
		"hia_artifact",
		artifact_request("bound installed request"),
		Path::new("/controller"),
	)
	.unwrap();
	for field in [
		"selfhost_compiler_sha256",
		"selfhost_module_native_helpers_sha256",
	] {
		let mut wire = serde_json::to_value(&config).unwrap();
		wire["hia_worker"][field] = json!("9".repeat(64));
		let changed: RuntimeConfig = serde_json::from_value(wire).unwrap();
		let changed = prepare_request(
			&changed,
			"hia_artifact",
			artifact_request("bound installed request"),
			Path::new("/controller"),
		)
		.unwrap();
		assert_eq!(
			original.params.idempotency_key,
			changed.params.idempotency_key
		);
		assert_ne!(
			original.worker.profile_sha256,
			changed.worker.profile_sha256
		);
		assert_ne!(
			original.worker.request_sha256,
			changed.worker.request_sha256
		);
		assert_ne!(
			crate::mcp::runtime::jobs::request_digest(&original.params).unwrap(),
			crate::mcp::runtime::jobs::request_digest(&changed.params).unwrap()
		);
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn public_callers_cannot_select_installed_profile_manifest_or_bundle() {
	for field in [
		"selfhost_module_profile",
		"selfhost_compiler_manifest",
		"selfhost_compiler_sha256",
		"selfhost_module_native_helpers_sha256",
		"native_helpers_manifest",
	] {
		let mut arguments = artifact_request("input");
		arguments[field] = json!(INSTALLED_M3);
		assert!(prepare_request(
			&installed_config(),
			"hia_artifact",
			arguments,
			Path::new("/controller")
		)
		.is_err());
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn installed_worker_envelope_binds_its_exact_internal_bundle_identity() {
	let selected = prepare_request(
		&installed_config(),
		"hia_describe",
		json!({"section":"manifest"}),
		Path::new("/controller"),
	)
	.unwrap();
	let report = installed_report(&selected);
	validate_report(&selected, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
	for value in [json!("9".repeat(64)), json!(null), json!(true)] {
		let mut changed = report.clone();
		changed["native_helpers_sha256"] = value;
		assert!(validate_report(&selected, &serde_json::to_vec(&changed).unwrap(), 0).is_err());
	}
	let mut missing = report;
	missing
		.as_object_mut()
		.unwrap()
		.remove("native_helpers_sha256");
	assert!(validate_report(&selected, &serde_json::to_vec(&missing).unwrap(), 0).is_err());
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn installed_core_proof_keeps_all_three_independent_helper_bindings() {
	let (original, original_report) = scoped_verification_report();
	let selected = prepare_request(
		&installed_config(),
		"hia_verify",
		original.worker.arguments,
		Path::new("/controller"),
	)
	.unwrap();
	let mut report = installed_report(&selected);
	report["response"] = original_report["response"].clone();
	let checker = &mut report["response"]["result"]["checks"][0]["checker"];
	checker["installation"] = json!({
		"worker_sha256":selected.profile.worker_sha256,
		"backend_sha256":selected.profile.backend_sha256,
		"catalog_sha256":selected.profile.catalog_sha256,
		"native_helpers_sha256":"e".repeat(64)
	});
	checker["native_selection_sha256"] = json!(sha256(
		&canonical(&json!({
			"schema":"hepta.hia.agent.proof-native-selection.v1",
			"native_helpers_sha256":"e".repeat(64)
		}))
		.unwrap()
	));
	validate_report(&selected, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
	for path in [
		"/native_helpers_sha256",
		"/response/result/checks/0/checker/installation/native_helpers_sha256",
		"/response/result/checks/0/checker/native_selection_sha256",
	] {
		let mut changed = report.clone();
		*changed.pointer_mut(path).unwrap() = json!("9".repeat(64));
		assert!(validate_report(&selected, &serde_json::to_vec(&changed).unwrap(), 0).is_err());
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn installed_object_emission_cannot_claim_linking_execution_or_external_codegen() {
	let canonical =
		json!({"kind":"canonical","lowering_profile":{"id":"lowering","sha256":"e".repeat(64)}});
	let (selected, mut report) = emission_report(&installed_config(), "object", canonical);
	report["native_helpers_sha256"] = json!("e".repeat(64));
	validate_report(&selected, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
	for field in [
		"linker_used",
		"native_execution_observed",
		"adopted",
		"llvm_codegen_used",
		"external_assembler_used",
	] {
		let mut changed = report.clone();
		changed["response"]["result"][field] = json!(true);
		assert!(validate_report(&selected, &serde_json::to_vec(&changed).unwrap(), 0).is_err());
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn installed_effect_refusals_remain_observable_without_authorizing_completed_effects() {
	let config = installed_config();
	let profile = config.hia_worker.as_ref().unwrap();
	for tool in [
		"hia_evaluate",
		"hia_adopt",
		"hia_rollback",
		"hia_slot_status",
	] {
		let completed = json!({"status":"completed","result":{}});
		let error = validate_result_bindings(tool, &json!({}), &completed, profile).unwrap_err();
		assert!(
			error.to_string().contains("module object delivery"),
			"{tool}"
		);
		let rejected = json!({
			"status":"rejected",
			"error":{"code":"E_HIA_MODULE_V9_PROFILE"}
		});
		validate_result_bindings(tool, &json!({}), &rejected, profile).unwrap();
	}
}
