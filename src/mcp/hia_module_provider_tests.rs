// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Regression controls for the real v9 MCP administrator-selection boundary.

use super::*;

const MODULE_PROFILES: [SelfhostModuleProfile; 5] = [
	SelfhostModuleProfile::ClassicV9ObjectDevelopmentV1,
	SelfhostModuleProfile::ClassicV9NativeCoreObjectDevelopmentV1,
	SelfhostModuleProfile::ClassicV9GenerationalObjectDevelopmentV1,
	SelfhostModuleProfile::ClassicV9GenerationalNativeCoreObjectDevelopmentV1,
	SelfhostModuleProfile::ClassicV9GenerationalNativeJsonCoreObjectDevelopmentV1,
];

const CURRENT_MODULE_PROFILES: [SelfhostModuleProfile; 7] = [
	SelfhostModuleProfile::ClassicV9ObjectDevelopmentV1,
	SelfhostModuleProfile::ClassicV9NativeCoreObjectDevelopmentV1,
	SelfhostModuleProfile::ClassicV9GenerationalObjectDevelopmentV1,
	SelfhostModuleProfile::ClassicV9GenerationalNativeCoreObjectDevelopmentV1,
	SelfhostModuleProfile::ClassicV9GenerationalNativeJsonCoreObjectDevelopmentV1,
	SelfhostModuleProfile::CompleteObjectRegeneratedV9ObjectDevelopmentV1,
	SelfhostModuleProfile::CompleteObjectRegeneratedV9NativeJsonCoreObjectDevelopmentV1,
];

// A fixed historical set, deliberately independent of future current enum additions.
#[cfg(not(hia_c703_native_contract))]
const RETAINED_82F8_MODULE_PROFILES: [SelfhostModuleProfile; 7] = [
	SelfhostModuleProfile::ClassicV9ObjectDevelopmentV1,
	SelfhostModuleProfile::ClassicV9NativeCoreObjectDevelopmentV1,
	SelfhostModuleProfile::ClassicV9GenerationalObjectDevelopmentV1,
	SelfhostModuleProfile::ClassicV9GenerationalNativeCoreObjectDevelopmentV1,
	SelfhostModuleProfile::ClassicV9GenerationalNativeJsonCoreObjectDevelopmentV1,
	SelfhostModuleProfile::CompleteObjectRegeneratedV9ObjectDevelopmentV1,
	SelfhostModuleProfile::CompleteObjectRegeneratedV9NativeJsonCoreObjectDevelopmentV1,
];

fn internal_core_profile(selection: SelfhostModuleProfile) -> bool {
	match selection {
		SelfhostModuleProfile::ClassicV9ObjectDevelopmentV1
		| SelfhostModuleProfile::ClassicV9GenerationalObjectDevelopmentV1
		| SelfhostModuleProfile::CompleteObjectRegeneratedV9ObjectDevelopmentV1 => false,
		SelfhostModuleProfile::ClassicV9NativeCoreObjectDevelopmentV1
		| SelfhostModuleProfile::ClassicV9GenerationalNativeCoreObjectDevelopmentV1
		| SelfhostModuleProfile::ClassicV9GenerationalNativeJsonCoreObjectDevelopmentV1
		| SelfhostModuleProfile::CompleteObjectRegeneratedV9NativeJsonCoreObjectDevelopmentV1 => true,
	}
}

fn module_config(selection: SelfhostModuleProfile) -> RuntimeConfig {
	let mut config = selfhost_config();
	let host = config.hosts.get_mut("worker").unwrap();
	host.execution_mode = crate::mcp::runtime::config::ExecutionMode::Operator;
	host.allow_job_network = true;
	host.allowed_cwd_prefixes.clear();
	let profile = config.hia_worker.as_mut().unwrap();
	profile.selfhost_module_profile = Some(selection);
	profile.selfhost_module_native_helpers_sha256 =
		internal_core_profile(selection).then(|| "e".repeat(64));
	if selection == SelfhostModuleProfile::ClassicV9GenerationalObjectDevelopmentV1 {
		profile.selfhost_compiler_manifest =
			Some("/srv/hia-install/installation-files/module-generation-manifest.json".into());
	}
	if selection == SelfhostModuleProfile::ClassicV9GenerationalNativeCoreObjectDevelopmentV1 {
		profile.selfhost_compiler_manifest =
			Some("/srv/hia-install/installation-files/module-generation-core-manifest.json".into());
	}
	if selection == SelfhostModuleProfile::ClassicV9GenerationalNativeJsonCoreObjectDevelopmentV1 {
		profile.selfhost_compiler_manifest = Some(
			"/srv/hia-install/installation-files/module-generation-json-core-manifest.json".into(),
		);
	}
	if selection == SelfhostModuleProfile::CompleteObjectRegeneratedV9ObjectDevelopmentV1 {
		profile.selfhost_compiler_manifest =
			Some("/srv/hia-install/installation-files/object-compiler-manifest.json".into());
	}
	if selection
		== SelfhostModuleProfile::CompleteObjectRegeneratedV9NativeJsonCoreObjectDevelopmentV1
	{
		profile.selfhost_compiler_manifest =
			Some("/srv/hia-install/installation-files/object-json-core-manifest.json".into());
	}
	config
}

fn module_report(prepared: &PreparedRequest) -> Value {
	let mut report = rejected_report(prepared);
	if let Some(pin) = selected_native_helpers_sha256(&prepared.profile).unwrap() {
		report["native_helpers_sha256"] = json!(pin);
	}
	report
}

#[test]
fn absent_module_selection_preserves_existing_profile_and_argv() {
	for selected in [config(), native_config(), selfhost_config()] {
		let request = prepare_request(
			&selected,
			"hia_describe",
			json!({"section":"manifest"}),
			Path::new("/controller"),
		)
		.unwrap();
		let wire = serde_json::to_value(&request.profile).unwrap();
		assert!(wire.get("selfhost_module_profile").is_none());
		assert!(wire.get("selfhost_module_native_helpers_sha256").is_none());
		assert!(!request
			.params
			.args
			.iter()
			.any(|arg| arg.contains("selfhost-module")));
		assert_eq!(
			request.worker.profile_sha256,
			sha256(&canonical(&wire).unwrap())
		);
	}
}

#[test]
fn module_profile_deserialization_is_finite_and_keeps_unknown_fields_closed() {
	for invalid in [
		json!("module-built-classic-object-development-v1"),
		json!("module-built-classic-v10-object-development-v1"),
		json!("module-built-classic-v9-generational-native-core-object-development-v2"),
		json!("module-built-classic-v9-generational-native-json-core-object-development-v2"),
		json!("module-built-classic-v9-generational-object-development-v2"),
		json!("complete-object-regenerated-v9-object-development-v2"),
		json!("complete-object-regenerated-v9-native-json-core-object-development-v2"),
		json!(""),
		json!(true),
		json!(3),
		json!([]),
	] {
		let mut value = serde_json::to_value(config()).unwrap();
		value["hia_worker"]["selfhost_module_profile"] = invalid;
		assert!(serde_json::from_value::<RuntimeConfig>(value).is_err());
	}
	let mut value = serde_json::to_value(module_config(
		SelfhostModuleProfile::ClassicV9ObjectDevelopmentV1,
	))
	.unwrap();
	value["hia_worker"]["selfhost_module_unknown_authority"] = json!("caller");
	assert!(serde_json::from_value::<RuntimeConfig>(value).is_err());
}

#[test]
fn module_wire_profile_names_and_selected_helpers_round_trip_exactly() {
	let expected = [
		("module-built-classic-v9-object-development-v1", None),
		(
			"module-built-classic-v9-native-core-object-development-v1",
			Some("e".repeat(64)),
		),
		(
			"module-built-classic-v9-generational-object-development-v1",
			None,
		),
		(
			"module-built-classic-v9-generational-native-core-object-development-v1",
			Some("e".repeat(64)),
		),
		(
			"module-built-classic-v9-generational-native-json-core-object-development-v1",
			Some("e".repeat(64)),
		),
		("complete-object-regenerated-v9-object-development-v1", None),
		(
			"complete-object-regenerated-v9-native-json-core-object-development-v1",
			Some("e".repeat(64)),
		),
	];
	assert_eq!(CURRENT_MODULE_PROFILES.len(), expected.len());
	for (selection, (name, helper)) in CURRENT_MODULE_PROFILES.into_iter().zip(expected) {
		let configured = module_config(selection);
		let wire = serde_json::to_value(&configured).unwrap();
		assert_eq!(wire["hia_worker"]["selfhost_module_profile"], name);
		assert_eq!(selection.as_str(), name);
		let decoded: RuntimeConfig = serde_json::from_value(wire).unwrap();
		assert_eq!(decoded.hia_worker, configured.hia_worker);
		assert_eq!(
			selected_native_helpers_sha256(decoded.hia_worker.as_ref().unwrap()).unwrap(),
			helper.as_deref()
		);
	}
}

#[test]
fn c703_contract_never_admits_current_module_selections() {
	for selection in CURRENT_MODULE_PROFILES {
		let selected = module_config(selection);
		if hia_contract::C703_CONTRACT_SELECTED {
			assert!(selected.validate().is_err());
		} else {
			selected.validate().unwrap();
		}
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn module_profiles_require_both_exact_manifest_pins_and_permitted_immutable_paths() {
	for selection in CURRENT_MODULE_PROFILES {
		module_config(selection).validate().unwrap();
		for mutation in [
			"missing_path",
			"missing_digest",
			"invalid_digest",
			"uppercase_digest",
			"relative",
			"traversal",
			"outside_policy",
			"protected",
			"mutable_state",
			"isolated_host",
			"operator_without_network",
			"operator_with_cwd_sandbox",
		] {
			let mut selected = module_config(selection);
			let profile = selected.hia_worker.as_mut().unwrap();
			match mutation {
				"missing_path" => profile.selfhost_compiler_manifest = None,
				"missing_digest" => profile.selfhost_compiler_sha256 = None,
				"invalid_digest" => profile.selfhost_compiler_sha256 = Some("f".repeat(63)),
				"uppercase_digest" => profile.selfhost_compiler_sha256 = Some("F".repeat(64)),
				"relative" => profile.selfhost_compiler_manifest = Some("module.json".into()),
				"traversal" => {
					profile.selfhost_compiler_manifest = Some("/srv/../private/module.json".into())
				}
				"outside_policy" => {
					profile.selfhost_compiler_manifest = Some("/private/module.json".into())
				}
				"mutable_state" => {
					profile.selfhost_compiler_manifest = Some("/srv/hia-state/module.json".into())
				}
				"protected" => selected
					.hosts
					.get_mut("worker")
					.unwrap()
					.protected_path_prefixes
					.push("/srv/hia-install".into()),
				"isolated_host" => {
					selected.hosts.get_mut("worker").unwrap().execution_mode =
						super::super::super::runtime::config::ExecutionMode::Isolated
				}
				"operator_without_network" => {
					selected.hosts.get_mut("worker").unwrap().allow_job_network = false;
				}
				"operator_with_cwd_sandbox" => selected
					.hosts
					.get_mut("worker")
					.unwrap()
					.allowed_cwd_prefixes
					.push("/srv/hepta".into()),
				_ => unreachable!(),
			}
			assert!(selected.validate().is_err(), "{selection:?} {mutation}");
		}
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn module_selection_rejects_every_mixed_or_partial_alternative_authority() {
	let alternatives = [
		("native_helpers_manifest", json!("/srv/helpers.json")),
		("native_helpers_sha256", json!("e".repeat(64))),
		("worker_release_manifest", json!("/srv/release.json")),
		("worker_release_sha256", json!("e".repeat(64))),
		("worker_release_ledger_config", json!("/srv/ledger.json")),
		("worker_release_ledger_sha256", json!("e".repeat(64))),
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
		("complete_pipeline_source_root", json!("/srv/hepta")),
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
	for selection in CURRENT_MODULE_PROFILES {
		for (field, value) in &alternatives {
			let mut config = serde_json::to_value(module_config(selection)).unwrap();
			config["hia_worker"][*field] = value.clone();
			let config: RuntimeConfig = serde_json::from_value(config).unwrap();
			assert!(config.validate().is_err(), "{selection:?} {field}");
		}
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn internal_core_helper_pin_cannot_be_absent_or_select_another_scope() {
	for selection in CURRENT_MODULE_PROFILES {
		let mut config = module_config(selection);
		for value in [
			None,
			Some("e".repeat(63)),
			Some("E".repeat(64)),
			Some("".into()),
			Some("e".repeat(64)),
		] {
			config
				.hia_worker
				.as_mut()
				.unwrap()
				.selfhost_module_native_helpers_sha256 = value.clone();
			let valid = if internal_core_profile(selection) {
				value.as_deref() == Some("e".repeat(64).as_str())
			} else {
				value.is_none()
			};
			assert_eq!(config.validate().is_ok(), valid, "{selection:?} {value:?}");
		}
	}
	let mut orphan = selfhost_config();
	orphan
		.hia_worker
		.as_mut()
		.unwrap()
		.selfhost_module_native_helpers_sha256 = Some("e".repeat(64));
	assert!(orphan.validate().is_err());
	assert!(selected_native_helpers_sha256(orphan.hia_worker.as_ref().unwrap()).is_err());
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn module_admin_selection_reaches_fixed_worker_argv_and_durable_profile() {
	let original = prepare_request(
		&selfhost_config(),
		"hia_artifact",
		artifact_request("input"),
		Path::new("/controller"),
	)
	.unwrap();
	let mut profile_pins = BTreeSet::new();
	for selection in CURRENT_MODULE_PROFILES {
		let config = module_config(selection);
		let selected = prepare_request(
			&config,
			"hia_artifact",
			artifact_request("input"),
			Path::new("/controller"),
		)
		.unwrap();
		let profile = selected.profile.selfhost_module_profile.unwrap();
		assert!(selected
			.params
			.args
			.windows(2)
			.any(|pair| pair == ["--selfhost-module-profile", profile.as_str()]));
		assert!(selected.params.args.windows(2).any(|pair| pair
			== [
				"--selfhost-compiler-manifest",
				config
					.hia_worker
					.as_ref()
					.unwrap()
					.selfhost_compiler_manifest
					.as_deref()
					.unwrap()
			]));
		assert!(selected
			.params
			.args
			.windows(2)
			.any(|pair| pair[0] == "--selfhost-compiler-sha256" && pair[1] == "f".repeat(64)));
		assert!(!selected
			.params
			.args
			.iter()
			.any(|arg| arg.contains("native-helpers")));
		assert!(!selected
			.params
			.env
			.keys()
			.any(|key| key.starts_with("HEPTA_HIA_")));
		assert_eq!(
			original.params.idempotency_key,
			selected.params.idempotency_key
		);
		assert_ne!(
			original.worker.profile_sha256,
			selected.worker.profile_sha256
		);
		assert!(profile_pins.insert(selected.worker.profile_sha256.clone()));
		let repeat = prepare_request(
			&config,
			"hia_artifact",
			artifact_request("input"),
			Path::new("/controller"),
		)
		.unwrap();
		assert_eq!(repeat.params.stdin, selected.params.stdin);
		if internal_core_profile(selection) {
			let mut changed = config;
			changed
				.hia_worker
				.as_mut()
				.unwrap()
				.selfhost_module_native_helpers_sha256 = Some("9".repeat(64));
			let changed = prepare_request(
				&changed,
				"hia_artifact",
				artifact_request("input"),
				Path::new("/controller"),
			)
			.unwrap();
			assert_eq!(
				changed.params.idempotency_key,
				selected.params.idempotency_key
			);
			assert_ne!(
				changed.worker.profile_sha256,
				selected.worker.profile_sha256
			);
		}
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn public_tool_arguments_cannot_select_module_profile_or_internal_helper() {
	for selection in CURRENT_MODULE_PROFILES {
		for field in [
			"selfhost_module_profile",
			"selfhost_module_native_helpers_sha256",
			"selfhost_compiler_manifest",
			"selfhost_compiler_sha256",
		] {
			let mut arguments = artifact_request("input");
			arguments[field] = json!("caller-selection");
			assert!(
				prepare_request(
					&module_config(selection),
					"hia_artifact",
					arguments,
					Path::new("/controller")
				)
				.is_err(),
				"{field}"
			);
		}
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn module_worker_envelope_binds_the_exact_internal_helper_presence_and_hash() {
	for selection in CURRENT_MODULE_PROFILES {
		let selected = prepare_request(
			&module_config(selection),
			"hia_describe",
			json!({"section":"manifest"}),
			Path::new("/controller"),
		)
		.unwrap();
		let report = module_report(&selected);
		validate_report(&selected, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
		let mut changed = report.clone();
		changed["native_helpers_sha256"] = json!("9".repeat(64));
		assert!(validate_report(&selected, &serde_json::to_vec(&changed).unwrap(), 0).is_err());
		if internal_core_profile(selection) {
			changed = report;
			changed
				.as_object_mut()
				.unwrap()
				.remove("native_helpers_sha256");
			assert!(validate_report(&selected, &serde_json::to_vec(&changed).unwrap(), 0).is_err());
		}
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn private_json_owner_changes_cannot_reuse_a_core_only_identity() {
	for selection in [
		SelfhostModuleProfile::ClassicV9GenerationalNativeJsonCoreObjectDevelopmentV1,
		SelfhostModuleProfile::CompleteObjectRegeneratedV9NativeJsonCoreObjectDevelopmentV1,
	] {
		let config = module_config(selection);
		let original = prepare_request(
			&config,
			"hia_describe",
			json!({"section":"manifest"}),
			Path::new("/controller"),
		)
		.unwrap();
		for field in ["selfhost_compiler_sha256", "backend_sha256"] {
			let mut wire = serde_json::to_value(&config).unwrap();
			wire["hia_worker"][field] = json!("9".repeat(64));
			let changed_config: RuntimeConfig = serde_json::from_value(wire).unwrap();
			let changed = prepare_request(
				&changed_config,
				"hia_describe",
				json!({"section":"manifest"}),
				Path::new("/controller"),
			)
			.unwrap();
			assert_eq!(
				selected_native_helpers_sha256(&original.profile).unwrap(),
				selected_native_helpers_sha256(&changed.profile).unwrap()
			);
			assert_ne!(
				original.worker.profile_sha256,
				changed.worker.profile_sha256
			);
			assert_ne!(original.params.stdin, changed.params.stdin);
			assert!(validate_report(
				&changed,
				&serde_json::to_vec(&module_report(&original)).unwrap(),
				0
			)
			.is_err());
			validate_report(
				&changed,
				&serde_json::to_vec(&module_report(&changed)).unwrap(),
				0,
			)
			.unwrap();
		}
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn module_core_proof_binds_internal_helper_to_all_three_independent_locations() {
	let (original, original_report) = scoped_verification_report();
	for selection in CURRENT_MODULE_PROFILES {
		let selected = prepare_request(
			&module_config(selection),
			"hia_verify",
			original.worker.arguments.clone(),
			Path::new("/controller"),
		)
		.unwrap();
		let mut report = module_report(&selected);
		report["response"] = original_report["response"].clone();
		let helper = selected_native_helpers_sha256(&selected.profile).unwrap();
		let mut installation = json!({"worker_sha256":selected.profile.worker_sha256, "backend_sha256":selected.profile.backend_sha256, "catalog_sha256":selected.profile.catalog_sha256});
		if let Some(pin) = helper {
			installation["native_helpers_sha256"] = json!(pin);
		}
		let checker = &mut report["response"]["result"]["checks"][0]["checker"];
		checker["installation"] = installation;
		checker["native_selection_sha256"] = json!(sha256(
			&canonical(
				&json!({"schema":"hepta.hia.agent.proof-native-selection.v1", "native_helpers_sha256":helper})
			)
			.unwrap()
		));
		validate_report(&selected, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
		for path in [
			"/native_helpers_sha256",
			"/response/result/checks/0/checker/installation/native_helpers_sha256",
			"/response/result/checks/0/checker/native_selection_sha256",
		] {
			let mut changed = report.clone();
			if internal_core_profile(selection) {
				*changed.pointer_mut(path).unwrap() = json!("9".repeat(64));
			} else if path == "/native_helpers_sha256" {
				changed["native_helpers_sha256"] = json!("9".repeat(64));
			} else if path.ends_with("/installation/native_helpers_sha256") {
				changed["response"]["result"]["checks"][0]["checker"]["installation"]
					["native_helpers_sha256"] = json!("9".repeat(64));
			} else {
				*changed.pointer_mut(path).unwrap() = json!("9".repeat(64));
			}
			assert!(
				validate_report(&selected, &serde_json::to_vec(&changed).unwrap(), 0).is_err(),
				"{selection:?} {path}"
			);
		}
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn module_emission_cannot_claim_linking_execution_or_external_codegen() {
	let canonical =
		json!({"kind":"canonical", "lowering_profile":{"id":"lowering", "sha256":"e".repeat(64)}});
	for selection in CURRENT_MODULE_PROFILES {
		let (selected, mut report) =
			emission_report(&module_config(selection), "object", canonical.clone());
		if let Some(pin) = selected_native_helpers_sha256(&selected.profile).unwrap() {
			report["native_helpers_sha256"] = json!(pin);
		}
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
			assert!(
				validate_report(&selected, &serde_json::to_vec(&changed).unwrap(), 0).is_err(),
				"{field}"
			);
		}
		let (shared, _) = emission_report(&module_config(selection), "shared", canonical.clone());
		validate_report(
			&shared,
			&serde_json::to_vec(&module_report(&shared)).unwrap(),
			0,
		)
		.unwrap();
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn module_effect_refusals_stay_observable_but_completed_effects_are_rejected() {
	for selection in CURRENT_MODULE_PROFILES {
		let selected = module_config(selection);
		let profile = selected.hia_worker.as_ref().unwrap();
		for tool in [
			"hia_evaluate",
			"hia_adopt",
			"hia_rollback",
			"hia_slot_status",
		] {
			let completed = json!({"status":"completed", "result":{}});
			let error =
				validate_result_bindings(tool, &json!({}), &completed, profile).unwrap_err();
			assert!(
				error.to_string().contains("module object delivery"),
				"{tool}"
			);
			let rejected = json!({"status":"rejected", "error":{"code":"E_HIA_MODULE_V9_PROFILE"}});
			validate_result_bindings(tool, &json!({}), &rejected, profile).unwrap();
		}
	}
}

/// Complete synthetic originals for contract controls; this does not migrate a
/// real owner or claim that a historical Worker was executed.
#[cfg(not(hia_c703_native_contract))]
fn retained_module_fixture(mut original: PreparedRequest, digest: &str) -> PreparedRequest {
	original.profile.catalog_sha256 = digest.into();
	original.worker.catalog_sha256 = digest.into();
	if original.worker.arguments.get("catalog_sha256").is_some() {
		original.worker.arguments["catalog_sha256"] = json!(digest);
	}
	original.worker.profile_sha256 =
		sha256(&canonical(&serde_json::to_value(&original.profile).unwrap()).unwrap());
	let body = json!({"schema":original.worker.schema,"tool":original.worker.tool,
		"arguments":original.worker.arguments,"profile_sha256":original.worker.profile_sha256,
		"catalog_sha256":digest});
	original.worker.request_sha256 = sha256(&canonical(&body).unwrap());
	let identity = match explicit_request_key(&original.worker.tool, &original.worker.arguments) {
		Some(key) => json!({"tool":original.worker.tool,"key":key}),
		None => {
			json!({"tool":original.worker.tool,"readonly_request_sha256":original.worker.request_sha256})
		}
	};
	let key = format!("hia-agent-{}", sha256(&canonical(&identity).unwrap()));
	original.params = process_params(
		&original.profile,
		&original.worker,
		&sha256(&canonical(&original.worker.arguments).unwrap()),
		&key,
	)
	.unwrap();
	original
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn retained_28673_module_originals_bind_all_five_complete_requests_and_reports() {
	assert_retained_module_original_requests_and_reports(
		hia_contract::RETAINED_28673_SHA256,
		&MODULE_PROFILES,
	);
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn retained_82f8_module_originals_bind_all_seven_complete_requests_and_reports() {
	assert_retained_module_original_requests_and_reports(
		hia_contract::RETAINED_82F8_SHA256,
		&RETAINED_82F8_MODULE_PROFILES,
	);
}

#[cfg(not(hia_c703_native_contract))]
fn assert_retained_module_original_requests_and_reports(
	digest: &str,
	selections: &[SelfhostModuleProfile],
) {
	let contract = ContractView::for_retained_owner(digest).unwrap();
	let codegen =
		json!({"kind":"canonical", "lowering_profile":{"id":"lowering", "sha256":"e".repeat(64)}});
	for &selection in selections {
		let (current, emitted) =
			emission_report(&module_config(selection), "object", codegen.clone());
		let original = retained_module_fixture(current, digest);
		let original_bytes = serde_json::to_vec(&original).unwrap();
		let arguments = original.worker.arguments.clone();
		original
			.validate_frozen_with_contract("hia_emit", &arguments, contract)
			.unwrap();
		let mut report = module_report(&original);
		report["response"] = emitted["response"].clone();
		let report_bytes = serde_json::to_vec(&report).unwrap();
		validate_report_with_contract(contract, &original, &report_bytes, 0).unwrap();
		assert!(validate_report(&original, &report_bytes, 0).is_err());
		assert!(validate_report_with_contract(contract, &original, &report_bytes, 1).is_err());
		for field in [
			"request_sha256",
			"profile_sha256",
			"catalog_sha256",
			"worker_sha256",
			"backend_sha256",
			"native_helpers_sha256",
		] {
			let mut changed = report.clone();
			changed[field] = json!("9".repeat(64));
			assert!(
				validate_report_with_contract(
					contract,
					&original,
					&serde_json::to_vec(&changed).unwrap(),
					0
				)
				.is_err(),
				"{selection:?} {field}"
			);
		}
		let mut incomplete = report.clone();
		incomplete["complete"] = json!(false);
		assert!(validate_report_with_contract(
			contract,
			&original,
			&serde_json::to_vec(&incomplete).unwrap(),
			0
		)
		.is_err());
		for field in [
			"linker_used",
			"native_execution_observed",
			"adopted",
			"llvm_codegen_used",
			"external_assembler_used",
		] {
			let mut changed = report.clone();
			changed["response"]["result"][field] = json!(true);
			assert!(
				validate_report_with_contract(
					contract,
					&original,
					&serde_json::to_vec(&changed).unwrap(),
					0
				)
				.is_err(),
				"{selection:?} {field}"
			);
		}
		let mut changed_profile = original.clone();
		changed_profile.profile.selfhost_compiler_sha256 = Some("9".repeat(64));
		let mut changed_process = original.clone();
		changed_process.params.stdin = Some("{}".into());
		let mut changed_body = original.clone();
		changed_body.worker.arguments["candidate"]["sha256"] = json!("9".repeat(64));
		for changed in [changed_profile, changed_process, changed_body] {
			assert!(changed
				.validate_frozen_with_contract("hia_emit", &arguments, contract)
				.is_err());
		}
		let mut changed_arguments = arguments.clone();
		changed_arguments["request_key"] = json!("new-key");
		assert!(original
			.validate_frozen_with_contract("hia_emit", &changed_arguments, contract)
			.is_err());
		let mut historical_config = module_config(selection);
		historical_config
			.hia_worker
			.as_mut()
			.unwrap()
			.catalog_sha256 = digest.into();
		assert!(prepare_request(
			&historical_config,
			"hia_emit",
			arguments,
			Path::new("/controller")
		)
		.is_err());
		assert_eq!(serde_json::to_vec(&original).unwrap(), original_bytes);
		assert_eq!(serde_json::to_vec(&report).unwrap(), report_bytes);
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn older_retained_catalogues_cannot_acquire_self_consistent_module_originals() {
	for selection in MODULE_PROFILES {
		for digest in [
			hia_contract::RETAINED_61325_SHA256,
			hia_contract::RETAINED_EF881_SHA256,
			hia_contract::RETAINED_ECBA_SHA256,
			hia_contract::RETAINED_967184_SHA256,
			hia_contract::RETAINED_4A5_SHA256,
			hia_contract::RETAINED_EBE_SHA256,
			hia_contract::RETAINED_6B680_SHA256,
		] {
			let current = prepare_request(
				&module_config(selection),
				"hia_describe",
				json!({"section":"manifest"}),
				Path::new("/controller"),
			)
			.unwrap();
			let original = retained_module_fixture(current, digest);
			let contract = ContractView::for_retained_owner(digest).unwrap();
			let error = original
				.validate_frozen_with_contract("hia_describe", &original.worker.arguments, contract)
				.unwrap_err();
			assert!(
				error.to_string().contains("v9 module selection absent"),
				"{selection:?} {digest}: {error}"
			);
			let error = validate_report_with_contract(
				contract,
				&original,
				&serde_json::to_vec(&module_report(&original)).unwrap(),
				0,
			)
			.unwrap_err();
			assert!(
				error.to_string().contains("v9 module selection absent"),
				"{selection:?} {digest}: {error}"
			);
		}
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn retained_module_proof_and_effect_boundaries_keep_original_installation_scope() {
	assert_retained_module_proof_and_effect_boundaries(
		hia_contract::RETAINED_28673_SHA256,
		&MODULE_PROFILES,
	);
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn retained_82f8_module_proof_and_effect_boundaries_keep_original_installation_scope() {
	assert_retained_module_proof_and_effect_boundaries(
		hia_contract::RETAINED_82F8_SHA256,
		&RETAINED_82F8_MODULE_PROFILES,
	);
}

#[cfg(not(hia_c703_native_contract))]
fn assert_retained_module_proof_and_effect_boundaries(
	digest: &str,
	selections: &[SelfhostModuleProfile],
) {
	let contract = ContractView::for_retained_owner(digest).unwrap();
	let (scoped_request, scoped_report) = scoped_verification_report();
	for &selection in selections {
		let current = prepare_request(
			&module_config(selection),
			"hia_verify",
			scoped_request.worker.arguments.clone(),
			Path::new("/controller"),
		)
		.unwrap();
		let original = retained_module_fixture(current, digest);
		original
			.validate_frozen_with_contract("hia_verify", &original.worker.arguments, contract)
			.unwrap();
		let mut report = module_report(&original);
		report["response"] = scoped_report["response"].clone();
		let helper = selected_native_helpers_sha256(&original.profile).unwrap();
		let mut installation = json!({"worker_sha256":original.profile.worker_sha256,
			"backend_sha256":original.profile.backend_sha256, "catalog_sha256":digest});
		if let Some(pin) = helper {
			installation["native_helpers_sha256"] = json!(pin);
		}
		let checker = &mut report["response"]["result"]["checks"][0]["checker"];
		checker["installation"] = installation;
		checker["native_selection_sha256"] = json!(sha256(
			&canonical(
				&json!({"schema":"hepta.hia.agent.proof-native-selection.v1", "native_helpers_sha256":helper})
			)
			.unwrap()
		));
		let original_bytes = serde_json::to_vec(&report).unwrap();
		validate_report_with_contract(contract, &original, &original_bytes, 0).unwrap();
		for path in [
			"/response/result/checks/0/checker/installation/catalog_sha256",
			"/response/result/checks/0/checker/installation/worker_sha256",
			"/response/result/checks/0/checker/installation/backend_sha256",
			"/response/result/checks/0/checker/native_selection_sha256",
		] {
			let mut changed = report.clone();
			*changed.pointer_mut(path).unwrap() = json!("9".repeat(64));
			assert!(
				validate_report_with_contract(
					contract,
					&original,
					&serde_json::to_vec(&changed).unwrap(),
					0
				)
				.is_err(),
				"{selection:?} {path}"
			);
		}
		for tool in [
			"hia_evaluate",
			"hia_adopt",
			"hia_rollback",
			"hia_slot_status",
		] {
			let completed = json!({"status":"completed", "result":{}});
			let error = validate_result_bindings_with_contract(
				contract,
				tool,
				&json!({}),
				&completed,
				&original.profile,
			)
			.unwrap_err();
			assert!(error.to_string().contains("module object delivery"));
			let rejected = json!({"status":"rejected", "error":{"code":"E_HIA_MODULE_V9_PROFILE"}});
			validate_result_bindings_with_contract(
				contract,
				tool,
				&json!({}),
				&rejected,
				&original.profile,
			)
			.unwrap();
		}
		assert_eq!(serde_json::to_vec(&report).unwrap(), original_bytes);
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn pre_82f8_catalogues_cannot_acquire_complete_object_compiler_authority() {
	for selection in [
		SelfhostModuleProfile::CompleteObjectRegeneratedV9ObjectDevelopmentV1,
		SelfhostModuleProfile::CompleteObjectRegeneratedV9NativeJsonCoreObjectDevelopmentV1,
	] {
		let current = prepare_request(
			&module_config(selection),
			"hia_describe",
			json!({"section":"manifest"}),
			Path::new("/controller"),
		)
		.unwrap();
		for digest in [
			hia_contract::RETAINED_28673_SHA256,
			hia_contract::RETAINED_61325_SHA256,
			hia_contract::RETAINED_EF881_SHA256,
			hia_contract::RETAINED_ECBA_SHA256,
			hia_contract::RETAINED_967184_SHA256,
			hia_contract::RETAINED_4A5_SHA256,
			hia_contract::RETAINED_EBE_SHA256,
			hia_contract::RETAINED_6B680_SHA256,
		] {
			let original = retained_module_fixture(current.clone(), digest);
			let contract = ContractView::for_retained_owner(digest).unwrap();
			let error = original
				.validate_frozen_with_contract("hia_describe", &original.worker.arguments, contract)
				.unwrap_err();
			assert!(
				error.to_string().contains("v9 module selection absent"),
				"{digest}: {error}"
			);
			assert!(validate_report_with_contract(
				contract,
				&original,
				&serde_json::to_vec(&module_report(&original)).unwrap(),
				0
			)
			.is_err());
		}
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn retained_82f8_typed_imports_preserve_both_original_formats_and_selected_scope() {
	assert_retained_typed_imports_preserve_both_formats(hia_contract::RETAINED_82F8_SHA256);
}

#[cfg(not(hia_c703_native_contract))]
fn assert_retained_typed_imports_preserve_both_formats(digest: &str) {
	let contract = ContractView::for_retained_owner(digest).unwrap();
	let artifact =
		json!({"id":"workspace","sha256":"c".repeat(64),"uri":"hia://artifacts/workspace"});
	for format in ["core-workspace-json.v1", "module-workspace-json.v1"] {
		let arguments = json!({"catalog_sha256":hia_contract::catalog_sha256(),
			"context":{"id":"compile-only","sha256":"d".repeat(64)},
			"request_key":"original-typed-import",
			"change":{"kind":"import","format":format,"source":artifact}});
		let selected = prepare_request(
			&typed_workspace_config(),
			"hia_candidate",
			arguments.clone(),
			Path::new("/controller"),
		)
		.unwrap();
		let prior = retained_module_fixture(selected.clone(), hia_contract::RETAINED_28673_SHA256);
		let prior_contract =
			ContractView::for_retained_owner(hia_contract::RETAINED_28673_SHA256).unwrap();
		assert_eq!(
			prior
				.validate_frozen_with_contract(
					"hia_candidate",
					&prior.worker.arguments,
					prior_contract
				)
				.is_ok(),
			format == "core-workspace-json.v1"
		);
		let original = retained_module_fixture(selected, digest);
		let before = serde_json::to_vec(&original).unwrap();
		original
			.validate_frozen_with_contract("hia_candidate", &original.worker.arguments, contract)
			.unwrap();
		let mut report = module_report(&original);
		report["response"] = json!({"contract_version":hia_contract::CONTRACT_VERSION,
			"request_id":"original-typed-result","status":"completed",
			"result":{"candidate":artifact,"base_program":null,"diagnostics":artifact,
				"core_admitted":true,"behavior_equivalence_proved":false,"adopted":false}});
		validate_report_with_contract(
			contract,
			&original,
			&serde_json::to_vec(&report).unwrap(),
			0,
		)
		.unwrap();
		assert!(validate_report(&original, &serde_json::to_vec(&report).unwrap(), 0).is_err());
		let unselected = prepare_request(
			&config(),
			"hia_candidate",
			arguments,
			Path::new("/controller"),
		)
		.unwrap();
		let unselected = retained_module_fixture(unselected, digest);
		let mut unselected_report = module_report(&unselected);
		unselected_report["response"] = report["response"].clone();
		assert!(validate_report_with_contract(
			contract,
			&unselected,
			&serde_json::to_vec(&unselected_report).unwrap(),
			0
		)
		.is_err());
		for field in ["adopted", "behavior_equivalence_proved"] {
			let mut changed = report.clone();
			changed["response"]["result"][field] = json!(true);
			assert!(
				validate_report_with_contract(
					contract,
					&original,
					&serde_json::to_vec(&changed).unwrap(),
					0
				)
				.is_err(),
				"{format} {field}"
			);
		}
		let mut other_catalog = report;
		other_catalog["catalog_sha256"] = json!(hia_contract::catalog_sha256());
		assert!(validate_report_with_contract(
			contract,
			&original,
			&serde_json::to_vec(&other_catalog).unwrap(),
			0
		)
		.is_err());
		assert_eq!(serde_json::to_vec(&original).unwrap(), before);
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn retained_82f8_discovery_and_resource_wrappers_keep_exact_original_identity() {
	let digest = hia_contract::RETAINED_82F8_SHA256;
	let contract = ContractView::for_retained_owner(digest).unwrap();
	let artifact = json!({"id":"original-manifest","sha256":"c".repeat(64),
		"uri":"hia://artifacts/original-manifest"});
	for selection in RETAINED_82F8_MODULE_PROFILES {
		let configured = module_config(selection);
		let current = prepare_request(
			&configured,
			"hia_describe",
			json!({"section":"manifest"}),
			Path::new("/controller"),
		)
		.unwrap();
		let original = retained_module_fixture(current, digest);
		let before = serde_json::to_vec(&original).unwrap();
		original
			.validate_frozen_with_contract("hia_describe", &original.worker.arguments, contract)
			.unwrap();
		let mut report = module_report(&original);
		report["response"] = json!({"contract_version":hia_contract::CONTRACT_VERSION,
			"request_id":"original-discovery","status":"completed",
			"result":{"catalog_sha256":digest,"manifest":artifact,"language_catalogs":[],
				"backend_profiles":[],"artifact_profiles":[],"resources":[artifact],"next_cursor":null}});
		let report_bytes = serde_json::to_vec(&report).unwrap();
		validate_report_with_contract(contract, &original, &report_bytes, 0).unwrap();
		assert!(validate_report(&original, &report_bytes, 0).is_err());
		let mut wrong_catalog = report.clone();
		wrong_catalog["response"]["result"]["catalog_sha256"] =
			json!(hia_contract::catalog_sha256());
		assert!(validate_report_with_contract(
			contract,
			&original,
			&serde_json::to_vec(&wrong_catalog).unwrap(),
			0
		)
		.is_err());
		let mut new_field = report.clone();
		new_field["response"]["result"]["observation_key"] = json!("current-only");
		assert!(validate_report_with_contract(
			contract,
			&original,
			&serde_json::to_vec(&new_field).unwrap(),
			0
		)
		.is_err());
		// Recompute every envelope/process binding: this still cannot introduce
		// a keyed observation which the exact historical caller schema lacked.
		let current_keyed = prepare_request(
			&configured,
			"hia_describe",
			json!({"section":"manifest","observation_key":"current-only"}),
			Path::new("/controller"),
		)
		.unwrap();
		let rebound_keyed = retained_module_fixture(current_keyed, digest);
		assert!(rebound_keyed
			.validate_frozen_with_contract(
				"hia_describe",
				&rebound_keyed.worker.arguments,
				contract
			)
			.is_err());
		assert_eq!(serde_json::to_vec(&original).unwrap(), before);
		assert_eq!(serde_json::to_vec(&report).unwrap(), report_bytes);

		let current_read = prepare_request(
			&configured,
			"hia_resource_read",
			json!({"uri":artifact["uri"],"max_bytes":512}),
			Path::new("/controller"),
		)
		.unwrap();
		let original_read = retained_module_fixture(current_read, digest);
		original_read
			.validate_frozen_with_contract(
				"hia_resource_read",
				&original_read.worker.arguments,
				contract,
			)
			.unwrap();
		let mut read_report = module_report(&original_read);
		read_report["response"] = json!({"contract_version":hia_contract::CONTRACT_VERSION,
			"request_id":"original-resource-read","status":"completed",
			"result":{"artifact":artifact,"encoding":"utf8","content":"original bytes","next_cursor":null}});
		validate_report_with_contract(
			contract,
			&original_read,
			&serde_json::to_vec(&read_report).unwrap(),
			0,
		)
		.unwrap();
		let mut wrong_uri = read_report.clone();
		wrong_uri["response"]["result"]["artifact"]["uri"] =
			json!("hia://artifacts/other-manifest");
		assert!(validate_report_with_contract(
			contract,
			&original_read,
			&serde_json::to_vec(&wrong_uri).unwrap(),
			0
		)
		.is_err());
		let mut wrapped = read_report.clone();
		wrapped["response"]["result"]["artifact"] = json!({"artifact":artifact});
		assert!(validate_report_with_contract(
			contract,
			&original_read,
			&serde_json::to_vec(&wrapped).unwrap(),
			0
		)
		.is_err());
		for field in [
			"catalog_sha256",
			"worker_sha256",
			"backend_sha256",
			"native_helpers_sha256",
			"request_sha256",
			"profile_sha256",
		] {
			let mut changed = read_report.clone();
			changed[field] = json!("f".repeat(64));
			assert!(
				validate_report_with_contract(
					contract,
					&original_read,
					&serde_json::to_vec(&changed).unwrap(),
					0
				)
				.is_err(),
				"{selection:?} {field}"
			);
		}
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn retained_e2f7_module_originals_bind_all_seven_complete_requests_and_reports() {
	assert_retained_module_original_requests_and_reports(
		hia_contract::RETAINED_E2F7_SHA256,
		&RETAINED_82F8_MODULE_PROFILES,
	);
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn retained_e2f7_module_proof_and_effect_boundaries_keep_original_installation_scope() {
	assert_retained_module_proof_and_effect_boundaries(
		hia_contract::RETAINED_E2F7_SHA256,
		&RETAINED_82F8_MODULE_PROFILES,
	);
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn retained_e2f7_typed_imports_preserve_both_original_formats_and_selected_scope() {
	assert_retained_typed_imports_preserve_both_formats(hia_contract::RETAINED_E2F7_SHA256);
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn retained_e2f7_keyed_discovery_binds_original_requests_and_complete_resources() {
	let digest = hia_contract::RETAINED_E2F7_SHA256;
	let contract = ContractView::for_retained_owner(digest).unwrap();
	let artifact = json!({"id":"original-manifest","sha256":"c".repeat(64),
		"uri":"hia://artifacts/original-manifest"});
	for selection in RETAINED_82F8_MODULE_PROFILES {
		let configured = module_config(selection);
		for key in [None, Some("original-observation")] {
			let mut arguments = json!({"section":"manifest"});
			if let Some(key) = key {
				arguments["observation_key"] = json!(key);
			}
			let current = prepare_request(
				&configured,
				"hia_describe",
				arguments,
				Path::new("/controller"),
			)
			.unwrap();
			let original = retained_module_fixture(current, digest);
			let before = serde_json::to_vec(&original).unwrap();
			original
				.validate_frozen_with_contract("hia_describe", &original.worker.arguments, contract)
				.unwrap();
			let mut report = module_report(&original);
			report["response"] = json!({"contract_version":hia_contract::CONTRACT_VERSION,
				"request_id":"historical-discovery","status":"completed",
				"result":{"catalog_sha256":digest,"manifest":artifact,"language_catalogs":[],
					"backend_profiles":[],"artifact_profiles":[],"resources":[artifact],"next_cursor":null}});
			if let Some(key) = key {
				report["response"]["result"]["observation_key"] = json!(key);
			}
			let bytes = serde_json::to_vec(&report).unwrap();
			validate_report_with_contract(contract, &original, &bytes, 0).unwrap();
			assert!(validate_report(&original, &bytes, 0).is_err());
			for change in 0..4 {
				let mut changed = report.clone();
				match change {
					0 => changed["response"]["result"]["observation_key"] = json!("different-key"),
					1 => {
						changed["response"]["result"]["catalog_sha256"] =
							json!(hia_contract::catalog_sha256())
					}
					2 => {
						changed["response"]["result"]["resources"] = json!([{"artifact":artifact}])
					}
					_ => changed["request_sha256"] = json!("9".repeat(64)),
				}
				assert!(
					validate_report_with_contract(
						contract,
						&original,
						&serde_json::to_vec(&changed).unwrap(),
						0
					)
					.is_err(),
					"{selection:?}/{key:?}/{change}"
				);
			}
			if key.is_some() {
				let mut missing = report.clone();
				missing["response"]["result"]
					.as_object_mut()
					.unwrap()
					.remove("observation_key");
				assert!(validate_report_with_contract(
					contract,
					&original,
					&serde_json::to_vec(&missing).unwrap(),
					0
				)
				.is_err());
			}
			for (field, value) in [
				("section", json!("language")),
				("observation_key", json!("new-key")),
			] {
				let mut changed = original.worker.arguments.clone();
				changed[field] = value;
				assert!(original
					.validate_frozen_with_contract("hia_describe", &changed, contract)
					.is_err());
			}
			assert_eq!(serde_json::to_vec(&original).unwrap(), before);
			assert_eq!(serde_json::to_vec(&report).unwrap(), bytes);
		}
	}
	let current = prepare_request(
		&config(),
		"hia_resource_read",
		json!({"uri":artifact["uri"],"max_bytes":512}),
		Path::new("/controller"),
	)
	.unwrap();
	let original = retained_module_fixture(current, digest);
	original
		.validate_frozen_with_contract("hia_resource_read", &original.worker.arguments, contract)
		.unwrap();
	let mut report = module_report(&original);
	report["response"] = json!({"contract_version":hia_contract::CONTRACT_VERSION,
		"request_id":"original-resource-read","status":"completed",
		"result":{"artifact":artifact,"encoding":"utf8","content":"original bytes","next_cursor":null}});
	validate_report_with_contract(
		contract,
		&original,
		&serde_json::to_vec(&report).unwrap(),
		0,
	)
	.unwrap();
	for wrong in [
		json!({"artifact":artifact}),
		json!({"id":"original-manifest","sha256":"c".repeat(64),"uri":"hia://artifacts/different"}),
	] {
		let mut changed = report.clone();
		changed["response"]["result"]["artifact"] = wrong;
		assert!(validate_report_with_contract(
			contract,
			&original,
			&serde_json::to_vec(&changed).unwrap(),
			0
		)
		.is_err());
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn no_historical_contract_can_acquire_self_consistent_leaf_immediates_selection() {
	for execution in [false, true] {
		let current = prepare_request(
			&immediates_leaf_selfhost_config(execution),
			"hia_describe",
			json!({"section":"manifest"}),
			Path::new("/controller"),
		)
		.unwrap();
		for digest in [
			hia_contract::RETAINED_61325_SHA256,
			hia_contract::RETAINED_EF881_SHA256,
			hia_contract::RETAINED_ECBA_SHA256,
			hia_contract::RETAINED_967184_SHA256,
			hia_contract::RETAINED_4A5_SHA256,
			hia_contract::RETAINED_EBE_SHA256,
			hia_contract::RETAINED_6B680_SHA256,
			hia_contract::RETAINED_28673_SHA256,
			hia_contract::RETAINED_82F8_SHA256,
			hia_contract::RETAINED_E2F7_SHA256,
		] {
			// Rebind all captured bytes, argv and operation identity, so refusal
			// must come from the version boundary rather than a stale digest.
			let original = retained_module_fixture(current.clone(), digest);
			let contract = ContractView::for_retained_owner(digest).unwrap();
			let error = original
				.validate_frozen_with_contract("hia_describe", &original.worker.arguments, contract)
				.unwrap_err();
			assert!(
				error
					.to_string()
					.contains("cannot acquire scalar leaf immediates v2"),
				"{digest}: {error}"
			);
			let error = validate_report_with_contract(
				contract,
				&original,
				&serde_json::to_vec(&module_report(&original)).unwrap(),
				0,
			)
			.unwrap_err();
			assert!(
				error
					.to_string()
					.contains("cannot acquire scalar leaf immediates v2"),
				"{digest}: {error}"
			);
		}
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn retained_e2f7_keeps_scalar_v1_execution_results_without_v2_promotion() {
	let digest = hia_contract::RETAINED_E2F7_SHA256;
	let contract = ContractView::for_retained_owner(digest).unwrap();
	for tool in ["hia_evaluate", "hia_adopt"] {
		let (current, emitted) = execution_scope_report(&leaf_selfhost_config(true), tool);
		let original = retained_module_fixture(current, digest);
		original
			.validate_frozen_with_contract(tool, &original.worker.arguments, contract)
			.unwrap();
		let mut report = module_report(&original);
		report["response"] = emitted["response"].clone();
		let before = serde_json::to_vec(&report).unwrap();
		validate_report_with_contract(contract, &original, &before, 0).unwrap();
		assert!(validate_report(&original, &before, 0).is_err());
		let mut changed = report.clone();
		changed["response"]["result"]["selfhost_execution_profile"] =
			json!(SELFHOST_SCALAR_LEAF_IMMEDIATES_EXECUTION);
		assert!(validate_report_with_contract(
			contract,
			&original,
			&serde_json::to_vec(&changed).unwrap(),
			0
		)
		.is_err());
		assert_eq!(serde_json::to_vec(&report).unwrap(), before);
	}
}
