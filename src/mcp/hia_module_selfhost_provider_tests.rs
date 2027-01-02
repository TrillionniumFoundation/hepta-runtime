// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Controller boundaries for the operator-selected module selfhost object route.
//! Protocol fixtures never dispatch a Worker or grant an installation.

use super::*;

const PROFILE: &str = "hepta.hia.agent.module-selfhost-object.v1";

fn selected_config() -> RuntimeConfig {
	let mut selected = selfhost_config();
	let host = selected.hosts.get_mut("worker").unwrap();
	host.execution_mode = crate::mcp::runtime::config::ExecutionMode::Operator;
	host.allow_job_network = true;
	host.allowed_cwd_prefixes.clear();
	let profile = selected.hia_worker.as_mut().unwrap();
	profile.module_selfhost_profile = Some(ModuleSelfhostProfile::ObjectV1);
	profile.module_selfhost_graph_manifest = Some("/srv/hia-install/module-graph.json".into());
	profile.module_selfhost_graph_manifest_sha256 = Some("e".repeat(64));
	selected
}

fn selected_profile() -> HiaWorkerProfile {
	selected_config().hia_worker.unwrap()
}

fn reference() -> Value {
	json!({"id":"candidate","sha256":"c".repeat(64),"uri":"hia://artifacts/candidate"})
}

fn candidate_arguments() -> Value {
	json!({
		"catalog_sha256":hia_contract::catalog_sha256(),
		"context":{"id":"context","sha256":"a".repeat(64)},
		"request_key":"module-candidate",
		"change":{"kind":"import","format":"module-workspace-json.v1","source":reference()}
	})
}

fn verify_arguments() -> Value {
	json!({
		"catalog_sha256":hia_contract::catalog_sha256(),
		"context":{"id":"context","sha256":"a".repeat(64)},
		"request_key":"module-verify","candidate":reference(),"base_program":null,
		"validation_profile":{"id":"validation","sha256":"b".repeat(64)},
		"subject":{"kind":"core"},"claims":["core_admission"]
	})
}

fn emit_arguments() -> Value {
	json!({
		"catalog_sha256":hia_contract::catalog_sha256(),
		"context":{"id":"context","sha256":"a".repeat(64)},
		"request_key":"module-emit","candidate":reference(),
		"backend_profile":{"id":"backend","sha256":"b".repeat(64)},
		"output_kind":"object","codegen":{"kind":"canonical",
			"lowering_profile":{"id":"lowering","sha256":"e".repeat(64)}},
		"verification_receipts":[reference()]
	})
}

fn object_result() -> Value {
	json!({
		"module_selfhost_profile":PROFILE,"target_triple":"x86_64-unknown-linux-gnu",
		"object_format":"elf","codegen_backend":"hia-selfhost-module",
		"linker_used":false,"native_execution_observed":false,"adopted":false,
		"llvm_codegen_used":false,"external_assembler_used":false
	})
}

/// Construct a process frame for argv and identity checks, without admission.
fn protocol_frame(profile: HiaWorkerProfile) -> PreparedRequest {
	let original = prepare_request(
		&config(),
		"hia_artifact",
		artifact_request("module source"),
		Path::new("/controller"),
	)
	.unwrap();
	let mut worker = original.worker;
	worker.profile_sha256 = sha256(&canonical(&serde_json::to_value(&profile).unwrap()).unwrap());
	worker.request_sha256 = sha256(
		&canonical(&json!({
			"schema":worker.schema,"tool":worker.tool,"arguments":worker.arguments,
			"profile_sha256":worker.profile_sha256,"catalog_sha256":worker.catalog_sha256
		}))
		.unwrap(),
	);
	let params = process_params(
		&profile,
		&worker,
		&sha256(&canonical(&artifact_request("module source")).unwrap()),
		original.params.idempotency_key.as_deref().unwrap(),
	)
	.unwrap();
	PreparedRequest {
		params,
		worker,
		profile,
	}
}

#[test]
fn module_selfhost_absence_preserves_original_profile_and_key() {
	let ordinary = config();
	let profile = ordinary.hia_worker.as_ref().unwrap();
	let encoded = serde_json::to_value(profile).unwrap();
	assert!(!encoded
		.as_object()
		.unwrap()
		.keys()
		.any(|key| key.starts_with("module_selfhost_")));
	assert_eq!(module_selfhost_manifests(profile).unwrap(), None);
	let a = prepare_request(
		&ordinary,
		"hia_artifact",
		artifact_request("input"),
		Path::new("/controller"),
	)
	.unwrap();
	let b = prepare_request(
		&ordinary,
		"hia_artifact",
		artifact_request("input"),
		Path::new("/controller"),
	)
	.unwrap();
	assert_eq!(
		a.worker.profile_sha256,
		sha256(&canonical(&encoded).unwrap())
	);
	assert_eq!(a.worker.request_sha256, b.worker.request_sha256);
	assert_eq!(a.params.idempotency_key, b.params.idempotency_key);
	assert!(!a
		.params
		.args
		.iter()
		.any(|arg| arg.starts_with("--module-selfhost-")));
}

#[test]
fn module_selfhost_profile_has_one_closed_value() {
	let encoded = serde_json::to_value(selected_profile()).unwrap();
	assert_eq!(encoded["module_selfhost_profile"], PROFILE);
	assert_eq!(
		serde_json::to_value(serde_json::from_value::<HiaWorkerProfile>(encoded.clone()).unwrap())
			.unwrap(),
		encoded
	);
	for bad in [
		json!(""),
		json!("hepta.hia.agent.module-selfhost-object.v2"),
		json!(true),
		json!(0),
		json!({}),
	] {
		let mut changed = encoded.clone();
		changed["module_selfhost_profile"] = bad;
		assert!(serde_json::from_value::<HiaWorkerProfile>(changed).is_err());
	}
	let mut changed = encoded;
	changed["module_selfhost_execute"] = json!(true);
	assert!(serde_json::from_value::<HiaWorkerProfile>(changed).is_err());
}

#[test]
fn module_selfhost_requires_five_fields_without_reinterpreting_legacy_compiler() {
	let fields = [
		"module_selfhost_profile",
		"module_selfhost_graph_manifest",
		"module_selfhost_graph_manifest_sha256",
		"selfhost_compiler_manifest",
		"selfhost_compiler_sha256",
	];
	let full = serde_json::to_value(selected_profile()).unwrap();
	for mask in 0_u8..32 {
		let mut value = full.clone();
		for (index, field) in fields.iter().enumerate() {
			if mask & (1 << index) == 0 {
				value.as_object_mut().unwrap().remove(*field);
			}
		}
		let selected: HiaWorkerProfile = serde_json::from_value(value).unwrap();
		match mask {
			31 => assert_eq!(
				module_selfhost_manifests(&selected).unwrap().unwrap().len(),
				2
			),
			_ if mask & 7 == 0 => assert_eq!(module_selfhost_manifests(&selected).unwrap(), None),
			_ => assert!(module_selfhost_manifests(&selected).is_err(), "mask {mask}"),
		}
	}
}

#[test]
fn module_selfhost_manifests_require_distinct_normal_pinned_paths() {
	for path in [
		"",
		"relative.json",
		"/srv/../graph.json",
		"/srv/./graph.json",
		"/srv/hia-state/graph.json",
	] {
		for graph in [true, false] {
			let mut profile = selected_profile();
			if graph {
				profile.module_selfhost_graph_manifest = Some(path.into());
			} else {
				profile.selfhost_compiler_manifest = Some(path.into());
			}
			assert!(
				module_selfhost_manifests(&profile).is_err(),
				"{path}, graph={graph}"
			);
		}
	}
	for digest in ["", "a", &"a".repeat(63), &"g".repeat(64), &"A".repeat(64)] {
		let mut profile = selected_profile();
		profile.module_selfhost_graph_manifest_sha256 = Some(digest.into());
		assert!(module_selfhost_manifests(&profile).is_err(), "{digest}");
		let mut profile = selected_profile();
		profile.selfhost_compiler_sha256 = Some(digest.into());
		assert!(module_selfhost_manifests(&profile).is_err(), "{digest}");
	}
	let mut profile = selected_profile();
	profile.module_selfhost_graph_manifest = profile.selfhost_compiler_manifest.clone();
	assert!(module_selfhost_manifests(&profile).is_err());
}

#[test]
fn module_selfhost_rejects_partial_and_complete_competing_selections() {
	let base = serde_json::to_value(selected_profile()).unwrap();
	for (field, selection) in [
		("worker_release_manifest", json!("/srv/release.json")),
		("worker_release_sha256", json!("e".repeat(64))),
		("worker_release_ledger_config", json!("/srv/ledger.json")),
		("worker_release_ledger_sha256", json!("e".repeat(64))),
		("native_helpers_manifest", json!("/srv/helpers.json")),
		("native_helpers_sha256", json!("e".repeat(64))),
		(
			"selfhost_module_profile",
			json!("module-built-classic-v9-object-development-v1"),
		),
		(
			"selfhost_module_native_helpers_sha256",
			json!("e".repeat(64)),
		),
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
			json!("scalar-call-loaded-execution-v1"),
		),
		(
			"typed_scalar_workspace_profile",
			json!("hepta.hia.agent.typed-scalar-workspace-elf.v1"),
		),
		(
			"typed_scalar_workspace_graph_manifest",
			json!("/srv/typed.json"),
		),
		(
			"complete_pipeline_source_profile",
			json!("hepta.hia.agent.complete-pipeline-source-object.v1"),
		),
		("complete_pipeline_source_root", json!("/srv/source")),
		(
			"hosted_scalar_object_profile",
			json!("hepta.hia.program.macos-arm64-scalar-object-hosted.v1"),
		),
		(
			"hosted_scalar_object_lowering_manifest",
			json!("/srv/lowering.json"),
		),
		("macos_clang", json!("/usr/bin/clang")),
		("macos_sdk", json!("/Library/SDK")),
	] {
		let mut value = base.clone();
		value[field] = selection;
		let profile: HiaWorkerProfile = serde_json::from_value(value).unwrap();
		assert!(module_selfhost_manifests(&profile).is_err(), "{field}");
	}
}

#[test]
fn module_selfhost_requires_linux_operator_and_read_policy() {
	let selected = selected_config();
	for mutation in ["macos", "execution-mode", "read", "protected"] {
		let mut changed = selected.clone();
		let host = changed.hosts.get_mut("worker").unwrap();
		match mutation {
			"macos" => host.platform = Platform::Macos,
			"execution-mode" => host.execution_mode = config().hosts["worker"].execution_mode,
			"read" => host.allowed_read_path_prefixes = vec!["/unrelated".into()],
			"protected" => host.protected_path_prefixes = vec!["/srv/hia-install".into()],
			_ => unreachable!(),
		}
		let error =
			validate_module_selfhost_selection(&changed, changed.hia_worker.as_ref().unwrap())
				.unwrap_err();
		assert!(
			!error.to_string().contains("catalog"),
			"{mutation}: {error}"
		);
	}
}

#[test]
fn module_selfhost_current_catalog_is_a_required_capability() {
	let selected = selected_config();
	let declared = ContractView::current().permits_module_selfhost_profiles();
	assert_eq!(
		validate_module_selfhost_selection(&selected, selected.hia_worker.as_ref().unwrap())
			.is_ok(),
		declared
	);
	assert_eq!(selected.validate().is_ok(), declared);
	let request = prepare_request(
		&selected,
		"hia_artifact",
		artifact_request("input"),
		Path::new("/controller"),
	);
	assert_eq!(request.is_ok(), declared);
	if !declared {
		assert!(request.unwrap_err().to_string().contains("catalog"));
	}
	assert!(!ContractView::macos_scalar().permits_module_selfhost_profiles());
	assert!(!ContractView::linux_owned().permits_module_selfhost_profiles());
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn module_selfhost_cannot_be_added_to_a_retained_owner() {
	for digest in [
		hia_contract::RETAINED_E2F_SHA256,
		hia_contract::RETAINED_28673_SHA256,
	] {
		let retained = ContractView::for_retained_owner(digest).unwrap();
		assert!(!retained.permits_module_selfhost_profiles());
		let mut profile = selected_profile();
		profile.catalog_sha256 = digest.into();
		assert!(validate_retained_native_profile_scope(retained, &profile).is_err());
	}
}

#[test]
fn module_selfhost_process_contains_exact_five_flags_once() {
	let selected = protocol_frame(selected_profile());
	for (flag, value) in [
		("--module-selfhost-profile", PROFILE),
		(
			"--module-selfhost-graph-manifest",
			"/srv/hia-install/module-graph.json",
		),
		("--module-selfhost-graph-manifest-sha256", &"e".repeat(64)),
		(
			"--selfhost-compiler-manifest",
			"/srv/hia-install/selfhost-compiler.json",
		),
		("--selfhost-compiler-sha256", &"f".repeat(64)),
	] {
		assert_eq!(
			selected
				.params
				.args
				.windows(2)
				.filter(|pair| pair[0] == flag && pair[1] == value)
				.count(),
			1,
			"{flag}"
		);
	}
	assert!(!selected
		.params
		.args
		.iter()
		.any(|arg| arg == "--selfhost-module-profile"));
	assert!(!selected
		.params
		.env
		.keys()
		.any(|key| key.starts_with("HEPTA_HIA_")));
	let arguments = artifact_request("module source");
	assert_eq!(
		selected.validate_frozen("hia_artifact", &arguments).is_ok(),
		ContractView::current().permits_module_selfhost_profiles()
	);
	let mut altered = selected;
	let position = altered
		.params
		.args
		.iter()
		.position(|arg| arg == "--module-selfhost-profile")
		.unwrap();
	altered.params.args[position + 1] = "another-profile".into();
	assert!(altered.validate_frozen("hia_artifact", &arguments).is_err());
}

#[test]
fn module_selfhost_pins_change_body_without_evading_the_original_owner_key() {
	let original = protocol_frame(selected_profile());
	for graph in [true, false] {
		let mut profile = selected_profile();
		if graph {
			profile.module_selfhost_graph_manifest_sha256 = Some("0".repeat(64));
		} else {
			profile.selfhost_compiler_sha256 = Some("0".repeat(64));
		}
		let changed = protocol_frame(profile);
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
		assert_ne!(original.params.args, changed.params.args);
	}
}

#[test]
fn module_selfhost_accepts_only_module_workspace_candidates() {
	let profile = selected_profile();
	let good = candidate_arguments();
	hia_contract::validate_input("hia_candidate", &good).unwrap();
	validate_module_selfhost_request_scope("hia_candidate", &good, &profile).unwrap();
	for (field, value) in [
		("kind", json!("rewrite")),
		("format", json!("core-text.v1")),
		("format", json!("typed-scalar-workspace-json.v1")),
		("format", Value::Null),
	] {
		let mut bad = good.clone();
		bad["change"][field] = value;
		assert!(
			validate_module_selfhost_request_scope("hia_candidate", &bad, &profile).is_err(),
			"{field}"
		);
	}
}

#[test]
fn module_selfhost_verification_has_exact_core_claim_and_no_base() {
	let profile = selected_profile();
	let good = verify_arguments();
	hia_contract::validate_input("hia_verify", &good).unwrap();
	validate_module_selfhost_request_scope("hia_verify", &good, &profile).unwrap();
	for (field, value) in [
		("base_program", reference()),
		("claims", json!([])),
		("claims", json!(["encoding_check"])),
		("claims", json!(["core_admission", "behavior_equivalence"])),
		("claims", json!(["core_admission", "core_admission"])),
		("subject", json!({"kind":"native_artifact"})),
		("subject", json!({"kind":"core","target":"x86_64"})),
	] {
		let mut bad = good.clone();
		bad[field] = value;
		assert!(
			validate_module_selfhost_request_scope("hia_verify", &bad, &profile).is_err(),
			"{field}"
		);
	}
}

#[test]
fn module_selfhost_emission_requires_canonical_object_and_receipts() {
	let profile = selected_profile();
	let good = emit_arguments();
	hia_contract::validate_input("hia_emit", &good).unwrap();
	validate_module_selfhost_request_scope("hia_emit", &good, &profile).unwrap();
	for (field, value) in [
		("output_kind", json!("shared_library")),
		("output_kind", json!("executable")),
		("codegen", json!({"kind":"optimized"})),
		("verification_receipts", json!([])),
		("verification_receipts", Value::Null),
	] {
		let mut bad = good.clone();
		bad[field] = value;
		assert!(
			validate_module_selfhost_request_scope("hia_emit", &bad, &profile).is_err(),
			"{field}"
		);
	}
}

#[test]
fn module_selfhost_effect_refusal_has_no_operation_or_execution_authority() {
	let profile = selected_profile();
	for tool in [
		"hia_evaluate",
		"hia_adopt",
		"hia_rollback",
		"hia_slot_status",
	] {
		let arguments = json!({"catalog_sha256":hia_contract::catalog_sha256()});
		let error = validate_module_selfhost_request_scope(tool, &arguments, &profile).unwrap_err();
		assert!(error.downcast_ref::<ModuleSelfhostScopeError>().is_some());
		if ContractView::current().contains_tool(tool) {
			let refusal = admission_failure(tool, &arguments, &config(), &error).unwrap();
			assert_eq!(refusal["status"], "rejected");
			assert_eq!(refusal["error"]["code"], "E_HIA_MODULE_SELFHOST_PROFILE");
			assert!(refusal.get("operation").is_none());
			assert!(refusal.get("result").is_none());
		}
	}
}

#[test]
fn module_selfhost_object_result_binds_marker_target_and_format() {
	let profile = selected_profile();
	let arguments = emit_arguments();
	let good = object_result();
	validate_module_selfhost_result("hia_emit", &arguments, &good, &profile).unwrap();
	for (field, value) in [
		("module_selfhost_profile", Value::Null),
		(
			"module_selfhost_profile",
			json!("hepta.hia.agent.module-selfhost-object.v2"),
		),
		("target_triple", json!("aarch64-linux-gnu")),
		("object_format", json!("ELF64")),
	] {
		let mut bad = good.clone();
		bad[field] = value;
		assert!(
			validate_module_selfhost_result("hia_emit", &arguments, &bad, &profile).is_err(),
			"{field}"
		);
	}
	assert!(validate_module_selfhost_result(
		"hia_emit",
		&arguments,
		&good,
		config().hia_worker.as_ref().unwrap()
	)
	.is_err());
}

#[test]
fn module_selfhost_object_has_no_linking_execution_or_hosted_fallback() {
	let profile = selected_profile();
	for field in [
		"linker_used",
		"native_execution_observed",
		"adopted",
		"llvm_codegen_used",
		"external_assembler_used",
	] {
		for value in [json!(true), Value::Null] {
			let mut result = object_result();
			result[field] = value;
			assert!(
				validate_module_selfhost_result("hia_emit", &emit_arguments(), &result, &profile)
					.is_err(),
				"{field}"
			);
		}
	}
	for backend in ["hia-direct", "hia-selfhost", "clang", "hia-native-arm64"] {
		let mut result = object_result();
		result["codegen_backend"] = json!(backend);
		assert!(
			validate_module_selfhost_result("hia_emit", &emit_arguments(), &result, &profile)
				.is_err(),
			"{backend}"
		);
	}
}

#[test]
fn module_selfhost_result_marker_never_appears_on_other_tools() {
	let profile = selected_profile();
	for tool in [
		"hia_describe",
		"hia_context",
		"hia_artifact",
		"hia_candidate",
		"hia_resource_read",
		"hia_evaluate",
		"hia_adopt",
		"hia_rollback",
		"hia_slot_status",
	] {
		assert!(
			validate_module_selfhost_result(
				tool,
				&json!({}),
				&json!({"module_selfhost_profile":PROFILE}),
				&profile
			)
			.is_err(),
			"{tool}"
		);
	}
}

#[test]
fn module_selfhost_verification_preserves_core_only_checker_method() {
	let profile = selected_profile();
	let good = json!({
		"module_selfhost_profile":PROFILE,"target_triple":"x86_64-unknown-linux-gnu",
		"object_format":"elf","checks":[{"claim":"core_admission","checker":{"method":"core_admission"}}]
	});
	validate_module_selfhost_result("hia_verify", &verify_arguments(), &good, &profile).unwrap();
	for (field, value) in [
		("claim", json!("encoding_check")),
		(
			"method",
			json!("independent_unsigned_checked_shift_supplied_elf_validation"),
		),
	] {
		let mut bad = good.clone();
		if field == "claim" {
			bad["checks"][0]["claim"] = value;
		} else {
			bad["checks"][0]["checker"]["method"] = value;
		}
		assert!(
			validate_module_selfhost_result("hia_verify", &verify_arguments(), &bad, &profile)
				.is_err()
		);
	}
}

#[test]
fn module_selfhost_administrator_fields_never_become_tool_arguments() {
	for field in [
		"module_selfhost_profile",
		"module_selfhost_graph_manifest",
		"module_selfhost_graph_manifest_sha256",
		"selfhost_compiler_manifest",
		"selfhost_compiler_sha256",
	] {
		let mut arguments = artifact_request("input");
		arguments[field] = json!(PROFILE);
		assert!(
			hia_contract::validate_input("hia_artifact", &arguments).is_err(),
			"{field}"
		);
	}
}

#[test]
fn module_selfhost_terminal_observation_still_requires_the_admitted_catalog() {
	let request = protocol_frame(selected_profile());
	let good = serde_json::to_vec(&rejected_report(&request)).unwrap();
	assert_eq!(
		validate_report(&request, &good, 0).is_ok(),
		ContractView::current().permits_module_selfhost_profiles()
	);
	if ContractView::current().permits_module_selfhost_profiles() {
		for field in [
			"catalog_sha256",
			"worker_sha256",
			"backend_sha256",
			"request_sha256",
			"profile_sha256",
		] {
			let mut altered = rejected_report(&request);
			altered[field] = json!("0".repeat(64));
			assert!(
				validate_report(&request, &serde_json::to_vec(&altered).unwrap(), 0).is_err(),
				"{field}"
			);
		}
	}
}

#[test]
fn module_selfhost_actual_catalog_preserves_scoped_proof_bindings() {
	let selected = selected_config();
	let (legacy, original_report) = scoped_verification_report();
	let arguments = legacy.worker.arguments;
	if !ContractView::current().permits_module_selfhost_profiles() {
		assert!(
			prepare_request(&selected, "hia_verify", arguments, Path::new("/controller")).is_err()
		);
		return;
	}
	let request =
		prepare_request(&selected, "hia_verify", arguments, Path::new("/controller")).unwrap();
	let mut report = rejected_report(&request);
	report["response"] = original_report["response"].clone();
	let result = &mut report["response"]["result"];
	result["module_selfhost_profile"] = json!(PROFILE);
	result["target_triple"] = json!("x86_64-unknown-linux-gnu");
	result["object_format"] = json!("elf");
	result["checks"][0]["checker"]["installation"] = json!({
		"worker_sha256":request.profile.worker_sha256,
		"backend_sha256":request.profile.backend_sha256,
		"catalog_sha256":request.profile.catalog_sha256
	});
	validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
	for pointer in [
		"/subject/candidate/sha256",
		"/subject/context/sha256",
		"/profile/sha256",
		"/validator/sha256",
		"/checker/installation/worker_sha256",
		"/checker/installation/backend_sha256",
		"/checker/installation/catalog_sha256",
	] {
		let mut altered = report.clone();
		*altered["response"]["result"]["checks"][0]
			.pointer_mut(pointer)
			.unwrap() = json!("0".repeat(64));
		assert!(
			validate_report(&request, &serde_json::to_vec(&altered).unwrap(), 0).is_err(),
			"{pointer}"
		);
	}
	for field in ["global_safety_proved", "execution_authority_granted"] {
		let mut altered = report.clone();
		altered["response"]["result"]["checks"][0][field] = json!(true);
		assert!(
			validate_report(&request, &serde_json::to_vec(&altered).unwrap(), 0).is_err(),
			"{field}"
		);
	}
}
