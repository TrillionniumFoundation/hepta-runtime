// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Source transport controls, not compiler execution or MCP qualification.
//!
//! These tests use the real provider and catalog. Synthetic Worker envelopes
//! establish admission and binding rules only; the paired Hepta native gate
//! must separately retain a fresh cold, real pipeline output and replay traces.

use super::*;

const SOURCE_FIELDS: [&str; 6] = [
	"complete_pipeline_source_profile",
	"complete_pipeline_source_root",
	"complete_pipeline_source_manifest",
	"complete_pipeline_source_manifest_sha256",
	"complete_pipeline_source_cold_report",
	"complete_pipeline_source_cold_report_sha256",
];

fn source_config() -> RuntimeConfig {
	let mut selected = config();
	let profile = selected.hia_worker.as_mut().unwrap();
	profile.complete_pipeline_source_profile = Some(CompletePipelineSourceProfile::SourceObjectV1);
	profile.complete_pipeline_source_root = Some("/srv/hepta".into());
	profile.complete_pipeline_source_manifest = Some("/srv/hia-install/pipeline/build.json".into());
	profile.complete_pipeline_source_manifest_sha256 = Some("3".repeat(64));
	profile.complete_pipeline_source_cold_report = Some("/srv/hia-install/cold.json".into());
	profile.complete_pipeline_source_cold_report_sha256 = Some("4".repeat(64));
	selected
}

fn source_available() -> bool {
	if !hia_contract::ELEVEN_TOOL_CONTRACT_SELECTED {
		source_config().validate().unwrap();
		return true;
	}
	let selected = source_config();
	assert_eq!(
		selected.validate().unwrap_err().root_cause().to_string(),
		format!(
			"the {} build contract does not admit complete pipeline source profiles",
			hia_contract::BUILD_CONTRACT_PROFILE
		)
	);
	let original = prepared();
	validate_report(
		&original,
		&serde_json::to_vec(&rejected_report(&original)).unwrap(),
		0,
	)
	.unwrap();
	false
}

fn source_emission_report() -> (PreparedRequest, Value) {
	let (ordinary, report) = emission_report(
		&config(),
		"object",
		json!({"kind":"canonical", "lowering_profile":{"id":"lowering","sha256":"e".repeat(64)}}),
	);
	let mut arguments = ordinary.worker.arguments;
	arguments["verification_receipts"] = json!([{
		"id":"core-receipt", "sha256":"9".repeat(64), "uri":"hia://artifacts/core-receipt"
	}]);
	let request = prepare_request(
		&source_config(),
		"hia_emit",
		arguments,
		Path::new("/controller"),
	)
	.unwrap();
	let mut selected = rejected_report(&request);
	selected["response"] = report["response"].clone();
	let result = &mut selected["response"]["result"];
	result["complete_pipeline_source_profile"] =
		json!(CompletePipelineSourceProfile::SourceObjectV1.as_str());
	result["target_triple"] = json!("x86_64-unknown-linux-gnu");
	result["object_format"] = json!("elf");
	result["codegen_backend"] = json!("hia-native-complete-pipeline-source");
	(request, selected)
}

fn source_verification_report() -> (PreparedRequest, Value) {
	let (ordinary, report) = scoped_verification_report();
	let request = prepare_request(
		&source_config(),
		"hia_verify",
		ordinary.worker.arguments,
		Path::new("/controller"),
	)
	.unwrap();
	let mut selected = rejected_report(&request);
	selected["response"] = report["response"].clone();
	let result = &mut selected["response"]["result"];
	result["complete_pipeline_source_profile"] =
		json!(CompletePipelineSourceProfile::SourceObjectV1.as_str());
	result["target_triple"] = json!("x86_64-unknown-linux-gnu");
	result["object_format"] = json!("elf");
	(request, selected)
}

#[test]
fn complete_pipeline_selection_is_exactly_six_closed_administrator_fields() {
	let full = serde_json::to_value(source_config()).unwrap();
	for mask in 0..(1_u32 << SOURCE_FIELDS.len()) {
		let mut raw = full.clone();
		for (index, field) in SOURCE_FIELDS.iter().enumerate() {
			if mask & (1 << index) == 0 {
				raw["hia_worker"].as_object_mut().unwrap().remove(*field);
			}
		}
		let selected: RuntimeConfig = serde_json::from_value(raw).unwrap();
		let expected = mask == 0 || mask == 63 && !hia_contract::ELEVEN_TOOL_CONTRACT_SELECTED;
		assert_eq!(
			selected.validate().is_ok(),
			expected,
			"selection mask {mask}"
		);
	}
	for field in SOURCE_FIELDS {
		let mut raw = full.clone();
		raw["hia_worker"][field] = json!("");
		assert!(
			serde_json::from_value::<RuntimeConfig>(raw)
				.map_or(true, |selected| selected.validate().is_err()),
			"{field}"
		);
	}
	let mut raw = full.clone();
	raw["hia_worker"]["complete_pipeline_source_profile"] = json!("complete-pipeline-default");
	assert!(serde_json::from_value::<RuntimeConfig>(raw).is_err());
	let mut raw = full;
	raw["hia_worker"]["complete_pipeline_source_launcher"] = json!("/srv/other.py");
	assert!(serde_json::from_value::<RuntimeConfig>(raw).is_err());
}

#[test]
fn complete_pipeline_read_policy_covers_originals_and_both_fixed_executables() {
	if !source_available() {
		return;
	}
	let full = serde_json::to_value(source_config()).unwrap();
	for field in [
		"complete_pipeline_source_manifest_sha256",
		"complete_pipeline_source_cold_report_sha256",
	] {
		for value in ["a".repeat(63), "A".repeat(64), "g".repeat(64)] {
			let mut raw = full.clone();
			raw["hia_worker"][field] = json!(value);
			assert!(
				serde_json::from_value::<RuntimeConfig>(raw)
					.unwrap()
					.validate()
					.is_err(),
				"{field}"
			);
		}
	}
	for field in [
		"complete_pipeline_source_manifest",
		"complete_pipeline_source_cold_report",
	] {
		for value in [
			"relative.json",
			"/private/build.json",
			"/srv/../private/build.json",
			"/srv/hia-state/build.json",
		] {
			let mut raw = full.clone();
			raw["hia_worker"][field] = json!(value);
			assert!(
				serde_json::from_value::<RuntimeConfig>(raw)
					.unwrap()
					.validate()
					.is_err(),
				"{field}: {value}"
			);
		}
	}
	for protected in [
		"/srv/hepta",
		"/srv/hepta/tools/run_hia_complete_pipeline_source_worker.py",
		"/srv/hia-install/pipeline/build.json",
		"/srv/hia-install/pipeline/hia-workspace-compile",
		"/srv/hia-install/cold.json",
	] {
		let mut raw = full.clone();
		raw["hosts"]["worker"]["protected_path_prefixes"] = json!([protected]);
		assert!(
			serde_json::from_value::<RuntimeConfig>(raw)
				.unwrap()
				.validate()
				.is_err(),
			"{protected}"
		);
	}
	// A manifest permitted as one exact file does not permit its sibling compiler.
	let mut raw = full.clone();
	raw["hosts"]["worker"]["allowed_read_path_prefixes"] = json!([
		"/usr/bin",
		"/srv/hepta",
		"/srv/hia-state",
		"/srv/inputs",
		"/srv/hia-install/pipeline/build.json",
		"/srv/hia-install/cold.json"
	]);
	assert!(serde_json::from_value::<RuntimeConfig>(raw)
		.unwrap()
		.validate()
		.is_err());
	let mut raw = full.clone();
	raw["hia_worker"]["complete_pipeline_source_root"] = json!("/srv/hepta/other");
	assert!(serde_json::from_value::<RuntimeConfig>(raw)
		.unwrap()
		.validate()
		.is_err());
	let mut raw = full;
	raw["hia_worker"]["complete_pipeline_source_cold_report"] =
		raw["hia_worker"]["complete_pipeline_source_manifest"].clone();
	assert!(serde_json::from_value::<RuntimeConfig>(raw)
		.unwrap()
		.validate()
		.is_err());
}

#[test]
fn complete_pipeline_selection_excludes_helpers_producers_and_worker_releases() {
	let full = serde_json::to_value(source_config()).unwrap();
	let alternatives = [
		native_config(),
		selfhost_config(),
		shared_selfhost_config(),
		executing_shared_selfhost_config(),
		leaf_selfhost_config(false),
		typed_workspace_config(),
	];
	for alternative in alternatives {
		let mut mixed = serde_json::to_value(alternative).unwrap();
		for field in SOURCE_FIELDS {
			mixed["hia_worker"][field] = full["hia_worker"][field].clone();
		}
		assert!(serde_json::from_value::<RuntimeConfig>(mixed)
			.unwrap()
			.validate()
			.is_err());
	}
	for (field, value) in [
		(
			"hosted_scalar_object_profile",
			json!(HostedScalarObjectProfile::MacosArm64ScalarV1.as_str()),
		),
		(
			"hosted_scalar_object_owner_profile",
			json!(HostedScalarObjectOwnerProfile::NativeLoweringV1.as_str()),
		),
		(
			"hosted_scalar_object_proof_profile",
			json!(HostedScalarObjectProofProfile::SuppliedObjectSemanticsV1.as_str()),
		),
		("worker_release_manifest", json!("/srv/release.json")),
		("worker_release_sha256", json!("a".repeat(64))),
		("worker_release_ledger_config", json!("/srv/ledger.json")),
		("worker_release_ledger_sha256", json!("b".repeat(64))),
	] {
		let mut mixed = full.clone();
		mixed["hia_worker"][field] = value;
		assert!(
			serde_json::from_value::<RuntimeConfig>(mixed)
				.unwrap()
				.validate()
				.is_err(),
			"{field}"
		);
	}
}

#[test]
fn complete_pipeline_absence_preserves_legacy_serialization_and_launch_bytes() {
	for original in [
		config(),
		native_config(),
		selfhost_config(),
		shared_selfhost_config(),
		executing_shared_selfhost_config(),
	] {
		let raw = serde_json::to_value(&original).unwrap();
		assert!(SOURCE_FIELDS
			.iter()
			.all(|field| raw["hia_worker"].get(*field).is_none()));
		let mut explicit_none = raw.clone();
		for field in SOURCE_FIELDS {
			explicit_none["hia_worker"][field] = Value::Null;
		}
		let explicit_none: RuntimeConfig = serde_json::from_value(explicit_none).unwrap();
		assert_eq!(serde_json::to_value(&explicit_none).unwrap(), raw);
		let first = prepare_request(
			&original,
			"hia_artifact",
			artifact_request("same bytes"),
			Path::new("/controller"),
		)
		.unwrap();
		let second = prepare_request(
			&explicit_none,
			"hia_artifact",
			artifact_request("same bytes"),
			Path::new("/controller"),
		)
		.unwrap();
		assert_eq!(
			serde_json::to_value(&first).unwrap(),
			serde_json::to_value(&second).unwrap()
		);
		assert_eq!(
			&first.params.args[..5],
			["-B", "-E", "-s", "-m", "hepta.hia_agent_worker"]
		);
		assert!(!first
			.params
			.args
			.iter()
			.any(|arg| arg.contains("complete-pipeline")));
	}
}

#[test]
fn complete_pipeline_fixed_isolated_launcher_and_pins_bind_the_original_owner() {
	if !source_available() {
		return;
	}
	let arguments = artifact_request("same request");
	let original = prepare_request(
		&config(),
		"hia_artifact",
		arguments.clone(),
		Path::new("/controller"),
	)
	.unwrap();
	let selected = prepare_request(
		&source_config(),
		"hia_artifact",
		arguments.clone(),
		Path::new("/controller"),
	)
	.unwrap();
	let repeated = prepare_request(
		&source_config(),
		"hia_artifact",
		arguments.clone(),
		Path::new("/controller"),
	)
	.unwrap();
	assert_eq!(
		serde_json::to_value(&selected).unwrap(),
		serde_json::to_value(&repeated).unwrap()
	);
	assert_eq!(
		selected.params.idempotency_key,
		original.params.idempotency_key
	);
	assert_ne!(
		selected.worker.request_sha256,
		original.worker.request_sha256
	);
	assert_ne!(
		selected.worker.profile_sha256,
		original.worker.profile_sha256
	);
	assert_eq!(
		&selected.params.args[..3],
		[
			"-I",
			"-B",
			"/srv/hepta/tools/run_hia_complete_pipeline_source_worker.py"
		]
	);
	assert_eq!(selected.params.cwd.as_deref(), Some("/srv/hepta"));
	let raw = serde_json::to_value(source_config()).unwrap();
	for field in SOURCE_FIELDS {
		let flag = format!("--{}", field.replace('_', "-"));
		assert!(selected
			.params
			.args
			.windows(2)
			.any(|pair| pair[0] == flag && pair[1] == raw["hia_worker"][field].as_str().unwrap()));
	}
	assert_eq!(selected.params.env, original.params.env);
	assert!(!selected.params.args.iter().any(|arg| arg == "-m"
		|| arg.starts_with("--native-helpers")
		|| arg.starts_with("--selfhost-")));
	selected
		.validate_frozen("hia_artifact", &arguments)
		.unwrap();
	let mut altered = selected.clone();
	altered.params.args[2] = "/srv/hepta/tools/other.py".into();
	assert!(altered.validate_frozen("hia_artifact", &arguments).is_err());
	for field in [
		"complete_pipeline_source_manifest_sha256",
		"complete_pipeline_source_cold_report_sha256",
	] {
		let mut changed = raw.clone();
		changed["hia_worker"][field] = json!("f".repeat(64));
		let changed: RuntimeConfig = serde_json::from_value(changed).unwrap();
		let changed = prepare_request(
			&changed,
			"hia_artifact",
			arguments.clone(),
			Path::new("/controller"),
		)
		.unwrap();
		assert_eq!(
			selected.params.idempotency_key,
			changed.params.idempotency_key
		);
		assert_ne!(selected.params.stdin, changed.params.stdin);
		assert_ne!(
			selected.worker.profile_sha256,
			changed.worker.profile_sha256
		);
		assert_ne!(
			crate::mcp::runtime::jobs::request_digest(&selected.params).unwrap(),
			crate::mcp::runtime::jobs::request_digest(&changed.params).unwrap()
		);
	}
}

#[test]
fn complete_pipeline_preflight_refusals_keep_typed_diagnostics_and_no_operation() {
	let selected = source_config();
	let candidate = json!({
		"catalog_sha256":hia_contract::catalog_sha256(), "request_key":"source-scope",
		"context":{"id":"context", "sha256":"a".repeat(64)},
		"change":{"kind":"import", "format":"hia-asm.v1",
			"source":{"id":"input", "sha256":"c".repeat(64), "uri":"hia://artifacts/input"}}
	});
	let mut cases = vec![
		("hia_candidate", candidate.clone()),
		("hia_verify", c703_supplied_object_arguments(true)),
		("hia_emit", c703_scenario_arguments("hia_emit")),
		("hia_evaluate", c703_scenario_arguments("hia_evaluate")),
		("hia_adopt", c703_scenario_arguments("hia_adopt")),
		("hia_rollback", c703_scenario_arguments("hia_rollback")),
	];
	if !hia_contract::ELEVEN_TOOL_CONTRACT_SELECTED {
		let mut asm_v2 = candidate;
		asm_v2["change"]["format"] = json!("hia-asm.v2");
		cases.push(("hia_candidate", asm_v2));
	}
	for (tool, arguments) in cases {
		hia_contract::validate_input(tool, &arguments).unwrap();
		prepare_request(&config(), tool, arguments.clone(), Path::new("/controller")).unwrap();
		let error = prepare_request(&selected, tool, arguments.clone(), Path::new("/controller"))
			.unwrap_err();
		let expected = if hia_contract::ELEVEN_TOOL_CONTRACT_SELECTED {
			"HIA_ADMISSION_REFUSED"
		} else {
			"E_HIA_COMPLETE_PIPELINE_PROFILE"
		};
		let response = admission_failure(tool, &arguments, &selected, &error).unwrap();
		assert_eq!(response["error"]["code"], expected, "{tool}");
		assert_eq!(response["error"]["phase"], "runtime_admission");
		assert_eq!(response["error"]["retry_action"], "correct_input");
		assert!(response.get("operation").is_none());
		assert!(response.get("result").is_none());
		let generic = anyhow::Error::msg(error.to_string());
		assert_eq!(
			admission_failure(tool, &arguments, &selected, &generic).unwrap()["error"]["code"],
			"HIA_ADMISSION_REFUSED"
		);
		assert_eq!(
			admission_failure(
				tool,
				&arguments,
				&selected,
				&error.context("request admission")
			)
			.unwrap()["error"]["code"],
			expected
		);
		let mut stale = arguments;
		stale["catalog_sha256"] = json!("f".repeat(64));
		let error =
			prepare_request(&selected, tool, stale.clone(), Path::new("/controller")).unwrap_err();
		assert_eq!(
			admission_failure(tool, &stale, &selected, &error).unwrap()["error"]["code"],
			"HIA_CATALOG_CHANGED"
		);
	}
}

#[test]
fn complete_pipeline_scope_includes_compile_context_import_and_object_only() {
	let profile = source_config().hia_worker.unwrap();
	for (tool, arguments) in [
		("hia_context", json!({"baseline_program":null})),
		("hia_inspect", json!({"view":"summary"})),
		(
			"hia_candidate",
			json!({"change":{"kind":"import","format":"core-json"}}),
		),
		(
			"hia_verify",
			json!({"subject":{"kind":"core"},"claims":["core_admission"],"base_program":null}),
		),
		(
			"hia_emit",
			json!({"output_kind":"object","codegen":{"kind":"canonical"},"verification_receipts":[{"id":"original"}]}),
		),
	] {
		validate_complete_pipeline_request_scope(tool, &arguments, &profile).unwrap();
	}
	for (tool, arguments) in [
		("hia_context", json!({"baseline_program":{"id":"baseline"}})),
		("hia_inspect", json!({"view":"lowering"})),
		("hia_slot_status", json!({})),
		(
			"hia_candidate",
			json!({"change":{"kind":"patch","format":"core-json"}}),
		),
		(
			"hia_candidate",
			json!({"change":{"kind":"import","format":"core-workspace-json.v1"}}),
		),
		(
			"hia_verify",
			json!({"subject":{"kind":"core"},"claims":["core_admission"],"base_program":{"id":"base"}}),
		),
		(
			"hia_verify",
			json!({"subject":{"kind":"core"},"claims":["encoding_check"],"base_program":null}),
		),
		(
			"hia_emit",
			json!({"output_kind":"executable","codegen":{"kind":"canonical"},"verification_receipts":[{}]}),
		),
		(
			"hia_emit",
			json!({"output_kind":"object","codegen":{"kind":"agent_plan"},"verification_receipts":[{}]}),
		),
		(
			"hia_emit",
			json!({"output_kind":"object","codegen":{"kind":"canonical"},"verification_receipts":[]}),
		),
	] {
		assert!(
			validate_complete_pipeline_request_scope(tool, &arguments, &profile).is_err(),
			"{tool}"
		);
		assert!(
			validate_result_bindings(
				tool,
				&arguments,
				&json!({"status":"completed","result":{}}),
				&profile
			)
			.is_err(),
			"{tool}"
		);
	}
}

#[test]
fn complete_pipeline_emission_requires_exact_selected_marker_and_false_execution_flags() {
	if !source_available() {
		return;
	}
	let (request, report) = source_emission_report();
	hia_contract::validate_output("hia_emit", &report["response"]).unwrap();
	validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
	for (field, value) in [
		("complete_pipeline_source_profile", Value::Null),
		("complete_pipeline_source_profile", json!("other")),
		("target_triple", json!("aarch64-linux-android")),
		("object_format", json!("ELF64")),
		("codegen_backend", json!("hia-direct")),
		("linker_used", json!(true)),
		("native_execution_observed", json!(true)),
		("adopted", json!(true)),
		("llvm_codegen_used", json!(true)),
		("external_assembler_used", json!(true)),
	] {
		let mut changed = report.clone();
		changed["response"]["result"][field] = value;
		assert!(
			validate_result_bindings(
				"hia_emit",
				&request.worker.arguments,
				&changed["response"],
				&request.profile
			)
			.is_err(),
			"{field}"
		);
		assert!(
			validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err(),
			"{field}"
		);
	}
	validate_report(
		&request,
		&serde_json::to_vec(&rejected_report(&request)).unwrap(),
		0,
	)
	.unwrap();
	let ordinary = prepare_request(
		&config(),
		"hia_emit",
		request.worker.arguments.clone(),
		Path::new("/controller"),
	)
	.unwrap();
	let mut transferred = rejected_report(&ordinary);
	transferred["response"] = report["response"].clone();
	hia_contract::validate_output("hia_emit", &transferred["response"]).unwrap();
	assert!(validate_report(&ordinary, &serde_json::to_vec(&transferred).unwrap(), 0).is_err());
	let (_, ordinary_report) = emission_report(
		&config(),
		"object",
		json!({"kind":"canonical","lowering_profile":{"id":"lowering","sha256":"e".repeat(64)}}),
	);
	assert!(validate_result_bindings(
		"hia_emit",
		&request.worker.arguments,
		&ordinary_report["response"],
		&request.profile
	)
	.is_err());
}

#[test]
fn complete_pipeline_verification_retains_core_only_subject_and_checker_binding() {
	if !source_available() {
		return;
	}
	let (request, report) = source_verification_report();
	hia_contract::validate_output("hia_verify", &report["response"]).unwrap();
	validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
	for pointer in [
		"/response/result/complete_pipeline_source_profile",
		"/response/result/target_triple",
		"/response/result/object_format",
		"/response/result/checks/0/checker/method",
		"/response/result/checks/0/checker/installation/backend_sha256",
	] {
		let mut changed = report.clone();
		*changed.pointer_mut(pointer).unwrap() = json!("changed");
		assert!(
			validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err(),
			"{pointer}"
		);
	}
	let (ordinary, _) = scoped_verification_report();
	let mut transferred = rejected_report(&ordinary);
	transferred["response"] = report["response"].clone();
	hia_contract::validate_output("hia_verify", &transferred["response"]).unwrap();
	assert!(validate_report(&ordinary, &serde_json::to_vec(&transferred).unwrap(), 0).is_err());
	for tool in [
		"hia_artifact",
		"hia_candidate",
		"hia_context",
		"hia_inspect",
	] {
		let response = json!({"status":"completed","result":{
			"complete_pipeline_source_profile":CompletePipelineSourceProfile::SourceObjectV1.as_str()
		}});
		assert!(
			validate_result_bindings(tool, &json!({}), &response, &request.profile).is_err(),
			"{tool}"
		);
		assert!(
			validate_result_bindings(tool, &json!({}), &response, &ordinary.profile).is_err(),
			"{tool}"
		);
	}
}

#[test]
fn complete_pipeline_administrator_selection_is_never_a_tool_input() {
	let full = serde_json::to_value(source_config()).unwrap();
	for field in SOURCE_FIELDS {
		let mut arguments = artifact_request("raw input");
		arguments[field] = full["hia_worker"][field].clone();
		assert!(
			hia_contract::validate_input("hia_artifact", &arguments).is_err(),
			"{field}"
		);
		assert!(prepare_request(
			&config(),
			"hia_artifact",
			arguments,
			Path::new("/controller")
		)
		.is_err());
	}
}

#[cfg(not(any(hia_c703_native_contract, hia_native_collection_contract)))]
#[test]
fn complete_pipeline_fields_cannot_extend_all_reviewed_historical_owners() {
	for digest in [
		hia_contract::RETAINED_EF881_SHA256,
		hia_contract::RETAINED_ECBA_SHA256,
		hia_contract::RETAINED_967184_SHA256,
	] {
		let contract = ContractView::for_retained_owner(digest).unwrap();
		for field in SOURCE_FIELDS {
			let original = prepare_request(
				&config(),
				"hia_artifact",
				artifact_request("retained"),
				Path::new("/controller"),
			)
			.unwrap();
			let mut raw = serde_json::to_value(&original.profile).unwrap();
			raw["catalog_sha256"] = json!(digest);
			raw[field] =
				serde_json::to_value(source_config()).unwrap()["hia_worker"][field].clone();
			let mut historical = original;
			historical.profile = serde_json::from_value(raw).unwrap();
			historical.worker.catalog_sha256 = digest.into();
			historical.worker.arguments["catalog_sha256"] = json!(digest);
			historical.worker.profile_sha256 =
				sha256(&canonical(&serde_json::to_value(&historical.profile).unwrap()).unwrap());
			let arguments = historical.worker.arguments.clone();
			let error = historical
				.validate_frozen_with_contract("hia_artifact", &arguments, contract)
				.unwrap_err();
			assert_eq!(error.root_cause().to_string(),
				"historical HIA owner introduced a complete pipeline source profile absent from its reviewed catalogue", "{digest}: {field}");
		}
	}
}
