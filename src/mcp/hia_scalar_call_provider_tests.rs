// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Provider admission and terminal binding controls, not native/MCP execution evidence.
//!
//! Synthetic envelopes exercise the actual Rust provider and registered catalogue.
//! Real worker proofs, loaded-byte observations and MCP owner replay are separate gates.

use super::*;

const PROFILE: &str = "scalar-call-loaded-execution-v1";

fn operator_config() -> RuntimeConfig {
	let mut config = config();
	let host = config.hosts.get_mut("worker").unwrap();
	host.execution_mode = crate::mcp::runtime::config::ExecutionMode::Operator;
	host.allow_job_network = true;
	host.allowed_cwd_prefixes.clear();
	config
}

fn scalar_config() -> RuntimeConfig {
	let mut config = operator_config();
	config
		.hia_worker
		.as_mut()
		.unwrap()
		.scalar_call_execution_profile = Some(ScalarCallExecutionProfile::LoadedExecutionV1);
	config
}

fn scalar_available() -> bool {
	if hia_contract::C703_CONTRACT_SELECTED {
		assert_eq!(
			scalar_config()
				.validate()
				.unwrap_err()
				.root_cause()
				.to_string(),
			"the c703-native-v1 build contract does not admit scalar-call execution profiles"
		);
		false
	} else {
		scalar_config().validate().unwrap();
		true
	}
}

fn scalar_execution_report(tool: &str) -> (PreparedRequest, Value) {
	let (request, mut report) = execution_scope_report(&scalar_config(), tool);
	report["response"]["result"]["scalar_call_execution_profile"] = json!(PROFILE);
	(request, report)
}

fn scalar_proof_report(selected: bool) -> (PreparedRequest, Value) {
	let (original, old) = scoped_verification_report();
	let mut arguments = original.worker.arguments;
	arguments["subject"] = json!({
		"kind":"native_artifact",
		"backend_profile":{"id":"backend","sha256":"2".repeat(64)},
		"native_artifact":{"id":"image","sha256":"3".repeat(64),"uri":"hia://artifacts/image"},
		"build_receipt":{"id":"build","sha256":"4".repeat(64),"uri":"hia://artifacts/build"}
	});
	arguments["claims"] = json!(["lowering_refinement"]);
	let config = if selected { scalar_config() } else { config() };
	let request =
		prepare_request(&config, "hia_verify", arguments, Path::new("/controller")).unwrap();
	let mut report = rejected_report(&request);
	report["response"] = old["response"].clone();
	let result = &mut report["response"]["result"];
	result["subject"] = request.worker.arguments["subject"].clone();
	let check = &mut result["checks"][0];
	for (name, value) in request.worker.arguments["subject"].as_object().unwrap() {
		check["subject"][name] = value.clone();
	}
	check["claim"] = json!("lowering_refinement");
	check["property"]["id"] = json!("lowering_refinement");
	check["checker"]["method"] = json!(SCALAR_CALL_REFINEMENT_METHOD);
	check["checker"]["name"] = json!(SCALAR_CALL_REFINEMENT_CHECKER);
	(request, report)
}

#[test]
fn scalar_call_selection_is_one_closed_operator_field() {
	let full = serde_json::to_value(scalar_config()).unwrap();
	for invalid in [
		json!(""),
		json!("scalar-call-loaded-execution-v2"),
		json!(true),
		json!({}),
	] {
		let mut raw = full.clone();
		raw["hia_worker"]["scalar_call_execution_profile"] = invalid;
		assert!(serde_json::from_value::<RuntimeConfig>(raw).is_err());
	}
	let mut unknown = full;
	unknown["hia_worker"]["scalar_call_execution_launcher"] = json!("/srv/other.py");
	assert!(serde_json::from_value::<RuntimeConfig>(unknown).is_err());
	if !scalar_available() {
		return;
	}
	let mut isolated = config();
	isolated
		.hia_worker
		.as_mut()
		.unwrap()
		.scalar_call_execution_profile = Some(ScalarCallExecutionProfile::LoadedExecutionV1);
	assert_eq!(
		isolated.validate().unwrap_err().root_cause().to_string(),
		"HIA scalar-call execution requires an explicit operator host"
	);
	for (field, value) in [("allow_execute", false), ("allow_write", false)] {
		let mut raw = serde_json::to_value(scalar_config()).unwrap();
		raw["hosts"]["worker"][field] = json!(value);
		assert!(serde_json::from_value::<RuntimeConfig>(raw)
			.unwrap()
			.validate()
			.is_err());
	}
}

#[test]
fn scalar_call_selection_refuses_partial_and_complete_other_authorities() {
	if !scalar_available() {
		return;
	}
	let alternatives = [
		("native_helpers_manifest", json!("")),
		("native_helpers_sha256", json!("a".repeat(64))),
		("selfhost_compiler_manifest", json!("/srv/compiler.json")),
		("selfhost_compiler_sha256", json!("b".repeat(64))),
		(
			"selfhost_delivery_profile",
			json!(SELFHOST_SCALAR_SHARED_DELIVERY),
		),
		(
			"selfhost_execution_profile",
			json!(SELFHOST_SCALAR_SHARED_EXECUTION),
		),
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
		(
			"typed_scalar_workspace_profile",
			json!(TypedScalarWorkspaceProfile::ThreeOwnerElfV1.as_str()),
		),
		(
			"typed_scalar_workspace_graph_manifest",
			json!("/srv/graph.json"),
		),
		(
			"complete_pipeline_source_profile",
			json!(CompletePipelineSourceProfile::SourceObjectV1.as_str()),
		),
		("complete_pipeline_source_root", json!("/srv/hepta")),
		("worker_release_manifest", json!("/srv/release.json")),
		("worker_release_sha256", json!("c".repeat(64))),
		("worker_release_ledger_config", json!("/srv/ledger.json")),
		("worker_release_ledger_sha256", json!("d".repeat(64))),
	];
	for (field, value) in alternatives {
		let mut raw = serde_json::to_value(scalar_config()).unwrap();
		raw["hia_worker"][field] = value;
		let mixed: RuntimeConfig = serde_json::from_value(raw).unwrap();
		let error =
			validate_scalar_call_execution_selection(&mixed, mixed.hia_worker.as_ref().unwrap())
				.unwrap_err();
		assert_eq!(
			error.to_string(),
			"HIA scalar-call execution excludes other helpers, producers and Worker releases",
			"{field}"
		);
		assert!(mixed.validate().is_err(), "{field}");
	}
	for mut mixed in [
		native_config(),
		selfhost_config(),
		executing_shared_selfhost_config(),
		leaf_selfhost_config(false),
		typed_workspace_config(),
	] {
		let host = mixed.hosts.get_mut("worker").unwrap();
		host.execution_mode = crate::mcp::runtime::config::ExecutionMode::Operator;
		host.allow_job_network = true;
		host.allowed_cwd_prefixes.clear();
		mixed
			.hia_worker
			.as_mut()
			.unwrap()
			.scalar_call_execution_profile = Some(ScalarCallExecutionProfile::LoadedExecutionV1);
		assert!(mixed.validate().is_err());
	}
}

#[test]
fn absent_scalar_call_selection_preserves_profile_launch_and_durable_bytes() {
	for original in [
		config(),
		native_config(),
		selfhost_config(),
		executing_shared_selfhost_config(),
	] {
		let raw = serde_json::to_value(&original).unwrap();
		assert!(raw["hia_worker"]
			.get("scalar_call_execution_profile")
			.is_none());
		let mut explicit_none = raw.clone();
		explicit_none["hia_worker"]["scalar_call_execution_profile"] = Value::Null;
		let explicit_none: RuntimeConfig = serde_json::from_value(explicit_none).unwrap();
		assert_eq!(serde_json::to_value(&explicit_none).unwrap(), raw);
		let first = prepare_request(
			&original,
			"hia_artifact",
			artifact_request("unchanged"),
			Path::new("/controller"),
		)
		.unwrap();
		let second = prepare_request(
			&explicit_none,
			"hia_artifact",
			artifact_request("unchanged"),
			Path::new("/controller"),
		)
		.unwrap();
		assert_eq!(
			serde_json::to_value(&first).unwrap(),
			serde_json::to_value(&second).unwrap()
		);
		assert!(!first
			.params
			.args
			.iter()
			.any(|arg| arg.contains("scalar-call-execution")));
	}
}

#[test]
fn scalar_call_fixed_launcher_preserves_original_owner_and_all_installation_pins() {
	if !scalar_available() {
		return;
	}
	let arguments = artifact_request("source");
	let original = prepare_request(
		&operator_config(),
		"hia_artifact",
		arguments.clone(),
		Path::new("/controller"),
	)
	.unwrap();
	let selected = prepare_request(
		&scalar_config(),
		"hia_artifact",
		arguments.clone(),
		Path::new("/controller"),
	)
	.unwrap();
	let repeated = prepare_request(
		&scalar_config(),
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
		selected.worker.profile_sha256,
		original.worker.profile_sha256
	);
	assert_ne!(
		selected.worker.request_sha256,
		original.worker.request_sha256
	);
	assert_eq!(selected.params.env, original.params.env);
	assert_eq!(
		&selected.params.args[..5],
		["-B", "-E", "-s", "-m", "hepta.hia_agent_worker"]
	);
	assert_eq!(
		selected
			.params
			.args
			.iter()
			.filter(|arg| arg.as_str() == "--scalar-call-execution-profile")
			.count(),
		1
	);
	assert!(selected
		.params
		.args
		.windows(2)
		.any(|pair| pair == ["--scalar-call-execution-profile", PROFILE]));
	for (flag, digest) in [
		("--expected-worker-sha256", &selected.profile.worker_sha256),
		(
			"--expected-backend-sha256",
			&selected.profile.backend_sha256,
		),
		(
			"--expected-catalog-sha256",
			&selected.profile.catalog_sha256,
		),
	] {
		assert!(selected
			.params
			.args
			.windows(2)
			.any(|pair| pair[0] == flag && &pair[1] == digest));
	}
	assert!(!selected
		.params
		.env
		.keys()
		.any(|key| key.starts_with("HEPTA_HIA_")));
	selected
		.validate_frozen("hia_artifact", &arguments)
		.unwrap();
	let mut changed = selected;
	let index = changed
		.params
		.args
		.iter()
		.position(|arg| arg == PROFILE)
		.unwrap();
	changed.params.args[index] = "scalar-call-loaded-execution-v2".into();
	assert!(changed.validate_frozen("hia_artifact", &arguments).is_err());
}

#[test]
fn scalar_call_authority_is_not_a_public_tool_argument() {
	for tool in ["hia_artifact", "hia_describe"] {
		let mut arguments = if tool == "hia_artifact" {
			artifact_request("source")
		} else {
			json!({"section":"manifest"})
		};
		arguments["scalar_call_execution_profile"] = json!(PROFILE);
		assert!(hia_contract::validate_input(tool, &arguments).is_err());
		assert!(prepare_request(&config(), tool, arguments, Path::new("/controller")).is_err());
	}
}

#[test]
fn scalar_call_completed_execution_requires_its_exact_marker_without_selfhost_promotion() {
	if !scalar_available() {
		return;
	}
	for tool in ["hia_evaluate", "hia_adopt"] {
		let (selected, report) = scalar_execution_report(tool);
		validate_report(&selected, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
		for value in [Value::Null, json!("scalar-call-loaded-execution-v2")] {
			let mut bad = report.clone();
			bad["response"]["result"]["scalar_call_execution_profile"] = value;
			assert!(validate_report(&selected, &serde_json::to_vec(&bad).unwrap(), 0).is_err());
		}
		let mut missing = report.clone();
		missing["response"]["result"]
			.as_object_mut()
			.unwrap()
			.remove("scalar_call_execution_profile");
		hia_contract::validate_output(tool, &missing["response"]).unwrap();
		assert!(validate_report(&selected, &serde_json::to_vec(&missing).unwrap(), 0).is_err());
		let mut mixed = report;
		mixed["response"]["result"]["selfhost_execution_profile"] =
			json!(SELFHOST_SCALAR_SHARED_EXECUTION);
		assert!(hia_contract::validate_output(tool, &mixed["response"]).is_err());
		assert!(validate_result_bindings(
			tool,
			&selected.worker.arguments,
			&mixed["response"],
			&selected.profile
		)
		.is_err());
		let (ordinary, mut unselected) = execution_scope_report(&config(), tool);
		unselected["response"]["result"]["scalar_call_execution_profile"] = json!(PROFILE);
		hia_contract::validate_output(tool, &unselected["response"]).unwrap();
		assert!(validate_report(&ordinary, &serde_json::to_vec(&unselected).unwrap(), 0).is_err());
		validate_report(
			&selected,
			&serde_json::to_vec(&rejected_report(&selected)).unwrap(),
			0,
		)
		.unwrap();
	}
}

#[test]
fn scalar_call_marker_has_no_scope_on_other_completed_tools() {
	let profile = scalar_config().hia_worker.unwrap();
	for tool in [
		"hia_artifact",
		"hia_context",
		"hia_candidate",
		"hia_emit",
		"hia_verify",
		"hia_read",
		"hia_inspect",
		"hia_describe",
		"hia_resource_read",
		"hia_rollback",
		"hia_slot_status",
	] {
		let response =
			json!({"status":"completed","result":{"scalar_call_execution_profile":PROFILE}});
		for selected in [&profile, &config().hia_worker.unwrap()] {
			let error =
				validate_result_bindings(tool, &json!({}), &response, selected).unwrap_err();
			assert!(
				error.to_string().contains("outside evaluation or adoption"),
				"{tool}"
			);
		}
	}
}

#[test]
fn scalar_call_execution_keeps_artifact_epoch_and_installation_bindings() {
	if !scalar_available() {
		return;
	}
	for (tool, pointer, value) in [
		(
			"hia_evaluate",
			"/response/result/baseline_artifact/sha256",
			json!("e".repeat(64)),
		),
		(
			"hia_adopt",
			"/response/result/active_artifact/sha256",
			json!("e".repeat(64)),
		),
		("hia_adopt", "/response/result/current/epoch", json!("11")),
		(
			"hia_adopt",
			"/response/result/current/generation",
			json!("7"),
		),
		("hia_evaluate", "/backend_sha256", json!("e".repeat(64))),
		("hia_evaluate", "/profile_sha256", json!("f".repeat(64))),
	] {
		let (request, mut report) = scalar_execution_report(tool);
		validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
		*report.pointer_mut(pointer).unwrap() = value;
		assert!(
			validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).is_err(),
			"{pointer}"
		);
	}
}

#[test]
fn scalar_call_emission_remains_canonical_shared_and_unexecuted() {
	if !scalar_available() {
		return;
	}
	let (request, mut report) = emission_report(
		&scalar_config(),
		"shared",
		json!({"kind":"canonical","lowering_profile":{"id":"lowering","sha256":"e".repeat(64)}}),
	);
	report["response"]["result"]["linker_used"] = json!(true);
	validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
	for field in [
		"native_execution_observed",
		"adopted",
		"llvm_codegen_used",
		"external_assembler_used",
		"linker_used",
	] {
		let mut changed = report.clone();
		changed["response"]["result"][field] = json!(field != "linker_used");
		assert!(
			validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err(),
			"{field}"
		);
	}
	for kind in ["object", "executable"] {
		let mut arguments = request.worker.arguments.clone();
		arguments["output_kind"] = json!(kind);
		assert!(validate_result_bindings(
			"hia_emit",
			&arguments,
			&report["response"],
			&request.profile
		)
		.is_err());
	}
	let mut arguments = request.worker.arguments.clone();
	arguments["codegen"]["kind"] = json!("agent_plan");
	assert!(validate_result_bindings(
		"hia_emit",
		&arguments,
		&report["response"],
		&request.profile
	)
	.is_err());
}

#[test]
fn scalar_call_refinement_keeps_exact_checker_native_subject_and_original_proof_selection() {
	if !scalar_available() {
		return;
	}
	let (request, report) = scalar_proof_report(true);
	validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
	assert_eq!(
		report["response"]["result"]["checks"][0]["checker"]["native_selection_sha256"],
		"6604a2c95cdcabf1c136d786b1d10dea92eacea91e53a930d35507608dc785b6"
	);
	for pointer in [
		"/response/result/checks/0/checker/name",
		"/response/result/checks/0/checker/method",
		"/response/result/checks/0/checker/installation/backend_sha256",
		"/response/result/checks/0/checker/native_selection_sha256",
		"/response/result/checks/0/subject/native_artifact/sha256",
		"/response/result/checks/0/subject/build_receipt/sha256",
	] {
		let mut changed = report.clone();
		*changed.pointer_mut(pointer).unwrap() = json!("f".repeat(64));
		assert!(
			validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err(),
			"{pointer}"
		);
	}
	// This proof method predates the execution capability. Unselected proof
	// inspection still has its old meaning and never supplies an execution marker.
	let (ordinary, old_proof) = scalar_proof_report(false);
	validate_report(&ordinary, &serde_json::to_vec(&old_proof).unwrap(), 0).unwrap();
	assert!(old_proof["response"]["result"]
		.get("scalar_call_execution_profile")
		.is_none());
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn scalar_call_profile_cannot_be_added_to_any_reviewed_historical_owner() {
	for digest in [
		hia_contract::RETAINED_EF881_SHA256,
		hia_contract::RETAINED_ECBA_SHA256,
		hia_contract::RETAINED_967184_SHA256,
		COMPLETE_PIPELINE_SOURCE_V1_CATALOG_SHA256,
	] {
		let contract = ContractView::for_retained_owner(digest).unwrap();
		if contract.is_current() {
			// The adapter must be integrated with the new catalogue before this
			// last case becomes a historical-owner check.
			assert_eq!(digest, hia_contract::catalog_sha256());
			continue;
		}
		let mut historical = prepared();
		historical.profile.scalar_call_execution_profile =
			Some(ScalarCallExecutionProfile::LoadedExecutionV1);
		let arguments = historical.worker.arguments.clone();
		let error = historical
			.validate_frozen_with_contract("hia_describe", &arguments, contract)
			.unwrap_err();
		assert_eq!(error.to_string(),
			"historical HIA owner introduced a scalar-call execution profile absent from its reviewed catalogue");
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn retained_complete_source_owners_keep_only_their_original_capability() {
	for digest in [
		COMPLETE_PIPELINE_SOURCE_V1_CATALOG_SHA256,
		hia_contract::RETAINED_EBE_SHA256,
		hia_contract::RETAINED_6B680_SHA256,
	] {
		let mut config = config();
		let profile = config.hia_worker.as_mut().unwrap();
		profile.complete_pipeline_source_profile =
			Some(CompletePipelineSourceProfile::SourceObjectV1);
		profile.complete_pipeline_source_root = Some("/srv/hepta".into());
		profile.complete_pipeline_source_manifest =
			Some("/srv/hia-install/pipeline/build.json".into());
		profile.complete_pipeline_source_manifest_sha256 = Some("3".repeat(64));
		profile.complete_pipeline_source_cold_report = Some("/srv/hia-install/cold.json".into());
		profile.complete_pipeline_source_cold_report_sha256 = Some("4".repeat(64));
		let mut original = prepare_request(
			&config,
			"hia_artifact",
			artifact_request("retained source"),
			Path::new("/controller"),
		)
		.unwrap();
		let contract = ContractView::for_retained_owner(digest).unwrap();
		original.profile.catalog_sha256 = digest.into();
		original.worker.catalog_sha256 = digest.into();
		original.worker.arguments["catalog_sha256"] = json!(digest);
		original.worker.profile_sha256 =
			sha256(&canonical(&serde_json::to_value(&original.profile).unwrap()).unwrap());
		let body = json!({"schema":original.worker.schema,"tool":original.worker.tool,
		"arguments":original.worker.arguments,"profile_sha256":original.worker.profile_sha256,
		"catalog_sha256":digest});
		original.worker.request_sha256 = sha256(&canonical(&body).unwrap());
		let arguments = original.worker.arguments.clone();
		let key = original.params.idempotency_key.clone().unwrap();
		original.params = process_params(
			&original.profile,
			&original.worker,
			&sha256(&canonical(&arguments).unwrap()),
			&key,
		)
		.unwrap();
		original
			.validate_frozen_with_contract("hia_artifact", &arguments, contract)
			.unwrap();
		validate_report_with_contract(
			contract,
			&original,
			&serde_json::to_vec(&rejected_report(&original)).unwrap(),
			0,
		)
		.unwrap();
		for older in [
			hia_contract::RETAINED_EF881_SHA256,
			hia_contract::RETAINED_ECBA_SHA256,
			hia_contract::RETAINED_967184_SHA256,
		] {
			let error = original
				.validate_frozen_with_contract(
					"hia_artifact",
					&arguments,
					ContractView::for_retained_owner(older).unwrap(),
				)
				.unwrap_err();
			assert!(error
				.to_string()
				.contains("complete pipeline source profile absent"));
		}
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn retained_scalar_owners_replay_their_original_bound_proof() {
	for digest in [
		hia_contract::RETAINED_EBE_SHA256,
		hia_contract::RETAINED_6B680_SHA256,
	] {
		retained_scalar_owner_replays_its_original_bound_proof(digest);
	}
}

#[cfg(not(hia_c703_native_contract))]
fn retained_scalar_owner_replays_its_original_bound_proof(digest: &str) {
	let (mut original, previous_report) = scalar_proof_report(true);
	let contract = ContractView::for_retained_owner(digest).unwrap();
	assert!(!contract.is_current());
	original.profile.catalog_sha256 = digest.into();
	original.worker.catalog_sha256 = digest.into();
	original.worker.arguments["catalog_sha256"] = json!(digest);
	original.worker.profile_sha256 =
		sha256(&canonical(&serde_json::to_value(&original.profile).unwrap()).unwrap());
	let body = json!({"schema":original.worker.schema,"tool":original.worker.tool,
		"arguments":original.worker.arguments,"profile_sha256":original.worker.profile_sha256,
		"catalog_sha256":digest});
	original.worker.request_sha256 = sha256(&canonical(&body).unwrap());
	let arguments = original.worker.arguments.clone();
	let key = original.params.idempotency_key.clone().unwrap();
	original.params = process_params(
		&original.profile,
		&original.worker,
		&sha256(&canonical(&arguments).unwrap()),
		&key,
	)
	.unwrap();
	original
		.validate_frozen_with_contract("hia_verify", &arguments, contract)
		.unwrap();
	let mut report = rejected_report(&original);
	report["response"] = previous_report["response"].clone();
	report["response"]["result"]["checks"][0]["checker"]["installation"]["catalog_sha256"] =
		json!(digest);
	validate_report_with_contract(
		contract,
		&original,
		&serde_json::to_vec(&report).unwrap(),
		0,
	)
	.unwrap();
	assert!(original.validate_frozen("hia_verify", &arguments).is_err());
	let mut changed = original.clone();
	changed.profile.scalar_call_execution_profile = None;
	assert!(changed
		.validate_frozen_with_contract("hia_verify", &arguments, contract)
		.is_err());
	for older in [
		hia_contract::RETAINED_EF881_SHA256,
		hia_contract::RETAINED_ECBA_SHA256,
		hia_contract::RETAINED_967184_SHA256,
		COMPLETE_PIPELINE_SOURCE_V1_CATALOG_SHA256,
	] {
		assert!(original
			.validate_frozen_with_contract(
				"hia_verify",
				&arguments,
				ContractView::for_retained_owner(older).unwrap()
			)
			.is_err());
	}
}

fn checked_config(profile: &str) -> RuntimeConfig {
	let base = if profile == PROFILE { scalar_config() } else { operator_config() };
	let mut full = serde_json::to_value(base).unwrap();
	full["hia_worker"]["checked_encoding"] = json!({
		"execution_profile": profile,
		"manifest": "/srv/encoder/manifest.json",
		"manifest_sha256": "d".repeat(64)
	});
	serde_json::from_value(full).unwrap()
}

const WORD: &str = "borrowed-word-loaded-execution-v1";
const RANGES: &str = "borrowed-ranges-loaded-execution-v1";

#[test]
fn checked_encoding_is_closed_and_explicit() {
	for name in [PROFILE, WORD, RANGES] {
		let config = checked_config(name);
		assert_eq!(config.validate().is_ok(), !hia_contract::C703_CONTRACT_SELECTED);
		let full = serde_json::to_value(&config).unwrap();
		for field in ["execution_profile", "manifest", "manifest_sha256"] {
			let mut bad = full.clone();
			bad["hia_worker"]["checked_encoding"].as_object_mut().unwrap().remove(field);
			assert!(serde_json::from_value::<RuntimeConfig>(bad).is_err());
		}
		for value in [Value::Null, json!(false), json!({})] {
			let mut bad = full.clone();
			bad["hia_worker"]["checked_encoding"] = value;
			assert!(serde_json::from_value::<RuntimeConfig>(bad).is_err());
		}
		for (field, value) in [
			("execution_profile", json!("unreviewed")),
			("executable", json!("/srv/other")),
			("manifest", json!("relative.json")),
			("manifest", json!("/srv/../forbidden")),
			("manifest", json!("/srv/hia-state/encoder")),
			("manifest", json!("/srv/inputs/encoder")),
			("manifest", json!("/outside/encoder")),
			("manifest_sha256", json!("F".repeat(64))),
			("manifest_sha256", json!("f".repeat(63))),
		] {
			let mut bad = full.clone();
			bad["hia_worker"]["checked_encoding"][field] = value;
			if let Ok(selected) = serde_json::from_value::<RuntimeConfig>(bad) {
				assert!(selected.validate().is_err(), "{field}");
			}
		}
		let mut args = artifact_request("source");
		args["checked_encoding"] = full["hia_worker"]["checked_encoding"].clone();
		assert!(hia_contract::validate_input("hia_artifact", &args).is_err());
	}
}

#[test]
fn checked_encoding_refuses_mixed_authority() {
	for profile in [PROFILE, WORD, RANGES] {
		let mut wrong = checked_config(profile);
		wrong.hia_worker.as_mut().unwrap().scalar_call_execution_profile =
			(profile != PROFILE).then_some(ScalarCallExecutionProfile::LoadedExecutionV1);
		assert!(wrong.validate().is_err());
		let mut writable = checked_config(profile);
		writable.hosts.get_mut("worker").unwrap().allowed_write_path_prefixes.push("/srv/encoder".into());
		assert!(writable.validate().is_err());
		let mut mixed = checked_config(profile);
		mixed.hia_worker.as_mut().unwrap().native_helpers_manifest = Some("/srv/helpers".into());
		mixed.hia_worker.as_mut().unwrap().native_helpers_sha256 = Some("e".repeat(64));
		assert!(mixed.validate().is_err());
		let mut isolated = checked_config(profile);
		isolated.hosts = config().hosts;
		assert!(isolated.validate().is_err());
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn checked_encoding_pins_argv_and_request_identities() {
	let mut identities = BTreeSet::new();
	for name in [PROFILE, WORD, RANGES] {
		let selected = checked_config(name);
		let prepare = |cfg: &RuntimeConfig| prepare_request(cfg, "hia_artifact", artifact_request("source"),
			Path::new("/controller")).unwrap();
		let report = prepare(&selected);
		let args = &report.params.args;
		assert_eq!(&args[..5], ["-B", "-E", "-s", "-m", "hepta.hia_agent_worker"]);
		let lane = if name == PROFILE { "scalar-call" } else { "borrowed-word" };
		for (flag, value) in [("execution-profile", name.to_string()),
			("encoding-manifest", "/srv/encoder/manifest.json".to_owned()),
			("encoding-manifest-sha256", "d".repeat(64))] {
			let option = format!("--{lane}-{flag}");
			assert_eq!(args.windows(2).filter(|a| a[0] == option && a[1] == value).count(), 1);
		}
		let old = prepare(&operator_config());
		assert_eq!(report.params.idempotency_key, old.params.idempotency_key);
		assert_eq!(report.params.env, old.params.env);
		assert!(identities.insert(report.worker.profile_sha256.clone()));
		let mut changed = checked_config(name);
		let p = changed.hia_worker.as_mut().unwrap().checked_encoding.as_mut().unwrap();
		p.manifest_sha256 = "e".repeat(64);
		let alternate = prepare(&changed);
		assert_ne!(report.worker.request_sha256, alternate.worker.request_sha256);
		let historical = ContractView::for_retained_owner(hia_contract::RETAINED_EF881_SHA256).unwrap();
		assert!(validate_retained_native_profile_scope(historical, &report.profile).is_err());
	}
}
