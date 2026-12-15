// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Request ownership, installation binding and hostile-report regressions.

use super::*;

fn config() -> RuntimeConfig {
	serde_json::from_value(json!({
		"state_dir":"/controller/state", "hosts":{"worker":{
			"ssh_target":"configured-worker", "remote_state_dir":"/srv/jobs", "platform":"linux",
			"allow_execute":true, "allow_write":true,
			"allowed_read_path_prefixes":["/srv", "/usr/bin"],
			"allowed_write_path_prefixes":["/srv/hia-state"],
			"allowed_cwd_prefixes":["/srv/hepta"]
		}},
		"hia_worker":{
			"host":"worker", "python_executable":"/usr/bin/python3", "working_directory":"/srv/hepta",
			"state_root":"/srv/hia-state", "artifact_roots":["/srv/inputs"],
			"worker_sha256":"a".repeat(64), "backend_sha256":"b".repeat(64),
			"catalog_sha256":hia_contract::catalog_sha256(), "timeout_seconds":120, "memory_max_bytes":1073741824_u64
		}
	})).unwrap()
}
fn artifact_request(text: &str) -> Value {
	json!({"catalog_sha256":hia_contract::catalog_sha256(), "request_key":"same-key",
		"artifact_profile":{"id":"artifacts", "sha256":"c".repeat(64)}, "source":{"kind":"utf8", "text":text}})
}
fn prepared() -> PreparedRequest {
	prepare_request(
		&config(),
		"hia_describe",
		json!({"section":"manifest"}),
		Path::new("/controller"),
	)
	.unwrap()
}
fn rejected_report(prepared: &PreparedRequest) -> Value {
	json!({"schema":"hia-agent-worker-report-v1", "tool":prepared.worker.tool,
		"request_sha256":prepared.worker.request_sha256, "profile_sha256":prepared.worker.profile_sha256,
		"catalog_sha256":prepared.worker.catalog_sha256, "worker_sha256":prepared.profile.worker_sha256,
		"backend_sha256":prepared.profile.backend_sha256, "complete":true,
		"response":{"contract_version":hia_contract::CONTRACT_VERSION, "request_id":"req-1", "status":"rejected",
			"error":{"code":"HIA_INPUT", "phase":"validation", "message":"Unsupported input", "retry_action":"correct_input", "details_artifact":null}}})
}

fn native_config() -> RuntimeConfig {
	let mut config = config();
	let profile = config.hia_worker.as_mut().unwrap();
	profile.native_helpers_manifest = Some("/srv/hia-install/native-helpers.json".into());
	profile.native_helpers_sha256 = Some("e".repeat(64));
	config
}

fn selfhost_config() -> RuntimeConfig {
	let mut config = config();
	let profile = config.hia_worker.as_mut().unwrap();
	profile.selfhost_compiler_manifest = Some("/srv/hia-install/selfhost-compiler.json".into());
	profile.selfhost_compiler_sha256 = Some("f".repeat(64));
	profile.backend_sha256 = "d".repeat(64);
	config
}

#[test]
fn absent_native_helper_selection_preserves_legacy_profile_bytes() {
	let profile = config().hia_worker.unwrap();
	let original = json!({
		"host":"worker", "python_executable":"/usr/bin/python3",
		"working_directory":"/srv/hepta", "state_root":"/srv/hia-state",
		"artifact_roots":["/srv/inputs"], "worker_sha256":"a".repeat(64),
		"backend_sha256":"b".repeat(64), "catalog_sha256":hia_contract::catalog_sha256(),
		"timeout_seconds":120, "memory_max_bytes":1073741824_u64
	});
	assert_eq!(serde_json::to_value(&profile).unwrap(), original);
	let prepared = prepared();
	assert_eq!(
		prepared.worker.profile_sha256,
		sha256(&canonical(&original).unwrap())
	);
	assert!(!prepared
		.params
		.args
		.iter()
		.any(|arg| arg.contains("native-helpers")
			|| arg.contains("selfhost-compiler")
			|| arg.contains("selfhost-delivery")
			|| arg.contains("selfhost-execution")
			|| arg.contains("hosted-scalar")));
	validate_report(
		&prepared,
		&serde_json::to_vec(&rejected_report(&prepared)).unwrap(),
		0,
	)
	.unwrap();
}

#[test]
fn native_helpers_are_fixed_admin_inputs_and_change_the_existing_mutation_identity_body() {
	let original = prepare_request(
		&config(),
		"hia_artifact",
		artifact_request("input"),
		Path::new("/controller"),
	)
	.unwrap();
	let selected = prepare_request(
		&native_config(),
		"hia_artifact",
		artifact_request("input"),
		Path::new("/controller"),
	)
	.unwrap();
	let repeat = prepare_request(
		&native_config(),
		"hia_artifact",
		artifact_request("input"),
		Path::new("/controller"),
	)
	.unwrap();
	assert_eq!(
		original.params.idempotency_key,
		selected.params.idempotency_key
	);
	assert_eq!(
		selected.params.idempotency_key,
		repeat.params.idempotency_key
	);
	assert_eq!(selected.params.stdin, repeat.params.stdin);
	assert_ne!(
		original.worker.profile_sha256,
		selected.worker.profile_sha256
	);
	assert_ne!(
		original.worker.request_sha256,
		selected.worker.request_sha256
	);
	assert_ne!(
		super::super::runtime::jobs::request_digest(&original.params).unwrap(),
		super::super::runtime::jobs::request_digest(&selected.params).unwrap()
	);
	assert!(selected.params.args.windows(2).any(|pair| pair
		== [
			"--native-helpers-manifest",
			"/srv/hia-install/native-helpers.json"
		]));
	assert!(selected
		.params
		.args
		.windows(2)
		.any(|pair| pair[0] == "--expected-native-helpers-sha256" && pair[1] == "e".repeat(64)));
	assert!(!selected
		.params
		.env
		.keys()
		.any(|key| key.starts_with("HEPTA_HIA_")));
	let mut arguments = artifact_request("input");
	arguments["native_helpers_manifest"] = json!("/srv/input-selected.json");
	assert!(prepare_request(
		&native_config(),
		"hia_artifact",
		arguments,
		Path::new("/controller")
	)
	.is_err());
}

#[test]
fn native_helper_profiles_require_paired_pins_and_disjoint_admitted_paths() {
	native_config().validate().unwrap();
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
	] {
		let mut config = native_config();
		let profile = config.hia_worker.as_mut().unwrap();
		match mutation {
			"missing_path" => profile.native_helpers_manifest = None,
			"missing_digest" => profile.native_helpers_sha256 = None,
			"invalid_digest" => profile.native_helpers_sha256 = Some("e".repeat(63)),
			"uppercase_digest" => profile.native_helpers_sha256 = Some("E".repeat(64)),
			"relative" => profile.native_helpers_manifest = Some("native-helpers.json".into()),
			"traversal" => {
				profile.native_helpers_manifest = Some("/srv/../private/native.json".into())
			}
			"outside_policy" => {
				profile.native_helpers_manifest = Some("/private/native.json".into())
			}
			"protected" => config
				.hosts
				.get_mut("worker")
				.unwrap()
				.protected_path_prefixes
				.push("/srv/hia-install".into()),
			"mutable_state" => {
				profile.native_helpers_manifest = Some("/srv/hia-state/native.json".into())
			}
			_ => unreachable!(),
		}
		assert!(config.validate().is_err(), "{mutation}");
	}
}

#[test]
fn terminal_report_must_bind_exactly_the_selected_native_helpers() {
	let request = prepare_request(
		&native_config(),
		"hia_describe",
		json!({"section":"manifest"}),
		Path::new("/controller"),
	)
	.unwrap();
	let mut report = rejected_report(&request);
	assert!(validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).is_err());
	report["native_helpers_sha256"] = json!("e".repeat(64));
	validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
	for value in [Value::Null, json!("f".repeat(64)), json!(true)] {
		report["native_helpers_sha256"] = value;
		assert!(validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).is_err());
	}
	let legacy = prepared();
	let mut report = rejected_report(&legacy);
	report["native_helpers_sha256"] = json!("e".repeat(64));
	assert!(validate_report(&legacy, &serde_json::to_vec(&report).unwrap(), 0).is_err());
}

#[test]
fn selfhost_selection_binds_fixed_argv_profile_and_existing_request_owner() {
	let prepare = |config: &RuntimeConfig| {
		prepare_request(
			config,
			"hia_artifact",
			artifact_request("input"),
			Path::new("/controller"),
		)
		.unwrap()
	};
	let original = prepare(&config());
	let selected = prepare(&selfhost_config());
	let repeat = prepare(&selfhost_config());
	assert_eq!(
		original.params.idempotency_key,
		selected.params.idempotency_key
	);
	assert_eq!(
		selected.params.idempotency_key,
		repeat.params.idempotency_key
	);
	assert_eq!(selected.params.stdin, repeat.params.stdin);
	assert_ne!(
		original.worker.profile_sha256,
		selected.worker.profile_sha256
	);
	assert_ne!(
		original.worker.request_sha256,
		selected.worker.request_sha256
	);
	assert_ne!(
		super::super::runtime::jobs::request_digest(&original.params).unwrap(),
		super::super::runtime::jobs::request_digest(&selected.params).unwrap()
	);
	for field in ["manifest", "digest"] {
		let mut changed = selfhost_config();
		let profile = changed.hia_worker.as_mut().unwrap();
		if field == "manifest" {
			profile.selfhost_compiler_manifest =
				Some("/srv/hia-install/other-compiler.json".into());
		} else {
			profile.selfhost_compiler_sha256 = Some("c".repeat(64));
		}
		let changed = prepare(&changed);
		assert_eq!(
			selected.params.idempotency_key,
			changed.params.idempotency_key
		);
		assert_ne!(
			selected.worker.profile_sha256,
			changed.worker.profile_sha256
		);
		assert_ne!(
			selected.worker.request_sha256,
			changed.worker.request_sha256
		);
	}
	assert!(selected.params.args.windows(2).any(|pair| pair
		== [
			"--selfhost-compiler-manifest",
			"/srv/hia-install/selfhost-compiler.json"
		]));
	for (flag, digest) in [
		("--selfhost-compiler-sha256", "f".repeat(64)),
		("--expected-backend-sha256", "d".repeat(64)),
	] {
		assert!(selected
			.params
			.args
			.windows(2)
			.any(|pair| pair[0] == flag && pair[1] == digest));
	}
	assert!(!selected
		.params
		.env
		.keys()
		.any(|key| key.starts_with("HEPTA_HIA_")));
	for field in ["selfhost_compiler_manifest", "selfhost_compiler_sha256"] {
		let mut arguments = artifact_request("input");
		arguments[field] = json!("caller-selected");
		assert!(prepare_request(
			&selfhost_config(),
			"hia_artifact",
			arguments,
			Path::new("/controller")
		)
		.is_err());
	}
	let report = rejected_report(&selected);
	validate_report(&selected, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
	for field in ["profile_sha256", "backend_sha256"] {
		let mut changed = report.clone();
		changed[field] = rejected_report(&original)[field].clone();
		assert!(validate_report(&selected, &serde_json::to_vec(&changed).unwrap(), 0).is_err());
	}
	// Neither a native helper bundle nor a stale caller pin selects a producer.
	assert!(native_config()
		.hia_worker
		.unwrap()
		.selfhost_compiler_manifest
		.is_none());
}

#[test]
fn selfhost_profiles_require_paired_pins_and_disjoint_admitted_paths() {
	selfhost_config().validate().unwrap();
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
	] {
		let mut config = selfhost_config();
		let profile = config.hia_worker.as_mut().unwrap();
		match mutation {
			"missing_path" => profile.selfhost_compiler_manifest = None,
			"missing_digest" => profile.selfhost_compiler_sha256 = None,
			"invalid_digest" => profile.selfhost_compiler_sha256 = Some("f".repeat(63)),
			"uppercase_digest" => profile.selfhost_compiler_sha256 = Some("F".repeat(64)),
			"relative" => profile.selfhost_compiler_manifest = Some("compiler.json".into()),
			"traversal" => {
				profile.selfhost_compiler_manifest = Some("/srv/../private/compiler.json".into())
			}
			"outside_policy" => {
				profile.selfhost_compiler_manifest = Some("/private/compiler.json".into())
			}
			"protected" => config
				.hosts
				.get_mut("worker")
				.unwrap()
				.protected_path_prefixes
				.push("/srv/hia-install".into()),
			"mutable_state" => {
				profile.selfhost_compiler_manifest = Some("/srv/hia-state/compiler.json".into())
			}
			_ => unreachable!(),
		}
		assert!(config.validate().is_err(), "{mutation}");
	}
}

// Keep the guard observable in both compiled contracts.
fn assert_c703_build_contract_selected() {
	assert_eq!(
		(
			hia_contract::C703_CONTRACT_SELECTED,
			hia_contract::catalog_sha256()
		),
		(
			true,
			"5fa3f5dd168df0eb4c3017df5326d916da0983ccc70c9ad2f4d862bb9913ca68".to_owned()
		)
	);
}

// The c703 supplier has a different frozen catalog. These controls exercise its
// real admission boundary with the same well-formed caller input first accepted
// by an ordinary profile. They never construct an admitted unsupported request.
fn assert_c703_operator_profile_denied(
	selected: &RuntimeConfig,
	tool: &str,
	arguments: Value,
) -> PreparedRequest {
	assert_c703_build_contract_selected();
	let baseline = config();
	baseline.validate().unwrap();
	hia_contract::validate_input(tool, &arguments).unwrap();
	let original =
		prepare_request(&baseline, tool, arguments.clone(), Path::new("/controller")).unwrap();
	validate_report(
		&original,
		&serde_json::to_vec(&rejected_report(&original)).unwrap(),
		0,
	)
	.unwrap();
	let encoded = serde_json::to_value(selected).unwrap();
	let decoded: RuntimeConfig = serde_json::from_value(encoded.clone()).unwrap();
	assert_eq!(serde_json::to_value(&decoded).unwrap(), encoded);
	assert_eq!(
		decoded.hia_worker.as_ref().unwrap().catalog_sha256,
		hia_contract::catalog_sha256()
	);
	let expected = "the c703-native-v1 build contract does not admit leaf or ARM operator profiles";
	assert_eq!(
		decoded.validate().unwrap_err().root_cause().to_string(),
		expected
	);
	assert_eq!(
		prepare_request(&decoded, tool, arguments.clone(), Path::new("/controller"))
			.unwrap_err()
			.root_cause()
			.to_string(),
		expected
	);
	let repeated = prepare_request(&baseline, tool, arguments, Path::new("/controller")).unwrap();
	assert_eq!(original.params.stdin, repeated.params.stdin);
	assert_eq!(original.params.args, repeated.params.args);
	assert_eq!(
		original.params.idempotency_key,
		repeated.params.idempotency_key
	);
	assert_eq!(
		original.worker.profile_sha256,
		repeated.worker.profile_sha256
	);
	assert_eq!(
		original.worker.request_sha256,
		repeated.worker.request_sha256
	);
	original
}

fn c703_scenario_arguments(tool: &str) -> Value {
	match tool {
		"hia_describe" => json!({"section":"manifest"}),
		"hia_artifact" => artifact_request("input"),
		"hia_emit" => {
			emission_report(
				&config(),
				"object",
				json!({"kind":"canonical", "lowering_profile":{"id":"lowering", "sha256":"e".repeat(64)}}),
			)
			.0
			.worker
			.arguments
		}
		"hia_verify" => scoped_verification_report().0.worker.arguments,
		"hia_evaluate" | "hia_adopt" => execution_scope_report(&config(), tool).0.worker.arguments,
		"hia_rollback" => {
			version_transition_report(tool, "7", "11", "3", "12")
				.0
				.worker
				.arguments
		}
		_ => panic!("unregistered c703 admission control scenario"),
	}
}

fn c703_supplied_object_arguments(native: bool) -> Value {
	let mut arguments = c703_scenario_arguments("hia_verify");
	if native {
		arguments["subject"] = json!({"kind":"native_artifact",
			"backend_profile":{"id":"backend", "sha256":"2".repeat(64)},
			"native_artifact":{"id":"arm-object", "sha256":"3".repeat(64), "uri":"hia://artifacts/arm-object"},
			"build_receipt":{"id":"arm-build", "sha256":"4".repeat(64), "uri":"hia://artifacts/arm-build"}});
		arguments["claims"] = json!(["lowering_refinement"]);
	}
	hia_contract::validate_input("hia_verify", &arguments).unwrap();
	arguments
}

fn assert_c703_operator_scenarios(selected: &RuntimeConfig, tools: &[&str]) {
	for &tool in tools {
		if tool == "hia_verify" {
			for native in [false, true] {
				assert_c703_operator_profile_denied(
					selected,
					tool,
					c703_supplied_object_arguments(native),
				);
			}
		} else {
			assert_c703_operator_profile_denied(selected, tool, c703_scenario_arguments(tool));
		}
	}
}

fn assert_c703_refuses_arm_result_fields(
	target: HostedScalarObjectProfile,
	owner: Option<HostedScalarObjectOwnerProfile>,
) {
	assert_c703_build_contract_selected();
	let (request, report) = scoped_verification_report();
	validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
	for (field, value) in [
		(
			"hosted_scalar_object_proof_profile",
			json!(HostedScalarObjectProofProfile::SuppliedObjectSemanticsV1.as_str()),
		),
		("target_triple", json!(target.target_triple())),
		("object_format", json!(target.object_format())),
	] {
		let mut changed = report.clone();
		changed["response"]["result"][field] = value;
		assert!(
			validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err(),
			"{field}"
		);
	}
	if let Some(owner) = owner {
		let mut changed = report.clone();
		changed["response"]["result"]["hosted_scalar_object_owner_profile"] = json!(owner.as_str());
		assert!(validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err());
	}
	for status in ["proved", "refuted", "unknown", "unsupported"] {
		let mut changed = report.clone();
		changed["response"]["result"]["checks"][0]["checker"]["method"] =
			json!(HOSTED_ARM64_SUPPLIED_OBJECT_METHOD);
		changed["response"]["result"]["checks"][0]["status"] = json!(status);
		assert!(
			validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err(),
			"{status}"
		);
	}
}

fn emission_report(
	config: &RuntimeConfig,
	output_kind: &str,
	codegen: Value,
) -> (PreparedRequest, Value) {
	let reference =
		json!({"id":"candidate", "sha256":"c".repeat(64), "uri":"hia://artifacts/candidate"});
	let profile = json!({"id":"backend", "sha256":"e".repeat(64)});
	let request = prepare_request(
		config,
		"hia_emit",
		json!({
			"catalog_sha256":hia_contract::catalog_sha256(),
			"context":{"id":"context", "sha256":"a".repeat(64)},
			"request_key":"emit-object", "candidate":reference, "backend_profile":profile,
			"output_kind":output_kind, "codegen":codegen, "verification_receipts":[]
		}),
		Path::new("/controller"),
	)
	.unwrap();
	let mut report = rejected_report(&request);
	report["response"] = json!({
		"contract_version":hia_contract::CONTRACT_VERSION, "request_id":"emission", "status":"completed",
		"result":{
			"candidate":reference, "native_artifact":reference, "build_receipt":reference,
			"backend_profile":profile, "target_profile":profile,
			"codegen_backend":if request.profile.hosted_scalar_object_owner_profile.is_some() { "hia-native-arm64" } else if request.profile.selfhost_compiler_manifest.is_some() { "hia-selfhost" } else { "hia-direct" },
			"llvm_codegen_used":false, "external_assembler_used":false, "linker_used":false,
			"native_execution_observed":false, "adopted":false
		}
	});
	if let Some(hosted) = request.profile.hosted_scalar_object_profile {
		report["response"]["result"]["hosted_scalar_object_profile"] = json!(hosted.as_str());
		report["response"]["result"]["target_triple"] = json!(hosted.target_triple());
		report["response"]["result"]["object_format"] = json!(hosted.object_format());
	}
	if let Some(owner) = request.profile.hosted_scalar_object_owner_profile {
		report["response"]["result"]["hosted_scalar_object_owner_profile"] = json!(owner.as_str());
	}
	if let Some(proof) = request.profile.hosted_scalar_object_proof_profile {
		report["response"]["result"]["hosted_scalar_object_proof_profile"] = json!(proof.as_str());
	}
	(request, report)
}

#[test]
fn completed_emission_binds_the_selected_producer_and_selfhost_object_scope() {
	let canonical =
		json!({"kind":"canonical", "lowering_profile":{"id":"lowering", "sha256":"e".repeat(64)}});
	for config in [config(), selfhost_config()] {
		let (request, report) = emission_report(&config, "object", canonical.clone());
		validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
		let mut changed = report.clone();
		changed["response"]["result"]["codegen_backend"] =
			json!(if request.profile.selfhost_compiler_manifest.is_some() {
				"hia-direct"
			} else {
				"hia-selfhost"
			});
		assert!(validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err());
	}
	let (request, mut linked) = emission_report(&selfhost_config(), "object", canonical.clone());
	linked["response"]["result"]["linker_used"] = json!(true);
	assert!(validate_report(&request, &serde_json::to_vec(&linked).unwrap(), 0).is_err());
	let reference = json!({"id":"plan", "sha256":"c".repeat(64), "uri":"hia://artifacts/plan"});
	let agent_plan = json!({"kind":"agent_plan", "plan_profile":{"id":"plan", "sha256":"e".repeat(64)},
		"plan":reference, "verification_receipt":reference});
	for (output_kind, codegen) in [("shared", canonical), ("object", agent_plan)] {
		let (request, report) = emission_report(&selfhost_config(), output_kind, codegen);
		assert!(validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).is_err());
		// Unsupported requests may still receive an honest terminal diagnostic.
		validate_report(
			&request,
			&serde_json::to_vec(&rejected_report(&request)).unwrap(),
			0,
		)
		.unwrap();
	}
}

#[tokio::test]
async fn observation_failure_keeps_original_operation_and_schema_without_transport_secrets() {
	let prepared = prepared();
	let operation = json!({"host":prepared.params.host,"job_id":"original-job",
		"request_sha256":prepared.worker.request_sha256,"report_artifact":null});
	let mut invalid = prepared.params.clone();
	invalid.idempotency_key = None;
	let failure = crate::native::observe_terminal_output(&invalid, MAX_WORKER_BYTES)
		.await
		.err()
		.unwrap();
	let response = observation_unavailable(&prepared, operation.clone(), &failure).unwrap();
	assert_eq!(response["operation"], operation);
	assert_eq!(response["status"], "unknown");
	assert_eq!(response["error"]["code"], "HIA_OBSERVATION_UNAVAILABLE");
	assert_eq!(response["error"]["phase"], "runtime_observation");
	assert_eq!(response["error"]["retry_action"], "observe_original");
	assert!(response["error"]["message"]
		.as_str()
		.unwrap()
		.contains("not the current installation"));
	assert!(response["error"]["message"]
		.as_str()
		.unwrap()
		.contains("stage=admission cause=invalid_request"));
	hia_contract::validate_output(&prepared.worker.tool, &response).unwrap();
	let secret = anyhow::anyhow!("SSH stderr contains fixture-private-token");
	let response = observation_unavailable(&prepared, operation.clone(), &secret).unwrap();
	assert_eq!(response["operation"], operation);
	assert!(response["error"]["message"]
		.as_str()
		.unwrap()
		.contains("stage=unclassified cause=unavailable"));
	assert!(!response.to_string().contains("fixture-private-token"));
	hia_contract::validate_output(&prepared.worker.tool, &response).unwrap();
}

#[test]
fn failed_worker_diagnostic_preserves_unknown_and_original_operation() {
	let prepared = prepared();
	let operation = json!({"host":prepared.params.host,"job_id":"original-job",
		"request_sha256":prepared.worker.request_sha256,"report_artifact":null});
	for exit_code in [127, -9, 0] {
		let response = worker_terminated(&prepared, operation.clone(), exit_code).unwrap();
		assert_eq!(response["status"], "unknown");
		assert_eq!(response["operation"], operation);
		assert_eq!(response["error"]["code"], "HIA_WORKER_TERMINATED");
		assert_eq!(response["error"]["retry_action"], "observe_original");
		assert!(response.get("result").is_none());
		let message = response["error"]["message"].as_str().unwrap();
		assert!(message.contains(&format!("exit code {exit_code}")));
		assert!(message.contains("retained original job, not the current installation"));
		hia_contract::validate_output(&prepared.worker.tool, &response).unwrap();
	}
}

#[test]
fn exact_replay_retains_the_same_owner_but_changed_payload_collides() {
	let config = config();
	let first = prepare_request(
		&config,
		"hia_artifact",
		artifact_request("first"),
		Path::new("/controller"),
	)
	.unwrap();
	let repeat = prepare_request(
		&config,
		"hia_artifact",
		artifact_request("first"),
		Path::new("/controller"),
	)
	.unwrap();
	let changed = prepare_request(
		&config,
		"hia_artifact",
		artifact_request("different"),
		Path::new("/controller"),
	)
	.unwrap();
	assert_eq!(first.params.idempotency_key, repeat.params.idempotency_key);
	assert_eq!(
		super::super::runtime::jobs::request_digest(&first.params).unwrap(),
		super::super::runtime::jobs::request_digest(&repeat.params).unwrap()
	);
	assert_eq!(first.params.idempotency_key, changed.params.idempotency_key);
	assert_ne!(
		super::super::runtime::jobs::request_digest(&first.params).unwrap(),
		super::super::runtime::jobs::request_digest(&changed.params).unwrap()
	);
	assert_ne!(first.worker.request_sha256, changed.worker.request_sha256);
}

#[test]
fn code_and_profile_changes_do_not_allocate_a_fresh_mutation_key() {
	let mut config = config();
	let before = prepare_request(
		&config,
		"hia_artifact",
		artifact_request("input"),
		Path::new("/controller"),
	)
	.unwrap();
	config.hia_worker.as_mut().unwrap().worker_sha256 = "d".repeat(64);
	let after = prepare_request(
		&config,
		"hia_artifact",
		artifact_request("input"),
		Path::new("/controller"),
	)
	.unwrap();
	assert_eq!(before.params.idempotency_key, after.params.idempotency_key);
	assert_ne!(before.worker.profile_sha256, after.worker.profile_sha256);
	assert_ne!(before.params.stdin, after.params.stdin);
}

#[test]
fn only_the_installed_admin_command_and_pins_enter_the_process_owner() {
	let request = prepared();
	assert_eq!(request.params.executable, "/usr/bin/python3");
	assert!(request
		.params
		.args
		.contains(&"hepta.hia_agent_worker".into()));
	assert!(request
		.params
		.args
		.contains(&"--expected-worker-sha256".into()));
	assert!(request
		.params
		.args
		.contains(&"--expected-backend-sha256".into()));
	assert!(request
		.params
		.args
		.contains(&"--expected-catalog-sha256".into()));
	assert!(request.params.args.contains(&"--request-json-stdin".into()));
	assert!(!request.params.env.contains_key("PYTHONPATH"));
	assert_eq!(request.params.memory_max_bytes, Some(1073741824));
	assert_eq!(request.params.timeout_seconds, Some(120));
}

#[test]
fn capture_paths_use_the_profile_host_and_reject_foreign_roots_or_authority() {
	let mut arguments = artifact_request("");
	arguments["source"] = json!({"kind":"path", "path":"ssh://worker/srv/inputs/source.hia", "expected_sha256":null, "max_bytes":4096});
	let request = prepare_request(
		&config(),
		"hia_artifact",
		arguments.clone(),
		Path::new("/controller"),
	)
	.unwrap();
	assert_eq!(
		request.worker.arguments["source"]["path"],
		"/srv/inputs/source.hia"
	);
	for path in [
		"relative.hia",
		"/etc/passwd",
		"/srv/inputs/../escape",
		"ssh://other/srv/inputs/a",
		"ssh://root@worker/srv/inputs/a",
		"ssh://worker:2222/srv/inputs/a",
	] {
		arguments["source"]["path"] = json!(path);
		assert!(
			prepare_request(
				&config(),
				"hia_artifact",
				arguments.clone(),
				Path::new("/controller")
			)
			.is_err(),
			"{path}"
		);
	}
}

#[test]
fn profiles_fail_closed_on_missing_pins_root_overlap_and_disallowed_writes() {
	config().validate().unwrap();
	for mutation in ["pin", "catalog", "root", "write", "macos"] {
		let mut config = config();
		match mutation {
			"pin" => config.hia_worker.as_mut().unwrap().worker_sha256 = String::new(),
			"catalog" => config.hia_worker.as_mut().unwrap().catalog_sha256 = "d".repeat(64),
			"root" => config.hia_worker.as_mut().unwrap().state_root = "/srv/hepta/state".into(),
			"write" => config.hosts.get_mut("worker").unwrap().allow_write = false,
			"macos" => config.hosts.get_mut("worker").unwrap().platform = Platform::Macos,
			_ => unreachable!(),
		}
		assert!(config.validate().is_err(), "{mutation}");
	}
}

#[test]
fn zero_exit_is_not_a_domain_result_and_every_report_identity_is_checked() {
	let request = prepared();
	let report = rejected_report(&request);
	validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
	assert!(validate_report(&request, b"", 0).is_err());
	assert!(validate_report(&request, br#"{"complete":true}"#, 0).is_err());
	assert!(validate_report(&request, &serde_json::to_vec(&report).unwrap(), 1).is_err());
	for field in [
		"schema",
		"tool",
		"request_sha256",
		"profile_sha256",
		"catalog_sha256",
		"worker_sha256",
		"backend_sha256",
	] {
		let mut changed = report.clone();
		changed[field] = json!("wrong");
		assert!(
			validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err(),
			"{field}"
		);
	}
	let mut changed = report.clone();
	changed["complete"] = json!(false);
	assert!(validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err());
	let mut changed = report;
	changed["unreviewed"] = json!(true);
	assert!(validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err());
}

#[test]
fn runtime_operation_is_bound_to_the_complete_original_process() {
	let request = prepared();
	let raw = json!({"job":{"id":"job-1", "host":request.params.host,
		"idempotency_key":request.params.idempotency_key,
		"request_digest":super::super::runtime::jobs::request_digest(&request.params).unwrap()}});
	let handle = operation(&request, &raw).unwrap();
	assert_eq!(handle["request_sha256"], request.worker.request_sha256);
	let accepted = pending(&request, handle.clone(), None).unwrap();
	assert_eq!(accepted["status"], "accepted");
	assert!(accepted.get("result").is_none());
	let unknown = pending(&request, handle, Some(("HIA_UNKNOWN", "Outcome unknown"))).unwrap();
	assert_eq!(unknown["status"], "unknown");
	assert_eq!(unknown["error"]["retry_action"], "observe_original");
	let mut changed = raw;
	changed["job"]["request_digest"] = json!("e".repeat(64));
	assert!(operation(&request, &changed).is_err());
}

#[test]
fn valid_schema_cannot_rebind_a_read_result_to_another_artifact() {
	let artifact = json!({"id":"a", "sha256":"a".repeat(64), "uri":"hia://artifacts/a"});
	let request = prepare_request(
		&config(),
		"hia_read",
		json!({"catalog_sha256":hia_contract::catalog_sha256(), "artifact":artifact}),
		Path::new("/controller"),
	)
	.unwrap();
	let mut report = rejected_report(&request);
	report["response"] = json!({"contract_version":hia_contract::CONTRACT_VERSION, "request_id":"read-1", "status":"completed", "result":{
		"artifact":artifact, "encoding":"utf8", "content":"bytes", "next_cursor":null}});
	validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
	report["response"]["result"]["artifact"]["sha256"] = json!("e".repeat(64));
	assert!(validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).is_err());
}

#[test]
fn canonical_request_digest_matches_python_unicode_encoding() {
	let value = json!({"z":"智能\n\"\\", "a":[1,true,null,{"b":2,"a":3}]});
	assert_eq!(
		String::from_utf8(canonical(&value).unwrap()).unwrap(),
		"{\"a\":[1,true,null,{\"a\":3,\"b\":2}],\"z\":\"智能\\n\\\"\\\\\"}"
	);
}

fn version_transition_report(
	tool: &str,
	generation: &str,
	epoch: &str,
	next_generation: &str,
	next_epoch: &str,
) -> (PreparedRequest, Value) {
	let artifact = json!({"id":"version-image", "sha256":"d".repeat(64),
		"uri":"hia://artifacts/version-image"});
	let previous = json!({"generation":generation, "epoch":epoch});
	let mut arguments = json!({"catalog_sha256":hia_contract::catalog_sha256(),
		"context":{"id":"context", "sha256":"c".repeat(64)},
		"request_key":"version-transition", "target_slot":"main", "expected_current":previous});
	let mut result = json!({"target_slot":"main", "previous":previous,
		"current":{"generation":next_generation, "epoch":next_epoch},
		"active_artifact":artifact, "future_calls_only":true});
	match tool {
		"hia_adopt" => {
			arguments["candidate_artifact"] = artifact.clone();
			arguments["evaluation_receipt"] = artifact.clone();
			arguments["verification_receipts"] = json!([artifact.clone()]);
			result["adoption_receipt"] = artifact;
		}
		"hia_rollback" => {
			arguments["retained_generation"] = json!(next_generation);
			arguments["reason"] = json!("Restore the selected retained image");
			result["rollback_receipt"] = artifact;
			result["past_effects_reversed"] = json!(false);
		}
		_ => unreachable!(),
	}
	let request = prepare_request(&config(), tool, arguments, Path::new("/controller")).unwrap();
	let mut report = rejected_report(&request);
	report["response"] = json!({"contract_version":hia_contract::CONTRACT_VERSION,
		"request_id":"transition-1", "status":"completed", "result":result});
	hia_contract::validate_output(tool, &report["response"]).unwrap();
	(request, report)
}

#[test]
fn rollback_result_must_restore_the_requested_retained_generation() {
	let (request, report) = version_transition_report("hia_rollback", "7", "11", "3", "12");
	validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
	for generation in ["0", "4", "7", "18446744073709551615"] {
		let mut changed = report.clone();
		changed["response"]["result"]["current"]["generation"] = json!(generation);
		hia_contract::validate_output("hia_rollback", &changed["response"]).unwrap();
		let error =
			validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).unwrap_err();
		assert!(error.to_string().contains("selected retained generation"));
	}
	// Restoring the already selected retained image still consumes a new epoch.
	let (request, report) = version_transition_report("hia_rollback", "7", "11", "7", "12");
	validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
}

#[test]
fn completed_version_reports_cannot_replay_or_skip_an_epoch() {
	for tool in ["hia_adopt", "hia_rollback"] {
		let (request, report) = version_transition_report(tool, "7", "11", "12", "12");
		validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
		for epoch in ["0", "10", "11", "13", "18446744073709551615"] {
			let mut changed = report.clone();
			changed["response"]["result"]["current"]["epoch"] = json!(epoch);
			hia_contract::validate_output(tool, &changed["response"]).unwrap();
			let error =
				validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).unwrap_err();
			assert!(error.to_string().contains("expected epoch exactly once"));
		}
	}
}

#[test]
fn version_epoch_exhaustion_cannot_be_reported_as_completed() {
	for tool in ["hia_adopt", "hia_rollback"] {
		let (request, report) =
			version_transition_report(tool, "7", "18446744073709551615", "12", "0");
		let error =
			validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap_err();
		assert!(error.to_string().contains("cannot advance its u64 epoch"));
		validate_report(
			&request,
			&serde_json::to_vec(&rejected_report(&request)).unwrap(),
			0,
		)
		.unwrap();
		let (request, report) = version_transition_report(
			tool,
			"7",
			"18446744073709551614",
			"12",
			"18446744073709551615",
		);
		validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
	}
}

#[test]
fn adoption_requires_a_fresh_generation_without_assuming_adjacent_versions() {
	let (request, report) = version_transition_report(
		"hia_adopt",
		"9007199254740993",
		"11",
		"9007199254740995",
		"12",
	);
	validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
	for generation in ["0", "9007199254740992", "9007199254740993"] {
		let mut changed = report.clone();
		changed["response"]["result"]["current"]["generation"] = json!(generation);
		hia_contract::validate_output("hia_adopt", &changed["response"]).unwrap();
		let error =
			validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).unwrap_err();
		assert!(error.to_string().contains("fresh generation"));
	}
}

#[test]
fn equivalent_capture_spelling_does_not_change_a_bound_original_request() {
	let config = config();
	let mut args = artifact_request("");
	args["source"] = json!({"kind":"path", "path":"ssh://worker/srv/inputs/a", "expected_sha256":null, "max_bytes":4096});
	let uri = prepare_request(
		&config,
		"hia_artifact",
		args.clone(),
		Path::new("/controller"),
	)
	.unwrap();
	args["source"]["path"] = json!("/srv/inputs/a");
	let absolute =
		prepare_request(&config, "hia_artifact", args, Path::new("/controller")).unwrap();
	assert_eq!(uri.worker.request_sha256, absolute.worker.request_sha256);
	assert_eq!(uri.params.idempotency_key, absolute.params.idempotency_key);
	assert_ne!(
		super::super::runtime::jobs::request_digest(&uri.params).unwrap(),
		super::super::runtime::jobs::request_digest(&absolute.params).unwrap()
	);
}

#[test]
fn pre_execution_admission_errors_offer_correction_without_an_operation_claim() {
	let config = config();
	let mut arguments = artifact_request("input");
	arguments["catalog_sha256"] = json!("f".repeat(64));
	let error = prepare_request(
		&config,
		"hia_artifact",
		arguments.clone(),
		Path::new("/controller"),
	)
	.err()
	.unwrap();
	let response = admission_failure("hia_artifact", &arguments, &config, &error).unwrap();
	assert_eq!(response["status"], "rejected");
	assert_eq!(response["error"]["retry_action"], "refresh_context");
	assert!(response.get("operation").is_none());
	arguments["catalog_sha256"] = json!(hia_contract::catalog_sha256());
	let response = admission_failure(
		"hia_artifact",
		&arguments,
		&config,
		&anyhow::anyhow!("Capture root refused"),
	)
	.unwrap();
	assert_eq!(response["error"]["retry_action"], "correct_input");
}

#[test]
fn maximum_utf8_capture_survives_json_escaping_within_the_full_worker_bound() {
	let config = config();
	for text in ["\0".repeat(65536), "\"".repeat(65536), "智".repeat(65536)] {
		let arguments = artifact_request(&text);
		hia_contract::validate_input("hia_artifact", &arguments).unwrap();
		let request = prepare_request(
			&config,
			"hia_artifact",
			arguments.clone(),
			Path::new("/controller"),
		)
		.unwrap();
		let input = request.params.stdin.as_deref().unwrap();
		assert!(input.len() <= MAX_WORKER_BYTES);
		let decoded: WorkerRequest = serde_json::from_str(input).unwrap();
		assert_eq!(decoded.arguments, arguments);
		assert_eq!(decoded.arguments["source"]["text"], text);
	}
	let too_long = artifact_request(&"\0".repeat(65537));
	assert!(prepare_request(&config, "hia_artifact", too_long, Path::new("/controller")).is_err());
}

fn scoped_verification_report() -> (PreparedRequest, Value) {
	let mut response: Value =
		serde_json::from_str(include_str!("hia_scoped_proof_fixture.json")).unwrap();
	response["result"]["checks"][0]["checker"]["installation"]["catalog_sha256"] =
		json!(hia_contract::catalog_sha256());
	let result = &response["result"];
	let request = prepare_request(
		&config(),
		"hia_verify",
		json!({
			"catalog_sha256":hia_contract::catalog_sha256(),
			"context":result["checks"][0]["subject"]["context"],
			"request_key":"scoped-proof",
			"candidate":result["candidate"],
			"base_program":null,
			"validation_profile":result["checks"][0]["profile"],
			"subject":result["subject"],
			"claims":["core_admission"]
		}),
		Path::new("/controller"),
	)
	.unwrap();
	let mut report = rejected_report(&request);
	report["response"] = response;
	(request, report)
}

#[test]
fn worker_report_replay_cannot_restore_an_unscoped_legacy_proof() {
	let (request, report) = scoped_verification_report();
	validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
	let mut legacy = report;
	let check = legacy["response"]["result"]["checks"][0]
		.as_object_mut()
		.unwrap();
	for field in [
		"schema",
		"subject",
		"property",
		"profile",
		"assumptions",
		"checker",
		"unproved_obligations",
		"global_safety_proved",
		"execution_authority_granted",
	] {
		check.remove(field);
	}
	assert!(validate_report(&request, &serde_json::to_vec(&legacy).unwrap(), 0).is_err());
}

#[test]
fn scoped_proof_claims_cannot_rebind_request_or_checker_identity() {
	let (request, report) = scoped_verification_report();
	validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
	for path in [
		"/subject/candidate/sha256",
		"/subject/context/sha256",
		"/profile/sha256",
		"/validator/sha256",
		"/checker/installation/worker_sha256",
		"/checker/installation/backend_sha256",
		"/checker/installation/catalog_sha256",
	] {
		let mut changed = report.clone();
		*changed["response"]["result"]["checks"][0]
			.pointer_mut(path)
			.unwrap() = json!("f".repeat(64));
		hia_contract::validate_output("hia_verify", &changed["response"]).unwrap();
		assert!(
			validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err(),
			"{path}"
		);
	}
	for field in ["claim", "property"] {
		let mut changed = report.clone();
		if field == "claim" {
			changed["response"]["result"]["checks"][0]["claim"] = json!("encoding_check");
		} else {
			changed["response"]["result"]["checks"][0]["property"]["id"] = json!("encoding_check");
		}
		hia_contract::validate_output("hia_verify", &changed["response"]).unwrap();
		assert!(
			validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err(),
			"{field}"
		);
	}
	let mut changed = report.clone();
	changed["response"]["result"]["checks"][0]["subject"]["base_core_sha256"] =
		json!("e".repeat(64));
	hia_contract::validate_output("hia_verify", &changed["response"]).unwrap();
	assert!(validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err());
	let mut changed = report;
	let duplicate = changed["response"]["result"]["checks"][0].clone();
	changed["response"]["result"]["checks"]
		.as_array_mut()
		.unwrap()
		.push(duplicate);
	hia_contract::validate_output("hia_verify", &changed["response"]).unwrap();
	assert!(validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err());
}

#[test]
fn native_machine_proofs_bind_the_exact_artifact_and_build_receipt() {
	let (_, report) = scoped_verification_report();
	let mut response = report["response"].clone();
	let reference = response["result"]["candidate"].clone();
	let subject = json!({
		"kind":"native_artifact",
		"backend_profile":{"id":"native-backend","sha256":"f".repeat(64)},
		"native_artifact":reference,
		"build_receipt":reference
	});
	response["result"]["subject"] = subject.clone();
	let check = &mut response["result"]["checks"][0];
	for (name, value) in subject.as_object().unwrap() {
		check["subject"][name] = value.clone();
	}
	check["claim"] = json!("lowering_refinement");
	check["property"]["id"] = json!("lowering_refinement");
	check["checker"]["method"] = json!("independent_safe_core_machine_validation");
	let request = prepare_request(
		&config(),
		"hia_verify",
		json!({
			"catalog_sha256":hia_contract::catalog_sha256(),
			"context":check["subject"]["context"],
			"request_key":"native-machine-proof",
			"candidate":check["subject"]["candidate"],
			"base_program":null,
			"validation_profile":check["profile"],
			"subject":subject,
			"claims":["lowering_refinement"]
		}),
		Path::new("/controller"),
	)
	.unwrap();
	let mut report = rejected_report(&request);
	report["response"] = response;
	validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
	for name in ["backend_profile", "native_artifact", "build_receipt"] {
		let mut changed = report.clone();
		changed["response"]["result"]["checks"][0]["subject"][name]["sha256"] =
			json!("0".repeat(64));
		hia_contract::validate_output("hia_verify", &changed["response"]).unwrap();
		assert!(
			validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err(),
			"{name}"
		);
	}
}

#[test]
fn scoped_checker_receipts_bind_the_selected_native_helper_installation() {
	let (legacy, old_report) = scoped_verification_report();
	let request = prepare_request(
		&native_config(),
		"hia_verify",
		legacy.worker.arguments.clone(),
		Path::new("/controller"),
	)
	.unwrap();
	let mut report = rejected_report(&request);
	report["native_helpers_sha256"] = json!("e".repeat(64));
	report["response"] = old_report["response"].clone();
	report["response"]["result"]["checks"][0]["checker"]["installation"]["native_helpers_sha256"] =
		json!("e".repeat(64));
	report["response"]["result"]["checks"][0]["checker"]["native_selection_sha256"] =
		json!("ef5a5cc010aaf77cc9056e0835e5faeb7edcf0e4b87a3c1b69173ca3308f44c0");
	validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();

	let mut unbound = report.clone();
	unbound["response"]["result"]["checks"][0]["checker"]["installation"]
		.as_object_mut()
		.unwrap()
		.remove("native_helpers_sha256");
	hia_contract::validate_output("hia_verify", &unbound["response"]).unwrap();
	assert!(validate_report(&request, &serde_json::to_vec(&unbound).unwrap(), 0).is_err());

	let mut foreign = report.clone();
	foreign["response"]["result"]["checks"][0]["checker"]["installation"]
		["native_helpers_sha256"] = json!("f".repeat(64));
	hia_contract::validate_output("hia_verify", &foreign["response"]).unwrap();
	assert!(validate_report(&request, &serde_json::to_vec(&foreign).unwrap(), 0).is_err());

	for digest in [Value::Null, json!("e".repeat(63)), json!("E".repeat(64))] {
		let mut malformed = report.clone();
		malformed["response"]["result"]["checks"][0]["checker"]["native_selection_sha256"] = digest;
		assert!(validate_report(&request, &serde_json::to_vec(&malformed).unwrap(), 0).is_err());
	}
	let mut legacy_proof = report;
	legacy_proof["response"]["result"]["checks"][0]["checker"]
		.as_object_mut()
		.unwrap()
		.remove("native_selection_sha256");
	assert!(validate_report(&request, &serde_json::to_vec(&legacy_proof).unwrap(), 0).is_err());
}

#[test]
fn scoped_checker_selection_digest_cannot_be_replayed_across_installations() {
	let (legacy, original) = scoped_verification_report();
	validate_report(&legacy, &serde_json::to_vec(&original).unwrap(), 0).unwrap();
	let selected = prepare_request(
		&native_config(),
		"hia_verify",
		legacy.worker.arguments.clone(),
		Path::new("/controller"),
	)
	.unwrap();
	// These expected values use the Python producer's canonical UTF-8 JSON.
	for (request, expected, other) in [
		(
			legacy,
			"6604a2c95cdcabf1c136d786b1d10dea92eacea91e53a930d35507608dc785b6",
			"ef5a5cc010aaf77cc9056e0835e5faeb7edcf0e4b87a3c1b69173ca3308f44c0",
		),
		(
			selected,
			"ef5a5cc010aaf77cc9056e0835e5faeb7edcf0e4b87a3c1b69173ca3308f44c0",
			"6604a2c95cdcabf1c136d786b1d10dea92eacea91e53a930d35507608dc785b6",
		),
	] {
		let mut report = rejected_report(&request);
		report["response"] = original["response"].clone();
		if let Some(digest) = &request.profile.native_helpers_sha256 {
			report["native_helpers_sha256"] = json!(digest);
			report["response"]["result"]["checks"][0]["checker"]["installation"]
				["native_helpers_sha256"] = json!(digest);
		}
		report["response"]["result"]["checks"][0]["checker"]["native_selection_sha256"] =
			json!(expected);
		validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
		for foreign in [
			other,
			"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
		] {
			let mut changed = report.clone();
			changed["response"]["result"]["checks"][0]["checker"]["native_selection_sha256"] =
				json!(foreign);
			hia_contract::validate_output("hia_verify", &changed["response"]).unwrap();
			let error =
				validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).unwrap_err();
			assert!(error.to_string().contains("proof native selection differs"));
		}
	}
}

fn shared_selfhost_config() -> RuntimeConfig {
	let mut config = selfhost_config();
	config
		.hia_worker
		.as_mut()
		.unwrap()
		.selfhost_delivery_profile = Some(SELFHOST_SCALAR_SHARED_DELIVERY.into());
	config
}

#[test]
fn scalar_shared_selection_is_fixed_and_retains_original_request_owner() {
	let prepare = |config: &RuntimeConfig| {
		prepare_request(
			config,
			"hia_artifact",
			artifact_request("input"),
			Path::new("/controller"),
		)
		.unwrap()
	};
	let object = prepare(&selfhost_config());
	let shared = prepare(&shared_selfhost_config());
	let repeated = prepare(&shared_selfhost_config());
	assert_eq!(object.params.idempotency_key, shared.params.idempotency_key);
	assert_eq!(
		shared.params.idempotency_key,
		repeated.params.idempotency_key
	);
	assert_eq!(shared.params.stdin, repeated.params.stdin);
	assert_ne!(object.worker.profile_sha256, shared.worker.profile_sha256);
	assert_ne!(object.worker.request_sha256, shared.worker.request_sha256);
	assert_ne!(
		super::super::runtime::jobs::request_digest(&object.params).unwrap(),
		super::super::runtime::jobs::request_digest(&shared.params).unwrap()
	);
	assert!(serde_json::to_value(&object.profile)
		.unwrap()
		.get("selfhost_delivery_profile")
		.is_none());
	assert_eq!(
		serde_json::to_value(&shared.profile).unwrap()["selfhost_delivery_profile"],
		SELFHOST_SCALAR_SHARED_DELIVERY
	);
	assert_eq!(
		shared
			.params
			.args
			.windows(2)
			.filter(|pair| pair[0] == "--selfhost-delivery-profile"
				&& pair[1] == SELFHOST_SCALAR_SHARED_DELIVERY)
			.count(),
		1
	);
	assert!(!object
		.params
		.args
		.iter()
		.any(|arg| arg == "--selfhost-delivery-profile"));
	let report = rejected_report(&shared);
	validate_report(&shared, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
	let mut changed = report;
	changed["profile_sha256"] = json!(object.worker.profile_sha256);
	assert!(validate_report(&shared, &serde_json::to_vec(&changed).unwrap(), 0).is_err());
	let mut arguments = artifact_request("input");
	arguments["selfhost_delivery_profile"] = json!(SELFHOST_SCALAR_SHARED_DELIVERY);
	assert!(prepare_request(
		&shared_selfhost_config(),
		"hia_artifact",
		arguments,
		Path::new("/controller")
	)
	.is_err());
}

#[test]
fn scalar_shared_selection_requires_exact_profile_and_paired_compiler() {
	shared_selfhost_config().validate().unwrap();
	let mut no_compiler = config();
	no_compiler
		.hia_worker
		.as_mut()
		.unwrap()
		.selfhost_delivery_profile = Some(SELFHOST_SCALAR_SHARED_DELIVERY.into());
	assert!(no_compiler.validate().is_err());
	for unsupported in ["", "shared", "selfhost-shared-v1"] {
		let mut changed = selfhost_config();
		changed
			.hia_worker
			.as_mut()
			.unwrap()
			.selfhost_delivery_profile = Some(unsupported.into());
		assert!(changed.validate().is_err());
	}
	for field in ["selfhost_compiler_manifest", "selfhost_compiler_sha256"] {
		let mut changed = serde_json::to_value(shared_selfhost_config()).unwrap();
		changed["hia_worker"].as_object_mut().unwrap().remove(field);
		assert!(serde_json::from_value::<RuntimeConfig>(changed)
			.unwrap()
			.validate()
			.is_err());
	}
	for invalid in [json!(true), json!(1), json!({})] {
		let mut changed = serde_json::to_value(shared_selfhost_config()).unwrap();
		changed["hia_worker"]["selfhost_delivery_profile"] = invalid;
		assert!(serde_json::from_value::<RuntimeConfig>(changed).is_err());
	}
}

#[test]
fn scalar_shared_emission_preserves_selected_format_and_nonexecution_scope() {
	let canonical =
		json!({"kind":"canonical", "lowering_profile":{"id":"lowering", "sha256":"e".repeat(64)}});
	let (request, mut report) =
		emission_report(&shared_selfhost_config(), "shared", canonical.clone());
	report["response"]["result"]["selfhost_delivery_profile"] =
		json!(SELFHOST_SCALAR_SHARED_DELIVERY);
	report["response"]["result"]["linker_used"] = json!(true);
	validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
	for (field, invalid) in [
		("selfhost_delivery_profile", json!(null)),
		("selfhost_delivery_profile", json!("selfhost-shared-v1")),
		("linker_used", json!(false)),
		("codegen_backend", json!("hia-direct")),
		("native_execution_observed", json!(true)),
		("adopted", json!(true)),
	] {
		let mut changed = report.clone();
		changed["response"]["result"][field] = invalid;
		assert!(
			validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err(),
			"{field}"
		);
	}
	let mut missing = report.clone();
	missing["response"]["result"]
		.as_object_mut()
		.unwrap()
		.remove("selfhost_delivery_profile");
	assert!(validate_report(&request, &serde_json::to_vec(&missing).unwrap(), 0).is_err());
	let (object_request, mut wrong_kind) =
		emission_report(&shared_selfhost_config(), "object", canonical.clone());
	wrong_kind["response"]["result"] = report["response"]["result"].clone();
	assert!(validate_report(
		&object_request,
		&serde_json::to_vec(&wrong_kind).unwrap(),
		0
	)
	.is_err());
	for selected in [config(), selfhost_config()] {
		let (original, mut changed) = emission_report(&selected, "shared", canonical.clone());
		changed["response"]["result"] = report["response"]["result"].clone();
		assert!(validate_report(&original, &serde_json::to_vec(&changed).unwrap(), 0).is_err());
	}
	let reference = json!({"id":"plan", "sha256":"c".repeat(64), "uri":"hia://artifacts/plan"});
	let plan = json!({"kind":"agent_plan", "plan_profile":{"id":"plan", "sha256":"e".repeat(64)},
		"plan":reference, "verification_receipt":reference});
	let (planned, mut wrong_plan) = emission_report(&shared_selfhost_config(), "shared", plan);
	wrong_plan["response"]["result"] = report["response"]["result"].clone();
	assert!(validate_report(&planned, &serde_json::to_vec(&wrong_plan).unwrap(), 0).is_err());
	validate_report(
		&planned,
		&serde_json::to_vec(&rejected_report(&planned)).unwrap(),
		0,
	)
	.unwrap();
}

#[test]
fn scalar_shared_proof_method_is_bound_to_its_selected_delivery() {
	for selected in [
		config(),
		selfhost_config(),
		shared_selfhost_config(),
		executing_shared_selfhost_config(),
	] {
		let (_, baseline) = scoped_verification_report();
		let mut response = baseline["response"].clone();
		let reference = response["result"]["candidate"].clone();
		let subject = json!({"kind":"native_artifact",
			"backend_profile":{"id":"shared-backend", "sha256":"f".repeat(64)},
			"native_artifact":reference, "build_receipt":reference});
		response["result"]["subject"] = subject.clone();
		let check = &mut response["result"]["checks"][0];
		for (name, value) in subject.as_object().unwrap() {
			check["subject"][name] = value.clone();
		}
		check["claim"] = json!("lowering_refinement");
		check["property"]["id"] = json!("lowering_refinement");
		check["checker"]["method"] = json!("independent_selfhost_scalar_shared_validation");
		let profile = selected.hia_worker.as_ref().unwrap();
		check["checker"]["installation"]["backend_sha256"] = json!(profile.backend_sha256);
		let arguments = json!({"catalog_sha256":hia_contract::catalog_sha256(),
			"context":check["subject"]["context"], "request_key":"scalar-shared-proof",
			"candidate":check["subject"]["candidate"], "base_program":null,
			"validation_profile":check["profile"], "subject":subject,
			"claims":["lowering_refinement"]});
		let request =
			prepare_request(&selected, "hia_verify", arguments, Path::new("/controller")).unwrap();
		let mut report = rejected_report(&request);
		report["response"] = response;
		hia_contract::validate_output("hia_verify", &report["response"]).unwrap();
		let admitted = validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0);
		if profile.selfhost_delivery_profile.is_some() {
			admitted.unwrap();
			for method in [
				"complete_native_rederivation",
				"independent_safe_core_machine_validation",
			] {
				let mut changed = report.clone();
				changed["response"]["result"]["checks"][0]["checker"]["method"] = json!(method);
				assert!(
					validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err()
				);
			}
		} else {
			assert!(admitted.is_err());
		}
	}
}

fn executing_shared_selfhost_config() -> RuntimeConfig {
	let mut config = shared_selfhost_config();
	config
		.hia_worker
		.as_mut()
		.unwrap()
		.selfhost_execution_profile = Some(SELFHOST_SCALAR_SHARED_EXECUTION.into());
	config
}

#[test]
fn scalar_shared_execution_preserves_owner_and_binds_fixed_admin_inputs() {
	let prepare = |config: &RuntimeConfig| {
		prepare_request(
			config,
			"hia_artifact",
			artifact_request("input"),
			Path::new("/controller"),
		)
		.unwrap()
	};
	let delivery = prepare(&shared_selfhost_config());
	let execution = prepare(&executing_shared_selfhost_config());
	let repeated = prepare(&executing_shared_selfhost_config());
	assert_eq!(
		delivery.params.idempotency_key,
		execution.params.idempotency_key
	);
	assert_eq!(
		execution.params.idempotency_key,
		repeated.params.idempotency_key
	);
	assert_eq!(execution.params.stdin, repeated.params.stdin);
	assert_ne!(
		delivery.worker.profile_sha256,
		execution.worker.profile_sha256
	);
	assert_ne!(
		delivery.worker.request_sha256,
		execution.worker.request_sha256
	);
	assert_ne!(
		super::super::runtime::jobs::request_digest(&delivery.params).unwrap(),
		super::super::runtime::jobs::request_digest(&execution.params).unwrap()
	);
	assert!(serde_json::to_value(&delivery.profile)
		.unwrap()
		.get("selfhost_execution_profile")
		.is_none());
	assert_eq!(
		serde_json::to_value(&execution.profile).unwrap()["selfhost_execution_profile"],
		SELFHOST_SCALAR_SHARED_EXECUTION
	);
	assert_eq!(
		execution
			.params
			.args
			.windows(2)
			.filter(|pair| pair[0] == "--selfhost-execution-profile"
				&& pair[1] == SELFHOST_SCALAR_SHARED_EXECUTION)
			.count(),
		1
	);
	assert!(!delivery
		.params
		.args
		.iter()
		.any(|arg| arg == "--selfhost-execution-profile"));
	assert!(!execution
		.params
		.env
		.keys()
		.any(|key| key.starts_with("HEPTA_HIA_")));
	let report = rejected_report(&execution);
	validate_report(&execution, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
	let mut wrong_profile = report;
	wrong_profile["profile_sha256"] = json!(delivery.worker.profile_sha256);
	assert!(validate_report(&execution, &serde_json::to_vec(&wrong_profile).unwrap(), 0).is_err());
	for field in ["selfhost_execution_profile", "execution_profile"] {
		let mut arguments = artifact_request("input");
		arguments[field] = json!(SELFHOST_SCALAR_SHARED_EXECUTION);
		assert!(prepare_request(
			&executing_shared_selfhost_config(),
			"hia_artifact",
			arguments,
			Path::new("/controller")
		)
		.is_err());
	}
}

#[test]
fn scalar_shared_execution_requires_exact_selection_delivery_and_compiler() {
	executing_shared_selfhost_config().validate().unwrap();
	for mut missing_delivery in [config(), selfhost_config()] {
		missing_delivery
			.hia_worker
			.as_mut()
			.unwrap()
			.selfhost_execution_profile = Some(SELFHOST_SCALAR_SHARED_EXECUTION.into());
		assert!(missing_delivery.validate().is_err());
	}
	for field in [
		"selfhost_compiler_manifest",
		"selfhost_compiler_sha256",
		"selfhost_delivery_profile",
	] {
		let mut changed = serde_json::to_value(executing_shared_selfhost_config()).unwrap();
		changed["hia_worker"].as_object_mut().unwrap().remove(field);
		assert!(serde_json::from_value::<RuntimeConfig>(changed)
			.unwrap()
			.validate()
			.is_err());
	}
	for unsupported in [
		"",
		"shared",
		"selfhost-scalar-shared-v1",
		"selfhost-scalar-shared-execution-v2",
	] {
		let mut changed = executing_shared_selfhost_config();
		changed
			.hia_worker
			.as_mut()
			.unwrap()
			.selfhost_execution_profile = Some(unsupported.into());
		assert!(changed.validate().is_err());
	}
	for invalid in [json!(true), json!(1), json!({})] {
		let mut changed = serde_json::to_value(executing_shared_selfhost_config()).unwrap();
		changed["hia_worker"]["selfhost_execution_profile"] = invalid;
		assert!(serde_json::from_value::<RuntimeConfig>(changed).is_err());
	}
}

fn execution_scope_report(config: &RuntimeConfig, tool: &str) -> (PreparedRequest, Value) {
	let (arguments, result) = if tool == "hia_adopt" {
		let (original, report) = version_transition_report("hia_adopt", "7", "11", "12", "12");
		(
			original.worker.arguments,
			report["response"]["result"].clone(),
		)
	} else {
		assert_eq!(tool, "hia_evaluate");
		let artifact = json!({"id":"evaluation-image", "sha256":"d".repeat(64),
			"uri":"hia://artifacts/evaluation-image"});
		let arguments = json!({"catalog_sha256":hia_contract::catalog_sha256(),
			"context":{"id":"context", "sha256":"c".repeat(64)}, "request_key":"evaluate-1",
			"baseline_artifact":artifact, "candidate_artifact":artifact, "build_receipt":artifact,
			"verification_receipts":[artifact]});
		let result = json!({"baseline_artifact":artifact, "candidate_artifact":artifact,
			"evaluation_receipt":artifact, "report_complete":true, "planned_workload_complete":true,
			"termination_confirmed":true, "outcome":"unchanged", "measurements":artifact,
			"full_cost_ledger":artifact, "adopted":false});
		(arguments, result)
	};
	let request = prepare_request(config, tool, arguments, Path::new("/controller")).unwrap();
	let mut report = rejected_report(&request);
	report["response"] = json!({"contract_version":hia_contract::CONTRACT_VERSION,
		"request_id":"execution-scope-1", "status":"completed", "result":result});
	if let Some(execution) = &request.profile.selfhost_execution_profile {
		report["response"]["result"]["selfhost_execution_profile"] = json!(execution);
	}
	(request, report)
}

#[test]
fn scalar_shared_execution_results_require_the_selected_profile_without_legacy_promotion() {
	for tool in ["hia_evaluate", "hia_adopt"] {
		let (legacy, report) = execution_scope_report(&config(), tool);
		validate_report(&legacy, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
		let mut unexpected = report;
		unexpected["response"]["result"]["selfhost_execution_profile"] =
			json!(SELFHOST_SCALAR_SHARED_EXECUTION);
		hia_contract::validate_output(tool, &unexpected["response"]).unwrap();
		assert!(validate_report(&legacy, &serde_json::to_vec(&unexpected).unwrap(), 0).is_err());

		let (delivery, denied) = execution_scope_report(&shared_selfhost_config(), tool);
		let error =
			validate_report(&delivery, &serde_json::to_vec(&denied).unwrap(), 0).unwrap_err();
		assert!(error
			.to_string()
			.contains("does not support evaluation or adoption"));

		let (execution, admitted) =
			execution_scope_report(&executing_shared_selfhost_config(), tool);
		validate_report(&execution, &serde_json::to_vec(&admitted).unwrap(), 0).unwrap();
		for invalid in [Value::Null, json!("selfhost-scalar-shared-execution-v2")] {
			let mut changed = admitted.clone();
			changed["response"]["result"]["selfhost_execution_profile"] = invalid;
			assert!(
				validate_report(&execution, &serde_json::to_vec(&changed).unwrap(), 0).is_err()
			);
		}
		let mut missing = admitted;
		missing["response"]["result"]
			.as_object_mut()
			.unwrap()
			.remove("selfhost_execution_profile");
		hia_contract::validate_output(tool, &missing["response"]).unwrap();
		assert!(validate_report(&execution, &serde_json::to_vec(&missing).unwrap(), 0).is_err());
	}
}

#[test]
fn scalar_shared_execution_keeps_artifact_and_epoch_bindings() {
	let (evaluation, mut report) =
		execution_scope_report(&executing_shared_selfhost_config(), "hia_evaluate");
	validate_report(&evaluation, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
	report["response"]["result"]["baseline_artifact"]["sha256"] = json!("e".repeat(64));
	let error = validate_report(&evaluation, &serde_json::to_vec(&report).unwrap(), 0).unwrap_err();
	assert!(error.to_string().contains("different baseline_artifact"));
	let (adoption, mut report) =
		execution_scope_report(&executing_shared_selfhost_config(), "hia_adopt");
	validate_report(&adoption, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
	report["response"]["result"]["current"]["epoch"] = json!("11");
	let error = validate_report(&adoption, &serde_json::to_vec(&report).unwrap(), 0).unwrap_err();
	assert!(error.to_string().contains("expected epoch exactly once"));
}

fn leaf_selfhost_config(execution: bool) -> RuntimeConfig {
	let mut config = selfhost_config();
	let profile = config.hia_worker.as_mut().unwrap();
	profile.selfhost_delivery_profile = Some(SELFHOST_SCALAR_LEAF_DELIVERY.into());
	if execution {
		profile.selfhost_execution_profile = Some(SELFHOST_SCALAR_LEAF_EXECUTION.into());
	}
	config
}

#[test]
fn scalar_leaf_selection_requires_matching_delivery_execution_and_manifest_pins() {
	let admitted = [
		(None, None),
		(Some(SELFHOST_SCALAR_SHARED_DELIVERY), None),
		(
			Some(SELFHOST_SCALAR_SHARED_DELIVERY),
			Some(SELFHOST_SCALAR_SHARED_EXECUTION),
		),
		(Some(SELFHOST_SCALAR_LEAF_DELIVERY), None),
		(
			Some(SELFHOST_SCALAR_LEAF_DELIVERY),
			Some(SELFHOST_SCALAR_LEAF_EXECUTION),
		),
	];
	for pins in [false, true] {
		for delivery in [
			None,
			Some(SELFHOST_SCALAR_SHARED_DELIVERY),
			Some(SELFHOST_SCALAR_LEAF_DELIVERY),
		] {
			for execution in [
				None,
				Some(SELFHOST_SCALAR_SHARED_EXECUTION),
				Some(SELFHOST_SCALAR_LEAF_EXECUTION),
			] {
				let mut selected = if pins { selfhost_config() } else { config() };
				let profile = selected.hia_worker.as_mut().unwrap();
				profile.selfhost_delivery_profile = delivery.map(str::to_owned);
				profile.selfhost_execution_profile = execution.map(str::to_owned);
				let expected = if pins {
					admitted.contains(&(delivery, execution))
						&& !(hia_contract::C703_CONTRACT_SELECTED
							&& (delivery == Some(SELFHOST_SCALAR_LEAF_DELIVERY)
								|| execution == Some(SELFHOST_SCALAR_LEAF_EXECUTION)))
				} else {
					delivery.is_none() && execution.is_none()
				};
				assert_eq!(
					selected.validate().is_ok(),
					expected,
					"pins={pins} delivery={delivery:?} execution={execution:?}"
				);
			}
		}
	}
	for field in ["selfhost_compiler_manifest", "selfhost_compiler_sha256"] {
		let mut selected = serde_json::to_value(leaf_selfhost_config(true)).unwrap();
		selected["hia_worker"]
			.as_object_mut()
			.unwrap()
			.remove(field);
		assert!(serde_json::from_value::<RuntimeConfig>(selected)
			.unwrap()
			.validate()
			.is_err());
	}
	for invalid in ["", "scalar-leaf", "selfhost-scalar-leaf-v2"] {
		let mut selected = leaf_selfhost_config(false);
		selected
			.hia_worker
			.as_mut()
			.unwrap()
			.selfhost_delivery_profile = Some(invalid.into());
		assert!(selected.validate().is_err());
	}
	for invalid in ["", "leaf", "selfhost-scalar-leaf-execution-v2"] {
		let mut selected = leaf_selfhost_config(true);
		selected
			.hia_worker
			.as_mut()
			.unwrap()
			.selfhost_execution_profile = Some(invalid.into());
		assert!(selected.validate().is_err());
	}
}

#[test]
fn scalar_leaf_selection_binds_fixed_argv_without_changing_the_operation_owner() {
	let prepare = |selected: &RuntimeConfig| {
		prepare_request(
			selected,
			"hia_artifact",
			artifact_request("input"),
			Path::new("/controller"),
		)
		.unwrap()
	};
	let selections = [
		selfhost_config(),
		shared_selfhost_config(),
		executing_shared_selfhost_config(),
		leaf_selfhost_config(false),
		leaf_selfhost_config(true),
	];
	if hia_contract::C703_CONTRACT_SELECTED {
		let supported: Vec<_> = selections[..3].iter().map(prepare).collect();
		let mut profiles = std::collections::BTreeSet::new();
		let mut requests = std::collections::BTreeSet::new();
		for original in &supported {
			assert_eq!(
				original.params.idempotency_key,
				supported[0].params.idempotency_key
			);
			assert!(profiles.insert(original.worker.profile_sha256.clone()));
			assert!(requests.insert(original.worker.request_sha256.clone()));
			validate_report(
				original,
				&serde_json::to_vec(&rejected_report(original)).unwrap(),
				0,
			)
			.unwrap();
		}
		for selected in &selections[3..] {
			let ordinary = assert_c703_operator_profile_denied(
				selected,
				"hia_artifact",
				artifact_request("input"),
			);
			assert_eq!(
				ordinary.params.idempotency_key,
				supported[0].params.idempotency_key
			);
		}
		return;
	}
	let requests: Vec<_> = selections.iter().map(prepare).collect();
	let owner = requests[0].params.idempotency_key.clone();
	let mut profiles = std::collections::BTreeSet::new();
	let mut requests_sha256 = std::collections::BTreeSet::new();
	let mut processes_sha256 = std::collections::BTreeSet::new();
	for request in &requests {
		assert_eq!(request.params.idempotency_key, owner);
		assert!(profiles.insert(request.worker.profile_sha256.clone()));
		assert!(requests_sha256.insert(request.worker.request_sha256.clone()));
		assert!(processes_sha256
			.insert(super::super::runtime::jobs::request_digest(&request.params).unwrap()));
	}
	let selected = &requests[4];
	let repeated = prepare(&leaf_selfhost_config(true));
	assert_eq!(selected.params.stdin, repeated.params.stdin);
	assert_eq!(selected.params.args, repeated.params.args);
	assert_eq!(
		serde_json::to_value(&selected.profile).unwrap()["selfhost_delivery_profile"],
		SELFHOST_SCALAR_LEAF_DELIVERY
	);
	assert_eq!(
		serde_json::to_value(&selected.profile).unwrap()["selfhost_execution_profile"],
		SELFHOST_SCALAR_LEAF_EXECUTION
	);
	for (flag, value) in [
		(
			"--selfhost-compiler-manifest",
			selected
				.profile
				.selfhost_compiler_manifest
				.as_deref()
				.unwrap(),
		),
		(
			"--selfhost-compiler-sha256",
			selected
				.profile
				.selfhost_compiler_sha256
				.as_deref()
				.unwrap(),
		),
		("--selfhost-delivery-profile", SELFHOST_SCALAR_LEAF_DELIVERY),
		(
			"--selfhost-execution-profile",
			SELFHOST_SCALAR_LEAF_EXECUTION,
		),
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
		.env
		.keys()
		.any(|key| key.starts_with("HEPTA_HIA_")));
	let mut report = rejected_report(selected);
	validate_report(selected, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
	report["profile_sha256"] = json!(requests[2].worker.profile_sha256);
	assert!(validate_report(selected, &serde_json::to_vec(&report).unwrap(), 0).is_err());
}

#[test]
fn scalar_leaf_selection_cannot_be_supplied_by_mcp_arguments() {
	// Reach caller-schema validation under a genuinely admitted ordinary profile
	// in both builds; an unsupported operator profile must not mask this check.
	let ordinary = config();
	prepare_request(
		&ordinary,
		"hia_artifact",
		artifact_request("input"),
		Path::new("/controller"),
	)
	.unwrap();
	for field in [
		"selfhost_compiler_manifest",
		"selfhost_compiler_sha256",
		"selfhost_delivery_profile",
		"selfhost_execution_profile",
		"delivery_profile",
		"execution_profile",
	] {
		let mut arguments = artifact_request("input");
		arguments[field] = json!(SELFHOST_SCALAR_LEAF_EXECUTION);
		assert!(
			hia_contract::validate_input("hia_artifact", &arguments).is_err(),
			"{field}"
		);
		let error = prepare_request(
			&ordinary,
			"hia_artifact",
			arguments,
			Path::new("/controller"),
		)
		.unwrap_err();
		assert!(
			!error.to_string().contains("c703-native-v1 build contract"),
			"{field}: {error}"
		);
	}
	for field in [
		"selfhost_compiler_manifest",
		"selfhost_compiler_sha256",
		"selfhost_delivery_profile",
		"selfhost_execution_profile",
		"delivery_profile",
		"execution_profile",
	] {
		let mut arguments = artifact_request("input");
		arguments[field] = json!(SELFHOST_SCALAR_LEAF_EXECUTION);
		assert!(
			prepare_request(
				&leaf_selfhost_config(true),
				"hia_artifact",
				arguments,
				Path::new("/controller"),
			)
			.is_err(),
			"{field}"
		);
	}
}

#[test]
fn scalar_leaf_emission_binding_requires_explicit_leaf_codegen() {
	if hia_contract::C703_CONTRACT_SELECTED {
		let arguments = c703_scenario_arguments("hia_emit");
		for execution in [false, true] {
			assert_c703_operator_profile_denied(
				&leaf_selfhost_config(execution),
				"hia_emit",
				arguments.clone(),
			);
		}
		let mut unsupported = arguments;
		unsupported["codegen"] = json!({"kind":"explicit_scalar_leaf",
			"plan_profile":{"id":"leaf-plan-profile", "sha256":"e".repeat(64)},
			"plan":{"id":"leaf-plan", "sha256":"c".repeat(64), "uri":"hia://artifacts/leaf-plan"}});
		assert!(hia_contract::validate_input("hia_emit", &unsupported).is_err());
		assert!(
			prepare_request(&config(), "hia_emit", unsupported, Path::new("/controller")).is_err()
		);
		return;
	}
	let canonical =
		json!({"kind":"canonical", "lowering_profile":{"id":"lowering", "sha256":"e".repeat(64)}});
	let (old, mut report) = emission_report(&shared_selfhost_config(), "shared", canonical);
	let reference = json!({"id":"leaf-plan", "sha256":"c".repeat(64),
		"uri":"hia://artifacts/leaf-plan"});
	let mut arguments = old.worker.arguments;
	arguments["codegen"] = json!({"kind":"explicit_scalar_leaf",
		"plan_profile":{"id":"leaf-plan-profile", "sha256":"e".repeat(64)}, "plan":reference});
	report["response"]["result"]["selfhost_delivery_profile"] =
		json!(SELFHOST_SCALAR_LEAF_DELIVERY);
	report["response"]["result"]["linker_used"] = json!(true);
	let profile = leaf_selfhost_config(false).hia_worker.unwrap();
	validate_result_bindings("hia_emit", &arguments, &report["response"], &profile).unwrap();
	let request = prepare_request(
		&leaf_selfhost_config(false),
		"hia_emit",
		arguments.clone(),
		Path::new("/controller"),
	)
	.unwrap();
	let mut complete = rejected_report(&request);
	complete["response"] = report["response"].clone();
	validate_report(&request, &serde_json::to_vec(&complete).unwrap(), 0).unwrap();
	let mut premature = arguments.clone();
	premature["codegen"]["verification_receipt"] = reference.clone();
	assert!(prepare_request(
		&leaf_selfhost_config(false),
		"hia_emit",
		premature,
		Path::new("/controller")
	)
	.is_err());
	for codegen in ["canonical", "agent_plan"] {
		let mut changed = arguments.clone();
		changed["codegen"]["kind"] = json!(codegen);
		assert!(
			validate_result_bindings("hia_emit", &changed, &report["response"], &profile).is_err()
		);
	}
	for output_kind in ["object", "assembly"] {
		let mut changed = arguments.clone();
		changed["output_kind"] = json!(output_kind);
		assert!(
			validate_result_bindings("hia_emit", &changed, &report["response"], &profile).is_err()
		);
	}
	for (field, invalid) in [
		(
			"selfhost_delivery_profile",
			json!(SELFHOST_SCALAR_SHARED_DELIVERY),
		),
		("codegen_backend", json!("hia-direct")),
		("linker_used", json!(false)),
	] {
		let mut changed = report["response"].clone();
		changed["result"][field] = invalid;
		assert!(validate_result_bindings("hia_emit", &arguments, &changed, &profile).is_err());
	}
	for selected in [config(), selfhost_config(), shared_selfhost_config()] {
		assert!(validate_result_bindings(
			"hia_emit",
			&arguments,
			&report["response"],
			selected.hia_worker.as_ref().unwrap(),
		)
		.is_err());
	}
}

#[test]
fn scalar_leaf_proof_binding_cannot_reuse_the_b04_checker_identity() {
	for selected in [
		config(),
		selfhost_config(),
		shared_selfhost_config(),
		executing_shared_selfhost_config(),
		leaf_selfhost_config(false),
		leaf_selfhost_config(true),
	] {
		let (_, baseline) = scoped_verification_report();
		let mut response = baseline["response"].clone();
		let reference = response["result"]["candidate"].clone();
		let subject = json!({"kind":"native_artifact",
			"backend_profile":{"id":"leaf-backend", "sha256":"f".repeat(64)},
			"native_artifact":reference, "build_receipt":reference});
		response["result"]["subject"] = subject.clone();
		let check = &mut response["result"]["checks"][0];
		for (name, value) in subject.as_object().unwrap() {
			check["subject"][name] = value.clone();
		}
		check["claim"] = json!("lowering_refinement");
		check["property"]["id"] = json!("lowering_refinement");
		check["checker"]["method"] = json!("independent_selfhost_scalar_leaf_validation");
		let profile = selected.hia_worker.as_ref().unwrap();
		check["checker"]["installation"]["backend_sha256"] = json!(profile.backend_sha256);
		let arguments = json!({"catalog_sha256":hia_contract::catalog_sha256(),
			"context":check["subject"]["context"], "request_key":"scalar-leaf-proof",
			"candidate":check["subject"]["candidate"], "base_program":null,
			"validation_profile":check["profile"], "subject":subject,
			"claims":["lowering_refinement"]});
		if hia_contract::C703_CONTRACT_SELECTED
			&& profile.selfhost_delivery_profile.as_deref() == Some(SELFHOST_SCALAR_LEAF_DELIVERY)
		{
			assert_c703_operator_profile_denied(&selected, "hia_verify", arguments.clone());
			continue;
		}
		let request = prepare_request(
			&selected,
			"hia_verify",
			arguments.clone(),
			Path::new("/controller"),
		)
		.unwrap();
		let mut complete = rejected_report(&request);
		complete["response"] = response.clone();
		let result = validate_report(&request, &serde_json::to_vec(&complete).unwrap(), 0);
		if profile.selfhost_delivery_profile.as_deref() == Some(SELFHOST_SCALAR_LEAF_DELIVERY) {
			result.unwrap();
			for method in [
				"independent_selfhost_scalar_shared_validation",
				"complete_native_rederivation",
				"independent_safe_core_machine_validation",
			] {
				let mut changed = response.clone();
				changed["result"]["checks"][0]["checker"]["method"] = json!(method);
				assert!(
					validate_result_bindings("hia_verify", &arguments, &changed, profile).is_err()
				);
			}
		} else {
			assert!(result.is_err());
		}
	}
}

#[test]
fn scalar_leaf_execution_binding_requires_the_new_explicit_execution_selection() {
	if hia_contract::C703_CONTRACT_SELECTED {
		for tool in ["hia_evaluate", "hia_adopt"] {
			let (shared, report) =
				execution_scope_report(&executing_shared_selfhost_config(), tool);
			hia_contract::validate_input(tool, &shared.worker.arguments).unwrap();
			hia_contract::validate_output(tool, &report["response"]).unwrap();
			validate_report(&shared, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
			for execution in [false, true] {
				assert_c703_operator_profile_denied(
					&leaf_selfhost_config(execution),
					tool,
					shared.worker.arguments.clone(),
				);
			}
			let mut unsupported = report;
			unsupported["response"]["result"]["selfhost_execution_profile"] =
				json!(SELFHOST_SCALAR_LEAF_EXECUTION);
			assert!(
				validate_report(&shared, &serde_json::to_vec(&unsupported).unwrap(), 0).is_err()
			);
		}
		return;
	}
	for tool in ["hia_evaluate", "hia_adopt"] {
		let (selected, report) = execution_scope_report(&leaf_selfhost_config(true), tool);
		validate_report(&selected, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
		validate_result_bindings(
			tool,
			&selected.worker.arguments,
			&report["response"],
			&selected.profile,
		)
		.unwrap();
		for wrong in [
			Value::Null,
			json!(SELFHOST_SCALAR_SHARED_EXECUTION),
			json!("selfhost-scalar-leaf-execution-v2"),
		] {
			let mut changed = report["response"].clone();
			changed["result"]["selfhost_execution_profile"] = wrong;
			assert!(validate_result_bindings(
				tool,
				&selected.worker.arguments,
				&changed,
				&selected.profile
			)
			.is_err());
		}
		let mut missing = report["response"].clone();
		missing["result"]
			.as_object_mut()
			.unwrap()
			.remove("selfhost_execution_profile");
		assert!(validate_result_bindings(
			tool,
			&selected.worker.arguments,
			&missing,
			&selected.profile
		)
		.is_err());
		for old in [
			config(),
			selfhost_config(),
			shared_selfhost_config(),
			executing_shared_selfhost_config(),
			leaf_selfhost_config(false),
		] {
			assert!(validate_result_bindings(
				tool,
				&selected.worker.arguments,
				&report["response"],
				old.hia_worker.as_ref().unwrap(),
			)
			.is_err());
		}
		let (delivery, denied) = execution_scope_report(&leaf_selfhost_config(false), tool);
		let error = validate_result_bindings(
			tool,
			&delivery.worker.arguments,
			&denied["response"],
			&delivery.profile,
		)
		.unwrap_err();
		assert!(error
			.to_string()
			.contains("does not support evaluation or adoption"));
	}
}

// This is a configuration refusal under the other fixed build contract.
// The same ordinary request remains admitted; no unsupported owner is prepared.
fn assert_compile_only_c703_profile_denied(selected: &RuntimeConfig, expected: &str) {
	assert_c703_build_contract_selected();
	let encoded = serde_json::to_value(selected).unwrap();
	let decoded: RuntimeConfig = serde_json::from_value(encoded.clone()).unwrap();
	assert_eq!(serde_json::to_value(&decoded).unwrap(), encoded);
	assert_eq!(
		decoded.hia_worker.as_ref().unwrap().catalog_sha256,
		hia_contract::catalog_sha256()
	);
	assert_eq!(
		decoded.validate().unwrap_err().root_cause().to_string(),
		expected
	);
	for (tool, arguments) in [
		("hia_artifact", artifact_request("compile-only selection")),
		("hia_describe", json!({"section":"manifest"})),
	] {
		let baseline = config();
		let admitted =
			prepare_request(&baseline, tool, arguments.clone(), Path::new("/controller")).unwrap();
		validate_report(
			&admitted,
			&serde_json::to_vec(&rejected_report(&admitted)).unwrap(),
			0,
		)
		.unwrap();
		assert_eq!(
			prepare_request(&decoded, tool, arguments.clone(), Path::new("/controller"))
				.unwrap_err()
				.root_cause()
				.to_string(),
			expected
		);
		let repeated =
			prepare_request(&baseline, tool, arguments, Path::new("/controller")).unwrap();
		assert_eq!(admitted.params.stdin, repeated.params.stdin);
		assert_eq!(admitted.params.args, repeated.params.args);
		assert_eq!(
			admitted.params.idempotency_key,
			repeated.params.idempotency_key
		);
		assert_eq!(
			admitted.worker.profile_sha256,
			repeated.worker.profile_sha256
		);
		assert_eq!(
			admitted.worker.request_sha256,
			repeated.worker.request_sha256
		);
	}
}

// Resource workspace transport controls only. They do not map HIA images, build
// modules, execute ELF, or substitute for the real installed-worker qualification.
const RESOURCE_WORKSPACE_FIELDS: [&str; 9] = [
	"resource_workspace_profile",
	"resource_workspace_graph_manifest",
	"resource_workspace_graph_manifest_sha256",
	"resource_workspace_object_manifest",
	"resource_workspace_object_manifest_sha256",
	"resource_workspace_linker_manifest",
	"resource_workspace_linker_manifest_sha256",
	"resource_workspace_frontend_manifest",
	"resource_workspace_frontend_manifest_sha256",
];

fn resource_workspace_config() -> RuntimeConfig {
	let mut selected = config();
	let profile = selected.hia_worker.as_mut().unwrap();
	profile.resource_workspace_profile = Some(ResourceWorkspaceProfile::FourOwnerElfV1);
	profile.resource_workspace_graph_manifest = Some("/srv/hia-install/resource-graph.json".into());
	profile.resource_workspace_graph_manifest_sha256 = Some("3".repeat(64));
	profile.resource_workspace_object_manifest =
		Some("/srv/hia-install/resource-object.json".into());
	profile.resource_workspace_object_manifest_sha256 = Some("4".repeat(64));
	profile.resource_workspace_linker_manifest =
		Some("/srv/hia-install/resource-linker.json".into());
	profile.resource_workspace_linker_manifest_sha256 = Some("5".repeat(64));
	profile.resource_workspace_frontend_manifest =
		Some("/srv/hia-install/resource-frontend.json".into());
	profile.resource_workspace_frontend_manifest_sha256 = Some("6".repeat(64));
	selected
}

fn resource_workspace_emission_report(output_kind: &str) -> (PreparedRequest, Value) {
	let codegen = json!({"kind":"canonical",
		"lowering_profile":{"id":"lowering","sha256":"e".repeat(64)}});
	let (template, original) = emission_report(&resource_workspace_config(), output_kind, codegen);
	let mut arguments = template.worker.arguments.clone();
	arguments["verification_receipts"] = json!([{
		"id":"core-receipt", "sha256":"9".repeat(64), "uri":"hia://artifacts/core-receipt"
	}]);
	let request = prepare_request(
		&resource_workspace_config(),
		"hia_emit",
		arguments,
		Path::new("/controller"),
	)
	.unwrap();
	let mut report = rejected_report(&request);
	report["response"] = original["response"].clone();
	let result = &mut report["response"]["result"];
	result["resource_workspace_profile"] = json!(ResourceWorkspaceProfile::FourOwnerElfV1.as_str());
	result["target_triple"] = json!("x86_64-unknown-linux-gnu");
	result["object_format"] = json!("elf");
	result["codegen_backend"] = json!("hia-native-resource-modules");
	result["linker_used"] = json!(true);
	(request, report)
}

fn resource_workspace_verification_report() -> (PreparedRequest, Value) {
	let (template, original) = scoped_verification_report();
	let request = prepare_request(
		&resource_workspace_config(),
		"hia_verify",
		template.worker.arguments.clone(),
		Path::new("/controller"),
	)
	.unwrap();
	let mut report = rejected_report(&request);
	report["response"] = original["response"].clone();
	let result = &mut report["response"]["result"];
	result["resource_workspace_profile"] = json!(ResourceWorkspaceProfile::FourOwnerElfV1.as_str());
	result["target_triple"] = json!("x86_64-unknown-linux-gnu");
	result["object_format"] = json!("elf");
	(request, report)
}

#[test]
fn resource_workspace_configuration_requires_exactly_nine_closed_admin_fields() {
	let full = serde_json::to_value(resource_workspace_config()).unwrap();
	for mask in 0_u16..512 {
		let mut raw = serde_json::to_value(config()).unwrap();
		for (index, field) in RESOURCE_WORKSPACE_FIELDS.iter().enumerate() {
			if mask & (1 << index) != 0 {
				raw["hia_worker"][*field] = full["hia_worker"][*field].clone();
			}
		}
		let parsed: RuntimeConfig = serde_json::from_value(raw).unwrap();
		assert_eq!(
			parsed.validate().is_ok(),
			mask == 0 || (mask == 511 && !hia_contract::C703_CONTRACT_SELECTED),
			"{mask}"
		);
	}
	let mut unknown = full.clone();
	unknown["hia_worker"]["resource_workspace_profile"] =
		json!("hepta.hia.agent.resource-workspace-elf.v999");
	assert!(serde_json::from_value::<RuntimeConfig>(unknown).is_err());
	for field in RESOURCE_WORKSPACE_FIELDS {
		for wrong in [json!(true), json!(7), json!({}), json!([])] {
			let mut raw = full.clone();
			raw["hia_worker"][field] = wrong;
			assert!(
				serde_json::from_value::<RuntimeConfig>(raw).is_err(),
				"{field}"
			);
		}
	}
	// ARM fields are optional registered administrator inputs. Explicit null
	// stays absent from the exact Resource profile and its durable identity.
	for field in [
		"hosted_scalar_object_profile",
		"hosted_scalar_object_owner_profile",
		"hosted_scalar_object_lowering_manifest",
		"hosted_scalar_object_lowering_manifest_sha256",
		"hosted_scalar_object_container_manifest",
		"hosted_scalar_object_container_manifest_sha256",
		"hosted_scalar_object_core_admission_manifest",
		"hosted_scalar_object_core_admission_manifest_sha256",
		"hosted_scalar_object_json_decode_manifest",
		"hosted_scalar_object_json_decode_manifest_sha256",
		"hosted_scalar_object_json_canonical_manifest",
		"hosted_scalar_object_json_canonical_manifest_sha256",
		"hosted_scalar_object_packet_manifest",
		"hosted_scalar_object_packet_manifest_sha256",
		"hosted_scalar_object_proof_profile",
	] {
		let mut raw = full.clone();
		raw["hia_worker"][field] = Value::Null;
		let parsed: RuntimeConfig = serde_json::from_value(raw).unwrap();
		assert_eq!(
			parsed.validate().is_ok(),
			!hia_contract::C703_CONTRACT_SELECTED,
			"{field}"
		);
		assert_eq!(
			serde_json::to_value(parsed.hia_worker.unwrap()).unwrap(),
			full["hia_worker"],
			"{field}"
		);
	}
	for unknown_field in [
		"hosted_scalar_object_unregistered",
		"resource_workspace_unregistered",
	] {
		let mut raw = full.clone();
		raw["hia_worker"][unknown_field] = Value::Null;
		assert!(
			serde_json::from_value::<RuntimeConfig>(raw).is_err(),
			"{unknown_field}"
		);
	}
	for legacy in [
		native_config(),
		selfhost_config(),
		shared_selfhost_config(),
		executing_shared_selfhost_config(),
		leaf_selfhost_config(false),
		leaf_selfhost_config(true),
		typed_workspace_config(),
	] {
		let mut raw = serde_json::to_value(legacy).unwrap();
		for field in RESOURCE_WORKSPACE_FIELDS {
			raw["hia_worker"][field] = full["hia_worker"][field].clone();
		}
		assert!(serde_json::from_value::<RuntimeConfig>(raw)
			.unwrap()
			.validate()
			.is_err());
	}
}

#[test]
fn resource_workspace_manifest_paths_and_digests_keep_the_existing_installation_policy() {
	let full = serde_json::to_value(resource_workspace_config()).unwrap();
	for field in RESOURCE_WORKSPACE_FIELDS.into_iter().skip(1) {
		for wrong in if field.ends_with("_sha256") {
			vec!["".into(), "a".repeat(63), "A".repeat(64), "g".repeat(64)]
		} else {
			vec![
				"".into(),
				"relative/owner.json".into(),
				"/outside/owner.json".into(),
				"/srv/hia-state/owner.json".into(),
				"/srv/blocked/owner.json".into(),
				"/srv/install/../owner.json".into(),
			]
		} {
			let mut raw = full.clone();
			raw["hosts"]["worker"]["protected_path_prefixes"] = json!(["/srv/blocked"]);
			raw["hia_worker"][field] = json!(wrong);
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
		"resource_workspace_object_manifest",
		"resource_workspace_linker_manifest",
		"resource_workspace_frontend_manifest",
	] {
		let mut raw = full.clone();
		raw["hia_worker"][field] = full["hia_worker"]["resource_workspace_graph_manifest"].clone();
		assert!(serde_json::from_value::<RuntimeConfig>(raw)
			.unwrap()
			.validate()
			.is_err());
	}
}

#[test]
fn resource_workspace_absence_preserves_legacy_serialization_and_request_bytes() {
	for original in [
		config(),
		native_config(),
		selfhost_config(),
		shared_selfhost_config(),
		executing_shared_selfhost_config(),
		leaf_selfhost_config(false),
		leaf_selfhost_config(true),
		typed_workspace_config(),
	] {
		let serialized = serde_json::to_value(&original).unwrap();
		assert!(RESOURCE_WORKSPACE_FIELDS
			.iter()
			.all(|field| serialized["hia_worker"].get(*field).is_none()));
		let mut raw = serialized.clone();
		for field in RESOURCE_WORKSPACE_FIELDS {
			raw["hia_worker"][field] = Value::Null;
		}
		let explicit_none: RuntimeConfig = serde_json::from_value(raw).unwrap();
		assert_eq!(serde_json::to_value(&explicit_none).unwrap(), serialized);
		let profile = original.hia_worker.as_ref().unwrap();
		if hia_contract::C703_CONTRACT_SELECTED
			&& (profile.selfhost_delivery_profile.as_deref() == Some(SELFHOST_SCALAR_LEAF_DELIVERY)
				|| profile.selfhost_execution_profile.as_deref()
					== Some(SELFHOST_SCALAR_LEAF_EXECUTION)
				|| profile.typed_scalar_workspace_profile.is_some()
				|| profile.resource_workspace_profile.is_some())
		{
			assert!(original.validate().is_err());
			assert!(explicit_none.validate().is_err());
			for selected in [&original, &explicit_none] {
				assert!(prepare_request(
					selected,
					"hia_artifact",
					artifact_request("same input"),
					Path::new("/controller"),
				)
				.is_err());
			}
			continue;
		}
		let a = prepare_request(
			&original,
			"hia_artifact",
			artifact_request("same input"),
			Path::new("/controller"),
		)
		.unwrap();
		let b = prepare_request(
			&explicit_none,
			"hia_artifact",
			artifact_request("same input"),
			Path::new("/controller"),
		)
		.unwrap();
		assert_eq!(a.params.args, b.params.args);
		assert_eq!(a.params.stdin, b.params.stdin);
		assert_eq!(a.worker.request_sha256, b.worker.request_sha256);
		assert_eq!(a.worker.profile_sha256, b.worker.profile_sha256);
		assert!(!a
			.params
			.args
			.iter()
			.any(|arg| arg.starts_with("--resource-workspace-")));
	}
}

#[test]
fn resource_workspace_fixed_argv_and_pins_bind_requests_without_new_owner_authority() {
	if hia_contract::C703_CONTRACT_SELECTED {
		assert_compile_only_c703_profile_denied(
			&resource_workspace_config(),
			"the c703-native-v1 build contract does not admit resource workspace operator profiles",
		);
		return;
	}
	let selected = resource_workspace_config();
	selected.validate().unwrap();
	let prepare = |config: &RuntimeConfig, tool: &str, args: Value| {
		prepare_request(config, tool, args, Path::new("/controller")).unwrap()
	};
	let request = prepare(&selected, "hia_artifact", artifact_request("workspace"));
	let query = prepare(&selected, "hia_describe", json!({"section":"manifest"}));
	let profile = serde_json::to_value(selected.hia_worker.as_ref().unwrap()).unwrap();
	for field in RESOURCE_WORKSPACE_FIELDS {
		let flag = format!("--{}", field.replace('_', "-"));
		let value = profile[field].as_str().unwrap();
		for prepared in [&request, &query] {
			assert_eq!(
				prepared
					.params
					.args
					.windows(2)
					.filter(|row| row[0] == flag && row[1] == value)
					.count(),
				1,
				"{field}"
			);
		}
	}
	let legacy = prepare(&config(), "hia_artifact", artifact_request("workspace"));
	assert_eq!(
		request.params.idempotency_key,
		legacy.params.idempotency_key
	);
	assert_ne!(request.worker.profile_sha256, legacy.worker.profile_sha256);
	assert_ne!(request.worker.request_sha256, legacy.worker.request_sha256);
	for field in RESOURCE_WORKSPACE_FIELDS.into_iter().skip(1) {
		let mut raw = serde_json::to_value(&selected).unwrap();
		raw["hia_worker"][field] = if field.ends_with("_sha256") {
			json!("7".repeat(64))
		} else {
			json!(format!("/srv/hia-install/next-{field}.json"))
		};
		let changed: RuntimeConfig = serde_json::from_value(raw).unwrap();
		let mutation = prepare(&changed, "hia_artifact", artifact_request("workspace"));
		let readonly = prepare(&changed, "hia_describe", json!({"section":"manifest"}));
		assert_eq!(
			mutation.params.idempotency_key,
			request.params.idempotency_key
		);
		assert_ne!(
			readonly.params.idempotency_key,
			query.params.idempotency_key
		);
		for (before, after) in [(&request, &mutation), (&query, &readonly)] {
			assert_ne!(before.worker.profile_sha256, after.worker.profile_sha256);
			assert_ne!(before.worker.request_sha256, after.worker.request_sha256);
			assert_ne!(
				super::super::runtime::jobs::request_digest(&before.params).unwrap(),
				super::super::runtime::jobs::request_digest(&after.params).unwrap()
			);
			assert_eq!(before.params.host, after.params.host);
			assert_eq!(before.params.executable, after.params.executable);
			assert_eq!(before.params.cwd, after.params.cwd);
			assert_eq!(before.params.env, after.params.env);
			assert_eq!(before.params.timeout_seconds, after.params.timeout_seconds);
			assert_eq!(
				before.params.memory_max_bytes,
				after.params.memory_max_bytes
			);
			assert_eq!(
				before.params.cpu_quota_percent,
				after.params.cpu_quota_percent
			);
			assert_eq!(before.params.nice, after.params.nice);
		}
		assert!(validate_report(
			&mutation,
			&serde_json::to_vec(&rejected_report(&request)).unwrap(),
			0
		)
		.is_err());
	}
}

#[test]
fn resource_workspace_emission_binds_the_selected_unexecuted_elf_scope() {
	if hia_contract::C703_CONTRACT_SELECTED {
		assert_compile_only_c703_profile_denied(
			&resource_workspace_config(),
			"the c703-native-v1 build contract does not admit resource workspace operator profiles",
		);
		return;
	}
	let (request, report) = resource_workspace_emission_report("executable");
	hia_contract::validate_output("hia_emit", &report["response"]).unwrap();
	validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
	for (field, value) in [
		("resource_workspace_profile", Value::Null),
		("target_triple", json!("aarch64-linux-android")),
		("object_format", json!("ELF64")),
		("codegen_backend", json!("hia-direct")),
		("linker_used", json!(false)),
		("native_execution_observed", json!(true)),
		("adopted", json!(true)),
		("llvm_codegen_used", json!(true)),
		("external_assembler_used", json!(true)),
		(
			"hosted_scalar_object_owner_profile",
			json!("hepta.hia.program.arm64-scalar-hia-lowering-object.v3"),
		),
	] {
		let mut changed = report.clone();
		changed["response"]["result"][field] = value;
		assert!(
			validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err(),
			"{field}"
		);
	}
	for kind in ["object", "shared"] {
		let (request, report) = resource_workspace_emission_report(kind);
		assert!(
			validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).is_err(),
			"{kind}"
		);
	}
	let mut args = request.worker.arguments.clone();
	args["verification_receipts"] = json!([]);
	assert!(
		validate_result_bindings("hia_emit", &args, &report["response"], &request.profile).is_err()
	);
	let mut args = request.worker.arguments.clone();
	args["codegen"]["kind"] = json!("machine_plan");
	assert!(
		validate_result_bindings("hia_emit", &args, &report["response"], &request.profile).is_err()
	);
}

#[test]
fn resource_workspace_schema_valid_reports_cannot_switch_operator_selection() {
	if hia_contract::C703_CONTRACT_SELECTED {
		assert_compile_only_c703_profile_denied(
			&resource_workspace_config(),
			"the c703-native-v1 build contract does not admit resource workspace operator profiles",
		);
		return;
	}
	let (selected, typed) = resource_workspace_emission_report("executable");
	let canonical = json!({"kind":"canonical",
		"lowering_profile":{"id":"lowering","sha256":"e".repeat(64)}});
	let (default, direct) = emission_report(&config(), "object", canonical);
	for response in [&typed["response"], &direct["response"]] {
		hia_contract::validate_output("hia_emit", response).unwrap();
	}
	let mut changed = rejected_report(&selected);
	changed["response"] = direct["response"].clone();
	assert!(validate_report(&selected, &serde_json::to_vec(&changed).unwrap(), 0).is_err());
	let mut changed = rejected_report(&default);
	changed["response"] = typed["response"].clone();
	assert!(validate_report(&default, &serde_json::to_vec(&changed).unwrap(), 0).is_err());
	for (field, value) in [
		(
			"hosted_scalar_object_profile",
			json!("hepta.hia.program.macos-arm64-scalar-object.v1"),
		),
		(
			"hosted_scalar_object_owner_profile",
			json!("hepta.hia.program.arm64-scalar-hia-lowering-object.v3"),
		),
		(
			"hosted_scalar_object_proof_profile",
			json!("hepta.hia.arm64-scalar-supplied-object-semantics.v1"),
		),
		("target_triple", json!("x86_64-unknown-linux-gnu")),
		("object_format", json!("elf")),
	] {
		let mut changed = direct["response"].clone();
		changed["result"][field] = value.clone();
		assert!(
			validate_result_bindings(
				"hia_emit",
				&default.worker.arguments,
				&changed,
				&default.profile
			)
			.is_err(),
			"{field}"
		);
		let (core, report) = scoped_verification_report();
		let mut changed = report["response"].clone();
		changed["result"][field] = value;
		assert!(
			validate_result_bindings(
				"hia_verify",
				&core.worker.arguments,
				&changed,
				&core.profile
			)
			.is_err(),
			"{field}"
		);
	}
	let mut executable_arguments = default.worker.arguments.clone();
	executable_arguments["output_kind"] = json!("executable");
	assert!(validate_result_bindings(
		"hia_emit",
		&executable_arguments,
		&direct["response"],
		&default.profile
	)
	.is_err());
	let mut without_marker = direct.clone();
	without_marker["response"]["result"]["codegen_backend"] = json!("hia-native-resource-modules");
	assert!(validate_report(&default, &serde_json::to_vec(&without_marker).unwrap(), 0).is_err());
}

#[test]
fn resource_workspace_verification_keeps_exact_core_only_claims_and_installation() {
	if hia_contract::C703_CONTRACT_SELECTED {
		assert_compile_only_c703_profile_denied(
			&resource_workspace_config(),
			"the c703-native-v1 build contract does not admit resource workspace operator profiles",
		);
		return;
	}
	let (request, report) = resource_workspace_verification_report();
	hia_contract::validate_output("hia_verify", &report["response"]).unwrap();
	validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
	for claim in [
		"encoding_check",
		"behavior_equivalence",
		"lowering_refinement",
	] {
		let mut args = request.worker.arguments.clone();
		args["claims"] = json!([claim]);
		assert!(
			validate_result_bindings("hia_verify", &args, &report["response"], &request.profile)
				.is_err(),
			"{claim}"
		);
	}
	let mut args = request.worker.arguments.clone();
	args["base_program"] = request.worker.arguments["candidate"].clone();
	assert!(
		validate_result_bindings("hia_verify", &args, &report["response"], &request.profile)
			.is_err()
	);
	let mut args = request.worker.arguments.clone();
	args["subject"] = json!({"kind":"native_artifact"});
	assert!(
		validate_result_bindings("hia_verify", &args, &report["response"], &request.profile)
			.is_err()
	);
	for field in ["worker_sha256", "backend_sha256", "catalog_sha256"] {
		let mut changed = report.clone();
		changed["response"]["result"]["checks"][0]["checker"]["installation"][field] =
			json!("f".repeat(64));
		assert!(validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err());
	}
	let mut changed = report.clone();
	changed["response"]["result"]["checks"][0]["checker"]["method"] =
		json!("independent_selfhost_scalar_shared_validation");
	assert!(validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err());
	let (unselected, mut old) = scoped_verification_report();
	old["response"] = report["response"].clone();
	assert!(validate_report(&unselected, &serde_json::to_vec(&old).unwrap(), 0).is_err());
}

#[test]
fn resource_workspace_marker_never_grants_execution_activation_or_other_tool_scope() {
	let profile = resource_workspace_config().hia_worker.unwrap();
	for tool in ["hia_evaluate", "hia_adopt", "hia_rollback"] {
		assert!(validate_result_bindings(
			tool,
			&json!({}),
			&json!({"status":"completed","result":{}}),
			&profile
		)
		.is_err());
		validate_result_bindings(tool, &json!({}), &json!({"status":"rejected"}), &profile)
			.unwrap();
	}
	// Keep the actual main finite scalar lifecycle available only under its
	// original explicit execution selection; its completed report cannot transfer.
	for tool in ["hia_evaluate", "hia_adopt"] {
		let (scalar, report) = execution_scope_report(&executing_shared_selfhost_config(), tool);
		validate_report(&scalar, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
		assert!(validate_result_bindings(
			tool,
			&scalar.worker.arguments,
			&report["response"],
			&profile
		)
		.is_err());
	}
	for tool in [
		"hia_describe",
		"hia_read",
		"hia_resource_read",
		"hia_artifact",
		"hia_context",
		"hia_inspect",
		"hia_candidate",
	] {
		assert!(
			validate_result_bindings(
				tool,
				&json!({}),
				&json!({
				"status":"completed","result":{
					"resource_workspace_profile":ResourceWorkspaceProfile::FourOwnerElfV1.as_str()
				}}),
				&profile
			)
			.is_err(),
			"{tool}"
		);
	}
}

#[test]
fn resource_workspace_admin_fields_remain_unavailable_to_tool_callers() {
	let raw = serde_json::to_value(resource_workspace_config()).unwrap();
	for field in RESOURCE_WORKSPACE_FIELDS {
		let mut arguments = artifact_request("workspace");
		arguments[field] = raw["hia_worker"][field].clone();
		assert!(
			prepare_request(
				&resource_workspace_config(),
				"hia_artifact",
				arguments,
				Path::new("/controller")
			)
			.is_err(),
			"{field}"
		);
	}
	assert_eq!(hia_contract::TOOLS.len(), 11);
}

#[test]
fn resource_workspace_candidate_success_requires_the_selected_workspace_import() {
	if hia_contract::C703_CONTRACT_SELECTED {
		assert_compile_only_c703_profile_denied(
			&resource_workspace_config(),
			"the c703-native-v1 build contract does not admit resource workspace operator profiles",
		);
		return;
	}
	let artifact = json!({"id":"workspace", "sha256":"c".repeat(64),
		"uri":"hia://artifacts/workspace"});
	let candidate_report = |config: &RuntimeConfig, change: Value| {
		let request = prepare_request(
			config,
			"hia_candidate",
			json!({
				"catalog_sha256":hia_contract::catalog_sha256(),
				"context":{"id":"compile-only", "sha256":"d".repeat(64)},
				"request_key":"resource-workspace", "change":change
			}),
			Path::new("/controller"),
		)
		.unwrap();
		let mut report = rejected_report(&request);
		report["response"] = json!({
			"contract_version":hia_contract::CONTRACT_VERSION,
			"request_id":"workspace-candidate", "status":"completed",
			"result":{
				"candidate":artifact, "base_program":null, "diagnostics":artifact,
				"core_admitted":true, "behavior_equivalence_proved":false, "adopted":false
			}
		});
		(request, report)
	};
	let workspace = json!({"kind":"import","format":"core-workspace-json.v1","source":artifact});
	let (selected, admitted) = candidate_report(&resource_workspace_config(), workspace.clone());
	hia_contract::validate_output("hia_candidate", &admitted["response"]).unwrap();
	validate_report(&selected, &serde_json::to_vec(&admitted).unwrap(), 0).unwrap();
	let (unselected, transferred) = candidate_report(&config(), workspace);
	assert!(validate_report(&unselected, &serde_json::to_vec(&transferred).unwrap(), 0).is_err());
	for format in ["core-json", "hia-asm.v1"] {
		let change = json!({"kind":"import","format":format,"source":artifact});
		let (legacy, original) = candidate_report(&config(), change.clone());
		validate_report(&legacy, &serde_json::to_vec(&original).unwrap(), 0).unwrap();
		let (selected, invalid) = candidate_report(&resource_workspace_config(), change);
		assert!(validate_report(&selected, &serde_json::to_vec(&invalid).unwrap(), 0).is_err());
	}
	let mut patch_arguments = selected.worker.arguments.clone();
	patch_arguments["change"] = json!({"kind":"patch", "base_program":artifact,
		"patch_schema":"hepta.hia.patch.v1", "patch":artifact});
	assert!(validate_result_bindings(
		"hia_candidate",
		&patch_arguments,
		&admitted["response"],
		&selected.profile
	)
	.is_err());
}

#[test]
fn resource_and_typed_workspace_results_remain_independent_selections() {
	if hia_contract::C703_CONTRACT_SELECTED {
		assert_compile_only_c703_profile_denied(
			&resource_workspace_config(),
			"the c703-native-v1 build contract does not admit resource workspace operator profiles",
		);
		return;
	}
	let (resource, resource_report) = resource_workspace_emission_report("executable");
	let (typed, typed_report) = typed_workspace_emission_report("executable");
	for (request, foreign) in [(&resource, &typed_report), (&typed, &resource_report)] {
		let mut report = rejected_report(request);
		report["response"] = foreign["response"].clone();
		hia_contract::validate_output("hia_emit", &report["response"]).unwrap();
		assert!(validate_report(request, &serde_json::to_vec(&report).unwrap(), 0).is_err());
	}
	let mut mixed = resource_report.clone();
	mixed["response"]["result"]["typed_scalar_workspace_profile"] =
		json!(TypedScalarWorkspaceProfile::ThreeOwnerElfV1.as_str());
	assert!(validate_report(&resource, &serde_json::to_vec(&mixed).unwrap(), 0).is_err());
	assert!(validate_result_bindings(
		"hia_inspect",
		&json!({"view":"lowering"}),
		&json!({"status":"completed","result":{}}),
		&resource.profile,
	)
	.is_err());
}

// Source-export transport tests only. No compiler, image owner or target is entered.
const COMPILER_SOURCE_FIELDS: [&str; 10] = [
	"compiler_owned_source_profile",
	"compiler_owned_source_root",
	"compiler_owned_source_graph_manifest",
	"compiler_owned_source_graph_manifest_sha256",
	"compiler_owned_source_object_manifest",
	"compiler_owned_source_object_manifest_sha256",
	"compiler_owned_source_linker_manifest",
	"compiler_owned_source_linker_manifest_sha256",
	"compiler_owned_source_frontend_manifest",
	"compiler_owned_source_frontend_manifest_sha256",
];

fn compiler_source_config() -> RuntimeConfig {
	let mut selected = config();
	let profile = selected.hia_worker.as_mut().unwrap();
	profile.compiler_owned_source_profile = Some(CompilerOwnedSourceProfile::FixedF0RwwV1);
	profile.compiler_owned_source_root = Some(profile.working_directory.clone());
	profile.compiler_owned_source_graph_manifest =
		Some("/srv/hia-install/compiler-graph.json".into());
	profile.compiler_owned_source_graph_manifest_sha256 = Some("3".repeat(64));
	profile.compiler_owned_source_object_manifest =
		Some("/srv/hia-install/compiler-object.json".into());
	profile.compiler_owned_source_object_manifest_sha256 = Some("4".repeat(64));
	profile.compiler_owned_source_linker_manifest =
		Some("/srv/hia-install/compiler-linker.json".into());
	profile.compiler_owned_source_linker_manifest_sha256 = Some("5".repeat(64));
	profile.compiler_owned_source_frontend_manifest =
		Some("/srv/hia-install/compiler-frontend.json".into());
	profile.compiler_owned_source_frontend_manifest_sha256 = Some("6".repeat(64));
	selected
}

fn compiler_source_emission_report(output_kind: &str) -> (PreparedRequest, Value) {
	let codegen = json!({"kind":"canonical",
		"lowering_profile":{"id":"lowering","sha256":"e".repeat(64)}});
	let (template, original) = emission_report(&compiler_source_config(), output_kind, codegen);
	let mut arguments = template.worker.arguments.clone();
	arguments["verification_receipts"] = json!([{
		"id":"source-core-receipt", "sha256":"9".repeat(64), "uri":"hia://artifacts/source-core-receipt"
	}]);
	let request = prepare_request(
		&compiler_source_config(),
		"hia_emit",
		arguments,
		Path::new("/controller"),
	)
	.unwrap();
	let mut report = rejected_report(&request);
	report["response"] = original["response"].clone();
	let result = &mut report["response"]["result"];
	result["compiler_owned_source_profile"] =
		json!(CompilerOwnedSourceProfile::FixedF0RwwV1.as_str());
	result["target_triple"] = json!("x86_64-unknown-linux-gnu");
	result["object_format"] = json!("elf");
	result["codegen_backend"] = json!("hia-native-compiler-owned-source");
	result["linker_used"] = json!(true);
	(request, report)
}

fn compiler_source_verification_report() -> (PreparedRequest, Value) {
	let (template, original) = scoped_verification_report();
	let request = prepare_request(
		&compiler_source_config(),
		"hia_verify",
		template.worker.arguments.clone(),
		Path::new("/controller"),
	)
	.unwrap();
	let mut report = rejected_report(&request);
	report["response"] = original["response"].clone();
	let result = &mut report["response"]["result"];
	result["compiler_owned_source_profile"] =
		json!(CompilerOwnedSourceProfile::FixedF0RwwV1.as_str());
	result["target_triple"] = json!("x86_64-unknown-linux-gnu");
	result["object_format"] = json!("elf");
	(request, report)
}

#[test]
fn compiler_source_requires_exact_ten_fields_and_an_exclusive_operator_selection() {
	let full = serde_json::to_value(compiler_source_config()).unwrap();
	for mask in 0_u16..1024 {
		let mut raw = serde_json::to_value(config()).unwrap();
		for (index, field) in COMPILER_SOURCE_FIELDS.iter().enumerate() {
			if mask & (1 << index) != 0 {
				raw["hia_worker"][*field] = full["hia_worker"][*field].clone();
			}
		}
		let parsed: RuntimeConfig = serde_json::from_value(raw).unwrap();
		assert_eq!(
			parsed.validate().is_ok(),
			mask == 0 || (mask == 1023 && !hia_contract::C703_CONTRACT_SELECTED),
			"{mask}"
		);
	}
	let mut unknown = full.clone();
	unknown["hia_worker"]["compiler_owned_source_profile"] =
		json!("hepta.hia.agent.compiler-owned-rww-source.v2");
	assert!(serde_json::from_value::<RuntimeConfig>(unknown).is_err());
	for field in COMPILER_SOURCE_FIELDS {
		for wrong in [json!(true), json!(7), json!({}), json!([])] {
			let mut raw = full.clone();
			raw["hia_worker"][field] = wrong;
			assert!(
				serde_json::from_value::<RuntimeConfig>(raw).is_err(),
				"{field}"
			);
		}
	}
	for legacy in [
		native_config(),
		selfhost_config(),
		shared_selfhost_config(),
		executing_shared_selfhost_config(),
		leaf_selfhost_config(false),
		leaf_selfhost_config(true),
		typed_workspace_config(),
		resource_workspace_config(),
	] {
		let mut raw = serde_json::to_value(legacy).unwrap();
		for field in COMPILER_SOURCE_FIELDS {
			raw["hia_worker"][field] = full["hia_worker"][field].clone();
		}
		assert!(serde_json::from_value::<RuntimeConfig>(raw)
			.unwrap()
			.validate()
			.is_err());
	}
}

#[test]
fn compiler_source_root_and_owner_paths_keep_existing_host_custody_rules() {
	let full = serde_json::to_value(compiler_source_config()).unwrap();
	for field in COMPILER_SOURCE_FIELDS.into_iter().skip(1) {
		let wrong_values = if field.ends_with("_sha256") {
			vec!["".into(), "a".repeat(63), "A".repeat(64), "g".repeat(64)]
		} else {
			vec![
				"".into(),
				"relative/input".into(),
				"/outside/input".into(),
				"/srv/hia-state/input".into(),
				"/srv/blocked/input".into(),
				"/srv/install/../input".into(),
			]
		};
		for wrong in wrong_values {
			let mut raw = full.clone();
			raw["hosts"]["worker"]["protected_path_prefixes"] = json!(["/srv/blocked"]);
			raw["hia_worker"][field] = json!(wrong);
			assert!(
				serde_json::from_value::<RuntimeConfig>(raw)
					.unwrap()
					.validate()
					.is_err(),
				"{field}"
			);
		}
	}
	let mut another_root = full.clone();
	another_root["hia_worker"]["compiler_owned_source_root"] = json!("/srv/another-export");
	assert!(serde_json::from_value::<RuntimeConfig>(another_root)
		.unwrap()
		.validate()
		.is_err());
	for field in [
		"compiler_owned_source_object_manifest",
		"compiler_owned_source_linker_manifest",
		"compiler_owned_source_frontend_manifest",
	] {
		let mut raw = full.clone();
		raw["hia_worker"][field] =
			full["hia_worker"]["compiler_owned_source_graph_manifest"].clone();
		assert!(serde_json::from_value::<RuntimeConfig>(raw)
			.unwrap()
			.validate()
			.is_err());
	}
	for field in [
		"compiler_owned_source_launcher",
		"compiler_owned_source_execution",
		"compiler_owned_source_installed_alias",
		"compiler_owned_source_memory_authority",
	] {
		let mut raw = full.clone();
		raw["hia_worker"][field] = Value::Null;
		assert!(
			serde_json::from_value::<RuntimeConfig>(raw).is_err(),
			"{field}"
		);
	}
}

#[test]
fn absent_compiler_source_selection_preserves_all_old_profile_and_request_bytes() {
	for original in [
		config(),
		native_config(),
		selfhost_config(),
		shared_selfhost_config(),
		executing_shared_selfhost_config(),
		leaf_selfhost_config(false),
		leaf_selfhost_config(true),
		typed_workspace_config(),
		resource_workspace_config(),
	] {
		let serialized = serde_json::to_value(&original).unwrap();
		assert!(COMPILER_SOURCE_FIELDS
			.iter()
			.all(|field| serialized["hia_worker"].get(*field).is_none()));
		let mut raw = serialized.clone();
		for field in COMPILER_SOURCE_FIELDS {
			raw["hia_worker"][field] = Value::Null;
		}
		let explicit_none: RuntimeConfig = serde_json::from_value(raw).unwrap();
		assert_eq!(serde_json::to_value(&explicit_none).unwrap(), serialized);
		let profile = original.hia_worker.as_ref().unwrap();
		if hia_contract::C703_CONTRACT_SELECTED
			&& (profile.selfhost_delivery_profile.as_deref() == Some(SELFHOST_SCALAR_LEAF_DELIVERY)
				|| profile.selfhost_execution_profile.as_deref()
					== Some(SELFHOST_SCALAR_LEAF_EXECUTION)
				|| profile.typed_scalar_workspace_profile.is_some()
				|| profile.resource_workspace_profile.is_some())
		{
			assert!(original.validate().is_err());
			assert!(explicit_none.validate().is_err());
			for selected in [&original, &explicit_none] {
				assert!(prepare_request(
					selected,
					"hia_artifact",
					artifact_request("same input"),
					Path::new("/controller"),
				)
				.is_err());
			}
			continue;
		}
		let a = prepare_request(
			&original,
			"hia_artifact",
			artifact_request("same input"),
			Path::new("/controller"),
		)
		.unwrap();
		let b = prepare_request(
			&explicit_none,
			"hia_artifact",
			artifact_request("same input"),
			Path::new("/controller"),
		)
		.unwrap();
		assert_eq!(a.params.args, b.params.args);
		assert_eq!(a.params.stdin, b.params.stdin);
		assert_eq!(a.worker.request_sha256, b.worker.request_sha256);
		assert_eq!(a.worker.profile_sha256, b.worker.profile_sha256);
		assert_eq!(
			&a.params.args[..5],
			&["-B", "-E", "-s", "-m", "hepta.hia_agent_worker"]
		);
		assert!(!a
			.params
			.args
			.iter()
			.any(|arg| arg.contains("compiler-owned-source")));
	}
}

#[test]
fn compiler_source_uses_only_the_fixed_isolated_launcher_and_pinned_owner_arguments() {
	if hia_contract::C703_CONTRACT_SELECTED {
		assert_compile_only_c703_profile_denied(
			&compiler_source_config(),
			"the c703-native-v1 build contract does not admit compiler source operator profiles",
		);
		return;
	}
	let selected = compiler_source_config();
	selected.validate().unwrap();
	let make = |config: &RuntimeConfig, tool: &str, args: Value| {
		prepare_request(config, tool, args, Path::new("/controller")).unwrap()
	};
	let request = make(&selected, "hia_artifact", artifact_request("workspace"));
	let query = make(&selected, "hia_describe", json!({"section":"manifest"}));
	let serialized = serde_json::to_value(selected.hia_worker.as_ref().unwrap()).unwrap();
	for prepared in [&request, &query] {
		assert_eq!(
			&prepared.params.args[..3],
			&[
				"-I",
				"-B",
				"/srv/hepta/tools/run_hia_compiler_owned_source_worker.py"
			]
		);
		assert!(!prepared
			.params
			.args
			.iter()
			.any(|arg| arg == "-m" || arg == "hepta.hia_agent_worker"));
		assert_eq!(prepared.params.cwd.as_deref(), Some("/srv/hepta"));
		assert!(!prepared
			.params
			.env
			.keys()
			.any(|key| key.starts_with("HEPTA_HIA_")));
		for field in COMPILER_SOURCE_FIELDS {
			let flag = format!("--{}", field.replace('_', "-"));
			assert_eq!(
				prepared
					.params
					.args
					.windows(2)
					.filter(|row| row[0] == flag && row[1] == serialized[field].as_str().unwrap())
					.count(),
				1,
				"{field}"
			);
		}
	}
	let legacy = make(&config(), "hia_artifact", artifact_request("workspace"));
	assert_eq!(
		request.params.idempotency_key,
		legacy.params.idempotency_key
	);
	assert_ne!(request.worker.profile_sha256, legacy.worker.profile_sha256);
	assert_ne!(request.worker.request_sha256, legacy.worker.request_sha256);
	for field in COMPILER_SOURCE_FIELDS.into_iter().skip(2) {
		let mut raw = serde_json::to_value(&selected).unwrap();
		raw["hia_worker"][field] = if field.ends_with("_sha256") {
			json!("7".repeat(64))
		} else {
			json!(format!("/srv/hia-install/changed-{field}.json"))
		};
		let changed: RuntimeConfig = serde_json::from_value(raw).unwrap();
		let mutation = make(&changed, "hia_artifact", artifact_request("workspace"));
		let readonly = make(&changed, "hia_describe", json!({"section":"manifest"}));
		assert_eq!(
			mutation.params.idempotency_key,
			request.params.idempotency_key
		);
		assert_ne!(
			mutation.worker.request_sha256,
			request.worker.request_sha256
		);
		assert_ne!(
			readonly.params.idempotency_key,
			query.params.idempotency_key
		);
	}
	let mut moved = selected.clone();
	let profile = moved.hia_worker.as_mut().unwrap();
	profile.compiler_owned_source_root = Some("/srv/hepta/next-export".into());
	profile.working_directory = "/srv/hepta/next-export".into();
	let next = make(&moved, "hia_describe", json!({"section":"manifest"}));
	assert_eq!(
		next.params.args[2],
		"/srv/hepta/next-export/tools/run_hia_compiler_owned_source_worker.py"
	);
	assert_ne!(next.worker.profile_sha256, query.worker.profile_sha256);
	assert_ne!(next.params.idempotency_key, query.params.idempotency_key);
}

#[test]
fn compiler_source_reports_bind_the_exact_unexecuted_backend_and_original_scope() {
	if hia_contract::C703_CONTRACT_SELECTED {
		assert_compile_only_c703_profile_denied(
			&compiler_source_config(),
			"the c703-native-v1 build contract does not admit compiler source operator profiles",
		);
		return;
	}
	let (request, report) = compiler_source_emission_report("executable");
	validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
	for (field, value) in [
		("compiler_owned_source_profile", Value::Null),
		("target_triple", json!("aarch64-linux-android")),
		("object_format", json!("ELF64")),
		("codegen_backend", json!("hia-native-resource-modules")),
		("linker_used", json!(false)),
		("native_execution_observed", json!(true)),
		("adopted", json!(true)),
		("llvm_codegen_used", json!(true)),
		("external_assembler_used", json!(true)),
		(
			"resource_workspace_profile",
			json!(ResourceWorkspaceProfile::FourOwnerElfV1.as_str()),
		),
		(
			"typed_scalar_workspace_profile",
			json!(TypedScalarWorkspaceProfile::ThreeOwnerElfV1.as_str()),
		),
	] {
		let mut changed = report.clone();
		changed["response"]["result"][field] = value;
		assert!(
			validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err(),
			"{field}"
		);
	}
	for kind in ["object", "shared"] {
		let (invalid_request, invalid_report) = compiler_source_emission_report(kind);
		assert!(validate_report(
			&invalid_request,
			&serde_json::to_vec(&invalid_report).unwrap(),
			0
		)
		.is_err());
	}
	let mut without_receipt = request.worker.arguments.clone();
	without_receipt["verification_receipts"] = json!([]);
	assert!(validate_result_bindings(
		"hia_emit",
		&without_receipt,
		&report["response"],
		&request.profile
	)
	.is_err());
	for unselected in [
		config(),
		typed_workspace_config(),
		resource_workspace_config(),
	] {
		assert!(validate_result_bindings(
			"hia_emit",
			&request.worker.arguments,
			&report["response"],
			unselected.hia_worker.as_ref().unwrap()
		)
		.is_err());
	}
}

#[test]
fn compiler_source_core_receipts_do_not_grant_machine_or_resource_execution_claims() {
	if hia_contract::C703_CONTRACT_SELECTED {
		assert_compile_only_c703_profile_denied(
			&compiler_source_config(),
			"the c703-native-v1 build contract does not admit compiler source operator profiles",
		);
		return;
	}
	let (request, report) = compiler_source_verification_report();
	validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
	for claim in [
		"encoding_check",
		"behavior_equivalence",
		"lowering_refinement",
	] {
		let mut args = request.worker.arguments.clone();
		args["claims"] = json!([claim]);
		assert!(
			validate_result_bindings("hia_verify", &args, &report["response"], &request.profile)
				.is_err(),
			"{claim}"
		);
	}
	let mut based = request.worker.arguments.clone();
	based["base_program"] =
		json!({"id":"base","sha256":"d".repeat(64),"uri":"hia://artifacts/base"});
	assert!(
		validate_result_bindings("hia_verify", &based, &report["response"], &request.profile)
			.is_err()
	);
	for (field, value) in [
		(
			"method",
			json!("independent_selfhost_scalar_shared_validation"),
		),
		("installation", json!({})),
		("native_selection_sha256", json!("f".repeat(64))),
	] {
		let mut changed = report.clone();
		changed["response"]["result"]["checks"][0]["checker"][field] = value;
		assert!(
			validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err(),
			"{field}"
		);
	}
	let mut foreign = report.clone();
	foreign["response"]["result"]["compiler_owned_source_profile"] =
		json!("hepta.hia.agent.compiler-owned-rww-source.v2");
	assert!(validate_report(&request, &serde_json::to_vec(&foreign).unwrap(), 0).is_err());
}

#[test]
fn compiler_source_never_accepts_completed_execution_activation_or_unselected_marker() {
	let profile = compiler_source_config().hia_worker.unwrap();
	for tool in ["hia_evaluate", "hia_adopt", "hia_rollback"] {
		assert!(validate_result_bindings(
			tool,
			&json!({}),
			&json!({"status":"completed","result":{}}),
			&profile
		)
		.is_err());
		validate_result_bindings(tool, &json!({}), &json!({"status":"rejected"}), &profile)
			.unwrap();
	}
	assert!(validate_result_bindings(
		"hia_inspect",
		&json!({"view":"lowering"}),
		&json!({"status":"completed","result":{}}),
		&profile
	)
	.is_err());
	for tool in [
		"hia_describe",
		"hia_read",
		"hia_resource_read",
		"hia_artifact",
		"hia_context",
		"hia_inspect",
		"hia_candidate",
	] {
		assert!(
			validate_result_bindings(
				tool,
				&json!({}),
				&json!({"status":"completed","result":{
					"compiler_owned_source_profile":CompilerOwnedSourceProfile::FixedF0RwwV1.as_str()
				}}),
				&profile
			)
			.is_err(),
			"{tool}"
		);
	}
	let raw = serde_json::to_value(compiler_source_config()).unwrap();
	for field in COMPILER_SOURCE_FIELDS {
		let mut arguments = artifact_request("workspace");
		arguments[field] = raw["hia_worker"][field].clone();
		assert!(
			prepare_request(
				&compiler_source_config(),
				"hia_artifact",
				arguments,
				Path::new("/controller")
			)
			.is_err(),
			"{field}"
		);
	}
	assert_eq!(hia_contract::TOOLS.len(), 11);
}

#[test]
fn compiler_source_candidate_success_requires_the_selected_workspace_import() {
	if hia_contract::C703_CONTRACT_SELECTED {
		assert_compile_only_c703_profile_denied(
			&compiler_source_config(),
			"the c703-native-v1 build contract does not admit compiler source operator profiles",
		);
		return;
	}
	let artifact = json!({"id":"workspace", "sha256":"c".repeat(64),
		"uri":"hia://artifacts/workspace"});
	let candidate_report = |config: &RuntimeConfig, change: Value| {
		let request = prepare_request(
			config,
			"hia_candidate",
			json!({
				"catalog_sha256":hia_contract::catalog_sha256(),
				"context":{"id":"compile-only", "sha256":"d".repeat(64)},
				"request_key":"compiler-source-workspace", "change":change
			}),
			Path::new("/controller"),
		)
		.unwrap();
		let mut report = rejected_report(&request);
		report["response"] = json!({
			"contract_version":hia_contract::CONTRACT_VERSION,
			"request_id":"workspace-candidate", "status":"completed",
			"result":{
				"candidate":artifact, "base_program":null, "diagnostics":artifact,
				"core_admitted":true, "behavior_equivalence_proved":false, "adopted":false
			}
		});
		(request, report)
	};
	let workspace = json!({"kind":"import","format":"core-workspace-json.v1","source":artifact});
	let (selected, admitted) = candidate_report(&compiler_source_config(), workspace.clone());
	hia_contract::validate_output("hia_candidate", &admitted["response"]).unwrap();
	validate_report(&selected, &serde_json::to_vec(&admitted).unwrap(), 0).unwrap();
	let (unselected, transferred) = candidate_report(&config(), workspace);
	assert!(validate_report(&unselected, &serde_json::to_vec(&transferred).unwrap(), 0).is_err());
	for format in ["core-json", "hia-asm.v1"] {
		let change = json!({"kind":"import","format":format,"source":artifact});
		let (legacy, original) = candidate_report(&config(), change.clone());
		validate_report(&legacy, &serde_json::to_vec(&original).unwrap(), 0).unwrap();
		let (selected, invalid) = candidate_report(&compiler_source_config(), change);
		assert!(validate_report(&selected, &serde_json::to_vec(&invalid).unwrap(), 0).is_err());
	}
	let mut patch_arguments = selected.worker.arguments.clone();
	patch_arguments["change"] = json!({"kind":"patch", "base_program":artifact,
		"patch_schema":"hepta.hia.patch.v1", "patch":artifact});
	assert!(validate_result_bindings(
		"hia_candidate",
		&patch_arguments,
		&admitted["response"],
		&selected.profile
	)
	.is_err());
}

const HOSTED_SCALAR_CASES: [(HostedScalarObjectProfile, &str, &str, &str); 2] = [
	(
		HostedScalarObjectProfile::MacosArm64ScalarV1,
		"hepta.hia.program.macos-arm64-scalar-object-hosted.v1",
		"arm64-apple-macos13",
		"MACHO64",
	),
	(
		HostedScalarObjectProfile::AndroidArm64ScalarV1,
		"hepta.hia.program.android-arm64-scalar-object-hosted.v1",
		"aarch64-linux-android",
		"ELF64",
	),
];

const NATIVE_ARM_OWNER_FIELDS: [&str; 5] = [
	"hosted_scalar_object_owner_profile",
	"hosted_scalar_object_lowering_manifest",
	"hosted_scalar_object_lowering_manifest_sha256",
	"hosted_scalar_object_container_manifest",
	"hosted_scalar_object_container_manifest_sha256",
];

const NATIVE_CORE_ARM_OWNER_FIELDS: [&str; 2] = [
	"hosted_scalar_object_core_admission_manifest",
	"hosted_scalar_object_core_admission_manifest_sha256",
];

const NATIVE_JSON_PACKET_ARM_OWNER_FIELDS: [&str; 6] = [
	"hosted_scalar_object_json_decode_manifest",
	"hosted_scalar_object_json_decode_manifest_sha256",
	"hosted_scalar_object_json_canonical_manifest",
	"hosted_scalar_object_json_canonical_manifest_sha256",
	"hosted_scalar_object_packet_manifest",
	"hosted_scalar_object_packet_manifest_sha256",
];

fn hosted_scalar_config(selection: HostedScalarObjectProfile) -> RuntimeConfig {
	let mut config = config();
	config
		.hia_worker
		.as_mut()
		.unwrap()
		.hosted_scalar_object_profile = Some(selection);
	config
}

fn hosted_scalar_proof_config(selection: HostedScalarObjectProfile) -> RuntimeConfig {
	let mut config = hosted_scalar_config(selection);
	config
		.hia_worker
		.as_mut()
		.unwrap()
		.hosted_scalar_object_proof_profile =
		Some(HostedScalarObjectProofProfile::SuppliedObjectSemanticsV1);
	config
}

#[test]
fn hosted_scalar_selection_binds_query_and_mutation_identity_without_new_authority() {
	let prepare = |config: &RuntimeConfig| {
		prepare_request(
			config,
			"hia_artifact",
			artifact_request("input"),
			Path::new("/controller"),
		)
		.unwrap()
	};
	let original = prepare(&config());
	let mut profile_digests = Vec::new();
	for (selection, name, _, _) in HOSTED_SCALAR_CASES {
		if hia_contract::C703_CONTRACT_SELECTED {
			assert_c703_operator_scenarios(
				&hosted_scalar_config(selection),
				&["hia_artifact", "hia_describe"],
			);
			assert_c703_refuses_arm_result_fields(selection, None);
			continue;
		}
		let config = hosted_scalar_config(selection);
		config.validate().unwrap();
		let selected = prepare(&config);
		let repeat = prepare(&config);
		let query = prepare_request(
			&config,
			"hia_describe",
			json!({"section":"manifest"}),
			Path::new("/controller"),
		)
		.unwrap();
		let mut expected = serde_json::to_value(&original.profile).unwrap();
		expected["hosted_scalar_object_profile"] = json!(name);
		assert_eq!(serde_json::to_value(&selected.profile).unwrap(), expected);
		assert_eq!(selected.worker.profile_sha256, query.worker.profile_sha256);
		assert_eq!(selected.params.stdin, repeat.params.stdin);
		assert_eq!(selected.params.args, repeat.params.args);
		assert_eq!(
			original.params.idempotency_key,
			selected.params.idempotency_key
		);
		assert_ne!(
			original.worker.profile_sha256,
			selected.worker.profile_sha256
		);
		assert_ne!(
			original.worker.request_sha256,
			selected.worker.request_sha256
		);
		assert_ne!(
			super::super::runtime::jobs::request_digest(&original.params).unwrap(),
			super::super::runtime::jobs::request_digest(&selected.params).unwrap(),
		);
		for request in [&selected, &query] {
			assert_eq!(
				request
					.params
					.args
					.windows(2)
					.filter(|pair| pair[0] == "--hosted-scalar-object-profile" && pair[1] == name)
					.count(),
				1
			);
			assert_eq!(
				request.params.timeout_seconds,
				original.params.timeout_seconds
			);
			assert_eq!(
				request.params.memory_max_bytes,
				original.params.memory_max_bytes
			);
			assert_eq!(request.params.host, original.params.host);
			assert!(!request
				.params
				.env
				.keys()
				.any(|key| key.starts_with("HEPTA_HIA_")));
		}
		let report = rejected_report(&selected);
		validate_report(&selected, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
		let mut stale = report;
		stale["profile_sha256"] = json!(original.worker.profile_sha256);
		assert!(validate_report(&selected, &serde_json::to_vec(&stale).unwrap(), 0).is_err());
		for field in [
			"hosted_scalar_object_profile",
			"target_triple",
			"object_format",
		] {
			let mut arguments = artifact_request("input");
			arguments[field] = json!(name);
			assert!(
				prepare_request(&config, "hia_artifact", arguments, Path::new("/controller"))
					.is_err()
			);
		}
		profile_digests.push(selected.worker.profile_sha256);
	}
	if hia_contract::C703_CONTRACT_SELECTED {
		assert!(profile_digests.is_empty());
	} else {
		assert_eq!(profile_digests.len(), 2);
		assert_ne!(profile_digests[0], profile_digests[1]);
	}
}

#[test]
fn hosted_scalar_profiles_are_closed_and_exclude_all_native_selections() {
	let original = serde_json::to_value(config().hia_worker.unwrap()).unwrap();
	for value in [
		json!(""),
		json!("arm64"),
		json!("aarch64-linux-android"),
		json!("hepta.hia.program.android-arm64-scalar-object-hosted.v2"),
		json!(true),
		json!(1),
	] {
		let mut changed = original.clone();
		changed["hosted_scalar_object_profile"] = value;
		assert!(serde_json::from_value::<HiaWorkerProfile>(changed).is_err());
	}
	for (selection, _, _, _) in HOSTED_SCALAR_CASES {
		for mut changed in [native_config(), selfhost_config(), shared_selfhost_config()] {
			changed
				.hia_worker
				.as_mut()
				.unwrap()
				.hosted_scalar_object_profile = Some(selection);
			assert!(changed.validate().is_err());
		}
	}
}

#[test]
fn hosted_scalar_proof_profile_is_closed_and_requires_its_hosted_target() {
	let proof = HostedScalarObjectProofProfile::SuppliedObjectSemanticsV1;
	let original = serde_json::to_value(config().hia_worker.unwrap()).unwrap();
	for value in [
		json!(""),
		json!("arm64"),
		json!(true),
		json!(1),
		json!("hepta.hia.arm64-scalar-supplied-object-semantics.v2"),
	] {
		let mut changed = original.clone();
		changed["hosted_scalar_object_proof_profile"] = value;
		assert!(serde_json::from_value::<HiaWorkerProfile>(changed).is_err());
	}
	let mut unselected = config();
	unselected
		.hia_worker
		.as_mut()
		.unwrap()
		.hosted_scalar_object_proof_profile = Some(proof);
	assert!(unselected.validate().is_err());
	for (target, _, _, _) in HOSTED_SCALAR_CASES {
		if hia_contract::C703_CONTRACT_SELECTED {
			assert_c703_operator_profile_denied(
				&hosted_scalar_proof_config(target),
				"hia_describe",
				c703_scenario_arguments("hia_describe"),
			);
		} else {
			hosted_scalar_proof_config(target).validate().unwrap();
		}
		for mut selected in [native_config(), selfhost_config(), shared_selfhost_config()] {
			let profile = selected.hia_worker.as_mut().unwrap();
			profile.hosted_scalar_object_profile = Some(target);
			profile.hosted_scalar_object_proof_profile = Some(proof);
			assert!(selected.validate().is_err());
		}
	}
}

#[test]
fn hosted_scalar_proof_selection_binds_both_request_paths_without_changing_authority() {
	let prepare = |config: &RuntimeConfig, tool: &str, arguments: Value| {
		prepare_request(config, tool, arguments, Path::new("/controller")).unwrap()
	};
	let proof = HostedScalarObjectProofProfile::SuppliedObjectSemanticsV1;
	let mut profiles = Vec::new();
	for (target, _, _, _) in HOSTED_SCALAR_CASES {
		if hia_contract::C703_CONTRACT_SELECTED {
			for selected in [
				hosted_scalar_config(target),
				hosted_scalar_proof_config(target),
			] {
				assert_c703_operator_scenarios(&selected, &["hia_artifact", "hia_describe"]);
			}
			assert_c703_refuses_arm_result_fields(target, None);
			continue;
		}
		let old_config = hosted_scalar_config(target);
		let selected_config = hosted_scalar_proof_config(target);
		let old = prepare(&old_config, "hia_artifact", artifact_request("same bytes"));
		let selected = prepare(
			&selected_config,
			"hia_artifact",
			artifact_request("same bytes"),
		);
		let replay = prepare(
			&selected_config,
			"hia_artifact",
			artifact_request("same bytes"),
		);
		let old_query = prepare(&old_config, "hia_describe", json!({"section":"manifest"}));
		let query = prepare(
			&selected_config,
			"hia_describe",
			json!({"section":"manifest"}),
		);
		assert!(old.profile.hosted_scalar_object_proof_profile.is_none());
		let mut expected = serde_json::to_value(&old.profile).unwrap();
		assert!(expected.get("hosted_scalar_object_proof_profile").is_none());
		expected["hosted_scalar_object_proof_profile"] = json!(proof.as_str());
		assert_eq!(serde_json::to_value(&selected.profile).unwrap(), expected);
		assert_eq!(selected.worker.profile_sha256, query.worker.profile_sha256);
		assert_eq!(selected.params.stdin, replay.params.stdin);
		assert_eq!(selected.params.args, replay.params.args);
		assert_eq!(old.params.idempotency_key, selected.params.idempotency_key);
		assert_ne!(
			old_query.params.idempotency_key,
			query.params.idempotency_key
		);
		for (before, after) in [(&old, &selected), (&old_query, &query)] {
			assert_ne!(before.worker.profile_sha256, after.worker.profile_sha256);
			assert_ne!(before.worker.request_sha256, after.worker.request_sha256);
			assert_ne!(
				super::super::runtime::jobs::request_digest(&before.params).unwrap(),
				super::super::runtime::jobs::request_digest(&after.params).unwrap()
			);
			assert!(!before
				.params
				.args
				.iter()
				.any(|arg| arg == "--hosted-scalar-object-proof-profile"));
			assert_eq!(
				after
					.params
					.args
					.windows(2)
					.filter(|pair| pair[0] == "--hosted-scalar-object-proof-profile"
						&& pair[1] == proof.as_str())
					.count(),
				1
			);
			assert_eq!(before.params.host, after.params.host);
			assert_eq!(before.params.cwd, after.params.cwd);
			assert_eq!(before.params.timeout_seconds, after.params.timeout_seconds);
			assert_eq!(
				before.params.memory_max_bytes,
				after.params.memory_max_bytes
			);
			assert_eq!(before.params.env, after.params.env);
			let mut report = rejected_report(after);
			validate_report(after, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
			for (field, stale) in [
				("profile_sha256", &before.worker.profile_sha256),
				("request_sha256", &before.worker.request_sha256),
			] {
				let original = report[field].clone();
				report[field] = json!(stale);
				assert!(validate_report(after, &serde_json::to_vec(&report).unwrap(), 0).is_err());
				report[field] = original;
			}
		}
		let mut caller = artifact_request("same bytes");
		caller["hosted_scalar_object_proof_profile"] = json!(proof.as_str());
		assert!(prepare_request(
			&selected_config,
			"hia_artifact",
			caller,
			Path::new("/controller")
		)
		.is_err());
		profiles.push(selected.worker.profile_sha256);
	}
	if hia_contract::C703_CONTRACT_SELECTED {
		assert!(profiles.is_empty());
	} else {
		assert_eq!(profiles.len(), 2);
		assert_ne!(profiles[0], profiles[1]);
	}
}

#[test]
fn hosted_scalar_proof_emission_retains_its_selection_without_execution_authority() {
	let canonical = json!({"kind":"canonical",
		"lowering_profile":{"id":"lowering", "sha256":"e".repeat(64)}});
	for (target, _, _, _) in HOSTED_SCALAR_CASES {
		if hia_contract::C703_CONTRACT_SELECTED {
			for selected in [
				hosted_scalar_proof_config(target),
				hosted_scalar_config(target),
			] {
				assert_c703_operator_scenarios(
					&selected,
					&["hia_emit", "hia_evaluate", "hia_adopt", "hia_rollback"],
				);
			}
			assert_c703_refuses_arm_result_fields(target, None);
			continue;
		}
		let config = hosted_scalar_proof_config(target);
		let (request, report) = emission_report(&config, "object", canonical.clone());
		validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
		for value in [Value::Null, json!(""), json!("other-proof")] {
			let mut changed = report.clone();
			changed["response"]["result"]["hosted_scalar_object_proof_profile"] = value;
			assert!(validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err());
		}
		let mut absent = report.clone();
		absent["response"]["result"]
			.as_object_mut()
			.unwrap()
			.remove("hosted_scalar_object_proof_profile");
		assert!(validate_report(&request, &serde_json::to_vec(&absent).unwrap(), 0).is_err());
		let (old, mut unselected) =
			emission_report(&hosted_scalar_config(target), "object", canonical.clone());
		unselected["response"]["result"]["hosted_scalar_object_proof_profile"] =
			report["response"]["result"]["hosted_scalar_object_proof_profile"].clone();
		assert!(validate_report(&old, &serde_json::to_vec(&unselected).unwrap(), 0).is_err());
		for tool in ["hia_evaluate", "hia_adopt", "hia_rollback"] {
			assert!(validate_result_bindings(
				tool,
				&json!({}),
				&json!({"status":"completed", "result":{}}),
				&request.profile
			)
			.is_err());
			validate_result_bindings(
				tool,
				&json!({}),
				&json!({"status":"rejected"}),
				&request.profile,
			)
			.unwrap();
		}
		for field in ["native_execution_observed", "adopted", "linker_used"] {
			let mut changed = report.clone();
			changed["response"]["result"][field] = json!(true);
			assert!(validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err());
		}
	}
}

#[test]
fn completed_hosted_objects_bind_the_exact_target_format_and_no_execution_scope() {
	let canonical =
		json!({"kind":"canonical", "lowering_profile":{"id":"lowering", "sha256":"e".repeat(64)}});
	for (selection, name, target, format) in HOSTED_SCALAR_CASES {
		if hia_contract::C703_CONTRACT_SELECTED {
			assert_c703_operator_scenarios(&hosted_scalar_config(selection), &["hia_emit"]);
			assert_c703_refuses_arm_result_fields(selection, None);
			continue;
		}
		let config = hosted_scalar_config(selection);
		let (request, report) = emission_report(&config, "object", canonical.clone());
		assert_eq!(
			report["response"]["result"]["hosted_scalar_object_profile"],
			name
		);
		assert_eq!(report["response"]["result"]["target_triple"], target);
		assert_eq!(report["response"]["result"]["object_format"], format);
		validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
		for (field, value) in [
			("hosted_scalar_object_profile", Value::Null),
			("target_triple", json!("x86_64-unknown-linux-gnu")),
			("object_format", json!("COFF")),
			("codegen_backend", json!("hia-selfhost")),
			("linker_used", json!(true)),
			("native_execution_observed", json!(true)),
			("adopted", json!(true)),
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
				"{name}: {field}"
			);
			assert!(validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err());
		}
		for field in [
			"hosted_scalar_object_profile",
			"target_triple",
			"object_format",
		] {
			let mut absent = report.clone();
			absent["response"]["result"]
				.as_object_mut()
				.unwrap()
				.remove(field);
			assert!(validate_report(&request, &serde_json::to_vec(&absent).unwrap(), 0).is_err());
			let mut caller_selected = request.worker.arguments.clone();
			caller_selected[field] = json!(target);
			assert!(prepare_request(
				&config,
				"hia_emit",
				caller_selected,
				Path::new("/controller")
			)
			.is_err());
		}
		for (other, other_name, other_target, other_format) in HOSTED_SCALAR_CASES {
			if other == selection {
				continue;
			}
			let mut switched = report.clone();
			switched["response"]["result"]["hosted_scalar_object_profile"] = json!(other_name);
			switched["response"]["result"]["target_triple"] = json!(other_target);
			switched["response"]["result"]["object_format"] = json!(other_format);
			hia_contract::validate_output("hia_emit", &switched["response"]).unwrap();
			assert!(validate_report(&request, &serde_json::to_vec(&switched).unwrap(), 0).is_err());
		}
		let plan = json!({"id":"plan", "sha256":"c".repeat(64), "uri":"hia://artifacts/plan"});
		let agent_plan = json!({"kind":"agent_plan", "plan_profile":{"id":"plan", "sha256":"e".repeat(64)}, "plan":plan, "verification_receipt":plan});
		for (kind, codegen) in [("shared", canonical.clone()), ("object", agent_plan)] {
			let (unsupported, response) = emission_report(&config, kind, codegen);
			assert!(
				validate_report(&unsupported, &serde_json::to_vec(&response).unwrap(), 0).is_err()
			);
			validate_report(
				&unsupported,
				&serde_json::to_vec(&rejected_report(&unsupported)).unwrap(),
				0,
			)
			.unwrap();
		}
	}
	let (unselected, original) = emission_report(&config(), "object", canonical);
	validate_report(&unselected, &serde_json::to_vec(&original).unwrap(), 0).unwrap();
	for field in [
		"hosted_scalar_object_profile",
		"target_triple",
		"object_format",
	] {
		let mut changed = original.clone();
		changed["response"]["result"][field] = Value::Null;
		assert!(validate_result_bindings(
			"hia_emit",
			&unselected.worker.arguments,
			&changed["response"],
			&unselected.profile
		)
		.is_err());
	}
}

#[test]
fn hosted_scalar_profiles_refuse_completed_execution_and_slot_changes() {
	for tool in ["hia_evaluate", "hia_adopt", "hia_rollback"] {
		let (legacy, original) = if tool == "hia_rollback" {
			version_transition_report(tool, "7", "11", "3", "12")
		} else {
			execution_scope_report(&config(), tool)
		};
		hia_contract::validate_input(tool, &legacy.worker.arguments).unwrap();
		hia_contract::validate_output(tool, &original["response"]).unwrap();
		validate_report(&legacy, &serde_json::to_vec(&original).unwrap(), 0).unwrap();
		for (target, _, _, _) in HOSTED_SCALAR_CASES {
			for selected in [
				hosted_scalar_config(target),
				hosted_scalar_proof_config(target),
				native_arm_owner_config(target, false),
				native_arm_owner_config(target, true),
				native_core_arm_owner_config(target, false),
				native_core_arm_owner_config(target, true),
				native_json_packet_arm_owner_config(target, false),
				native_json_packet_arm_owner_config(target, true),
			] {
				if hia_contract::C703_CONTRACT_SELECTED {
					assert_c703_operator_profile_denied(
						&selected,
						tool,
						legacy.worker.arguments.clone(),
					);
					continue;
				}
				let request = prepare_request(
					&selected,
					tool,
					legacy.worker.arguments.clone(),
					Path::new("/controller"),
				)
				.unwrap();
				hia_contract::validate_input(tool, &request.worker.arguments).unwrap();
				let mut report = rejected_report(&request);
				report["response"] = original["response"].clone();
				hia_contract::validate_output(tool, &report["response"]).unwrap();
				let error = validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0)
					.unwrap_err();
				assert!(error.to_string().contains("hosted scalar object delivery does not admit completed execution or activation"), "{tool}: {error}");
				for status in ["rejected", "unknown"] {
					validate_result_bindings(
						tool,
						&request.worker.arguments,
						&json!({"status":status}),
						&request.profile,
					)
					.unwrap();
				}
			}
		}
	}
}

fn hosted_scalar_proof_report(
	target: HostedScalarObjectProfile,
	native: bool,
) -> (PreparedRequest, Value) {
	let (original, core_report) = scoped_verification_report();
	let mut arguments = original.worker.arguments.clone();
	if native {
		arguments["subject"] = json!({"kind":"native_artifact",
			"backend_profile":{"id":"backend", "sha256":"2".repeat(64)},
			"native_artifact":{"id":"arm-object", "sha256":"3".repeat(64), "uri":"hia://artifacts/arm-object"},
			"build_receipt":{"id":"arm-build", "sha256":"4".repeat(64), "uri":"hia://artifacts/arm-build"}});
		arguments["claims"] = json!(["lowering_refinement"]);
	}
	let request = prepare_request(
		&hosted_scalar_proof_config(target),
		"hia_verify",
		arguments,
		Path::new("/controller"),
	)
	.unwrap();
	let mut report = rejected_report(&request);
	report["response"] = core_report["response"].clone();
	let result = &mut report["response"]["result"];
	result["subject"] = request.worker.arguments["subject"].clone();
	result["hosted_scalar_object_proof_profile"] =
		json!(HostedScalarObjectProofProfile::SuppliedObjectSemanticsV1.as_str());
	result["target_triple"] = json!(target.target_triple());
	result["object_format"] = json!(target.object_format());
	if native {
		let check = &mut result["checks"][0];
		for (field, value) in request.worker.arguments["subject"].as_object().unwrap() {
			check["subject"][field] = value.clone();
		}
		check["claim"] = json!("lowering_refinement");
		check["property"]["id"] = json!("lowering_refinement");
		check["property"]["statement"] =
			json!("Fixture for the explicitly selected supplied-object model.");
		check["checker"]["method"] = json!(HOSTED_ARM64_SUPPLIED_OBJECT_METHOD);
		check["checker"]["name"] = json!(HOSTED_ARM64_SUPPLIED_OBJECT_CHECKER);
		check["checker"]["auxiliary_checker_sha256"] = json!("5".repeat(64));
		check["checker"]["solver"] = json!({"name":"Z3", "version":"4.15.4",
			"binding_sha256":"6".repeat(64), "library_sha256":"7".repeat(64)});
	}
	(request, report)
}

#[test]
fn hosted_scalar_proof_results_bind_both_core_and_native_target_selections() {
	for (target, _, _, _) in HOSTED_SCALAR_CASES {
		if hia_contract::C703_CONTRACT_SELECTED {
			assert_c703_operator_scenarios(&hosted_scalar_proof_config(target), &["hia_verify"]);
			assert_c703_refuses_arm_result_fields(target, None);
			continue;
		}
		for native in [false, true] {
			let (request, report) = hosted_scalar_proof_report(target, native);
			validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
			for field in [
				"hosted_scalar_object_proof_profile",
				"target_triple",
				"object_format",
			] {
				let mut absent = report.clone();
				absent["response"]["result"]
					.as_object_mut()
					.unwrap()
					.remove(field);
				assert!(
					validate_report(&request, &serde_json::to_vec(&absent).unwrap(), 0).is_err()
				);
				let mut null = report.clone();
				null["response"]["result"][field] = Value::Null;
				assert!(validate_report(&request, &serde_json::to_vec(&null).unwrap(), 0).is_err());
			}
			for (other, _, triple, format) in HOSTED_SCALAR_CASES {
				if other == target {
					continue;
				}
				let mut changed = report.clone();
				changed["response"]["result"]["target_triple"] = json!(triple);
				changed["response"]["result"]["object_format"] = json!(format);
				hia_contract::validate_output("hia_verify", &changed["response"]).unwrap();
				assert!(
					validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err()
				);
			}
			if native {
				for field in ["native_artifact", "build_receipt", "backend_profile"] {
					let mut changed = report.clone();
					changed["response"]["result"]["subject"][field]["sha256"] =
						json!("8".repeat(64));
					changed["response"]["result"]["checks"][0]["subject"][field]["sha256"] =
						json!("8".repeat(64));
					hia_contract::validate_output("hia_verify", &changed["response"]).unwrap();
					assert!(
						validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0)
							.is_err()
					);
				}
			}
		}
	}
}

#[test]
fn hosted_scalar_proof_method_and_solver_identity_cannot_upgrade_unknown_results() {
	for (target, _, _, _) in HOSTED_SCALAR_CASES {
		if hia_contract::C703_CONTRACT_SELECTED {
			assert_c703_operator_scenarios(&hosted_scalar_proof_config(target), &["hia_verify"]);
			assert_c703_refuses_arm_result_fields(target, None);
			continue;
		}
		let (request, report) = hosted_scalar_proof_report(target, true);
		for status in ["proved", "refuted"] {
			let mut terminal = report.clone();
			terminal["response"]["result"]["checks"][0]["status"] = json!(status);
			validate_report(&request, &serde_json::to_vec(&terminal).unwrap(), 0).unwrap();
			for method in [
				"core_admission",
				"complete_native_rederivation",
				"independent_safe_core_machine_validation",
			] {
				let mut changed = terminal.clone();
				changed["response"]["result"]["checks"][0]["checker"]["method"] = json!(method);
				assert!(hia_contract::validate_output("hia_verify", &changed["response"]).is_err());
				assert!(
					validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err()
				);
			}
			for field in ["solver", "auxiliary_checker_sha256"] {
				let mut changed = terminal.clone();
				changed["response"]["result"]["checks"][0]["checker"][field] = Value::Null;
				assert!(
					validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err()
				);
			}
			let mut other_entry = terminal.clone();
			other_entry["response"]["result"]["checks"][0]["checker"]["name"] =
				json!("other.checker");
			assert!(
				validate_report(&request, &serde_json::to_vec(&other_entry).unwrap(), 0).is_err()
			);
			for (field, value) in [
				("name", "other-solver"),
				("version", "4.15.3"),
				("binding_sha256", "unknown"),
				("library_sha256", "unknown"),
			] {
				let mut changed = terminal.clone();
				changed["response"]["result"]["checks"][0]["checker"]["solver"][field] =
					json!(value);
				assert!(
					validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err()
				);
			}
		}
		let mut unknown = report.clone();
		unknown["response"]["result"]["checks"][0]["status"] = json!("unknown");
		unknown["response"]["result"]["checks"][0]["checker"]["solver"] = Value::Null;
		unknown["response"]["result"]["checks"][0]["checker"]["auxiliary_checker_sha256"] =
			Value::Null;
		let response =
			validate_report(&request, &serde_json::to_vec(&unknown).unwrap(), 0).unwrap();
		assert_eq!(response["result"]["checks"][0]["status"], "unknown");
		assert_eq!(
			response["result"]["checks"][0]["execution_authority_granted"],
			false
		);
		unknown["response"]["result"]["checks"][0]["status"] = json!("proved");
		assert!(validate_report(&request, &serde_json::to_vec(&unknown).unwrap(), 0).is_err());
	}
}

#[test]
fn hosted_scalar_proof_scope_refuses_other_claims_and_unselected_methods() {
	for (target, _, _, _) in HOSTED_SCALAR_CASES {
		if hia_contract::C703_CONTRACT_SELECTED {
			for selected in [
				hosted_scalar_proof_config(target),
				hosted_scalar_config(target),
			] {
				assert_c703_operator_scenarios(&selected, &["hia_verify"]);
			}
			assert_c703_refuses_arm_result_fields(target, None);
			continue;
		}
		let (request, report) = hosted_scalar_proof_report(target, true);
		for claim in ["core_admission", "encoding_check", "behavior_equivalence"] {
			let mut arguments = request.worker.arguments.clone();
			arguments["claims"] = json!([claim]);
			let mut response = report["response"].clone();
			response["result"]["checks"][0]["claim"] = json!(claim);
			response["result"]["checks"][0]["property"]["id"] = json!(claim);
			for status in ["proved", "refuted", "unknown", "unsupported"] {
				response["result"]["checks"][0]["status"] = json!(status);
				assert!(validate_result_bindings(
					"hia_verify",
					&arguments,
					&response,
					&request.profile
				)
				.is_err());
			}
			validate_result_bindings(
				"hia_verify",
				&arguments,
				&json!({"status":"rejected"}),
				&request.profile,
			)
			.unwrap();
		}
		let mut multiple = request.worker.arguments.clone();
		multiple["claims"] = json!(["lowering_refinement", "encoding_check"]);
		assert!(validate_result_bindings(
			"hia_verify",
			&multiple,
			&report["response"],
			&request.profile
		)
		.is_err());
		for kind in ["core", "canonical_lowering", "agent_machine_plan"] {
			let mut arguments = request.worker.arguments.clone();
			arguments["subject"]["kind"] = json!(kind);
			assert!(validate_result_bindings(
				"hia_verify",
				&arguments,
				&report["response"],
				&request.profile
			)
			.is_err());
		}
		let mut response = report["response"].clone();
		for field in [
			"hosted_scalar_object_proof_profile",
			"target_triple",
			"object_format",
		] {
			response["result"].as_object_mut().unwrap().remove(field);
		}
		for unselected in [config(), hosted_scalar_config(target)] {
			assert!(validate_result_bindings(
				"hia_verify",
				&request.worker.arguments,
				&response,
				unselected.hia_worker.as_ref().unwrap()
			)
			.is_err());
		}
		let (core_request, mut core_report) = hosted_scalar_proof_report(target, false);
		core_report["response"]["result"]["checks"][0]["checker"]["method"] =
			json!(HOSTED_ARM64_SUPPLIED_OBJECT_METHOD);
		assert!(
			validate_report(&core_request, &serde_json::to_vec(&core_report).unwrap(), 0).is_err()
		);
	}
}

#[test]
fn hosted_scalar_verification_only_accepts_completed_core_subject_admission() {
	let (original, core_report) = scoped_verification_report();
	for (selection, _, _, _) in HOSTED_SCALAR_CASES {
		if hia_contract::C703_CONTRACT_SELECTED {
			assert_c703_operator_scenarios(&hosted_scalar_config(selection), &["hia_verify"]);
			assert_c703_refuses_arm_result_fields(selection, None);
			continue;
		}
		let config = hosted_scalar_config(selection);
		let request = prepare_request(
			&config,
			"hia_verify",
			original.worker.arguments.clone(),
			Path::new("/controller"),
		)
		.unwrap();
		let mut report = rejected_report(&request);
		report["response"] = core_report["response"].clone();
		validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
		for claim in [
			"encoding_check",
			"lowering_refinement",
			"behavior_equivalence",
		] {
			let mut arguments = request.worker.arguments.clone();
			arguments["claims"] = json!([claim]);
			let mut response = report["response"].clone();
			response["result"]["checks"][0]["claim"] = json!(claim);
			response["result"]["checks"][0]["property"]["id"] = json!(claim);
			response["result"]["checks"][0]["status"] = json!("unsupported");
			for status in ["unsupported", "proved", "refuted", "unknown"] {
				let mut widened = response.clone();
				widened["result"]["checks"][0]["status"] = json!(status);
				assert!(
					validate_result_bindings("hia_verify", &arguments, &widened, &request.profile)
						.is_err(),
					"{claim}: {status}"
				);
			}
			validate_result_bindings(
				"hia_verify",
				&arguments,
				&json!({"status":"rejected"}),
				&request.profile,
			)
			.unwrap();
		}
		for kind in ["native_artifact", "machine_plan"] {
			let mut arguments = request.worker.arguments.clone();
			arguments["subject"]["kind"] = json!(kind);
			let mut response = report["response"].clone();
			response["result"]["subject"]["kind"] = json!(kind);
			response["result"]["checks"][0]["subject"]["kind"] = json!(kind);
			assert!(validate_result_bindings(
				"hia_verify",
				&arguments,
				&response,
				&request.profile,
			)
			.is_err());
		}
	}
}

#[test]
fn unselected_execution_markers_cannot_enable_default_or_arm_execution() {
	for tool in ["hia_evaluate", "hia_adopt"] {
		for config in [config(), selfhost_config(), shared_selfhost_config()] {
			let (request, mut report) = execution_scope_report(&config, tool);
			report["response"]["result"]["selfhost_execution_profile"] =
				json!("selfhost-scalar-shared-execution-v1");
			hia_contract::validate_output(tool, &report["response"]).unwrap();
			assert!(validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).is_err());
		}
		let (request, report) = execution_scope_report(&shared_selfhost_config(), tool);
		assert!(validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).is_err());
		for (target, _, _, _) in HOSTED_SCALAR_CASES {
			let config = hosted_scalar_config(target);
			if hia_contract::C703_CONTRACT_SELECTED {
				assert_c703_operator_profile_denied(&config, tool, c703_scenario_arguments(tool));
				continue;
			}
			let (request, mut report) = execution_scope_report(&config, tool);
			report["response"]["result"]["selfhost_execution_profile"] =
				json!("selfhost-scalar-shared-execution-v1");
			assert!(validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).is_err());
		}
	}
}

fn native_arm_owner_config(target: HostedScalarObjectProfile, proof: bool) -> RuntimeConfig {
	let mut selected = if proof {
		hosted_scalar_proof_config(target)
	} else {
		hosted_scalar_config(target)
	};
	let profile = selected.hia_worker.as_mut().unwrap();
	profile.hosted_scalar_object_owner_profile =
		Some(HostedScalarObjectOwnerProfile::NativeLoweringV1);
	profile.hosted_scalar_object_lowering_manifest =
		Some("/srv/hia-install/arm64-lowering.json".into());
	profile.hosted_scalar_object_lowering_manifest_sha256 = Some("1".repeat(64));
	profile.hosted_scalar_object_container_manifest =
		Some("/srv/hia-install/arm64-container.json".into());
	profile.hosted_scalar_object_container_manifest_sha256 = Some("2".repeat(64));
	profile.backend_sha256 = "8".repeat(64);
	selected
}

fn native_arm_owner_verification_report(
	target: HostedScalarObjectProfile,
	proof: bool,
	native: bool,
) -> (PreparedRequest, Value) {
	let (template, original) = hosted_scalar_proof_report(target, native);
	let request = prepare_request(
		&native_arm_owner_config(target, proof),
		"hia_verify",
		template.worker.arguments.clone(),
		Path::new("/controller"),
	)
	.unwrap();
	let mut report = rejected_report(&request);
	report["response"] = original["response"].clone();
	let result = &mut report["response"]["result"];
	result["hosted_scalar_object_owner_profile"] =
		json!(HostedScalarObjectOwnerProfile::NativeLoweringV1.as_str());
	if !proof {
		result
			.as_object_mut()
			.unwrap()
			.remove("hosted_scalar_object_proof_profile");
	}
	result["checks"][0]["checker"]["installation"]["backend_sha256"] =
		json!(request.profile.backend_sha256);
	(request, report)
}

#[test]
fn native_arm_owner_configuration_requires_a_complete_closed_selection() {
	for (target, _, _, _) in HOSTED_SCALAR_CASES {
		let selected = native_arm_owner_config(target, false);
		if hia_contract::C703_CONTRACT_SELECTED {
			assert_c703_operator_profile_denied(
				&selected,
				"hia_describe",
				c703_scenario_arguments("hia_describe"),
			);
		} else {
			selected.validate().unwrap();
		}
		let original = serde_json::to_value(&selected).unwrap();
		for mask in 0_u8..32 {
			let mut changed = original.clone();
			for (index, field) in NATIVE_ARM_OWNER_FIELDS.iter().enumerate() {
				if mask & (1 << index) == 0 {
					changed["hia_worker"]
						.as_object_mut()
						.unwrap()
						.remove(*field);
				}
			}
			let parsed: RuntimeConfig = serde_json::from_value(changed).unwrap();
			assert_eq!(
				parsed.validate().is_ok(),
				!hia_contract::C703_CONTRACT_SELECTED && (mask == 0 || mask == 31),
				"mask {mask}"
			);
		}
		let mut no_target = selected.clone();
		no_target
			.hia_worker
			.as_mut()
			.unwrap()
			.hosted_scalar_object_profile = None;
		assert!(no_target.validate().is_err());
		for legacy in [
			native_config(),
			selfhost_config(),
			shared_selfhost_config(),
			executing_shared_selfhost_config(),
		] {
			let mut changed = serde_json::to_value(legacy).unwrap();
			changed["hia_worker"]["hosted_scalar_object_profile"] =
				original["hia_worker"]["hosted_scalar_object_profile"].clone();
			for field in NATIVE_ARM_OWNER_FIELDS {
				changed["hia_worker"][field] = original["hia_worker"][field].clone();
			}
			assert!(serde_json::from_value::<RuntimeConfig>(changed)
				.unwrap()
				.validate()
				.is_err());
		}
		for value in [
			json!(""),
			json!("hia-native-arm64"),
			json!("hepta.hia.program.arm64-scalar-hia-lowering-object.v4"),
			json!(true),
			json!(1),
			json!({}),
		] {
			let mut changed = original.clone();
			changed["hia_worker"]["hosted_scalar_object_owner_profile"] = value;
			assert!(serde_json::from_value::<RuntimeConfig>(changed).is_err());
		}
	}
}

#[test]
fn native_arm_owner_manifest_pairs_retain_the_remote_installation_policy() {
	let original = serde_json::to_value(native_arm_owner_config(
		HostedScalarObjectProfile::AndroidArm64ScalarV1,
		false,
	))
	.unwrap();
	for field in [
		"hosted_scalar_object_lowering_manifest",
		"hosted_scalar_object_container_manifest",
	] {
		for path in [
			"relative/owner.json",
			"/outside/owner.json",
			"/srv/hia-state/owner.json",
			"/srv/blocked/owner.json",
			"/srv/install/../owner.json",
		] {
			let mut changed = original.clone();
			changed["hosts"]["worker"]["protected_path_prefixes"] = json!(["/srv/blocked"]);
			changed["hia_worker"][field] = json!(path);
			assert!(
				serde_json::from_value::<RuntimeConfig>(changed)
					.unwrap()
					.validate()
					.is_err(),
				"{field}: {path}"
			);
		}
	}
	for field in [
		"hosted_scalar_object_lowering_manifest_sha256",
		"hosted_scalar_object_container_manifest_sha256",
	] {
		for digest in ["".into(), "a".repeat(63), "A".repeat(64), "g".repeat(64)] {
			let mut changed = original.clone();
			changed["hia_worker"][field] = json!(digest);
			assert!(
				serde_json::from_value::<RuntimeConfig>(changed)
					.unwrap()
					.validate()
					.is_err(),
				"{field}"
			);
		}
	}
}

#[test]
fn native_arm_owner_pins_bind_query_and_mutation_without_new_caller_authority() {
	let prepare = |config: &RuntimeConfig, tool: &str, arguments: Value| {
		prepare_request(config, tool, arguments, Path::new("/controller")).unwrap()
	};
	for (target, _, _, _) in HOSTED_SCALAR_CASES {
		if hia_contract::C703_CONTRACT_SELECTED {
			for selected in [
				hosted_scalar_config(target),
				native_arm_owner_config(target, false),
			] {
				assert_c703_operator_scenarios(&selected, &["hia_artifact", "hia_describe"]);
			}
			assert_c703_refuses_arm_result_fields(
				target,
				Some(HostedScalarObjectOwnerProfile::NativeLoweringV1),
			);
			continue;
		}
		let legacy = hosted_scalar_config(target);
		let selected = native_arm_owner_config(target, false);
		let original = prepare(&legacy, "hia_artifact", artifact_request("same Core bytes"));
		let mutation = prepare(
			&selected,
			"hia_artifact",
			artifact_request("same Core bytes"),
		);
		let repeated = prepare(
			&selected,
			"hia_artifact",
			artifact_request("same Core bytes"),
		);
		let query = prepare(&selected, "hia_describe", json!({"section":"manifest"}));
		let old_query = prepare(&legacy, "hia_describe", json!({"section":"manifest"}));
		let serialized = serde_json::to_value(&mutation.profile).unwrap();
		let mut expected = serde_json::to_value(&original.profile).unwrap();
		for field in NATIVE_ARM_OWNER_FIELDS {
			assert!(expected.get(field).is_none());
			expected[field] = serialized[field].clone();
		}
		expected["backend_sha256"] = json!("8".repeat(64));
		assert_eq!(serialized, expected);
		assert_eq!(mutation.worker.profile_sha256, query.worker.profile_sha256);
		assert_eq!(mutation.params.stdin, repeated.params.stdin);
		assert_eq!(mutation.params.args, repeated.params.args);
		assert_eq!(
			mutation.params.idempotency_key,
			original.params.idempotency_key
		);
		assert_ne!(
			query.params.idempotency_key,
			old_query.params.idempotency_key
		);
		for (before, after) in [(&original, &mutation), (&old_query, &query)] {
			assert_ne!(before.worker.profile_sha256, after.worker.profile_sha256);
			assert_ne!(before.worker.request_sha256, after.worker.request_sha256);
			assert_ne!(
				super::super::runtime::jobs::request_digest(&before.params).unwrap(),
				super::super::runtime::jobs::request_digest(&after.params).unwrap()
			);
			assert_eq!(before.params.host, after.params.host);
			assert_eq!(before.params.cwd, after.params.cwd);
			assert_eq!(before.params.env, after.params.env);
			assert_eq!(before.params.timeout_seconds, after.params.timeout_seconds);
			assert_eq!(
				before.params.memory_max_bytes,
				after.params.memory_max_bytes
			);
		}
		for request in [&mutation, &query] {
			for (field, flag) in [
				(
					"hosted_scalar_object_owner_profile",
					"--hosted-scalar-object-owner-profile",
				),
				(
					"hosted_scalar_object_lowering_manifest",
					"--hosted-scalar-object-lowering-manifest",
				),
				(
					"hosted_scalar_object_lowering_manifest_sha256",
					"--hosted-scalar-object-lowering-manifest-sha256",
				),
				(
					"hosted_scalar_object_container_manifest",
					"--hosted-scalar-object-container-manifest",
				),
				(
					"hosted_scalar_object_container_manifest_sha256",
					"--hosted-scalar-object-container-manifest-sha256",
				),
			] {
				assert_eq!(
					request
						.params
						.args
						.windows(2)
						.filter(|pair| pair[0] == flag
							&& pair[1] == serialized[field].as_str().unwrap())
						.count(),
					1,
					"{field}"
				);
			}
			let report = rejected_report(request);
			validate_report(request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
			for field in ["profile_sha256", "request_sha256", "backend_sha256"] {
				let mut stale = report.clone();
				stale[field] = json!("0".repeat(64));
				assert!(validate_report(request, &serde_json::to_vec(&stale).unwrap(), 0).is_err());
			}
		}
		for (field, value) in [
			(
				"hosted_scalar_object_lowering_manifest",
				json!("/srv/hia-install/other-lowering.json"),
			),
			(
				"hosted_scalar_object_lowering_manifest_sha256",
				json!("3".repeat(64)),
			),
			(
				"hosted_scalar_object_container_manifest",
				json!("/srv/hia-install/other-container.json"),
			),
			(
				"hosted_scalar_object_container_manifest_sha256",
				json!("4".repeat(64)),
			),
		] {
			let mut changed = serde_json::to_value(&selected).unwrap();
			changed["hia_worker"][field] = value;
			let changed: RuntimeConfig = serde_json::from_value(changed).unwrap();
			let request = prepare(
				&changed,
				"hia_artifact",
				artifact_request("same Core bytes"),
			);
			assert_ne!(
				request.worker.profile_sha256, mutation.worker.profile_sha256,
				"{field}"
			);
			assert_ne!(
				request.worker.request_sha256, mutation.worker.request_sha256,
				"{field}"
			);
			assert_eq!(
				request.params.idempotency_key, mutation.params.idempotency_key,
				"{field}"
			);
		}
		for (tool, arguments) in [
			("hia_artifact", artifact_request("same Core bytes")),
			("hia_describe", json!({"section":"manifest"})),
		] {
			for field in NATIVE_ARM_OWNER_FIELDS {
				let mut caller = arguments.clone();
				caller[field] = serialized[field].clone();
				assert!(
					prepare_request(&selected, tool, caller, Path::new("/controller")).is_err(),
					"{tool}: {field}"
				);
			}
		}
	}
}

#[test]
fn native_arm_owner_emission_binds_its_exact_backend_marker_target_and_scope() {
	let canonical = json!({"kind":"canonical",
		"lowering_profile":{"id":"lowering", "sha256":"e".repeat(64)}});
	for (target, _, triple, format) in HOSTED_SCALAR_CASES {
		if hia_contract::C703_CONTRACT_SELECTED {
			for selected in [
				native_arm_owner_config(target, false),
				native_arm_owner_config(target, true),
				hosted_scalar_config(target),
				hosted_scalar_proof_config(target),
			] {
				assert_c703_operator_scenarios(&selected, &["hia_emit"]);
			}
			assert_c703_refuses_arm_result_fields(
				target,
				Some(HostedScalarObjectOwnerProfile::NativeLoweringV1),
			);
			continue;
		}
		for proof in [false, true] {
			let selected = native_arm_owner_config(target, proof);
			let (request, report) = emission_report(&selected, "object", canonical.clone());
			let result = &report["response"]["result"];
			assert_eq!(result["codegen_backend"], "hia-native-arm64");
			assert_eq!(
				result["hosted_scalar_object_owner_profile"],
				"hepta.hia.program.arm64-scalar-hia-lowering-object.v1"
			);
			assert_eq!(result["target_triple"], triple);
			assert_eq!(result["object_format"], format);
			validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
			for (field, value) in [
				("hosted_scalar_object_owner_profile", Value::Null),
				("hosted_scalar_object_owner_profile", json!("other-owner")),
				("target_triple", json!("x86_64-unknown-linux-gnu")),
				("object_format", json!("COFF")),
				("codegen_backend", json!("hia-direct")),
				("codegen_backend", json!("hia-selfhost")),
				("linker_used", json!(true)),
				("native_execution_observed", json!(true)),
				("adopted", json!(true)),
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
					validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err()
				);
			}
			for field in [
				"hosted_scalar_object_owner_profile",
				"target_triple",
				"object_format",
			] {
				let mut changed = report.clone();
				changed["response"]["result"]
					.as_object_mut()
					.unwrap()
					.remove(field);
				assert!(
					validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err()
				);
			}
			for (other, _, other_target, other_format) in HOSTED_SCALAR_CASES {
				if other == target {
					continue;
				}
				let mut changed = report.clone();
				changed["response"]["result"]["target_triple"] = json!(other_target);
				changed["response"]["result"]["object_format"] = json!(other_format);
				changed["response"]["result"]["hosted_scalar_object_profile"] =
					json!(other.as_str());
				assert!(
					validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err()
				);
			}
			let (unsupported, response) = emission_report(&selected, "shared", canonical.clone());
			assert!(
				validate_report(&unsupported, &serde_json::to_vec(&response).unwrap(), 0).is_err()
			);
			validate_report(
				&unsupported,
				&serde_json::to_vec(&rejected_report(&unsupported)).unwrap(),
				0,
			)
			.unwrap();
		}
		for old_config in [
			hosted_scalar_config(target),
			hosted_scalar_proof_config(target),
		] {
			let (old, original) = emission_report(&old_config, "object", canonical.clone());
			validate_report(&old, &serde_json::to_vec(&original).unwrap(), 0).unwrap();
			assert!(original["response"]["result"]
				.get("hosted_scalar_object_owner_profile")
				.is_none());
			for (field, value) in [
				(
					"hosted_scalar_object_owner_profile",
					json!("hepta.hia.program.arm64-scalar-hia-lowering-object.v1"),
				),
				("hosted_scalar_object_owner_profile", Value::Null),
				("codegen_backend", json!("hia-native-arm64")),
			] {
				let mut changed = original.clone();
				changed["response"]["result"][field] = value;
				assert!(
					validate_result_bindings(
						"hia_emit",
						&old.worker.arguments,
						&changed["response"],
						&old.profile
					)
					.is_err(),
					"{field}"
				);
				assert!(validate_report(&old, &serde_json::to_vec(&changed).unwrap(), 0).is_err());
			}
		}
	}
}

#[test]
fn native_arm_owner_core_and_supplied_object_results_bind_selection_independently() {
	for (target, _, _, _) in HOSTED_SCALAR_CASES {
		if hia_contract::C703_CONTRACT_SELECTED {
			assert_c703_operator_scenarios(&native_arm_owner_config(target, true), &["hia_verify"]);
			assert_c703_refuses_arm_result_fields(
				target,
				Some(HostedScalarObjectOwnerProfile::NativeLoweringV1),
			);
			continue;
		}
		for (proof, native) in [(false, false), (true, false), (true, true)] {
			let (request, report) = native_arm_owner_verification_report(target, proof, native);
			validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
			assert_eq!(
				report["response"]["result"]
					.get("hosted_scalar_object_proof_profile")
					.is_some(),
				proof
			);
			for field in [
				"hosted_scalar_object_owner_profile",
				"target_triple",
				"object_format",
			] {
				let mut absent = report.clone();
				absent["response"]["result"]
					.as_object_mut()
					.unwrap()
					.remove(field);
				assert!(
					validate_result_bindings(
						"hia_verify",
						&request.worker.arguments,
						&absent["response"],
						&request.profile
					)
					.is_err(),
					"{field}"
				);
				assert!(
					validate_report(&request, &serde_json::to_vec(&absent).unwrap(), 0).is_err()
				);
			}
			for field in [
				"request_sha256",
				"profile_sha256",
				"backend_sha256",
				"catalog_sha256",
			] {
				let mut stale = report.clone();
				stale[field] = json!("0".repeat(64));
				assert!(
					validate_report(&request, &serde_json::to_vec(&stale).unwrap(), 0).is_err()
				);
			}
			let mut wrong_installation = report.clone();
			wrong_installation["response"]["result"]["checks"][0]["checker"]["installation"]
				["backend_sha256"] = json!("b".repeat(64));
			assert!(validate_report(
				&request,
				&serde_json::to_vec(&wrong_installation).unwrap(),
				0
			)
			.is_err());
			validate_report(
				&request,
				&serde_json::to_vec(&rejected_report(&request)).unwrap(),
				0,
			)
			.unwrap();
		}
		let (request, report) = native_arm_owner_verification_report(target, false, true);
		assert!(validate_result_bindings(
			"hia_verify",
			&request.worker.arguments,
			&report["response"],
			&request.profile
		)
		.is_err());
		assert!(validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).is_err());
		for native in [false, true] {
			let (old, mut unselected) = hosted_scalar_proof_report(target, native);
			validate_report(&old, &serde_json::to_vec(&unselected).unwrap(), 0).unwrap();
			assert!(unselected["response"]["result"]
				.get("target_triple")
				.is_some());
			assert!(unselected["response"]["result"]
				.get("object_format")
				.is_some());
			assert!(unselected["response"]["result"]
				.get("hosted_scalar_object_owner_profile")
				.is_none());
			unselected["response"]["result"]["hosted_scalar_object_owner_profile"] =
				json!("hepta.hia.program.arm64-scalar-hia-lowering-object.v1");
			assert!(validate_result_bindings(
				"hia_verify",
				&old.worker.arguments,
				&unselected["response"],
				&old.profile
			)
			.is_err());
			assert!(validate_report(&old, &serde_json::to_vec(&unselected).unwrap(), 0).is_err());
		}
	}
}

#[test]
fn native_arm_owner_markers_do_not_grant_proof_or_execution_authority() {
	for (target, _, _, _) in HOSTED_SCALAR_CASES {
		if hia_contract::C703_CONTRACT_SELECTED {
			for selected in [
				native_arm_owner_config(target, false),
				native_arm_owner_config(target, true),
			] {
				assert_c703_operator_scenarios(
					&selected,
					&[
						"hia_verify",
						"hia_evaluate",
						"hia_adopt",
						"hia_rollback",
						"hia_describe",
					],
				);
			}
			assert_c703_refuses_arm_result_fields(
				target,
				Some(HostedScalarObjectOwnerProfile::NativeLoweringV1),
			);
			continue;
		}
		let (request, report) = native_arm_owner_verification_report(target, true, true);
		for claim in ["core_admission", "encoding_check", "behavior_equivalence"] {
			let mut arguments = request.worker.arguments.clone();
			arguments["claims"] = json!([claim]);
			let mut response = report["response"].clone();
			response["result"]["checks"][0]["claim"] = json!(claim);
			response["result"]["checks"][0]["property"]["id"] = json!(claim);
			for status in ["proved", "refuted", "unknown", "unsupported"] {
				response["result"]["checks"][0]["status"] = json!(status);
				assert!(validate_result_bindings(
					"hia_verify",
					&arguments,
					&response,
					&request.profile
				)
				.is_err());
			}
		}
		let mut unknown = report.clone();
		unknown["response"]["result"]["checks"][0]["status"] = json!("unknown");
		unknown["response"]["result"]["checks"][0]["checker"]["solver"] = Value::Null;
		unknown["response"]["result"]["checks"][0]["checker"]["auxiliary_checker_sha256"] =
			Value::Null;
		let preserved =
			validate_report(&request, &serde_json::to_vec(&unknown).unwrap(), 0).unwrap();
		assert_eq!(preserved["result"]["checks"][0]["status"], "unknown");
		assert_eq!(
			preserved["result"]["checks"][0]["execution_authority_granted"],
			false
		);
		unknown["response"]["result"]["checks"][0]["status"] = json!("proved");
		assert!(validate_report(&request, &serde_json::to_vec(&unknown).unwrap(), 0).is_err());
		let (core_request, mut core) = native_arm_owner_verification_report(target, false, false);
		core["response"]["result"]["checks"][0]["checker"]["method"] =
			json!(HOSTED_ARM64_SUPPLIED_OBJECT_METHOD);
		assert!(validate_report(&core_request, &serde_json::to_vec(&core).unwrap(), 0).is_err());
		for proof in [false, true] {
			let profile = native_arm_owner_config(target, proof).hia_worker.unwrap();
			for tool in ["hia_evaluate", "hia_adopt", "hia_rollback"] {
				assert!(validate_result_bindings(
					tool,
					&json!({}),
					&json!({"status":"completed", "result":{}}),
					&profile
				)
				.is_err());
				for status in ["rejected", "unknown"] {
					validate_result_bindings(tool, &json!({}), &json!({"status":status}), &profile)
						.unwrap();
				}
			}
			let mut misplaced = json!({"status":"completed", "result":{}});
			misplaced["result"]["hosted_scalar_object_owner_profile"] =
				json!(HostedScalarObjectOwnerProfile::NativeLoweringV1.as_str());
			assert!(validate_result_bindings(
				"hia_describe",
				&json!({"section":"manifest"}),
				&misplaced,
				&profile
			)
			.is_err());
		}
	}
}

fn native_core_arm_owner_config(target: HostedScalarObjectProfile, proof: bool) -> RuntimeConfig {
	let mut selected = native_arm_owner_config(target, proof);
	let profile = selected.hia_worker.as_mut().unwrap();
	profile.hosted_scalar_object_owner_profile =
		Some(HostedScalarObjectOwnerProfile::NativeCoreLoweringV2);
	profile.hosted_scalar_object_core_admission_manifest =
		Some("/srv/hia-install/core-admission.json".into());
	profile.hosted_scalar_object_core_admission_manifest_sha256 = Some("3".repeat(64));
	selected
}

fn native_core_arm_owner_verification_report(
	target: HostedScalarObjectProfile,
	proof: bool,
	native: bool,
) -> (PreparedRequest, Value) {
	let (template, original) = native_arm_owner_verification_report(target, proof, native);
	let request = prepare_request(
		&native_core_arm_owner_config(target, proof),
		"hia_verify",
		template.worker.arguments.clone(),
		Path::new("/controller"),
	)
	.unwrap();
	let mut report = rejected_report(&request);
	report["response"] = original["response"].clone();
	report["response"]["result"]["hosted_scalar_object_owner_profile"] =
		json!(HostedScalarObjectOwnerProfile::NativeCoreLoweringV2.as_str());
	(request, report)
}

#[test]
fn native_core_arm_owner_versions_require_their_exact_complete_selection() {
	let fields: Vec<_> = NATIVE_ARM_OWNER_FIELDS
		.into_iter()
		.chain(NATIVE_CORE_ARM_OWNER_FIELDS)
		.collect();
	for (target, _, _, _) in HOSTED_SCALAR_CASES {
		let selected = native_core_arm_owner_config(target, false);
		if hia_contract::C703_CONTRACT_SELECTED {
			assert_c703_operator_profile_denied(
				&selected,
				"hia_describe",
				c703_scenario_arguments("hia_describe"),
			);
		} else {
			selected.validate().unwrap();
		}
		let original = serde_json::to_value(&selected).unwrap();
		for mask in 0_u8..128 {
			let mut changed = original.clone();
			for (index, field) in fields.iter().enumerate() {
				if mask & (1 << index) == 0 {
					changed["hia_worker"]
						.as_object_mut()
						.unwrap()
						.remove(*field);
				}
			}
			let parsed: RuntimeConfig = serde_json::from_value(changed).unwrap();
			assert_eq!(
				parsed.validate().is_ok(),
				!hia_contract::C703_CONTRACT_SELECTED && (mask == 0 || mask == 127),
				"v2 mask {mask}"
			);
		}
		let legacy = serde_json::to_value(native_arm_owner_config(target, false)).unwrap();
		for mask in 1_u8..4 {
			let mut changed = legacy.clone();
			for (index, field) in NATIVE_CORE_ARM_OWNER_FIELDS.iter().enumerate() {
				if mask & (1 << index) != 0 {
					changed["hia_worker"][field] = original["hia_worker"][field].clone();
				}
			}
			assert!(serde_json::from_value::<RuntimeConfig>(changed)
				.unwrap()
				.validate()
				.is_err());
		}
		let mut without_target = selected.clone();
		without_target
			.hia_worker
			.as_mut()
			.unwrap()
			.hosted_scalar_object_profile = None;
		assert!(without_target.validate().is_err());
		for legacy in [
			native_config(),
			selfhost_config(),
			shared_selfhost_config(),
			executing_shared_selfhost_config(),
		] {
			let mut changed = serde_json::to_value(legacy).unwrap();
			changed["hia_worker"]["hosted_scalar_object_profile"] =
				original["hia_worker"]["hosted_scalar_object_profile"].clone();
			for field in &fields {
				changed["hia_worker"][*field] = original["hia_worker"][*field].clone();
			}
			assert!(serde_json::from_value::<RuntimeConfig>(changed)
				.unwrap()
				.validate()
				.is_err());
		}
	}
}

#[test]
fn native_core_arm_owner_manifest_retains_the_existing_installation_path_and_digest_policy() {
	let original = serde_json::to_value(native_core_arm_owner_config(
		HostedScalarObjectProfile::AndroidArm64ScalarV1,
		false,
	))
	.unwrap();
	for path in [
		"",
		"relative/core.json",
		"/outside/core.json",
		"/srv/hia-state/core.json",
		"/srv/blocked/core.json",
		"/srv/install/../core.json",
	] {
		let mut changed = original.clone();
		changed["hosts"]["worker"]["protected_path_prefixes"] = json!(["/srv/blocked"]);
		changed["hia_worker"]["hosted_scalar_object_core_admission_manifest"] = json!(path);
		assert!(
			serde_json::from_value::<RuntimeConfig>(changed)
				.unwrap()
				.validate()
				.is_err(),
			"{path}"
		);
	}
	for digest in ["".into(), "a".repeat(63), "A".repeat(64), "g".repeat(64)] {
		let mut changed = original.clone();
		changed["hia_worker"]["hosted_scalar_object_core_admission_manifest_sha256"] =
			json!(digest);
		assert!(serde_json::from_value::<RuntimeConfig>(changed)
			.unwrap()
			.validate()
			.is_err());
	}
	for field in NATIVE_CORE_ARM_OWNER_FIELDS {
		for value in [json!(true), json!(1), json!({}), json!([])] {
			let mut changed = original.clone();
			changed["hia_worker"][field] = value;
			assert!(
				serde_json::from_value::<RuntimeConfig>(changed).is_err(),
				"{field}"
			);
		}
	}
}

#[test]
fn native_core_arm_owner_pins_bind_fixed_argv_and_request_identity_without_caller_selection() {
	let prepare = |selected: &RuntimeConfig, tool: &str, arguments: Value| {
		prepare_request(selected, tool, arguments, Path::new("/controller")).unwrap()
	};
	for (target, _, _, _) in HOSTED_SCALAR_CASES {
		if hia_contract::C703_CONTRACT_SELECTED {
			for selected in [
				native_arm_owner_config(target, false),
				native_core_arm_owner_config(target, false),
			] {
				assert_c703_operator_scenarios(&selected, &["hia_artifact", "hia_describe"]);
			}
			assert_c703_refuses_arm_result_fields(
				target,
				Some(HostedScalarObjectOwnerProfile::NativeCoreLoweringV2),
			);
			continue;
		}
		let v1_config = native_arm_owner_config(target, false);
		let selected = native_core_arm_owner_config(target, false);
		let original = prepare(&v1_config, "hia_artifact", artifact_request("same Core"));
		let request = prepare(&selected, "hia_artifact", artifact_request("same Core"));
		let repeated = prepare(&selected, "hia_artifact", artifact_request("same Core"));
		let query = prepare(&selected, "hia_describe", json!({"section":"manifest"}));
		let old_query = prepare(&v1_config, "hia_describe", json!({"section":"manifest"}));
		let serialized = serde_json::to_value(&request.profile).unwrap();
		let mut expected = serde_json::to_value(&original.profile).unwrap();
		expected["hosted_scalar_object_owner_profile"] =
			json!("hepta.hia.program.arm64-scalar-hia-lowering-object.v2");
		for field in NATIVE_CORE_ARM_OWNER_FIELDS {
			assert!(expected.get(field).is_none());
			expected[field] = serialized[field].clone();
		}
		assert_eq!(serialized, expected);
		assert_eq!(request.worker.arguments, original.worker.arguments);
		assert_eq!(request.params.stdin, repeated.params.stdin);
		assert_eq!(request.params.args, repeated.params.args);
		assert_eq!(request.worker.profile_sha256, query.worker.profile_sha256);
		assert_eq!(
			request.params.idempotency_key,
			original.params.idempotency_key
		);
		assert_ne!(
			query.params.idempotency_key,
			old_query.params.idempotency_key
		);
		for (before, after) in [(&original, &request), (&old_query, &query)] {
			assert_ne!(before.worker.profile_sha256, after.worker.profile_sha256);
			assert_ne!(before.worker.request_sha256, after.worker.request_sha256);
			assert_ne!(
				super::super::runtime::jobs::request_digest(&before.params).unwrap(),
				super::super::runtime::jobs::request_digest(&after.params).unwrap()
			);
			assert_eq!(before.params.host, after.params.host);
			assert_eq!(before.params.cwd, after.params.cwd);
			assert_eq!(before.params.env, after.params.env);
			assert_eq!(before.params.timeout_seconds, after.params.timeout_seconds);
			assert_eq!(
				before.params.memory_max_bytes,
				after.params.memory_max_bytes
			);
			assert_eq!(
				before.params.cpu_quota_percent,
				after.params.cpu_quota_percent
			);
			assert_eq!(before.params.nice, after.params.nice);
		}
		for field in NATIVE_ARM_OWNER_FIELDS
			.into_iter()
			.chain(NATIVE_CORE_ARM_OWNER_FIELDS)
		{
			let flag = format!("--{}", field.replace('_', "-"));
			let positions: Vec<_> = request
				.params
				.args
				.iter()
				.enumerate()
				.filter_map(|(index, arg)| (arg == &flag).then_some(index))
				.collect();
			assert_eq!(positions.len(), 1, "{flag}");
			assert_eq!(
				request.params.args[positions[0] + 1],
				serialized[field].as_str().unwrap()
			);
		}
		assert!(!original
			.params
			.args
			.iter()
			.any(|arg| arg.contains("core-admission")));
		for (field, value) in [
			(
				"hosted_scalar_object_core_admission_manifest",
				"/srv/hia-install/core-next.json".to_owned(),
			),
			(
				"hosted_scalar_object_core_admission_manifest_sha256",
				"4".repeat(64),
			),
		] {
			let mut changed = serde_json::to_value(&selected).unwrap();
			changed["hia_worker"][field] = json!(value);
			let changed: RuntimeConfig = serde_json::from_value(changed).unwrap();
			let pinned = prepare(&changed, "hia_artifact", artifact_request("same Core"));
			assert_ne!(
				pinned.worker.profile_sha256, request.worker.profile_sha256,
				"{field}"
			);
			assert_ne!(
				pinned.worker.request_sha256, request.worker.request_sha256,
				"{field}"
			);
			assert_eq!(
				pinned.params.idempotency_key, request.params.idempotency_key,
				"{field}"
			);
		}
		for (tool, arguments) in [
			("hia_artifact", artifact_request("same Core")),
			("hia_describe", json!({"section":"manifest"})),
		] {
			for field in NATIVE_ARM_OWNER_FIELDS
				.into_iter()
				.chain(NATIVE_CORE_ARM_OWNER_FIELDS)
			{
				let mut caller = arguments.clone();
				caller[field] = serialized[field].clone();
				assert!(
					prepare_request(&selected, tool, caller, Path::new("/controller")).is_err(),
					"{tool}: {field}"
				);
			}
		}
	}
}

#[test]
fn native_core_arm_owner_results_bind_the_selected_version_beyond_the_schema_enum() {
	let canonical = json!({"kind":"canonical",
		"lowering_profile":{"id":"lowering", "sha256":"e".repeat(64)}});
	for (target, _, triple, format) in HOSTED_SCALAR_CASES {
		if hia_contract::C703_CONTRACT_SELECTED {
			for selected in [
				native_arm_owner_config(target, false),
				native_arm_owner_config(target, true),
				native_core_arm_owner_config(target, false),
				native_core_arm_owner_config(target, true),
				hosted_scalar_config(target),
			] {
				assert_c703_operator_scenarios(&selected, &["hia_emit", "hia_verify"]);
			}
			assert_c703_refuses_arm_result_fields(
				target,
				Some(HostedScalarObjectOwnerProfile::NativeCoreLoweringV2),
			);
			continue;
		}
		for proof in [false, true] {
			for (selected, other) in [
				(
					native_arm_owner_config(target, proof),
					HostedScalarObjectOwnerProfile::NativeCoreLoweringV2,
				),
				(
					native_core_arm_owner_config(target, proof),
					HostedScalarObjectOwnerProfile::NativeLoweringV1,
				),
			] {
				let (request, report) = emission_report(&selected, "object", canonical.clone());
				validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
				assert_eq!(report["response"]["result"]["target_triple"], triple);
				assert_eq!(report["response"]["result"]["object_format"], format);
				assert_eq!(
					report["response"]["result"]["codegen_backend"],
					"hia-native-arm64"
				);
				let mut swapped = report.clone();
				swapped["response"]["result"]["hosted_scalar_object_owner_profile"] =
					json!(other.as_str());
				hia_contract::validate_output("hia_emit", &swapped["response"]).unwrap();
				assert!(
					validate_report(&request, &serde_json::to_vec(&swapped).unwrap(), 0).is_err()
				);
			}
		}
		for (proof, native) in [(false, false), (true, false), (true, true)] {
			for (request, mut report, other) in [
				{
					let (request, report) =
						native_arm_owner_verification_report(target, proof, native);
					(
						request,
						report,
						HostedScalarObjectOwnerProfile::NativeCoreLoweringV2,
					)
				},
				{
					let (request, report) =
						native_core_arm_owner_verification_report(target, proof, native);
					(
						request,
						report,
						HostedScalarObjectOwnerProfile::NativeLoweringV1,
					)
				},
			] {
				validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
				report["response"]["result"]["hosted_scalar_object_owner_profile"] =
					json!(other.as_str());
				hia_contract::validate_output("hia_verify", &report["response"]).unwrap();
				assert!(
					validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).is_err()
				);
			}
		}
		let (request, mut report) =
			emission_report(&hosted_scalar_config(target), "object", canonical.clone());
		report["response"]["result"]["hosted_scalar_object_owner_profile"] =
			json!(HostedScalarObjectOwnerProfile::NativeCoreLoweringV2.as_str());
		report["response"]["result"]["codegen_backend"] = json!("hia-native-arm64");
		hia_contract::validate_output("hia_emit", &report["response"]).unwrap();
		assert!(validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).is_err());
		let (request, mut report) = hosted_scalar_proof_report(target, false);
		report["response"]["result"]["hosted_scalar_object_owner_profile"] =
			json!(HostedScalarObjectOwnerProfile::NativeCoreLoweringV2.as_str());
		hia_contract::validate_output("hia_verify", &report["response"]).unwrap();
		assert!(validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).is_err());
	}
}

#[test]
fn native_core_arm_owner_admission_does_not_grant_machine_proof_or_execution_authority() {
	for (target, _, _, _) in HOSTED_SCALAR_CASES {
		if hia_contract::C703_CONTRACT_SELECTED {
			for selected in [
				native_core_arm_owner_config(target, false),
				native_core_arm_owner_config(target, true),
			] {
				assert_c703_operator_scenarios(
					&selected,
					&["hia_verify", "hia_evaluate", "hia_adopt", "hia_rollback"],
				);
			}
			assert_c703_refuses_arm_result_fields(
				target,
				Some(HostedScalarObjectOwnerProfile::NativeCoreLoweringV2),
			);
			continue;
		}
		for proof in [false, true] {
			let (core_request, core) =
				native_core_arm_owner_verification_report(target, proof, false);
			validate_report(&core_request, &serde_json::to_vec(&core).unwrap(), 0).unwrap();
			assert_eq!(
				core["response"]["result"]["checks"][0]["checker"]["method"],
				"core_admission"
			);
			assert_eq!(
				core["response"]["result"]["checks"][0]["execution_authority_granted"],
				false
			);
			assert!(core["response"]["result"]
				.get("core_admission_identity")
				.is_none());
			assert!(core["response"]["result"]
				.get("original_core_admission_observation")
				.is_none());
			let mut forged_method = core.clone();
			forged_method["response"]["result"]["checks"][0]["checker"]["method"] =
				json!(HOSTED_ARM64_SUPPLIED_OBJECT_METHOD);
			assert!(validate_report(
				&core_request,
				&serde_json::to_vec(&forged_method).unwrap(),
				0
			)
			.is_err());
			let profile = native_core_arm_owner_config(target, proof)
				.hia_worker
				.unwrap();
			for tool in ["hia_evaluate", "hia_adopt", "hia_rollback"] {
				assert!(validate_result_bindings(
					tool,
					&json!({}),
					&json!({"status":"completed", "result":{}}),
					&profile
				)
				.is_err());
				for status in ["rejected", "unknown"] {
					validate_result_bindings(tool, &json!({}), &json!({"status":status}), &profile)
						.unwrap();
				}
			}
		}
		let (request, report) = native_core_arm_owner_verification_report(target, false, true);
		assert!(validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).is_err());
		let (request, report) = native_core_arm_owner_verification_report(target, true, true);
		for claim in ["core_admission", "encoding_check", "behavior_equivalence"] {
			let mut arguments = request.worker.arguments.clone();
			arguments["claims"] = json!([claim]);
			let mut response = report["response"].clone();
			response["result"]["checks"][0]["claim"] = json!(claim);
			response["result"]["checks"][0]["property"]["id"] = json!(claim);
			assert!(validate_result_bindings(
				"hia_verify",
				&arguments,
				&response,
				&request.profile
			)
			.is_err());
		}
		let mut unknown = report.clone();
		unknown["response"]["result"]["checks"][0]["status"] = json!("unknown");
		unknown["response"]["result"]["checks"][0]["checker"]["solver"] = Value::Null;
		unknown["response"]["result"]["checks"][0]["checker"]["auxiliary_checker_sha256"] =
			Value::Null;
		let preserved =
			validate_report(&request, &serde_json::to_vec(&unknown).unwrap(), 0).unwrap();
		assert_eq!(preserved["result"]["checks"][0]["status"], "unknown");
		unknown["response"]["result"]["checks"][0]["status"] = json!("proved");
		assert!(validate_report(&request, &serde_json::to_vec(&unknown).unwrap(), 0).is_err());
	}
}

fn native_json_packet_arm_owner_config(
	target: HostedScalarObjectProfile,
	proof: bool,
) -> RuntimeConfig {
	let mut selected = native_core_arm_owner_config(target, proof);
	let profile = selected.hia_worker.as_mut().unwrap();
	profile.hosted_scalar_object_owner_profile =
		Some(HostedScalarObjectOwnerProfile::NativeJsonCorePacketLoweringV3);
	profile.hosted_scalar_object_json_decode_manifest =
		Some("/srv/hia-install/json-decode.json".into());
	profile.hosted_scalar_object_json_decode_manifest_sha256 = Some("4".repeat(64));
	profile.hosted_scalar_object_json_canonical_manifest =
		Some("/srv/hia-install/json-canonical.json".into());
	profile.hosted_scalar_object_json_canonical_manifest_sha256 = Some("5".repeat(64));
	profile.hosted_scalar_object_packet_manifest =
		Some("/srv/hia-install/arm64-packet.json".into());
	profile.hosted_scalar_object_packet_manifest_sha256 = Some("6".repeat(64));
	selected
}

fn native_json_packet_arm_owner_verification_report(
	target: HostedScalarObjectProfile,
	proof: bool,
	native: bool,
) -> (PreparedRequest, Value) {
	let (template, original) = native_core_arm_owner_verification_report(target, proof, native);
	let request = prepare_request(
		&native_json_packet_arm_owner_config(target, proof),
		"hia_verify",
		template.worker.arguments.clone(),
		Path::new("/controller"),
	)
	.unwrap();
	let mut report = rejected_report(&request);
	report["response"] = original["response"].clone();
	report["response"]["result"]["hosted_scalar_object_owner_profile"] =
		json!(HostedScalarObjectOwnerProfile::NativeJsonCorePacketLoweringV3.as_str());
	(request, report)
}

#[test]
fn native_json_packet_arm_owner_selection_is_complete_closed_and_version_specific() {
	let all_fields: Vec<_> = NATIVE_ARM_OWNER_FIELDS
		.into_iter()
		.chain(NATIVE_CORE_ARM_OWNER_FIELDS)
		.chain(NATIVE_JSON_PACKET_ARM_OWNER_FIELDS)
		.collect();
	assert_eq!(all_fields.len(), 13);
	for (target, _, _, _) in HOSTED_SCALAR_CASES {
		let selected = native_json_packet_arm_owner_config(target, false);
		if hia_contract::C703_CONTRACT_SELECTED {
			assert_c703_operator_profile_denied(
				&selected,
				"hia_describe",
				c703_scenario_arguments("hia_describe"),
			);
		} else {
			selected.validate().unwrap();
		}
		let original = serde_json::to_value(&selected).unwrap();
		// Exhaust the new three pairs while keeping the original seven fields.
		for mask in 0_u8..64 {
			let mut changed = original.clone();
			for (index, field) in NATIVE_JSON_PACKET_ARM_OWNER_FIELDS.iter().enumerate() {
				if mask & (1 << index) == 0 {
					changed["hia_worker"]
						.as_object_mut()
						.unwrap()
						.remove(*field);
				}
			}
			let parsed: RuntimeConfig = serde_json::from_value(changed).unwrap();
			assert_eq!(
				parsed.validate().is_ok(),
				!hia_contract::C703_CONTRACT_SELECTED && (mask == 63),
				"v3 extra mask {mask}"
			);
		}
		for field in &all_fields {
			for explicit_null in [false, true] {
				let mut changed = original.clone();
				if explicit_null {
					changed["hia_worker"][*field] = Value::Null;
				} else {
					changed["hia_worker"]
						.as_object_mut()
						.unwrap()
						.remove(*field);
				}
				assert!(
					serde_json::from_value::<RuntimeConfig>(changed)
						.unwrap()
						.validate()
						.is_err(),
					"missing v3 {field}"
				);
			}
		}
		let mut removed = original.clone();
		for field in &all_fields {
			removed["hia_worker"]
				.as_object_mut()
				.unwrap()
				.remove(*field);
		}
		assert_eq!(
			removed,
			serde_json::to_value(hosted_scalar_config(target))
				.map(|mut v| {
					// v1/v2/v3 test helpers use the same separately supplied backend fixture pin.
					v["hia_worker"]["backend_sha256"] = json!("8".repeat(64));
					v
				})
				.unwrap()
		);
		let removed: RuntimeConfig = serde_json::from_value(removed).unwrap();
		if hia_contract::C703_CONTRACT_SELECTED {
			assert_c703_operator_profile_denied(
				&removed,
				"hia_describe",
				c703_scenario_arguments("hia_describe"),
			);
		} else {
			removed.validate().unwrap();
		}
		for legacy in [
			config(),
			hosted_scalar_config(target),
			native_arm_owner_config(target, false),
			native_core_arm_owner_config(target, false),
		] {
			let legacy = serde_json::to_value(legacy).unwrap();
			for mask in 1_u8..64 {
				let mut changed = legacy.clone();
				for (index, field) in NATIVE_JSON_PACKET_ARM_OWNER_FIELDS.iter().enumerate() {
					if mask & (1 << index) != 0 {
						changed["hia_worker"][*field] = original["hia_worker"][*field].clone();
					}
				}
				assert!(
					serde_json::from_value::<RuntimeConfig>(changed)
						.unwrap()
						.validate()
						.is_err(),
					"old selection with v3 mask {mask}"
				);
			}
		}
		let mut without_target = selected.clone();
		without_target
			.hia_worker
			.as_mut()
			.unwrap()
			.hosted_scalar_object_profile = None;
		assert!(without_target.validate().is_err());
		for legacy in [
			native_config(),
			selfhost_config(),
			shared_selfhost_config(),
			executing_shared_selfhost_config(),
		] {
			let mut changed = serde_json::to_value(legacy).unwrap();
			changed["hia_worker"]["hosted_scalar_object_profile"] =
				original["hia_worker"]["hosted_scalar_object_profile"].clone();
			for field in &all_fields {
				changed["hia_worker"][*field] = original["hia_worker"][*field].clone();
			}
			assert!(serde_json::from_value::<RuntimeConfig>(changed)
				.unwrap()
				.validate()
				.is_err());
		}
		for invalid in [
			json!(""),
			json!("hepta.hia.program.arm64-scalar-hia-lowering-object.v4"),
			json!("hia-native-arm64"),
			json!(true),
			json!(1),
			json!({}),
		] {
			let mut changed = original.clone();
			changed["hia_worker"]["hosted_scalar_object_owner_profile"] = invalid;
			assert!(serde_json::from_value::<RuntimeConfig>(changed).is_err());
		}
	}
}

#[test]
fn native_json_packet_arm_owner_manifest_pairs_retain_path_and_digest_admission() {
	let original = serde_json::to_value(native_json_packet_arm_owner_config(
		HostedScalarObjectProfile::AndroidArm64ScalarV1,
		false,
	))
	.unwrap();
	for (index, field) in NATIVE_JSON_PACKET_ARM_OWNER_FIELDS.iter().enumerate() {
		let invalid_strings: Vec<String> = if index % 2 == 0 {
			[
				"",
				"relative/owner.json",
				"/outside/owner.json",
				"/srv/hia-state/owner.json",
				"/srv/blocked/owner.json",
				"/srv/install/../owner.json",
			]
			.into_iter()
			.map(str::to_owned)
			.collect()
		} else {
			vec!["".into(), "a".repeat(63), "A".repeat(64), "g".repeat(64)]
		};
		for value in invalid_strings {
			let mut changed = original.clone();
			changed["hosts"]["worker"]["protected_path_prefixes"] = json!(["/srv/blocked"]);
			changed["hia_worker"][*field] = json!(value);
			assert!(
				serde_json::from_value::<RuntimeConfig>(changed)
					.unwrap()
					.validate()
					.is_err(),
				"{field}"
			);
		}
		for value in [json!(true), json!(1), json!({}), json!([])] {
			let mut changed = original.clone();
			changed["hia_worker"][*field] = value;
			assert!(
				serde_json::from_value::<RuntimeConfig>(changed).is_err(),
				"{field}"
			);
		}
	}
}

#[test]
fn native_json_packet_arm_owner_absence_preserves_default_v1_v2_and_fixed_argv() {
	let prepare = |selected: &RuntimeConfig, tool: &str, arguments: Value| {
		prepare_request(selected, tool, arguments, Path::new("/controller")).unwrap()
	};
	for (target, _, _, _) in HOSTED_SCALAR_CASES {
		for legacy in [
			config(),
			hosted_scalar_config(target),
			native_arm_owner_config(target, false),
			native_core_arm_owner_config(target, false),
		] {
			let serialized = serde_json::to_value(legacy.hia_worker.as_ref().unwrap()).unwrap();
			if hia_contract::C703_CONTRACT_SELECTED
				&& legacy
					.hia_worker
					.as_ref()
					.unwrap()
					.hosted_scalar_object_profile
					.is_some()
			{
				let mut explicit_nulls = serde_json::to_value(&legacy).unwrap();
				for field in NATIVE_JSON_PACKET_ARM_OWNER_FIELDS {
					assert!(serialized.get(field).is_none(), "{field}");
					explicit_nulls["hia_worker"][field] = Value::Null;
				}
				let explicit_nulls: RuntimeConfig = serde_json::from_value(explicit_nulls).unwrap();
				assert_eq!(
					serde_json::to_value(explicit_nulls.hia_worker.as_ref().unwrap()).unwrap(),
					serialized
				);
				for selected in [&legacy, &explicit_nulls] {
					assert_c703_operator_profile_denied(
						selected,
						"hia_artifact",
						artifact_request("same raw Core"),
					);
				}
				continue;
			}
			let request = prepare(&legacy, "hia_artifact", artifact_request("same raw Core"));
			let mut explicit_nulls = serde_json::to_value(&legacy).unwrap();
			for field in NATIVE_JSON_PACKET_ARM_OWNER_FIELDS {
				assert!(serialized.get(field).is_none(), "{field}");
				explicit_nulls["hia_worker"][field] = Value::Null;
			}
			let explicit_nulls: RuntimeConfig = serde_json::from_value(explicit_nulls).unwrap();
			let same = prepare(
				&explicit_nulls,
				"hia_artifact",
				artifact_request("same raw Core"),
			);
			assert_eq!(request.params.args, same.params.args);
			assert_eq!(request.params.stdin, same.params.stdin);
			assert_eq!(request.params.idempotency_key, same.params.idempotency_key);
			assert_eq!(
				request.worker.profile_sha256,
				sha256(&canonical(&serialized).unwrap())
			);
			for field in NATIVE_JSON_PACKET_ARM_OWNER_FIELDS {
				let flag = format!("--{}", field.replace('_', "-"));
				assert!(!request.params.args.contains(&flag), "{flag}");
			}
		}
		let selected = native_json_packet_arm_owner_config(target, false);
		if hia_contract::C703_CONTRACT_SELECTED {
			for tool in ["hia_artifact", "hia_describe"] {
				assert_c703_operator_profile_denied(&selected, tool, c703_scenario_arguments(tool));
			}
			continue;
		}
		let request = prepare(&selected, "hia_artifact", artifact_request("same raw Core"));
		let again = prepare(&selected, "hia_artifact", artifact_request("same raw Core"));
		let query = prepare(&selected, "hia_describe", json!({"section":"manifest"}));
		let serialized = serde_json::to_value(&request.profile).unwrap();
		let mut expected = serde_json::to_value(
			native_core_arm_owner_config(target, false)
				.hia_worker
				.unwrap(),
		)
		.unwrap();
		expected["hosted_scalar_object_owner_profile"] =
			json!(HostedScalarObjectOwnerProfile::NativeJsonCorePacketLoweringV3.as_str());
		for field in NATIVE_JSON_PACKET_ARM_OWNER_FIELDS {
			assert!(expected.get(field).is_none());
			expected[field] = serialized[field].clone();
		}
		assert_eq!(serialized, expected);
		assert_eq!(request.params.args, again.params.args);
		assert_eq!(request.params.stdin, again.params.stdin);
		assert_eq!(request.worker.profile_sha256, query.worker.profile_sha256);
		assert_eq!(request.params.args.last().unwrap(), "--request-json-stdin");
		for field in NATIVE_ARM_OWNER_FIELDS
			.into_iter()
			.chain(NATIVE_CORE_ARM_OWNER_FIELDS)
			.chain(NATIVE_JSON_PACKET_ARM_OWNER_FIELDS)
		{
			let flag = format!("--{}", field.replace('_', "-"));
			for prepared in [&request, &query] {
				let positions: Vec<_> = prepared
					.params
					.args
					.iter()
					.enumerate()
					.filter_map(|(index, arg)| (arg == &flag).then_some(index))
					.collect();
				assert_eq!(positions.len(), 1, "{flag}");
				assert_eq!(
					prepared.params.args[positions[0] + 1],
					serialized[field].as_str().unwrap()
				);
			}
			for (tool, arguments) in [
				("hia_artifact", artifact_request("same raw Core")),
				("hia_describe", json!({"section":"manifest"})),
			] {
				let mut caller = arguments;
				caller[field] = serialized[field].clone();
				assert!(
					prepare_request(&selected, tool, caller, Path::new("/controller")).is_err()
				);
			}
		}
	}
}

#[test]
fn native_json_packet_arm_owner_pins_change_request_identity_but_keep_mutation_owner() {
	let prepare = |selected: &RuntimeConfig, tool: &str, arguments: Value| {
		prepare_request(selected, tool, arguments, Path::new("/controller")).unwrap()
	};
	for (target, _, _, _) in HOSTED_SCALAR_CASES {
		if hia_contract::C703_CONTRACT_SELECTED {
			for selected in [
				native_json_packet_arm_owner_config(target, false),
				native_arm_owner_config(target, false),
				native_core_arm_owner_config(target, false),
			] {
				assert_c703_operator_scenarios(&selected, &["hia_artifact", "hia_describe"]);
			}
			assert_c703_refuses_arm_result_fields(
				target,
				Some(HostedScalarObjectOwnerProfile::NativeJsonCorePacketLoweringV3),
			);
			continue;
		}
		let selected = native_json_packet_arm_owner_config(target, false);
		let request = prepare(&selected, "hia_artifact", artifact_request("same raw Core"));
		let query = prepare(&selected, "hia_describe", json!({"section":"manifest"}));
		let originals = [
			native_arm_owner_config(target, false),
			native_core_arm_owner_config(target, false),
		];
		let mut alternatives: Vec<RuntimeConfig> = originals.into_iter().collect();
		for field in NATIVE_ARM_OWNER_FIELDS
			.into_iter()
			.skip(1)
			.chain(NATIVE_CORE_ARM_OWNER_FIELDS)
			.chain(NATIVE_JSON_PACKET_ARM_OWNER_FIELDS)
		{
			let mut changed = serde_json::to_value(&selected).unwrap();
			changed["hia_worker"][field] = if field.ends_with("_sha256") {
				json!("7".repeat(64))
			} else {
				json!(format!("/srv/hia-install/next-{field}.json"))
			};
			alternatives.push(serde_json::from_value(changed).unwrap());
		}
		assert_eq!(alternatives.len(), 14);
		for changed in alternatives {
			let mutation = prepare(&changed, "hia_artifact", artifact_request("same raw Core"));
			let readonly = prepare(&changed, "hia_describe", json!({"section":"manifest"}));
			assert_eq!(
				mutation.params.idempotency_key,
				request.params.idempotency_key
			);
			assert_eq!(mutation.worker.arguments, request.worker.arguments);
			assert_ne!(
				readonly.params.idempotency_key,
				query.params.idempotency_key
			);
			for (before, after) in [(&request, &mutation), (&query, &readonly)] {
				assert_ne!(before.worker.profile_sha256, after.worker.profile_sha256);
				assert_ne!(before.worker.request_sha256, after.worker.request_sha256);
				assert_ne!(
					super::super::runtime::jobs::request_digest(&before.params).unwrap(),
					super::super::runtime::jobs::request_digest(&after.params).unwrap()
				);
				assert_eq!(before.params.host, after.params.host);
				assert_eq!(before.params.executable, after.params.executable);
				assert_eq!(before.params.cwd, after.params.cwd);
				assert_eq!(before.params.env, after.params.env);
				assert_eq!(before.params.timeout_seconds, after.params.timeout_seconds);
				assert_eq!(
					before.params.memory_max_bytes,
					after.params.memory_max_bytes
				);
				assert_eq!(
					before.params.cpu_quota_percent,
					after.params.cpu_quota_percent
				);
				assert_eq!(before.params.nice, after.params.nice);
			}
			// Bound terminal fixtures cannot be transferred to a changed profile.
			let report = rejected_report(&request);
			assert!(validate_report(&mutation, &serde_json::to_vec(&report).unwrap(), 0).is_err());
		}
	}
}

#[test]
fn native_json_packet_arm_owner_results_bind_v3_beyond_schema_valid_versions() {
	let canonical = json!({"kind":"canonical",
		"lowering_profile":{"id":"lowering", "sha256":"e".repeat(64)}});
	let versions = [
		HostedScalarObjectOwnerProfile::NativeLoweringV1,
		HostedScalarObjectOwnerProfile::NativeCoreLoweringV2,
		HostedScalarObjectOwnerProfile::NativeJsonCorePacketLoweringV3,
	];
	for (target, _, triple, format) in HOSTED_SCALAR_CASES {
		if hia_contract::C703_CONTRACT_SELECTED {
			for selected in [
				native_arm_owner_config(target, false),
				native_arm_owner_config(target, true),
				native_core_arm_owner_config(target, false),
				native_core_arm_owner_config(target, true),
				native_json_packet_arm_owner_config(target, false),
				native_json_packet_arm_owner_config(target, true),
				hosted_scalar_config(target),
				hosted_scalar_proof_config(target),
			] {
				assert_c703_operator_scenarios(&selected, &["hia_emit", "hia_verify"]);
			}
			assert_c703_refuses_arm_result_fields(
				target,
				Some(HostedScalarObjectOwnerProfile::NativeJsonCorePacketLoweringV3),
			);
			continue;
		}
		for proof in [false, true] {
			for selected in [
				native_arm_owner_config(target, proof),
				native_core_arm_owner_config(target, proof),
				native_json_packet_arm_owner_config(target, proof),
			] {
				let (request, report) = emission_report(&selected, "object", canonical.clone());
				validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
				assert_eq!(report["response"]["result"]["target_triple"], triple);
				assert_eq!(report["response"]["result"]["object_format"], format);
				assert_eq!(
					report["response"]["result"]["codegen_backend"],
					"hia-native-arm64"
				);
				for other in versions {
					if Some(other) == request.profile.hosted_scalar_object_owner_profile {
						continue;
					}
					let mut changed = report.clone();
					changed["response"]["result"]["hosted_scalar_object_owner_profile"] =
						json!(other.as_str());
					hia_contract::validate_output("hia_emit", &changed["response"]).unwrap();
					assert!(
						validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0)
							.is_err()
					);
				}
			}
		}
		for (proof, native) in [(false, false), (true, false), (true, true)] {
			for (request, report) in [
				native_arm_owner_verification_report(target, proof, native),
				native_core_arm_owner_verification_report(target, proof, native),
				native_json_packet_arm_owner_verification_report(target, proof, native),
			] {
				validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
				for other in versions {
					if Some(other) == request.profile.hosted_scalar_object_owner_profile {
						continue;
					}
					let mut changed = report.clone();
					changed["response"]["result"]["hosted_scalar_object_owner_profile"] =
						json!(other.as_str());
					hia_contract::validate_output("hia_verify", &changed["response"]).unwrap();
					assert!(
						validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0)
							.is_err()
					);
				}
			}
		}
		for base in [
			hosted_scalar_config(target),
			hosted_scalar_proof_config(target),
		] {
			let (request, mut report) = emission_report(&base, "object", canonical.clone());
			report["response"]["result"]["hosted_scalar_object_owner_profile"] =
				json!(HostedScalarObjectOwnerProfile::NativeJsonCorePacketLoweringV3.as_str());
			report["response"]["result"]["codegen_backend"] = json!("hia-native-arm64");
			hia_contract::validate_output("hia_emit", &report["response"]).unwrap();
			assert!(validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).is_err());
		}
	}
}

#[test]
fn native_json_packet_arm_owner_selection_retains_core_proof_and_execution_boundaries() {
	let canonical = json!({"kind":"canonical",
		"lowering_profile":{"id":"lowering", "sha256":"e".repeat(64)}});
	for (target, _, _, _) in HOSTED_SCALAR_CASES {
		if hia_contract::C703_CONTRACT_SELECTED {
			for selected in [
				native_json_packet_arm_owner_config(target, false),
				native_json_packet_arm_owner_config(target, true),
			] {
				assert_c703_operator_scenarios(
					&selected,
					&["hia_verify", "hia_evaluate", "hia_adopt", "hia_rollback"],
				);
			}
			assert_c703_refuses_arm_result_fields(
				target,
				Some(HostedScalarObjectOwnerProfile::NativeJsonCorePacketLoweringV3),
			);
			continue;
		}
		for proof in [false, true] {
			let selected = native_json_packet_arm_owner_config(target, proof);
			let (core_request, core) =
				native_json_packet_arm_owner_verification_report(target, proof, false);
			validate_report(&core_request, &serde_json::to_vec(&core).unwrap(), 0).unwrap();
			let core_check = &core["response"]["result"]["checks"][0];
			assert_eq!(core_check["checker"]["method"], "core_admission");
			assert_eq!(core_check["execution_authority_granted"], false);
			assert_eq!(core_check["global_safety_proved"], false);
			// Raw bytes and entry observations are typed retained artifacts, not
			// invented public result fields or consequences of selecting v3.
			for field in [
				"original_raw_intake_observation",
				"raw_intake_observed",
				"packet_sha256",
				"core_admission_identity",
				"original_core_admission_observation",
			] {
				let mut invented = core.clone();
				invented["response"]["result"][field] = json!(true);
				assert!(
					hia_contract::validate_output("hia_verify", &invented["response"]).is_err()
				);
			}
			let (emission, report) = emission_report(&selected, "object", canonical.clone());
			validate_report(&emission, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
			for (field, value) in [
				("linker_used", json!(true)),
				("native_execution_observed", json!(true)),
				("adopted", json!(true)),
				("codegen_backend", json!("hia-direct")),
			] {
				let mut changed = report.clone();
				changed["response"]["result"][field] = value;
				assert!(
					validate_report(&emission, &serde_json::to_vec(&changed).unwrap(), 0).is_err()
				);
			}
			let (shared, shared_report) = emission_report(&selected, "shared", canonical.clone());
			assert!(
				validate_report(&shared, &serde_json::to_vec(&shared_report).unwrap(), 0).is_err()
			);
			let profile = selected.hia_worker.unwrap();
			for tool in ["hia_evaluate", "hia_adopt", "hia_rollback"] {
				assert!(validate_result_bindings(
					tool,
					&json!({}),
					&json!({"status":"completed", "result":{}}),
					&profile,
				)
				.is_err());
				for status in ["rejected", "unknown"] {
					validate_result_bindings(tool, &json!({}), &json!({"status":status}), &profile)
						.unwrap();
				}
			}
		}
		let (unselected, report) =
			native_json_packet_arm_owner_verification_report(target, false, true);
		assert!(validate_report(&unselected, &serde_json::to_vec(&report).unwrap(), 0).is_err());
		let (request, report) =
			native_json_packet_arm_owner_verification_report(target, true, true);
		validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
		for claim in ["core_admission", "encoding_check", "behavior_equivalence"] {
			let mut arguments = request.worker.arguments.clone();
			arguments["claims"] = json!([claim]);
			let mut response = report["response"].clone();
			response["result"]["checks"][0]["claim"] = json!(claim);
			response["result"]["checks"][0]["property"]["id"] = json!(claim);
			assert!(validate_result_bindings(
				"hia_verify",
				&arguments,
				&response,
				&request.profile,
			)
			.is_err());
		}
		let mut unknown = report.clone();
		unknown["response"]["result"]["checks"][0]["status"] = json!("unknown");
		unknown["response"]["result"]["checks"][0]["checker"]["solver"] = Value::Null;
		unknown["response"]["result"]["checks"][0]["checker"]["auxiliary_checker_sha256"] =
			Value::Null;
		let kept = validate_report(&request, &serde_json::to_vec(&unknown).unwrap(), 0).unwrap();
		assert_eq!(kept["result"]["checks"][0]["status"], "unknown");
		unknown["response"]["result"]["checks"][0]["status"] = json!("proved");
		assert!(validate_report(&request, &serde_json::to_vec(&unknown).unwrap(), 0).is_err());
	}
}

#[test]
fn native_arm_and_leaf_selections_remain_disjoint() {
	for (target, _, _, _) in HOSTED_SCALAR_CASES {
		for execution in [false, true] {
			let mut mixed = leaf_selfhost_config(execution);
			mixed
				.hia_worker
				.as_mut()
				.unwrap()
				.hosted_scalar_object_profile = Some(target);
			assert!(mixed.validate().is_err());
			for selected in [
				native_arm_owner_config(target, true),
				native_core_arm_owner_config(target, true),
				native_json_packet_arm_owner_config(target, true),
			] {
				if hia_contract::C703_CONTRACT_SELECTED {
					assert_c703_operator_profile_denied(
						&selected,
						"hia_artifact",
						artifact_request("mixed-profile-control"),
					);
					assert_c703_operator_profile_denied(
						&leaf_selfhost_config(execution),
						"hia_artifact",
						artifact_request("mixed-profile-control"),
					);
				} else {
					selected.validate().unwrap();
				}
				let mut mixed = selected;
				let leaf = leaf_selfhost_config(execution).hia_worker.unwrap();
				let profile = mixed.hia_worker.as_mut().unwrap();
				profile.selfhost_compiler_manifest = leaf.selfhost_compiler_manifest;
				profile.selfhost_compiler_sha256 = leaf.selfhost_compiler_sha256;
				profile.selfhost_delivery_profile = leaf.selfhost_delivery_profile;
				profile.selfhost_execution_profile = leaf.selfhost_execution_profile;
				assert!(mixed.validate().is_err());
			}
		}
	}
}

#[test]
fn switching_leaf_to_arm_changes_the_request_but_retains_the_original_mutation_owner() {
	if hia_contract::C703_CONTRACT_SELECTED {
		let arguments = artifact_request("retained-input");
		let ordinary = assert_c703_operator_profile_denied(
			&leaf_selfhost_config(true),
			"hia_artifact",
			arguments.clone(),
		);
		for (target, _, _, _) in HOSTED_SCALAR_CASES {
			let unchanged = assert_c703_operator_profile_denied(
				&native_json_packet_arm_owner_config(target, true),
				"hia_artifact",
				arguments.clone(),
			);
			assert_eq!(
				ordinary.params.idempotency_key,
				unchanged.params.idempotency_key
			);
			assert_eq!(ordinary.params.stdin, unchanged.params.stdin);
			assert_eq!(
				ordinary.worker.request_sha256,
				unchanged.worker.request_sha256
			);
		}
		return;
	}
	let leaf = prepare_request(
		&leaf_selfhost_config(true),
		"hia_artifact",
		artifact_request("retained-input"),
		Path::new("/controller"),
	)
	.unwrap();
	for (target, _, _, _) in HOSTED_SCALAR_CASES {
		let arm = prepare_request(
			&native_json_packet_arm_owner_config(target, true),
			"hia_artifact",
			artifact_request("retained-input"),
			Path::new("/controller"),
		)
		.unwrap();
		assert_eq!(leaf.params.idempotency_key, arm.params.idempotency_key);
		assert_ne!(leaf.worker.profile_sha256, arm.worker.profile_sha256);
		assert_ne!(leaf.worker.request_sha256, arm.worker.request_sha256);
		assert_eq!(leaf.params.host, arm.params.host);
		assert_eq!(leaf.params.timeout_seconds, arm.params.timeout_seconds);
		assert_eq!(leaf.params.memory_max_bytes, arm.params.memory_max_bytes);
		assert!(!arm
			.params
			.args
			.iter()
			.any(|value| value.starts_with("--selfhost-")));
	}
}

#[test]
fn hia_build_contract_profile_refuses_other_catalog_before_request_admission() {
	let good = config();
	validate_profile(&good).unwrap();
	let mut wrong = good.clone();
	wrong.hia_worker.as_mut().unwrap().catalog_sha256 = if hia_contract::C703_CONTRACT_SELECTED {
		"ef8811bbcdc763c7cd8729a4429c624db92b1c04c045281fbd7955e35f76c55c"
	} else {
		"5fa3f5dd168df0eb4c3017df5326d916da0983ccc70c9ad2f4d862bb9913ca68"
	}
	.into();
	assert!(validate_profile(&wrong)
		.unwrap_err()
		.to_string()
		.contains("catalog differs"));
	assert!(prepare_request(
		&wrong,
		"hia_describe",
		json!({"section":"manifest"}),
		Path::new("/controller")
	)
	.is_err());
	let request = prepare_request(
		&good,
		"hia_artifact",
		artifact_request("bounded"),
		Path::new("/controller"),
	)
	.unwrap();
	assert!(request
		.params
		.args
		.windows(2)
		.any(|pair| pair[0] == "--expected-catalog-sha256"
			&& pair[1] == hia_contract::catalog_sha256()));
	let mut changed = artifact_request("bounded");
	changed["catalog_sha256"] = json!(wrong.hia_worker.unwrap().catalog_sha256);
	assert!(prepare_request(&good, "hia_artifact", changed, Path::new("/controller")).is_err());
}

#[test]
fn hia_build_contract_report_keeps_all_original_installation_and_owner_bindings() {
	let request = prepared();
	let valid = rejected_report(&request);
	validate_report(&request, &serde_json::to_vec(&valid).unwrap(), 0).unwrap();
	for field in [
		"catalog_sha256",
		"request_sha256",
		"profile_sha256",
		"worker_sha256",
		"backend_sha256",
	] {
		let mut changed = valid.clone();
		changed[field] = json!("f".repeat(64));
		assert!(
			validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err(),
			"{field}"
		);
	}
	assert!(validate_report(&request, &serde_json::to_vec(&valid).unwrap(), 1).is_err());
	let mut changed = valid;
	changed["complete"] = json!(false);
	assert!(validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err());
}

#[test]
fn hia_build_contract_does_not_promote_leaf_or_arm_operator_selection() {
	let mut leaf = selfhost_config();
	let p = leaf.hia_worker.as_mut().unwrap();
	p.selfhost_delivery_profile = Some(SELFHOST_SCALAR_LEAF_DELIVERY.into());
	p.selfhost_execution_profile = Some(SELFHOST_SCALAR_LEAF_EXECUTION.into());
	assert_eq!(
		validate_profile(&leaf).is_ok(),
		!hia_contract::C703_CONTRACT_SELECTED
	);
	for target in [
		HostedScalarObjectProfile::MacosArm64ScalarV1,
		HostedScalarObjectProfile::AndroidArm64ScalarV1,
	] {
		let mut arm = config();
		arm.hia_worker
			.as_mut()
			.unwrap()
			.hosted_scalar_object_profile = Some(target);
		assert_eq!(
			validate_profile(&arm).is_ok(),
			!hia_contract::C703_CONTRACT_SELECTED
		);
	}
}

// Typed workspace transport controls only. They do not map HIA images, build
// modules, execute ELF, or substitute for the real installed-worker qualification.
const TYPED_WORKSPACE_FIELDS: [&str; 7] = [
	"typed_scalar_workspace_profile",
	"typed_scalar_workspace_graph_manifest",
	"typed_scalar_workspace_graph_manifest_sha256",
	"typed_scalar_workspace_object_manifest",
	"typed_scalar_workspace_object_manifest_sha256",
	"typed_scalar_workspace_linker_manifest",
	"typed_scalar_workspace_linker_manifest_sha256",
];

fn typed_workspace_config() -> RuntimeConfig {
	let mut selected = config();
	let profile = selected.hia_worker.as_mut().unwrap();
	profile.typed_scalar_workspace_profile = Some(TypedScalarWorkspaceProfile::ThreeOwnerElfV1);
	profile.typed_scalar_workspace_graph_manifest =
		Some("/srv/hia-install/typed-graph.json".into());
	profile.typed_scalar_workspace_graph_manifest_sha256 = Some("3".repeat(64));
	profile.typed_scalar_workspace_object_manifest =
		Some("/srv/hia-install/typed-object.json".into());
	profile.typed_scalar_workspace_object_manifest_sha256 = Some("4".repeat(64));
	profile.typed_scalar_workspace_linker_manifest =
		Some("/srv/hia-install/typed-linker.json".into());
	profile.typed_scalar_workspace_linker_manifest_sha256 = Some("5".repeat(64));
	selected
}

fn assert_typed_workspace_c703_denied(tool: &str, arguments: Value) -> PreparedRequest {
	assert_c703_build_contract_selected();
	let baseline = config();
	baseline.validate().unwrap();
	hia_contract::validate_input(tool, &arguments).unwrap();
	let admitted =
		prepare_request(&baseline, tool, arguments.clone(), Path::new("/controller")).unwrap();
	validate_report(
		&admitted,
		&serde_json::to_vec(&rejected_report(&admitted)).unwrap(),
		0,
	)
	.unwrap();
	let selected = typed_workspace_config();
	let encoded = serde_json::to_value(&selected).unwrap();
	let decoded: RuntimeConfig = serde_json::from_value(encoded.clone()).unwrap();
	assert_eq!(serde_json::to_value(&decoded).unwrap(), encoded);
	assert_eq!(
		decoded.hia_worker.as_ref().unwrap().catalog_sha256,
		hia_contract::catalog_sha256()
	);
	let expected =
		"the c703-native-v1 build contract does not admit Typed workspace operator profiles";
	assert_eq!(
		decoded.validate().unwrap_err().root_cause().to_string(),
		expected
	);
	assert_eq!(
		prepare_request(&decoded, tool, arguments.clone(), Path::new("/controller"))
			.unwrap_err()
			.root_cause()
			.to_string(),
		expected
	);
	let repeated = prepare_request(&baseline, tool, arguments, Path::new("/controller")).unwrap();
	assert_eq!(admitted.params.stdin, repeated.params.stdin);
	assert_eq!(admitted.params.args, repeated.params.args);
	assert_eq!(
		admitted.params.idempotency_key,
		repeated.params.idempotency_key
	);
	assert_eq!(
		admitted.worker.profile_sha256,
		repeated.worker.profile_sha256
	);
	assert_eq!(
		admitted.worker.request_sha256,
		repeated.worker.request_sha256
	);
	admitted
}

fn with_typed_workspace_selection(original: &RuntimeConfig) -> RuntimeConfig {
	let full = serde_json::to_value(typed_workspace_config()).unwrap();
	let mut raw = serde_json::to_value(original).unwrap();
	for field in TYPED_WORKSPACE_FIELDS {
		raw["hia_worker"][field] = full["hia_worker"][field].clone();
	}
	serde_json::from_value(raw).unwrap()
}

fn typed_workspace_emission_report(output_kind: &str) -> (PreparedRequest, Value) {
	let codegen = json!({"kind":"canonical",
		"lowering_profile":{"id":"lowering","sha256":"e".repeat(64)}});
	let (template, original) = emission_report(&config(), "object", codegen);
	let mut arguments = template.worker.arguments.clone();
	arguments["output_kind"] = json!(output_kind);
	arguments["verification_receipts"] = json!([{
		"id":"core-receipt", "sha256":"9".repeat(64), "uri":"hia://artifacts/core-receipt"
	}]);
	let request = prepare_request(
		&typed_workspace_config(),
		"hia_emit",
		arguments,
		Path::new("/controller"),
	)
	.unwrap();
	let mut report = rejected_report(&request);
	report["response"] = original["response"].clone();
	let result = &mut report["response"]["result"];
	result["typed_scalar_workspace_profile"] =
		json!(TypedScalarWorkspaceProfile::ThreeOwnerElfV1.as_str());
	result["target_triple"] = json!("x86_64-unknown-linux-gnu");
	result["object_format"] = json!("elf");
	result["codegen_backend"] = json!("hia-native-typed-modules");
	result["linker_used"] = json!(true);
	(request, report)
}

fn typed_workspace_verification_report() -> (PreparedRequest, Value) {
	let (template, original) = scoped_verification_report();
	let request = prepare_request(
		&typed_workspace_config(),
		"hia_verify",
		template.worker.arguments.clone(),
		Path::new("/controller"),
	)
	.unwrap();
	let mut report = rejected_report(&request);
	report["response"] = original["response"].clone();
	let result = &mut report["response"]["result"];
	result["typed_scalar_workspace_profile"] =
		json!(TypedScalarWorkspaceProfile::ThreeOwnerElfV1.as_str());
	result["target_triple"] = json!("x86_64-unknown-linux-gnu");
	result["object_format"] = json!("elf");
	(request, report)
}

#[test]
fn typed_workspace_configuration_requires_exactly_seven_closed_admin_fields() {
	let full = serde_json::to_value(typed_workspace_config()).unwrap();
	for mask in 0_u16..128 {
		let mut raw = serde_json::to_value(config()).unwrap();
		for (index, field) in TYPED_WORKSPACE_FIELDS.iter().enumerate() {
			if mask & (1 << index) != 0 {
				raw["hia_worker"][*field] = full["hia_worker"][*field].clone();
			}
		}
		let parsed: RuntimeConfig = serde_json::from_value(raw).unwrap();
		assert_eq!(
			parsed.validate().is_ok(),
			mask == 0 || (mask == 127 && !hia_contract::C703_CONTRACT_SELECTED),
			"{mask}"
		);
	}
	let mut unknown = full.clone();
	unknown["hia_worker"]["typed_scalar_workspace_profile"] =
		json!("hepta.hia.agent.typed-scalar-workspace-elf.v999");
	assert!(serde_json::from_value::<RuntimeConfig>(unknown).is_err());
	for field in TYPED_WORKSPACE_FIELDS {
		for wrong in [json!(true), json!(7), json!({}), json!([])] {
			let mut raw = full.clone();
			raw["hia_worker"][field] = wrong;
			assert!(
				serde_json::from_value::<RuntimeConfig>(raw).is_err(),
				"{field}"
			);
		}
	}
	// ARM selectors remain registered in this union. Explicit null is absence,
	// and must not alter the serialized Typed selection.
	for field in [
		"hosted_scalar_object_profile",
		"hosted_scalar_object_owner_profile",
		"hosted_scalar_object_lowering_manifest",
		"hosted_scalar_object_lowering_manifest_sha256",
		"hosted_scalar_object_container_manifest",
		"hosted_scalar_object_container_manifest_sha256",
		"hosted_scalar_object_core_admission_manifest",
		"hosted_scalar_object_core_admission_manifest_sha256",
		"hosted_scalar_object_json_decode_manifest",
		"hosted_scalar_object_json_decode_manifest_sha256",
		"hosted_scalar_object_json_canonical_manifest",
		"hosted_scalar_object_json_canonical_manifest_sha256",
		"hosted_scalar_object_packet_manifest",
		"hosted_scalar_object_packet_manifest_sha256",
		"hosted_scalar_object_proof_profile",
	] {
		let mut raw = full.clone();
		raw["hia_worker"][field] = Value::Null;
		let parsed: RuntimeConfig = serde_json::from_value(raw).unwrap();
		assert_eq!(
			parsed.validate().is_ok(),
			!hia_contract::C703_CONTRACT_SELECTED,
			"{field}"
		);
		assert_eq!(serde_json::to_value(parsed).unwrap(), full, "{field}");
	}
	for legacy in [
		native_config(),
		selfhost_config(),
		shared_selfhost_config(),
		executing_shared_selfhost_config(),
		leaf_selfhost_config(false),
		leaf_selfhost_config(true),
	] {
		let mut raw = serde_json::to_value(legacy).unwrap();
		for field in TYPED_WORKSPACE_FIELDS {
			raw["hia_worker"][field] = full["hia_worker"][field].clone();
		}
		assert!(serde_json::from_value::<RuntimeConfig>(raw)
			.unwrap()
			.validate()
			.is_err());
	}
}

#[test]
fn typed_workspace_manifest_paths_and_digests_keep_the_existing_installation_policy() {
	if hia_contract::C703_CONTRACT_SELECTED {
		assert_typed_workspace_c703_denied("hia_artifact", artifact_request("valid Typed pins"));
		return;
	}
	let full = serde_json::to_value(typed_workspace_config()).unwrap();
	for field in TYPED_WORKSPACE_FIELDS.into_iter().skip(1) {
		for wrong in if field.ends_with("_sha256") {
			vec!["".into(), "a".repeat(63), "A".repeat(64), "g".repeat(64)]
		} else {
			vec![
				"".into(),
				"relative/owner.json".into(),
				"/outside/owner.json".into(),
				"/srv/hia-state/owner.json".into(),
				"/srv/blocked/owner.json".into(),
				"/srv/install/../owner.json".into(),
			]
		} {
			let mut raw = full.clone();
			raw["hosts"]["worker"]["protected_path_prefixes"] = json!(["/srv/blocked"]);
			raw["hia_worker"][field] = json!(wrong);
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
		"typed_scalar_workspace_object_manifest",
		"typed_scalar_workspace_linker_manifest",
	] {
		let mut raw = full.clone();
		raw["hia_worker"][field] =
			full["hia_worker"]["typed_scalar_workspace_graph_manifest"].clone();
		assert!(serde_json::from_value::<RuntimeConfig>(raw)
			.unwrap()
			.validate()
			.is_err());
	}
}

#[test]
fn typed_workspace_absence_preserves_legacy_serialization_and_request_bytes() {
	for original in [
		config(),
		native_config(),
		selfhost_config(),
		shared_selfhost_config(),
		executing_shared_selfhost_config(),
		leaf_selfhost_config(false),
		leaf_selfhost_config(true),
	] {
		let serialized = serde_json::to_value(&original).unwrap();
		assert!(TYPED_WORKSPACE_FIELDS
			.iter()
			.all(|field| serialized["hia_worker"].get(*field).is_none()));
		let mut raw = serialized.clone();
		for field in TYPED_WORKSPACE_FIELDS {
			raw["hia_worker"][field] = Value::Null;
		}
		let explicit_none: RuntimeConfig = serde_json::from_value(raw).unwrap();
		assert_eq!(serde_json::to_value(&explicit_none).unwrap(), serialized);
		if hia_contract::C703_CONTRACT_SELECTED
			&& original
				.hia_worker
				.as_ref()
				.unwrap()
				.selfhost_delivery_profile
				.as_deref() == Some(SELFHOST_SCALAR_LEAF_DELIVERY)
		{
			let a = assert_c703_operator_profile_denied(
				&original,
				"hia_artifact",
				artifact_request("same input"),
			);
			let b = assert_c703_operator_profile_denied(
				&explicit_none,
				"hia_artifact",
				artifact_request("same input"),
			);
			assert_eq!(a.params.stdin, b.params.stdin);
			assert_eq!(a.params.args, b.params.args);
			continue;
		}
		let a = prepare_request(
			&original,
			"hia_artifact",
			artifact_request("same input"),
			Path::new("/controller"),
		)
		.unwrap();
		let b = prepare_request(
			&explicit_none,
			"hia_artifact",
			artifact_request("same input"),
			Path::new("/controller"),
		)
		.unwrap();
		assert_eq!(a.params.args, b.params.args);
		assert_eq!(a.params.stdin, b.params.stdin);
		assert_eq!(a.worker.request_sha256, b.worker.request_sha256);
		assert_eq!(a.worker.profile_sha256, b.worker.profile_sha256);
		assert!(!a
			.params
			.args
			.iter()
			.any(|arg| arg.starts_with("--typed-scalar-workspace-")));
	}
}

#[test]
fn typed_workspace_fixed_argv_and_pins_bind_requests_without_new_owner_authority() {
	if hia_contract::C703_CONTRACT_SELECTED {
		assert_typed_workspace_c703_denied("hia_artifact", artifact_request("workspace"));
		assert_typed_workspace_c703_denied("hia_describe", json!({"section":"manifest"}));
		return;
	}
	let selected = typed_workspace_config();
	selected.validate().unwrap();
	let prepare = |config: &RuntimeConfig, tool: &str, args: Value| {
		prepare_request(config, tool, args, Path::new("/controller")).unwrap()
	};
	let request = prepare(&selected, "hia_artifact", artifact_request("workspace"));
	let query = prepare(&selected, "hia_describe", json!({"section":"manifest"}));
	let profile = serde_json::to_value(selected.hia_worker.as_ref().unwrap()).unwrap();
	for field in TYPED_WORKSPACE_FIELDS {
		let flag = format!("--{}", field.replace('_', "-"));
		let value = profile[field].as_str().unwrap();
		for prepared in [&request, &query] {
			assert_eq!(
				prepared
					.params
					.args
					.windows(2)
					.filter(|row| row[0] == flag && row[1] == value)
					.count(),
				1,
				"{field}"
			);
		}
	}
	let legacy = prepare(&config(), "hia_artifact", artifact_request("workspace"));
	assert_eq!(
		request.params.idempotency_key,
		legacy.params.idempotency_key
	);
	assert_ne!(request.worker.profile_sha256, legacy.worker.profile_sha256);
	assert_ne!(request.worker.request_sha256, legacy.worker.request_sha256);
	for field in TYPED_WORKSPACE_FIELDS.into_iter().skip(1) {
		let mut raw = serde_json::to_value(&selected).unwrap();
		raw["hia_worker"][field] = if field.ends_with("_sha256") {
			json!("6".repeat(64))
		} else {
			json!(format!("/srv/hia-install/next-{field}.json"))
		};
		let changed: RuntimeConfig = serde_json::from_value(raw).unwrap();
		let mutation = prepare(&changed, "hia_artifact", artifact_request("workspace"));
		let readonly = prepare(&changed, "hia_describe", json!({"section":"manifest"}));
		assert_eq!(
			mutation.params.idempotency_key,
			request.params.idempotency_key
		);
		assert_ne!(
			readonly.params.idempotency_key,
			query.params.idempotency_key
		);
		for (before, after) in [(&request, &mutation), (&query, &readonly)] {
			assert_ne!(before.worker.profile_sha256, after.worker.profile_sha256);
			assert_ne!(before.worker.request_sha256, after.worker.request_sha256);
			assert_ne!(
				super::super::runtime::jobs::request_digest(&before.params).unwrap(),
				super::super::runtime::jobs::request_digest(&after.params).unwrap()
			);
			assert_eq!(before.params.host, after.params.host);
			assert_eq!(before.params.executable, after.params.executable);
			assert_eq!(before.params.cwd, after.params.cwd);
			assert_eq!(before.params.env, after.params.env);
			assert_eq!(before.params.timeout_seconds, after.params.timeout_seconds);
			assert_eq!(
				before.params.memory_max_bytes,
				after.params.memory_max_bytes
			);
			assert_eq!(
				before.params.cpu_quota_percent,
				after.params.cpu_quota_percent
			);
			assert_eq!(before.params.nice, after.params.nice);
		}
		assert!(validate_report(
			&mutation,
			&serde_json::to_vec(&rejected_report(&request)).unwrap(),
			0
		)
		.is_err());
	}
}

#[test]
fn typed_workspace_emission_binds_the_selected_unexecuted_elf_scope() {
	if hia_contract::C703_CONTRACT_SELECTED {
		assert_typed_workspace_c703_denied("hia_emit", c703_scenario_arguments("hia_emit"));
		return;
	}
	let (request, report) = typed_workspace_emission_report("executable");
	hia_contract::validate_output("hia_emit", &report["response"]).unwrap();
	validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
	for (field, value) in [
		("typed_scalar_workspace_profile", Value::Null),
		("target_triple", json!("aarch64-linux-android")),
		("object_format", json!("ELF64")),
		("codegen_backend", json!("hia-direct")),
		("linker_used", json!(false)),
		("native_execution_observed", json!(true)),
		("adopted", json!(true)),
		("llvm_codegen_used", json!(true)),
		("external_assembler_used", json!(true)),
		(
			"hosted_scalar_object_owner_profile",
			json!("hepta.hia.program.arm64-scalar-hia-lowering-object.v3"),
		),
	] {
		let mut changed = report.clone();
		changed["response"]["result"][field] = value;
		assert!(
			validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err(),
			"{field}"
		);
	}
	for kind in ["object", "shared"] {
		let mut arguments = request.worker.arguments.clone();
		arguments["output_kind"] = json!(kind);
		hia_contract::validate_input("hia_emit", &arguments).unwrap();
		assert_eq!(
			prepare_request(&typed_workspace_config(), "hia_emit", arguments.clone(), Path::new("/controller"))
				.unwrap_err().root_cause().to_string(),
			"HIA Typed workspace request requires canonical executable emission with verification receipts"
		);
		assert!(
			validate_result_bindings(
				"hia_emit",
				&arguments,
				&report["response"],
				&request.profile
			)
			.is_err(),
			"{kind}"
		);
	}
	let mut args = request.worker.arguments.clone();
	args["verification_receipts"] = json!([]);
	assert!(
		validate_result_bindings("hia_emit", &args, &report["response"], &request.profile).is_err()
	);
	let mut args = request.worker.arguments.clone();
	args["codegen"]["kind"] = json!("machine_plan");
	assert!(
		validate_result_bindings("hia_emit", &args, &report["response"], &request.profile).is_err()
	);
}

#[test]
fn typed_workspace_schema_valid_reports_cannot_switch_operator_selection() {
	if hia_contract::C703_CONTRACT_SELECTED {
		assert_typed_workspace_c703_denied("hia_emit", c703_scenario_arguments("hia_emit"));
		assert_typed_workspace_c703_denied("hia_verify", c703_scenario_arguments("hia_verify"));
		return;
	}
	let (selected, typed) = typed_workspace_emission_report("executable");
	let canonical = json!({"kind":"canonical",
		"lowering_profile":{"id":"lowering","sha256":"e".repeat(64)}});
	let (default, direct) = emission_report(&config(), "object", canonical);
	for response in [&typed["response"], &direct["response"]] {
		hia_contract::validate_output("hia_emit", response).unwrap();
	}
	let mut changed = rejected_report(&selected);
	changed["response"] = direct["response"].clone();
	assert!(validate_report(&selected, &serde_json::to_vec(&changed).unwrap(), 0).is_err());
	let mut changed = rejected_report(&default);
	changed["response"] = typed["response"].clone();
	assert!(validate_report(&default, &serde_json::to_vec(&changed).unwrap(), 0).is_err());
	for (field, value) in [
		(
			"hosted_scalar_object_profile",
			json!("hepta.hia.program.macos-arm64-scalar-object.v1"),
		),
		(
			"hosted_scalar_object_owner_profile",
			json!("hepta.hia.program.arm64-scalar-hia-lowering-object.v3"),
		),
		(
			"hosted_scalar_object_proof_profile",
			json!("hepta.hia.arm64-scalar-supplied-object-semantics.v1"),
		),
		("target_triple", json!("x86_64-unknown-linux-gnu")),
		("object_format", json!("elf")),
	] {
		let mut changed = direct.clone();
		changed["response"]["result"][field] = value.clone();
		assert!(
			validate_report(&default, &serde_json::to_vec(&changed).unwrap(), 0).is_err(),
			"{field}"
		);
		let (core, mut changed) = scoped_verification_report();
		validate_report(&core, &serde_json::to_vec(&changed).unwrap(), 0).unwrap();
		changed["response"]["result"][field] = value;
		assert!(
			validate_report(&core, &serde_json::to_vec(&changed).unwrap(), 0).is_err(),
			"{field}"
		);
	}
	let mut executable_arguments = default.worker.arguments.clone();
	executable_arguments["output_kind"] = json!("executable");
	assert!(validate_result_bindings(
		"hia_emit",
		&executable_arguments,
		&direct["response"],
		&default.profile
	)
	.is_err());
	let mut without_marker = direct.clone();
	without_marker["response"]["result"]["codegen_backend"] = json!("hia-native-typed-modules");
	assert!(validate_report(&default, &serde_json::to_vec(&without_marker).unwrap(), 0).is_err());
}

#[test]
fn typed_workspace_verification_keeps_exact_core_only_claims_and_installation() {
	if hia_contract::C703_CONTRACT_SELECTED {
		assert_typed_workspace_c703_denied("hia_verify", c703_scenario_arguments("hia_verify"));
		assert_typed_workspace_c703_denied("hia_verify", c703_supplied_object_arguments(true));
		return;
	}
	let (request, report) = typed_workspace_verification_report();
	hia_contract::validate_output("hia_verify", &report["response"]).unwrap();
	validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
	for claim in [
		"encoding_check",
		"behavior_equivalence",
		"lowering_refinement",
	] {
		let mut args = request.worker.arguments.clone();
		args["claims"] = json!([claim]);
		assert!(
			validate_result_bindings("hia_verify", &args, &report["response"], &request.profile)
				.is_err(),
			"{claim}"
		);
	}
	let mut args = request.worker.arguments.clone();
	args["base_program"] = request.worker.arguments["candidate"].clone();
	assert!(
		validate_result_bindings("hia_verify", &args, &report["response"], &request.profile)
			.is_err()
	);
	let mut args = request.worker.arguments.clone();
	args["subject"] = json!({"kind":"native_artifact"});
	assert!(
		validate_result_bindings("hia_verify", &args, &report["response"], &request.profile)
			.is_err()
	);
	for field in ["worker_sha256", "backend_sha256", "catalog_sha256"] {
		let mut changed = report.clone();
		changed["response"]["result"]["checks"][0]["checker"]["installation"][field] =
			json!("f".repeat(64));
		assert!(validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err());
	}
	let mut changed = report.clone();
	changed["response"]["result"]["checks"][0]["checker"]["method"] =
		json!("independent_selfhost_scalar_shared_validation");
	assert!(validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err());
	let (unselected, mut old) = scoped_verification_report();
	old["response"] = report["response"].clone();
	assert!(validate_report(&unselected, &serde_json::to_vec(&old).unwrap(), 0).is_err());
}

#[test]
fn typed_workspace_marker_never_grants_execution_activation_or_other_tool_scope() {
	let profile = typed_workspace_config().hia_worker.unwrap();
	for tool in ["hia_evaluate", "hia_adopt", "hia_rollback"] {
		let (ordinary, report) = if tool == "hia_rollback" {
			version_transition_report(tool, "7", "11", "3", "12")
		} else {
			execution_scope_report(&config(), tool)
		};
		hia_contract::validate_input(tool, &ordinary.worker.arguments).unwrap();
		hia_contract::validate_output(tool, &report["response"]).unwrap();
		validate_report(&ordinary, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
		if hia_contract::C703_CONTRACT_SELECTED {
			assert_typed_workspace_c703_denied(tool, ordinary.worker.arguments);
		} else {
			assert_eq!(
				prepare_request(
					&typed_workspace_config(),
					tool,
					ordinary.worker.arguments.clone(),
					Path::new("/controller")
				)
				.unwrap_err()
				.root_cause()
				.to_string(),
				"HIA Typed workspace request does not admit execution or activation"
			);
			assert_eq!(
				validate_result_bindings(
					tool,
					&ordinary.worker.arguments,
					&report["response"],
					&profile
				)
				.unwrap_err()
				.root_cause()
				.to_string(),
				"HIA Typed workspace delivery does not admit completed execution or activation"
			);
			validate_result_bindings(
				tool,
				&ordinary.worker.arguments,
				&rejected_report(&ordinary)["response"],
				&profile,
			)
			.unwrap();
		}
	}
	// The existing finite shared execution profile remains admitted under both
	// build contracts. Its completed result cannot grant Typed execution.
	for tool in ["hia_evaluate", "hia_adopt"] {
		let (scalar, report) = execution_scope_report(&executing_shared_selfhost_config(), tool);
		validate_report(&scalar, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
		if !hia_contract::C703_CONTRACT_SELECTED {
			assert_eq!(
				validate_result_bindings(
					tool,
					&scalar.worker.arguments,
					&report["response"],
					&profile
				)
				.unwrap_err()
				.root_cause()
				.to_string(),
				"HIA Typed workspace delivery does not admit completed execution or activation"
			);
		}
	}
	for tool in [
		"hia_describe",
		"hia_read",
		"hia_resource_read",
		"hia_artifact",
		"hia_context",
		"hia_inspect",
		"hia_candidate",
	] {
		assert_eq!(
			validate_result_bindings(
				tool,
				&json!({}),
				&json!({
				"status":"completed", "result":{
					"typed_scalar_workspace_profile":TypedScalarWorkspaceProfile::ThreeOwnerElfV1.as_str()
				}}),
				&config().hia_worker.unwrap()
			)
			.unwrap_err()
			.root_cause()
			.to_string(),
			"HIA result introduced a Typed workspace marker outside emission or verification",
			"{tool}"
		);
	}
}

#[test]
fn typed_workspace_admin_fields_remain_unavailable_to_tool_callers() {
	let raw = serde_json::to_value(typed_workspace_config()).unwrap();
	let arguments = artifact_request("workspace");
	let baseline = prepare_request(
		&config(),
		"hia_artifact",
		arguments.clone(),
		Path::new("/controller"),
	)
	.unwrap();
	validate_report(
		&baseline,
		&serde_json::to_vec(&rejected_report(&baseline)).unwrap(),
		0,
	)
	.unwrap();
	for field in TYPED_WORKSPACE_FIELDS {
		let mut injected = arguments.clone();
		injected[field] = raw["hia_worker"][field].clone();
		assert!(
			hia_contract::validate_input("hia_artifact", &injected).is_err(),
			"{field}"
		);
		assert!(
			prepare_request(
				&config(),
				"hia_artifact",
				injected,
				Path::new("/controller")
			)
			.is_err(),
			"{field}"
		);
	}
	assert_eq!(hia_contract::TOOLS.len(), 11);
}

#[test]
fn typed_workspace_candidate_success_requires_the_selected_workspace_import() {
	if hia_contract::C703_CONTRACT_SELECTED {
		let artifact = json!({"id":"workspace", "sha256":"c".repeat(64),
			"uri":"hia://artifacts/workspace"});
		let arguments = json!({"catalog_sha256":hia_contract::catalog_sha256(),
			"context":{"id":"compile-only","sha256":"d".repeat(64)}, "request_key":"typed-workspace",
			"change":{"kind":"import","format":"core-json","source":artifact}});
		assert_typed_workspace_c703_denied("hia_candidate", arguments.clone());
		let mut workspace = arguments;
		workspace["change"]["format"] = json!("core-workspace-json.v1");
		assert!(hia_contract::validate_input("hia_candidate", &workspace).is_err());
		return;
	}
	let artifact = json!({"id":"workspace", "sha256":"c".repeat(64),
		"uri":"hia://artifacts/workspace"});
	let candidate_report = |config: &RuntimeConfig, change: Value| {
		let request = prepare_request(
			config,
			"hia_candidate",
			json!({
				"catalog_sha256":hia_contract::catalog_sha256(),
				"context":{"id":"compile-only", "sha256":"d".repeat(64)},
				"request_key":"typed-workspace", "change":change
			}),
			Path::new("/controller"),
		)
		.unwrap();
		let mut report = rejected_report(&request);
		report["response"] = json!({
			"contract_version":hia_contract::CONTRACT_VERSION,
			"request_id":"workspace-candidate", "status":"completed",
			"result":{
				"candidate":artifact, "base_program":null, "diagnostics":artifact,
				"core_admitted":true, "behavior_equivalence_proved":false, "adopted":false
			}
		});
		(request, report)
	};
	let workspace = json!({"kind":"import","format":"core-workspace-json.v1","source":artifact});
	let (selected, admitted) = candidate_report(&typed_workspace_config(), workspace.clone());
	hia_contract::validate_output("hia_candidate", &admitted["response"]).unwrap();
	validate_report(&selected, &serde_json::to_vec(&admitted).unwrap(), 0).unwrap();
	let (unselected, transferred) = candidate_report(&config(), workspace);
	assert!(validate_report(&unselected, &serde_json::to_vec(&transferred).unwrap(), 0).is_err());
	for format in ["core-json", "hia-asm.v1"] {
		let change = json!({"kind":"import","format":format,"source":artifact});
		let (legacy, original) = candidate_report(&config(), change.clone());
		validate_report(&legacy, &serde_json::to_vec(&original).unwrap(), 0).unwrap();
		assert_eq!(
			prepare_request(
				&typed_workspace_config(),
				"hia_candidate",
				legacy.worker.arguments.clone(),
				Path::new("/controller")
			)
			.unwrap_err()
			.root_cause()
			.to_string(),
			"HIA Typed workspace request requires a canonical workspace import"
		);
		assert!(validate_result_bindings(
			"hia_candidate",
			&legacy.worker.arguments,
			&original["response"],
			&selected.profile
		)
		.is_err());
	}
	let mut patch_arguments = selected.worker.arguments.clone();
	patch_arguments["change"] = json!({"kind":"patch", "base_program":artifact,
		"patch_schema":"hepta.hia.patch.v1", "patch":artifact});
	hia_contract::validate_input("hia_candidate", &patch_arguments).unwrap();
	prepare_request(
		&config(),
		"hia_candidate",
		patch_arguments.clone(),
		Path::new("/controller"),
	)
	.unwrap();
	assert_eq!(
		prepare_request(
			&typed_workspace_config(),
			"hia_candidate",
			patch_arguments.clone(),
			Path::new("/controller")
		)
		.unwrap_err()
		.root_cause()
		.to_string(),
		"HIA Typed workspace request requires a canonical workspace import"
	);
	assert!(validate_result_bindings(
		"hia_candidate",
		&patch_arguments,
		&admitted["response"],
		&selected.profile
	)
	.is_err());
}

#[test]
fn typed_workspace_selection_excludes_each_admitted_arm_owner_and_worker_release() {
	for target in [
		HostedScalarObjectProfile::MacosArm64ScalarV1,
		HostedScalarObjectProfile::AndroidArm64ScalarV1,
	] {
		for ordinary in [
			hosted_scalar_config(target),
			hosted_scalar_proof_config(target),
			native_arm_owner_config(target, false),
			native_arm_owner_config(target, true),
			native_core_arm_owner_config(target, false),
			native_core_arm_owner_config(target, true),
			native_json_packet_arm_owner_config(target, false),
			native_json_packet_arm_owner_config(target, true),
		] {
			if hia_contract::C703_CONTRACT_SELECTED {
				assert_c703_operator_profile_denied(
					&ordinary,
					"hia_artifact",
					artifact_request("arm selection"),
				);
				let mixed = with_typed_workspace_selection(&ordinary);
				assert_c703_operator_profile_denied(
					&mixed,
					"hia_artifact",
					artifact_request("mixed arm selection"),
				);
			} else {
				ordinary.validate().unwrap();
				let admitted = prepare_request(
					&ordinary,
					"hia_artifact",
					artifact_request("arm selection"),
					Path::new("/controller"),
				)
				.unwrap();
				validate_report(
					&admitted,
					&serde_json::to_vec(&rejected_report(&admitted)).unwrap(),
					0,
				)
				.unwrap();
				let mixed = with_typed_workspace_selection(&ordinary);
				let expected = "HIA Typed workspace delivery excludes other helpers, producers, execution profiles and Worker releases";
				assert_eq!(
					mixed.validate().unwrap_err().root_cause().to_string(),
					expected
				);
				assert_eq!(
					prepare_request(
						&mixed,
						"hia_artifact",
						artifact_request("arm selection"),
						Path::new("/controller")
					)
					.unwrap_err()
					.root_cause()
					.to_string(),
					expected
				);
			}
		}
	}
	// Static profile validation only: no manifest is opened and no image or
	// process is launched by this fixture.
	let mut raw = serde_json::to_value(config()).unwrap();
	raw["hosts"]["worker"]["execution_mode"] = json!("operator");
	raw["hosts"]["worker"]["allow_job_network"] = json!(true);
	raw["hosts"]["worker"]["allowed_cwd_prefixes"] = json!([]);
	raw["hia_worker"]["worker_release_manifest"] = json!("/srv/hia-install/release.json");
	raw["hia_worker"]["worker_release_sha256"] = json!("6".repeat(64));
	raw["hia_worker"]["worker_release_ledger_config"] = json!("/srv/hia-install/ledger.json");
	raw["hia_worker"]["worker_release_ledger_sha256"] = json!("7".repeat(64));
	let release: RuntimeConfig = serde_json::from_value(raw).unwrap();
	release.validate().unwrap();
	let mixed = with_typed_workspace_selection(&release);
	assert_eq!(
		mixed.validate().unwrap_err().root_cause().to_string(),
		"native Worker release selection does not admit Typed workspace component overrides"
	);
	if hia_contract::C703_CONTRACT_SELECTED {
		assert_typed_workspace_c703_denied("hia_artifact", artifact_request("typed selection"));
	}
}

#[test]
fn typed_workspace_preflight_reports_specific_errors_without_creating_an_operation() {
	let selected = typed_workspace_config();
	let artifact = json!({"id":"workspace", "sha256":"c".repeat(64),
		"uri":"hia://artifacts/workspace"});
	let candidate = json!({"catalog_sha256":hia_contract::catalog_sha256(),
		"context":{"id":"compile-only","sha256":"d".repeat(64)}, "request_key":"typed-scope-code",
		"change":{"kind":"import","format":"core-json","source":artifact}});
	let cases = [
		("hia_candidate", candidate),
		("hia_verify", c703_supplied_object_arguments(true)),
		("hia_emit", c703_scenario_arguments("hia_emit")),
		("hia_evaluate", c703_scenario_arguments("hia_evaluate")),
		("hia_adopt", c703_scenario_arguments("hia_adopt")),
		("hia_rollback", c703_scenario_arguments("hia_rollback")),
	];
	for (tool, arguments) in cases {
		hia_contract::validate_input(tool, &arguments).unwrap();
		prepare_request(&config(), tool, arguments.clone(), Path::new("/controller")).unwrap();
		let error = prepare_request(&selected, tool, arguments.clone(), Path::new("/controller"))
			.unwrap_err();
		let expected = if hia_contract::C703_CONTRACT_SELECTED {
			// This build rejects the administrator profile before request scope.
			"HIA_ADMISSION_REFUSED"
		} else {
			"E_HIA_TYPED_WORKSPACE_PROFILE"
		};
		let response = admission_failure(tool, &arguments, &selected, &error).unwrap();
		assert_eq!(response["status"], "rejected", "{tool}");
		assert_eq!(response["error"]["code"], expected, "{tool}");
		assert_eq!(response["error"]["phase"], "runtime_admission", "{tool}");
		assert_eq!(response["error"]["retry_action"], "correct_input", "{tool}");
		assert!(response.get("operation").is_none(), "{tool}");
		assert!(response.get("result").is_none(), "{tool}");

		// Equal text cannot forge the typed classification.
		let generic = anyhow::Error::msg(error.to_string());
		let response = admission_failure(tool, &arguments, &selected, &generic).unwrap();
		assert_eq!(response["error"]["code"], "HIA_ADMISSION_REFUSED", "{tool}");
		// Additional diagnostic context preserves the underlying error type.
		let contextual = error.context("HIA request admission failed");
		let response = admission_failure(tool, &arguments, &selected, &contextual).unwrap();
		assert_eq!(response["error"]["code"], expected, "{tool}");

		let mut stale = arguments;
		stale["catalog_sha256"] = json!("f".repeat(64));
		let stale_error =
			prepare_request(&selected, tool, stale.clone(), Path::new("/controller")).unwrap_err();
		let response = admission_failure(tool, &stale, &selected, &stale_error).unwrap();
		assert_eq!(response["error"]["code"], "HIA_CATALOG_CHANGED", "{tool}");
		assert_eq!(
			response["error"]["retry_action"], "refresh_context",
			"{tool}"
		);
	}
}

#[test]
fn typed_workspace_preflight_checks_scope_before_constructing_worker_requests() {
	if hia_contract::C703_CONTRACT_SELECTED {
		assert_typed_workspace_c703_denied("hia_verify", c703_scenario_arguments("hia_verify"));
		assert_typed_workspace_c703_denied("hia_emit", c703_scenario_arguments("hia_emit"));
		return;
	}
	let selected = typed_workspace_config();
	let (core, core_report) = typed_workspace_verification_report();
	validate_report(&core, &serde_json::to_vec(&core_report).unwrap(), 0).unwrap();
	let mut verify_cases = Vec::new();
	let native = c703_supplied_object_arguments(true);
	// Each claim must satisfy the ordinary schema before the narrower
	// Typed scope can be tested. Keep the original incomplete cases as refusals.
	for (claim, subject, base_program) in [
		("encoding_check", native["subject"].clone(), Value::Null),
		(
			"behavior_equivalence",
			core.worker.arguments["subject"].clone(),
			core.worker.arguments["candidate"].clone(),
		),
		(
			"lowering_refinement",
			json!({"kind":"canonical_lowering",
				"backend_profile":{"id":"backend", "sha256":"2".repeat(64)},
				"lowering_profile":{"id":"lowering", "sha256":"3".repeat(64)}}),
			Value::Null,
		),
	] {
		let mut args = core.worker.arguments.clone();
		args["claims"] = json!([claim]);
		assert!(
			hia_contract::validate_input("hia_verify", &args).is_err(),
			"the incomplete {claim} request must remain schema-invalid"
		);
		args["subject"] = subject;
		args["base_program"] = base_program;
		verify_cases.push(args);
	}
	let mut base = core.worker.arguments.clone();
	base["base_program"] = core.worker.arguments["candidate"].clone();
	verify_cases.push(base);
	verify_cases.push(native);
	for arguments in verify_cases {
		hia_contract::validate_input("hia_verify", &arguments).unwrap();
		prepare_request(
			&config(),
			"hia_verify",
			arguments.clone(),
			Path::new("/controller"),
		)
		.unwrap();
		assert_eq!(
			prepare_request(
				&selected,
				"hia_verify",
				arguments.clone(),
				Path::new("/controller")
			)
			.unwrap_err()
			.root_cause()
			.to_string(),
			"HIA Typed workspace request admits only Core admission without base or machine claims"
		);
		assert!(validate_result_bindings(
			"hia_verify",
			&arguments,
			&core_report["response"],
			&core.profile
		)
		.is_err());
	}
	let (emit, emit_report) = typed_workspace_emission_report("executable");
	validate_report(&emit, &serde_json::to_vec(&emit_report).unwrap(), 0).unwrap();
	let mut no_receipt = emit.worker.arguments.clone();
	no_receipt["verification_receipts"] = json!([]);
	let artifact = emit.worker.arguments["candidate"].clone();
	let mut agent_plan = emit.worker.arguments.clone();
	agent_plan["codegen"] = json!({"kind":"agent_plan",
		"plan_profile":{"id":"plan", "sha256":"e".repeat(64)},
		"plan":artifact, "verification_receipt":artifact});
	let mut leaf_plan = agent_plan.clone();
	leaf_plan["codegen"]["kind"] = json!("explicit_scalar_leaf");
	leaf_plan["codegen"]
		.as_object_mut()
		.unwrap()
		.remove("verification_receipt");
	for arguments in [no_receipt, agent_plan, leaf_plan] {
		hia_contract::validate_input("hia_emit", &arguments).unwrap();
		prepare_request(
			&config(),
			"hia_emit",
			arguments.clone(),
			Path::new("/controller"),
		)
		.unwrap();
		assert_eq!(
			prepare_request(&selected, "hia_emit", arguments.clone(), Path::new("/controller"))
				.unwrap_err().root_cause().to_string(),
			"HIA Typed workspace request requires canonical executable emission with verification receipts"
		);
		assert!(validate_result_bindings(
			"hia_emit",
			&arguments,
			&emit_report["response"],
			&emit.profile
		)
		.is_err());
	}
}

#[test]
fn typed_and_arm_producers_require_separate_administrator_profiles() {
	let typed = serde_json::to_value(typed_workspace_config()).unwrap();
	for (target, _, _, _) in HOSTED_SCALAR_CASES {
		let mut selections = vec![
			hosted_scalar_config(target),
			hosted_scalar_proof_config(target),
		];
		for proof in [false, true] {
			selections.push(native_arm_owner_config(target, proof));
			selections.push(native_core_arm_owner_config(target, proof));
			selections.push(native_json_packet_arm_owner_config(target, proof));
		}
		for selected in selections {
			if hia_contract::C703_CONTRACT_SELECTED {
				assert_c703_operator_profile_denied(
					&selected,
					"hia_artifact",
					artifact_request("separate-producer"),
				);
			} else {
				selected.validate().unwrap();
			}
			let mut mixed = serde_json::to_value(selected).unwrap();
			for field in TYPED_WORKSPACE_FIELDS {
				mixed["hia_worker"][field] = typed["hia_worker"][field].clone();
			}
			let mixed: RuntimeConfig = serde_json::from_value(mixed).unwrap();
			assert!(mixed.validate().is_err());
			assert!(prepare_request(
				&mixed,
				"hia_artifact",
				artifact_request("mixed-producer"),
				Path::new("/controller"),
			)
			.is_err());
		}
	}
}

#[test]
fn arm_resource_and_compiler_sources_require_separate_administrator_profiles() {
	for workspace in [resource_workspace_config(), compiler_source_config()] {
		assert_eq!(
			workspace.validate().is_ok(),
			!hia_contract::C703_CONTRACT_SELECTED
		);
		let workspace = serde_json::to_value(workspace).unwrap();
		for (target, _, _, _) in HOSTED_SCALAR_CASES {
			let mut selections = vec![
				hosted_scalar_config(target),
				hosted_scalar_proof_config(target),
			];
			for proof in [false, true] {
				selections.push(native_arm_owner_config(target, proof));
				selections.push(native_core_arm_owner_config(target, proof));
				selections.push(native_json_packet_arm_owner_config(target, proof));
			}
			for selected in selections {
				if hia_contract::C703_CONTRACT_SELECTED {
					assert_c703_operator_profile_denied(
						&selected,
						"hia_artifact",
						artifact_request("mixed-arm-workspace"),
					);
				} else {
					selected.validate().unwrap();
				}
				let mut mixed = serde_json::to_value(selected).unwrap();
				for (field, value) in workspace["hia_worker"].as_object().unwrap() {
					if field.starts_with("resource_workspace_")
						|| field.starts_with("compiler_owned_source_")
					{
						mixed["hia_worker"][field] = value.clone();
					}
				}
				let mixed: RuntimeConfig = serde_json::from_value(mixed).unwrap();
				assert!(mixed.validate().is_err());
				assert!(prepare_request(
					&mixed,
					"hia_artifact",
					artifact_request("mixed-arm-workspace"),
					Path::new("/controller"),
				)
				.is_err());
			}
		}
	}
}

#[test]
fn workspace_results_keep_their_targets_with_arm_profiles_registered() {
	if hia_contract::C703_CONTRACT_SELECTED {
		assert_compile_only_c703_profile_denied(
			&resource_workspace_config(),
			"the c703-native-v1 build contract does not admit resource workspace operator profiles",
		);
	}
	if hia_contract::C703_CONTRACT_SELECTED {
		assert_compile_only_c703_profile_denied(
			&compiler_source_config(),
			"the c703-native-v1 build contract does not admit compiler source operator profiles",
		);
		return;
	}
	for (request, report) in [
		resource_workspace_emission_report("executable"),
		compiler_source_emission_report("executable"),
		resource_workspace_verification_report(),
		compiler_source_verification_report(),
	] {
		validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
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
			("target_triple", json!("aarch64-linux-android")),
			("object_format", json!("ELF64")),
		] {
			let mut response = report["response"].clone();
			response["result"][field] = value;
			assert!(
				validate_result_bindings(
					&request.worker.tool,
					&request.worker.arguments,
					&response,
					&request.profile,
				)
				.is_err(),
				"{field}"
			);
		}
	}
}

#[test]
fn new_compile_only_fields_do_not_mix_with_worker_release_or_typed_selection() {
	// Validate the admitted original selections before adding one new field.
	// These are pure configuration/request checks, with no manifest reads.
	let (release, _, _) = crate::mcp::hia_worker_release::tests::fixture();
	validate_profile(&release).unwrap();
	let typed = typed_workspace_config();
	if !hia_contract::C703_CONTRACT_SELECTED {
		typed.validate().unwrap();
	}
	let request = artifact_request("mixed component selection");
	for (fields, full) in [
		(
			RESOURCE_WORKSPACE_FIELDS.as_slice(),
			serde_json::to_value(resource_workspace_config()).unwrap(),
		),
		(
			COMPILER_SOURCE_FIELDS.as_slice(),
			serde_json::to_value(compiler_source_config()).unwrap(),
		),
	] {
		for field in fields {
			let mut raw = serde_json::to_value(&release).unwrap();
			raw["hia_worker"][*field] = full["hia_worker"][*field].clone();
			let mixed: RuntimeConfig = serde_json::from_value(raw).unwrap();
			let expected = "native Worker release selection does not admit resource or compiler source component overrides";
			assert_eq!(
				validate_profile(&mixed)
					.unwrap_err()
					.root_cause()
					.to_string(),
				expected,
				"{field}"
			);
			assert_eq!(
				prepare_request(
					&mixed,
					"hia_artifact",
					request.clone(),
					Path::new("/controller"),
				)
				.unwrap_err()
				.root_cause()
				.to_string(),
				expected,
				"{field}"
			);
			if !hia_contract::C703_CONTRACT_SELECTED {
				let mut raw = serde_json::to_value(&typed).unwrap();
				raw["hia_worker"][*field] = full["hia_worker"][*field].clone();
				let mixed: RuntimeConfig = serde_json::from_value(raw).unwrap();
				let expected = "HIA Typed workspace delivery excludes other helpers, producers, execution profiles and Worker releases";
				assert_eq!(
					validate_profile(&mixed)
						.unwrap_err()
						.root_cause()
						.to_string(),
					expected,
					"{field}"
				);
				assert_eq!(
					prepare_request(
						&mixed,
						"hia_artifact",
						request.clone(),
						Path::new("/controller"),
					)
					.unwrap_err()
					.root_cause()
					.to_string(),
					expected,
					"{field}"
				);
			}
		}
	}
}

const COMPLETE_PIPELINE_SOURCE_FIELDS: [&str; 6] = [
	"complete_pipeline_source_profile",
	"complete_pipeline_source_root",
	"complete_pipeline_source_manifest",
	"complete_pipeline_source_manifest_sha256",
	"complete_pipeline_source_cold_report",
	"complete_pipeline_source_cold_report_sha256",
];

fn complete_pipeline_source_config() -> RuntimeConfig {
	let mut selected = config();
	let profile = selected.hia_worker.as_mut().unwrap();
	profile.complete_pipeline_source_profile = Some(CompletePipelineSourceProfile::ObjectV1);
	profile.complete_pipeline_source_root = Some(profile.working_directory.clone());
	profile.complete_pipeline_source_manifest = Some("/srv/hia-install/pipeline/build.json".into());
	profile.complete_pipeline_source_manifest_sha256 = Some("3".repeat(64));
	profile.complete_pipeline_source_cold_report =
		Some("/srv/hia-install/pipeline/cold.json".into());
	profile.complete_pipeline_source_cold_report_sha256 = Some("4".repeat(64));
	selected
}

fn complete_pipeline_source_emission_report() -> (PreparedRequest, Value) {
	let selected = complete_pipeline_source_config();
	let codegen = json!({"kind":"canonical",
		"lowering_profile":{"id":"lowering","sha256":"e".repeat(64)}});
	let (template, original) = emission_report(&selected, "object", codegen);
	let mut arguments = template.worker.arguments.clone();
	arguments["verification_receipts"] = json!([{
		"id":"pipeline-core-receipt","sha256":"9".repeat(64),
		"uri":"hia://artifacts/pipeline-core-receipt"
	}]);
	let request =
		prepare_request(&selected, "hia_emit", arguments, Path::new("/controller")).unwrap();
	let mut report = rejected_report(&request);
	report["response"] = original["response"].clone();
	let result = &mut report["response"]["result"];
	result["complete_pipeline_source_profile"] =
		json!(CompletePipelineSourceProfile::ObjectV1.as_str());
	result["target_triple"] = json!("x86_64-unknown-linux-gnu");
	result["object_format"] = json!("elf");
	result["codegen_backend"] = json!("hia-native-complete-pipeline-source");
	result["linker_used"] = json!(false);
	(request, report)
}

fn complete_pipeline_source_verification_report() -> (PreparedRequest, Value) {
	let (template, original) = scoped_verification_report();
	let request = prepare_request(
		&complete_pipeline_source_config(),
		"hia_verify",
		template.worker.arguments.clone(),
		Path::new("/controller"),
	)
	.unwrap();
	let mut report = rejected_report(&request);
	report["response"] = original["response"].clone();
	let result = &mut report["response"]["result"];
	result["complete_pipeline_source_profile"] =
		json!(CompletePipelineSourceProfile::ObjectV1.as_str());
	result["target_triple"] = json!("x86_64-unknown-linux-gnu");
	result["object_format"] = json!("elf");
	(request, report)
}

#[test]
fn complete_pipeline_source_has_a_closed_exclusive_six_field_operator_tuple() {
	let full = serde_json::to_value(complete_pipeline_source_config()).unwrap();
	let unchanged = serde_json::to_value(config()).unwrap();
	for mask in 0_u8..64 {
		let mut raw = unchanged.clone();
		for (index, field) in COMPLETE_PIPELINE_SOURCE_FIELDS.iter().enumerate() {
			if mask & (1 << index) != 0 {
				raw["hia_worker"][*field] = full["hia_worker"][*field].clone();
			}
		}
		let parsed: RuntimeConfig = serde_json::from_value(raw).unwrap();
		assert_eq!(
			parsed.validate().is_ok(),
			mask == 0 || (mask == 63 && !hia_contract::C703_CONTRACT_SELECTED),
			"{mask}"
		);
	}
	let mut explicit_null = unchanged.clone();
	for field in COMPLETE_PIPELINE_SOURCE_FIELDS {
		explicit_null["hia_worker"][field] = Value::Null;
		for invalid in [json!(true), json!(42), json!([]), json!({})] {
			let mut raw = full.clone();
			raw["hia_worker"][field] = invalid;
			assert!(
				serde_json::from_value::<RuntimeConfig>(raw).is_err(),
				"{field}"
			);
		}
	}
	let parsed: RuntimeConfig = serde_json::from_value(explicit_null).unwrap();
	assert_eq!(serde_json::to_value(parsed).unwrap(), unchanged);
	let mut unknown = full.clone();
	unknown["hia_worker"]["complete_pipeline_source_profile"] = json!("unregistered");
	assert!(serde_json::from_value::<RuntimeConfig>(unknown).is_err());
	for legacy in [
		native_config(),
		selfhost_config(),
		shared_selfhost_config(),
		executing_shared_selfhost_config(),
		leaf_selfhost_config(false),
		typed_workspace_config(),
		resource_workspace_config(),
		compiler_source_config(),
	] {
		let mut raw = serde_json::to_value(legacy).unwrap();
		for field in COMPLETE_PIPELINE_SOURCE_FIELDS {
			raw["hia_worker"][field] = full["hia_worker"][field].clone();
		}
		assert!(serde_json::from_value::<RuntimeConfig>(raw)
			.unwrap()
			.validate()
			.is_err());
	}
	for (field, invalid) in [
		("complete_pipeline_source_root", "/srv/different-source"),
		(
			"complete_pipeline_source_manifest",
			"/srv/hia-state/build.json",
		),
		("complete_pipeline_source_cold_report", "/outside/cold.json"),
		("complete_pipeline_source_manifest_sha256", "bad"),
		("complete_pipeline_source_cold_report_sha256", "bad"),
	] {
		let mut raw = full.clone();
		raw["hia_worker"][field] = json!(invalid);
		assert!(
			serde_json::from_value::<RuntimeConfig>(raw)
				.unwrap()
				.validate()
				.is_err(),
			"{field}"
		);
	}
	let mut alias = full;
	let manifest = alias["hia_worker"]["complete_pipeline_source_manifest"].clone();
	alias["hia_worker"]["complete_pipeline_source_cold_report"] = manifest;
	assert!(serde_json::from_value::<RuntimeConfig>(alias)
		.unwrap()
		.validate()
		.is_err());
}

#[test]
fn complete_pipeline_source_uses_fixed_isolated_launcher_and_keeps_request_ownership() {
	if hia_contract::C703_CONTRACT_SELECTED {
		assert_compile_only_c703_profile_denied(
			&complete_pipeline_source_config(),
			"the c703-native-v1 build contract does not admit complete pipeline source profiles",
		);
		return;
	}
	let selected = complete_pipeline_source_config();
	selected.validate().unwrap();
	let prepared = prepare_request(
		&selected,
		"hia_artifact",
		artifact_request("core"),
		Path::new("/controller"),
	)
	.unwrap();
	let query = prepare_request(
		&selected,
		"hia_describe",
		json!({"section":"manifest"}),
		Path::new("/controller"),
	)
	.unwrap();
	let raw = serde_json::to_value(&selected).unwrap();
	for request in [&prepared, &query] {
		assert_eq!(
			&request.params.args[..3],
			&[
				"-I",
				"-B",
				"/srv/hepta/tools/run_hia_complete_pipeline_source_worker.py"
			]
		);
		assert_eq!(request.params.cwd.as_deref(), Some("/srv/hepta"));
		assert!(!request
			.params
			.args
			.iter()
			.any(|s| s == "-m" || s == "hepta.hia_agent_worker"));
		assert!(!request
			.params
			.env
			.keys()
			.any(|s| s.starts_with("HEPTA_HIA_")));
		for field in COMPLETE_PIPELINE_SOURCE_FIELDS {
			let flag = format!("--{}", field.replace('_', "-"));
			assert_eq!(
				request
					.params
					.args
					.windows(2)
					.filter(|pair| pair[0] == flag
						&& pair[1] == raw["hia_worker"][field].as_str().unwrap())
					.count(),
				1
			);
		}
	}
	let original = prepare_request(
		&config(),
		"hia_artifact",
		artifact_request("core"),
		Path::new("/controller"),
	)
	.unwrap();
	assert_eq!(
		prepared.params.idempotency_key,
		original.params.idempotency_key
	);
	assert_ne!(
		prepared.worker.profile_sha256,
		original.worker.profile_sha256
	);
	assert_ne!(
		prepared.worker.request_sha256,
		original.worker.request_sha256
	);
	for field in COMPLETE_PIPELINE_SOURCE_FIELDS.into_iter().skip(2) {
		let mut changed = raw.clone();
		changed["hia_worker"][field] = if field.ends_with("_sha256") {
			json!("7".repeat(64))
		} else {
			json!(format!("/srv/hia-install/pipeline/changed-{field}.json"))
		};
		let changed: RuntimeConfig = serde_json::from_value(changed).unwrap();
		let request = prepare_request(
			&changed,
			"hia_artifact",
			artifact_request("core"),
			Path::new("/controller"),
		)
		.unwrap();
		assert_eq!(
			request.params.idempotency_key,
			prepared.params.idempotency_key
		);
		assert_ne!(
			request.worker.request_sha256,
			prepared.worker.request_sha256
		);
		let readonly = prepare_request(
			&changed,
			"hia_describe",
			json!({"section":"manifest"}),
			Path::new("/controller"),
		)
		.unwrap();
		assert_ne!(
			readonly.params.idempotency_key,
			query.params.idempotency_key
		);
	}
}

#[test]
fn complete_pipeline_source_object_results_preserve_exact_selection_and_nonexecution() {
	if hia_contract::C703_CONTRACT_SELECTED {
		assert_compile_only_c703_profile_denied(
			&complete_pipeline_source_config(),
			"the c703-native-v1 build contract does not admit complete pipeline source profiles",
		);
		return;
	}
	let (request, report) = complete_pipeline_source_emission_report();
	validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
	for (field, value) in [
		("complete_pipeline_source_profile", Value::Null),
		("target_triple", json!("aarch64-linux-android")),
		("object_format", json!("ELF64")),
		("codegen_backend", json!("hia-native-compiler-owned-source")),
		("linker_used", json!(true)),
		("native_execution_observed", json!(true)),
		("adopted", json!(true)),
		("llvm_codegen_used", json!(true)),
		("external_assembler_used", json!(true)),
		(
			"compiler_owned_source_profile",
			json!(CompilerOwnedSourceProfile::FixedF0RwwV1.as_str()),
		),
		(
			"resource_workspace_profile",
			json!(ResourceWorkspaceProfile::FourOwnerElfV1.as_str()),
		),
		(
			"typed_scalar_workspace_profile",
			json!(TypedScalarWorkspaceProfile::ThreeOwnerElfV1.as_str()),
		),
		(
			"hosted_scalar_object_proof_profile",
			json!("arm64-independent-smt-v1"),
		),
	] {
		let mut changed = report.clone();
		changed["response"]["result"][field] = value;
		assert!(
			validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err(),
			"{field}"
		);
	}
	for (field, value) in [
		("output_kind", json!("executable")),
		("verification_receipts", json!([])),
		("codegen", json!({"kind":"machine-plan","plan":{}})),
	] {
		let mut arguments = request.worker.arguments.clone();
		arguments[field] = value;
		assert!(
			validate_result_bindings(
				"hia_emit",
				&arguments,
				&report["response"],
				&request.profile
			)
			.is_err(),
			"{field}"
		);
	}
	for other in [
		config(),
		typed_workspace_config(),
		resource_workspace_config(),
		compiler_source_config(),
	] {
		assert!(validate_result_bindings(
			"hia_emit",
			&request.worker.arguments,
			&report["response"],
			other.hia_worker.as_ref().unwrap()
		)
		.is_err());
	}
}

#[test]
fn complete_pipeline_source_verification_is_only_complete_core_admission() {
	if hia_contract::C703_CONTRACT_SELECTED {
		assert_compile_only_c703_profile_denied(
			&complete_pipeline_source_config(),
			"the c703-native-v1 build contract does not admit complete pipeline source profiles",
		);
		return;
	}
	let (request, report) = complete_pipeline_source_verification_report();
	validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
	for claim in [
		"encoding_check",
		"behavior_equivalence",
		"lowering_refinement",
	] {
		let mut arguments = request.worker.arguments.clone();
		arguments["claims"] = json!([claim]);
		assert!(
			validate_result_bindings(
				"hia_verify",
				&arguments,
				&report["response"],
				&request.profile
			)
			.is_err(),
			"{claim}"
		);
	}
	let mut based = request.worker.arguments.clone();
	based["base_program"] =
		json!({"id":"base","sha256":"d".repeat(64),"uri":"hia://artifacts/base"});
	assert!(
		validate_result_bindings("hia_verify", &based, &report["response"], &request.profile)
			.is_err()
	);
	for (field, value) in [
		(
			"method",
			json!("independent_selfhost_scalar_shared_validation"),
		),
		("installation", json!({})),
		("native_selection_sha256", json!("f".repeat(64))),
	] {
		let mut changed = report.clone();
		changed["response"]["result"]["checks"][0]["checker"][field] = value;
		assert!(
			validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err(),
			"{field}"
		);
	}
	let mut another = report;
	another["response"]["result"]["complete_pipeline_source_profile"] = json!("unregistered");
	assert!(validate_report(&request, &serde_json::to_vec(&another).unwrap(), 0).is_err());
}

#[test]
fn complete_pipeline_source_candidates_require_core_json_without_granting_execution() {
	let profile = complete_pipeline_source_config().hia_worker.unwrap();
	for tool in ["hia_evaluate", "hia_adopt", "hia_rollback"] {
		assert!(validate_result_bindings(
			tool,
			&json!({}),
			&json!({"status":"completed","result":{}}),
			&profile
		)
		.is_err());
		validate_result_bindings(tool, &json!({}), &json!({"status":"rejected"}), &profile)
			.unwrap();
	}
	assert!(validate_result_bindings(
		"hia_inspect",
		&json!({"view":"lowering"}),
		&json!({"status":"completed","result":{}}),
		&profile
	)
	.is_err());
	if hia_contract::C703_CONTRACT_SELECTED {
		assert_compile_only_c703_profile_denied(
			&complete_pipeline_source_config(),
			"the c703-native-v1 build contract does not admit complete pipeline source profiles",
		);
		return;
	}
	let artifact = json!({"id":"core","sha256":"c".repeat(64),"uri":"hia://artifacts/core"});
	let make = |format: &str| {
		let request = prepare_request(
			&complete_pipeline_source_config(),
			"hia_candidate",
			json!({"catalog_sha256":hia_contract::catalog_sha256(),
				"context":{"id":"pipeline-context","sha256":"d".repeat(64)},
				"request_key":"pipeline-candidate",
				"change":{"kind":"import","format":format,"source":artifact}}),
			Path::new("/controller"),
		)
		.unwrap();
		let mut report = rejected_report(&request);
		report["response"] = json!({
			"contract_version":hia_contract::CONTRACT_VERSION, "request_id":"pipeline-candidate",
			"status":"completed","result":{"candidate":artifact,"base_program":null,
				"diagnostics":artifact,"core_admitted":true,
				"behavior_equivalence_proved":false,"adopted":false}});
		(request, report)
	};
	let (request, report) = make("core-json");
	validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
	for format in ["hia-asm.v1", "core-workspace-json.v1"] {
		let (invalid, report) = make(format);
		assert!(validate_report(&invalid, &serde_json::to_vec(&report).unwrap(), 0).is_err());
	}
	let mut patch_args = request.worker.arguments.clone();
	patch_args["change"] = json!({"kind":"patch","base_program":artifact,
		"patch_schema":"hepta.hia.patch.v1","patch":artifact});
	assert!(validate_result_bindings(
		"hia_candidate",
		&patch_args,
		&report["response"],
		&request.profile
	)
	.is_err());
}

#[test]
fn complete_pipeline_operator_fields_are_not_caller_inputs_or_unselected_markers() {
	let selected = complete_pipeline_source_config();
	let raw = serde_json::to_value(&selected).unwrap();
	for field in COMPLETE_PIPELINE_SOURCE_FIELDS {
		let mut arguments = artifact_request("core");
		arguments[field] = raw["hia_worker"][field].clone();
		assert!(
			hia_contract::validate_input("hia_artifact", &arguments).is_err(),
			"{field}"
		);
	}
	assert_eq!(hia_contract::TOOLS.len(), 11);
	let profile = selected.hia_worker.unwrap();
	for tool in [
		"hia_describe",
		"hia_read",
		"hia_resource_read",
		"hia_artifact",
		"hia_context",
		"hia_inspect",
		"hia_candidate",
	] {
		let error = validate_result_bindings(
			tool,
			&json!({}),
			&json!({"status":"completed","result":{
				"complete_pipeline_source_profile":CompletePipelineSourceProfile::ObjectV1.as_str()
			}}),
			&profile,
		)
		.unwrap_err();
		assert!(
			error.to_string().contains("marker outside"),
			"{tool}: {error}"
		);
	}
	for tool in ["hia_verify", "hia_emit"] {
		let error = validate_result_bindings(
			tool,
			&json!({}),
			&json!({"status":"completed","result":{
				"complete_pipeline_source_profile":CompletePipelineSourceProfile::ObjectV1.as_str()
			}}),
			config().hia_worker.as_ref().unwrap(),
		)
		.unwrap_err();
		assert!(
			error.to_string().contains("unselected complete pipeline"),
			"{tool}: {error}"
		);
	}
}
