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
		.any(|arg| arg.contains("native-helpers") || arg.contains("selfhost-")));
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
	let response =
		admission_failure("hia_artifact", &arguments, &config, &error.to_string()).unwrap();
	assert_eq!(response["status"], "rejected");
	assert_eq!(response["error"]["retry_action"], "refresh_context");
	assert!(response.get("operation").is_none());
	arguments["catalog_sha256"] = json!(hia_contract::catalog_sha256());
	let response =
		admission_failure("hia_artifact", &arguments, &config, "Capture root refused").unwrap();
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
	for (method, selected_config) in [
		("independent_safe_core_machine_validation", config()),
		(
			"independent_selfhost_scalar_machine_validation",
			selfhost_shared_config(),
		),
	] {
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
		check["checker"]["method"] = json!(method);
		check["checker"]["installation"]["backend_sha256"] =
			json!(selected_config.hia_worker.as_ref().unwrap().backend_sha256);
		let request = prepare_request(
			&selected_config,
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

fn selfhost_config() -> RuntimeConfig {
	let mut config = config();
	let profile = config.hia_worker.as_mut().unwrap();
	profile.selfhost_compiler_manifest = Some("/srv/hia-install/selfhost-compiler.json".into());
	profile.selfhost_compiler_sha256 = Some("f".repeat(64));
	profile.backend_sha256 = "d".repeat(64);
	config
}

fn selfhost_shared_config() -> RuntimeConfig {
	let mut config = selfhost_config();
	let profile = config.hia_worker.as_mut().unwrap();
	profile.selfhost_delivery_profile = Some(SELFHOST_SHARED_SCALAR_PROFILE.into());
	profile.selfhost_linker = Some("/srv/hia-install/ld".into());
	profile.selfhost_linker_sha256 = Some("9".repeat(64));
	profile.backend_sha256 = "8".repeat(64);
	config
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
	for (flag, value) in [
		(
			"--selfhost-compiler-manifest",
			"/srv/hia-install/selfhost-compiler.json".to_owned(),
		),
		("--selfhost-compiler-sha256", "f".repeat(64)),
		("--expected-backend-sha256", "d".repeat(64)),
	] {
		assert!(selected
			.params
			.args
			.windows(2)
			.any(|pair| pair[0] == flag && pair[1] == value));
	}
	for field in ["manifest", "digest"] {
		let mut config = selfhost_config();
		let profile = config.hia_worker.as_mut().unwrap();
		if field == "manifest" {
			profile.selfhost_compiler_manifest =
				Some("/srv/hia-install/other-compiler.json".into());
		} else {
			profile.selfhost_compiler_sha256 = Some("c".repeat(64));
		}
		let changed = prepare(&config);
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

#[test]
fn selfhost_shared_delivery_is_pinned_admin_input_under_the_existing_request_owner() {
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
	let shared = prepare(&selfhost_shared_config());
	let repeat = prepare(&selfhost_shared_config());
	assert_eq!(object.params.idempotency_key, shared.params.idempotency_key);
	assert_eq!(shared.params.idempotency_key, repeat.params.idempotency_key);
	assert_eq!(shared.params.stdin, repeat.params.stdin);
	assert_ne!(object.worker.profile_sha256, shared.worker.profile_sha256);
	assert_ne!(object.worker.request_sha256, shared.worker.request_sha256);
	assert_ne!(
		super::super::runtime::jobs::request_digest(&object.params).unwrap(),
		super::super::runtime::jobs::request_digest(&shared.params).unwrap()
	);
	for (flag, value) in [
		(
			"--selfhost-delivery-profile",
			SELFHOST_SHARED_SCALAR_PROFILE.to_owned(),
		),
		("--selfhost-linker", "/srv/hia-install/ld".into()),
		("--selfhost-linker-sha256", "9".repeat(64)),
	] {
		assert!(shared
			.params
			.args
			.windows(2)
			.any(|pair| pair[0] == flag && pair[1] == value));
		assert!(!object.params.args.iter().any(|arg| arg == flag));
	}
	assert!(!shared
		.params
		.env
		.keys()
		.any(|key| key.starts_with("HEPTA_HIA_")));
	for change in ["path", "digest"] {
		let mut config = selfhost_shared_config();
		let profile = config.hia_worker.as_mut().unwrap();
		if change == "path" {
			profile.selfhost_linker = Some("/srv/hia-install/other-ld".into());
		} else {
			profile.selfhost_linker_sha256 = Some("7".repeat(64));
		}
		let changed = prepare(&config);
		assert_eq!(
			shared.params.idempotency_key,
			changed.params.idempotency_key
		);
		assert_ne!(shared.worker.profile_sha256, changed.worker.profile_sha256);
		assert_ne!(shared.worker.request_sha256, changed.worker.request_sha256);
		assert!(validate_report(
			&changed,
			&serde_json::to_vec(&rejected_report(&shared)).unwrap(),
			0
		)
		.is_err());
	}
	for field in [
		"selfhost_delivery_profile",
		"selfhost_linker",
		"selfhost_linker_sha256",
	] {
		let mut arguments = artifact_request("input");
		arguments[field] = json!("caller-selected");
		assert!(prepare_request(
			&selfhost_shared_config(),
			"hia_artifact",
			arguments,
			Path::new("/controller")
		)
		.is_err());
	}
}

#[test]
fn selfhost_shared_profiles_require_the_complete_triple_compiler_and_admitted_linker() {
	selfhost_shared_config().validate().unwrap();
	for retained in 1..7 {
		let mut config = selfhost_shared_config();
		let profile = config.hia_worker.as_mut().unwrap();
		if retained & 1 == 0 {
			profile.selfhost_delivery_profile = None;
		}
		if retained & 2 == 0 {
			profile.selfhost_linker = None;
		}
		if retained & 4 == 0 {
			profile.selfhost_linker_sha256 = None;
		}
		assert!(config.validate().is_err(), "retained fields {retained}");
	}
	for mutation in [
		"no_compiler",
		"unknown_profile",
		"empty_profile",
		"invalid_digest",
		"uppercase_digest",
		"relative",
		"traversal",
		"outside_policy",
		"protected",
		"mutable_state",
	] {
		let mut config = selfhost_shared_config();
		let profile = config.hia_worker.as_mut().unwrap();
		match mutation {
			"no_compiler" => {
				profile.selfhost_compiler_manifest = None;
				profile.selfhost_compiler_sha256 = None;
			}
			"unknown_profile" => {
				profile.selfhost_delivery_profile =
					Some("hepta.hia.agent.selfhost-shared-scalar.v2".into())
			}
			"empty_profile" => profile.selfhost_delivery_profile = Some(String::new()),
			"invalid_digest" => profile.selfhost_linker_sha256 = Some("9".repeat(63)),
			"uppercase_digest" => profile.selfhost_linker_sha256 = Some("A".repeat(64)),
			"relative" => profile.selfhost_linker = Some("ld".into()),
			"traversal" => profile.selfhost_linker = Some("/srv/../private/ld".into()),
			"outside_policy" => profile.selfhost_linker = Some("/private/ld".into()),
			"protected" => config
				.hosts
				.get_mut("worker")
				.unwrap()
				.protected_path_prefixes
				.push("/srv/hia-install".into()),
			"mutable_state" => profile.selfhost_linker = Some("/srv/hia-state/ld".into()),
			_ => unreachable!(),
		}
		assert!(config.validate().is_err(), "{mutation}");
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
			"codegen_backend":if request.profile.selfhost_compiler_manifest.is_some() { "hia-selfhost" } else { "hia-direct" },
			"llvm_codegen_used":false, "external_assembler_used":false, "linker_used":false,
			"native_execution_observed":false, "adopted":false
		}
	});
	if output_kind == "shared"
		&& request.profile.selfhost_delivery_profile.as_deref()
			== Some(SELFHOST_SHARED_SCALAR_PROFILE)
	{
		report["response"]["result"]["linker_used"] = json!(true);
		report["response"]["result"]["delivery_profile"] = json!(SELFHOST_SHARED_SCALAR_PROFILE);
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
		validate_report(
			&request,
			&serde_json::to_vec(&rejected_report(&request)).unwrap(),
			0,
		)
		.unwrap();
	}
}

#[test]
fn completed_selfhost_shared_emission_requires_the_exact_selected_delivery() {
	let canonical =
		json!({"kind":"canonical", "lowering_profile":{"id":"lowering", "sha256":"e".repeat(64)}});
	let (request, report) = emission_report(&selfhost_shared_config(), "shared", canonical.clone());
	validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
	for (field, value) in [
		("delivery_profile", Value::Null),
		(
			"delivery_profile",
			json!("hepta.hia.agent.selfhost-shared-scalar.v2"),
		),
		("linker_used", json!(false)),
		("codegen_backend", json!("hia-direct")),
	] {
		let mut changed = report.clone();
		changed["response"]["result"][field] = value;
		assert!(
			validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err(),
			"{field}"
		);
	}
	let mut missing = report.clone();
	missing["response"]["result"]
		.as_object_mut()
		.unwrap()
		.remove("delivery_profile");
	assert!(validate_report(&request, &serde_json::to_vec(&missing).unwrap(), 0).is_err());
	let (object, object_report) =
		emission_report(&selfhost_shared_config(), "object", canonical.clone());
	validate_report(&object, &serde_json::to_vec(&object_report).unwrap(), 0).unwrap();
	let mut changed = object_report;
	changed["response"]["result"] = report["response"]["result"].clone();
	hia_contract::validate_output("hia_emit", &changed["response"]).unwrap();
	assert!(validate_report(&object, &serde_json::to_vec(&changed).unwrap(), 0).is_err());
	let (unselected, mut unselected_report) =
		emission_report(&selfhost_config(), "shared", canonical);
	unselected_report["response"]["result"] = report["response"]["result"].clone();
	hia_contract::validate_output("hia_emit", &unselected_report["response"]).unwrap();
	assert!(validate_report(
		&unselected,
		&serde_json::to_vec(&unselected_report).unwrap(),
		0
	)
	.is_err());
	let reference = json!({"id":"plan", "sha256":"c".repeat(64), "uri":"hia://artifacts/plan"});
	let agent_plan = json!({"kind":"agent_plan", "plan_profile":{"id":"plan", "sha256":"e".repeat(64)},
		"plan":reference, "verification_receipt":reference});
	let (planned, planned_report) =
		emission_report(&selfhost_shared_config(), "shared", agent_plan);
	assert!(validate_report(&planned, &serde_json::to_vec(&planned_report).unwrap(), 0).is_err());
	for request in [&unselected, &planned] {
		validate_report(
			request,
			&serde_json::to_vec(&rejected_report(request)).unwrap(),
			0,
		)
		.unwrap();
	}
}

#[test]
fn selfhost_emission_does_not_authorize_completed_evaluation_or_slot_transitions() {
	let artifact = json!({"id":"image", "sha256":"d".repeat(64), "uri":"hia://artifacts/image"});
	let evaluation_arguments = json!({
		"catalog_sha256":hia_contract::catalog_sha256(),
		"context":{"id":"context", "sha256":"c".repeat(64)}, "request_key":"evaluate",
		"baseline_artifact":artifact, "candidate_artifact":artifact, "build_receipt":artifact,
		"verification_receipts":[artifact]
	});
	let evaluation_response = json!({
		"contract_version":hia_contract::CONTRACT_VERSION, "request_id":"evaluation", "status":"completed",
		"result":{"baseline_artifact":artifact, "candidate_artifact":artifact,
			"evaluation_receipt":artifact, "report_complete":true, "planned_workload_complete":true,
			"termination_confirmed":true, "outcome":"unchanged", "measurements":artifact,
			"full_cost_ledger":artifact, "adopted":false}
	});
	for config in [selfhost_config(), selfhost_shared_config()] {
		for tool in ["hia_evaluate", "hia_adopt", "hia_rollback"] {
			let (arguments, response) = if tool == "hia_evaluate" {
				(evaluation_arguments.clone(), evaluation_response.clone())
			} else {
				let (request, report) = version_transition_report(tool, "7", "11", "12", "12");
				(request.worker.arguments, report["response"].clone())
			};
			let request =
				prepare_request(&config, tool, arguments, Path::new("/controller")).unwrap();
			let mut report = rejected_report(&request);
			validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
			hia_contract::validate_output(tool, &response).unwrap();
			report["response"] = response;
			let error =
				validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap_err();
			assert!(
				error.to_string().contains("require separate qualification"),
				"{tool}: {error}"
			);
		}
	}
}

fn selfhost_narrow_config() -> RuntimeConfig {
	let mut config = selfhost_config();
	let profile = config.hia_worker.as_mut().unwrap();
	profile.selfhost_delivery_profile = Some(SELFHOST_NARROW_SHARED_PROFILE.into());
	profile.backend_sha256 = "6".repeat(64);
	config
}

fn narrow_emission_report(output_kind: &str, codegen: Value) -> (PreparedRequest, Value) {
	let (request, mut report) = emission_report(&selfhost_narrow_config(), output_kind, codegen);
	if output_kind == "shared" {
		let result = report["response"]["result"].as_object_mut().unwrap();
		assert!(!result.contains_key("delivery_profile"));
		result.insert("linker_used".into(), json!(true));
		result.insert(
			"selfhost_delivery_profile".into(),
			json!(SELFHOST_NARROW_SHARED_PROFILE),
		);
	}
	(request, report)
}

fn native_refinement_report(
	selected: &RuntimeConfig,
	method: &str,
	status: &str,
) -> (PreparedRequest, Value) {
	let (_, original) = scoped_verification_report();
	let mut response = original["response"].clone();
	let reference = response["result"]["candidate"].clone();
	let subject = json!({"kind":"native_artifact",
		"backend_profile":{"id":"native-backend","sha256":"f".repeat(64)},
		"native_artifact":reference, "build_receipt":reference});
	response["result"]["subject"] = subject.clone();
	let check = &mut response["result"]["checks"][0];
	for (name, value) in subject.as_object().unwrap() {
		check["subject"][name] = value.clone();
	}
	check["claim"] = json!("lowering_refinement");
	check["property"]["id"] = json!("lowering_refinement");
	check["checker"]["method"] = json!(method);
	check["checker"]["installation"]["backend_sha256"] =
		json!(selected.hia_worker.as_ref().unwrap().backend_sha256);
	check["status"] = json!(status);
	let request = prepare_request(
		selected,
		"hia_verify",
		json!({"catalog_sha256":hia_contract::catalog_sha256(),
			"context":check["subject"]["context"], "request_key":"selected-machine-proof",
			"candidate":check["subject"]["candidate"], "base_program":null,
			"validation_profile":check["profile"], "subject":subject,
			"claims":["lowering_refinement"]}),
		Path::new("/controller"),
	)
	.unwrap();
	let mut report = rejected_report(&request);
	report["response"] = response;
	(request, report)
}

#[test]
fn narrow_selection_is_profile_only_under_the_existing_request_owner() {
	let prepare = |config: &RuntimeConfig| {
		prepare_request(
			config,
			"hia_artifact",
			artifact_request("input"),
			Path::new("/controller"),
		)
		.unwrap()
	};
	let selected = prepare(&selfhost_narrow_config());
	let repeat = prepare(&selfhost_narrow_config());
	assert_eq!(selected.params.args, repeat.params.args);
	assert_eq!(selected.params.stdin, repeat.params.stdin);
	for other in [config(), selfhost_config(), selfhost_shared_config()] {
		let original = prepare(&other);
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
		assert_ne!(
			super::super::runtime::jobs::request_digest(&selected.params).unwrap(),
			super::super::runtime::jobs::request_digest(&original.params).unwrap()
		);
	}
	for (flag, value) in [
		(
			"--selfhost-delivery-profile",
			SELFHOST_NARROW_SHARED_PROFILE.to_owned(),
		),
		(
			"--selfhost-compiler-manifest",
			"/srv/hia-install/selfhost-compiler.json".into(),
		),
		("--selfhost-compiler-sha256", "f".repeat(64)),
		("--expected-backend-sha256", "6".repeat(64)),
	] {
		assert_eq!(
			selected
				.params
				.args
				.windows(2)
				.filter(|pair| pair[0] == flag && pair[1] == value)
				.count(),
			1
		);
	}
	assert!(!selected
		.params
		.args
		.iter()
		.any(|arg| arg.starts_with("--selfhost-linker")));
	let profile = serde_json::to_value(&selected.profile).unwrap();
	assert!(profile.get("selfhost_linker").is_none());
	assert!(profile.get("selfhost_linker_sha256").is_none());
	assert!(!selected
		.params
		.env
		.keys()
		.any(|name| name.starts_with("HEPTA_HIA_")));
	for field in [
		"selfhost_compiler_manifest",
		"selfhost_compiler_sha256",
		"selfhost_delivery_profile",
		"selfhost_linker",
		"selfhost_linker_sha256",
		"delivery_profile",
	] {
		let mut arguments = artifact_request("input");
		arguments[field] = json!("caller-selected");
		assert!(
			prepare_request(
				&selfhost_narrow_config(),
				"hia_artifact",
				arguments,
				Path::new("/controller")
			)
			.is_err(),
			"{field}"
		);
	}
}

#[test]
fn narrow_profiles_require_compiler_pins_and_refuse_any_linker_selection() {
	selfhost_narrow_config().validate().unwrap();
	for mask in 1..=3 {
		let mut selected = selfhost_narrow_config();
		let profile = selected.hia_worker.as_mut().unwrap();
		if mask & 1 != 0 {
			profile.selfhost_linker = Some("/srv/hia-install/ld".into());
		}
		if mask & 2 != 0 {
			profile.selfhost_linker_sha256 = Some("9".repeat(64));
		}
		assert!(selected.validate().is_err(), "linker mask {mask}");
	}
	for mutation in [
		"no_compiler",
		"missing_manifest",
		"missing_digest",
		"unknown_profile",
		"broad_without_linker",
		"invalid_pin",
		"mutable_manifest",
	] {
		let mut selected = selfhost_narrow_config();
		let profile = selected.hia_worker.as_mut().unwrap();
		match mutation {
			"no_compiler" => {
				profile.selfhost_compiler_manifest = None;
				profile.selfhost_compiler_sha256 = None;
			}
			"missing_manifest" => profile.selfhost_compiler_manifest = None,
			"missing_digest" => profile.selfhost_compiler_sha256 = None,
			"unknown_profile" => {
				profile.selfhost_delivery_profile = Some("selfhost-scalar-shared-v2".into())
			}
			"broad_without_linker" => {
				profile.selfhost_delivery_profile = Some(SELFHOST_SHARED_SCALAR_PROFILE.into())
			}
			"invalid_pin" => profile.selfhost_compiler_sha256 = Some("F".repeat(64)),
			"mutable_manifest" => {
				profile.selfhost_compiler_manifest = Some("/srv/hia-state/compiler.json".into())
			}
			_ => unreachable!(),
		}
		assert!(selected.validate().is_err(), "{mutation}");
	}
}

#[test]
fn narrow_emission_is_shared_only_and_cannot_exchange_delivery_markers() {
	let canonical =
		json!({"kind":"canonical", "lowering_profile":{"id":"lowering","sha256":"e".repeat(64)}});
	let (request, report) = narrow_emission_report("shared", canonical.clone());
	validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
	let (broad, broad_report) =
		emission_report(&selfhost_shared_config(), "shared", canonical.clone());
	for (selected, original, expected_mask) in [(&request, &report, 2), (&broad, &broad_report, 1)]
	{
		for mask in 0..=3 {
			let mut changed = original.clone();
			let result = changed["response"]["result"].as_object_mut().unwrap();
			result.remove("delivery_profile");
			result.remove("selfhost_delivery_profile");
			if mask & 1 != 0 {
				result.insert(
					"delivery_profile".into(),
					json!(SELFHOST_SHARED_SCALAR_PROFILE),
				);
			}
			if mask & 2 != 0 {
				result.insert(
					"selfhost_delivery_profile".into(),
					json!(SELFHOST_NARROW_SHARED_PROFILE),
				);
			}
			assert_eq!(
				hia_contract::validate_output("hia_emit", &changed["response"]).is_ok(),
				mask == 1 || mask == 2
			);
			assert_eq!(
				validate_report(selected, &serde_json::to_vec(&changed).unwrap(), 0).is_ok(),
				mask == expected_mask
			);
		}
	}
	for (field, value) in [
		("selfhost_delivery_profile", Value::Null),
		("selfhost_delivery_profile", json!(true)),
		(
			"selfhost_delivery_profile",
			json!("selfhost-scalar-shared-v2"),
		),
		("codegen_backend", json!("hia-direct")),
		("linker_used", json!(false)),
	] {
		let mut changed = report.clone();
		changed["response"]["result"][field] = value;
		assert!(
			validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err(),
			"{field}"
		);
	}
	let (object, object_report) = narrow_emission_report("object", canonical);
	hia_contract::validate_output("hia_emit", &object_report["response"]).unwrap();
	assert!(validate_report(&object, &serde_json::to_vec(&object_report).unwrap(), 0).is_err());
	let reference = json!({"id":"plan","sha256":"c".repeat(64),"uri":"hia://artifacts/plan"});
	let plan = json!({"kind":"agent_plan","plan_profile":{"id":"plan","sha256":"e".repeat(64)},
		"plan":reference,"verification_receipt":reference});
	let (planned, planned_report) = narrow_emission_report("shared", plan);
	assert!(validate_report(&planned, &serde_json::to_vec(&planned_report).unwrap(), 0).is_err());
	for rejected in [&object, &planned] {
		validate_report(
			rejected,
			&serde_json::to_vec(&rejected_report(rejected)).unwrap(),
			0,
		)
		.unwrap();
	}
}

#[test]
fn native_refinement_methods_cannot_cross_the_selected_producer() {
	let methods = [
		"independent_safe_core_machine_validation",
		"independent_selfhost_scalar_machine_validation",
		"independent_selfhost_scalar_shared_validation",
	];
	for (selected, expected) in [
		(config(), methods[0]),
		(selfhost_shared_config(), methods[1]),
		(selfhost_narrow_config(), methods[2]),
	] {
		for status in ["proved", "refuted", "unknown", "unsupported", "not_run"] {
			for method in methods {
				let (request, report) = native_refinement_report(&selected, method, status);
				hia_contract::validate_output("hia_verify", &report["response"]).unwrap();
				assert_eq!(
					validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).is_ok(),
					method == expected,
					"expected {expected}; got {method}/{status}"
				);
			}
		}
		for status in ["proved", "unknown"] {
			let (request, report) =
				native_refinement_report(&selected, "context_budget_exhausted", status);
			hia_contract::validate_output("hia_verify", &report["response"]).unwrap();
			assert!(validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).is_err());
		}
	}
	let (request, report) =
		native_refinement_report(&selfhost_narrow_config(), methods[2], "proved");
	for field in ["backend_profile", "native_artifact", "build_receipt"] {
		let mut changed = report.clone();
		changed["response"]["result"]["checks"][0]["subject"][field]["sha256"] =
			json!("0".repeat(64));
		hia_contract::validate_output("hia_verify", &changed["response"]).unwrap();
		assert!(
			validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err(),
			"{field}"
		);
	}
}

#[test]
fn selfhost_object_refinement_keeps_its_honest_unsupported_result() {
	for status in ["proved", "refuted", "unknown", "unsupported", "not_run"] {
		let (request, report) = native_refinement_report(
			&selfhost_config(),
			"independent_safe_core_machine_validation",
			status,
		);
		hia_contract::validate_output("hia_verify", &report["response"]).unwrap();
		assert_eq!(
			validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).is_ok(),
			status == "unsupported",
			"{status}"
		);
	}
}

#[test]
fn exhausted_behavior_budget_remains_unknown_without_changing_producer_scope() {
	for selected in [config(), selfhost_shared_config(), selfhost_narrow_config()] {
		let (_, original) = scoped_verification_report();
		let mut response = original["response"].clone();
		let check = &mut response["result"]["checks"][0];
		check["claim"] = json!("behavior_equivalence");
		check["property"]["id"] = json!("behavior_equivalence");
		check["checker"]["method"] = json!("context_budget_exhausted");
		check["checker"]["installation"]["backend_sha256"] =
			json!(selected.hia_worker.as_ref().unwrap().backend_sha256);
		check["subject"]["base_program"] = check["subject"]["candidate"].clone();
		check["subject"]["base_core_sha256"] = check["subject"]["candidate_core_sha256"].clone();
		check["status"] = json!("unknown");
		let request = prepare_request(
			&selected,
			"hia_verify",
			json!({
			"catalog_sha256":hia_contract::catalog_sha256(),"context":check["subject"]["context"],
			"request_key":"exhausted-equivalence","candidate":check["subject"]["candidate"],
			"base_program":check["subject"]["base_program"],"validation_profile":check["profile"],
			"subject":{"kind":"core"},"claims":["behavior_equivalence"]}),
			Path::new("/controller"),
		)
		.unwrap();
		let mut report = rejected_report(&request);
		report["response"] = response;
		validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
		for status in ["proved", "refuted", "unsupported", "not_run"] {
			let mut changed = report.clone();
			changed["response"]["result"]["checks"][0]["status"] = json!(status);
			hia_contract::validate_output("hia_verify", &changed["response"]).unwrap();
			assert!(
				validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err(),
				"{status}"
			);
		}
	}
}

#[test]
fn narrow_shared_delivery_keeps_all_completed_lifecycle_guards_closed() {
	let artifact = json!({"id":"image","sha256":"d".repeat(64),"uri":"hia://artifacts/image"});
	for tool in ["hia_evaluate", "hia_adopt", "hia_rollback"] {
		let (arguments, response) = if tool == "hia_evaluate" {
			(
				json!({"catalog_sha256":hia_contract::catalog_sha256(),
				"context":{"id":"context","sha256":"c".repeat(64)},"request_key":"evaluate",
				"baseline_artifact":artifact,"candidate_artifact":artifact,"build_receipt":artifact,
				"verification_receipts":[artifact]}),
				json!({"contract_version":hia_contract::CONTRACT_VERSION,"request_id":"evaluation","status":"completed",
				"result":{"baseline_artifact":artifact,"candidate_artifact":artifact,"evaluation_receipt":artifact,
					"report_complete":true,"planned_workload_complete":true,"termination_confirmed":true,
					"outcome":"unchanged","measurements":artifact,"full_cost_ledger":artifact,"adopted":false}}),
			)
		} else {
			let (request, report) = version_transition_report(tool, "7", "11", "12", "12");
			(request.worker.arguments, report["response"].clone())
		};
		let request = prepare_request(
			&selfhost_narrow_config(),
			tool,
			arguments,
			Path::new("/controller"),
		)
		.unwrap();
		let mut report = rejected_report(&request);
		validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
		hia_contract::validate_output(tool, &response).unwrap();
		report["response"] = response;
		let error =
			validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap_err();
		assert!(
			error.to_string().contains("require separate qualification"),
			"{tool}: {error}"
		);
	}
}

// Preserve the original main narrow fixture and assertion identifiers.
const SELFHOST_SCALAR_SHARED_DELIVERY: &str = SELFHOST_NARROW_SHARED_PROFILE;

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
	for selected in [config(), selfhost_config(), shared_selfhost_config()] {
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

fn hosted_object_config(target: &str) -> RuntimeConfig {
	let mut config = config();
	config.hia_worker.as_mut().unwrap().hosted_object_target = Some(target.into());
	config
}

#[test]
fn hosted_object_selection_preserves_legacy_and_binds_request_ownership() {
	let original = prepare_request(
		&config(),
		"hia_artifact",
		artifact_request("input"),
		Path::new("/controller"),
	)
	.unwrap();
	assert!(serde_json::to_value(&original.profile)
		.unwrap()
		.get("hosted_object_target")
		.is_none());
	assert!(!original
		.params
		.args
		.iter()
		.any(|arg| arg == "--hosted-object-target"));
	let mut selected_requests = Vec::new();
	for target in HOSTED_OBJECT_TARGETS {
		let selected = prepare_request(
			&hosted_object_config(target),
			"hia_artifact",
			artifact_request("input"),
			Path::new("/controller"),
		)
		.unwrap();
		let repeated = prepare_request(
			&hosted_object_config(target),
			"hia_artifact",
			artifact_request("input"),
			Path::new("/controller"),
		)
		.unwrap();
		assert_eq!(selected.params.stdin, repeated.params.stdin);
		assert_eq!(
			selected.params.idempotency_key,
			original.params.idempotency_key
		);
		assert_eq!(
			selected.params.idempotency_key,
			repeated.params.idempotency_key
		);
		assert_ne!(
			selected.worker.profile_sha256,
			original.worker.profile_sha256
		);
		assert_ne!(
			selected.worker.request_sha256,
			original.worker.request_sha256
		);
		assert_ne!(
			super::super::runtime::jobs::request_digest(&selected.params).unwrap(),
			super::super::runtime::jobs::request_digest(&original.params).unwrap()
		);
		assert_eq!(
			selected
				.params
				.args
				.windows(2)
				.filter(|pair| pair[0] == "--hosted-object-target" && pair[1] == target)
				.count(),
			1
		);
		assert!(!selected
			.params
			.env
			.keys()
			.any(|key| key.starts_with("HEPTA_HIA_")));
		validate_report(
			&selected,
			&serde_json::to_vec(&rejected_report(&selected)).unwrap(),
			0,
		)
		.unwrap();
		assert!(validate_report(
			&selected,
			&serde_json::to_vec(&rejected_report(&original)).unwrap(),
			0
		)
		.is_err());
		selected_requests.push(selected);
	}
	assert_ne!(
		selected_requests[0].worker.profile_sha256,
		selected_requests[1].worker.profile_sha256
	);
	assert_ne!(
		selected_requests[0].worker.request_sha256,
		selected_requests[1].worker.request_sha256
	);
	assert_eq!(
		selected_requests[0].params.idempotency_key,
		selected_requests[1].params.idempotency_key
	);
	assert!(validate_report(
		&selected_requests[1],
		&serde_json::to_vec(&rejected_report(&selected_requests[0])).unwrap(),
		0,
	)
	.is_err());
}

#[test]
fn hosted_object_profiles_reject_unknown_targets_and_native_mixes() {
	for target in HOSTED_OBJECT_TARGETS {
		hosted_object_config(target).validate().unwrap();
		for field in [
			"native_helpers_manifest",
			"native_helpers_sha256",
			"selfhost_compiler_manifest",
			"selfhost_compiler_sha256",
			"selfhost_delivery_profile",
			"selfhost_linker",
			"selfhost_linker_sha256",
		] {
			let mut serialized = serde_json::to_value(hosted_object_config(target)).unwrap();
			serialized["hia_worker"][field] = if field.ends_with("sha256") {
				json!("f".repeat(64))
			} else if field == "selfhost_delivery_profile" {
				json!(SELFHOST_NARROW_SHARED_PROFILE)
			} else {
				json!("/srv/hia-install/selected")
			};
			let changed: RuntimeConfig = serde_json::from_value(serialized).unwrap();
			let error = validate_profile(&changed).unwrap_err();
			assert!(
				error.to_string().contains("cannot be mixed"),
				"{field}: {error}"
			);
		}
		for mut other in [
			native_config(),
			selfhost_config(),
			selfhost_shared_config(),
			selfhost_narrow_config(),
		] {
			other.hia_worker.as_mut().unwrap().hosted_object_target = Some(target.into());
			assert!(other.validate().is_err());
		}
	}
	for invalid in [
		"",
		"aarch64",
		"macos-arm64-scalar-xor-object-hosted-v1",
		"../macos",
		"--target",
	] {
		assert!(
			hosted_object_config(invalid).validate().is_err(),
			"{invalid}"
		);
	}
}

#[test]
fn hosted_object_arguments_cannot_select_or_override_admin_target() {
	for target in HOSTED_OBJECT_TARGETS {
		for selected in [config(), hosted_object_config(target)] {
			let mut arguments = artifact_request("input");
			arguments["hosted_object_target"] = json!(target);
			assert!(prepare_request(
				&selected,
				"hia_artifact",
				arguments,
				Path::new("/controller")
			)
			.is_err());
			let mut discover = json!({"section":"manifest"});
			discover["hosted_object_target"] = json!(target);
			assert!(prepare_request(
				&selected,
				"hia_describe",
				discover,
				Path::new("/controller")
			)
			.is_err());
		}
	}
}

#[test]
fn hosted_object_emission_keeps_canonical_object_scope() {
	let canonical = json!({"kind":"canonical",
		"lowering_profile":{"id":"lowering","sha256":"e".repeat(64)}});
	let reference = json!({"id":"plan","sha256":"c".repeat(64),"uri":"hia://artifacts/plan"});
	let plan = json!({"kind":"agent_plan",
		"plan_profile":{"id":"plan","sha256":"e".repeat(64)},
		"plan":reference,"verification_receipt":reference});
	for target in HOSTED_OBJECT_TARGETS {
		let selected = hosted_object_config(target);
		let (request, report) = emission_report(&selected, "object", canonical.clone());
		validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
		for (field, value) in [
			("codegen_backend", json!("hia-selfhost")),
			("linker_used", json!(true)),
			("delivery_profile", json!(SELFHOST_SHARED_SCALAR_PROFILE)),
			(
				"selfhost_delivery_profile",
				json!(SELFHOST_NARROW_SHARED_PROFILE),
			),
			("native_execution_observed", json!(true)),
			("adopted", json!(true)),
		] {
			let mut changed = report.clone();
			changed["response"]["result"][field] = value;
			assert!(
				validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err(),
				"{field}"
			);
		}
		for (kind, codegen) in [("shared", canonical.clone()), ("object", plan.clone())] {
			let mut arguments = request.worker.arguments.clone();
			arguments["output_kind"] = json!(kind);
			arguments["codegen"] = codegen;
			hia_contract::validate_input("hia_emit", &arguments).unwrap();
			let error = prepare_request(&selected, "hia_emit", arguments, Path::new("/controller"))
				.err()
				.expect("unsupported emission must fail before dispatch");
			assert!(error.to_string().contains("canonical objects only"));
		}
	}
}

#[test]
fn hosted_object_lifecycle_is_refused_before_dispatch_and_in_reports() {
	let artifact = json!({"id":"image","sha256":"d".repeat(64),"uri":"hia://artifacts/image"});
	let evaluation_arguments = json!({
		"catalog_sha256":hia_contract::catalog_sha256(),
		"context":{"id":"context","sha256":"c".repeat(64)}, "request_key":"evaluate",
		"baseline_artifact":artifact,"candidate_artifact":artifact,"build_receipt":artifact,
		"verification_receipts":[artifact]});
	let evaluation_response = json!({
		"contract_version":hia_contract::CONTRACT_VERSION,"request_id":"evaluation","status":"completed",
		"result":{"baseline_artifact":artifact,"candidate_artifact":artifact,
			"evaluation_receipt":artifact,"report_complete":true,"planned_workload_complete":true,
			"termination_confirmed":true,"outcome":"unchanged","measurements":artifact,
			"full_cost_ledger":artifact,"adopted":false}});
	for target in HOSTED_OBJECT_TARGETS {
		let selected = hosted_object_config(target);
		for tool in ["hia_evaluate", "hia_adopt", "hia_rollback"] {
			let (arguments, response) = if tool == "hia_evaluate" {
				(evaluation_arguments.clone(), evaluation_response.clone())
			} else {
				let (request, report) = version_transition_report(tool, "7", "11", "12", "12");
				(request.worker.arguments, report["response"].clone())
			};
			hia_contract::validate_input(tool, &arguments).unwrap();
			hia_contract::validate_output(tool, &response).unwrap();
			assert!(
				prepare_request(&selected, tool, arguments.clone(), Path::new("/controller"))
					.is_err()
			);
			assert!(validate_result_bindings(
				tool,
				&arguments,
				&response,
				selected.hia_worker.as_ref().unwrap()
			)
			.is_err());
			let refused = rejected_report(&prepared())["response"].clone();
			validate_result_bindings(
				tool,
				&arguments,
				&refused,
				selected.hia_worker.as_ref().unwrap(),
			)
			.unwrap();
		}
	}
}

#[test]
fn hosted_object_refinement_stays_unsupported_without_x64_claims() {
	for target in HOSTED_OBJECT_TARGETS {
		let selected = hosted_object_config(target);
		let (request, report) =
			native_refinement_report(&selected, "canonical_lowering_unsupported", "unsupported");
		hia_contract::validate_output("hia_verify", &report["response"]).unwrap();
		validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
		for status in ["proved", "unknown", "refuted", "not_run"] {
			let mut changed = report.clone();
			changed["response"]["result"]["checks"][0]["status"] = json!(status);
			hia_contract::validate_output("hia_verify", &changed["response"]).unwrap();
			assert!(
				validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err(),
				"{status}"
			);
		}
		for method in [
			"independent_safe_core_machine_validation",
			"independent_selfhost_scalar_machine_validation",
			"independent_selfhost_scalar_shared_validation",
		] {
			let mut changed = report.clone();
			changed["response"]["result"]["checks"][0]["checker"]["method"] = json!(method);
			hia_contract::validate_output("hia_verify", &changed["response"]).unwrap();
			assert!(
				validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err(),
				"{method}"
			);
		}
		for (field, value) in [
			(
				"solver",
				json!({"name":"z3", "version":"4.15.4",
					"binding_sha256":"a".repeat(64), "library_sha256":"b".repeat(64)}),
			),
			("auxiliary_checker_sha256", json!("c".repeat(64))),
		] {
			let mut changed = report.clone();
			changed["response"]["result"]["checks"][0]["checker"][field] = value;
			hia_contract::validate_output("hia_verify", &changed["response"]).unwrap();
			assert!(
				validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err(),
				"{field}"
			);
		}
		let (_, ordinary) = scoped_verification_report();
		let mut response = ordinary["response"].clone();
		let check = &mut response["result"]["checks"][0];
		check["claim"] = json!("lowering_refinement");
		check["property"]["id"] = json!("lowering_refinement");
		let mut arguments = request.worker.arguments.clone();
		arguments["subject"] = response["result"]["subject"].clone();
		assert!(validate_result_bindings(
			"hia_verify",
			&arguments,
			&response,
			selected.hia_worker.as_ref().unwrap(),
		)
		.is_err());
	}
}
