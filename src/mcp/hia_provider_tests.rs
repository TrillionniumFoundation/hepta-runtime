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
		.any(|arg| arg.contains("native-helpers")));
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
	let response = observation_unavailable(&prepared, operation.clone(), &failure)
		.await
		.unwrap();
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
	let response = observation_unavailable(&prepared, operation.clone(), &secret)
		.await
		.unwrap();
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

#[tokio::test]
async fn runtime_operation_is_bound_to_the_complete_original_process() {
	let request = prepared();
	let raw = json!({"job":{"id":"job-1", "host":request.params.host,
		"idempotency_key":request.params.idempotency_key,
		"request_digest":super::super::runtime::jobs::request_digest(&request.params).unwrap()}});
	let handle = operation(&request, &raw).unwrap();
	assert_eq!(handle["request_sha256"], request.worker.request_sha256);
	let accepted = pending(&request, handle.clone(), PendingReason::OwnerState(0))
		.await
		.unwrap();
	assert_eq!(accepted["status"], "accepted");
	assert!(accepted.get("result").is_none());
	let unknown = pending(&request, handle, PendingReason::OwnerState(1))
		.await
		.unwrap();
	assert_eq!(unknown["status"], "unknown");
	assert_eq!(unknown["error"]["retry_action"], "observe_original");
	let mut changed = raw;
	changed["job"]["request_digest"] = json!("e".repeat(64));
	assert!(operation(&request, &changed).is_err());
}

fn original_observation(request: &PreparedRequest, launch_state: &str) -> Value {
	json!({"job":{"id":"original-job", "host":request.params.host,
		"idempotency_key":request.params.idempotency_key,
		"request_digest":super::super::runtime::jobs::request_digest(&request.params).unwrap(),
		"launch_state":launch_state}})
}

#[tokio::test]
async fn first_unacknowledged_launch_preserves_unknown_without_a_status_field() {
	let request = prepared();
	let mut raw = original_observation(&request, "launch_unknown");
	// This is the actual first-response shape from preserve_launch_outcome
	// after a transport failure, including failure before remote mkdir.
	raw["launch"] = json!({"job_id":"original-job", "state":"launch_unknown",
		"outcome":"unknown", "status_authoritative":false, "automatic_retry":false,
		"reconcile_via":"process_status"});
	assert!(raw.get("status").is_none());
	let handle = operation(&request, &raw).unwrap();
	let response = pending_from_observation(&request, handle.clone(), &raw)
		.await
		.unwrap();
	assert_eq!(response["status"], "unknown");
	assert_eq!(response["operation"], handle);
	assert_eq!(response["error"]["code"], "HIA_OPERATION_UNKNOWN");
	assert_eq!(response["error"]["retry_action"], "observe_original");
	assert!(response.get("result").is_none());
	hia_contract::validate_output(&request.worker.tool, &response).unwrap();
}

#[tokio::test]
async fn incomplete_original_launch_states_never_imply_acceptance_or_completion() {
	let request = prepared();
	for state in [
		"pending",
		"launch_unknown",
		"unknown",
		"launch_failed",
		"cancelled",
	] {
		for status in [
			None,
			Some(json!({"state":"status_unavailable", "outcome":"unknown"})),
		] {
			let mut raw = original_observation(&request, state);
			if let Some(status) = status {
				raw["status"] = status;
			}
			let handle = operation(&request, &raw).unwrap();
			let response = pending_from_observation(&request, handle.clone(), &raw)
				.await
				.unwrap();
			assert_eq!(response["status"], "unknown", "{state}");
			assert_eq!(response["operation"], handle);
			assert_eq!(response["error"]["retry_action"], "observe_original");
			assert!(response.get("result").is_none());
		}
	}
}

#[tokio::test]
async fn original_job_transition_keeps_acknowledgement_separate_from_terminal_report() {
	let request = prepared();
	let mut raw = original_observation(&request, "pending");
	let handle = operation(&request, &raw).unwrap();
	let pending = pending_from_observation(&request, handle.clone(), &raw)
		.await
		.unwrap();
	assert_eq!(pending["status"], "unknown");
	raw["job"]["launch_state"] = json!("launch_unknown");
	let unknown = pending_from_observation(&request, handle.clone(), &raw)
		.await
		.unwrap();
	assert_eq!(unknown, pending);

	// A confirmed new launch has no status observation yet. A later running
	// observation also remains accepted, never a completed HIA domain result.
	raw["job"]["launch_state"] = json!("launched");
	let accepted = pending_from_observation(&request, handle.clone(), &raw)
		.await
		.unwrap();
	assert_eq!(accepted["status"], "accepted");
	raw["status"] = json!({"job_id":"original-job", "state":"running"});
	assert_eq!(
		pending_from_observation(&request, handle.clone(), &raw)
			.await
			.unwrap(),
		accepted
	);

	for status in [
		json!({"state":"finalizing", "outcome":"unknown", "terminal_publication_confirmed":false}),
		json!({"state":"owner_unknown", "status_authoritative":false}),
		json!({"state":"status_unavailable"}),
		json!({"state":"completed_unknown"}),
		json!({"state":"unknown"}),
		json!({"state":"succeeded", "effect_outcome":"unknown"}),
	] {
		raw["status"] = status;
		let response = pending_from_observation(&request, handle.clone(), &raw)
			.await
			.unwrap();
		assert_eq!(response["status"], "unknown");
		assert_eq!(response["operation"], handle);
		assert!(response.get("result").is_none());
	}

	// The completed/rejected domain path still requires the exact worker report;
	// neither the prior accepted response nor the process exit substitutes for it.
	let report = rejected_report(&request);
	let terminal = validate_report(&request, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
	assert_eq!(terminal["status"], "rejected");
	assert_eq!(terminal, report["response"]);
	assert!(validate_report(&request, b"", 0).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn native_job_operation_frame_keeps_expected_and_observed_identity_separate() {
	use crate::mcp::hia_request_prepare::job_operation_frame;
	let request = prepared();
	let binding = super::super::runtime::jobs::request_digest(&request.params).unwrap();
	let key = request.params.idempotency_key.as_deref().unwrap();
	let host = request.params.host.as_str();
	let names = ["job-1", host, "wrong-host", key, "another-key"];
	let pieces = [
		binding.as_str(),
		&"a".repeat(64),
		&request.worker.request_sha256,
	];
	let frame = job_operation_frame(names, pieces).unwrap();
	assert_eq!(&frame[..8], b"HIAJOP01");
	for (field, name) in frame[8..48].chunks_exact(8).zip(names) {
		assert_eq!(
			u64::from_le_bytes(field.try_into().unwrap()),
			name.len() as u64
		);
	}
	assert_eq!(&frame[48..112], binding.as_bytes());
	assert_eq!(&frame[112..176], pieces[1].as_bytes());
	assert_eq!(&frame[176..240], request.worker.request_sha256.as_bytes());
	assert_eq!(&frame[240..], names.concat().as_bytes());
	assert!(job_operation_frame(names, ["short", pieces[1], pieces[2]]).is_err());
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

#[cfg(target_os = "linux")]
async fn compare_native_admission(
	image: &std::fs::File,
	tool: &str,
	arguments: &Value,
	profile: &RuntimeConfig,
	error: &str,
) {
	let preimage = canonical(&json!({"tool":tool,"arguments":arguments})).unwrap();
	let native = super::super::hia_request_prepare::admission_failure_with(
		image,
		&preimage,
		tool,
		profile
			.hia_worker
			.as_ref()
			.map(|worker| worker.catalog_sha256.as_str()),
		arguments["catalog_sha256"].as_str(),
		error,
	)
	.await
	.unwrap();
	hia_contract::validate_output(tool, &native).unwrap();
	assert_eq!(
		native,
		admission_failure(tool, arguments, profile, error).unwrap()
	);
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires the exact-source HIA_TEST_WORKER_PREPARE_EXE and its SHA256"]
async fn native_admission_errors_match_the_original_rust_owner() {
	let image = super::super::hia_wire_candidate::admit_executable(
		"HIA_TEST_WORKER_PREPARE_EXE",
		"HIA_TEST_WORKER_PREPARE_SHA256",
	)
	.expect("admit and seal the independently constructed exact-source Worker executable");
	let mut profiles = [config(), config(), config()];
	profiles[0].hia_worker = None;
	profiles[2].hia_worker.as_mut().unwrap().catalog_sha256 = "é".repeat(150_000);
	let arguments = [
		json!({}),
		json!(null),
		json!(false),
		json!([]),
		json!({"catalog_sha256":null}),
		json!({"catalog_sha256":17}),
		json!({"catalog_sha256":hia_contract::catalog_sha256(), "float":-0.0,
			"exponent":1e-7, "large":u64::MAX, "unicode":"中🚀\0"}),
		json!({"catalog_sha256":"f".repeat(64)}),
	];
	let error = "\0\u{1}\u{8}\t\n\u{c}\r\u{1f}\"\\/é中🚀e\u{301}\u{2028}".repeat(137);
	for tool in [
		"hia_describe",
		"hia_resource_read",
		"hia_artifact",
		"hia_read",
		"hia_context",
		"hia_inspect",
		"hia_candidate",
		"hia_verify",
		"hia_emit",
		"hia_evaluate",
		"hia_adopt",
		"hia_rollback",
	] {
		for profile in &profiles {
			for args in &arguments {
				compare_native_admission(&image, tool, args, profile, &error).await;
			}
		}
	}
	let profile = config();
	let args =
		json!({"catalog_sha256":hia_contract::catalog_sha256(), "text":"x".repeat((8 << 20) + 19)});
	for error in [
		"x".to_owned() + &"🚀".repeat(2048),
		"\0".repeat(2049),
		"中".repeat(2049),
	] {
		compare_native_admission(&image, "hia_artifact", &args, &profile, &error).await;
	}
	let profile = &profiles[2];
	let args = json!({"catalog_sha256":profile.hia_worker.as_ref().unwrap().catalog_sha256});
	compare_native_admission(
		&image,
		"hia_artifact",
		&args,
		profile,
		"same catalog across multiple frames",
	)
	.await;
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

#[cfg(target_os = "linux")]
async fn assert_selected_native_terminal_case(
	request: &PreparedRequest,
	report: &Value,
	accepted: bool,
	label: &str,
) {
	assert!(
		super::super::hia_wire_candidate::terminal_selected(),
		"the real pinned native terminal image must be explicitly selected"
	);
	hia_contract::validate_output(&request.worker.tool, &report["response"]).unwrap();
	let result = admit_report(request, &serde_json::to_vec(report).unwrap(), 0).await;
	if accepted {
		assert_eq!(result.unwrap(), report["response"], "{label}");
	} else {
		assert!(result.is_err(), "native terminal admitted {label}");
	}
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires the exact-source HIA_LOCAL_MCP_TERMINAL_IMAGE and its SHA256"]
async fn selected_native_terminal_enforces_original_version_transition_contract() {
	for tool in ["hia_adopt", "hia_rollback"] {
		let (request, report) = version_transition_report(tool, "7", "11", "12", "12");
		assert_selected_native_terminal_case(&request, &report, true, "exact next epoch").await;
		for epoch in ["0", "10", "11", "13", "18446744073709551615"] {
			let mut changed = report.clone();
			changed["response"]["result"]["current"]["epoch"] = json!(epoch);
			assert_selected_native_terminal_case(
				&request,
				&changed,
				false,
				&format!("{tool} replayed or skipped epoch {epoch}"),
			)
			.await;
		}
		let (request, report) =
			version_transition_report(tool, "7", "18446744073709551615", "12", "0");
		assert_selected_native_terminal_case(&request, &report, false, "u64 epoch wraparound")
			.await;
		assert_selected_native_terminal_case(
			&request,
			&rejected_report(&request),
			true,
			"rejected exhausted transition",
		)
		.await;
		let (request, report) = version_transition_report(
			tool,
			"7",
			"18446744073709551614",
			"12",
			"18446744073709551615",
		);
		assert_selected_native_terminal_case(&request, &report, true, "last representable epoch")
			.await;
	}
	let (request, report) = version_transition_report("hia_rollback", "7", "11", "3", "12");
	assert_selected_native_terminal_case(&request, &report, true, "selected retained generation")
		.await;
	for generation in ["0", "4", "7", "18446744073709551615"] {
		let mut changed = report.clone();
		changed["response"]["result"]["current"]["generation"] = json!(generation);
		assert_selected_native_terminal_case(
			&request,
			&changed,
			false,
			&format!("rollback substituted generation {generation}"),
		)
		.await;
	}
	let (request, report) = version_transition_report("hia_rollback", "7", "11", "7", "12");
	assert_selected_native_terminal_case(&request, &report, true, "rollback to active generation")
		.await;
	let (request, report) = version_transition_report(
		"hia_adopt",
		"9007199254740993",
		"11",
		"9007199254740995",
		"12",
	);
	assert_selected_native_terminal_case(
		&request,
		&report,
		true,
		"fresh nonadjacent generation above binary64 exact range",
	)
	.await;
	for generation in ["0", "9007199254740992", "9007199254740993"] {
		let mut changed = report.clone();
		changed["response"]["result"]["current"]["generation"] = json!(generation);
		assert_selected_native_terminal_case(
			&request,
			&changed,
			false,
			&format!("adoption reused generation {generation}"),
		)
		.await;
	}
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires the exact-source HIA_LOCAL_MCP_TERMINAL_IMAGE and its SHA256"]
async fn selected_native_terminal_binds_proof_selection_to_the_admitted_installation() {
	let (legacy, original) = scoped_verification_report();
	let selected = prepare_request(
		&native_config(),
		"hia_verify",
		legacy.worker.arguments.clone(),
		Path::new("/controller"),
	)
	.unwrap();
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
		assert_selected_native_terminal_case(
			&request,
			&report,
			true,
			"proof for the selected installation",
		)
		.await;
		for foreign in [
			other,
			"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
		] {
			let mut changed = report.clone();
			changed["response"]["result"]["checks"][0]["checker"]["native_selection_sha256"] =
				json!(foreign);
			assert_selected_native_terminal_case(
				&request,
				&changed,
				false,
				"proof rebound to another native selection",
			)
			.await;
		}
	}
}
