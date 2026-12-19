// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Synthetic report and original-job controls. These tests perform no SSH or ELF execution.
use super::*;

fn config() -> RuntimeConfig {
	serde_json::from_value(json!({
		"state_dir":"/consumer/controller","hosts":{"worker":{
			"ssh_target":"consumer-fixture.invalid","remote_state_dir":"/srv/jobs","platform":"linux",
			"allow_execute":true,"allow_write":true,
			"allowed_read_path_prefixes":["/srv","/usr/bin"],
			"allowed_write_path_prefixes":["/srv/hia-state"],"allowed_cwd_prefixes":["/srv/hepta"]}},
		"hia_worker":{"host":"worker","python_executable":"/usr/bin/python3",
			"working_directory":"/srv/hepta","state_root":"/srv/hia-state",
			"artifact_roots":["/srv/inputs"],"worker_sha256":"a".repeat(64),
			"backend_sha256":"b".repeat(64),"catalog_sha256":hia_contract::catalog_sha256(),
			"timeout_seconds":120,"memory_max_bytes":1073741824_u64}
	}))
	.unwrap()
}
fn artifact() -> Value {
	json!({"id":"native-item","sha256":"a".repeat(64),"uri":"hia://artifacts/native-item"})
}
fn lease() -> Value {
	json!({"id":"lease-original","slot":"main","generation":"1","artifact":artifact()})
}
fn arguments(tool: &str) -> Value {
	let mut value = json!({"catalog_sha256":hia_contract::catalog_sha256(),"request_key":"original",
		"consumer_schema":"hepta.hia.slot-consumer.v1"});
	match tool {
		"hia_slot_acquire" => {
			value["context"] = json!({"id":"context","sha256":"b".repeat(64)});
			value["target_slot"] = json!("main");
			value["expected_current"] = json!({"generation":"1","epoch":"1"});
			value["expected_artifact"] = artifact();
		}
		"hia_slot_invoke" => {
			value["context"] = json!({"id":"context","sha256":"b".repeat(64)});
			value["lease"] = lease();
			value["function"] = json!("f0");
			value["arguments"] = json!([{"bytes_hex":"0001"},{"bytes_hex":"0203"},
				{"byte_length":64,"fill_byte":0}]);
		}
		"hia_slot_release" => value["lease"] = lease(),
		_ => panic!("unknown fixture tool"),
	}
	value
}

#[cfg(not(hia_c703_native_contract))]
fn prepared(tool: &str) -> PreparedRequest {
	prepare_request(&config(), tool, arguments(tool), Path::new("/controller")).unwrap()
}
#[cfg(not(hia_c703_native_contract))]
fn retained_buffer(index: usize, kind: &str, data: &[u8]) -> Value {
	json!({"argument":index,"kind":kind,"byte_length":data.len(),"sha256":sha256(data),
		"artifact":{"id":format!("buffer-{index}"),"sha256":sha256(data),
			"uri":format!("hia://artifacts/buffer-{index}")}})
}
#[cfg(not(hia_c703_native_contract))]
fn report(prepared: &PreparedRequest) -> Value {
	let args = &prepared.worker.arguments;
	let tool = &prepared.worker.tool;
	let mut result = json!({"consumer_schema":"hepta.hia.slot-consumer.v1",
		"observation_scope":"original_request","lease":lease()});
	match tool.as_str() {
		"hia_slot_acquire" => {
			result["current_at_acquisition"] = args["expected_current"].clone();
			result["lease_active_at_acquisition"] = json!(true);
		}
		"hia_slot_release" => {
			result["generation"] = json!("1");
			result["released"] = json!(true);
			result["artifact_retained"] = json!(true);
		}
		"hia_slot_invoke" => {
			result["function"] = json!("f0");
			result["status"] = json!("returned");
			result["values"] = json!([0]);
			result["termination_confirmed"] = json!(true);
			result["buffers"] = json!([
				retained_buffer(0, "readbuf", &[0, 1]),
				retained_buffer(1, "mutbuf", &[0, 1]),
				retained_buffer(2, "mutbuf", &[0; 64])
			]);
			result["observation_receipt"] =
				json!({"id":"receipt","sha256":"c".repeat(64),"uri":"hia://artifacts/receipt"});
		}
		_ => unreachable!(),
	}
	json!({"schema":"hia-agent-worker-report-v1","tool":tool,"complete":true,
		"request_sha256":prepared.worker.request_sha256,
		"profile_sha256":prepared.worker.profile_sha256,
		"catalog_sha256":prepared.worker.catalog_sha256,
		"worker_sha256":prepared.profile.worker_sha256,
		"backend_sha256":prepared.profile.backend_sha256,
		"native_helpers_sha256":prepared.profile.native_helpers_sha256,
		"response":{"contract_version":hia_contract::CONTRACT_VERSION,
			"request_id":format!("r-{}",sha256(&canonical(&json!({"tool":tool,"arguments":args})).unwrap())),
			"status":"completed","result":result}})
}

#[test]
fn slot_consumer_provider_respects_selected_build_contract() {
	for tool in ["hia_slot_acquire", "hia_slot_invoke", "hia_slot_release"] {
		assert_eq!(
			prepare_request(&config(), tool, arguments(tool), Path::new("/controller")).is_ok(),
			!hia_contract::C703_CONTRACT_SELECTED
		);
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn slot_consumer_repeated_key_binds_same_original_process_and_changed_bytes_conflict() {
	for tool in ["hia_slot_acquire", "hia_slot_invoke", "hia_slot_release"] {
		let original = prepared(tool);
		let replay = prepared(tool);
		assert_eq!(
			original.params.idempotency_key,
			replay.params.idempotency_key
		);
		assert_eq!(original.params.stdin, replay.params.stdin);
		original
			.validate_frozen(tool, &original.worker.arguments)
			.unwrap();
		let mut changed_args = original.worker.arguments.clone();
		if tool == "hia_slot_acquire" {
			changed_args["expected_current"]["epoch"] = json!("2");
		} else {
			changed_args["lease"]["id"] = json!("lease-different");
		}
		let changed = prepare_request(
			&config(),
			tool,
			changed_args.clone(),
			Path::new("/controller"),
		)
		.unwrap();
		assert_eq!(
			changed.params.idempotency_key,
			original.params.idempotency_key
		);
		assert_ne!(changed.params.stdin, original.params.stdin);
		assert!(original.validate_frozen(tool, &changed_args).is_err());
		let mut selected = config();
		selected.hia_worker.as_mut().unwrap().backend_sha256 = "d".repeat(64);
		let changed = prepare_request(
			&selected,
			tool,
			original.worker.arguments.clone(),
			Path::new("/controller"),
		)
		.unwrap();
		assert_eq!(
			changed.params.idempotency_key,
			original.params.idempotency_key
		);
		assert_ne!(
			changed.worker.profile_sha256,
			original.worker.profile_sha256
		);
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn slot_consumer_acquire_result_binds_every_original_version_and_artifact_field() {
	let request = prepared("hia_slot_acquire");
	let valid = report(&request);
	validate_report(&request, &canonical(&valid).unwrap(), 0).unwrap();
	for (path, value) in [
		("/response/request_id", json!("r-unrelated")),
		("/response/result/current_at_acquisition/epoch", json!("2")),
		(
			"/response/result/current_at_acquisition/generation",
			json!("0"),
		),
		("/response/result/lease/slot", json!("another")),
		("/response/result/lease/generation", json!("0")),
		("/response/result/lease/artifact/id", json!("another")),
		(
			"/response/result/lease/artifact/sha256",
			json!("f".repeat(64)),
		),
		(
			"/response/result/lease/artifact/uri",
			json!("hia://artifacts/another"),
		),
	] {
		let mut changed = valid.clone();
		*changed.pointer_mut(path).unwrap() = value;
		hia_contract::validate_output("hia_slot_acquire", &changed["response"]).unwrap();
		assert!(
			validate_report(&request, &canonical(&changed).unwrap(), 0).is_err(),
			"{path}"
		);
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn slot_consumer_invocation_refuses_relabelled_missing_duplicate_or_mutated_captures() {
	let request = prepared("hia_slot_invoke");
	let valid = report(&request);
	validate_report(&request, &canonical(&valid).unwrap(), 0).unwrap();
	for (path, value) in [
		("/response/result/lease/id", json!("different")),
		("/response/result/function", json!("different")),
		("/response/result/buffers/1/argument", json!(0)),
		("/response/result/buffers/1/byte_length", json!(3)),
		(
			"/response/result/buffers/1/artifact/sha256",
			json!("d".repeat(64)),
		),
		("/response/result/values/0", json!(1.0)),
	] {
		let mut changed = valid.clone();
		*changed.pointer_mut(path).unwrap() = value;
		assert!(
			validate_report(&request, &canonical(&changed).unwrap(), 0).is_err(),
			"{path}"
		);
	}
	let mut changed = valid.clone();
	changed["response"]["result"]["buffers"]
		.as_array_mut()
		.unwrap()
		.pop();
	assert!(validate_report(&request, &canonical(&changed).unwrap(), 0).is_err());
	let mut changed = valid;
	changed["response"]["result"]["buffers"][0]["sha256"] = json!("d".repeat(64));
	changed["response"]["result"]["buffers"][0]["artifact"]["sha256"] = json!("d".repeat(64));
	assert!(validate_report(&request, &canonical(&changed).unwrap(), 0).is_err());
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn slot_consumer_abi_refusal_nonzero_core_result_and_unknown_are_distinct() {
	let request = prepared("hia_slot_invoke");
	let mut refused = report(&request);
	refused["response"]["result"]["status"] = json!("abi_rejected");
	refused["response"]["result"]["values"] = json!([]);
	let observation = validate_report(&request, &canonical(&refused).unwrap(), 0).unwrap();
	assert_eq!(observation["result"]["status"], "abi_rejected");
	assert!(observation["result"]["values"]
		.as_array()
		.unwrap()
		.is_empty());
	refused["response"]["result"]["values"] = json!([0]);
	assert!(validate_report(&request, &canonical(&refused).unwrap(), 0).is_err());
	let mut nonzero = report(&request);
	nonzero["response"]["result"]["values"] = json!([7]);
	assert_eq!(
		validate_report(&request, &canonical(&nonzero).unwrap(), 0).unwrap()["result"]["values"],
		json!([7])
	);
	let mut unconfirmed = report(&request);
	unconfirmed["response"]["result"]["termination_confirmed"] = json!(false);
	assert!(validate_report(&request, &canonical(&unconfirmed).unwrap(), 0).is_err());
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn slot_consumer_release_cannot_substitute_another_lease_or_generation() {
	let request = prepared("hia_slot_release");
	let valid = report(&request);
	validate_report(&request, &canonical(&valid).unwrap(), 0).unwrap();
	for (path, value) in [
		("/response/result/lease/id", json!("different")),
		(
			"/response/result/lease/artifact/uri",
			json!("hia://artifacts/different"),
		),
		("/response/result/generation", json!("0")),
	] {
		let mut changed = valid.clone();
		*changed.pointer_mut(path).unwrap() = value;
		assert!(validate_report(&request, &canonical(&changed).unwrap(), 0).is_err());
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn slot_consumer_scope_cannot_turn_scalar_or_compile_only_profiles_into_buffers() {
	let profile = config().hia_worker.unwrap();
	let valid = arguments("hia_slot_invoke");
	validate_slot_consumer_request_scope("hia_slot_invoke", &valid, &profile).unwrap();
	for field in [
		"selfhost_compiler_manifest",
		"selfhost_delivery_profile",
		"selfhost_execution_profile",
	] {
		let mut encoded = serde_json::to_value(&profile).unwrap();
		encoded[field] = json!("selected-existing-scalar-scope");
		let changed: HiaWorkerProfile = serde_json::from_value(encoded).unwrap();
		assert!(
			validate_slot_consumer_request_scope("hia_slot_invoke", &valid, &changed).is_err(),
			"{field}"
		);
	}
	let mut fractional = valid.clone();
	fractional["arguments"][2]["byte_length"] = json!(64.0);
	assert!(
		validate_slot_consumer_request_scope("hia_slot_invoke", &fractional, &profile).is_err()
	);
	let mut overflow = arguments("hia_slot_acquire");
	overflow["expected_current"]["epoch"] = json!("18446744073709551616");
	assert!(validate_slot_consumer_request_scope("hia_slot_acquire", &overflow, &profile).is_err());
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn slot_consumer_bounded_window_preserves_original_worker_request_limit() {
	assert_eq!(MAX_WORKER_BYTES, 512 * 1024);
	let mut input = arguments("hia_slot_invoke");
	input["arguments"] = json!([
		{"bytes_hex":"00".repeat(64 + 32 * 1024)},
		{"bytes_hex":"00".repeat(64 * 1024)},
		{"bytes_hex":"00".repeat(64)}
	]);
	let prepared = prepare_request(
		&config(),
		"hia_slot_invoke",
		input.clone(),
		Path::new("/controller"),
	)
	.unwrap();
	assert!(prepared.params.stdin.as_ref().unwrap().len() < MAX_WORKER_BYTES / 2);
	input["arguments"][1] = json!({"bytes_hex":"00".repeat(1024 * 1024)});
	assert!(prepare_request(
		&config(),
		"hia_slot_invoke",
		input,
		Path::new("/controller")
	)
	.is_err());
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn slot_consumer_unknown_original_job_stays_unknown_with_the_exact_same_operation() {
	let request = prepared("hia_slot_invoke");
	let raw = json!({"job":{"id":"original-job","host":request.params.host,
		"idempotency_key":request.params.idempotency_key,"launch_state":"launch_unknown",
		"request_digest":super::super::runtime::jobs::request_digest(&request.params).unwrap()}});
	let original = operation(&request, &raw).unwrap();
	let response = incomplete_observation_with_contract(
		ContractView::current(),
		&request,
		original.clone(),
		&raw,
	)
	.unwrap();
	assert_eq!(response["status"], "unknown");
	assert_eq!(response["operation"], original);
	assert_eq!(response["error"]["retry_action"], "observe_original");
	assert!(response.get("result").is_none());
	let mut changed = raw;
	changed["job"]["request_digest"] = json!("e".repeat(64));
	assert!(operation(&request, &changed).is_err());
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn slot_consumer_catalog_upgrade_preserves_complete_ebe67_original_owner() {
	let (config, owner) = retained_tests::fixture_for_catalog(
		Path::new("/synthetic/consumer-controller"),
		"historical payload",
		hia_contract::RETAINED_EBE67_SHA256,
	);
	let before = canonical(&serde_json::to_value(&owner).unwrap()).unwrap();
	let view = owner
		.observe_retained("hia_artifact", &owner.transport_arguments, &config)
		.unwrap();
	assert!(!view.is_current());
	assert!(view.permits_scalar_call_execution_profiles());
	assert_eq!(view.sha256(), hia_contract::RETAINED_EBE67_SHA256);
	assert!(owner.validate().is_err());
	assert_eq!(retained_operation(&owner)["job_id"], owner.job_id);
	let mut changed = owner.transport_arguments.clone();
	changed["catalog_sha256"] = json!(hia_contract::catalog_sha256());
	assert!(owner
		.observe_retained("hia_artifact", &changed, &config)
		.is_err());
	assert_eq!(
		canonical(&serde_json::to_value(&owner).unwrap()).unwrap(),
		before
	);
}
