// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Keyed observation ownership and hostile slot-response boundary regressions.
#![cfg(not(any(hia_c703_native_contract, hia_native_collection_contract)))]

use super::*;

fn config() -> RuntimeConfig {
	serde_json::from_value(json!({
		"state_dir":"/controller/state",
		"hosts":{"worker":{
			"ssh_target":"configured-worker","remote_state_dir":"/srv/jobs","platform":"linux",
			"allow_execute":true,"allow_write":true,
			"allowed_read_path_prefixes":["/srv","/usr/bin"],
			"allowed_write_path_prefixes":["/srv/hia-state"],
			"allowed_cwd_prefixes":["/srv/hepta"]
		}},
		"hia_worker":{
			"host":"worker","python_executable":"/usr/bin/python3",
			"working_directory":"/srv/hepta","state_root":"/srv/hia-state",
			"artifact_roots":["/srv/inputs"],"worker_sha256":"a".repeat(64),
			"backend_sha256":"b".repeat(64),"catalog_sha256":hia_contract::catalog_sha256(),
			"timeout_seconds":120,"memory_max_bytes":1073741824_u64
		}
	}))
	.unwrap()
}

fn arguments(key: &str, slot: &str) -> Value {
	json!({"catalog_sha256":hia_contract::catalog_sha256(),"request_key":key,"target_slot":slot})
}

fn prepared(key: &str, slot: &str) -> PreparedRequest {
	prepare_request(
		&config(),
		"hia_slot_status",
		arguments(key, slot),
		Path::new("/controller"),
	)
	.unwrap()
}

fn report(request: &PreparedRequest) -> Value {
	let mut value = json!({
		"schema":"hia-agent-worker-report-v1","tool":"hia_slot_status",
		"request_sha256":request.worker.request_sha256,
		"profile_sha256":request.worker.profile_sha256,
		"catalog_sha256":request.worker.catalog_sha256,
		"worker_sha256":request.profile.worker_sha256,
		"backend_sha256":request.profile.backend_sha256,"complete":true,
		"response":{
			"contract_version":hia_contract::CONTRACT_VERSION,
			"request_id":"slot-status-1","status":"completed",
			"result":{
				"catalog_sha256":request.worker.catalog_sha256,
				"request_key":request.worker.arguments["request_key"],
				"target_slot":request.worker.arguments["target_slot"],
				"present":false,"current":{"generation":"0","epoch":"0"},
				"active_artifact":null,"context":null,"in_flight_leases":0,
				"snapshot_is_adoption_authority":false,
				"native_observation":{"observation_scope":"original_request","journal":null,
					"slot_ledger":null,"is_formal_proof":false,"execution_authority_granted":false}
			}
		}
	});
	if let Some(bundle) = &request.profile.native_helpers_sha256 {
		value["native_helpers_sha256"] = json!(bundle);
	}
	value
}

#[test]
fn keyed_slot_observations_recover_the_original_owner_and_new_keys_select_fresh_owners() {
	let first = prepared("observe-1", "main");
	let replay = prepared("observe-1", "main");
	assert_eq!(first.params.idempotency_key, replay.params.idempotency_key);
	assert_eq!(first.worker.request_sha256, replay.worker.request_sha256);
	assert_eq!(first.params.stdin, replay.params.stdin);
	assert_eq!(
		mutation_owner_key("hia_slot_status", &first.worker.arguments).unwrap(),
		first.params.idempotency_key
	);
	first
		.validate_frozen("hia_slot_status", &first.worker.arguments)
		.unwrap();

	let fresh = prepared("observe-2", "main");
	assert_ne!(first.params.idempotency_key, fresh.params.idempotency_key);
	let changed_slot = prepared("observe-1", "other");
	assert_eq!(
		first.params.idempotency_key,
		changed_slot.params.idempotency_key
	);
	assert_ne!(
		super::super::runtime::jobs::request_digest(&first.params).unwrap(),
		super::super::runtime::jobs::request_digest(&changed_slot.params).unwrap()
	);
	assert!(first
		.validate_frozen("hia_slot_status", &changed_slot.worker.arguments)
		.is_err());
}

#[test]
fn slot_observation_cannot_fall_back_to_a_readonly_hash_identity() {
	let mut unkeyed = arguments("observe-1", "main");
	unkeyed.as_object_mut().unwrap().remove("request_key");
	assert!(prepare_request(
		&config(),
		"hia_slot_status",
		unkeyed,
		Path::new("/controller")
	)
	.is_err());

	let mut stale = arguments("observe-1", "main");
	stale["catalog_sha256"] = json!(hia_contract::RETAINED_ECBA_SHA256);
	assert!(prepare_request(
		&config(),
		"hia_slot_status",
		stale,
		Path::new("/controller")
	)
	.is_err());
}

#[test]
fn completed_slot_snapshots_bind_catalogue_key_and_target_beyond_the_schema() {
	let request = prepared("observe-1", "main");
	let original = report(&request);
	validate_report(&request, &serde_json::to_vec(&original).unwrap(), 0).unwrap();
	for (field, value) in [
		("catalog_sha256", json!("f".repeat(64))),
		("request_key", json!("observe-other")),
		("target_slot", json!("other")),
	] {
		let mut changed = original.clone();
		changed["response"]["result"][field] = value;
		hia_contract::validate_output("hia_slot_status", &changed["response"]).unwrap();
		assert!(
			validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err(),
			"{field}"
		);
	}
}

#[test]
fn malformed_slot_state_does_not_become_a_completed_absence_or_activation_authority() {
	let request = prepared("observe-1", "main");
	let original = report(&request);
	for (field, value) in [
		("present", json!(true)),
		(
			"current",
			json!({"generation":"0","epoch":"18446744073709551616"}),
		),
		("in_flight_leases", json!(18446744073709551616.0)),
		("snapshot_is_adoption_authority", json!(true)),
	] {
		let mut changed = original.clone();
		changed["response"]["result"][field] = value;
		assert!(
			validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err(),
			"{field}"
		);
	}
}

fn typed_config() -> RuntimeConfig {
	let mut config = config();
	let profile = config.hia_worker.as_mut().unwrap();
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
	config
}

#[test]
fn typed_workspace_keeps_its_existing_slot_observation_refusal() {
	let selected = typed_config();
	selected.validate().unwrap();
	let error = prepare_request(
		&selected,
		"hia_slot_status",
		arguments("observe-1", "main"),
		Path::new("/controller"),
	)
	.err()
	.unwrap();
	assert!(error
		.to_string()
		.contains("does not admit slot observation"));
	let ordinary = prepared("observe-1", "main");
	assert!(validate_result_bindings(
		"hia_slot_status",
		&ordinary.worker.arguments,
		&report(&ordinary)["response"],
		selected.hia_worker.as_ref().unwrap()
	)
	.is_err());
}

#[test]
fn retained_ecba_typed_owner_uses_its_original_capability_without_new_admission() {
	let mut profile = typed_config().hia_worker.unwrap();
	profile.catalog_sha256 = hia_contract::RETAINED_ECBA_SHA256.to_owned();
	let arguments = json!({
		"catalog_sha256":profile.catalog_sha256,
		"request_key":"original-typed-candidate",
		"context":{"id":"context","sha256":"c".repeat(64)},
		"change":{"kind":"import","format":"core-workspace-json.v1",
			"source":{"id":"source","sha256":"d".repeat(64),"uri":"hia://artifacts/source"}}
	});
	let profile_sha256 = sha256(&canonical(&serde_json::to_value(&profile).unwrap()).unwrap());
	let body = json!({"schema":"hia-agent-worker-request-v1","tool":"hia_candidate",
		"arguments":arguments,"profile_sha256":profile_sha256,"catalog_sha256":profile.catalog_sha256});
	let worker = WorkerRequest {
		schema: "hia-agent-worker-request-v1".into(),
		tool: "hia_candidate".into(),
		arguments: arguments.clone(),
		request_sha256: sha256(&canonical(&body).unwrap()),
		profile_sha256,
		catalog_sha256: profile.catalog_sha256.clone(),
	};
	let key = mutation_owner_key("hia_candidate", &arguments)
		.unwrap()
		.unwrap();
	let params = process_params(
		&profile,
		&worker,
		&sha256(&canonical(&arguments).unwrap()),
		&key,
	)
	.unwrap();
	let original = PreparedRequest {
		params,
		worker,
		profile,
	};
	let retained = ContractView::for_retained_owner(hia_contract::RETAINED_ECBA_SHA256).unwrap();
	original
		.validate_frozen_with_contract("hia_candidate", &arguments, retained)
		.unwrap();
	assert!(original
		.validate_frozen("hia_candidate", &arguments)
		.is_err());
	let mut fresh = config();
	fresh.hia_worker = Some(original.profile.clone());
	assert!(prepare_request(&fresh, "hia_candidate", arguments, Path::new("/controller")).is_err());
}

fn selected_native_request(selfhost_execution: bool) -> PreparedRequest {
	let mut selected = config();
	let profile = selected.hia_worker.as_mut().unwrap();
	profile.native_helpers_manifest = Some("/srv/native/helpers.json".into());
	profile.native_helpers_sha256 = Some("8".repeat(64));
	if selfhost_execution {
		profile.selfhost_compiler_manifest = Some("/srv/native/compiler.json".into());
		profile.selfhost_compiler_sha256 = Some("9".repeat(64));
		profile.selfhost_delivery_profile = Some(SELFHOST_SCALAR_SHARED_DELIVERY.into());
		profile.selfhost_execution_profile = Some(SELFHOST_SCALAR_SHARED_EXECUTION.into());
	}
	selected.validate().unwrap();
	prepare_request(
		&selected,
		"hia_slot_status",
		arguments("native-observe-1", "main"),
		Path::new("/controller"),
	)
	.unwrap()
}

fn native_observation(request: &PreparedRequest, journal: bool, ledger: bool) -> Value {
	let mut binding = json!({"tool":"hia_slot_status","arguments":request.worker.arguments});
	if request.profile.selfhost_execution_profile.is_some() {
		binding["selfhost_execution_backend"] = json!(request.profile.backend_sha256);
	}
	let journal = if journal {
		json!({"schema":"hepta.hia.agent-journal-native.v2",
			"manifest_sha256":"1".repeat(64),"source_sha256":"2".repeat(64),
			"image_sha256":"3".repeat(64),"tool_ordinal":13,"stage":5,"action":1,
			"state_sha256":"4".repeat(64),"request_digest":sha256(&canonical(&binding).unwrap())})
	} else {
		Value::Null
	};
	let slot_ledger = if ledger {
		json!({"schema":"hepta.hia.slot-ledger-native.v1",
			"manifest_sha256":"5".repeat(64),"source_sha256":"6".repeat(64),
			"image_sha256":"7".repeat(64),"opcode":2,"receipt_sha256":"a".repeat(64)})
	} else {
		Value::Null
	};
	json!({"observation_scope":"original_request","journal":journal,"slot_ledger":slot_ledger,
		"is_formal_proof":false,"execution_authority_granted":false})
}

#[test]
fn native_slot_observations_require_selected_bundle_and_original_journal_binding() {
	let unselected = prepared("native-observe-1", "main");
	let mut forged = report(&unselected);
	for (journal, ledger) in [(true, false), (false, true), (true, true)] {
		forged["response"]["result"]["native_observation"] =
			native_observation(&unselected, journal, ledger);
		hia_contract::validate_output("hia_slot_status", &forged["response"]).unwrap();
		assert!(validate_report(&unselected, &serde_json::to_vec(&forged).unwrap(), 0).is_err());
	}

	let request = selected_native_request(false);
	let mut original = report(&request);
	// The pinned bundle can select either member or only another helper.
	// Missing members never imply a native entry or a fallback qualification.
	for (journal, ledger) in [(false, false), (true, false), (false, true), (true, true)] {
		original["response"]["result"]["native_observation"] =
			native_observation(&request, journal, ledger);
		validate_report(&request, &serde_json::to_vec(&original).unwrap(), 0).unwrap();
	}
	for digest in ["f".repeat(64), request.worker.request_sha256.clone()] {
		let mut changed = original.clone();
		changed["response"]["result"]["native_observation"]["journal"]["request_digest"] =
			json!(digest);
		hia_contract::validate_output("hia_slot_status", &changed["response"]).unwrap();
		assert!(validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err());
	}
	let mut foreign_bundle = original;
	foreign_bundle["native_helpers_sha256"] = json!("0".repeat(64));
	assert!(validate_report(&request, &serde_json::to_vec(&foreign_bundle).unwrap(), 0).is_err());
}

#[test]
fn native_slot_journal_digest_preserves_selected_selfhost_execution_backend() {
	let request = selected_native_request(true);
	let mut original = report(&request);
	original["response"]["result"]["native_observation"] = native_observation(&request, true, true);
	validate_report(&request, &serde_json::to_vec(&original).unwrap(), 0).unwrap();
	for binding in [
		json!({"tool":"hia_slot_status","arguments":request.worker.arguments}),
		json!({"tool":"hia_slot_status","arguments":request.worker.arguments,
			"selfhost_execution_backend":"f".repeat(64)}),
	] {
		let mut changed = original.clone();
		changed["response"]["result"]["native_observation"]["journal"]["request_digest"] =
			json!(sha256(&canonical(&binding).unwrap()));
		hia_contract::validate_output("hia_slot_status", &changed["response"]).unwrap();
		assert!(validate_report(&request, &serde_json::to_vec(&changed).unwrap(), 0).is_err());
	}
}
