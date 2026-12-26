// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Discovery observation identity and response binding; synthetic protocol controls.

use super::*;

fn config() -> RuntimeConfig {
	serde_json::from_value(json!({
		"state_dir":"/controller/state","hosts":{"worker":{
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

fn prepare(arguments: Value) -> PreparedRequest {
	prepare_request(
		&config(),
		"hia_describe",
		arguments,
		Path::new("/controller"),
	)
	.unwrap()
}

fn report(request: &PreparedRequest) -> Value {
	let mut response = json!({
		"contract_version":hia_contract::CONTRACT_VERSION,"request_id":"discovery-result",
		"status":"completed","result":{
			"catalog_sha256":request.profile.catalog_sha256,
			"manifest":{"id":"manifest","sha256":"c".repeat(64),"uri":"hia://artifacts/manifest"},
			"language_catalogs":[],"backend_profiles":[],"artifact_profiles":[],
			"resources":[],"next_cursor":null
		}
	});
	if let Some(key) = request.worker.arguments.get("observation_key") {
		response["result"]["observation_key"] = key.clone();
	}
	json!({
		"schema":"hia-agent-worker-report-v1","tool":"hia_describe","complete":true,
		"request_sha256":request.worker.request_sha256,
		"profile_sha256":request.worker.profile_sha256,
		"catalog_sha256":request.worker.catalog_sha256,
		"worker_sha256":request.profile.worker_sha256,
		"backend_sha256":request.profile.backend_sha256,
		"native_helpers_sha256":selected_native_helpers_sha256(&request.profile).unwrap(),
		"response":response
	})
}

#[test]
fn hia_build_contract_discovery_without_key_keeps_original_payload_identity() {
	let arguments = json!({"section":"manifest"});
	let first = prepare(arguments.clone());
	let replay = prepare(arguments.clone());
	assert_eq!(first.params.idempotency_key, replay.params.idempotency_key);
	assert_eq!(first.params.stdin, replay.params.stdin);
	assert_eq!(
		mutation_owner_key("hia_describe", &arguments).unwrap(),
		None
	);
	let original_identity = json!({
		"tool":"hia_describe","readonly_request_sha256":first.worker.request_sha256
	});
	assert_eq!(
		first.params.idempotency_key,
		Some(format!(
			"hia-agent-{}",
			sha256(&canonical(&original_identity).unwrap())
		))
	);
	first.validate_frozen("hia_describe", &arguments).unwrap();
	let changed = prepare(json!({"section":"language"}));
	assert_ne!(first.params.idempotency_key, changed.params.idempotency_key);
	validate_report(&first, &canonical(&report(&first)).unwrap(), 0).unwrap();
}

#[test]
fn hia_build_contract_discovery_key_is_not_admitted_by_c703() {
	let request = prepare_request(
		&config(),
		"hia_describe",
		json!({"section":"manifest","observation_key":"fresh"}),
		Path::new("/controller"),
	);
	assert_eq!(request.is_ok(), !hia_contract::C703_CONTRACT_SELECTED);
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn explicit_discovery_retry_keeps_owner_and_new_key_selects_fresh_observation() {
	let args = json!({"section":"manifest","observation_key":"observe-1"});
	let first = prepare(args.clone());
	let replay = prepare(args.clone());
	assert_eq!(first.params.idempotency_key, replay.params.idempotency_key);
	assert_eq!(first.worker.request_sha256, replay.worker.request_sha256);
	assert_eq!(first.params.stdin, replay.params.stdin);
	assert_eq!(
		first.params.idempotency_key,
		mutation_owner_key("hia_describe", &args).unwrap()
	);
	first.validate_frozen("hia_describe", &args).unwrap();
	let fresh = prepare(json!({"section":"manifest","observation_key":"observe-2"}));
	assert_ne!(first.params.idempotency_key, fresh.params.idempotency_key);
	assert_ne!(first.worker.request_sha256, fresh.worker.request_sha256);
	assert!(first
		.validate_frozen("hia_describe", &fresh.worker.arguments)
		.is_err());
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn explicit_discovery_key_conflicts_on_changed_payload_or_profile_without_new_owner() {
	let first = prepare(json!({"section":"manifest","observation_key":"observe-1"}));
	for changed_args in [
		json!({"section":"language","observation_key":"observe-1"}),
		json!({"section":"manifest","observation_key":"observe-1","cursor":"page-2"}),
		json!({"section":"manifest","observation_key":"observe-1","max_bytes":512}),
	] {
		let changed = prepare(changed_args.clone());
		assert_eq!(first.params.idempotency_key, changed.params.idempotency_key);
		assert_ne!(
			super::super::runtime::jobs::request_digest(&first.params).unwrap(),
			super::super::runtime::jobs::request_digest(&changed.params).unwrap()
		);
		assert!(first
			.validate_frozen("hia_describe", &changed_args)
			.is_err());
	}
	let mut changed_config = config();
	changed_config.hia_worker.as_mut().unwrap().worker_sha256 = "d".repeat(64);
	let changed = prepare_request(
		&changed_config,
		"hia_describe",
		first.worker.arguments.clone(),
		Path::new("/controller"),
	)
	.unwrap();
	assert_eq!(first.params.idempotency_key, changed.params.idempotency_key);
	assert_ne!(
		super::super::runtime::jobs::request_digest(&first.params).unwrap(),
		super::super::runtime::jobs::request_digest(&changed.params).unwrap()
	);
	assert_ne!(first.params.stdin, changed.params.stdin);
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn completed_discovery_cannot_omit_substitute_or_invent_its_observation_key() {
	let first = prepare(json!({"section":"manifest","observation_key":"observe-1"}));
	let original = report(&first);
	validate_report(&first, &canonical(&original).unwrap(), 0).unwrap();
	for key in [None, Some(json!("other-key"))] {
		let mut changed = original.clone();
		if let Some(key) = key {
			changed["response"]["result"]["observation_key"] = key;
		} else {
			changed["response"]["result"]
				.as_object_mut()
				.unwrap()
				.remove("observation_key");
		}
		// Each value has a valid output shape: the binding must reject it.
		hia_contract::validate_output("hia_describe", &changed["response"]).unwrap();
		assert!(validate_report(&first, &canonical(&changed).unwrap(), 0)
			.unwrap_err()
			.to_string()
			.contains("observation_key"));
	}
	let legacy = prepare(json!({"section":"manifest"}));
	let mut unsolicited = report(&legacy);
	unsolicited["response"]["result"]["observation_key"] = json!("unrequested");
	hia_contract::validate_output("hia_describe", &unsolicited["response"]).unwrap();
	assert!(
		validate_report(&legacy, &canonical(&unsolicited).unwrap(), 0)
			.unwrap_err()
			.to_string()
			.contains("observation_key")
	);
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn discovery_key_preserves_terminal_rejection_without_claiming_a_snapshot() {
	let request = prepare(json!({"section":"manifest","observation_key":"observe-1"}));
	let mut rejected = report(&request);
	rejected["response"] = json!({
		"contract_version":hia_contract::CONTRACT_VERSION,"request_id":"rejected-observation",
		"status":"rejected","error":{"code":"HIA_INPUT","phase":"validation",
			"message":"Unsupported selection","retry_action":"correct_input","details_artifact":null}
	});
	validate_report(&request, &canonical(&rejected).unwrap(), 0).unwrap();
}

#[cfg(not(hia_c703_native_contract))]
fn captured_predecessor(mut request: PreparedRequest, digest: &str) -> PreparedRequest {
	// Construct complete original bytes for a predecessor; no current admission
	// or live Worker is claimed by this synthetic retention control.
	request.profile.catalog_sha256 = digest.into();
	request.worker.catalog_sha256 = digest.into();
	request.worker.profile_sha256 =
		sha256(&canonical(&serde_json::to_value(&request.profile).unwrap()).unwrap());
	let body = json!({
		"schema":request.worker.schema,"tool":request.worker.tool,
		"arguments":request.worker.arguments,"profile_sha256":request.worker.profile_sha256,
		"catalog_sha256":digest
	});
	request.worker.request_sha256 = sha256(&canonical(&body).unwrap());
	let identity = json!({
		"tool":"hia_describe","readonly_request_sha256":request.worker.request_sha256
	});
	let key = format!("hia-agent-{}", sha256(&canonical(&identity).unwrap()));
	request.params = process_params(
		&request.profile,
		&request.worker,
		&sha256(&canonical(&request.worker.arguments).unwrap()),
		&key,
	)
	.unwrap();
	request
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn retained_82f8_module_observations_preserve_all_five_original_profiles_without_admission() {
	let retained = ContractView::for_retained_owner(hia_contract::RETAINED_82F8_SHA256).unwrap();
	for selected in [
		SelfhostModuleProfile::ClassicV9ObjectDevelopmentV1,
		SelfhostModuleProfile::ClassicV9NativeCoreObjectDevelopmentV1,
		SelfhostModuleProfile::ClassicV9GenerationalObjectDevelopmentV1,
		SelfhostModuleProfile::ClassicV9GenerationalNativeCoreObjectDevelopmentV1,
		SelfhostModuleProfile::ClassicV9GenerationalNativeJsonCoreObjectDevelopmentV1,
	] {
		let mut selected_config = config();
		selected_config
			.hosts
			.get_mut("worker")
			.unwrap()
			.execution_mode = super::super::runtime::config::ExecutionMode::Operator;
		let profile = selected_config.hia_worker.as_mut().unwrap();
		profile.selfhost_module_profile = Some(selected);
		profile.selfhost_compiler_manifest = Some("/srv/install/module.json".into());
		profile.selfhost_compiler_sha256 = Some("d".repeat(64));
		if !matches!(
			selected,
			SelfhostModuleProfile::ClassicV9ObjectDevelopmentV1
				| SelfhostModuleProfile::ClassicV9GenerationalObjectDevelopmentV1
		) {
			profile.selfhost_module_native_helpers_sha256 = Some("e".repeat(64));
		}
		let request = prepare_request(
			&selected_config,
			"hia_describe",
			json!({"section":"manifest"}),
			Path::new("/controller"),
		)
		.unwrap();
		let original = captured_predecessor(request.clone(), hia_contract::RETAINED_82F8_SHA256);
		original
			.validate_frozen_with_contract("hia_describe", &original.worker.arguments, retained)
			.unwrap();
		assert!(original
			.validate_frozen("hia_describe", &original.worker.arguments)
			.is_err());
		let bytes = canonical(&report(&original)).unwrap();
		validate_report_with_contract(retained, &original, &bytes, 0).unwrap();
		assert!(validate_report(&original, &bytes, 0).is_err());
		selected_config.hia_worker = Some(original.profile.clone());
		assert!(prepare_request(
			&selected_config,
			"hia_describe",
			original.worker.arguments.clone(),
			Path::new("/controller")
		)
		.is_err());
		let older = captured_predecessor(request, hia_contract::RETAINED_28673_SHA256);
		let older_contract =
			ContractView::for_retained_owner(hia_contract::RETAINED_28673_SHA256).unwrap();
		assert!(older
			.validate_frozen_with_contract("hia_describe", &older.worker.arguments, older_contract)
			.unwrap_err()
			.to_string()
			.contains("historical HIA owner"));
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn retained_catalogues_cannot_acquire_capacity_v96_module_profiles() {
	for selection in [
		SelfhostModuleProfile::ClassicV9CapacityV96ObjectDevelopmentV1,
		SelfhostModuleProfile::ClassicV9CapacityV96NativeCoreObjectDevelopmentV1,
	] {
		let mut selected = config();
		selected.hosts.get_mut("worker").unwrap().execution_mode =
			super::super::runtime::config::ExecutionMode::Operator;
		let profile = selected.hia_worker.as_mut().unwrap();
		profile.selfhost_module_profile = Some(selection);
		profile.selfhost_compiler_manifest = Some("/srv/install/module.json".into());
		profile.selfhost_compiler_sha256 = Some("d".repeat(64));
		if selection == SelfhostModuleProfile::ClassicV9CapacityV96NativeCoreObjectDevelopmentV1 {
			profile.selfhost_module_native_helpers_sha256 = Some("e".repeat(64));
		}
		let request = prepare_request(
			&selected,
			"hia_describe",
			json!({"section":"manifest"}),
			Path::new("/controller"),
		)
		.unwrap();
		request
			.validate_frozen("hia_describe", &request.worker.arguments)
			.unwrap();
		validate_report(&request, &canonical(&report(&request)).unwrap(), 0).unwrap();
		for digest in [
			hia_contract::RETAINED_61325_SHA256,
			hia_contract::RETAINED_28673_SHA256,
			hia_contract::RETAINED_82F8_SHA256,
		] {
			let historical = captured_predecessor(request.clone(), digest);
			let retained = ContractView::for_retained_owner(digest).unwrap();
			assert!(!retained.is_current());
			let error = historical
				.validate_frozen_with_contract(
					"hia_describe",
					&historical.worker.arguments,
					retained,
				)
				.unwrap_err();
			assert!(error.to_string().contains("capacity-v96 module selection"));
			assert!(validate_report_with_contract(
				retained,
				&historical,
				&canonical(&report(&historical)).unwrap(),
				0,
			)
			.unwrap_err()
			.to_string()
			.contains("capacity-v96 module selection"));
		}
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn retained_catalogues_cannot_acquire_capacity_v97_module_profiles() {
	for selection in [
		SelfhostModuleProfile::ClassicV9CapacityV97ObjectDevelopmentV1,
		SelfhostModuleProfile::ClassicV9CapacityV97NativeCoreObjectDevelopmentV1,
	] {
		let mut selected = config();
		selected.hosts.get_mut("worker").unwrap().execution_mode =
			super::super::runtime::config::ExecutionMode::Operator;
		let profile = selected.hia_worker.as_mut().unwrap();
		profile.selfhost_module_profile = Some(selection);
		profile.selfhost_compiler_manifest = Some("/srv/install/module.json".into());
		profile.selfhost_compiler_sha256 = Some("d".repeat(64));
		if selection == SelfhostModuleProfile::ClassicV9CapacityV97NativeCoreObjectDevelopmentV1 {
			profile.selfhost_module_native_helpers_sha256 = Some("e".repeat(64));
		}
		let request = prepare_request(
			&selected,
			"hia_describe",
			json!({"section":"manifest"}),
			Path::new("/controller"),
		)
		.unwrap();
		request
			.validate_frozen("hia_describe", &request.worker.arguments)
			.unwrap();
		validate_report(&request, &canonical(&report(&request)).unwrap(), 0).unwrap();
		for digest in [
			hia_contract::RETAINED_61325_SHA256,
			hia_contract::RETAINED_28673_SHA256,
			hia_contract::RETAINED_82F8_SHA256,
		] {
			let historical = captured_predecessor(request.clone(), digest);
			let retained = ContractView::for_retained_owner(digest).unwrap();
			assert!(!retained.is_current());
			let error = historical
				.validate_frozen_with_contract(
					"hia_describe",
					&historical.worker.arguments,
					retained,
				)
				.unwrap_err();
			assert!(error.to_string().contains("capacity-v97 module selection"));
			assert!(validate_report_with_contract(
				retained,
				&historical,
				&canonical(&report(&historical)).unwrap(),
				0,
			)
			.unwrap_err()
			.to_string()
			.contains("capacity-v97 module selection"));
		}
	}
}
