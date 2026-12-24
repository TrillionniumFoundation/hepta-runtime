// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Discovery observation identity and response binding; synthetic protocol controls.
//! New current admission and retained observations keep independent catalog bindings.

use super::*;

#[cfg(not(hia_c703_native_contract))]
const REVIEWED_CURRENT_CATALOG_SHA256: &str =
	"f8db4c9da2e5a2ee4d647df29bb145048e983423b2c846fa1cd25ecf2213e171";
#[cfg(not(hia_c703_native_contract))]
const REVIEWED_CURRENT_CATALOG_BYTES: usize = 679909;
#[cfg(not(hia_c703_native_contract))]
const ORIGINAL_B0_CATALOG_SHA256: &str =
	"12d7fa73c34905f52f8cb6b96e9830b2b71cbb19331166510af5d6bd17f650bd";

#[cfg(not(hia_c703_native_contract))]
fn require_current_observation_catalog() {
	// This expected pair is copied from the independently captured Core catalog.
	// It is never inferred from the request or response under validation.
	assert_eq!(
		hia_contract::CATALOG_BYTES.len(),
		REVIEWED_CURRENT_CATALOG_BYTES
	);
	assert_eq!(
		hia_contract::catalog_sha256(),
		REVIEWED_CURRENT_CATALOG_SHA256
	);
	assert_ne!(hia_contract::catalog_sha256(), ORIGINAL_B0_CATALOG_SHA256);
	let input = Value::Object((*hia_contract::input_schema("hia_describe")).clone());
	let output = Value::Object((*hia_contract::output_schema("hia_describe")).clone());
	assert_eq!(
		input["properties"]["observation_key"],
		json!({"type":"string","pattern":"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,191}$",
			"description":"One explicit read-only observation. ASCII identifier, 1-192 characters; no whitespace. Reuse only for an identical retry."})
	);
	assert_eq!(
		output["properties"]["result"]["properties"]["observation_key"],
		json!({"type":"string","pattern":"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,191}$"})
	);
}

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
	if hia_contract::C703_CONTRACT_SELECTED {
		assert!(ContractView::for_retained_owner(hia_contract::RETAINED_E2F_SHA256).is_err());
		assert!(ContractView::for_retained_owner(hia_contract::RETAINED_12D_SHA256).is_err());
	}
	#[cfg(not(hia_c703_native_contract))]
	{
		require_current_observation_catalog();
		let request = request.unwrap();
		request
			.validate_frozen("hia_describe", &request.worker.arguments)
			.unwrap();
		validate_report(&request, &canonical(&report(&request)).unwrap(), 0).unwrap();
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn explicit_discovery_retry_keeps_owner_and_new_key_selects_fresh_observation() {
	let retained = retained_e2f();
	let args = json!({"section":"manifest","observation_key":"observe-1"});
	let first = captured_e2f(&config(), args.clone());
	let replay = captured_e2f(&config(), args.clone());
	assert_eq!(first.params.idempotency_key, replay.params.idempotency_key);
	assert_eq!(first.worker.request_sha256, replay.worker.request_sha256);
	assert_eq!(first.params.stdin, replay.params.stdin);
	assert_eq!(
		first.params.idempotency_key,
		mutation_owner_key("hia_describe", &args).unwrap()
	);
	first
		.validate_frozen_with_contract("hia_describe", &args, retained)
		.unwrap();
	let fresh = captured_e2f(
		&config(),
		json!({"section":"manifest","observation_key":"observe-2"}),
	);
	assert_ne!(first.params.idempotency_key, fresh.params.idempotency_key);
	assert_ne!(first.worker.request_sha256, fresh.worker.request_sha256);
	assert!(first
		.validate_frozen_with_contract("hia_describe", &fresh.worker.arguments, retained)
		.is_err());
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn explicit_discovery_key_conflicts_on_changed_payload_or_profile_without_new_owner() {
	let retained = retained_e2f();
	let first = captured_e2f(
		&config(),
		json!({"section":"manifest","observation_key":"observe-1"}),
	);
	for changed_args in [
		json!({"section":"language","observation_key":"observe-1"}),
		json!({"section":"manifest","observation_key":"observe-1","cursor":"page-2"}),
		json!({"section":"manifest","observation_key":"observe-1","max_bytes":512}),
	] {
		let changed = captured_e2f(&config(), changed_args.clone());
		assert_eq!(first.params.idempotency_key, changed.params.idempotency_key);
		assert_ne!(
			super::super::runtime::jobs::request_digest(&first.params).unwrap(),
			super::super::runtime::jobs::request_digest(&changed.params).unwrap()
		);
		assert!(first
			.validate_frozen_with_contract("hia_describe", &changed_args, retained)
			.is_err());
	}
	let mut changed_config = config();
	changed_config.hia_worker.as_mut().unwrap().worker_sha256 = "d".repeat(64);
	let changed = captured_e2f(&changed_config, first.worker.arguments.clone());
	changed
		.validate_frozen_with_contract("hia_describe", &changed.worker.arguments, retained)
		.unwrap();
	assert_eq!(first.params.idempotency_key, changed.params.idempotency_key);
	assert_ne!(
		super::super::runtime::jobs::request_digest(&first.params).unwrap(),
		super::super::runtime::jobs::request_digest(&changed.params).unwrap()
	);
	assert_ne!(first.params.stdin, changed.params.stdin);
	assert!(validate_report_with_contract(
		retained,
		&first,
		&canonical(&report(&changed)).unwrap(),
		0
	)
	.is_err());
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn completed_discovery_cannot_omit_substitute_or_invent_its_observation_key() {
	let retained = retained_e2f();
	let first = captured_e2f(
		&config(),
		json!({"section":"manifest","observation_key":"observe-1"}),
	);
	let original = report(&first);
	validate_report_with_contract(retained, &first, &canonical(&original).unwrap(), 0).unwrap();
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
		retained
			.validate_output("hia_describe", &changed["response"])
			.unwrap();
		assert!(
			validate_report_with_contract(retained, &first, &canonical(&changed).unwrap(), 0)
				.unwrap_err()
				.to_string()
				.contains("observation_key")
		);
	}
	let legacy = captured_e2f(&config(), json!({"section":"manifest"}));
	let mut unsolicited = report(&legacy);
	unsolicited["response"]["result"]["observation_key"] = json!("unrequested");
	retained
		.validate_output("hia_describe", &unsolicited["response"])
		.unwrap();
	assert!(
		validate_report_with_contract(retained, &legacy, &canonical(&unsolicited).unwrap(), 0)
			.unwrap_err()
			.to_string()
			.contains("observation_key")
	);
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn discovery_key_preserves_terminal_rejection_without_claiming_a_snapshot() {
	let retained = retained_e2f();
	let request = captured_e2f(
		&config(),
		json!({"section":"manifest","observation_key":"observe-1"}),
	);
	let mut rejected = report(&request);
	rejected["response"] = json!({
		"contract_version":hia_contract::CONTRACT_VERSION,"request_id":"rejected-observation",
		"status":"rejected","error":{"code":"HIA_INPUT","phase":"validation",
			"message":"Unsupported selection","retry_action":"correct_input","details_artifact":null}
	});
	validate_report_with_contract(retained, &request, &canonical(&rejected).unwrap(), 0).unwrap();
}

#[cfg(not(hia_c703_native_contract))]
fn retained_e2f() -> ContractView {
	let retained = ContractView::for_retained_owner(hia_contract::RETAINED_E2F_SHA256).unwrap();
	assert!(!retained.is_current());
	retained
}

#[cfg(not(hia_c703_native_contract))]
fn captured_e2f(selected_config: &RuntimeConfig, arguments: Value) -> PreparedRequest {
	retained_e2f()
		.validate_input("hia_describe", &arguments)
		.unwrap();
	// Use only an unkeyed current request as a complete profile fixture. The
	// original keyed bytes below are synthetic retained input, not a newly
	// admitted request or an observed live Worker result.
	let mut unkeyed = arguments.clone();
	unkeyed.as_object_mut().unwrap().remove("observation_key");
	let mut request = prepare_request(
		selected_config,
		"hia_describe",
		unkeyed,
		Path::new("/controller"),
	)
	.unwrap();
	request.worker.arguments = arguments;
	captured_predecessor(request, hia_contract::RETAINED_E2F_SHA256)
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
	let identity = match request
		.worker
		.arguments
		.get("observation_key")
		.and_then(Value::as_str)
	{
		Some(key) => json!({"tool":"hia_describe","key":key}),
		None => json!({
			"tool":"hia_describe","readonly_request_sha256":request.worker.request_sha256
		}),
	};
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
fn current_discovery_admits_fresh_keys_but_not_retained_owners_or_profiles() {
	require_current_observation_catalog();
	let retained = retained_e2f();
	for key in ["a".to_owned(), "0-._:/Z9".to_owned(), "x".repeat(192)] {
		let arguments = json!({"section":"manifest","observation_key":key});
		let fresh = prepare(arguments.clone());
		fresh.validate_frozen("hia_describe", &arguments).unwrap();
		let fresh_bytes = canonical(&report(&fresh)).unwrap();
		validate_report(&fresh, &fresh_bytes, 0).unwrap();
		let captured = captured_e2f(&config(), arguments.clone());
		captured
			.validate_frozen_with_contract("hia_describe", &arguments, retained)
			.unwrap();
		assert!(captured
			.validate_frozen("hia_describe", &arguments)
			.is_err());
		let bytes = canonical(&report(&captured)).unwrap();
		validate_report_with_contract(retained, &captured, &bytes, 0).unwrap();
		assert!(validate_report(&captured, &bytes, 0).is_err());
		assert!(validate_report(&fresh, &bytes, 0).is_err());
		assert!(validate_report_with_contract(retained, &captured, &fresh_bytes, 0).is_err());
		let mut retained_config = config();
		retained_config.hia_worker = Some(captured.profile.clone());
		for candidate in [arguments, json!({"section":"manifest"})] {
			assert!(prepare_request(
				&retained_config,
				"hia_describe",
				candidate,
				Path::new("/controller")
			)
			.is_err());
		}
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn retained_e2f_discovery_rejects_catalog_rebinding_and_incomplete_capture() {
	require_current_observation_catalog();
	let retained = retained_e2f();
	let arguments = json!({"section":"manifest","observation_key":"observe-1"});
	let original = captured_e2f(&config(), arguments.clone());
	original
		.validate_frozen_with_contract("hia_describe", &arguments, retained)
		.unwrap();
	for catalog in [
		hia_contract::catalog_sha256(),
		hia_contract::RETAINED_82F8_SHA256.to_owned(),
	] {
		// Recomputed bytes cannot retain the E2f owner. A complete current
		// reconstruction must instead equal a separate real prepare_request.
		let rebound = captured_predecessor(original.clone(), &catalog);
		let selected = ContractView::for_retained_owner(&catalog).unwrap();
		let bytes = canonical(&report(&rebound)).unwrap();
		assert!(rebound
			.validate_frozen_with_contract("hia_describe", &arguments, retained)
			.is_err());
		assert!(validate_report_with_contract(retained, &rebound, &bytes, 0).is_err());
		assert!(validate_report_with_contract(retained, &original, &bytes, 0).is_err());
		if selected.is_current() {
			let fresh = prepare(arguments.clone());
			assert_eq!(
				canonical(&serde_json::to_value(&rebound.profile).unwrap()).unwrap(),
				canonical(&serde_json::to_value(&fresh.profile).unwrap()).unwrap()
			);
			assert_eq!(
				canonical(&serde_json::to_value(&rebound.worker).unwrap()).unwrap(),
				canonical(&serde_json::to_value(&fresh.worker).unwrap()).unwrap()
			);
			assert_eq!(
				canonical(&serde_json::to_value(&rebound.params).unwrap()).unwrap(),
				canonical(&serde_json::to_value(&fresh.params).unwrap()).unwrap()
			);
			rebound
				.validate_frozen_with_contract("hia_describe", &arguments, selected)
				.unwrap();
			validate_report_with_contract(selected, &rebound, &bytes, 0).unwrap();
			validate_report(&fresh, &bytes, 0).unwrap();
			assert!(validate_report(&fresh, &canonical(&report(&original)).unwrap(), 0).is_err());
		} else {
			assert_eq!(selected.sha256(), hia_contract::RETAINED_82F8_SHA256);
			assert!(rebound
				.validate_frozen_with_contract("hia_describe", &arguments, selected)
				.is_err());
			assert!(validate_report_with_contract(selected, &rebound, &bytes, 0).is_err());
		}
	}
	for field in 0..6 {
		let mut changed = original.clone();
		match field {
			0 => changed.profile.worker_sha256 = "d".repeat(64),
			1 => changed.worker.profile_sha256 = "d".repeat(64),
			2 => changed.worker.request_sha256 = "d".repeat(64),
			3 => changed.params.stdin.as_mut().unwrap().push(' '),
			4 => {
				changed
					.params
					.env
					.insert("HIA_TRANSPORT_ARGUMENTS_SHA256".into(), "d".repeat(64));
			}
			5 => changed.params.idempotency_key = Some(format!("hia-agent-{}", "d".repeat(64))),
			_ => unreachable!(),
		}
		assert!(
			changed
				.validate_frozen_with_contract("hia_describe", &arguments, retained)
				.is_err(),
			"field {field}"
		);
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn retained_e2f_module_observations_preserve_all_five_profiles_without_current_admission() {
	let retained = retained_e2f();
	assert!(retained.permits_module_profiles());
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
		for arguments in [
			json!({"section":"manifest"}),
			json!({"section":"manifest","observation_key":"module-observation"}),
		] {
			let original = captured_e2f(&selected_config, arguments.clone());
			assert_eq!(original.profile.selfhost_module_profile, Some(selected));
			original
				.validate_frozen_with_contract("hia_describe", &arguments, retained)
				.unwrap();
			let bytes = canonical(&report(&original)).unwrap();
			validate_report_with_contract(retained, &original, &bytes, 0).unwrap();
			assert!(original
				.validate_frozen("hia_describe", &arguments)
				.is_err());
			assert!(validate_report(&original, &bytes, 0).is_err());
			let mut retained_config = config();
			retained_config
				.hosts
				.get_mut("worker")
				.unwrap()
				.execution_mode = super::super::runtime::config::ExecutionMode::Operator;
			retained_config.hia_worker = Some(original.profile.clone());
			assert!(prepare_request(
				&retained_config,
				"hia_describe",
				arguments.clone(),
				Path::new("/controller")
			)
			.is_err());
			for catalog in [
				hia_contract::catalog_sha256(),
				hia_contract::RETAINED_82F8_SHA256.to_owned(),
			] {
				let rebound = captured_predecessor(original.clone(), &catalog);
				assert!(rebound
					.validate_frozen_with_contract("hia_describe", &arguments, retained)
					.is_err());
				assert!(validate_report_with_contract(
					retained,
					&rebound,
					&canonical(&report(&rebound)).unwrap(),
					0
				)
				.is_err());
			}
		}
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn current_explicit_discovery_retry_keeps_owner_and_new_key_selects_fresh_observation() {
	require_current_observation_catalog();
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
fn current_explicit_discovery_key_conflicts_on_changed_payload_or_profile_without_new_owner() {
	require_current_observation_catalog();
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
fn current_completed_discovery_cannot_omit_substitute_or_invent_its_observation_key() {
	require_current_observation_catalog();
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
fn current_discovery_key_preserves_terminal_rejection_without_claiming_a_snapshot() {
	require_current_observation_catalog();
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
#[test]
fn current_discovery_rejects_invalid_observation_keys_before_admission() {
	require_current_observation_catalog();
	for key in [
		Value::Null,
		json!(false),
		json!(1),
		json!([]),
		json!({}),
		json!(""),
		json!("x".repeat(193)),
		json!(" leading"),
		json!("trailing "),
		json!("two words"),
		json!("line\nfeed"),
		json!("é"),
		json!("/leading"),
	] {
		let arguments = json!({"section":"manifest","observation_key":key});
		assert!(ContractView::current()
			.validate_input("hia_describe", &arguments)
			.is_err());
		assert!(prepare_request(
			&config(),
			"hia_describe",
			arguments,
			Path::new("/controller")
		)
		.is_err());
	}
	for field in ["observation_catalog_sha256", "contract_view", "profile"] {
		let mut arguments = json!({"section":"manifest","observation_key":"current"});
		arguments[field] = json!(hia_contract::RETAINED_E2F_SHA256);
		assert!(ContractView::current()
			.validate_input("hia_describe", &arguments)
			.is_err());
		assert!(prepare_request(
			&config(),
			"hia_describe",
			arguments,
			Path::new("/controller")
		)
		.is_err());
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn current_keyed_module_observations_bind_all_five_profiles_and_complete_requests() {
	require_current_observation_catalog();
	assert!(ContractView::current().permits_module_profiles());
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
		for arguments in [
			json!({"section":"manifest"}),
			json!({"section":"manifest","observation_key":"current-module-observation"}),
		] {
			let request = prepare_request(
				&selected_config,
				"hia_describe",
				arguments.clone(),
				Path::new("/controller"),
			)
			.unwrap();
			assert_eq!(request.profile.selfhost_module_profile, Some(selected));
			assert_eq!(
				request.profile.catalog_sha256,
				REVIEWED_CURRENT_CATALOG_SHA256
			);
			request.validate_frozen("hia_describe", &arguments).unwrap();
			let original = report(&request);
			validate_report(&request, &canonical(&original).unwrap(), 0).unwrap();
			for field in 0..6 {
				let mut changed = request.clone();
				match field {
					0 => changed.profile.worker_sha256 = "f".repeat(64),
					1 => changed.worker.profile_sha256 = "f".repeat(64),
					2 => changed.worker.request_sha256 = "f".repeat(64),
					3 => changed.params.stdin.as_mut().unwrap().push(' '),
					4 => {
						changed
							.params
							.env
							.insert("HIA_TRANSPORT_ARGUMENTS_SHA256".into(), "f".repeat(64));
					}
					5 => {
						changed.params.idempotency_key =
							Some(format!("hia-agent-{}", "f".repeat(64)))
					}
					_ => unreachable!(),
				}
				assert!(
					changed.validate_frozen("hia_describe", &arguments).is_err(),
					"field {field}"
				);
			}
			for field in [
				"request_sha256",
				"profile_sha256",
				"catalog_sha256",
				"worker_sha256",
				"backend_sha256",
				"native_helpers_sha256",
			] {
				let mut changed = original.clone();
				changed[field] = json!("f".repeat(64));
				assert!(
					validate_report(&request, &canonical(&changed).unwrap(), 0).is_err(),
					"report {field}"
				);
			}
		}
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn original_b0_catalog_profile_cannot_be_reused_for_new_current_discovery() {
	require_current_observation_catalog();
	assert_eq!(
		hia_contract::RETAINED_12D_SHA256,
		ORIGINAL_B0_CATALOG_SHA256
	);
	let retained = ContractView::for_retained_owner(hia_contract::RETAINED_12D_SHA256).unwrap();
	assert!(!retained.is_current());
	assert_eq!(retained.sha256(), ORIGINAL_B0_CATALOG_SHA256);
	assert!(retained.permits_typed_workspace_profiles());
	assert!(retained.permits_complete_pipeline_profiles());
	assert!(retained.permits_scalar_call_profiles());
	assert!(retained.permits_module_profiles());
	assert!(retained.requires_native_selection_binding());
	let arguments = json!({"section":"manifest"});
	let fresh = prepare(arguments.clone());
	let original = captured_predecessor(fresh.clone(), ORIGINAL_B0_CATALOG_SHA256);
	assert_eq!(original.profile.catalog_sha256, ORIGINAL_B0_CATALOG_SHA256);
	assert_eq!(original.worker.catalog_sha256, ORIGINAL_B0_CATALOG_SHA256);
	original
		.validate_frozen_with_contract("hia_describe", &arguments, retained)
		.unwrap();
	assert!(original
		.validate_frozen("hia_describe", &arguments)
		.is_err());
	let bytes = canonical(&report(&original)).unwrap();
	validate_report_with_contract(retained, &original, &bytes, 0).unwrap();
	let keyed_arguments = json!({"section":"manifest","observation_key":"new-current"});
	let keyed = captured_predecessor(prepare(keyed_arguments.clone()), ORIGINAL_B0_CATALOG_SHA256);
	assert!(retained
		.validate_input("hia_describe", &keyed_arguments)
		.is_err());
	assert!(keyed
		.validate_frozen_with_contract("hia_describe", &keyed_arguments, retained)
		.is_err());
	assert!(validate_report_with_contract(
		retained,
		&keyed,
		&canonical(&report(&keyed)).unwrap(),
		0
	)
	.is_err());
	assert!(validate_report(&original, &bytes, 0).is_err());
	assert!(validate_report(&fresh, &bytes, 0).is_err());
	let mut previous_config = config();
	previous_config.hia_worker = Some(original.profile.clone());
	for arguments in [
		arguments,
		json!({"section":"manifest","observation_key":"new-current"}),
	] {
		assert!(prepare_request(
			&previous_config,
			"hia_describe",
			arguments,
			Path::new("/controller")
		)
		.is_err());
	}
}
