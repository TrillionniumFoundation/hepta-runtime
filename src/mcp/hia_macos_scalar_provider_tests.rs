// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Explicit selection, complete schemas and original-owner regressions.
use super::*;

fn profile_value(mac: bool) -> Value {
	let mut value = json!({"host":"worker","python_executable":"/usr/bin/python3",
		"working_directory":"/srv/hepta","state_root":"/srv/hia-state","artifact_roots":["/srv/inputs"],
		"worker_sha256":"a".repeat(64),"backend_sha256":"b".repeat(64),
		"catalog_sha256":hia_contract::catalog_sha256(),"timeout_seconds":120,
		"memory_max_bytes":1073741824_u64});
	if mac {
		value["execution_mode"] = json!(macos_scalar::MODE);
		value["macos_clang"] = json!("/usr/bin/clang");
		value["macos_sdk"] = json!("/Library/Developer/SDKs/MacOSX.sdk");
		value["catalog_sha256"] = json!(ContractView::macos_scalar().sha256());
	}
	value
}
fn configuration(mac: bool) -> RuntimeConfig {
	let config: RuntimeConfig =
		serde_json::from_value(json!({"state_dir":"/controller/state","hosts":{"worker":{
		"ssh_target":"configured-worker","remote_state_dir":"/srv/jobs",
		"platform":if mac {"macos"} else {"linux"},"execution_mode":"operator",
		"allow_execute":true,"allow_write":true,"allow_detached_fallback":mac,"allow_job_network":true,
		"allowed_read_path_prefixes":["/srv","/usr/bin","/Library/Developer"],
		"allowed_write_path_prefixes":["/srv/hia-state"],"allowed_cwd_prefixes":[]
	}},"hia_worker":profile_value(mac)}))
		.unwrap();
	let mut host_only = config.clone();
	host_only.hia_worker = None;
	host_only.validate().expect("valid operator host fixture");
	if !(mac && hia_contract::C703_CONTRACT_SELECTED) {
		config
			.validate()
			.expect("valid complete selected Worker fixture");
	}
	config
}
fn assert_refused<T>(result: Result<T>, expected: &str) {
	match result {
		Ok(_) => panic!("expected refusal: {expected}"),
		Err(error) => assert_eq!(error.to_string(), expected),
	}
}

#[test]
fn omitted_mode_preserves_legacy_profile_and_process_bytes() {
	let config = configuration(false);
	let original = profile_value(false);
	assert_eq!(
		serde_json::to_value(config.hia_worker.as_ref().unwrap()).unwrap(),
		original
	);
	let prepared = prepare_request(
		&config,
		"hia_describe",
		json!({"section":"manifest"}),
		Path::new("/controller"),
	)
	.unwrap();
	assert_eq!(
		prepared.worker.profile_sha256,
		sha256(&canonical(&original).unwrap())
	);
	assert_eq!(prepared.params.cpu_quota_percent, Some(100));
	assert_eq!(prepared.params.memory_max_bytes, Some(1073741824));
	assert!(!prepared
		.params
		.args
		.iter()
		.any(|x| x.contains("macos") || x == "--execution-mode"));
	assert!(!tool_enabled(&config, "hia_scalar_slot"));
}
#[cfg(hia_c703_native_contract)]
#[test]
fn c703_build_refuses_explicit_mac_mode() {
	let config = configuration(true);
	let reason = "the c703-native-v1 build does not admit an ordinary Mac execution mode";
	assert_refused(validate_profile(&config), reason);
	assert_refused(config.validate(), reason);
	assert!(!tool_enabled(&config, "hia_scalar_slot"));
}
#[cfg(not(hia_c703_native_contract))]
mod selected {
	use super::*;
	fn artifact() -> Value {
		json!({"id":"artifact-1","sha256":"c".repeat(64),"uri":"hia://artifacts/artifact-1"})
	}
	fn arguments(action: &str) -> Value {
		let mut value = json!({"catalog_sha256":ContractView::macos_scalar().sha256(),
			"request_key":"same-key","execution_profile":{"id":macos_scalar::MODE,
			"sha256":sha256(&canonical(hia_contract::macos_scalar_declaration()).unwrap())},"action":action});
		match action {
			"install" | "publish" => {
				value["program"] = artifact();
				value["format"] = json!("core-json");
				value["max_prepare_ms"] = json!(60000);
				if action == "install" {
					value["max_live_generations"] = json!(8);
				} else {
					value["expected_current"] = json!({"generation":"1","epoch":"2"});
				}
			}
			"invoke" => {
				value["expected_current"] = json!({"generation":"1","epoch":"2"});
				value["max_prepare_ms"] = json!(60000);
				value["function"] = json!("entry");
				value["arguments"] = json!([u64::MAX.to_string()]);
				value["timeout_ms"] = json!(20000);
			}
			"rollback" => value["expected_current"] = json!({"generation":"1","epoch":"2"}),
			"recover" => value["max_prepare_ms"] = json!(60000),
			"status" => {}
			_ => panic!("test action"),
		}
		value
	}
	fn prepared_action(action: &str) -> PreparedRequest {
		prepare_request(
			&configuration(true),
			"hia_scalar_slot",
			arguments(action),
			Path::new("/controller"),
		)
		.unwrap()
	}
	fn response(action: &str, generation: &str, epoch: &str) -> Value {
		json!({"contract_version":hia_contract::CONTRACT_VERSION,"request_id":"req-1","status":"completed",
			"result":{"execution_mode":macos_scalar::MODE,"action":action,"state":"selected",
			"current":{"generation":generation,"epoch":epoch},"core_sha256":"d".repeat(64),
			"image_sha256":"e".repeat(64),"receipt":null,"native_result":null,"native_termination_confirmed":false,
			"selection_and_journal_atomic":true,"external_lease_serialized":false}})
	}
	fn report(prepared: &PreparedRequest, response: Value) -> Vec<u8> {
		serde_json::to_vec(
			&json!({"schema":"hia-agent-worker-report-v1","tool":prepared.worker.tool,
			"request_sha256":prepared.worker.request_sha256,"profile_sha256":prepared.worker.profile_sha256,
			"catalog_sha256":prepared.worker.catalog_sha256,"worker_sha256":prepared.profile.worker_sha256,
			"backend_sha256":prepared.profile.backend_sha256,"complete":true,"response":response}),
		)
		.unwrap()
	}
	fn validate(prepared: &PreparedRequest, response: Value) -> Result<Value> {
		validate_report_with_contract(
			ContractView::macos_scalar(),
			prepared,
			&report(prepared, response),
			0,
		)
	}

	#[test]
	fn triplet_unknown_mode_and_host_boundary_are_closed() {
		let config = configuration(true);
		config.validate().unwrap();
		validate_profile(&config).unwrap();
		for field in ["execution_mode", "macos_clang", "macos_sdk"] {
			let mut value = serde_json::to_value(&config).unwrap();
			value["hia_worker"].as_object_mut().unwrap().remove(field);
			let altered: RuntimeConfig = serde_json::from_value(value).unwrap();
			let reason = "ordinary Mac execution requires mode, compiler and SDK together";
			assert_refused(validate_profile(&altered), reason);
			assert_refused(altered.validate(), reason);
		}
		let mut unknown = profile_value(true);
		unknown["execution_mode"] = json!("inferred-macos");
		let error = serde_json::from_value::<HiaWorkerProfile>(unknown).unwrap_err();
		assert!(error.is_data());
		assert!(error.to_string().contains("unknown variant "));
		assert!(error.to_string().contains("inferred-macos"));
		assert!(error.to_string().contains(macos_scalar::MODE));
		for (field, value) in [
			("platform", json!("linux")),
			("execution_mode", json!("isolated")),
			("allow_execute", json!(false)),
			("allow_write", json!(false)),
			("allow_detached_fallback", json!(false)),
			("allow_job_network", json!(false)),
		] {
			let mut raw = serde_json::to_value(&config).unwrap();
			raw["hosts"]["worker"][field] = value;
			let altered: RuntimeConfig = serde_json::from_value(raw).unwrap();
			let adapter_reason = "ordinary Mac execution requires its explicit writable Mac operator host without other HIA owners";
			assert_refused(validate_profile(&altered), adapter_reason);
			let config_reason = match field {
				"allow_detached_fallback" => {
					"macOS host `worker` requires allow_detached_fallback for durable jobs"
				}
				"allow_job_network" => {
					"operator host `worker` requires explicit allow_job_network=true"
				}
				_ => adapter_reason,
			};
			assert_refused(altered.validate(), config_reason);
		}
	}
	#[test]
	fn mixed_producers_and_mutable_or_unpermitted_tool_paths_are_refused() {
		for field in [
			"native_helpers_manifest",
			"worker_release_manifest",
			"selfhost_compiler_manifest",
		] {
			let digest_field = field.replace("_manifest", "_sha256");
			let mut raw = serde_json::to_value(configuration(true)).unwrap();
			raw["hia_worker"][field] = json!("/srv/unselected.json");
			raw["hia_worker"][&digest_field] = json!("c".repeat(64));
			if field == "worker_release_manifest" {
				raw["hia_worker"]["worker_release_ledger_config"] = json!("/srv/ledger.json");
				raw["hia_worker"]["worker_release_ledger_sha256"] = json!("d".repeat(64));
			}
			let mut linux = serde_json::to_value(configuration(false)).unwrap();
			for key in [
				field,
				digest_field.as_str(),
				"worker_release_ledger_config",
				"worker_release_ledger_sha256",
			] {
				if let Some(value) = raw["hia_worker"].get(key) {
					linux["hia_worker"][key] = value.clone();
				}
			}
			serde_json::from_value::<RuntimeConfig>(linux)
				.unwrap()
				.validate()
				.unwrap();
			let config: RuntimeConfig = serde_json::from_value(raw).unwrap();
			let reason = "ordinary Mac execution is exclusive with other Worker selections";
			assert_refused(validate_profile(&config), reason);
			assert_refused(config.validate(), reason);
		}
		let reason =
			"ordinary Mac compiler and SDK require fixed permitted paths outside mutable state";
		for value in [
			"clang",
			"/usr/bin/../clang",
			"/outside/clang",
			"/srv/hia-state/clang",
		] {
			for sdk in [false, true] {
				let mut config = configuration(true);
				let profile = config.hia_worker.as_mut().unwrap();
				if sdk {
					profile.macos_sdk = Some(value.into());
				} else {
					profile.macos_clang = Some(value.into());
				}
				assert_refused(validate_profile(&config), reason);
				assert_refused(config.validate(), reason);
			}
		}
		let mut config = configuration(true);
		config
			.hosts
			.get_mut("worker")
			.unwrap()
			.protected_path_prefixes
			.push("/usr/bin/clang".into());
		assert_refused(validate_profile(&config), reason);
		assert_refused(config.validate(), "operator host `worker` cannot claim command/path sandboxing; use isolated mode or OS permissions");
	}
	#[test]
	fn exact_family_rejects_hidden_direct_preparation() {
		let config = configuration(true);
		for name in hia_contract::MACOS_SCALAR_TOOLS {
			assert!(tool_enabled(&config, name));
		}
		for name in hia_contract::TOOLS {
			if !hia_contract::MACOS_SCALAR_TOOLS.contains(name) {
				assert!(!tool_enabled(&config, name));
				assert_refused(
					prepare_request(&config, name, json!({}), Path::new("/controller")),
					"unregistered HIA tool",
				);
			}
		}
		assert!(!tool_enabled(&config, "hia_resource_read"));
		assert!(!tool_enabled(&config, "hia_scalar_slot_other"));
	}
	#[test]
	fn actual_worker_argv_has_fixed_operator_tools_and_no_linux_limits() {
		let prepared = prepared_action("invoke");
		for (flag, value) in [
			("--execution-mode", macos_scalar::MODE),
			("--macos-clang", "/usr/bin/clang"),
			("--macos-sdk", "/Library/Developer/SDKs/MacOSX.sdk"),
		] {
			let matches: Vec<_> = prepared
				.params
				.args
				.windows(2)
				.filter(|x| x[0] == flag)
				.collect();
			assert_eq!(matches.len(), 1);
			assert_eq!(matches[0][1], value);
		}
		assert_eq!(prepared.params.args.last().unwrap(), "--request-json-stdin");
		assert_eq!(prepared.params.cpu_quota_percent, None);
		assert_eq!(prepared.params.memory_max_bytes, None);
		assert_eq!(prepared.params.timeout_seconds, Some(120));
		assert_eq!(prepared.params.cwd.as_deref(), Some("/srv/hepta"));
		assert!(!prepared.params.env.contains_key("PYTHONPATH"));
	}
	#[test]
	fn business_input_cannot_choose_private_mode_or_change_declaration() {
		prepared_action("status");
		for key in [
			"execution_mode",
			"macos_clang",
			"macos_sdk",
			"worker_sha256",
			"host",
		] {
			let mut input = arguments("status");
			input[key] = json!("caller-choice");
			assert_refused(
				prepare_request(
					&configuration(true),
					"hia_scalar_slot",
					input,
					Path::new("/controller"),
				),
				"arguments: oneOf constraints are not satisfied",
			);
		}
		for key in ["id", "sha256"] {
			let mut input = arguments("status");
			input["execution_profile"][key] = json!(if key == "id" {
				"default".to_string()
			} else {
				"0".repeat(64)
			});
			ContractView::macos_scalar()
				.validate_input("hia_scalar_slot", &input)
				.unwrap();
			assert_refused(
				prepare_request(
					&configuration(true),
					"hia_scalar_slot",
					input,
					Path::new("/controller"),
				),
				"ordinary Mac input differs from the selected complete execution declaration",
			);
		}
	}
	#[test]
	fn canonical_u64_and_signed_generation_ranges_are_exact() {
		prepared_action("invoke");
		for text in ["18446744073709551616", "01", "+1", "-1"] {
			let mut input = arguments("invoke");
			input["arguments"][0] = json!(text);
			assert_refused(
				prepare_request(
					&configuration(true),
					"hia_scalar_slot",
					input,
					Path::new("/controller"),
				),
				"arguments: oneOf constraints are not satisfied",
			);
		}
		for text in ["9223372036854775808", "18446744073709551615"] {
			let mut input = arguments("invoke");
			input["expected_current"]["generation"] = json!(text);
			ContractView::macos_scalar()
				.validate_input("hia_scalar_slot", &input)
				.unwrap();
			assert_refused(
				prepare_request(
					&configuration(true),
					"hia_scalar_slot",
					input,
					Path::new("/controller"),
				),
				"ordinary scalar generation exceeds its canonical range",
			);
		}
	}

	#[test]
	fn selected_router_projection_has_each_complete_source_schema() {
		let raw: Value = serde_json::from_slice(include_bytes!(
			"hia_tool_catalog_macos_arm64_scalar_v1.json"
		))
		.unwrap();
		for name in hia_contract::MACOS_SCALAR_TOOLS {
			let source = raw["tools"]
				.as_array()
				.unwrap()
				.iter()
				.find(|v| v["name"] == *name)
				.unwrap();
			let mut tool: rmcp::model::Tool =
				serde_json::from_value(json!({"name":name,"inputSchema":{"type":"object"}}))
					.unwrap();
			ContractView::macos_scalar()
				.project_tool(&mut tool)
				.unwrap();
			let value = serde_json::to_value(tool).unwrap();
			for key in ["description", "inputSchema", "outputSchema", "annotations"] {
				assert_eq!(value[key], source[key], "{name}/{key}");
			}
			assert_eq!(value["title"], json!(name.replace('_', " ").to_uppercase()));
		}
	}
	#[test]
	fn original_report_binds_all_identities_and_selected_catalog() {
		let prepared = prepared_action("status");
		let response = response("status", "1", "2");
		validate(&prepared, response.clone()).unwrap();
		assert_refused(
			validate_report_with_contract(
				ContractView::current(),
				&prepared,
				&report(&prepared, response.clone()),
				0,
			),
			"original HIA owner changed its explicit ordinary execution mode",
		);
		assert_refused(
			ContractView::for_retained_owner(&ContractView::macos_scalar().sha256()),
			"original HIA owner catalogue is not a reviewed observation contract",
		);
		let reason =
			"HIA terminal report does not match the exact admitted request and installed code";
		for key in [
			"schema",
			"tool",
			"request_sha256",
			"profile_sha256",
			"catalog_sha256",
			"worker_sha256",
			"backend_sha256",
		] {
			let mut body: Value =
				serde_json::from_slice(&report(&prepared, response.clone())).unwrap();
			body[key] = json!("changed");
			assert_refused(
				validate_report_with_contract(
					ContractView::macos_scalar(),
					&prepared,
					&serde_json::to_vec(&body).unwrap(),
					0,
				),
				reason,
			);
		}
		let mut body: Value = serde_json::from_slice(&report(&prepared, response.clone())).unwrap();
		body["complete"] = json!(false);
		assert_refused(
			validate_report_with_contract(
				ContractView::macos_scalar(),
				&prepared,
				&serde_json::to_vec(&body).unwrap(),
				0,
			),
			reason,
		);
		assert_refused(
			validate_report_with_contract(
				ContractView::macos_scalar(),
				&prepared,
				&report(&prepared, response),
				1,
			),
			reason,
		);
	}
	#[test]
	fn status_and_recovery_cannot_attest_a_native_call_or_receipt() {
		for action in ["status", "recover"] {
			let prepared = prepared_action(action);
			let original = response(action, "1", "2");
			validate(&prepared, original.clone()).unwrap();
			for (key, value, reason) in [
				(
					"receipt",
					artifact(),
					"ordinary scalar observation or recovery introduced an execution receipt",
				),
				(
					"native_result",
					json!("0"),
					"ordinary scalar non-invocation result introduced a native execution",
				),
				(
					"native_termination_confirmed",
					json!(true),
					"ordinary scalar non-invocation result introduced a native execution",
				),
			] {
				let mut changed = original.clone();
				changed["result"][key] = value;
				ContractView::macos_scalar()
					.validate_output("hia_scalar_slot", &changed)
					.unwrap();
				assert_refused(validate(&prepared, changed), reason);
			}
		}
	}
	#[test]
	fn baseline_rollback_is_receipt_free_and_active_rollback_advances_epoch() {
		let config = configuration(true);
		let mut args = arguments("rollback");
		args["expected_current"] = json!({"generation":"0","epoch":"2"});
		let prepared =
			prepare_request(&config, "hia_scalar_slot", args, Path::new("/controller")).unwrap();
		let original = response("rollback", "0", "2");
		validate(&prepared, original.clone()).unwrap();
		let reason =
			"ordinary scalar rollback did not select the original baseline and exact epoch";
		let mut receipt = original.clone();
		receipt["result"]["receipt"] = artifact();
		assert_refused(validate(&prepared, receipt), reason);
		let mut epoch = original;
		epoch["result"]["current"]["epoch"] = json!("3");
		assert_refused(validate(&prepared, epoch), reason);
		let active = prepared_action("rollback");
		let mut result = response("rollback", "0", "3");
		result["result"]["receipt"] = artifact();
		validate(&active, result.clone()).unwrap();
		result["result"]["receipt"] = Value::Null;
		assert_refused(validate(&active, result), reason);
	}
	#[test]
	fn publication_and_installation_keep_their_exact_cas_bounds() {
		let install = prepared_action("install");
		let mut initial = response("install", "0", "0");
		initial["result"]["receipt"] = artifact();
		validate(&install, initial.clone()).unwrap();
		for field in ["generation", "epoch"] {
			let mut bad = initial.clone();
			bad["result"]["current"][field] = json!("1");
			assert_refused(
				validate(&install, bad),
				"ordinary scalar installation did not publish the immutable baseline",
			);
		}
		let publish = prepared_action("publish");
		let mut next = response("publish", "2", "3");
		next["result"]["receipt"] = artifact();
		validate(&publish, next.clone()).unwrap();
		for (field, value) in [("generation", "1"), ("epoch", "2")] {
			let mut bad = next.clone();
			bad["result"]["current"][field] = json!(value);
			assert_refused(
				validate(&publish, bad),
				"ordinary scalar publication changed its generation/epoch CAS",
			);
		}
	}
	#[test]
	fn invocation_requires_exact_version_and_bounded_completed_result() {
		let prepared = prepared_action("invoke");
		let mut original = response("invoke", "1", "2");
		original["result"]["receipt"] = artifact();
		original["result"]["native_result"] = json!(u64::MAX.to_string());
		original["result"]["native_termination_confirmed"] = json!(true);
		validate(&prepared, original.clone()).unwrap();
		for (key, value, reason) in [
			(
				"receipt",
				Value::Null,
				"ordinary scalar invocation lacks its exact selected version and terminal receipt",
			),
			(
				"native_result",
				json!("18446744073709551616"),
				"response.result.native_result: anyOf constraints are not satisfied",
			),
			(
				"native_termination_confirmed",
				json!(false),
				"ordinary scalar invocation lacks its exact selected version and terminal receipt",
			),
			(
				"current",
				json!({"generation":"2","epoch":"2"}),
				"ordinary scalar invocation lacks its exact selected version and terminal receipt",
			),
			(
				"action",
				json!("status"),
				"ordinary scalar result changed the selected mode or action",
			),
			(
				"execution_mode",
				json!("other"),
				"response.result.execution_mode: value differs from the required constant",
			),
		] {
			let mut changed = original.clone();
			changed["result"][key] = value;
			assert_refused(validate(&prepared, changed), reason);
		}
	}

	#[test]
	fn retained_key_does_not_rebind_to_a_changed_operator_profile() {
		let input = arguments("status");
		let original = prepare_request(
			&configuration(true),
			"hia_scalar_slot",
			input.clone(),
			Path::new("/controller"),
		)
		.unwrap();
		original.validate_frozen("hia_scalar_slot", &input).unwrap();
		let mut config = configuration(true);
		config.hia_worker.as_mut().unwrap().macos_clang = Some("/usr/bin/clang-other".into());
		config.validate().unwrap();
		let changed = prepare_request(
			&config,
			"hia_scalar_slot",
			input.clone(),
			Path::new("/controller"),
		)
		.unwrap();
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
		let job = json!({"job":{"id":"hia-original-1","host":original.params.host,
			"idempotency_key":original.params.idempotency_key,
			"request_digest":crate::mcp::runtime::jobs::request_digest(&original.params).unwrap()}});
		operation(&original, &job).unwrap();
		assert_refused(
			operation(&changed, &job),
			"native owner record differs from the admitted HIA job",
		);
		original.validate_frozen("hia_scalar_slot", &input).unwrap();
		let mut wrong = input;
		wrong["action"] = json!("recover");
		wrong["max_prepare_ms"] = json!(60000);
		ContractView::macos_scalar()
			.validate_input("hia_scalar_slot", &wrong)
			.unwrap();
		assert_refused(
			original.validate_frozen("hia_scalar_slot", &wrong),
			"frozen HIA worker body differs from original transport arguments",
		);
	}
	#[test]
	fn resource_reads_keep_the_original_uri_and_internal_envelope() {
		let input = json!({"uri":"hia://artifacts/artifact-1","max_bytes":512});
		let prepared = prepare_request(
			&configuration(true),
			"hia_resource_read",
			input.clone(),
			Path::new("/controller"),
		)
		.unwrap();
		assert_eq!(prepared.worker.tool, "hia_resource_read");
		assert_eq!(prepared.worker.arguments, input);
		prepared
			.validate_frozen("hia_resource_read", &input)
			.unwrap();
		for (changed, reason) in [
			(
				json!({"uri":"file:///tmp/data","max_bytes":512}),
				"invalid HIA artifact URI",
			),
			(
				json!({"uri":"hia://artifacts/artifact-1","max_bytes":1}),
				"HIA resource page bound must be 512..65536",
			),
			(
				json!({"uri":"hia://artifacts/artifact-1","max_bytes":512,"artifact":artifact()}),
				"unknown HIA resource argument",
			),
		] {
			assert_refused(
				prepare_request(
					&configuration(true),
					"hia_resource_read",
					changed,
					Path::new("/controller"),
				),
				reason,
			);
		}
	}

	#[test]
	fn function_name_uses_selected_core_identifier_domain() {
		for name in ["_f", "f1", "_", "entry"] {
			let mut input = arguments("invoke");
			input["function"] = json!(name);
			prepare_request(
				&configuration(true),
				"hia_scalar_slot",
				input,
				Path::new("/controller"),
			)
			.unwrap();
		}
		for name in ["1f", "a.b", "f\n", "é", ""] {
			let mut input = arguments("invoke");
			input["function"] = json!(name);
			assert_refused(
				prepare_request(
					&configuration(true),
					"hia_scalar_slot",
					input,
					Path::new("/controller"),
				),
				"arguments: oneOf constraints are not satisfied",
			);
		}
	}
}
