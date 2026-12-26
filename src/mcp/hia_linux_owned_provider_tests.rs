// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Fixed operator admission, original-owner binding and finite response checks.
use super::*;

fn profile_value(selected: bool, access: &str) -> Value {
	let mut value = json!({"host":"worker","python_executable":"/usr/bin/python3",
        "working_directory":"/srv/hepta","state_root":"/srv/hia-state","artifact_roots":["/srv/inputs"],
        "worker_sha256":"a".repeat(64),"backend_sha256":"b".repeat(64),
        "catalog_sha256":hia_contract::catalog_sha256(),"timeout_seconds":120,
        "memory_max_bytes":1073741824_u64});
	if selected {
		value["execution_mode"] = json!(linux_owned::MODE);
		value["linux_owned"] = json!({"owner":"operator:owner","namespace":"operator:namespace",
            "binding_sha256":"d".repeat(64),"access":access});
		value["catalog_sha256"] = json!(ContractView::linux_owned().sha256());
	}
	value
}

fn config(selected: bool, access: &str) -> RuntimeConfig {
	serde_json::from_value(json!({"state_dir":"/controller/state","hosts":{"worker":{
        "ssh_target":"configured-worker","remote_state_dir":"/srv/jobs",
        "platform":"linux","execution_mode":"operator","allow_execute":true,"allow_write":true,
        "allow_job_network":true,"allowed_read_path_prefixes":["/srv","/usr/bin"],
        "allowed_write_path_prefixes":["/srv/hia-state"],"allowed_cwd_prefixes":[]
    }},"hia_worker":profile_value(selected,access)}))
	.unwrap()
}

#[test]
fn omitted_linux_selection_keeps_default_profile_and_tools() {
	let selected = config(false, "mutate");
	selected.validate().unwrap();
	let original = profile_value(false, "mutate");
	assert_eq!(
		serde_json::to_value(selected.hia_worker.as_ref().unwrap()).unwrap(),
		original
	);
	assert!(!tool_enabled(&selected, "hia_owned_slot"));
	assert!(!tool_enabled(&selected, "hia_owned_observe"));
	let request = prepare_request(
		&selected,
		"hia_describe",
		json!({"section":"manifest"}),
		Path::new("/controller"),
	)
	.unwrap();
	assert_eq!(
		request.worker.profile_sha256,
		sha256(&canonical(&original).unwrap())
	);
	assert!(!request
		.params
		.args
		.iter()
		.any(|arg| arg.contains("linux-owned") || arg == "--execution-mode"));
}

#[cfg(hia_c703_native_contract)]
#[test]
fn c703_does_not_admit_selected_owned_operations() {
	let selected = config(true, "mutate");
	assert!(validate_profile(&selected)
		.unwrap_err()
		.to_string()
		.contains("c703-native-v1"));
	assert!(!tool_enabled(&selected, "hia_owned_slot"));
	assert!(!tool_enabled(&selected, "hia_owned_observe"));
}

#[cfg(not(hia_c703_native_contract))]
mod selected {
	use super::*;

	fn artifact() -> Value {
		json!({"id":"artifact-1","sha256":"c".repeat(64),"uri":"hia://artifacts/artifact-1"})
	}
	fn input(action: &str) -> Value {
		let mut value = json!({"catalog_sha256":ContractView::linux_owned().sha256(),
            "request_key":"request:1","execution_profile":{"id":"hia-linux_owned-v1","sha256":"e".repeat(64)},
            "action":action});
		match action {
			"acquire" => {
				value["target_slot"] = json!("slot:1");
				value["expected_generation"] = json!("1");
				value["expected_artifact"] = artifact();
			}
			"invoke" => {
				value["acquire_request_key"] = json!("acquire:1");
				value["function"] = json!("hia_portable_six_u64");
				value["arguments"] = json!(["1", "2", "3", "4", "5", "6"]);
			}
			"release" => value["acquire_request_key"] = json!("acquire:1"),
			"close" => {}
			_ => panic!("fixture action"),
		}
		value
	}
	fn observation(kind: &str) -> Value {
		let mut value = json!({"catalog_sha256":ContractView::linux_owned().sha256(),
            "request_key":"observe:1","execution_profile":{"id":"hia-linux_owned-v1","sha256":"e".repeat(64)},
            "kind":kind});
		if kind != "owner" {
			value["acquire_request_key"] = json!("acquire:1");
		}
		if kind == "invocation" {
			value["invocation_request_key"] = json!("request:1");
		}
		value
	}
	fn prepare(tool: &str, input: Value, access: &str) -> PreparedRequest {
		prepare_request(&config(true, access), tool, input, Path::new("/controller")).unwrap()
	}
	fn lease(key: &str) -> Value {
		json!({"request_key":key,"lease_id":"lease:1","target_slot":"slot:1",
            "generation":"1","artifact":artifact(),"state":"active"})
	}
	fn mutation(action: &str) -> Value {
		let mut result = json!({"execution_mode":linux_owned::MODE,"owner":"operator:owner",
            "namespace":"operator:namespace","binding_sha256":"d".repeat(64),"owner_state":"open",
            "action":action,"lease":null,"invocation_request_key":null,
            "native_status":null,"native_values":null,"termination_confirmed":false,
            "released":false,"closed":false,"receipt":artifact()});
		match action {
			"acquire" => result["lease"] = lease("request:1"),
			"invoke" => {
				result["lease"] = lease("acquire:1");
				result["invocation_request_key"] = json!("request:1");
				result["native_status"] = json!("returned");
				result["native_values"] = json!(["1602885"]);
				result["termination_confirmed"] = json!(true);
			}
			"release" => {
				result["lease"] = lease("acquire:1");
				result["lease"]["state"] = json!("released");
				result["released"] = json!(true);
			}
			"close" => {
				result["owner_state"] = json!("closed");
				result["closed"] = json!(true);
			}
			_ => panic!("fixture action"),
		}
		json!({"contract_version":hia_contract::CONTRACT_VERSION,"request_id":"req-1",
            "status":"completed","result":result})
	}
	fn observed(kind: &str, state: Option<&str>) -> Value {
		let mut result = json!({"execution_mode":linux_owned::MODE,"owner":"operator:owner",
            "namespace":"operator:namespace","binding_sha256":"d".repeat(64),"owner_state":"open",
            "kind":kind,"lease":null,"invocation_request_key":null,"invocation_state":null,
            "native_status":null,"native_values":null,"termination_confirmed":false,
            "active_acquisitions":"1","pending_invocations":[],
            "read_only":true,"execution_authority_granted":false});
		if kind != "owner" {
			result["lease"] = lease("acquire:1");
		}
		if let Some(state) = state {
			result["invocation_state"] = json!(state);
			result["invocation_request_key"] = json!("request:1");
			if state == "pending" {
				result["pending_invocations"] = json!(["request:1"]);
			}
			if state == "complete" {
				result["native_status"] = json!("returned");
				result["native_values"] = json!(["1602885"]);
				result["termination_confirmed"] = json!(true);
			}
		}
		json!({"contract_version":hia_contract::CONTRACT_VERSION,"request_id":"req-1",
            "status":"completed","result":result})
	}
	fn validate(prepared: &PreparedRequest, response: Value) -> Result<Value> {
		let report = serde_json::to_vec(&json!({"schema":"hia-agent-worker-report-v1",
            "tool":prepared.worker.tool,"request_sha256":prepared.worker.request_sha256,
            "profile_sha256":prepared.worker.profile_sha256,"catalog_sha256":prepared.worker.catalog_sha256,
            "worker_sha256":prepared.profile.worker_sha256,"backend_sha256":prepared.profile.backend_sha256,
            "complete":true,"response":response})).unwrap();
		validate_report_with_contract(ContractView::linux_owned(), prepared, &report, 0)
	}

	#[test]
	fn mode_operator_fields_and_linux_host_are_inseparable() {
		config(true, "mutate").validate().unwrap();
		for field in ["execution_mode", "linux_owned"] {
			let mut value = profile_value(true, "mutate");
			value.as_object_mut().unwrap().remove(field);
			let profile: HiaWorkerProfile = serde_json::from_value(value).unwrap();
			assert!(profile_contract(&profile).is_err(), "{field}");
		}
		for field in ["owner", "namespace", "binding_sha256", "access"] {
			let mut value = profile_value(true, "mutate");
			value["linux_owned"].as_object_mut().unwrap().remove(field);
			assert!(
				serde_json::from_value::<HiaWorkerProfile>(value).is_err(),
				"{field}"
			);
		}
		for (field, value) in [
			("platform", json!("macos")),
			("execution_mode", json!("isolated")),
			("allow_write", json!(false)),
			("allow_execute", json!(false)),
			("allow_job_network", json!(false)),
		] {
			let mut raw = serde_json::to_value(config(true, "mutate")).unwrap();
			raw["hosts"]["worker"][field] = value;
			let altered: RuntimeConfig = serde_json::from_value(raw).unwrap();
			assert!(validate_profile(&altered).is_err(), "{field}");
		}
	}

	#[test]
	fn operator_values_and_unknown_fields_are_refused() {
		for (field, changed) in [
			("owner", json!("")),
			("owner", json!("owner\n")),
			("namespace", json!("../bad")),
			("namespace", json!("é")),
			("binding_sha256", json!("D".repeat(64))),
			("access", json!("inferred")),
			("context", json!("not authority")),
		] {
			let mut value = profile_value(true, "mutate");
			value["linux_owned"][field] = changed;
			match serde_json::from_value::<HiaWorkerProfile>(value) {
				Err(_) => {}
				Ok(profile) => assert!(profile_contract(&profile).is_err(), "{field}"),
			}
		}
	}

	#[test]
	fn mixed_native_helpers_producers_and_mac_selection_are_refused() {
		for (field, value) in [
			("macos_clang", json!("/usr/bin/clang")),
			("macos_sdk", json!("/sdk")),
			("native_helpers_manifest", json!("/srv/helper.json")),
			("worker_release_manifest", json!("/srv/release.json")),
			("selfhost_compiler_manifest", json!("/srv/compiler.json")),
			(
				"scalar_call_execution_profile",
				json!("hia-x86_64-scalar-call-v1"),
			),
		] {
			let mut raw = profile_value(true, "mutate");
			raw[field] = value;
			match serde_json::from_value::<HiaWorkerProfile>(raw) {
				Err(_) => {}
				Ok(profile) => assert!(profile_contract(&profile).is_err(), "{field}"),
			}
		}
	}

	#[test]
	fn fixed_arguments_and_permission_remain_outside_tool_input() {
		let prepared = prepare("hia_owned_slot", input("invoke"), "mutate");
		let args = &prepared.params.args;
		for (flag, expected) in [
			("--execution-mode", linux_owned::MODE),
			("--linux-owned-owner", "operator:owner"),
			("--linux-owned-namespace", "operator:namespace"),
			("--linux-owned-binding-sha256", &"d".repeat(64)),
			("--linux-owned-access", "mutate"),
		] {
			let positions: Vec<_> = args
				.iter()
				.enumerate()
				.filter(|(_, arg)| arg.as_str() == flag)
				.collect();
			assert_eq!(positions.len(), 1);
			assert_eq!(&args[positions[0].0 + 1], expected);
		}
		assert_eq!(prepared.params.cpu_quota_percent, Some(100));
		assert_eq!(prepared.params.memory_max_bytes, Some(1073741824));
		for field in [
			"owner",
			"namespace",
			"binding_sha256",
			"access",
			"context",
			"lease",
			"executable",
		] {
			let mut altered = input("invoke");
			altered[field] = json!("injected");
			assert!(
				prepare_request(
					&config(true, "mutate"),
					"hia_owned_slot",
					altered,
					Path::new("/controller")
				)
				.is_err(),
				"{field}"
			);
		}
	}

	#[test]
	fn read_only_configuration_cannot_become_mutate_through_an_argument() {
		let readonly = config(true, "observe_only");
		readonly.validate().unwrap();
		let actual: Vec<_> = hia_contract::LINUX_OWNED_TOOLS
			.iter()
			.copied()
			.filter(|tool| tool_enabled(&readonly, tool))
			.collect();
		assert_eq!(
			actual,
			[
				"hia_describe",
				"hia_read",
				"hia_slot_status",
				"hia_owned_observe"
			]
		);
		for action in ["acquire", "invoke", "release", "close"] {
			assert!(prepare_request(
				&readonly,
				"hia_owned_slot",
				input(action),
				Path::new("/controller")
			)
			.is_err());
		}
		for tool in [
			"hia_artifact",
			"hia_context",
			"hia_candidate",
			"hia_verify",
			"hia_emit",
			"hia_evaluate",
			"hia_adopt",
			"hia_rollback",
		] {
			assert!(linux_owned::validate_input(
				tool,
				&json!({}),
				readonly.hia_worker.as_ref().unwrap()
			)
			.is_err());
		}
		let observed = prepare("hia_owned_observe", observation("owner"), "observe_only");
		assert!(observed
			.params
			.args
			.windows(2)
			.any(|pair| pair == ["--linux-owned-access", "observe_only"]));
	}

	#[test]
	fn input_requires_issued_profile_and_canonical_bounded_unsigned_arguments() {
		for replacement in [
			json!({"id":"inferred","sha256":"e".repeat(64)}),
			json!({"id":"hia-linux_owned-v1","sha256":"E".repeat(64)}),
		] {
			let mut altered = input("invoke");
			altered["execution_profile"] = replacement;
			assert!(prepare_request(
				&config(true, "mutate"),
				"hia_owned_slot",
				altered,
				Path::new("/controller")
			)
			.is_err());
		}
		for bad in [
			json!(["01"]),
			json!(["-1"]),
			json!(["18446744073709551616"]),
			json!(["1", "2", "3", "4", "5", "6", "7"]),
			json!([1]),
		] {
			let mut altered = input("invoke");
			altered["arguments"] = bad;
			assert!(prepare_request(
				&config(true, "mutate"),
				"hia_owned_slot",
				altered,
				Path::new("/controller")
			)
			.is_err());
		}
		for name in ["entry", "_", "_f1"] {
			let mut original = input("invoke");
			original["function"] = json!(name);
			prepare("hia_owned_slot", original, "mutate");
		}
	}

	#[test]
	fn acquisition_and_invocation_correlate_complete_fixed_owner_and_lease() {
		for action in ["acquire", "invoke", "release", "close"] {
			let prepared = prepare("hia_owned_slot", input(action), "mutate");
			validate(&prepared, mutation(action)).unwrap();
			for (field, bad) in [
				("owner", json!("other:owner")),
				("namespace", json!("other:namespace")),
				("binding_sha256", json!("f".repeat(64))),
				("action", json!("other")),
			] {
				let mut changed = mutation(action);
				changed["result"][field] = bad;
				assert!(validate(&prepared, changed).is_err(), "{action}/{field}");
			}
		}
		for action in ["acquire", "invoke", "release"] {
			let prepared = prepare("hia_owned_slot", input(action), "mutate");
			let mut changed = mutation(action);
			changed["result"]["lease"]["request_key"] = json!("wrong:key");
			assert!(validate(&prepared, changed).is_err());
		}
		let acquired = prepare("hia_owned_slot", input("acquire"), "mutate");
		for field in ["target_slot", "generation", "artifact"] {
			let mut changed = mutation("acquire");
			changed["result"]["lease"][field] = if field == "artifact" {
				json!({"id":"other","sha256":"f".repeat(64),"uri":"hia://artifacts/other"})
			} else {
				json!("2")
			};
			assert!(validate(&acquired, changed).is_err(), "{field}");
		}
	}

	#[test]
	fn native_results_cannot_be_invented_by_acquire_release_close() {
		for action in ["acquire", "release", "close"] {
			let prepared = prepare("hia_owned_slot", input(action), "mutate");
			for (field, value) in [
				("native_status", json!("returned")),
				("native_values", json!(["0"])),
				("termination_confirmed", json!(true)),
				("invocation_request_key", json!("new:key")),
			] {
				let mut changed = mutation(action);
				changed["result"][field] = value;
				assert!(validate(&prepared, changed).is_err(), "{action}/{field}");
			}
		}
		let invoked = prepare("hia_owned_slot", input("invoke"), "mutate");
		for (field, value) in [
			("native_values", json!([])),
			("native_values", json!(["1", "2"])),
			("termination_confirmed", json!(false)),
			("invocation_request_key", json!("changed")),
			("receipt", Value::Null),
		] {
			let mut changed = mutation("invoke");
			changed["result"][field] = value;
			assert!(validate(&invoked, changed).is_err(), "{field}");
		}
	}

	#[test]
	fn close_distinguishes_confirmed_closed_from_unresolved_closing() {
		let prepared = prepare("hia_owned_slot", input("close"), "mutate");
		let mut unresolved = mutation("close");
		unresolved["result"]["closed"] = json!(false);
		unresolved["result"]["owner_state"] = json!("closing");
		validate(&prepared, unresolved.clone()).unwrap();
		unresolved["result"]["closed"] = json!(true);
		assert!(validate(&prepared, unresolved).is_err());
		let mut reopened = mutation("close");
		reopened["result"]["owner_state"] = json!("open");
		assert!(validate(&prepared, reopened).is_err());
	}

	#[test]
	fn observation_never_grants_execution_and_keeps_unknown_distinct() {
		for kind in ["owner", "lease", "invocation"] {
			let prepared = prepare("hia_owned_observe", observation(kind), "observe_only");
			let value = observed(
				kind,
				if kind == "invocation" {
					Some("pending")
				} else {
					None
				},
			);
			validate(&prepared, value.clone()).unwrap();
			for (field, changed) in [
				("read_only", json!(false)),
				("execution_authority_granted", json!(true)),
				("owner", json!("other")),
				("namespace", json!("other")),
			] {
				let mut wrong = value.clone();
				wrong["result"][field] = changed;
				assert!(validate(&prepared, wrong).is_err(), "{kind}/{field}");
			}
		}
		let prepared = prepare(
			"hia_owned_observe",
			observation("invocation"),
			"observe_only",
		);
		for state in ["absent", "pending", "complete"] {
			validate(&prepared, observed("invocation", Some(state))).unwrap();
		}
		let mut wrong = observed("invocation", Some("pending"));
		wrong["result"]["pending_invocations"] = json!([]);
		assert!(validate(&prepared, wrong).is_err());
		let mut invented = observed("invocation", Some("pending"));
		invented["result"]["native_values"] = json!(["1"]);
		assert!(validate(&prepared, invented).is_err());
		let mut wrong = observed("invocation", Some("complete"));
		wrong["result"]["invocation_request_key"] = json!("changed:key");
		assert!(validate(&prepared, wrong).is_err());
	}

	#[test]
	fn original_key_cannot_be_rebound_to_a_new_namespace_or_permission() {
		let args = observation("owner");
		let original = prepare("hia_owned_observe", args.clone(), "mutate");
		let mut changed = config(true, "mutate");
		changed
			.hia_worker
			.as_mut()
			.unwrap()
			.linux_owned
			.as_mut()
			.unwrap()
			.namespace = "other:namespace".into();
		let different = prepare_request(
			&changed,
			"hia_owned_observe",
			args.clone(),
			Path::new("/controller"),
		)
		.unwrap();
		let readonly = prepare("hia_owned_observe", args.clone(), "observe_only");
		let job = json!({"job":{"id":"hia-original-1","host":original.params.host,
            "idempotency_key":original.params.idempotency_key,
            "request_digest":crate::mcp::runtime::jobs::request_digest(&original.params).unwrap()}});
		operation(&original, &job).unwrap();
		for altered in [&different, &readonly] {
			assert_eq!(
				original.params.idempotency_key,
				altered.params.idempotency_key
			);
			assert_ne!(
				original.worker.profile_sha256,
				altered.worker.profile_sha256
			);
			assert!(operation(altered, &job).is_err());
		}
		original
			.validate_frozen("hia_owned_observe", &args)
			.unwrap();
	}
}
