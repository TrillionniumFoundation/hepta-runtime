// Copyright 2026 Muvon Un Limited
// Copyright 2027 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Ordinary and Android discovery retain the exact public capability projection.
use super::super::request_results::safe_effective_config_summary;
use super::*;
use serde_json::{json, Value};

fn base_config() -> Value {
	json!({"state_dir":"/controller/state","hosts":{"worker":{
		"ssh_target":"configured-worker","remote_state_dir":"/srv/jobs",
		"platform":"linux","execution_mode":"operator",
		"allow_execute":true,"allow_write":true,"allow_detached_fallback":false,
		"allow_job_network":true,
		"allowed_read_path_prefixes":["/srv","/usr/bin","/Library/Developer"],
		"allowed_write_path_prefixes":["/srv/hia-state"],"allowed_cwd_prefixes":[]
	}}})
}
fn summary(config: &RuntimeConfig) -> Value {
	config.validate().expect("valid complete operator fixture");
	serde_json::from_str(&render_effective_config(Ok(config)).unwrap()).unwrap()
}
#[cfg(not(hia_c703_native_contract))]
fn ordinary(mode: &str, observe_only: bool) -> RuntimeConfig {
	let mut value = base_config();
	let mut profile = json!({"host":"worker","python_executable":"/usr/bin/python3",
		"working_directory":"/srv/hepta","state_root":"/srv/hia-state","artifact_roots":["/srv/inputs"],
		"worker_sha256":"a".repeat(64),"backend_sha256":"b".repeat(64),
		"timeout_seconds":120,"memory_max_bytes":1073741824_u64,"execution_mode":mode});
	if mode == "macos-arm64-scalar-executable" {
		value["hosts"]["worker"]["platform"] = json!("macos");
		value["hosts"]["worker"]["allow_detached_fallback"] = json!(true);
		profile["macos_clang"] = json!("/usr/bin/clang");
		profile["macos_sdk"] = json!("/Library/Developer/SDKs/MacOSX.sdk");
		profile["catalog_sha256"] =
			json!(crate::mcp::hia_contract::ContractView::macos_scalar().sha256());
	} else {
		assert_eq!(mode, "linux-owned-native-v1");
		profile["linux_owned"] = json!({"owner":"private-owned-authority",
			"namespace":"private-owned-namespace","binding_sha256":"c".repeat(64),
			"access":if observe_only {"observe_only"} else {"mutate"}});
		profile["catalog_sha256"] =
			json!(crate::mcp::hia_contract::ContractView::linux_owned().sha256());
	}
	value["hia_worker"] = profile;
	serde_json::from_value(value).unwrap()
}
#[cfg(not(hia_c703_native_contract))]
#[test]
fn linux_owned_discovery_matches_actual_router_for_both_access_scopes() {
	for observe_only in [false, true] {
		let config = ordinary("linux-owned-native-v1", observe_only);
		let value = summary(&config);
		let tools = &value["hia_worker"]["ordinary_execution"]["tools"];
		let expected = if observe_only {
			json!([
				"hia_describe",
				"hia_read",
				"hia_slot_status",
				"hia_owned_observe"
			])
		} else {
			json!([
				"hia_describe",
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
				"hia_slot_status",
				"hia_owned_slot",
				"hia_owned_observe"
			])
		};
		assert_eq!(tools, &expected);
		for name in crate::mcp::hia_contract::LINUX_OWNED_TOOLS
			.iter()
			.chain(crate::mcp::hia_contract::MACOS_SCALAR_TOOLS)
		{
			assert_eq!(
				tools.as_array().unwrap().contains(&json!(name)),
				crate::mcp::hia_provider::tool_enabled(&config, name),
				"router discovery differs for {name}"
			);
		}
		let text = value.to_string();
		for private in [
			"private-owned-authority",
			"private-owned-namespace",
			"/srv/hepta",
			"/srv/hia-state",
		] {
			assert!(!text.contains(private), "{private}");
		}
		assert!(!text.contains(&"c".repeat(64)));
	}
}
#[cfg(not(hia_c703_native_contract))]
#[test]
fn ordinary_effective_config_has_retainable_exact_public_result() {
	for (mode, observe) in [
		("macos-arm64-scalar-executable", false),
		("linux-owned-native-v1", false),
		("linux-owned-native-v1", true),
	] {
		let value = summary(&ordinary(mode, observe));
		assert!(
			safe_effective_config_summary(&value, &value),
			"valid {mode} discovery cannot be retained"
		);
		assert_eq!(value["hia_worker"]["worker_probe_performed"], false);
		assert_eq!(value["hia_worker"]["installed_identity_verified"], false);
		assert_eq!(
			value["hia_worker"]["ordinary_execution"]["native_execution_qualified"],
			false
		);
		assert!(value["hia_worker"].get("module_profiles").is_none());
	}
}
#[cfg(not(hia_c703_native_contract))]
#[test]
fn ordinary_retention_refuses_hidden_fields_and_unearned_claims() {
	for mode in ["macos-arm64-scalar-executable", "linux-owned-native-v1"] {
		let value = summary(&ordinary(mode, false));
		assert!(safe_effective_config_summary(&value, &value));
		for pointer in ["/hia_worker", "/hia_worker/ordinary_execution"] {
			let mut changed = value.clone();
			changed
				.pointer_mut(pointer)
				.unwrap()
				.as_object_mut()
				.unwrap()
				.insert("private_path".into(), json!("/private/secret"));
			assert!(!safe_effective_config_summary(&changed, &changed));
		}
		for field in [
			"native_execution_qualified",
			"linux_cgroup_limits",
			"detached_descendant_containment",
		] {
			let mut changed = value.clone();
			changed["hia_worker"]["ordinary_execution"][field] = json!(true);
			assert!(
				!safe_effective_config_summary(&changed, &changed),
				"{field}"
			);
		}
		for (field, bad) in [
			("tools", json!(["hia_describe", "arbitrary_execute"])),
			("execution_mode", json!("unreviewed-mode")),
			("source_availability_only", json!(false)),
		] {
			let mut changed = value.clone();
			changed["hia_worker"]["ordinary_execution"][field] = bad;
			assert!(
				!safe_effective_config_summary(&changed, &changed),
				"{field}"
			);
		}
		let mut mixed = value.clone();
		mixed["hia_worker"]["module_profiles"] = json!([]);
		assert!(!safe_effective_config_summary(&mixed, &mixed));
		let mut mismatched = value.clone();
		mismatched["hia_worker"]["registered_contract"] = json!("default");
		assert!(!safe_effective_config_summary(&mismatched, &mismatched));
		let mut selected = value.clone();
		selected["hia_worker"]["selected_profiles"]["native_helpers"] = json!(true);
		assert!(!safe_effective_config_summary(&selected, &selected));
		let mut wrong_result = value.clone();
		wrong_result["hia_worker"]["host"] = json!("other");
		assert!(!safe_effective_config_summary(&wrong_result, &value));
	}
	let mac = summary(&ordinary("macos-arm64-scalar-executable", false));
	let mut mixed = summary(&ordinary("linux-owned-native-v1", false));
	mixed["hia_worker"]["ordinary_execution"]["tools"] =
		mac["hia_worker"]["ordinary_execution"]["tools"].clone();
	assert!(!safe_effective_config_summary(&mixed, &mixed));
}
#[cfg(target_os = "linux")]
fn android(mode: &str) -> RuntimeConfig {
	let mut value = base_config();
	let selection = if mode == "resume_one_call" {
		json!({"resume_one_call":{"permit":{"path":"/private/operator-permit.json","bytes":64,"sha256":"d".repeat(64)},
			"physical_sha256":"e".repeat(64)}})
	} else {
		json!(mode)
	};
	value["android_scalar"] = json!({"profile":"android-static-scalar-adb-v1","ready":true,"mode":selection,
		"operator_plan":{"path":"/private/operator-plan.json","bytes":64,"sha256":"f".repeat(64)}});
	serde_json::from_value(value).unwrap()
}
#[cfg(target_os = "linux")]
#[test]
fn android_configuration_projection_is_retainable_without_device_authority() {
	for mode in ["fresh", "observe_only", "resume_one_call"] {
		let value = summary(&android(mode));
		assert!(safe_effective_config_summary(&value, &value), "{mode}");
		assert_eq!(
			value["android_scalar"],
			json!({"profile":"android-static-scalar-adb-v1","mode":mode,
			"scope":"configured_finite_device_adapter_only","default_hia_contract_changed":false,
			"device_execution_qualified":false,"restart_business_retry":false})
		);
		assert!(!value.to_string().contains("/private/"));
		for digest in ["d", "e", "f"] {
			assert!(!value.to_string().contains(&digest.repeat(64)));
		}
	}
}
#[cfg(target_os = "linux")]
#[test]
fn android_retention_refuses_private_fields_and_execution_claims() {
	let value = summary(&android("fresh"));
	assert!(safe_effective_config_summary(&value, &value));
	for (field, bad) in [
		("private_path", json!("/private/operator-plan.json")),
		("profile", json!("unreviewed-device-profile")),
		("mode", json!("unrestricted")),
		("scope", json!("native_device_authority")),
		("default_hia_contract_changed", json!(true)),
		("device_execution_qualified", json!(true)),
		("restart_business_retry", json!(true)),
	] {
		let mut changed = value.clone();
		changed["android_scalar"][field] = bad;
		assert!(
			!safe_effective_config_summary(&changed, &changed),
			"{field}"
		);
	}
	let mut removed = value.clone();
	removed.as_object_mut().unwrap().remove("android_scalar");
	assert!(!safe_effective_config_summary(&removed, &value));
	let mut null = value.clone();
	null["android_scalar"] = Value::Null;
	assert!(!safe_effective_config_summary(&null, &null));
}

#[test]
fn omitted_profiles_keep_retainable_public_summary() {
	let config: RuntimeConfig = serde_json::from_value(base_config()).unwrap();
	let value = summary(&config);
	assert!(safe_effective_config_summary(&value, &value));
	assert!(value.get("hia_worker").is_none());
	assert!(value.get("android_scalar").is_none());
}
