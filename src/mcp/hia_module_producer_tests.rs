// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Explicit development module producer selection and unchanged default identities.

use super::*;

fn module_config(selected: bool) -> RuntimeConfig {
	let mut config: RuntimeConfig = serde_json::from_value(json!({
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
			"catalog_sha256":hia_contract::catalog_sha256(), "timeout_seconds":120,
			"memory_max_bytes":1073741824_u64,
			"selfhost_compiler_manifest":"/srv/hia-install/module-manifest.json",
			"selfhost_compiler_sha256":"c".repeat(64)
		}
	}))
	.unwrap();
	if selected {
		config.hia_worker.as_mut().unwrap().selfhost_module_profile =
			Some(SELFHOST_MODULE_OBJECT_DEVELOPMENT.into());
	}
	config
}

fn module_arguments() -> Value {
	json!({"catalog_sha256":hia_contract::catalog_sha256(), "request_key":"fixed-key",
		"artifact_profile":{"id":"artifacts", "sha256":"d".repeat(64)},
		"source":{"kind":"utf8", "text":"input"}})
}

fn module_request(config: &RuntimeConfig) -> Result<PreparedRequest> {
	prepare_request(
		config,
		"hia_artifact",
		module_arguments(),
		Path::new("/controller"),
	)
}

#[test]
fn module_profile_absence_preserves_default_serialization_and_argv() {
	let config = module_config(false);
	let profile = config.hia_worker.as_ref().unwrap();
	let serialized = serde_json::to_value(profile).unwrap();
	assert!(serialized.get("selfhost_module_profile").is_none());
	let mut explicit_null = serde_json::to_value(&config).unwrap();
	explicit_null["hia_worker"]["selfhost_module_profile"] = Value::Null;
	let same: RuntimeConfig = serde_json::from_value(explicit_null).unwrap();
	assert_eq!(
		serde_json::to_value(same.hia_worker.as_ref().unwrap()).unwrap(),
		serialized
	);
	let original = module_request(&config).unwrap();
	let repeated = module_request(&same).unwrap();
	assert_eq!(original.params.args, repeated.params.args);
	assert_eq!(original.params.stdin, repeated.params.stdin);
	assert_eq!(
		original.worker.profile_sha256,
		repeated.worker.profile_sha256
	);
	assert!(!original
		.params
		.args
		.iter()
		.any(|v| v.contains("selfhost-module")));
	assert_eq!(
		original.worker.profile_sha256,
		sha256(&canonical(&serialized).unwrap())
	);
}

#[test]
fn module_profile_binds_fixed_argv_and_original_mutation_key() {
	let selected_config = module_config(true);
	if hia_contract::C703_CONTRACT_SELECTED {
		assert!(module_request(&selected_config).is_err());
		return;
	}
	selected_config.validate().unwrap();
	let original = module_request(&module_config(false)).unwrap();
	let selected = module_request(&selected_config).unwrap();
	let repeated = module_request(&selected_config).unwrap();
	assert_eq!(
		original.params.idempotency_key,
		selected.params.idempotency_key
	);
	assert_eq!(
		selected.params.idempotency_key,
		repeated.params.idempotency_key
	);
	assert_eq!(selected.params.stdin, repeated.params.stdin);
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
	assert_eq!(
		selected
			.params
			.args
			.windows(2)
			.filter(|pair| pair[0] == "--selfhost-module-profile"
				&& pair[1] == SELFHOST_MODULE_OBJECT_DEVELOPMENT)
			.count(),
		1
	);
	assert!(selected
		.params
		.args
		.windows(2)
		.any(|pair| pair[0] == "--selfhost-compiler-manifest"
			&& pair[1] == "/srv/hia-install/module-manifest.json"));
	assert!(!selected
		.params
		.env
		.keys()
		.any(|k| k.starts_with("HEPTA_HIA_")));
}

#[test]
fn module_profile_rejects_unknown_missing_and_mixed_authority() {
	for unsupported in ["", "module", "module-built-classic-object-development-v2"] {
		let mut config = module_config(true);
		config.hia_worker.as_mut().unwrap().selfhost_module_profile = Some(unsupported.into());
		assert!(config.validate().is_err(), "{unsupported}");
	}
	for field in ["selfhost_compiler_manifest", "selfhost_compiler_sha256"] {
		let mut value = serde_json::to_value(module_config(true)).unwrap();
		value["hia_worker"].as_object_mut().unwrap().remove(field);
		let config: RuntimeConfig = serde_json::from_value(value).unwrap();
		assert!(config.validate().is_err(), "{field}");
	}
	for (field, value) in [
		("native_helpers_manifest", json!("/srv/native.json")),
		("native_helpers_sha256", json!("e".repeat(64))),
		(
			"selfhost_delivery_profile",
			json!(SELFHOST_SCALAR_SHARED_DELIVERY),
		),
		(
			"selfhost_execution_profile",
			json!(SELFHOST_SCALAR_SHARED_EXECUTION),
		),
		(
			"hosted_scalar_object_profile",
			json!("hepta.hia.program.android-arm64-scalar-object-hosted.v1"),
		),
		(
			"typed_scalar_workspace_profile",
			json!("hepta.hia.agent.typed-scalar-workspace-elf.v1"),
		),
		("worker_release_manifest", json!("/srv/worker-release.json")),
	] {
		let mut value_config = serde_json::to_value(module_config(true)).unwrap();
		value_config["hia_worker"][field] = value;
		let config: RuntimeConfig = serde_json::from_value(value_config).unwrap();
		assert!(config.validate().is_err(), "{field}");
	}
	for invalid in [json!(0), json!(true), json!({})] {
		let mut value = serde_json::to_value(module_config(false)).unwrap();
		value["hia_worker"]["selfhost_module_profile"] = invalid;
		assert!(serde_json::from_value::<RuntimeConfig>(value).is_err());
	}
}

#[test]
fn module_profile_cannot_be_selected_by_public_tool_arguments() {
	let config = module_config(true);
	if hia_contract::C703_CONTRACT_SELECTED {
		assert!(module_request(&config).is_err());
		return;
	}
	assert!(module_request(&config).is_ok());
	for field in [
		"selfhost_module_profile",
		"selfhost_compiler_manifest",
		"selfhost_compiler_sha256",
	] {
		let mut args = module_arguments();
		args[field] = json!(SELFHOST_MODULE_OBJECT_DEVELOPMENT);
		assert!(prepare_request(&config, "hia_artifact", args, Path::new("/controller")).is_err());
	}
}

#[test]
fn module_terminal_report_must_bind_the_selected_profile() {
	let config = module_config(true);
	if hia_contract::C703_CONTRACT_SELECTED {
		assert!(module_request(&config).is_err());
		return;
	}
	let selected = module_request(&config).unwrap();
	let original = module_request(&module_config(false)).unwrap();
	let report = json!({
		"schema":"hia-agent-worker-report-v1", "tool":selected.worker.tool,
		"request_sha256":selected.worker.request_sha256,
		"profile_sha256":selected.worker.profile_sha256,
		"catalog_sha256":selected.worker.catalog_sha256,
		"worker_sha256":selected.profile.worker_sha256,
		"backend_sha256":selected.profile.backend_sha256, "complete":true,
		"response":{"contract_version":hia_contract::CONTRACT_VERSION,"request_id":"module-test",
			"status":"rejected","error":{"code":"HIA_INPUT","phase":"validation",
				"message":"Unsupported input","retry_action":"correct_input","details_artifact":null}}
	});
	validate_report(&selected, &serde_json::to_vec(&report).unwrap(), 0).unwrap();
	for field in ["profile_sha256", "request_sha256"] {
		let mut changed = report.clone();
		changed[field] = if field == "profile_sha256" {
			json!(original.worker.profile_sha256)
		} else {
			json!(original.worker.request_sha256)
		};
		assert!(validate_report(&selected, &serde_json::to_vec(&changed).unwrap(), 0).is_err());
	}
}
