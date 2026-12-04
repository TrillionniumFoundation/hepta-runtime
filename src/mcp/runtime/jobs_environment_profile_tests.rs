// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Exact opt-in environment identity and pre-effect admission controls.
use super::*;

fn request() -> ProcessStartParams {
	serde_json::from_value(json!({
		"host": "worker", "executable": "/usr/bin/true",
		"idempotency_key": "same-original-operation"
	}))
	.unwrap()
}

fn host() -> HostConfig {
	let mut roles = serde_json::Map::new();
	for (field, role) in [
		("entry", "hia-job-entry"),
		("submit", "hia-job-submit"),
		("observation", "hia-job-observation"),
		("cancel", "hia-job-cancel"),
		("launcher", "hia-job-launch"),
	] {
		roles.insert(
			field.into(),
			json!({"executable":format!("/installed/{role}"),"sha256":"a".repeat(64)}),
		);
	}
	serde_json::from_value(json!({
		"ssh_target":"never-connect.invalid", "remote_state_dir":"/state",
		"platform":"linux", "execution_mode":"operator", "native_jobs":roles
	}))
	.unwrap()
}

#[test]
fn explicit_environment_requires_exact_present_string() {
	let original = request();
	assert_eq!(original.hia_environment_profile, None);
	assert!(serde_json::to_value(&original)
		.unwrap()
		.get("hia_environment_profile")
		.is_none());
	for invalid in [
		Value::Null,
		json!(false),
		json!(true),
		json!(0),
		json!("inherit-v1"),
		json!(""),
		json!({}),
		json!([]),
	] {
		let mut value = serde_json::to_value(&original).unwrap();
		value["hia_environment_profile"] = invalid.clone();
		assert!(
			serde_json::from_value::<ProcessStartParams>(value).is_err(),
			"{invalid}"
		);
	}
	let mut value = serde_json::to_value(&original).unwrap();
	value["hia_environment_profile"] = json!("explicit-request-v1");
	let selected: ProcessStartParams = serde_json::from_value(value).unwrap();
	assert_eq!(
		selected.hia_environment_profile,
		Some(HiaEnvironmentProfile::ExplicitRequestV1)
	);
	assert_eq!(
		serde_json::to_value(selected).unwrap()["hia_environment_profile"],
		json!("explicit-request-v1")
	);
	let duplicate = r#"{"host":"worker","executable":"/usr/bin/true","hia_environment_profile":"explicit-request-v1","hia_environment_profile":"explicit-request-v1"}"#;
	assert!(serde_json::from_str::<ProcessStartParams>(duplicate).is_err());
}

#[test]
fn explicit_environment_schema_is_optional_and_nonnullable() {
	let schema = serde_json::to_value(schemars::schema_for!(ProcessStartParams)).unwrap();
	assert!(!schema["required"]
		.as_array()
		.unwrap()
		.contains(&json!("hia_environment_profile")));
	let property = &schema["properties"]["hia_environment_profile"];
	let reference = property["$ref"].as_str().unwrap();
	let definition = schema
		.pointer(reference.strip_prefix('#').unwrap())
		.unwrap();
	assert_eq!(definition["type"], json!("string"));
	assert_eq!(definition["enum"], json!(["explicit-request-v1"]));
	assert!(property.get("anyOf").is_none());
}

#[test]
fn explicit_environment_changes_full_binding_and_cannot_match_old_request() {
	let original = request();
	let old_bytes = serde_json::to_vec(&request_binding(&original)).unwrap();
	let old_digest = request_digest(&original).unwrap();
	let mut selected = original.clone();
	selected.hia_environment_profile = Some(HiaEnvironmentProfile::ExplicitRequestV1);
	let mut independent: Value = serde_json::from_slice(&old_bytes).unwrap();
	independent["hia_environment_profile"] = json!("explicit-request-v1");
	let selected_bytes = serde_json::to_vec(&request_binding(&selected)).unwrap();
	assert_eq!(selected_bytes, serde_json::to_vec(&independent).unwrap());
	assert_eq!(
		String::from_utf8(selected_bytes.clone()).unwrap(),
		r#"{"args":[],"cpu_quota_percent":null,"cwd":null,"env":{},"executable":"/usr/bin/true","hia_environment_profile":"explicit-request-v1","host":"worker","memory_max_bytes":null,"nice":null,"stdin":null,"timeout_seconds":null}"#
	);
	let selected_digest = request_digest(&selected).unwrap();
	assert_ne!(old_digest, selected_digest);
	let expected = Sha256::digest(selected_bytes)
		.iter()
		.map(|byte| format!("{byte:02x}"))
		.collect::<String>();
	assert_eq!(selected_digest, expected);
	let mut record: JobRecord = serde_json::from_value(json!({
		"id":"original-job","host":"worker","ssh_target":"never-connect.invalid",
		"unit":"original-unit","remote_job_dir":"/state/jobs/original-job",
		"executable":"/usr/bin/true","args":[],"cwd":null,"env_keys":[],
		"created_unix_ms":1,"idempotency_key":"same-original-operation",
		"request_fingerprint":fingerprint(&old_digest),"request_digest":old_digest,
		"launch_state":"launched","execution_mode":"operator"
	}))
	.unwrap();
	assert!(matches_request(&record, &request_digest(&original).unwrap()).unwrap());
	assert!(!matches_request(&record, &selected_digest).unwrap());
	record.request_fingerprint = fingerprint(&selected_digest);
	record.request_digest = Some(selected_digest.clone());
	assert!(matches_request(&record, &selected_digest).unwrap());
	assert!(!matches_request(&record, &request_digest(&original).unwrap()).unwrap());
	selected.hia_environment_profile = None;
	assert_eq!(
		serde_json::to_vec(&request_binding(&selected)).unwrap(),
		old_bytes
	);
}

#[test]
fn explicit_environment_requires_native_operator_host_before_effects() {
	let mut params = request();
	let mut selected_host = host();
	assert!(validate_hia_environment_profile(&selected_host, &params).is_ok());
	params.hia_environment_profile = Some(HiaEnvironmentProfile::ExplicitRequestV1);
	assert!(validate_hia_environment_profile(&selected_host, &params).is_ok());
	selected_host.native_jobs = None;
	assert!(validate_hia_environment_profile(&selected_host, &params).is_err());
	let mut isolated = host();
	isolated.execution_mode = ExecutionMode::Isolated;
	assert!(validate_hia_environment_profile(&isolated, &params).is_err());
	let mut changed = host();
	changed.platform = Platform::Macos;
	assert!(validate_hia_environment_profile(&changed, &params).is_err());
	params.hia_environment_profile = None;
	assert!(validate_hia_environment_profile(&changed, &params).is_ok());
}

#[test]
fn explicit_environment_preserves_64_and_8192_native_bounds() {
	let mut params = request();
	params.hia_environment_profile = Some(HiaEnvironmentProfile::ExplicitRequestV1);
	params.env = (0..62)
		.map(|index| (format!("K{index}"), "value".into()))
		.collect();
	assert!(validate_hia_environment_profile(&host(), &params).is_ok());
	params.env.insert("ONE_TOO_MANY".into(), "value".into());
	assert!(validate_hia_environment_profile(&host(), &params).is_err());
	params.env = BTreeMap::from([("K".into(), "x".repeat(8190))]);
	assert!(validate_hia_environment_profile(&host(), &params).is_ok());
	params.env.get_mut("K").unwrap().push('x');
	assert!(validate_hia_environment_profile(&host(), &params).is_err());
	params.env = BTreeMap::from([("K".into(), "before\0after".into())]);
	assert!(validate_hia_environment_profile(&host(), &params).is_err());
}

#[test]
fn explicit_environment_cannot_replace_owner_or_invocation_fields() {
	let mut params = request();
	params.hia_environment_profile = Some(HiaEnvironmentProfile::ExplicitRequestV1);
	for key in [
		"INVOCATION_ID",
		"HEPTA_RUNTIME_JOB_ID",
		"HEPTA_RUNTIME_WORKER_ENTRY_FD",
		"HEPTA_RUNTIME_ENGINE_SCRATCH",
	] {
		params.env = BTreeMap::from([(key.into(), "forged".into())]);
		assert!(
			validate_hia_environment_profile(&host(), &params).is_err(),
			"{key}"
		);
	}
}
