// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Closed capabilities and original-request identity for private v4 children.

use super::*;

#[test]
fn recovery_never_exposes_an_effect_or_unknown_method() {
	for name in [
		"process_start",
		"shell_start",
		"shell",
		"pty_start",
		"pty_write",
		"view",
		"binary_write",
		"str_replace",
		"async_start",
		"operation_start",
		"privileged_action",
		"hia_candidate",
		"hia_emit",
		"hia_adopt",
		"process_cancel",
		"process_retire_unobserved",
		"process_list",
		"unknown",
		"",
		"Process_status",
		"process_status\0",
	] {
		assert!(!Role::Recovery.allows_tool(name), "{name}");
	}
	for name in [OBSERVER, "process_status", "process_read", "process_wait"] {
		assert!(Role::Recovery.allows_tool(name));
		assert!(Role::Production.allows_tool(name));
	}
	assert!(Role::Production.allows_tool("process_start"));
	assert!(!Role::Production.allows_tool("shell_start"));
	assert!(!Role::Ordinary.allows_tool(OBSERVER));
	assert!(Role::Ordinary.allows_tool("view"));
}

#[test]
fn unknown_or_unconfigured_roles_do_not_become_recovery() {
	assert_eq!(Role::parse(None).unwrap(), Role::Ordinary);
	assert_eq!(Role::parse(Some("recovery")).unwrap(), Role::Recovery);
	for role in ["", "legacy", "Recovery", "production "] {
		assert!(Role::parse(Some(role)).is_err());
	}
}

fn namespace() -> RemoteIdentity {
	RemoteIdentity {
		schema: "hepta.operator.remote-namespace.v4".to_owned(),
		platform: "linux".to_owned(),
		boot_session: "00000000-0000-0000-0000-000000000001".to_owned(),
		path: "/home/fixture/private/jobs".to_owned(),
		device: 17,
		inode: 200,
		uid: 1000,
		mode: 0o700,
		ancestors: vec![
			DirectoryId {
				device: 17,
				inode: 1,
			},
			DirectoryId {
				device: 17,
				inode: 200,
			},
		],
	}
}

#[test]
fn remote_namespace_requires_actual_boot_directory_and_ancestry_binding() {
	let good = namespace();
	validate_remote_identity(&good, &good.path, config::Platform::Linux).unwrap();
	assert!(validate_remote_identity(&good, "/other/jobs", config::Platform::Linux).is_err());
	assert!(validate_remote_identity(&good, &good.path, config::Platform::Macos).is_err());
	for field in ["schema", "platform", "boot_session", "path"] {
		let mut encoded = serde_json::to_value(&good).unwrap();
		encoded[field] = json!("wrong");
		let bad: RemoteIdentity = serde_json::from_value(encoded).unwrap();
		assert!(validate_remote_identity(&bad, &good.path, config::Platform::Linux).is_err());
	}
	for (field, value) in [("mode", 0o755), ("inode", 0)] {
		let mut encoded = serde_json::to_value(&good).unwrap();
		encoded[field] = json!(value);
		let bad: RemoteIdentity = serde_json::from_value(encoded).unwrap();
		assert!(validate_remote_identity(&bad, &good.path, config::Platform::Linux).is_err());
	}
	let mut bad = namespace();
	bad.ancestors.pop();
	assert!(validate_remote_identity(&bad, &good.path, config::Platform::Linux).is_err());
	let mut extra = serde_json::to_value(&good).unwrap();
	extra["alias"] = json!("same-host");
	assert!(serde_json::from_value::<RemoteIdentity>(extra).is_err());
}

#[test]
fn native_request_digest_binds_secret_input_and_defaults_without_key_confusion() {
	let minimal: jobs::ProcessStartParams = serde_json::from_value(json!({
		"host":"fixture-host", "executable":"/bin/true", "idempotency_key":"key"
	}))
	.unwrap();
	let explicit: jobs::ProcessStartParams = serde_json::from_value(json!({
		"host":"fixture-host", "executable":"/bin/true", "idempotency_key":"key",
		"args":[],"env":{},"cwd":null,"stdin":null,"nice":null,
		"memory_max_bytes":null,"cpu_quota_percent":null,"timeout_seconds":null
	}))
	.unwrap();
	assert_eq!(
		jobs::request_digest(&minimal).unwrap(),
		jobs::request_digest(&explicit).unwrap()
	);
	assert_eq!(
		jobs::request_digest(&minimal).unwrap(),
		"4f3de2b976b87d406bbb09042c6a0e5b8a31d9de1be559b212b7ef218a62e37b"
	);
	for field in ["host", "executable", "stdin", "cwd"] {
		let mut changed = serde_json::to_value(&explicit).unwrap();
		changed[field] = json!("different");
		let changed: jobs::ProcessStartParams = serde_json::from_value(changed).unwrap();
		assert_ne!(
			jobs::request_digest(&minimal).unwrap(),
			jobs::request_digest(&changed).unwrap()
		);
	}
	let mut changed = explicit.clone();
	changed
		.env
		.insert("TOKEN".to_owned(), "different".to_owned());
	assert_ne!(
		jobs::request_digest(&minimal).unwrap(),
		jobs::request_digest(&changed).unwrap()
	);
	let mut another_key = minimal.clone();
	another_key.idempotency_key = Some("other".to_owned());
	assert_eq!(
		jobs::request_digest(&minimal).unwrap(),
		jobs::request_digest(&another_key).unwrap()
	);
}

fn capacity_fixture() -> (jobs::ProcessStartParams, config::HostConfig) {
	let params = serde_json::from_value(json!({"host":"fixture-host","executable":"/bin/true",
		"idempotency_key":"original-key"}))
	.unwrap();
	let host = serde_json::from_value(
		json!({"ssh_target":"fixture-ssh","remote_state_dir":"/home/fixture/original"}),
	)
	.unwrap();
	(params, host)
}

fn original_full_receipt(params: &jobs::ProcessStartParams, host: &config::HostConfig) -> Value {
	let mut job = bound_job(params, host, "fixture-original").unwrap();
	job["executable"] = json!(params.executable);
	job["args"] = json!(params.args);
	job["cwd"] = json!(params.cwd);
	job["env_keys"] = json!(params.env.keys().collect::<Vec<_>>());
	json!({"job":job,"reused":true,"retried_launch":false,"launch":null,"observation_only":true})
}

#[test]
fn exact_request_capacity_and_one_byte_overflow_are_checked_before_native_dispatch() {
	let (mut params, host) = capacity_fixture();
	params.stdin = Some(String::new());
	let base = serde_json::to_vec(&params).unwrap().len();
	params.stdin = Some("x".repeat(MAX_REQUEST_BYTES - base));
	assert_eq!(
		serde_json::to_vec(&params).unwrap().len(),
		MAX_REQUEST_BYTES
	);
	validate_request_capacity(&params, &host).unwrap();
	let raw = serde_json::to_string_pretty(&original_full_receipt(&params, &host)).unwrap();
	let compact = compact_receipt(&params, &host, &raw, true).unwrap();
	assert!(serde_json::to_vec(&compact).unwrap().len() < 2048);
	assert!(compact["job"].get("stdin").is_none());
	params.stdin.as_mut().unwrap().push('x');
	assert_eq!(
		serde_json::to_vec(&params).unwrap().len(),
		MAX_REQUEST_BYTES + 1
	);
	assert!(validate_request_capacity(&params, &host).is_err());
}

#[test]
fn amplified_native_argv_receipt_is_compact_before_mcp_text_encoding() {
	let (mut params, host) = capacity_fixture();
	params.args = vec![String::new(); 16000];
	validate_request_capacity(&params, &host).unwrap();
	let raw = serde_json::to_string_pretty(&original_full_receipt(&params, &host)).unwrap();
	assert!(raw.len() > MAX_RESPONSE_BYTES);
	let compact = compact_receipt(&params, &host, &raw, true).unwrap();
	let text = serde_json::to_string(&compact).unwrap();
	assert!(text.len() < 2048);
	let frame = json!({"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":text}],"isError":false}});
	assert!(serde_json::to_vec(&frame).unwrap().len() < 4096);
	let mut invalid = original_full_receipt(&params, &host);
	invalid["job"]["args"][0] = json!("different");
	assert!(compact_receipt(
		&params,
		&host,
		&serde_json::to_string(&invalid).unwrap(),
		true
	)
	.is_err());
}

#[test]
fn compact_receipt_requires_full_native_job_binding_and_observation_semantics() {
	let (params, host) = capacity_fixture();
	for field in [
		"id",
		"host",
		"ssh_target",
		"remote_job_dir",
		"idempotency_key",
		"request_digest",
		"executable",
		"args",
		"cwd",
		"env_keys",
	] {
		let mut changed = original_full_receipt(&params, &host);
		changed["job"][field] = json!("different");
		assert!(
			compact_receipt(
				&params,
				&host,
				&serde_json::to_string(&changed).unwrap(),
				true
			)
			.is_err(),
			"{field}"
		);
	}
	for (field, value) in [
		("retried_launch", json!(true)),
		("launch", json!({})),
		("observation_only", json!(false)),
		("reused", json!(1)),
	] {
		let mut changed = original_full_receipt(&params, &host);
		changed[field] = value;
		assert!(
			compact_receipt(
				&params,
				&host,
				&serde_json::to_string(&changed).unwrap(),
				true
			)
			.is_err(),
			"{field}"
		);
	}
}
