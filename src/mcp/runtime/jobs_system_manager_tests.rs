// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Frozen transport selection; no manager service or native image is started.
use super::super::hia_release_terminal_profile::{self, ManagerScope};
use super::*;

fn original() -> JobRecord {
	serde_json::from_value(json!({
		"execution_mode":"operator", "system_jobctl":false,
		"id":"original", "host":"fixture", "ssh_target":"never-connect.invalid",
		"unit":"hepta-runtime-job-original", "remote_job_dir":"/never-launch/jobs/original",
		"executable":"/usr/bin/false", "args":[], "cwd":null, "env_keys":[],
		"created_unix_ms":17, "idempotency_key":"original-key", "request_fingerprint":19,
		"request_digest":"a".repeat(64), "launch_state":"launched", "launch_error":null
	}))
	.unwrap()
}

#[test]
fn explicit_manager_and_pool_combination_refuses_instead_of_falling_back() {
	use hia_release_terminal_profile::validate_manager_observation_transport;
	for pool_requested in [false, true] {
		validate_manager_observation_transport(None, pool_requested).unwrap();
	}
	for scope in [
		ManagerScope::SystemManagerOwnedParentV1,
		ManagerScope::SystemManagerOwnedParentSudoNV1,
	] {
		validate_manager_observation_transport(Some(scope), false).unwrap();
		let error = validate_manager_observation_transport(Some(scope), true).unwrap_err();
		assert!(error.to_string().contains("no direct fallback"));
	}
}

#[test]
fn old_job_bytes_and_observation_sources_do_not_select_a_new_manager() {
	let record = original();
	let raw = serde_json::to_vec(&record).unwrap();
	assert!(serde_json::to_value(&record)
		.unwrap()
		.get("manager_scope")
		.is_none());
	let decoded: JobRecord = serde_json::from_slice(&raw).unwrap();
	assert_eq!(raw, serde_json::to_vec(&decoded).unwrap());
	for code in [STATUS_CODE, READ_CODE, CANCEL_CODE] {
		assert_eq!(
			bound_remote_code_for(&decoded, code).unwrap(),
			bound_remote_code(code).unwrap()
		);
	}
	let mut query = json!({"job_id":"original"});
	bind_manager_query(&decoded, &mut query).unwrap();
	assert_eq!(query, json!({"job_id":"original"}));
	let mut unknown = serde_json::to_value(&record).unwrap();
	unknown["manager_scope"] = json!("some-current-manager-config");
	assert!(serde_json::from_value::<JobRecord>(unknown).is_err());
}

#[test]
fn persisted_manager_scope_survives_owned_and_borrowed_reads_and_changes_binding() {
	let old = original();
	let mut record = old.clone();
	record.manager_scope = Some(ManagerScope::SystemManagerOwnedParentV1);
	let root = tempfile::tempdir().unwrap();
	let path = root.path().join("original.json");
	save_record_at(&path, &record).unwrap();
	let decoded = read_record_at(&path, "original").unwrap();
	let mut buffer = Vec::new();
	let borrowed = read_borrowed_record_at_into(&path, "original", &mut buffer).unwrap();
	assert_eq!(decoded, record);
	assert_eq!(borrowed.into_owned(), record);
	assert_ne!(
		job_record_binding_digest(&old).unwrap(),
		job_record_binding_digest(&record).unwrap()
	);
	let mut query = json!({"job_id":"original"});
	bind_manager_query(&decoded, &mut query).unwrap();
	assert_eq!(query["manager_scope"], "system-manager-owned-parent-v1");
	for code in [STATUS_CODE, READ_CODE, CANCEL_CODE] {
		assert_ne!(
			bound_remote_code_for(&decoded, code).unwrap(),
			bound_remote_code(code).unwrap()
		);
	}
}

#[test]
fn selected_ack_cannot_adopt_user_manager_jobctl_detached_or_another_unit() {
	let mut record = original();
	record.manager_scope = Some(ManagerScope::SystemManagerOwnedParentV1);
	let ack = json!({"ok":true, "backend":"systemd_system_owned_parent",
		"manager_scope":"system-manager-owned-parent-v1", "unit":record.unit});
	assert!(trusted_launch_ack(&record, &ack));
	for (field, value) in [
		("ok", json!(false)),
		("backend", json!("systemd")),
		("backend", json!("systemd_system")),
		("backend", json!("detached")),
		("manager_scope", Value::Null),
		("unit", json!("another-unit")),
	] {
		let mut changed = ack.clone();
		changed[field] = value;
		assert!(!trusted_launch_ack(&record, &changed), "{field}");
	}
	record.system_jobctl = true;
	record.execution_mode = ExecutionMode::Isolated;
	assert!(!trusted_launch_ack(&record, &ack));
	assert!(!trusted_launch_ack(
		&record,
		&json!({"ok":true, "backend":"systemd_system"})
	));
}

#[test]
fn manager_selection_is_not_a_public_process_argument_or_old_retirement_tuple() {
	let mut request = json!({"host":"fixture", "executable":"/usr/bin/false", "args":[]});
	assert!(serde_json::from_value::<ProcessStartParams>(request.clone()).is_ok());
	request["manager_scope"] = json!("system-manager-owned-parent-v1");
	assert!(serde_json::from_value::<ProcessStartParams>(request).is_err());
	let mut record = original();
	record.launch_state = "launch_unknown".into();
	let params = ProcessRetireUnobservedParams {
		host: record.host.clone(),
		job_id: record.id.clone(),
		expected_request_digest: "a".repeat(64),
		acknowledge_historical_unknown: true,
	};
	validate_retirement_authorization(&record, &params).unwrap();
	record.manager_scope = Some(ManagerScope::SystemManagerOwnedParentV1);
	assert!(validate_retirement_authorization(&record, &params).is_err());
}

#[test]
fn existing_sudo_scope_is_frozen_and_cannot_accept_a_direct_manager_ack() {
	let mut direct = original();
	direct.manager_scope = Some(ManagerScope::SystemManagerOwnedParentV1);
	let mut selected = direct.clone();
	selected.manager_scope = Some(ManagerScope::SystemManagerOwnedParentSudoNV1);
	let raw = serde_json::to_vec(&selected).unwrap();
	let restored: JobRecord = serde_json::from_slice(&raw).unwrap();
	assert_eq!(restored, selected);
	assert_ne!(
		job_record_binding_digest(&direct).unwrap(),
		job_record_binding_digest(&selected).unwrap()
	);
	let mut query = json!({"job_id":"original"});
	bind_manager_query(&restored, &mut query).unwrap();
	assert_eq!(
		query["manager_scope"],
		"system-manager-owned-parent-sudo-n-v1"
	);
	let mut ack = json!({"ok":true,"unit":selected.unit,
		"backend":"systemd_system_owned_parent","manager_scope":"system-manager-owned-parent-v1"});
	assert!(!trusted_launch_ack(&restored, &ack));
	ack["manager_scope"] = json!("system-manager-owned-parent-sudo-n-v1");
	assert!(trusted_launch_ack(&restored, &ack));
	assert!(!trusted_launch_ack(&direct, &ack));
	selected.system_jobctl = true;
	assert!(!trusted_launch_ack(&selected, &ack));
}

#[cfg(unix)]
#[test]
fn expanded_manager_launch_fits_the_real_argument_and_refuses_before_effects() {
	use std::io::Write;
	use std::process::{Command, Stdio};

	let launch = format!(
		"HIA_WORKER_ENTRY_SOURCE = {}\nHIA_WORKER_TERMINAL_SOURCE = {}\n{}",
		serde_json::to_string(include_str!("hia_worker_entry.py")).unwrap(),
		serde_json::to_string(include_str!("hia_worker_terminal.py")).unwrap(),
		hia_release_terminal_profile::manager_launch_code(START_CODE).unwrap()
	);
	let code = private_remote_code(&launch).unwrap();
	assert!(code.len() < 128 * 1024);
	assert!(format!("python3 -c {}", super::super::ssh::shell_quote(&code)).len() < 128 * 1024);
	let mut child = Command::new("python3")
		.args(["-I", "-S", "-B", "-c", &code])
		.stdin(Stdio::piped())
		.stdout(Stdio::piped())
		.stderr(Stdio::piped())
		.spawn()
		.unwrap();
	child.stdin.take().unwrap().write_all(b"{}\n").unwrap();
	let output = child.wait_with_output().unwrap();
	assert_eq!(output.status.code(), Some(1));
	assert!(output.stdout.is_empty());
	assert_eq!(
		String::from_utf8(output.stderr).unwrap(),
		"explicit original system-manager scope missing\n"
	);
}

#[test]
fn owned_parent_source_controls_cover_cleanup_and_same_keeper_replay() {
	let output = std::process::Command::new("python3")
		.args(["-I", "-B", "-m", "unittest", "discover", "-s"])
		.arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/mcp/runtime"))
		.args(["-p", "hia_worker_system_manager_tests.py", "-v"])
		.output()
		.unwrap();
	assert!(
		output.status.success(),
		"{}\n{}",
		String::from_utf8_lossy(&output.stdout),
		String::from_utf8_lossy(&output.stderr)
	);
	let report = String::from_utf8(output.stderr).unwrap();
	assert!(report.contains("Ran 37 tests"), "{report}");
	assert!(!report.contains("skipped"), "{report}");
}

#[test]
fn installed_native_success_record_keeps_its_original_scope_on_every_read() {
	let mut record = original();
	record.manager_scope = Some(ManagerScope::SystemManagerInstalledGatewaySuccessV1);
	let root = tempfile::tempdir().unwrap();
	let path = root.path().join("original.json");
	save_record_at(&path, &record).unwrap();
	let restored = read_record_at(&path, "original").unwrap();
	let mut buffer = Vec::new();
	let borrowed = read_borrowed_record_at_into(&path, "original", &mut buffer).unwrap();
	assert_eq!(restored, record);
	assert_eq!(borrowed.into_owned(), record);
	let raw = serde_json::to_value(&restored).unwrap();
	assert_eq!(
		raw["manager_scope"],
		"system-manager-installed-gateway-success-v1"
	);
	assert_eq!(raw["system_jobctl"], false);
	assert!(raw.get("hia_worker_execution_protocol").is_none());
	assert!(raw.get("hia_native_read_execution_protocol").is_none());
	let mut query = json!({"job_id":"original"});
	bind_manager_query(&restored, &mut query).unwrap();
	assert_eq!(
		query["manager_scope"],
		"system-manager-installed-gateway-success-v1"
	);
	for code in [STATUS_CODE, READ_CODE, CANCEL_CODE] {
		assert_ne!(
			bound_remote_code_for(&restored, code).unwrap(),
			bound_remote_code(code).unwrap()
		);
	}
	let ack = json!({"ok":true, "backend":"systemd_system_owned_parent",
        "manager_scope":"system-manager-installed-gateway-success-v1", "unit":record.unit});
	assert!(trusted_launch_ack(&restored, &ack));
	for old_scope in [
		ManagerScope::SystemManagerInstalledGatewayV1,
		ManagerScope::SystemManagerOwnedParentSuccessSudoNV1,
	] {
		let mut changed = restored.clone();
		changed.manager_scope = Some(old_scope);
		assert!(!trusted_launch_ack(&changed, &ack));
		assert_ne!(
			job_record_binding_digest(&restored).unwrap(),
			job_record_binding_digest(&changed).unwrap()
		);
	}
	let mut privileged = restored;
	privileged.system_jobctl = true;
	assert!(!trusted_launch_ack(&privileged, &ack));
}

#[test]
fn installed_native_success_is_not_a_public_argument_or_legacy_retirement_authority() {
	let mut request = json!({"host":"fixture", "executable":"/usr/bin/false", "args":[]});
	request["manager_scope"] = json!("system-manager-installed-gateway-success-v1");
	assert!(serde_json::from_value::<ProcessStartParams>(request).is_err());
	let mut record = original();
	record.launch_state = "launch_unknown".into();
	record.manager_scope = Some(ManagerScope::SystemManagerInstalledGatewaySuccessV1);
	let params = ProcessRetireUnobservedParams {
		host: record.host.clone(),
		job_id: record.id.clone(),
		expected_request_digest: "a".repeat(64),
		acknowledge_historical_unknown: true,
	};
	assert!(validate_retirement_authorization(&record, &params).is_err());
	hia_release_terminal_profile::validate_manager_observation_transport(
		record.manager_scope,
		false,
	)
	.unwrap();
	assert!(
		hia_release_terminal_profile::validate_manager_observation_transport(
			record.manager_scope,
			true
		)
		.is_err()
	);
}
