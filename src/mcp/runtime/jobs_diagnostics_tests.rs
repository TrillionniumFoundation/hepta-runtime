// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Pure original-identity/unknown projections; no job, file, or SSH action.
use super::super::ssh::{classify_remote_failure, RemoteFailureKind};
use super::*;
use std::cell::Cell;

fn original() -> JobRecord {
	serde_json::from_value(json!({
		"id":"original","host":"fixture","ssh_target":"never-connect.invalid",
		"unit":"hepta-runtime-job-original","remote_job_dir":"/synthetic/state/jobs/original",
		"execution_mode":"operator","system_jobctl":false,
		"executable":"/usr/bin/false","args":[],"cwd":null,"env_keys":[],
		"created_unix_ms":1,"idempotency_key":"original-key","request_fingerprint":1,
		"request_digest":"a".repeat(64),"launch_state":"launch_unknown",
		"launch_error":"Remote launch outcome unavailable"
	}))
	.unwrap()
}

fn binding(record: &JobRecord) -> Value {
	let mut value = serde_json::to_value(record).unwrap();
	let object = value.as_object_mut().unwrap();
	object.remove("launch_state");
	object.remove("launch_error");
	value
}

fn typed(kind: RemoteFailureKind) -> anyhow::Error {
	classify_remote_failure(
		anyhow::anyhow!("SECRET password=token /private/path command --stdin"),
		kind,
	)
}

fn diagnostic(value: &Value, operation: &str, code: &str) {
	assert_eq!(
		value["diagnostic"],
		json!({"schema":"hepta.process-unknown-diagnostic.v1",
			"operation":operation,"code":code})
	);
	let raw = serde_json::to_string(value).unwrap();
	assert!(!raw.contains("SECRET"));
	assert!(!raw.contains("password="));
	assert!(!raw.contains("/private/path"));
	assert!(!raw.contains("command --stdin"));
	assert!(value["diagnostic"].to_string().len() < 160);
}

fn qualified_ack() -> Value {
	json!({
		"schema":"hepta.process-retire-unobserved-result.v2",
		"job_id":"original","job_dir":"/synthetic/state/jobs/original",
		"unit":"hepta-runtime-job-original","request_digest":"a".repeat(64),
		"state":"retired_unobserved","historical_execution_outcome":"unknown",
		"future_original_launch_fenced":true,"current_process_quiescence_verified":false,
		"business_effects_reverted":false,"original_request_must_not_be_replayed":true,
		"retirement_publication_confirmed":true,"reused_retirement":false,
		"fence_sha256":"b".repeat(64),"fence_bytes":1000,
		"created_unix_ms":1000,"retirement_observed_unix_ms":1001,
		"retirement_profile":RETIREMENT_CURRENT_PROFILE,
		"qualified_current_start_helper_sha256":RETIREMENT_CURRENT_START_SHA256,
		"qualified_legacy_start_helper_sha256":RETIREMENT_LEGACY_START_SHA256,
		"qualified_current_start_closure_sha256":RETIREMENT_CURRENT_CLOSURE_SHA256,
		"directory_identity":{"device":1,"inode":2,"uid":1000},
		"launch_lock_identity":{"device":1,"inode":3,"uid":1000}
	})
}

#[test]
fn launch_failure_categories_preserve_original_identity_and_no_retry() {
	for (kind, code) in [
		(RemoteFailureKind::Capture, "transport_capture_failed"),
		(RemoteFailureKind::NonzeroExit, "ssh_process_nonzero_exit"),
		(
			RemoteFailureKind::InvalidJson,
			"remote_response_invalid_json",
		),
	] {
		let mut record = original();
		let before = binding(&record);
		let persisted = Cell::new(0);
		let result = preserve_launch_outcome(&mut record, Err(typed(kind)), |_| {
			persisted.set(persisted.get() + 1);
			Ok(())
		});
		assert_eq!(persisted.get(), 1);
		assert_eq!(binding(&record), before);
		assert_eq!(record.launch_state, "launch_unknown");
		assert!(record
			.launch_error
			.as_deref()
			.unwrap()
			.ends_with(format!("[{code}]").as_str()));
		assert!(!record.launch_error.as_deref().unwrap().contains("SECRET"));
		assert!(!result.local_record_pending);
		assert_eq!(result.value["job_id"], "original");
		assert_eq!(result.value["state"], "launch_unknown");
		assert_eq!(result.value["status_authoritative"], false);
		assert_eq!(result.value["automatic_retry"], false);
		diagnostic(&result.value, "launch", code);
		assert!(!reconcile_retry_allowed(&record));
	}
}

#[test]
fn launch_unclassified_error_cannot_supply_its_own_diagnostic_code() {
	let mut record = original();
	let result = preserve_launch_outcome(
		&mut record,
		Err(anyhow::anyhow!("SECRET ssh_process_nonzero_exit")),
		|_| Ok(()),
	);
	diagnostic(&result.value, "launch", "remote_call_failed");
}

#[test]
fn invalid_launch_ack_is_separate_and_does_not_echo_the_ack() {
	for ack in [
		Value::Null,
		json!([]),
		json!({"ok":true,"backend":"systemd","unit":"foreign","password":"SECRET"}),
		json!({"ok":false,"diagnostic":{"code":"SECRET"}}),
	] {
		let mut record = original();
		let result = preserve_launch_outcome(&mut record, Ok(ack), |_| Ok(()));
		diagnostic(&result.value, "launch", "launch_acknowledgement_invalid");
		assert_eq!(result.value["state"], "launch_unknown");
	}
}

#[test]
fn accepted_launch_ack_remains_unchanged() {
	let mut record = original();
	let before = binding(&record);
	let ack = json!({"ok":true,"backend":"detached","launcher_pid":123});
	let result = preserve_launch_outcome(&mut record, Ok(ack.clone()), |_| Ok(()));
	assert_eq!(result.value, ack);
	assert_eq!(record.launch_state, "launched");
	assert!(record.launch_error.is_none());
	assert_eq!(binding(&record), before);
}

#[test]
fn failed_record_publication_keeps_the_original_diagnostic_and_pending_flag() {
	let mut record = original();
	let result =
		preserve_launch_outcome(&mut record, Err(typed(RemoteFailureKind::Capture)), |_| {
			Err(anyhow::anyhow!("SECRET local path"))
		});
	assert!(result.local_record_pending);
	diagnostic(&result.value, "launch", "transport_capture_failed");
}

#[test]
fn status_remote_failure_is_unknown_but_policy_failure_remains_a_hard_error() {
	for (kind, code) in [
		(RemoteFailureKind::Capture, "transport_capture_failed"),
		(RemoteFailureKind::NonzeroExit, "ssh_process_nonzero_exit"),
		(
			RemoteFailureKind::InvalidJson,
			"remote_response_invalid_json",
		),
	] {
		let value = retain_status_observation("original", Err(typed(kind))).unwrap();
		diagnostic(&value, "status", code);
		assert_eq!(value["state"], "status_unavailable");
		assert_eq!(value["status_authoritative"], false);
		assert_eq!(value["automatic_retry"], false);
	}
	let error = retain_status_observation("original", Err(anyhow::anyhow!("host binding changed")))
		.unwrap_err();
	assert_eq!(error.to_string(), "host binding changed");
	let original = json!({"state":"running","job_id":"original"});
	assert_eq!(
		retain_status_observation("original", Ok(original.clone())).unwrap(),
		original
	);
}

#[tokio::test]
async fn same_key_reuse_retains_unknown_lane_and_classifies_only_observation() {
	let record = original();
	let before = serde_json::to_value(&record).unwrap();
	let mut guard = Some(());
	let value = read_reuse_status(&record, false, &mut guard, async {
		Err(typed(RemoteFailureKind::Capture))
	})
	.await;
	assert!(guard.is_some());
	assert_eq!(serde_json::to_value(&record).unwrap(), before);
	diagnostic(&value, "status", "transport_capture_failed");
	let unknown =
		unavailable_status_after_error("original", &anyhow::anyhow!("SECRET private source"));
	diagnostic(&unknown, "status", "status_observation_failed");
}

#[test]
fn retirement_failure_categories_keep_unknown_history_and_null_fence() {
	let record = original();
	let before = serde_json::to_value(&record).unwrap();
	for (kind, code) in [
		(RemoteFailureKind::Capture, "transport_capture_failed"),
		(RemoteFailureKind::NonzeroExit, "ssh_process_nonzero_exit"),
		(
			RemoteFailureKind::InvalidJson,
			"remote_response_invalid_json",
		),
	] {
		let value = retain_retirement_outcome(&record, Err(typed(kind)));
		diagnostic(&value, "retirement", code);
		assert_eq!(value["state"], "retirement_unknown");
		assert_eq!(value["historical_execution_outcome"], "unknown");
		assert!(value["future_original_launch_fenced"].is_null());
		assert_eq!(value["original_request_must_not_be_replayed"], true);
		assert_eq!(value["automatic_retry"], false);
		assert_eq!(serde_json::to_value(&record).unwrap(), before);
	}
}

#[test]
fn retirement_ack_validation_is_unchanged_and_its_rejection_is_distinct() {
	let record = original();
	let valid = qualified_ack();
	assert_eq!(retain_retirement_outcome(&record, Ok(valid.clone())), valid);
	for extra in [json!({"password":"SECRET"}), json!({"job_id":"foreign"})] {
		let mut invalid = qualified_ack();
		for (key, value) in extra.as_object().unwrap() {
			invalid[key] = value.clone();
		}
		let value = retain_retirement_outcome(&record, Ok(invalid));
		diagnostic(&value, "retirement", "retirement_acknowledgement_invalid");
		assert!(value["future_original_launch_fenced"].is_null());
	}
	let fallback = retain_retirement_outcome(&record, Err(anyhow::anyhow!("SECRET unclassified")));
	diagnostic(&fallback, "retirement", "remote_call_failed");
}

#[test]
fn audit_publication_failure_does_not_replace_the_received_diagnostic() {
	let value = retain_retirement_outcome(&original(), Err(typed(RemoteFailureKind::Capture)));
	let result = retain_result_after_audit(value, Err(anyhow::anyhow!("SECRET")));
	assert_eq!(result["audit_recorded"], false);
	diagnostic(&result, "retirement", "transport_capture_failed");
	assert_eq!(result["state"], "retirement_unknown");
	assert!(result["future_original_launch_fenced"].is_null());
}
