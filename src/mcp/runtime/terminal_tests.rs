// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Lost acknowledgements retain the authorized persistent terminal identity.
use super::*;

#[tokio::test]
async fn terminal_starts_serialize_only_the_same_identity() {
	let locks = TerminalStartLocks::default();
	let slow = locks.get("dpty-slow-host").unwrap();
	let held = slow.lock().await;
	let same = locks.get("dpty-slow-host").unwrap();
	assert!(Arc::ptr_eq(&slow, &same));
	assert!(same.try_lock().is_err());
	let healthy = locks.get("dpty-healthy-host").unwrap();
	assert!(healthy.try_lock().is_ok());
	// A cancelled waiter releases its reference; later requests retain the same lock.
	{
		let waiting = same.clone().lock_owned();
		tokio::pin!(waiting);
		assert!(
			std::future::poll_fn(|cx| std::task::Poll::Ready(
				std::future::Future::poll(waiting.as_mut(), cx).is_pending()
			))
			.await
		);
	}
	drop(held);
	assert!(same.try_lock().is_ok());
}

#[test]
fn terminal_start_lock_registry_reclaims_dormant_ids_without_splitting_live_ids() {
	let locks = TerminalStartLocks::default();
	let active = locks.get("dpty-active").unwrap();
	for serial in 0..4096 {
		drop(locks.get(&format!("dpty-{serial}")).unwrap());
	}
	assert!(locks.locks.lock().unwrap().len() <= 1024);
	assert!(Arc::ptr_eq(&active, &locks.get("dpty-active").unwrap()));
}

#[test]
fn terminal_start_lock_registry_reclaims_burst_on_hot_lookup_and_shrinks_capacity() {
	let locks = TerminalStartLocks::default();
	let hot = locks.get("dpty-hot").unwrap();
	let burst: Vec<_> = (0..4096)
		.map(|serial| locks.get(&format!("dpty-burst-{serial}")).unwrap())
		.collect();
	let peak_capacity = locks.locks.lock().unwrap().capacity();
	assert!(peak_capacity > START_LOCK_CLEANUP_THRESHOLD * 4);
	drop(burst);
	assert!(Arc::ptr_eq(&hot, &locks.get("dpty-hot").unwrap()));
	let retained = locks.locks.lock().unwrap();
	assert_eq!(retained.len(), 1);
	assert!(retained.capacity() <= START_LOCK_CLEANUP_THRESHOLD * 4);
	assert!(retained.capacity() < peak_capacity);
}

#[tokio::test]
async fn terminal_start_lock_registry_keeps_owned_waiter_during_cleanup_and_cancel() {
	let locks = TerminalStartLocks::default();
	let initial = locks.get("dpty-owned-waiter").unwrap();
	let identity = Arc::as_ptr(&initial);
	let held = initial.lock_owned().await;
	let surviving;
	{
		let waiting = locks.get("dpty-owned-waiter").unwrap().lock_owned();
		tokio::pin!(waiting);
		assert!(
			std::future::poll_fn(|cx| std::task::Poll::Ready(
				std::future::Future::poll(waiting.as_mut(), cx).is_pending()
			))
			.await
		);
		// Only the queued owned future retains this lock during the cleanup below.
		drop(held);
		for serial in 0..START_LOCK_CLEANUP_THRESHOLD {
			drop(locks.get(&format!("dpty-cleanup-{serial}")).unwrap());
		}
		surviving = locks.get("dpty-owned-waiter").unwrap();
		assert_eq!(identity, Arc::as_ptr(&surviving));
		assert!(surviving.try_lock().is_err());
	}
	// Cancelling the queued future releases its reserved permit for the next call.
	assert!(surviving.try_lock().is_ok());
	assert!(Arc::ptr_eq(
		&surviving,
		&locks.get("dpty-owned-waiter").unwrap()
	));
}

fn record() -> TerminalRecord {
	TerminalRecord {
		session_id: "dpty-existing".into(),
		host: "target-host".into(),
		ssh_target: "pinned-target".into(),
		remote_state_dir: "/private/state".into(),
		job_dir: "/private/state/terminals/dpty-existing".into(),
		request: json!({"env":{"SECRET":"credential"}}),
		created_unix_ms: None,
		source_identity: None,
		terminal_source_sha256: None,
		terminal_source_scope: None,
	}
}

#[test]
fn terminal_inventory_metadata_does_not_disclose_private_request_arguments() {
	let mut record = record();
	record.request = json!({"executable":"/usr/bin/python3","args":["-c","PRIVATE_PROGRAM"],
		"cwd":"/PRIVATE_PATH","env":{"PRIVATE_KEY":"PRIVATE_SECRET"}});
	record.created_unix_ms = Some(1_796_195_000_000);
	record.terminal_source_sha256 = Some(terminal_source_digest().to_owned());
	record.terminal_source_scope = Some(TERMINAL_SOURCE_SCOPE.to_owned());
	let value = summary(&record, true).unwrap();
	assert_eq!(value["executable"], "/usr/bin/python3");
	assert_eq!(value["argument_count"], 2);
	assert_eq!(value["created_unix_ms"], 1_796_195_000_000u64);
	assert_eq!(value["status_authoritative"], false);
	assert_eq!(value["terminal_source_sha256"], terminal_source_digest());
	assert_eq!(value["source_identity_scope"], TERMINAL_SOURCE_SCOPE);
	assert!(!value.to_string().contains("PRIVATE_"));
	let before = value["request_sha256"].clone();
	record.request["args"][1] = json!("CHANGED_PRIVATE_PROGRAM");
	assert_ne!(summary(&record, true).unwrap()["request_sha256"], before);
}

#[test]
fn old_terminal_records_keep_unknown_creation_and_source_metadata() {
	let mut old = serde_json::to_value(record()).unwrap();
	old.as_object_mut().unwrap().remove("created_unix_ms");
	old.as_object_mut()
		.unwrap()
		.remove("terminal_source_sha256");
	let old: TerminalRecord = serde_json::from_value(old).unwrap();
	let value = summary(&old, false).unwrap();
	assert!(value["created_unix_ms"].is_null());
	assert!(value["terminal_source_sha256"].is_null());
	assert_eq!(value["status"]["state"], "inspect_with_pty_read");
}

#[test]
fn measured_terminal_source_keeps_creation_scope_separate_from_caller_claims() {
	let mut retained = record();
	retained.request = json!({"executable":"/PRIVATE_EXECUTABLE", "args":[], "cwd":null});
	retained.source_identity = Some(PtySourceIdentity {
		repository: Some("caller-repository".into()),
		revision: "unverified-claim".into(),
		dirty: Some(true),
	});
	retained.terminal_source_sha256 = Some("a".repeat(64));
	let original = serde_json::to_vec(&retained).unwrap();
	let hidden = inventory_row(&retained, false).unwrap();
	assert!(hidden["executable"].is_null());
	assert!(hidden.get("launch_metadata").is_none());
	assert_eq!(hidden["terminal_source_sha256"], "a".repeat(64));
	assert_eq!(
		hidden["source_identity_scope"],
		LEGACY_TERMINAL_SOURCE_SCOPE
	);
	assert!(!hidden.to_string().contains("PRIVATE_"));
	let explicit = inventory_row(&retained, true).unwrap();
	assert_eq!(
		explicit["launch_metadata"]["source_identity"]["revision"],
		"unverified-claim"
	);
	assert_eq!(
		explicit["launch_metadata"]["source_identity_verified"],
		false
	);
	assert_eq!(
		explicit["terminal_source_sha256"],
		hidden["terminal_source_sha256"]
	);
	assert_eq!(serde_json::to_vec(&retained).unwrap(), original);
	assert!(validate_start_retry(&retained, &retained.request, &retained.source_identity).is_ok());
	retained.terminal_source_scope = Some(TERMINAL_SOURCE_SCOPE.to_owned());
	assert_eq!(
		inventory_row(&retained, false).unwrap()["source_identity_scope"],
		TERMINAL_SOURCE_SCOPE
	);
	retained.terminal_source_scope = Some("unmeasured-whole-runtime".into());
	assert!(inventory_row(&retained, false).is_err());
	retained.terminal_source_sha256 = None;
	assert!(inventory_row(&retained, false).is_err());
}

#[test]
fn terminal_executable_summary_is_utf8_bounded_and_invalid_source_is_refused() {
	let mut record = record();
	record.request["executable"] = json!("命".repeat(100));
	let value = summary(&record, true).unwrap();
	assert_eq!(value["executable_truncated"], true);
	assert!(value["executable"].as_str().unwrap().len() <= 256);
	record.terminal_source_sha256 = Some("invalid source".into());
	assert!(summary(&record, true).is_err());
}

#[test]
fn listed_intent_with_missing_target_retains_identity_and_unknown_read_state() {
	let record = record();
	assert_eq!(
		summary(&record, true).unwrap()["controller_intent_retained"],
		true
	);
	for remote in [
		Err(anyhow::anyhow!(
			"PRIVATE_REMOTE_PATH: unknown terminal identity"
		)),
		Err(anyhow::anyhow!(
			"PRIVATE_TRANSPORT_DETAIL: request timed out"
		)),
		Ok(json!({"error":"PRIVATE_REMOTE_ERROR"})),
		Ok(Value::Null),
		Ok(json!({})),
		Ok(
			json!({"text":"PRIVATE_INVALID_CURSOR","offset":7,"next_offset":6,
			"output_complete":true,"status":{"state":"exited"}}),
		),
		Ok(
			json!({"text":"PRIVATE_INVALID_STATE","offset":0,"next_offset":0,
			"output_complete":true,"status":{"state":"invented"}}),
		),
	] {
		let error = retain_read_outcome(&record, remote).unwrap_err();
		let value: Value = serde_json::from_str(&error.to_string()).unwrap();
		assert_eq!(value["host"], record.host);
		assert_eq!(value["session_id"], record.session_id);
		assert_eq!(value["outcome"], "unknown");
		assert_eq!(value["controller_intent_retained"], true);
		assert_eq!(value["output_complete"], false);
		assert_eq!(value["effect_confirmed"], false);
		assert_eq!(value["automatic_retry"], false);
		assert!(value.get("text").is_none());
		assert!(!value.to_string().contains("PRIVATE_"));
	}
	let value = retain_read_outcome(
		&record,
		Ok(json!({"text":"actual output","offset":7,
		"next_offset":20,"output_complete":true,"status":{"state":"exited"}})),
	)
	.unwrap();
	assert_eq!(value["text"], "actual output");
	assert_eq!(value["offset"], 7);
	assert_eq!(value["next_offset"], 20);
	assert_eq!(value["output_complete"], true);
}

#[test]
fn terminal_transport_failure_retains_same_session_for_every_effect() {
	for operation in ["start", "write", "close"] {
		let result = retain_terminal_outcome(
			&record(),
			operation,
			Err(anyhow::anyhow!("SECRET ssh lost acknowledgement")),
			Some(7),
		);
		assert_eq!(result["session_id"], "dpty-existing");
		assert_eq!(result["host"], "target-host");
		assert_eq!(result["outcome"], "unknown");
		assert_eq!(result["automatic_retry"], false);
		assert_eq!(result["persistent_across_runtime_restart"], true);
		assert!(result.get("bytes_written").is_none());
		assert!(!result.to_string().contains("SECRET"));
		assert!(!result.to_string().contains("credential"));
		if operation == "close" {
			assert_eq!(result["termination_confirmed"], false);
		}
	}
}

#[test]
fn terminal_invalid_acknowledgements_never_claim_delivered_input_or_termination() {
	for (operation, values) in [
		(
			"start",
			vec![
				Value::Null,
				json!([]),
				json!({"reused":false,"status":{"state":"invented","output_complete":true}}),
			],
		),
		(
			"write",
			vec![
				json!({"bytes_written":8,"complete":true,"reused":false}),
				json!({"bytes_written":3,"complete":true,"reused":false}),
				json!({"bytes_written":7,"complete":true}),
			],
		),
		(
			"close",
			vec![
				json!({"result":"terminated"}),
				json!({"result":"close_requested","error":"SECRET"}),
			],
		),
	] {
		for ack in values {
			let result = retain_terminal_outcome(&record(), operation, Ok(ack), Some(7));
			assert_eq!(result["outcome"], "unknown", "invalid {operation} ack");
			assert_eq!(result["automatic_retry"], false);
			assert_eq!(result["session_id"], "dpty-existing");
			assert!(!result.to_string().contains("SECRET"));
		}
	}
}

#[test]
fn partial_terminal_write_ack_and_local_binding_survive_completion_audit_failure() {
	let ack = json!({"bytes_written":3,"complete":false,"reused":false,"host":"spoofed-host","session_id":"spoofed-session"});
	let result = retain_terminal_outcome(&record(), "write", Ok(ack), Some(7));
	let result = retain_pty_after_audit(result, Err(anyhow::anyhow!("SECRET audit sync failed")));
	assert_eq!(result["bytes_written"], 3);
	assert_eq!(result["complete"], false);
	assert_eq!(result["host"], "target-host");
	assert_eq!(result["session_id"], "dpty-existing");
	assert_eq!(result["automatic_retry"], false);
	assert_eq!(result["audit_recorded"], false);
	assert!(!result.to_string().contains("SECRET"));
}

#[test]
fn persistent_unknown_start_state_is_preserved_without_becoming_success() {
	for state in ["lost", "launch_unknown"] {
		let result = retain_terminal_outcome(
			&record(),
			"start",
			Ok(json!({"reused":true,"status":{"state":state,"output_complete":false}})),
			None,
		);
		assert_eq!(result["status"]["state"], state);
		assert_eq!(result["outcome"], "unknown");
		assert_eq!(result["automatic_retry"], false);
	}
	let result = retain_terminal_outcome(
		&record(),
		"start",
		Ok(json!({"reused":false,"status":{"state":"running","output_complete":false,"pid":123}})),
		None,
	);
	assert_eq!(result["status"]["pid"], 123);
	assert!(result.get("outcome").is_none());
}

#[test]
fn close_acknowledgement_never_infers_exit_from_absent_owner() {
	for (ack, confirmed) in [("close_requested", false), ("already_exited", false)] {
		let result = retain_terminal_outcome(&record(), "close", Ok(json!({"result":ack})), None);
		let result =
			retain_pty_after_audit(result, Err(anyhow::anyhow!("SECRET audit unavailable")));
		assert_eq!(result["result"], ack);
		assert_eq!(result["termination_confirmed"], confirmed);
		if ack == "already_exited" {
			assert_eq!(result["outcome"], "unknown");
		}
		assert_eq!(result["audit_recorded"], false);
		assert_eq!(result["automatic_retry"], false);
	}
}

#[test]
fn terminal_inventory_preserves_old_unknown_times_and_keeps_private_fields_out() {
	let original = record();
	let mut bytes: Value = serde_json::to_value(&original).unwrap();
	bytes.as_object_mut().unwrap().remove("created_unix_ms");
	bytes.as_object_mut().unwrap().remove("source_identity");
	let mut old: TerminalRecord = serde_json::from_value(bytes).unwrap();
	old.request = json!({"executable":"/PRIVATE_EXECUTABLE", "args":["PRIVATE_ARG"], "cwd":"/PRIVATE_CWD", "env":{"SECRET_KEY":"SECRET_VALUE"}});
	let private = inventory_row(&old, false).unwrap();
	assert!(private["created_unix_ms"].is_null());
	assert!(private["created_time_basis"].is_null());
	assert!(private.get("launch_metadata").is_none());
	assert!(!private.to_string().contains("PRIVATE_"));
	let metadata = inventory_row(&old, true).unwrap();
	assert_eq!(metadata["launch_metadata"]["args"], json!(["PRIVATE_ARG"]));
	assert!(metadata["launch_metadata"]["source_identity"].is_null());
	for secret in [
		"SECRET_KEY",
		"SECRET_VALUE",
		"pinned-target",
		"/private/state",
	] {
		assert!(!metadata.to_string().contains(secret));
	}
	old.created_unix_ms = Some(1234);
	old.source_identity = Some(PtySourceIdentity {
		repository: Some("repo".into()),
		revision: "commit-sha".into(),
		dirty: Some(true),
	});
	let metadata = inventory_row(&old, true).unwrap();
	assert_eq!(metadata["created_unix_ms"], 1234);
	assert_eq!(metadata["created_time_basis"], "controller_launch_intent");
	assert_eq!(
		metadata["launch_metadata"]["source_identity"]["revision"],
		"commit-sha"
	);
	assert_eq!(
		metadata["launch_metadata"]["source_identity_verified"],
		false
	);
}

#[test]
fn terminal_retry_binds_source_claim_without_changing_remote_request_or_old_records() {
	let mut original = record();
	assert!(validate_start_retry(&original, &original.request, &None).is_ok());
	let claim = Some(PtySourceIdentity {
		repository: None,
		revision: "revision-a".into(),
		dirty: None,
	});
	assert!(validate_start_retry(&original, &original.request, &claim).is_err());
	original.source_identity = claim.clone();
	assert!(validate_start_retry(&original, &original.request, &claim).is_ok());
	assert!(validate_start_retry(&original, &original.request, &None).is_err());
	let mut changed = claim.clone().unwrap();
	changed.revision = "revision-b".into();
	assert!(validate_start_retry(&original, &original.request, &Some(changed)).is_err());
	assert!(validate_start_retry(&original, &json!({"different":"command"}), &claim).is_err());
}

#[tokio::test]
async fn terminal_load_refuses_a_receipt_bound_to_another_session_before_dispatch() {
	const CHILD: &str = "HEPTA_TERMINAL_LOAD_BINDING_CHILD";
	if std::env::var_os(CHILD).is_none() {
		let qualified = format!(
			"{}::terminal_load_refuses_a_receipt_bound_to_another_session_before_dispatch",
			module_path!()
		);
		let name = qualified.split_once("::").unwrap().1;
		let output = std::process::Command::new(std::env::current_exe().unwrap())
			.args([name, "--exact", "--test-threads=1"])
			.env(CHILD, "1")
			.output()
			.unwrap();
		assert!(
			output.status.success(),
			"{}\n{}",
			String::from_utf8_lossy(&output.stdout),
			String::from_utf8_lossy(&output.stderr)
		);
		return;
	}
	let parent = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
	let state = parent.path().join("state");
	let config = serde_json::from_value(json!({
		"state_dir": state,
		"hosts": {"target-host": {
			"ssh_target":"pinned-target", "remote_state_dir":"/private/state",
			"execution_mode":"operator",
			"allow_execute":false, "allow_pty":false, "allow_write":false,
			"allow_job_network":true
		}}
	}))
	.unwrap();
	crate::mcp::runtime::init_runtime(config).unwrap();
	std::fs::create_dir(directory().unwrap()).unwrap();
	let path = record_path("dpty-requested").unwrap();
	let mut original = record();
	let raw = serde_json::to_vec(&original).unwrap();
	std::fs::write(&path, &raw).unwrap();
	let error = load("target-host", "dpty-requested").await.unwrap_err();
	assert!(error.to_string().contains("identity differs"));
	assert_eq!(std::fs::read(&path).unwrap(), raw);
	// The positive control uses the same admitted host and local path. This
	// test invokes no RPC and cannot dispatch or reconcile either terminal.
	original.session_id = "dpty-requested".into();
	original.job_dir = "/private/state/terminals/dpty-requested".into();
	std::fs::write(&path, serde_json::to_vec(&original).unwrap()).unwrap();
	let loaded = load("target-host", "dpty-requested").await.unwrap();
	assert_eq!(loaded.session_id, "dpty-requested");
	assert_eq!(loaded.request, original.request);
}
