// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Original private diagnostics survive publication, cancellation and cold reuse.
use super::*;

fn record() -> JobRecord {
	serde_json::from_value(json!({
		"execution_mode":"operator", "system_jobctl":false,
		"id":"original-start", "host":"main", "ssh_target":"never-connect.invalid",
		"unit":"hepta-runtime-job-original-start", "remote_job_dir":"/private/jobs/original-start",
		"executable":"/usr/bin/true", "args":[], "cwd":null, "env_keys":[],
		"created_unix_ms":1, "idempotency_key":"original-key", "request_fingerprint":1,
		"request_digest":"a".repeat(64), "launch_state":"pending", "launch_error":null
	}))
	.unwrap()
}

fn prepared(path: &Path, original: &JobRecord, outcome: &Result<Value>) -> PreparedAudit {
	prepare_audit_at(
		path.to_owned(),
		"process_launch_diagnostic",
		&original.host,
		&original.id,
		&launch_diagnostic::capture(original, outcome).unwrap(),
	)
	.unwrap()
}

fn assert_unknown(record: &JobRecord, retained: &LaunchOutcome) {
	assert_eq!(record.id, "original-start");
	assert_eq!(record.launch_state, "launch_unknown");
	assert_eq!(record.request_digest, Some("a".repeat(64)));
	assert!(!reconcile_retry_allowed(record));
	assert_eq!(retained.value["job_id"], record.id);
	assert_eq!(retained.value["state"], "launch_unknown");
	assert_eq!(retained.value["outcome"], "unknown");
	assert_eq!(retained.value["status_authoritative"], false);
	assert_eq!(retained.value["automatic_retry"], false);
	assert!(retained.value.get("ok").is_none());
}

#[test]
fn actual_error_chain_is_private_and_keeps_original_identity() {
	let mut original = record();
	let outcome =
		Err(anyhow::anyhow!("PRIVATE stderr: connection refused").context("launch helper"));
	let detail = launch_diagnostic::capture(&original, &outcome).unwrap();
	assert_eq!(detail["kind"], "launch_error");
	assert_eq!(detail["detail_format"], "anyhow_chain");
	assert_eq!(
		detail["detail"],
		"launch helper: PRIVATE stderr: connection refused"
	);
	assert_eq!(detail["detail_complete"], true);
	assert_eq!(detail["host"], original.host);
	assert_eq!(detail["job_id"], original.id);
	assert_eq!(detail["request_digest"], json!(original.request_digest));
	assert_eq!(detail["unit"], original.unit);
	let retained = preserve_launch_outcome(&mut original, outcome, |_| Ok(()));
	assert_unknown(&original, &retained);
	assert!(!json!({"job":original,"launch":retained.value})
		.to_string()
		.contains("PRIVATE"));
}

#[test]
fn invalid_ack_keeps_actual_bounded_json_without_trusting_it() {
	for acknowledgement in [
		Value::Null,
		json!("ACK_PRIVATE"),
		json!({"ok":false,"backend":"detached","launcher_pid":42}),
		json!({"ok":true,"backend":"systemd","unit":"other-original-unit"}),
	] {
		let mut original = record();
		let detail = launch_diagnostic::capture(&original, &Ok(acknowledgement.clone())).unwrap();
		assert_eq!(detail["kind"], "invalid_ack");
		assert_eq!(detail["detail_format"], "json");
		assert_eq!(detail["detail"], acknowledgement.to_string());
		assert_eq!(detail["detail_complete"], true);
		let retained = preserve_launch_outcome(&mut original, Ok(acknowledgement), |_| Ok(()));
		assert_unknown(&original, &retained);
		assert!(!retained.value.to_string().contains("ACK_PRIVATE"));
	}
	let original = record();
	assert!(launch_diagnostic::capture(
		&original,
		&Ok(json!({"ok":true,"backend":"systemd","unit":original.unit}))
	)
	.is_none());
}

#[test]
fn diagnostic_bound_preserves_utf8_and_marks_incomplete_originals() {
	for outcome in [
		Err(anyhow::anyhow!("PRIVATE {}", "中😀".repeat(4096))),
		Ok(json!({"ok":false,"message":"中😀".repeat(4096)})),
	] {
		let detail = launch_diagnostic::capture(&record(), &outcome).unwrap();
		let text = detail["detail"].as_str().unwrap();
		assert!(!text.is_empty());
		assert!(text.len() <= launch_diagnostic::DETAIL_LIMIT);
		assert_eq!(detail["detail_complete"], false);
		assert_eq!(detail["detail_limit_bytes"], 4096);
		assert!(serde_json::to_vec(&detail).unwrap().len() < 32 * 1024);
	}
}

#[tokio::test(flavor = "current_thread")]
async fn private_diagnostic_and_unknown_record_survive_cold_same_key_observation() {
	for outcome in [
		Err(anyhow::anyhow!("PRIVATE original transport reason")),
		Ok(json!({"ok":true,"backend":"invalid","detail":"PRIVATE original ACK"})),
	] {
		let root = tempfile::tempdir().unwrap();
		let jobs = root.path().join("jobs");
		tokio::fs::create_dir(&jobs).await.unwrap();
		let path = jobs.join("original-start.json");
		let audit = root.path().join("audit/events.jsonl");
		let mut original = record();
		let diagnostic = prepared(&audit, &original, &outcome);
		let expected = diagnostic.line.clone();
		let record_path = path.clone();
		let retained = preserve_launch_outcome_async(
			&mut original,
			outcome,
			Some(Ok(diagnostic)),
			(),
			move |record| save_record_at(&record_path, record),
		)
		.await;
		assert_unknown(&original, &retained);
		assert!(!retained.local_record_pending);
		assert_eq!(retained.private_diagnostic_recorded, Some(true));
		let mut public = json!({"job":original,"launch":retained.value});
		attach_launch_record_warning(&mut public, &retained);
		assert_eq!(public["launch_diagnostic_recorded"], true);
		assert!(!public.to_string().contains("PRIVATE"));
		assert_eq!(tokio::fs::read(&audit).await.unwrap(), expected);
		let cold_jobs = jobs.clone();
		let cold = tokio::task::spawn_blocking(move || {
			find_idempotent_in(
				&cold_jobs,
				"main",
				"original-key",
				&Mutex::new(ReuseHitCache::default()),
			)
		})
		.await
		.unwrap()
		.unwrap()
		.unwrap();
		assert_eq!(cold, original);
		assert!(!reconcile_retry_allowed(&cold));
		let persisted_before = tokio::fs::read(&path).await.unwrap();
		let mut guard = None::<()>;
		let observed = read_reuse_status(&cold, false, &mut guard, async {
			Err(anyhow::anyhow!("original status remains unavailable"))
		})
		.await;
		assert_eq!(observed["job_id"], original.id);
		assert_eq!(observed["status_authoritative"], false);
		assert_eq!(observed["automatic_retry"], false);
		assert_eq!(tokio::fs::read(&path).await.unwrap(), persisted_before);
		assert_eq!(tokio::fs::read(&audit).await.unwrap(), expected);
		let mut entries = tokio::fs::read_dir(&jobs).await.unwrap();
		assert!(entries.next_entry().await.unwrap().is_some());
		assert!(entries.next_entry().await.unwrap().is_none());
		#[cfg(unix)]
		{
			use std::os::unix::fs::PermissionsExt;
			assert_eq!(
				tokio::fs::metadata(&audit)
					.await
					.unwrap()
					.permissions()
					.mode() & 0o777,
				0o600
			);
		}
	}
}

#[tokio::test(flavor = "current_thread")]
async fn failed_private_audit_does_not_discard_unknown_record_or_expose_reason() {
	let root = tempfile::tempdir().unwrap();
	let blocked = root.path().join("not-a-directory");
	tokio::fs::write(&blocked, b"original blocker")
		.await
		.unwrap();
	let mut original = record();
	let outcome = Err(anyhow::anyhow!("PRIVATE real launch reason"));
	let diagnostic = prepared(&blocked.join("events.jsonl"), &original, &outcome);
	let path = root.path().join("original-start.json");
	let record_path = path.clone();
	let retained = preserve_launch_outcome_async(
		&mut original,
		outcome,
		Some(Ok(diagnostic)),
		(),
		move |record| save_record_at(&record_path, record),
	)
	.await;
	assert_unknown(&original, &retained);
	assert!(!retained.local_record_pending);
	assert_eq!(retained.private_diagnostic_recorded, Some(false));
	let restored: JobRecord =
		serde_json::from_slice(&tokio::fs::read(path).await.unwrap()).unwrap();
	assert_eq!(restored, original);
	let mut response = json!({"job":original,"launch":retained.value});
	attach_launch_record_warning(&mut response, &retained);
	assert_eq!(response["launch_diagnostic_recorded"], false);
	assert!(response["launch_diagnostic_warning"]
		.as_str()
		.unwrap()
		.contains("original job_id"));
	assert!(!response.to_string().contains("PRIVATE"));
	assert_eq!(tokio::fs::read(blocked).await.unwrap(), b"original blocker");
}

#[tokio::test(flavor = "current_thread")]
async fn private_diagnostic_survives_failed_job_record_publication() {
	let root = tempfile::tempdir().unwrap();
	let audit = root.path().join("audit/events.jsonl");
	let mut original = record();
	let outcome = Err(anyhow::anyhow!("PRIVATE launch cause before save failure"));
	let diagnostic = prepared(&audit, &original, &outcome);
	let expected = diagnostic.line.clone();
	let retained =
		preserve_launch_outcome_async(&mut original, outcome, Some(Ok(diagnostic)), (), |_| {
			bail!("PRIVATE local publication failed")
		})
		.await;
	assert_unknown(&original, &retained);
	assert!(retained.local_record_pending);
	assert_eq!(retained.private_diagnostic_recorded, Some(true));
	assert_eq!(tokio::fs::read(audit).await.unwrap(), expected);
	let mut response = json!({"job":original,"launch":retained.value});
	attach_launch_record_warning(&mut response, &retained);
	assert_eq!(response["local_record_pending"], true);
	assert_eq!(response["launch_diagnostic_recorded"], true);
	assert!(!response.to_string().contains("PRIVATE"));
}

#[tokio::test(flavor = "current_thread")]
async fn diagnostic_preparation_failure_remains_explicit_and_unknown() {
	let mut original = record();
	let retained = preserve_launch_outcome_async(
		&mut original,
		Err(anyhow::anyhow!("PRIVATE original launch failure")),
		Some(Err(anyhow::anyhow!("PRIVATE audit preparation failure"))),
		(),
		|_| Ok(()),
	)
	.await;
	assert_unknown(&original, &retained);
	assert_eq!(retained.private_diagnostic_recorded, Some(false));
	assert!(!retained.local_record_pending);
	let mut response = json!({"job":original,"launch":retained.value});
	attach_launch_record_warning(&mut response, &retained);
	assert!(!response.to_string().contains("PRIVATE"));
}

#[tokio::test(flavor = "current_thread")]
async fn cancelled_waiter_keeps_private_reason_and_same_unknown_owner() {
	use std::sync::mpsc::channel;
	let root = tempfile::tempdir().unwrap();
	let jobs = root.path().join("jobs");
	tokio::fs::create_dir(&jobs).await.unwrap();
	let path = jobs.join("original-start.json");
	let audit = root.path().join("audit/events.jsonl");
	let lane = Arc::new(AsyncMutex::new(()));
	let guard = Arc::new(lane.clone().lock_owned().await);
	let mut original = record();
	let outcome = Err(anyhow::anyhow!(
		"PRIVATE retained through caller cancellation"
	));
	let diagnostic = prepared(&audit, &original, &outcome);
	let expected = diagnostic.line.clone();
	let record_path = path.clone();
	let (entered, started) = tokio::sync::oneshot::channel();
	let (release, gate) = channel();
	let (published, finished) = tokio::sync::oneshot::channel();
	let waiter = tokio::spawn(async move {
		preserve_launch_outcome_async(
			&mut original,
			outcome,
			Some(Ok(diagnostic)),
			Some(guard),
			move |record| {
				let _ = entered.send(());
				gate.recv_timeout(Duration::from_secs(10))?;
				save_record_at(&record_path, record)?;
				let _ = published.send(());
				Ok(())
			},
		)
		.await
	});
	tokio::time::timeout(Duration::from_secs(5), started)
		.await
		.unwrap()
		.unwrap();
	assert_eq!(tokio::fs::read(&audit).await.unwrap(), expected);
	waiter.abort();
	assert!(waiter.await.unwrap_err().is_cancelled());
	assert!(lane.try_lock().is_err());
	release.send(()).unwrap();
	tokio::time::timeout(Duration::from_secs(5), finished)
		.await
		.unwrap()
		.unwrap();
	let _released = tokio::time::timeout(Duration::from_secs(5), lane.lock())
		.await
		.unwrap();
	let restored: JobRecord =
		serde_json::from_slice(&tokio::fs::read(&path).await.unwrap()).unwrap();
	assert_eq!(restored.id, "original-start");
	assert_eq!(restored.launch_state, "launch_unknown");
	assert!(!reconcile_retry_allowed(&restored));
	assert_eq!(tokio::fs::read(audit).await.unwrap(), expected);
	let mut entries = tokio::fs::read_dir(jobs).await.unwrap();
	assert!(entries.next_entry().await.unwrap().is_some());
	assert!(entries.next_entry().await.unwrap().is_none());
}
