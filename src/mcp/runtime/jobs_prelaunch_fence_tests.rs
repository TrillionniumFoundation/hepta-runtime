// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Rust admission and receipt boundaries complement the real Python lock races.
use super::*;

fn params() -> ProcessStartParams {
	serde_json::from_value(json!({
		"host": "fixture", "executable": "/usr/bin/python3", "args": ["-c", "print(1)"],
		"cwd": "/safe/original", "env": {"ORIGINAL": "value"}, "stdin": "original input",
		"idempotency_key": "original-key", "timeout_seconds": 30,
		"nice": 0, "cpu_quota_percent": 50, "memory_max_bytes": 1048576,
	}))
	.unwrap()
}

fn original() -> JobRecord {
	let digest = request_digest(&params()).unwrap();
	serde_json::from_value(json!({
		"id": "original", "host": "fixture", "ssh_target": "never-connect.invalid",
		"unit": "hepta-runtime-job-original", "remote_job_dir": "/private/state/jobs/original",
		"execution_mode": "operator", "system_jobctl": false,
		"executable": "/usr/bin/python3", "args": [], "cwd": null, "env_keys": [],
		"created_unix_ms": 1, "idempotency_key": "original-key",
		"request_fingerprint": fingerprint(&digest), "request_digest": digest,
		"start_protocol": PRELAUNCH_START_PROTOCOL, "start_template_sha256": start_template_sha256().unwrap(),
		"launch_state": "launch_unknown", "launch_error": null,
	}))
	.unwrap()
}

fn fence(record: &JobRecord) -> Value {
	json!({
		"ok": true, "backend": "cancelled_before_launch", "job_id": record.id,
		"job_dir": record.remote_job_dir, "unit": record.unit,
		"request_digest": record.request_digest, "fence_nonce": "b".repeat(32),
		"cancel_protocol": "hepta.cancel-before-launch.v1",
		"result": "cancelled_before_launch", "state": "cancelled", "outcome": "cancelled",
		"status_authoritative": true, "terminal_publication_confirmed": true,
		"termination_confirmed": true, "workload_submitted": false, "automatic_retry": false,
	})
}

#[test]
fn full_bound_prelaunch_fence_is_terminal_without_authorizing_same_key_replay() {
	let mut record = original();
	let receipt = fence(&record);
	assert!(trusted_launch_ack(&record, &receipt));
	let cancel = retain_bound_cancel_outcome(&record, Ok(receipt.clone()));
	assert_eq!(cancel["termination_confirmed"], true);
	assert_eq!(cancel["workload_submitted"], false);
	assert_eq!(cancel["job_dir"], record.remote_job_dir);
	assert_eq!(cancel["unit"], record.unit);
	assert_eq!(
		cancel["request_digest"],
		record.request_digest.as_deref().unwrap()
	);
	let outcome = preserve_launch_outcome(&mut record, Ok(receipt), |_| Ok(()));
	assert_eq!(record.launch_state, "cancelled");
	assert_eq!(outcome.value["state"], "cancelled");
	assert!(!reconcile_retry_allowed(&record));
	assert!(verify_reuse_binding(
		&record,
		"original-key",
		record.request_fingerprint,
		record.request_digest.as_deref().unwrap(),
	)
	.is_ok());
	assert!(admit_observation_only_reuse(&record).is_err());
}

#[test]
fn incomplete_mismatched_or_legacy_fence_never_becomes_terminal_proof() {
	let record = original();
	for (key, replacement) in [
		("job_id", json!("other")),
		("job_dir", json!("/other/state/jobs/original")),
		("unit", json!("other")),
		("request_digest", json!("c".repeat(64))),
		("cancel_protocol", json!("future-protocol")),
		("fence_nonce", json!("b".repeat(31))),
		("fence_nonce", json!("B".repeat(32))),
		("state", json!("unknown")),
		("outcome", json!("unknown")),
		("status_authoritative", json!(false)),
		("terminal_publication_confirmed", json!(false)),
		("termination_confirmed", json!(false)),
		("workload_submitted", json!(true)),
		("automatic_retry", json!(true)),
	] {
		let mut receipt = fence(&record);
		receipt[key] = replacement;
		assert!(!trusted_prelaunch_receipt(&record, &receipt), "{key}");
		let cancel = retain_bound_cancel_outcome(&record, Ok(receipt.clone()));
		assert_eq!(cancel["result"], "cancel_unknown", "{key}");
		assert_eq!(cancel["termination_confirmed"], false, "{key}");
		let mut prior = record.clone();
		let outcome = preserve_launch_outcome(&mut prior, Ok(receipt), |_| Ok(()));
		assert_eq!(outcome.value["failure"]["phase"], "ack_validation");
		assert_eq!(prior.launch_state, "launch_unknown");
	}
	for digest in [None, Some("a".repeat(63)), Some("A".repeat(64))] {
		let mut legacy = record.clone();
		legacy.request_digest = digest;
		assert!(!trusted_prelaunch_receipt(&legacy, &fence(&legacy)));
	}
	let mut system = record.clone();
	system.system_jobctl = true;
	assert!(!trusted_prelaunch_receipt(&system, &fence(&system)));
}

#[test]
fn exact_request_digest_binds_every_original_effect_field() {
	let base = params();
	let record = original();
	let mut changed = Vec::new();
	let mut p = base.clone();
	p.host.push_str("-different");
	changed.push(p);
	let mut p = base.clone();
	p.executable.push_str("-different");
	changed.push(p);
	let mut p = base.clone();
	p.args.push("original argument with spaces".into());
	changed.push(p);
	let mut p = base.clone();
	p.cwd = Some("/safe/different".into());
	changed.push(p);
	let mut p = base.clone();
	p.env.insert("ORIGINAL".into(), "different".into());
	changed.push(p);
	let mut p = base.clone();
	p.stdin = Some("different input".into());
	changed.push(p);
	let mut p = base.clone();
	p.timeout_seconds = Some(31);
	changed.push(p);
	let mut p = base.clone();
	p.nice = Some(1);
	changed.push(p);
	let mut p = base.clone();
	p.cpu_quota_percent = Some(51);
	changed.push(p);
	let mut p = base;
	p.memory_max_bytes = Some(1048577);
	changed.push(p);
	for params in changed {
		let digest = request_digest(&params).unwrap();
		assert_ne!(record.request_digest.as_deref(), Some(digest.as_str()));
		assert!(
			verify_reuse_binding(&record, "original-key", fingerprint(&digest), &digest,).is_err()
		);
	}
}

#[test]
fn durable_launch_error_keeps_bounded_phase_without_private_transport_text() {
	let mut record = original();
	let cause = super::super::ssh::PythonJsonFailure {
		phase: "ssh_capture",
		category: "io_error",
		exit_code: None,
		io_error_kind: Some("ConnectionReset".into()),
	};
	let failure = anyhow::anyhow!("PRIVATE_STDIN_ENV_AND_REMOTE_OUTPUT").context(cause);
	let outcome = preserve_launch_outcome(&mut record, Err(failure), |_| Ok(()));
	assert_eq!(outcome.value["failure"]["phase"], "ssh_capture");
	assert_eq!(outcome.value["failure"]["io_error_kind"], "ConnectionReset");
	assert_eq!(outcome.value["automatic_retry"], false);
	assert_eq!(outcome.value["status_authoritative"], false);
	assert!(record
		.launch_error
		.as_ref()
		.unwrap()
		.contains("ssh_capture"));
	assert!(!outcome.value.to_string().contains("PRIVATE_"));
	assert!(!record.launch_error.unwrap().contains("PRIVATE_"));
}

#[cfg(unix)]
#[test]
fn production_python_prelaunch_races_run_under_the_native_test_gate() {
	let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
	let qualification = repo.join("qualification/prelaunch-fence-20261206-0941");
	let legacy = qualification.join("legacy_jobs.rs");
	assert_eq!(
		Sha256::digest(std::fs::read(&legacy).unwrap())
			.iter()
			.map(|byte| format!("{byte:02x}"))
			.collect::<String>(),
		"11a9ee285231c15b150bca5081ac028bc37021a755df93c54e8d4e71fd805393"
	);
	let workspace = tempfile::tempdir().unwrap();
	let output = std::process::Command::new("python3")
		.args(["-I", "-S"])
		.arg(qualification.join("protocol_races.py"))
		.arg("--patched")
		.arg(repo.join("src/mcp/runtime/jobs.rs"))
		.arg("--legacy")
		.arg(legacy)
		.arg("--output")
		.arg(workspace.path().join("results.json"))
		.arg("--root")
		.arg(workspace.path().join("fixtures"))
		.output()
		.unwrap();
	assert!(
		output.status.success(),
		"production helper races failed: stdout={} stderr={}",
		String::from_utf8_lossy(&output.stdout),
		String::from_utf8_lossy(&output.stderr)
	);
	let result: Value = serde_json::from_slice(&output.stdout).unwrap();
	assert_eq!(result["all_passed"], true);
	assert_eq!(result["test_count"], 21);
}

#[test]
fn unproven_legacy_start_cannot_create_or_observe_a_prelaunch_certificate() {
	let qualified = original();
	let receipt = fence(&qualified);
	let enter_prelaunch = "_prelaunch_terminal = private_prelaunch_observation";
	assert!(status_code_for_record(&qualified)
		.unwrap()
		.contains(enter_prelaunch));
	assert!(cancel_code_for_record(&qualified)
		.unwrap()
		.contains(enter_prelaunch));
	for (protocol, digest) in [
		(None, None),
		(
			Some("unknown-producer".into()),
			qualified.start_template_sha256.clone(),
		),
		(qualified.start_protocol.clone(), Some("c".repeat(64))),
		(None, qualified.start_template_sha256.clone()),
		(qualified.start_protocol.clone(), None),
	] {
		let mut legacy = qualified.clone();
		legacy.start_protocol = protocol;
		legacy.start_template_sha256 = digest;
		let before = serde_json::to_vec(&legacy).unwrap();
		assert!(!qualified_prelaunch_producer(&legacy));
		assert!(!trusted_prelaunch_receipt(&legacy, &receipt));
		assert_eq!(
			retain_bound_cancel_outcome(&legacy, Ok(receipt.clone()))["result"],
			"cancel_unknown"
		);
		assert!(start_code_for_record(&legacy).is_err());
		for state in ["pending", "launch_failed", "launch_unknown", "launched"] {
			let mut original_state = legacy.clone();
			original_state.launch_state = state.into();
			assert!(!reconcile_retry_allowed(&original_state), "{state}");
		}
		for source in [
			status_code_for_record(&legacy).unwrap(),
			cancel_code_for_record(&legacy).unwrap(),
		] {
			assert!(!source.contains(enter_prelaunch));
			assert!(source.contains(BOUND_OBSERVATION_CODE));
		}
		assert_eq!(
			serde_json::to_vec(&legacy).unwrap(),
			before,
			"no producer backfill"
		);
	}
}

#[test]
fn qualified_producer_pins_the_exact_injected_start_and_survives_receipt_decoding() {
	let record = original();
	let source = start_code_for_record(&record).unwrap();
	assert_eq!(source, private_remote_code(START_CODE).unwrap());
	assert_eq!(
		record.start_protocol.as_deref(),
		Some(PRELAUNCH_START_PROTOCOL)
	);
	assert_eq!(
		record.start_template_sha256.as_deref(),
		Some(
			Sha256::digest(source.as_bytes())
				.iter()
				.map(|byte| format!("{byte:02x}"))
				.collect::<String>()
				.as_str()
		)
	);
	let bytes = serde_json::to_vec(&record).unwrap();
	let borrowed: JobRecordData<BorrowedJobString<'_>> = serde_json::from_slice(&bytes).unwrap();
	assert_eq!(borrowed.into_owned(), record);
	let mut legacy_value = serde_json::to_value(&record).unwrap();
	legacy_value
		.as_object_mut()
		.unwrap()
		.remove("start_protocol");
	legacy_value
		.as_object_mut()
		.unwrap()
		.remove("start_template_sha256");
	let legacy: JobRecord = serde_json::from_value(legacy_value.clone()).unwrap();
	assert!(!qualified_prelaunch_producer(&legacy));
	assert_eq!(serde_json::to_value(&legacy).unwrap(), legacy_value);
}

#[test]
fn caller_cannot_supply_or_upgrade_the_original_start_producer_pin() {
	for field in ["start_protocol", "start_template_sha256"] {
		let mut request = serde_json::to_value(params()).unwrap();
		request[field] = json!(PRELAUNCH_START_PROTOCOL);
		assert!(
			serde_json::from_value::<ProcessStartParams>(request).is_err(),
			"{field}"
		);
	}
}
