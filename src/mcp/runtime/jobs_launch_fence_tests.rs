// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Verify original identity, forward-only scope and actual embedded protocol execution.
use super::*;

fn record(state: &str) -> JobRecord {
	serde_json::from_value(json!({
		"id":"fence-job", "host":"main", "ssh_target":"never-connect.invalid",
		"unit":"hepta-runtime-job-fence-job", "remote_job_dir":"/private/jobs/fence-job",
		"execution_mode":"operator", "system_jobctl":false,
		"executable":"/usr/bin/true", "args":[], "cwd":null, "env_keys":[],
		"created_unix_ms":1, "idempotency_key":"original-key", "request_fingerprint":1,
		"request_digest":"a".repeat(64), "launch_state":state, "launch_error":null
	}))
	.unwrap()
}

fn acknowledgement(original: &JobRecord) -> Value {
	let receipt = json!({
		"schema":"hepta.runtime.operator-launch-fence.v1",
		"job_id":original.id, "job_dir":original.remote_job_dir, "unit":original.unit,
		"request_digest":original.request_digest,
		"directory":{"device":1,"inode":2,"uid":3,"mode":0o700},
		"original_launch_nonce":null, "request_sha256":null,
		"scope":"current_directory_incarnation", "past_effect_outcome":"unknown",
		"terminal_publication":false
	});
	let raw = serde_json::to_string(&receipt).unwrap() + "\n";
	let digest: String = Sha256::digest(raw.as_bytes())
		.iter()
		.map(|byte| format!("{byte:02x}"))
		.collect();
	json!({
		"job_id":original.id, "request_digest":original.request_digest,
		"result":"launch_fenced", "state":"effect_unknown", "outcome":"unknown",
		"status_authoritative":false, "termination_confirmed":false, "automatic_retry":false,
		"current_directory_fenced":true, "past_effect_outcome":"unknown",
		"original_launch_nonce":null, "fence_directory":receipt["directory"],
		"fence_sha256":digest, "fence_schema":receipt["schema"], "fence_bytes":raw,
		"untrusted_extra":"PRIVATE_ACK"
	})
}

#[test]
fn only_original_uncertain_operator_records_select_the_prelaunch_writer() {
	for state in [
		"pending",
		"launch_unknown",
		"launched",
		"launch_failed",
		"cancelled",
	] {
		let mut original = record(state);
		let enabled = matches!(state, "pending" | "launch_unknown");
		assert_eq!(prelaunch_candidate(&original), enabled);
		original.system_jobctl = true;
		assert!(!prelaunch_candidate(&original));
		original.system_jobctl = false;
		original.execution_mode = ExecutionMode::Isolated;
		assert!(!prelaunch_candidate(&original));
		original.execution_mode = ExecutionMode::Operator;
		for digest in [None, Some("legacy".to_string()), Some("A".repeat(64))] {
			original.request_digest = digest;
			assert!(!prelaunch_candidate(&original));
		}
	}
}

#[test]
fn a_full_forward_fence_never_becomes_a_terminal_or_replay_authority() {
	let original = record("launch_unknown");
	let output = retain_cancel(&original, Ok(acknowledgement(&original)));
	assert_eq!(output["result"], "launch_fenced");
	assert_eq!(output["state"], "effect_unknown");
	assert_eq!(output["outcome"], "unknown");
	assert_eq!(output["past_effect_outcome"], "unknown");
	assert_eq!(output["current_directory_fenced"], true);
	assert_eq!(output["status_authoritative"], false);
	assert_eq!(output["termination_confirmed"], false);
	assert_eq!(output["automatic_retry"], false);
	assert!(output["original_launch_nonce"].is_null());
	assert!(output.get("fence_bytes").is_none());
	assert!(!output.to_string().contains("PRIVATE"));
	assert_eq!(original.launch_state, "launch_unknown");
}

#[test]
fn rebound_malformed_or_promoted_fence_acknowledgements_remain_cancel_unknown() {
	let original = record("launch_unknown");
	for (field, value) in [
		("job_id", json!("another-job")),
		("request_digest", json!("b".repeat(64))),
		("state", json!("cancelled")),
		("outcome", json!("cancelled")),
		("status_authoritative", json!(true)),
		("termination_confirmed", json!(true)),
		("automatic_retry", json!(true)),
		("past_effect_outcome", json!("not_started")),
		("original_launch_nonce", json!("c".repeat(32))),
		("fence_sha256", json!("d".repeat(64))),
		(
			"fence_directory",
			json!({"device":1,"inode":3,"uid":3,"mode":0o700}),
		),
		("fence_bytes", json!("{partial")),
		("fence_schema", json!("self-described-qualification")),
	] {
		let mut changed = acknowledgement(&original);
		changed[field] = value;
		let output = retain_cancel(&original, Ok(changed));
		assert_eq!(output["result"], "cancel_unknown", "{field}");
		assert_eq!(output["termination_confirmed"], false);
		assert_eq!(output["automatic_retry"], false);
	}
	for (field, value) in [
		("job_id", json!("another-job")),
		("job_dir", json!("/different/jobs/fence-job")),
		("unit", json!("different-unit")),
		("request_digest", json!("b".repeat(64))),
		("original_launch_nonce", json!("invented")),
		("request_sha256", json!("e".repeat(64))),
		("terminal_publication", json!(true)),
		("scope", json!("all_past_and_future_execution")),
	] {
		let mut changed = acknowledgement(&original);
		let mut receipt: Value =
			serde_json::from_str(changed["fence_bytes"].as_str().unwrap()).unwrap();
		receipt[field] = value;
		let raw = serde_json::to_string(&receipt).unwrap() + "\n";
		changed["fence_sha256"] = json!(Sha256::digest(raw.as_bytes())
			.iter()
			.map(|byte| format!("{byte:02x}"))
			.collect::<String>());
		changed["fence_bytes"] = json!(raw);
		let output = retain_cancel(&original, Ok(changed));
		assert_eq!(output["result"], "cancel_unknown", "{field}");
	}
}

#[test]
fn ordinary_cancel_ack_and_transport_unknown_keep_their_original_projection() {
	for value in [
		json!({"job_id":"fence-job","result":"stop_requested","atomic_identity":true}),
		json!({"job_id":"fence-job","result":"already_exited"}),
		Value::Null,
		json!({"job_id":"other-job","result":"stop_requested"}),
	] {
		assert_eq!(
			retain_cancel(&record("launch_unknown"), Ok(value.clone())),
			retain_cancel_outcome("fence-job", Ok(value))
		);
	}
	assert_eq!(
		retain_cancel(
			&record("launch_unknown"),
			Err(anyhow::anyhow!("private error"))
		),
		retain_cancel_outcome("fence-job", Err(anyhow::anyhow!("private error")))
	);
	let original = record("launched");
	assert_eq!(
		retain_cancel(&original, Ok(acknowledgement(&original)))["result"],
		"cancel_unknown"
	);
}

#[cfg(unix)]
#[test]
fn actual_embedded_fence_and_readback_pass_the_controller_full_byte_binding() {
	use std::process::{Command, Stdio};
	let temporary = tempfile::tempdir().unwrap();
	let mut original = record("launch_unknown");
	original.remote_job_dir = temporary
		.path()
		.canonicalize()
		.unwrap()
		.join("state/jobs/fence-job")
		.to_string_lossy()
		.into_owned();
	let query = json!({"job_id":original.id,"job_dir":original.remote_job_dir,
		"unit":original.unit,"request_digest":original.request_digest});
	let run = |source: String| {
		let mut child = Command::new("python3")
			.args(["-I", "-S", "-c", &source])
			.stdin(Stdio::piped())
			.stdout(Stdio::piped())
			.stderr(Stdio::piped())
			.spawn()
			.unwrap();
		child
			.stdin
			.take()
			.unwrap()
			.write_all(query.to_string().as_bytes())
			.unwrap();
		let result = child.wait_with_output().unwrap();
		assert!(
			result.status.success(),
			"{}",
			String::from_utf8_lossy(&result.stderr)
		);
		serde_json::from_slice::<Value>(&result.stdout).unwrap()
	};
	let remote = run(cancel_code(&original).unwrap());
	let acknowledged = retain_cancel(&original, Ok(remote));
	assert_eq!(acknowledged["result"], "launch_fenced");
	let before =
		std::fs::read(Path::new(&original.remote_job_dir).join("owner-intent.json")).unwrap();
	let observed = retain_observation(&original, run(status_code().unwrap())).unwrap();
	assert_eq!(acknowledged, observed);
	assert_eq!(
		acknowledged,
		retain_cancel(&original, Ok(run(cancel_code(&original).unwrap())))
	);
	assert_eq!(
		before,
		std::fs::read(Path::new(&original.remote_job_dir).join("owner-intent.json")).unwrap()
	);
	assert!(!Path::new(&original.remote_job_dir)
		.join("request.json")
		.exists());
	assert!(!Path::new(&original.remote_job_dir)
		.join("exit.json")
		.exists());
	assert!(!Path::new(&original.remote_job_dir)
		.join("exit.witness.json")
		.exists());
	assert_eq!(original.launch_state, "launch_unknown");
}

#[cfg(unix)]
#[test]
fn original_launchers_and_real_supervisors_obey_all_forward_fence_controls() {
	let result = std::process::Command::new("python3")
		.args(["-I", "-B"])
		.arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/test_operator_launch_fence.py"))
		.output()
		.unwrap();
	assert!(
		result.status.success(),
		"stdout:\n{}\nstderr:\n{}",
		String::from_utf8_lossy(&result.stdout),
		String::from_utf8_lossy(&result.stderr)
	);
}
