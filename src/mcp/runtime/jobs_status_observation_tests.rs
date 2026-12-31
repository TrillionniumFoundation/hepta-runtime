// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Public status recovery preserves admitted identities without any launch or retirement.
use super::*;
use std::os::unix::fs::PermissionsExt;

fn rows(path: &Path) -> Vec<Value> {
	if !path.exists() {
		return Vec::new();
	}
	std::fs::read_to_string(path)
		.unwrap()
		.lines()
		.map(|line| serde_json::from_str(line).unwrap())
		.collect()
}

async fn observe(action: &str, host: &str, job_id: &str) -> Result<Value> {
	let text = if action == "process_status" {
		status_job(ProcessRefParams {
			host: host.into(),
			job_id: job_id.into(),
		})
		.await?
	} else {
		wait_job(ProcessWaitParams {
			host: host.into(),
			job_id: job_id.into(),
			timeout_seconds: Some(0),
		})
		.await?
	};
	Ok(serde_json::from_str(&text)?)
}

#[test]
fn status_and_wait_failures_preserve_identity_and_reject_rebound_references() {
	const CHILD: &str = "HEPTA_STATUS_OBSERVATION_TEST_CHILD";
	if std::env::var_os(CHILD).is_none() {
		let output = std::process::Command::new(std::env::current_exe().unwrap())
			.args([
				"mcp::runtime::jobs::status_observation_tests::status_and_wait_failures_preserve_identity_and_reject_rebound_references",
				"--exact",
				"--test-threads=1",
			])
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

	// PATH/config are private to this single-test child. The local SSH recorder
	// never connects to a host; its missing-directory case runs the actual bound
	// read-only Python helper against a deliberately absent fixture job directory.
	let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
	std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
	let state = root.path().join("state");
	let remote = root.path().join("remote-state");
	for directory in [&state, &remote, &remote.join("jobs")] {
		std::fs::create_dir(directory).unwrap();
		std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700)).unwrap();
	}
	let trace = root.path().join("ssh.jsonl");
	let mode = root.path().join("mode");
	let executable = root.path().join("ssh");
	std::fs::write(
		&executable,
		r#"#!/usr/bin/python3
import json, os, pathlib, shlex, subprocess, sys
encoded = sys.stdin.buffer.read()
request = json.loads(encoded)
with open(os.environ["HEPTA_STATUS_TEST_TRACE"], "a", encoding="utf-8") as stream:
    stream.write(json.dumps({"request": request, "command": sys.argv[-1]}) + "\n")
mode = pathlib.Path(os.environ["HEPTA_STATUS_TEST_MODE"]).read_text()
if mode == "transport":
    print("PRIVATE_TRANSPORT_DIAGNOSTIC /private/ssh/path", file=sys.stderr)
    raise SystemExit(255)
if mode == "malformed":
    print("PRIVATE_MALFORMED_RESPONSE")
    raise SystemExit(0)
if mode == "missing":
    command = shlex.split(sys.argv[-1])
    assert len(command) == 3 and command[:2] == ["python3", "-c"]
    assert '_RETIREMENT_OBSERVATION_KIND = "status"' in command[2]
    completed = subprocess.run([sys.executable, "-I", "-S", "-c", command[2]], input=encoded)
    raise SystemExit(completed.returncode)
assert mode == "terminal"
print(json.dumps({"job_id": request["job_id"], "state": "succeeded", "exit_code": 0,
                  "output_complete": True, "automatic_retry": False}))
"#,
	)
	.unwrap();
	std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
	std::env::set_var("PATH", root.path());
	std::env::set_var("HEPTA_STATUS_TEST_TRACE", &trace);
	std::env::set_var("HEPTA_STATUS_TEST_MODE", &mode);
	let config = serde_json::from_value(json!({
		"state_dir":state,
		"hosts":{
			"operator":{"ssh_target":"never-connect.invalid", "platform":"linux",
				"execution_mode":"operator", "remote_state_dir":remote,
				"allow_execute":false, "allow_write":false, "allow_pty":false},
			"isolated":{"ssh_target":"never-connect.invalid", "platform":"linux",
				"execution_mode":"isolated", "remote_state_dir":remote,
				"allow_execute":false, "allow_write":false, "allow_pty":false}
		}
	}))
	.unwrap();
	super::super::init_runtime(config).unwrap();
	let runtime = tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.build()
		.unwrap();
	runtime.block_on(async {
		let sequence = JOB_SEQUENCE.load(Ordering::Relaxed);
		let audit = state.join("audit/events.jsonl");
		for host in ["operator", "isolated"] {
			let mut record: JobRecord = serde_json::from_value(json!({
				"id":format!("original-{host}"), "host":host,
				"ssh_target":"never-connect.invalid", "execution_mode":host,
				"system_jobctl":host == "isolated",
				"unit":format!("hepta-runtime-job-original-{host}"),
				"remote_job_dir":remote.join(format!("jobs/original-{host}")),
				"executable":"/usr/bin/true", "args":[], "cwd":null, "env_keys":[],
				"created_unix_ms":1, "idempotency_key":format!("original-key-{host}"),
				"request_fingerprint":1, "request_digest":"a".repeat(64),
				"launch_state":"launch_unknown", "launch_error":"original missing ACK"
			}))
			.unwrap();
			save_record(&record).unwrap();
			let record_path = record_path(&record.id).unwrap();
			let original = std::fs::read(&record_path).unwrap();
			for action in ["process_status", "process_wait"] {
				let failures: &[&str] = if host == "operator" {
					&["transport", "malformed", "missing"]
				} else {
					&["transport", "malformed"]
				};
				for failure in failures {
					std::fs::write(&mode, failure).unwrap();
					let before = rows(&trace).len();
					let status = observe(action, host, &record.id).await.unwrap();
					assert_eq!(status["host"], host);
					assert_eq!(status["job_id"], record.id);
					assert_eq!(status["state"], "status_unavailable");
					assert_eq!(status["outcome"], "unknown");
					assert_eq!(status["status_authoritative"], false);
					assert_eq!(status["automatic_retry"], false);
					assert_eq!(status["audit_recorded"], true);
					assert!(status.get("exit_code").is_none());
					assert!(status.get("output_complete").is_none());
					assert!(!status.to_string().contains("PRIVATE_"));
					assert!(!status.to_string().contains("/private/"));
					assert_eq!(std::fs::read(&record_path).unwrap(), original);
					let requests = rows(&trace);
					assert_eq!(requests.len(), before + 1);
					let query = &requests.last().unwrap()["request"];
					assert_eq!(query["job_id"], record.id);
					if host == "operator" {
						assert_eq!(query["job_dir"], record.remote_job_dir);
						assert_eq!(query["request_digest"], "a".repeat(64));
						assert_eq!(query["wait_seconds"], 0);
						assert!(query.get("executable").is_none());
					} else {
						assert_eq!(query, &json!({"op":"status", "job_id":record.id}));
					}
					let events = rows(&audit);
					let event = events.last().unwrap();
					assert_eq!(event["action"], action);
					assert_eq!(event["subject"], record.id);
					assert_eq!(event["outcome"]["ok"], false);
				}
				std::fs::write(&mode, "terminal").unwrap();
				let status = observe(action, host, &record.id).await.unwrap();
				assert_eq!(status, json!({"job_id":record.id, "state":"succeeded",
					"exit_code":0, "output_complete":true, "automatic_retry":false,
					"audit_recorded":true}));
				assert_eq!(rows(&audit).last().unwrap()["outcome"]["ok"], true);
				assert_eq!(std::fs::read(&record_path).unwrap(), original);

				let before_requests = rows(&trace).len();
				let before_audit = rows(&audit).len();
				assert!(observe(action, host, "unrecorded-job").await.is_err());
				assert!(observe(action, "wrong-host", &record.id).await.is_err());
				record.ssh_target = "rebound.invalid".into();
				save_record(&record).unwrap();
				assert!(observe(action, host, &record.id).await.is_err());
				record.ssh_target = "never-connect.invalid".into();
				let remote_job_dir = record.remote_job_dir.clone();
				record.remote_job_dir.push_str("-rebound");
				save_record(&record).unwrap();
				assert!(observe(action, host, &record.id).await.is_err());
				record.remote_job_dir = remote_job_dir;
				let execution_mode = record.execution_mode;
				record.execution_mode = if host == "operator" {
					ExecutionMode::Isolated
				} else {
					ExecutionMode::Operator
				};
				save_record(&record).unwrap();
				assert!(observe(action, host, &record.id).await.is_err());
				record.execution_mode = execution_mode;
				save_record(&record).unwrap();
				assert_eq!(rows(&trace).len(), before_requests);
				assert_eq!(rows(&audit).len(), before_audit);
				assert_eq!(std::fs::read(&record_path).unwrap(), original);
			}
		}
		assert_eq!(JOB_SEQUENCE.load(Ordering::Relaxed), sequence);
		assert_eq!(std::fs::read_dir(state.join("jobs")).unwrap().count(), 2);
		assert_eq!(std::fs::read_dir(remote.join("jobs")).unwrap().count(), 0);
		assert!(rows(&audit).iter().all(|event| {
			matches!(event["action"].as_str(), Some("process_status" | "process_wait"))
		}));
	});
}
