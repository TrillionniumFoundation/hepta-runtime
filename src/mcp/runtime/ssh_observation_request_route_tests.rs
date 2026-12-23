// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Exercise the public original-request observer through its selected transport.
use super::*;
use crate::mcp::runtime::jobs::{request_digest, ProcessStartParams};
use serde_json::Value;

fn request() -> ProcessStartParams {
	serde_json::from_value(json!({
		"host": "fixture",
		"executable": "/usr/bin/true",
		"idempotency_key": "original-request",
	}))
	.unwrap()
}

fn recorded_direct_calls(path: &Path) -> Vec<Value> {
	if !path.exists() {
		return Vec::new();
	}
	std::fs::read_to_string(path)
		.unwrap()
		.lines()
		.map(|line| serde_json::from_str(line).unwrap())
		.collect()
}

fn captured(status: i32, stdout: Vec<u8>, stderr: Vec<u8>) -> Captured {
	Captured {
		output: Output {
			status: ExitStatus::from_raw(status),
			stdout,
			stderr,
		},
	}
}

async fn pooled(
	params: ProcessStartParams,
	receiver: &mut mpsc::UnboundedReceiver<Request>,
	command: &str,
	input: &[u8],
	reply: Result<Captured>,
) -> Value {
	let observing = tokio::spawn(crate::native::observe_request(params));
	// The actual public observer must reach the selected pool. A direct-SSH
	// regression cannot pass by returning a plausible status through the recorder.
	let queued = timeout(Duration::from_secs(2), receiver.recv())
		.await
		.expect("original-request observation did not use the selected pool")
		.expect("selected pool queue closed");
	assert_eq!(queued.host, "fixture");
	assert_eq!(queued.command, command);
	assert_eq!(queued.input, input);
	assert!(!queued.cancel.is_cancelled());
	let now = Instant::now();
	assert!(queued.deadline > now);
	assert!(queued.deadline - now <= Duration::from_secs(10));
	assert!(queued.reply.send(reply).is_ok());
	let raw = observing.await.unwrap().unwrap().unwrap();
	serde_json::from_str(&raw).unwrap()
}

fn assert_original_unchanged(path: &Path, original: &[u8], jobs: &Path, trace: &Path) {
	assert_eq!(std::fs::read(path).unwrap(), original);
	assert_eq!(std::fs::read_dir(jobs).unwrap().count(), 1);
	assert_eq!(recorded_direct_calls(trace).len(), 1);
}

#[test]
fn original_request_observation_honors_selected_pool_without_effects() {
	const CHILD: &str = "HEPTA_OBSERVE_REQUEST_POOL_ROUTE_TEST_CHILD";
	const STATE: &str = "HEPTA_OBSERVE_REQUEST_POOL_ROUTE_TEST_STATE";
	const MARKER: &str = "HIA_ORIGINAL_REQUEST_POOL_ROUTE_CONTROLS_PASS";
	if std::env::var_os(CHILD).is_none() {
		for state in ["pending", "launched"] {
			let output = std::process::Command::new(std::env::current_exe().unwrap())
				.args([
					concat!(
						"mcp::runtime::ssh::observation_pool::tests::request_route::",
						"original_request_observation_honors_selected_pool_without_effects"
					),
					"--exact",
					"--test-threads=1",
					"--nocapture",
				])
				.env(CHILD, "1")
				.env(STATE, state)
				.output()
				.unwrap();
			let stdout = String::from_utf8_lossy(&output.stdout);
			let marker = format!("{MARKER}:{state}");
			assert!(
				output.status.success() && stdout.lines().any(|line| line == marker),
				"{stdout}\n{}",
				String::from_utf8_lossy(&output.stderr)
			);
		}
		return;
	}
	assert_eq!(std::env::var(CHILD).unwrap(), "1");
	let launch_state = std::env::var(STATE).unwrap();
	assert!(matches!(launch_state.as_str(), "pending" | "launched"));

	// Only this isolated child changes global configuration, PATH and POOL.
	// Direct SSH is a local stdin/argv recorder; no network peer is contacted.
	let root = tempfile::Builder::new()
		.tempdir_in(std::env::temp_dir().canonicalize().unwrap())
		.unwrap();
	std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
	let state = root.path().join("state");
	let jobs = state.join("jobs");
	std::fs::create_dir(&state).unwrap();
	std::fs::create_dir(&jobs).unwrap();
	for path in [&state, &jobs] {
		std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
	}
	let executable = root.path().join("ssh");
	let trace = root.path().join("direct-ssh.jsonl");
	std::fs::write(
		&executable,
		r#"#!/usr/bin/python3
import json, os, sys
raw = sys.stdin.buffer.read()
request = json.loads(raw)
with open(os.environ["HEPTA_OBSERVE_REQUEST_POOL_ROUTE_TRACE"], "a", encoding="utf-8") as stream:
    stream.write(json.dumps({"argv": sys.argv[1:], "request": request, "raw_utf8": raw.decode("utf-8")}) + "\n")
print(json.dumps({"job_id": request["job_id"], "state": "running"}))
"#,
	)
	.unwrap();
	std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
	std::env::set_var("PATH", root.path());
	std::env::set_var("HEPTA_OBSERVE_REQUEST_POOL_ROUTE_TRACE", &trace);
	let config = serde_json::from_value(json!({
		"state_dir": state,
		"hosts": {
			"fixture": {
				"ssh_target": "never-connect.invalid",
				"platform": "linux",
				"execution_mode": "operator",
				"remote_state_dir": "/frozen-job-root",
				"allow_execute": false
			}
		}
	}))
	.unwrap();
	crate::mcp::runtime::init_runtime(config).unwrap();
	let runtime = tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.build()
		.unwrap();
	runtime.block_on(async {
		assert!(!requested());
		assert!(crate::native::observe_request(request())
			.await
			.unwrap()
			.is_none());
		assert!(recorded_direct_calls(&trace).is_empty());
		assert_eq!(std::fs::read_dir(&jobs).unwrap().count(), 0);

		let params = request();
		let digest = request_digest(&params).unwrap();
		let record = json!({
			"id": "original-job",
			"host": params.host,
			"ssh_target": "never-connect.invalid",
			"unit": "hepta-runtime-job-original-job",
			"remote_job_dir": "/frozen-job-root/jobs/original-job",
			"executable": params.executable,
			"args": params.args,
			"cwd": null,
			"env_keys": [],
			"created_unix_ms": 1,
			"idempotency_key": params.idempotency_key,
			"request_fingerprint": u64::from_str_radix(&digest[..16], 16).unwrap(),
			"request_digest": digest,
			"launch_state": launch_state,
			"execution_mode": "operator",
			"system_jobctl": false
		});
		let original = serde_json::to_vec(&record).unwrap();
		let path = jobs.join("original-job.json");
		private_write(&path, &original);
		let direct: Value = serde_json::from_str(
			&crate::native::observe_request(request())
				.await
				.unwrap()
				.unwrap(),
		)
		.unwrap();
		assert_eq!(direct["job"]["launch_state"], launch_state);
		assert_eq!(direct["observation_only"], true);
		assert_eq!(direct["retried_launch"], false);
		assert_eq!(direct["launch"], Value::Null);
		assert_eq!(
			direct["status"],
			json!({"job_id":"original-job","state":"running"})
		);
		let direct_rows = recorded_direct_calls(&trace);
		assert_eq!(direct_rows.len(), 1);
		let command = direct_rows[0]["argv"].as_array().unwrap().last().unwrap();
		let command = command.as_str().unwrap().to_owned();
		let input = direct_rows[0]["raw_utf8"]
			.as_str()
			.unwrap()
			.as_bytes()
			.to_vec();
		assert_eq!(
			direct_rows[0]["request"],
			json!({
				"job_id":"original-job",
				"job_dir":"/frozen-job-root/jobs/original-job",
				"unit":"hepta-runtime-job-original-job",
				"request_digest":digest,
				"wait_seconds":0
			})
		);

		// Install the existing in-memory queue fixture, without a remote process.
		// Only the final remote response is supplied by this test; public lookup,
		// full request/binding admission, typed command and queue path are real.
		let (proxy, mut receiver) = proxy_admission_fixture();
		assert!(POOL.set(proxy).is_ok());
		assert!(requested());
		assert!(crate::native::execute_or_observe(request())
			.await
			.unwrap_err()
			.to_string()
			.contains("process execution is disabled"));
		assert!(receiver.try_recv().is_err());
		assert_original_unchanged(&path, &original, &jobs, &trace);
		let selected = pooled(
			request(),
			&mut receiver,
			&command,
			&input,
			Ok(captured(
				0,
				serde_json::to_vec(&json!({"job_id":"original-job","state":"running"})).unwrap(),
				Vec::new(),
			)),
		)
		.await;
		assert_eq!(selected, direct);
		assert_original_unchanged(&path, &original, &jobs, &trace);

		// Every failed selected observation remains the same original unknown
		// result. No direct fallback, replacement owner or internal retry is allowed.
		for response in [
			Err(anyhow!("private pooled transport failure")),
			Ok(captured(
				256,
				b"{}".to_vec(),
				b"private pooled stderr".to_vec(),
			)),
			Ok(captured(0, b"{".to_vec(), Vec::new())),
		] {
			let failed = pooled(request(), &mut receiver, &command, &input, response).await;
			assert_eq!(failed["job"], direct["job"]);
			assert_eq!(failed["observation_only"], true);
			assert_eq!(failed["retried_launch"], false);
			assert_eq!(failed["launch"], Value::Null);
			assert_eq!(
				failed["status"],
				json!({
					"job_id":"original-job","state":"status_unavailable","outcome":"unknown",
					"status_authoritative":false,"automatic_retry":false
				})
			);
			assert!(!failed.to_string().contains("private pooled"));
			assert!(receiver.try_recv().is_err());
			assert_original_unchanged(&path, &original, &jobs, &trace);
		}

		let mut changed = request();
		changed.args.push("changed-after-admission".into());
		assert!(crate::native::observe_request(changed)
			.await
			.unwrap_err()
			.to_string()
			.contains("different request"));
		let mut absent = request();
		absent.idempotency_key = Some("absent-original".into());
		assert!(crate::native::observe_request(absent)
			.await
			.unwrap()
			.is_none());
		assert!(receiver.try_recv().is_err());
		assert_original_unchanged(&path, &original, &jobs, &trace);

		// Selected transport never bypasses physical-host or original-owner
		// uniqueness admission. These bad records are created only by the fixture.
		let mut rebound = record.clone();
		rebound["ssh_target"] = json!("rebound.invalid");
		private_write(&path, &serde_json::to_vec(&rebound).unwrap());
		assert!(crate::native::observe_request(request())
			.await
			.unwrap_err()
			.to_string()
			.contains("host binding changed"));
		assert!(receiver.try_recv().is_err());
		assert_eq!(recorded_direct_calls(&trace).len(), 1);
		private_write(&path, &original);
		assert_original_unchanged(&path, &original, &jobs, &trace);

		let mut duplicate = record.clone();
		duplicate["id"] = json!("duplicate-job");
		duplicate["unit"] = json!("hepta-runtime-job-duplicate-job");
		duplicate["remote_job_dir"] = json!("/frozen-job-root/jobs/duplicate-job");
		let duplicate_path = jobs.join("duplicate-job.json");
		private_write(&duplicate_path, &serde_json::to_vec(&duplicate).unwrap());
		assert!(crate::native::observe_request(request())
			.await
			.unwrap_err()
			.to_string()
			.contains("duplicate original idempotency binding"));
		assert!(receiver.try_recv().is_err());
		assert_eq!(recorded_direct_calls(&trace).len(), 1);
		assert_eq!(std::fs::read(&path).unwrap(), original);
		std::fs::remove_file(&duplicate_path).unwrap();
		assert_original_unchanged(&path, &original, &jobs, &trace);

		crate::mcp::runtime::ssh::freeze_observation_pool();
		assert!(requested());
		let frozen: Value = serde_json::from_str(
			&crate::native::observe_request(request())
				.await
				.unwrap()
				.unwrap(),
		)
		.unwrap();
		assert_eq!(frozen["status"]["state"], "status_unavailable");
		assert_eq!(frozen["status"]["outcome"], "unknown");
		assert_eq!(frozen["status"]["automatic_retry"], false);
		assert!(receiver.try_recv().is_err());
		assert_original_unchanged(&path, &original, &jobs, &trace);
	});
	// A leading newline separates the exact marker from the test harness prefix.
	println!("\n{MARKER}:{launch_state}");
}
