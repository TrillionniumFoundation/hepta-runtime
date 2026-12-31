// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Lost acknowledgements resolve only original bindings; observation never launches.
use super::*;
use std::os::unix::fs::PermissionsExt;

fn request() -> ProcessStartParams {
	serde_json::from_value(json!({
		"host": "fixture",
		"executable": "/usr/bin/true",
		"idempotency_key": "original-request",
	}))
	.unwrap()
}

async fn observe_original_request(params: ProcessStartParams) -> Result<Option<String>> {
	let internal = [
		"HEPTA_OBSERVE_REQUEST_TEST_CHILD",
		"HEPTA_OBSERVE_REQUEST_POOL_TEST_CHILD",
	]
	.iter()
	.any(|key| std::env::var(key).ok().as_deref() == Some("hia"));
	if internal {
		crate::native::observe_hia_request(params).await
	} else {
		crate::native::observe_request(params).await
	}
}

fn trace_rows(path: &Path) -> Vec<Value> {
	if !path.exists() {
		return Vec::new();
	}
	std::fs::read_to_string(path)
		.unwrap()
		.lines()
		.map(|line| serde_json::from_str(line).unwrap())
		.collect()
}

#[test]
fn lost_ack_observation_never_launches_and_preserves_original_binding() {
	const CHILD: &str = "HEPTA_OBSERVE_REQUEST_TEST_CHILD";
	if std::env::var_os(CHILD).is_none() {
		for policy in ["public", "hia"] {
			let output = std::process::Command::new(std::env::current_exe().unwrap())
			.args([
				"mcp::runtime::jobs::observe_request_tests::lost_ack_observation_never_launches_and_preserves_original_binding",
				"--exact",
				"--test-threads=1",
			])
			.env(CHILD, policy)
			.output()
			.unwrap();
			assert!(
				output.status.success(),
				"{}\n{}",
				String::from_utf8_lossy(&output.stdout),
				String::from_utf8_lossy(&output.stderr)
			);
		}
		return;
	}

	// Change process-global configuration/PATH only in this single-test child.
	// The SSH executable is a local recorder, never a network connection.
	let root = tempfile::Builder::new()
		.tempdir_in(std::env::temp_dir().canonicalize().unwrap())
		.unwrap();
	std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
	let state = root.path().join("state");
	std::fs::create_dir(&state).unwrap();
	std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
	let executable = root.path().join("ssh");
	let trace = root.path().join("ssh.jsonl");
	std::fs::write(
		&executable,
		r#"#!/usr/bin/python3
import json, os, sys
request = json.load(sys.stdin)
with open(os.environ["HEPTA_OBSERVE_REQUEST_TEST_TRACE"], "a", encoding="utf-8") as stream:
    stream.write(json.dumps({"argv": sys.argv[1:], "request": request}) + "\n")
print(json.dumps({"job_id": request["job_id"], "state": "running"}))
"#,
	)
	.unwrap();
	std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
	std::env::set_var("PATH", root.path());
	std::env::set_var("HEPTA_OBSERVE_REQUEST_TEST_TRACE", &trace);
	let config = serde_json::from_value(json!({
		"state_dir": state,
		"hosts": {
			"fixture": {
				"ssh_target": "never-connect.invalid",
				"platform": "linux",
				"execution_mode": "isolated",
				"remote_state_dir": "/frozen-job-root",
				"allow_execute": false
			}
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
		// Policy revokes new launches, not observation of original bindings.
		let disabled = crate::native::execute_or_observe(request())
			.await
			.unwrap_err();
		assert!(disabled
			.to_string()
			.contains("process execution is disabled"));
		assert!(observe_original_request(request()).await.unwrap().is_none());
		assert!(trace_rows(&trace).is_empty());
		assert_eq!(std::fs::read_dir(state.join("jobs")).unwrap().count(), 0);
		assert_eq!(JOB_SEQUENCE.load(Ordering::Relaxed), sequence);

		let params = request();
		let digest = request_digest(&params).unwrap();
		let mut record: JobRecord = serde_json::from_value(json!({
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
			"request_fingerprint": fingerprint(&digest),
			"request_digest": digest,
			"launch_state": "pending",
			"execution_mode": "isolated",
			"system_jobctl": true
		}))
		.unwrap();
		save_record(&record).unwrap();
		let path = record_path(&record.id).unwrap();
		let original = std::fs::read(&path).unwrap();
		let observed: Value =
			serde_json::from_str(&observe_original_request(request()).await.unwrap().unwrap())
				.unwrap();
		assert_eq!(observed["observation_only"], true);
		assert_eq!(observed["retried_launch"], false);
		assert_eq!(observed["launch"], Value::Null);
		assert_eq!(observed["job"]["id"], "original-job");
		assert_eq!(observed["job"]["launch_state"], "pending");
		assert_eq!(observed["status"]["state"], "running");
		let rows = trace_rows(&trace);
		assert_eq!(rows.len(), 1);
		assert_eq!(
			rows[0]["request"],
			json!({"op": "status", "job_id": "original-job"})
		);
		assert_eq!(std::fs::read(&path).unwrap(), original);
		assert_eq!(JOB_SEQUENCE.load(Ordering::Relaxed), sequence);

		let mut changed = request();
		changed.args.push("different".into());
		assert!(observe_original_request(changed)
			.await
			.unwrap_err()
			.to_string()
			.contains("different request"));
		assert_eq!(trace_rows(&trace).len(), 1);
		assert_eq!(std::fs::read(&path).unwrap(), original);

		record.ssh_target = "rebound.invalid".into();
		save_record(&record).unwrap();
		assert!(observe_original_request(request())
			.await
			.unwrap_err()
			.to_string()
			.contains("host binding changed"));
		assert_eq!(trace_rows(&trace).len(), 1);

		record.ssh_target = "never-connect.invalid".into();
		for (directory, mode) in [
			(
				"/changed-job-root/jobs/original-job",
				ExecutionMode::Isolated,
			),
			(
				"/frozen-job-root/jobs/original-job",
				ExecutionMode::Operator,
			),
		] {
			record.remote_job_dir = directory.into();
			record.execution_mode = mode;
			save_record(&record).unwrap();
			let before = std::fs::read(&path).unwrap();
			assert!(observe_original_request(request())
				.await
				.unwrap_err()
				.to_string()
				.contains("host binding changed"));
			assert_eq!(trace_rows(&trace).len(), 1);
			assert_eq!(JOB_SEQUENCE.load(Ordering::Relaxed), sequence);
			assert_eq!(std::fs::read(&path).unwrap(), before);
		}
		record.remote_job_dir = "/frozen-job-root/jobs/original-job".into();
		record.execution_mode = ExecutionMode::Isolated;
		save_record(&record).unwrap();
		assert_eq!(std::fs::read(&path).unwrap(), original);
		let mut duplicate = record.clone();
		duplicate.id = "duplicate-job".into();
		duplicate.unit = "hepta-runtime-job-duplicate-job".into();
		duplicate.remote_job_dir = "/frozen-job-root/jobs/duplicate-job".into();
		save_record(&duplicate).unwrap();
		assert!(observe_original_request(request())
			.await
			.unwrap_err()
			.to_string()
			.contains("duplicate original idempotency binding"));
		assert_eq!(trace_rows(&trace).len(), 1);
		assert_eq!(std::fs::read_dir(state.join("jobs")).unwrap().count(), 2);
		assert_eq!(JOB_SEQUENCE.load(Ordering::Relaxed), sequence);
	});
}

#[cfg(target_os = "linux")]
#[test]
fn frozen_explicit_pool_never_falls_back_for_original_request_observation() {
	const CHILD: &str = "HEPTA_OBSERVE_REQUEST_POOL_TEST_CHILD";
	if std::env::var_os(CHILD).is_none() {
		for policy in ["public", "hia"] {
			let output = std::process::Command::new(std::env::current_exe().unwrap())
			.args([
				"mcp::runtime::jobs::observe_request_tests::frozen_explicit_pool_never_falls_back_for_original_request_observation",
				"--exact",
				"--test-threads=1",
			])
			.env(CHILD, policy)
			.output()
			.unwrap();
			assert!(
				output.status.success(),
				"{}\n{}",
				String::from_utf8_lossy(&output.stdout),
				String::from_utf8_lossy(&output.stderr)
			);
		}
		return;
	}

	// Real public pool startup binds private inputs and a local agent fixture.
	// Freezing it precedes every request below, so no network connection or
	// authentication can be attempted. The direct-path recorder is never a
	// successful fallback or a replacement execution receipt.
	use tokio::io::{AsyncReadExt, AsyncWriteExt};
	let root = tempfile::Builder::new()
		.tempdir_in(std::env::temp_dir().canonicalize().unwrap())
		.unwrap();
	std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
	let private_write = |path: &Path, bytes: &[u8]| {
		std::fs::write(path, bytes).unwrap();
		std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
	};
	let state = root.path().join("state");
	std::fs::create_dir(&state).unwrap();
	std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
	let executable = root.path().join("ssh");
	let trace = root.path().join("direct.jsonl");
	private_write(
		&executable,
		br#"#!/usr/bin/python3
import json, os, sys
request = json.load(sys.stdin)
with open(os.environ["HEPTA_OBSERVE_REQUEST_POOL_TEST_TRACE"], "a", encoding="utf-8") as stream:
    stream.write(json.dumps({"argv": sys.argv[1:], "request": request}) + "\n")
print(json.dumps({"job_id": request["job_id"], "state": "running"}))
"#,
	);
	std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
	std::env::set_var("PATH", root.path());
	std::env::set_var("HEPTA_OBSERVE_REQUEST_POOL_TEST_TRACE", &trace);
	let config = serde_json::from_value(json!({
		"state_dir": state,
		"hosts": {
			"fixture": {
				"ssh_target": "hepta-observe-pool-fixture",
				"platform": "linux",
				"execution_mode": "operator",
				"remote_state_dir": "/frozen-job-root",
				"allow_execute": false
			}
		}
	}))
	.unwrap();
	super::super::init_runtime(config).unwrap();
	let params = request();
	let digest = request_digest(&params).unwrap();
	let record: JobRecord = serde_json::from_value(json!({
		"id": "original-job",
		"host": params.host,
		"ssh_target": "hepta-observe-pool-fixture",
		"unit": "hepta-runtime-job-original-job",
		"remote_job_dir": "/frozen-job-root/jobs/original-job",
		"executable": params.executable,
		"args": params.args,
		"cwd": null,
		"env_keys": [],
		"created_unix_ms": 1,
		"idempotency_key": params.idempotency_key,
		"request_fingerprint": fingerprint(&digest),
		"request_digest": digest,
		"launch_state": "pending",
		"execution_mode": "operator",
		"system_jobctl": false
	}))
	.unwrap();
	save_record(&record).unwrap();
	let path = record_path(&record.id).unwrap();
	let original = std::fs::read(&path).unwrap();
	let sequence = JOB_SEQUENCE.load(Ordering::Relaxed);
	let known = root.path().join("known_hosts");
	private_write(&known, b"");
	let ssh_config = root.path().join("ssh_config");
	private_write(
		&ssh_config,
		format!(
			"Host hepta-observe-pool-fixture\n HostName 127.0.0.1\n Port 9\n User nobody\n BatchMode yes\n ForwardAgent no\n StrictHostKeyChecking yes\n UserKnownHostsFile {}\n GlobalKnownHostsFile /dev/null\n",
			known.display()
		)
		.as_bytes(),
	);
	let agent = root.path().join("agent");
	let listener = std::os::unix::net::UnixListener::bind(&agent).unwrap();
	listener.set_nonblocking(true).unwrap();
	std::fs::set_permissions(&agent, std::fs::Permissions::from_mode(0o600)).unwrap();
	std::env::set_var("SSH_AUTH_SOCK", &agent);
	let hex = |path: &Path| {
		ring::digest::digest(&ring::digest::SHA256, &std::fs::read(path).unwrap())
			.as_ref()
			.iter()
			.map(|value| format!("{value:02x}"))
			.collect::<String>()
	};
	let profile = root.path().join("profile.json");
	private_write(
		&profile,
		&serde_json::to_vec(&json!({
			"schema": "hepta-observation-ssh-pool/v1",
			"allow_bounded_cached_authentication": true,
			"ssh_config": ssh_config,
			"ssh_config_sha256": hex(&ssh_config),
			"known_hosts": known,
			"known_hosts_sha256": hex(&known),
			"ssh_sha256": hex(Path::new("/usr/bin/ssh")),
			"false_sha256": hex(Path::new("/usr/bin/false")),
			"shell_sha256": hex(Path::new("/bin/sh")),
			"agent_socket": agent,
			"socket_parent": root.path()
		}))
		.unwrap(),
	);
	let runtime = tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.build()
		.unwrap();
	let observed = runtime.block_on(async {
		let listener = tokio::net::UnixListener::from_std(listener).unwrap();
		let agent_server = tokio::spawn(async move {
			loop {
				let Ok((mut stream, _)) = listener.accept().await else {
					return;
				};
				let mut request = [0; 5];
				if stream.read_exact(&mut request).await.is_err() {
					continue;
				}
				assert_eq!(request, [0, 0, 0, 1, 11]);
				let key = b"bounded-original-observation-fixture";
				let mut response = vec![12, 0, 0, 0, 1];
				response.extend_from_slice(&(key.len() as u32).to_be_bytes());
				response.extend_from_slice(key);
				response.extend_from_slice(&0u32.to_be_bytes());
				if stream
					.write_all(&(response.len() as u32).to_be_bytes())
					.await
					.is_ok()
				{
					let _ = stream.write_all(&response).await;
				}
			}
		});
		let pool = super::super::ssh::start_observation_pool(Some(&profile), false)
			.await
			.unwrap()
			.unwrap();
		super::super::ssh::freeze_observation_pool();
		assert!(super::super::ssh::observation_pool_requested());
		let observed: Value =
			serde_json::from_str(&observe_original_request(request()).await.unwrap().unwrap())
				.unwrap();
		let mut changed = request();
		changed.args.push("different".into());
		assert!(observe_original_request(changed)
			.await
			.unwrap_err()
			.to_string()
			.contains("different request"));
		let mut absent = request();
		absent.idempotency_key = Some("never-admitted".into());
		assert!(observe_original_request(absent).await.unwrap().is_none());
		pool.shutdown().await.unwrap();
		agent_server.abort();
		let _ = agent_server.await;
		observed
	});
	assert_eq!(observed["observation_only"], true);
	assert_eq!(observed["retried_launch"], false);
	assert_eq!(observed["launch"], Value::Null);
	assert_eq!(observed["job"]["id"], "original-job");
	assert_eq!(observed["job"]["launch_state"], "pending");
	assert_eq!(observed["status"]["job_id"], "original-job");
	assert_eq!(observed["status"]["state"], "status_unavailable");
	assert_eq!(observed["status"]["outcome"], "unknown");
	assert_eq!(observed["status"]["status_authoritative"], false);
	assert_eq!(observed["status"]["automatic_retry"], false);
	assert!(trace_rows(&trace).is_empty());
	assert_eq!(std::fs::read(&path).unwrap(), original);
	assert_eq!(std::fs::read_dir(state.join("jobs")).unwrap().count(), 1);
	assert_eq!(JOB_SEQUENCE.load(Ordering::Relaxed), sequence);
}
