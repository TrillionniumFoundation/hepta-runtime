// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Real public call chains reject preparation and final entry without SSH spawn.
//! Run in the repository's required nextest process isolation.
use super::*;
use serde_json::{json, Value};
use std::future::Future;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;

const TARGET: &str = "ssh://fixture@127.0.0.1:2222";

fn run(work: impl Future<Output = ()>) {
	tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.build()
		.unwrap()
		.block_on(work);
}

fn write(path: &Path, bytes: &[u8]) {
	std::fs::write(path, bytes).unwrap();
	std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn profile(root: &Path) -> String {
	format!(
		"Host *\nHostName 127.0.0.1\nUser fixture\nPort 2222\n\
IdentityFile {}/identity\nUserKnownHostsFile {}/known_hosts\n\
IdentitiesOnly yes\nIdentityAgent none\nBatchMode yes\nStrictHostKeyChecking yes\n\
GlobalKnownHostsFile /dev/null\nUpdateHostKeys no\nCheckHostIP no\n\
ControlMaster no\nControlPath none\nCanonicalizeHostname no\nPermitLocalCommand no\n\
RemoteCommand none\nForwardAgent no\nForwardX11 no\nAddKeysToAgent no\nTunnel no\n\
PasswordAuthentication no\nKbdInteractiveAuthentication no\nConnectTimeout 8\n\
RequestTTY no\nClearAllForwardings yes\n",
		root.display(),
		root.display()
	)
}

fn fixture() -> (tempfile::TempDir, HostConfig) {
	let directory = super::super::test_support::physical_tempdir().unwrap();
	std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
	let path = directory.path().join("ssh_config");
	write(&path, profile(directory.path()).as_bytes());
	write(&directory.path().join("identity"), b"synthetic-not-a-key");
	write(
		&directory.path().join("known_hosts"),
		b"[127.0.0.1]:2222 ssh-ed25519 AAAATEST\n",
	);
	let host = serde_json::from_value(json!({
		"ssh_target": TARGET, "remote_state_dir": "/synthetic/jobs", "ssh_config_file": path
	}))
	.unwrap();
	(directory, host)
}

fn deny(entries: &AtomicUsize) -> Result<()> {
	entries.fetch_add(1, Ordering::SeqCst);
	bail!("synthetic final admission refused");
}

async fn call(host: &HostConfig, route: usize, entries: Arc<AtomicUsize>) -> Result<Value> {
	match route {
		0 => run_python_json(host, "print('{}')", &json!({}), Duration::from_secs(2)).await,
		1 => {
			run_python_json_with_entry(
				host,
				"print('{}')",
				&json!({}),
				Duration::from_secs(2),
				move || deny(&entries),
			)
			.await
		}
		2 => run_jobctl(host, &json!({"op":"status","job_id":"synthetic"})).await,
		3 => {
			run_jobctl_with_entry(
				host,
				&json!({"op":"status","job_id":"synthetic"}),
				move || deny(&entries),
			)
			.await
		}
		_ => unreachable!(),
	}
}

#[test]
fn private_policy_refusal_stays_hard_through_all_four_public_routes() {
	let (directory, host) = fixture();
	write(
		&directory.path().join("ssh_config"),
		profile(directory.path())
			.replace("StrictHostKeyChecking yes", "StrictHostKeyChecking no")
			.as_bytes(),
	);
	run(async {
		let entries = Arc::new(AtomicUsize::new(0));
		for route in 0..4 {
			let error = call(&host, route, entries.clone()).await.unwrap_err();
			assert!(
				error.to_string().contains("unsupported fixed policy"),
				"{error:#}"
			);
			assert_eq!(remote_failure_code(&error), None, "route {route}");
		}
		assert_eq!(entries.load(Ordering::SeqCst), 0);
	});
}

#[test]
fn each_pinned_private_input_refusal_stays_hard_through_real_routes() {
	for name in ["ssh_config", "identity", "known_hosts"] {
		let (directory, host) = fixture();
		let prepared = ssh_base(&host).unwrap();
		drop(prepared);
		let path = directory.path().join(name);
		let mut changed = std::fs::read(&path).unwrap();
		changed.push(b'\n');
		write(&path, &changed);
		run(async {
			let entries = Arc::new(AtomicUsize::new(0));
			for route in 0..4 {
				let error = call(&host, route, entries.clone()).await.unwrap_err();
				assert_eq!(remote_failure_code(&error), None, "{name}: route {route}");
			}
			assert_eq!(entries.load(Ordering::SeqCst), 0);
		});
	}
}

#[tokio::test]
async fn final_entry_refusal_stays_hard_through_python_and_jobctl() {
	let host: HostConfig = serde_json::from_value(json!({
		"ssh_target":"never-connect.invalid", "remote_state_dir":"/synthetic/jobs"
	}))
	.unwrap();
	let owner = start_direct_transport().unwrap();
	let entries = Arc::new(AtomicUsize::new(0));
	for route in [1, 3] {
		let error = call(&host, route, entries.clone()).await.unwrap_err();
		assert_eq!(error.to_string(), "synthetic final admission refused");
		assert_eq!(remote_failure_code(&error), None);
	}
	assert_eq!(entries.load(Ordering::SeqCst), 2);
	tokio::time::timeout(Duration::from_secs(5), owner.shutdown())
		.await
		.unwrap()
		.unwrap();
}

#[tokio::test]
async fn expired_original_deadline_is_not_a_capture_failure_before_entry() {
	let host: HostConfig = serde_json::from_value(json!({
		"ssh_target":"never-connect.invalid", "remote_state_dir":"/synthetic/jobs"
	}))
	.unwrap();
	let owner = start_direct_transport().unwrap();
	let entries = Arc::new(AtomicUsize::new(0));
	let seen = entries.clone();
	let result: Result<Value> = run_python_json_with_entry(
		&host,
		"print('{}')",
		&json!({}),
		Duration::ZERO,
		move || deny(&seen),
	)
	.await;
	let error = result.unwrap_err();
	assert_eq!(remote_failure_code(&error), None);
	assert_eq!(entries.load(Ordering::SeqCst), 0);
	tokio::time::timeout(Duration::from_secs(5), owner.shutdown())
		.await
		.unwrap()
		.unwrap();
}

#[test]
fn unrequested_pool_stays_hard_through_real_job_observation_entry() {
	let directory = super::super::test_support::physical_tempdir().unwrap();
	let config = serde_json::from_value(json!({
		"state_dir":directory.path().join("controller"),
		"hosts":{"fixture":{
			"ssh_target":"never-connect.invalid", "remote_state_dir":"/synthetic/jobs"
		}}
	}))
	.unwrap();
	super::super::config::init_runtime(config).unwrap();
	run(async {
		assert!(!observation_pool_requested());
		let result = run_job_observation(
			"fixture",
			JobObservation::SystemStatus {
				job_id: "original-synthetic",
			},
		)
		.await;
		let Err(error) = result else {
			panic!("unrequested pool must reject");
		};
		assert!(error
			.to_string()
			.contains("observation pool was not requested"));
		assert_eq!(remote_failure_code(&error), None);
		assert!(!observation_pool_requested());
	});
}
