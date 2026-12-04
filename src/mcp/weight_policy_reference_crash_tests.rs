// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Actual owned SIGKILL and fresh-process reconciliation of fixed-reference F64 edits.

use super::reference_tests::{check_restored, entry, fixture, state};
use super::{run_with_roots, Params};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Deserialize, Serialize)]
struct Case {
	params: Params,
	root: PathBuf,
	state: PathBuf,
}

struct OwnedChild(Child);
impl Drop for OwnedChild {
	fn drop(&mut self) {
		if self.0.try_wait().ok().flatten().is_none() {
			let _ = self.0.kill();
			let _ = self.0.wait();
		}
	}
}

fn case() -> (tempfile::TempDir, Case) {
	let temp = tempfile::tempdir().unwrap();
	let case = Case {
		params: fixture(temp.path()),
		root: temp.path().to_path_buf(),
		state: state(temp.path()),
	};
	let path = temp.path().join("case.json");
	fs::write(&path, serde_json::to_vec(&case).unwrap()).unwrap();
	fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
	(temp, case)
}

fn child(root: &Path, phase: Option<&str>, tag: &str) -> (OwnedChild, PathBuf, PathBuf) {
	child_worker(
		root,
		phase,
		tag,
		"mcp::weight_policy::reference_crash_tests::reference_crash_worker",
	)
}

fn child_worker(
	root: &Path,
	phase: Option<&str>,
	tag: &str,
	worker: &str,
) -> (OwnedChild, PathBuf, PathBuf) {
	let marker = root.join(format!("marker-{tag}"));
	let output = root.join(format!("output-{tag}.json"));
	let mut command = Command::new(std::env::current_exe().unwrap());
	command
		.args(["--ignored", "--exact", worker, "--nocapture"])
		.env("HEPTA_TEST_REFERENCE_CASE", root.join("case.json"))
		.env("HEPTA_TEST_REFERENCE_OUTPUT", &output)
		.env("HEPTA_TEST_JOURNAL_MARKER", &marker)
		.env("HEPTA_TEST_JOURNAL_RELEASE", root.join("release"))
		.env("HEPTA_EFFECT_OWNER_FENCE_DIR", root.join("authority"))
		.env("HEPTA_EFFECT_OWNER_SELF", "v4")
		.env("HEPTA_EFFECT_OWNER_FENCE_REQUIRED", "1")
		.env_remove("HEPTA_TEST_JOURNAL_PHASE")
		.stdin(Stdio::null())
		.stdout(Stdio::null())
		.stderr(Stdio::null());
	if let Some(phase) = phase {
		command.env("HEPTA_TEST_JOURNAL_PHASE", phase);
	}
	(OwnedChild(command.spawn().unwrap()), marker, output)
}

fn wait_marker(child: &mut OwnedChild, marker: &Path) {
	let end = Instant::now() + Duration::from_secs(25);
	while !marker.exists() {
		assert!(
			child.0.try_wait().unwrap().is_none(),
			"child terminated before persistent boundary"
		);
		assert!(
			Instant::now() < end,
			"reference failpoint deadline exceeded"
		);
		std::thread::sleep(Duration::from_millis(5));
	}
}

fn kill(child: &mut OwnedChild) {
	child.0.kill().unwrap();
	assert_eq!(child.0.wait().unwrap().signal(), Some(libc::SIGKILL));
}

fn finish(child: &mut OwnedChild, output: &Path) -> Value {
	let end = Instant::now() + Duration::from_secs(35);
	loop {
		if let Some(status) = child.0.try_wait().unwrap() {
			assert!(status.success(), "child failed: {status}");
			break;
		}
		assert!(
			Instant::now() < end,
			"reference reconciliation deadline exceeded"
		);
		std::thread::sleep(Duration::from_millis(5));
	}
	serde_json::from_slice(&fs::read(output).unwrap()).unwrap()
}

fn artifacts(state: &Path) -> usize {
	let Ok(entries) = fs::read_dir(state.join("weight-artifacts-v1")) else {
		return 0;
	};
	entries
		.map(|e| e.unwrap())
		.filter(|e| e.file_name().to_string_lossy().starts_with("wa1_"))
		.count()
}

#[test]
#[ignore = "subprocess worker invoked only by the owned reference crash qualification"]
fn reference_crash_worker() {
	let case: Case = serde_json::from_slice(
		&fs::read(std::env::var("HEPTA_TEST_REFERENCE_CASE").unwrap()).unwrap(),
	)
	.unwrap();
	let runtime = tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.build()
		.unwrap();
	let response = match runtime.block_on(run_with_roots(case.params, &[case.root], &case.state)) {
		Ok(value) => json!({"ok":true,"report":value}),
		Err(error) => json!({"ok":false,"accepted":false,"error":format!("{error:#}")}),
	};
	let output = PathBuf::from(std::env::var("HEPTA_TEST_REFERENCE_OUTPUT").unwrap());
	fs::write(&output, serde_json::to_vec(&response).unwrap()).unwrap();
	fs::set_permissions(output, fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn reference_actual_sigkill_five_persistent_boundaries_reconcile_exact_original_bytes() {
	for phase in [
		"reference_after_intent",
		"reference_after_publication_before_candidate",
		"reference_after_candidate_before_restore",
		"reference_after_inverse_before_completion",
		"reference_after_completion",
	] {
		let (temp, case) = case();
		let started = Instant::now();
		let (mut running, marker, _) = child(temp.path(), Some(phase), "killed");
		wait_marker(&mut running, &marker);
		let directory = entry(&case.state);
		let candidate_record = directory.join("candidate.json").exists();
		let completion_record = directory.join("completion.json").exists();
		let before = artifacts(&case.state);
		kill(&mut running);
		let (mut restarted, _, output) = child(temp.path(), None, "recovered");
		let response = finish(&mut restarted, &output);
		assert_eq!(response["ok"], true, "{phase}: {response}");
		let report = &response["report"];
		check_restored(&case.params, report);
		assert_eq!(artifacts(&case.state), 2);
		if phase == "reference_after_completion" {
			assert_eq!(report["accepted"], true);
			assert_eq!(report["completed_request_revalidated"], true);
		} else {
			assert_eq!(report["accepted"], false);
			assert_eq!(report["outcome"], "interrupted_rejected_and_restored");
			assert_eq!(report["interruption_recovery_verified"], true);
		}
		let saved = fs::read(directory.join("completion.json")).unwrap();
		let (mut again, _, output) = child(temp.path(), None, "again");
		let again = finish(&mut again, &output);
		assert_eq!(again["report"]["result"], report["result"]);
		assert_eq!(
			again["report"]["current_durable_completion"], true,
			"{again}"
		);
		assert_eq!(saved, fs::read(directory.join("completion.json")).unwrap());
		println!(
			"REFERENCE_CRASH_RECEIPT={}",
			json!({"phase":phase,"signal":libc::SIGKILL,
			"fresh_process_restarted":true,"had_candidate_record_at_kill":candidate_record,
			"had_completion_at_kill":completion_record,"artifacts_at_kill":before,"artifacts_after_reconcile":2,
			"accepted":report["accepted"],"outcome":report["outcome"],"source_sha256":case.params.expected_sha256,
			"source_bytes_unchanged":true,"complete_inverse_bytes_verified":true,"reference_packet_reauthenticated":true,
			"completed_replay_authenticated_again":true,"wall_seconds":started.elapsed().as_secs_f64(),
			"active_model_or_service_changed":false})
		);
	}
}

#[test]
fn reference_actual_cross_process_journal_lock_rejects_concurrent_duplicate_owner() {
	let (temp, case) = case();
	let (mut holder, marker, _) = child(temp.path(), Some("reference_after_intent"), "holder");
	wait_marker(&mut holder, &marker);
	let (mut contender, _, output) = child(temp.path(), None, "contender");
	let denied = finish(&mut contender, &output);
	assert_eq!(denied["ok"], false, "{denied}");
	assert!(denied["error"].as_str().unwrap().contains("busy"));
	assert_eq!(artifacts(&case.state), 0);
	kill(&mut holder);
	let (mut recovered, _, output) = child(temp.path(), None, "recovered");
	let report = finish(&mut recovered, &output);
	check_restored(&case.params, &report["report"]);
	assert_eq!(report["report"]["accepted"], false);
	assert_eq!(report["report"]["interruption_recovery_verified"], true);
}

fn private_write(path: &Path, bytes: &[u8]) {
	fs::write(path, bytes).unwrap();
	fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
#[ignore = "isolated actual evaluate cancellation worker"]
fn reference_cancel_worker() {
	use crate::mcp::{runtime, weight_semantic};
	use std::os::fd::AsRawFd;
	let case: Case = serde_json::from_slice(
		&fs::read(std::env::var("HEPTA_TEST_REFERENCE_CASE").unwrap()).unwrap(),
	)
	.unwrap();
	let config:runtime::RuntimeConfig=serde_json::from_value(json!({"state_dir":case.state,
		"controller_workspace_roots":[case.root],"hosts":{"disabled":{"ssh_target":"never-connect.invalid",
		"remote_state_dir":"/never","allow_execute":false,"allow_pty":false,"allow_write":false,
		"allow_job_network":false,"allow_detached_fallback":false}}})).unwrap();
	runtime::init_runtime(config).unwrap();
	let rt = tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.build()
		.unwrap();
	rt.block_on(async {
		let waiter=tokio::spawn(super::evaluate(case.params.clone()));
		let marker=PathBuf::from(std::env::var("HEPTA_TEST_JOURNAL_MARKER").unwrap());
		let end=Instant::now()+Duration::from_secs(25);
		while !marker.exists() { assert!(!waiter.is_finished());assert!(Instant::now()<end);tokio::time::sleep(Duration::from_millis(5)).await; }
		assert_eq!(artifacts(&case.state),1);
		let lock=fs::OpenOptions::new().read(true).write(true).open(case.root.join("authority/.owner.lock")).unwrap();
		assert_eq!(unsafe {libc::flock(lock.as_raw_fd(),libc::LOCK_EX|libc::LOCK_NB)},-1);
		assert!(weight_semantic::acquire_shared_worker().is_err());
		waiter.abort();assert!(waiter.await.unwrap_err().is_cancelled());
		assert_eq!(unsafe {libc::flock(lock.as_raw_fd(),libc::LOCK_EX|libc::LOCK_NB)},-1);
		assert!(weight_semantic::acquire_shared_worker().is_err());
		private_write(&case.root.join("release"),b"resume owned compensation");
		let directory=entry(&case.state);let completion=directory.join("completion.json");
		loop {
			if completion.exists() {
				if let Ok(permit)=weight_semantic::acquire_shared_worker() { drop(permit);break; }
			}
			assert!(Instant::now()<end,"retained owner failed to complete after caller cancellation");
			tokio::time::sleep(Duration::from_millis(5)).await;
		}
		assert_eq!(unsafe {libc::flock(lock.as_raw_fd(),libc::LOCK_EX|libc::LOCK_NB)},0);
		assert_eq!(unsafe {libc::flock(lock.as_raw_fd(),libc::LOCK_UN)},0);
		let completed:Value=serde_json::from_slice(&fs::read(&completion).unwrap()).unwrap();
		let semantic=&completed["semantic_result"];
		assert_eq!(semantic["accepted"],true);assert_eq!(semantic["restored_original_bytes"],true);
		assert_eq!(fs::read(semantic["restoration"]["artifact_path"].as_str().unwrap()).unwrap(),fs::read(&case.params.path).unwrap());
		assert_eq!(artifacts(&case.state),2);
		private_write(&PathBuf::from(std::env::var("HEPTA_TEST_REFERENCE_OUTPUT").unwrap()),
			&serde_json::to_vec(&json!({"ok":true,"actual_evaluate_called":true,"caller_waiter_aborted":true,
			"shared_worker_and_effect_fence_retained_until_compensation":true,"complete_inverse_bytes_verified":true,
			"accepted":semantic["accepted"],"journal_sha256":super::sha(&fs::read(completion).unwrap())})).unwrap());
	});
}

#[test]
fn reference_actual_evaluate_waiter_cancellation_retains_worker_fence_and_inverse() {
	let (temp, case) = case();
	let authority = temp.path().join("authority");
	fs::create_dir(&authority).unwrap();
	fs::set_permissions(&authority, fs::Permissions::from_mode(0o700)).unwrap();
	private_write(&authority.join(".owner.lock"), b"");
	private_write(
		&authority.join(".owner.json"),
		&serde_json::to_vec(&json!({
		"schema":"hepta-effect-owner-fence-v1","owner":"v4","epoch":1,
		"phase":"admitting","state_root":case.state}))
		.unwrap(),
	);
	let (mut running, _, output) = child_worker(
		temp.path(),
		Some("reference_after_candidate_before_restore"),
		"cancel",
		"mcp::weight_policy::reference_crash_tests::reference_cancel_worker",
	);
	let result = finish(&mut running, &output);
	assert_eq!(result["ok"], true);
	println!("REFERENCE_CANCEL_RECEIPT={result}");
}

#[test]
fn reference_source_same_bytes_replacement_after_publication_is_rejected_and_inverse_verified() {
	use std::os::unix::fs::MetadataExt;
	let (temp, case) = case();
	let (mut running, marker, output) = child(
		temp.path(),
		Some("reference_after_candidate_before_restore"),
		"source-inode",
	);
	wait_marker(&mut running, &marker);
	let original = fs::read(&case.params.path).unwrap();
	let prior = fs::metadata(&case.params.path).unwrap();
	let replacement = temp.path().join("same-bytes-new-inode.safetensors");
	private_write(&replacement, &original);
	assert_ne!(fs::metadata(&replacement).unwrap().ino(), prior.ino());
	fs::rename(&replacement, &case.params.path).unwrap();
	private_write(
		&temp.path().join("release"),
		b"resume after source inode substitution",
	);
	let response = finish(&mut running, &output);
	assert_eq!(response["ok"], true);
	let report = &response["report"];
	assert_eq!(report["accepted"], false);
	assert_eq!(report["restored_original_bytes"], true);
	assert_eq!(report["source_revalidated"], false);
	assert_eq!(report["current_durable_completion"], false);
	assert_eq!(
		fs::read(report["restoration"]["artifact_path"].as_str().unwrap()).unwrap(),
		original
	);
	assert_eq!(fs::read(&case.params.path).unwrap(), original);
	println!(
		"REFERENCE_INODE_REJECTION_RECEIPT={}",
		json!({"same_sha256":case.params.expected_sha256,
		"new_inode_refused_during_retained_owner":true,"accepted":false,"inverse_bytes_verified":true})
	);
}

#[test]
fn reference_unverified_candidate_readback_attempts_inverse_and_reports_failure_without_acceptance()
{
	let (temp, case) = case();
	let (mut running, marker, output) = child(
		temp.path(),
		Some("reference_after_publication_before_candidate"),
		"bad-readback",
	);
	wait_marker(&mut running, &marker);
	let store = case.state.join("weight-artifacts-v1");
	let candidate = fs::read_dir(&store)
		.unwrap()
		.map(|e| e.unwrap().path())
		.find(|p| p.file_name().unwrap().to_string_lossy().starts_with("wa1_"))
		.unwrap()
		.join("model.safetensors");
	let mut bytes = fs::read(&candidate).unwrap();
	let n = bytes.len() - 1;
	bytes[n] ^= 1;
	fs::write(candidate, &bytes).unwrap();
	private_write(
		&temp.path().join("release"),
		b"resume after candidate corruption",
	);
	let response = finish(&mut running, &output);
	assert_eq!(response["ok"], true);
	let report = &response["report"];
	assert_eq!(report["accepted"], false);
	assert_eq!(
		report["inverse_attempted_after_unverified_publication"],
		true
	);
	assert_eq!(report["restored_original_bytes"], false);
	assert_eq!(report["current_durable_completion"], false);
	assert_eq!(report["source_revalidated"], true);
	assert_eq!(artifacts(&case.state), 1);
	assert_eq!(
		super::sha(&fs::read(&case.params.path).unwrap()),
		case.params.expected_sha256
	);
	assert!(entry(&case.state).join("first_failure.json").exists());
}
