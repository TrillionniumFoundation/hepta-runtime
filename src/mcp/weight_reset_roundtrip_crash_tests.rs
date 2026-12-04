// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Actual owned SIGKILL and fresh-process reconciliation, never simulated Drop.

use super::tests::{artifact_count, entries, fixture, mkdir, private_write, run, Case};
use crate::mcp::weight_artifact::reset::{fixed_baseline, BASELINE_SHA};
use serde_json::{json, Value};
use std::fs;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct OwnedChild(Child);
impl Drop for OwnedChild {
	fn drop(&mut self) {
		if self.0.try_wait().ok().flatten().is_none() {
			let _ = self.0.kill();
			let _ = self.0.wait();
		}
	}
}

fn child(root: &Path, phase: Option<&str>, tag: &str) -> (OwnedChild, PathBuf, PathBuf) {
	let marker = root.join(format!("marker-{tag}"));
	let output = root.join(format!("output-{tag}.json"));
	let mut command = Command::new(std::env::current_exe().unwrap());
	command
		.args([
			"--ignored",
			"--exact",
			"mcp::weight_reset::roundtrip::crash_tests::reset_crash_worker",
			"--nocapture",
		])
		.env("HEPTA_TEST_RESET_CASE", root.join("case.json"))
		.env("HEPTA_TEST_RESET_OUTPUT", &output)
		.env("HEPTA_TEST_JOURNAL_MARKER", &marker)
		.env_remove("HEPTA_TEST_JOURNAL_PHASE")
		.env_remove("HEPTA_TEST_JOURNAL_RELEASE")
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
			"child terminated before the requested persistent boundary"
		);
		assert!(Instant::now() < end, "child failpoint deadline exceeded");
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
			"child reconciliation deadline exceeded"
		);
		std::thread::sleep(Duration::from_millis(5));
	}
	serde_json::from_slice(&fs::read(output).unwrap()).unwrap()
}

#[test]
#[ignore = "subprocess worker invoked only by the owned crash qualification"]
fn reset_crash_worker() {
	let case: Case =
		serde_json::from_slice(&fs::read(std::env::var("HEPTA_TEST_RESET_CASE").unwrap()).unwrap())
			.unwrap();
	let runtime = tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.build()
		.unwrap();
	let response = match runtime.block_on(run(&case)) {
		Ok(value) => json!({"ok":true,"report":value}),
		Err(error) => json!({"ok":false,"accepted":false,"error":format!("{error:#}")}),
	};
	private_write(
		&PathBuf::from(std::env::var("HEPTA_TEST_RESET_OUTPUT").unwrap()),
		&serde_json::to_vec(&response).unwrap(),
	);
}

#[test]
fn actual_sigkill_five_persistent_boundaries_reconcile_exact_original_bytes() {
	for phase in [
		"reset_after_intent",
		"reset_after_publication_before_candidate",
		"reset_after_candidate_before_restore",
		"reset_after_inverse_before_completion",
		"reset_after_completion",
	] {
		let (temp, case) = fixture();
		let started = Instant::now();
		let (mut running, marker, _) = child(temp.path(), Some(phase), "killed");
		wait_marker(&mut running, &marker);
		let directory = entries(&case).pop().unwrap();
		let candidate_record = directory.join("candidate.json").exists();
		let completion_record = directory.join("completion.json").exists();
		let before = artifact_count(&case);
		kill(&mut running);
		let killed_wall = started.elapsed().as_secs_f64();
		let reconcile = Instant::now();
		let (mut restarted, _, output) = child(temp.path(), None, "recovered");
		let response = finish(&mut restarted, &output);
		assert_eq!(response["ok"], true, "{phase}: {response}");
		let report = &response["report"];
		assert_eq!(
			report["current_durable_completion"], true,
			"{phase}: {report}"
		);
		assert_eq!(report["result"]["restored_original_bytes"], true);
		assert_eq!(report["result"]["restoration"]["sha256"], BASELINE_SHA);
		assert_eq!(
			fs::read(
				report["result"]["restoration"]["artifact_path"]
					.as_str()
					.unwrap()
			)
			.unwrap(),
			fixed_baseline()
		);
		assert_eq!(fs::read(&case.params.patch.path).unwrap(), fixed_baseline());
		assert_eq!(artifact_count(&case), 2);
		if phase == "reset_after_completion" {
			assert_eq!(report["accepted"], true);
			assert_eq!(report["completed_request_revalidated"], true);
		} else {
			assert_eq!(report["accepted"], false);
			assert_eq!(
				report["result"]["outcome"],
				"interrupted_rejected_and_restored"
			);
			assert_eq!(report["interruption_recovery_verified"], true);
		}
		let saved = fs::read(directory.join("completion.json")).unwrap();
		let (mut again, _, again_output) = child(temp.path(), None, "again");
		let again = finish(&mut again, &again_output);
		assert_eq!(again["report"]["accepted"], report["accepted"]);
		assert_eq!(
			again["report"]["current_durable_completion"], true,
			"{again}"
		);
		assert_eq!(again["report"]["completed_request_revalidated"], true);
		assert_eq!(saved, fs::read(directory.join("completion.json")).unwrap());
		println!(
			"RESET_CRASH_RECEIPT={}",
			json!({"phase":phase,"signal":libc::SIGKILL,
			"fresh_process_restarted":true,"had_candidate_record_at_kill":candidate_record,
			"had_completion_at_kill":completion_record,"artifacts_at_kill":before,"artifacts_after_reconcile":2,
			"accepted":report["accepted"],"outcome":report["result"]["outcome"],
			"full_original_sha256":BASELINE_SHA,"source_bytes_unchanged":true,
			"inverse_all_76_bytes_verified":true,"completed_replay_authenticated_again":true,
			"killed_child_wall_seconds":killed_wall,"reconcile_and_repeat_wall_seconds":reconcile.elapsed().as_secs_f64(),
			"prior_interrupted_cpu_known":false,"active_model_or_service_changed":false})
		);
	}
}

#[test]
fn prepublication_missing_source_or_quota_does_not_claim_recovery() {
	for failure in ["missing_source", "changed_source", "artifact_quota"] {
		let (temp, case) = fixture();
		let (mut running, marker, _) = child(temp.path(), Some("reset_after_intent"), "killed");
		wait_marker(&mut running, &marker);
		kill(&mut running);
		match failure {
			"missing_source" => fs::remove_file(&case.params.patch.path).unwrap(),
			"changed_source" => {
				let mut bytes = fs::read(&case.params.patch.path).unwrap();
				bytes[75] ^= 1;
				fs::write(&case.params.patch.path, bytes).unwrap();
			}
			"artifact_quota" => {
				let root = case.state.join("weight-artifacts-v1");
				mkdir(&root);
				for n in 0..128 {
					mkdir(&root.join(format!(".pending-test-{n}")));
				}
			}
			_ => unreachable!(),
		}
		let (mut restarted, _, output) = child(temp.path(), None, "recovery-denied");
		let response = finish(&mut restarted, &output);
		assert_eq!(response["ok"], true, "{failure}: {response}");
		let report = &response["report"];
		assert_eq!(report["accepted"], false);
		assert_eq!(report["outcome"], "rejected_recovery_unverified");
		assert_eq!(report["interruption_recovery_verified"], false);
		assert_eq!(report["current_durable_completion"], false);
		assert_eq!(artifact_count(&case), 0);
		println!(
			"RESET_CRASH_REJECTION_RECEIPT={}",
			json!({"case":failure,"signal":libc::SIGKILL,
			"fresh_process_restarted":true,"accepted":false,"recovery_verified":false,"artifacts_published":0,
			"first_failure_retained":report["this_failure_durably_retained"]})
		);
	}
}

#[test]
fn published_candidate_can_restore_without_original_source_but_cannot_be_accepted() {
	let (temp, case) = fixture();
	let (mut running, marker, _) = child(
		temp.path(),
		Some("reset_after_publication_before_candidate"),
		"killed",
	);
	wait_marker(&mut running, &marker);
	assert_eq!(artifact_count(&case), 1);
	kill(&mut running);
	fs::remove_file(&case.params.patch.path).unwrap();
	let (mut restarted, _, output) = child(temp.path(), None, "restored");
	let response = finish(&mut restarted, &output);
	assert_eq!(response["ok"], true, "{response}");
	let report = &response["report"];
	assert_eq!(report["accepted"], false);
	assert_eq!(report["result"]["proof_verified"], false);
	assert_eq!(report["result"]["restored_original_bytes"], true);
	assert_eq!(report["interruption_recovery_verified"], true);
	assert_eq!(artifact_count(&case), 2);
	assert_eq!(
		fs::read(
			report["result"]["restoration"]["artifact_path"]
				.as_str()
				.unwrap()
		)
		.unwrap(),
		fixed_baseline()
	);
	assert!(
		!Path::new(&case.params.patch.path).exists(),
		"inverse must not overwrite or recreate the source"
	);
}

#[test]
fn actual_cross_process_journal_lock_rejects_concurrent_duplicate_owner() {
	let (temp, case) = fixture();
	let (mut holder, marker, _) = child(temp.path(), Some("reset_after_intent"), "holder");
	wait_marker(&mut holder, &marker);
	let (mut contender, _, output) = child(temp.path(), None, "contender");
	let denied = finish(&mut contender, &output);
	assert_eq!(denied["ok"], false, "{denied}");
	assert!(denied["error"].as_str().unwrap().contains("busy"));
	assert_eq!(artifact_count(&case), 0);
	kill(&mut holder);
	let (mut recovered, _, output) = child(temp.path(), None, "recovered");
	let response = finish(&mut recovered, &output);
	assert_eq!(response["report"]["accepted"], false);
	assert_eq!(response["report"]["interruption_recovery_verified"], true);
	assert_eq!(artifact_count(&case), 2);
}
