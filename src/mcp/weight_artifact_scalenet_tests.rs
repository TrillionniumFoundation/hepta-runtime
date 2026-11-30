// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//! Real owned files, SIGKILL, quota and response cancellation with a public manufactured model.
//! These controls do not authenticate one of the private original checkpoints or model quality.
use super::*;
use crate::mcp::rea_model::session::weight::scalenet_trial::OwnedResearchProposal;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::process::{Child, Command, Stdio};

fn directory(path: &Path) {
	std::fs::create_dir(path).unwrap();
	std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
}

fn setup() -> tempfile::TempDir {
	let temp = tempfile::tempdir().unwrap();
	std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
	let root = temp.path();
	for name in ["state", "workspace", "fence"] {
		directory(&root.join(name));
	}
	std::fs::write(
		root.join("workspace/original.pt"),
		crate::mcp::weight_scalenet_pt::test_fixture::bytes().0,
	)
	.unwrap();
	for (name, raw) in [
		(".owner.lock", Vec::new()),
		(
			".owner.json",
			serde_json::to_vec(&json!({
				"schema":"hepta-effect-owner-fence-v1","owner":"v4","epoch":7,"phase":"admitting",
				"state_root":root.join("state"),"predecessor_state_root":null
			}))
			.unwrap(),
		),
	] {
		let path = root.join("fence").join(name);
		std::fs::write(&path, raw).unwrap();
		std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
	}
	temp
}

fn entry(root: &Path, action: &str) -> Child {
	let name = format!(
		"{}::scalenet_pt_process_fixture_entry",
		module_path!().split_once("::").unwrap().1
	);
	let mut command = Command::new(std::env::current_exe().unwrap());
	command
		.args([
			"--exact",
			&name,
			"--include-ignored",
			"--nocapture",
			"--test-threads=1",
		])
		.env("HEPTA_SCALENET_PT_FIXTURE_ROOT", root)
		.env("HEPTA_SCALENET_PT_FIXTURE_ACTION", action)
		.env(
			"HEPTA_TEST_SCALENET_PT_PHASE",
			if action == "publish" || action == "cancel" {
				"candidate-published"
			} else {
				""
			},
		)
		.env(
			"HEPTA_TEST_SCALENET_PT_MARKER",
			root.join("published.marker"),
		)
		.env(
			"HEPTA_TEST_SCALENET_PT_ACK_ERROR",
			if action == "recover-ack" { "1" } else { "0" },
		)
		.env("HEPTA_EFFECT_OWNER_FENCE_DIR", root.join("fence"))
		.env("HEPTA_EFFECT_OWNER_SELF", "v4")
		.env("HEPTA_EFFECT_OWNER_FENCE_REQUIRED", "1")
		.stdout(Stdio::piped())
		.stderr(Stdio::piped());
	if action == "cancel" {
		command.env("HEPTA_TEST_SCALENET_PT_RELEASE", root.join("release"));
	} else {
		command.env_remove("HEPTA_TEST_SCALENET_PT_RELEASE");
	}
	command.spawn().unwrap()
}

fn successful(mut child: Child) {
	let until = std::time::Instant::now() + Duration::from_secs(25);
	loop {
		if let Some(status) = child.try_wait().unwrap() {
			let output = child.wait_with_output().unwrap();
			assert!(
				status.success(),
				"{}\n{}",
				String::from_utf8_lossy(&output.stdout),
				String::from_utf8_lossy(&output.stderr)
			);
			return;
		}
		if std::time::Instant::now() >= until {
			let _ = child.kill();
			let _ = child.wait();
			panic!("bounded ScaleNet process control deadline");
		}
		std::thread::sleep(Duration::from_millis(10));
	}
}

fn json_file(path: &Path) -> Value {
	serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn stop_after_publication(root: &Path) -> (PathBuf, Value) {
	let mut child = entry(root, "publish");
	let until = std::time::Instant::now() + Duration::from_secs(25);
	while !root.join("published.marker").exists() {
		if let Some(status) = child.try_wait().unwrap() {
			let output = child.wait_with_output().unwrap();
			panic!(
				"child ended before publication {status}: {}\n{}",
				String::from_utf8_lossy(&output.stdout),
				String::from_utf8_lossy(&output.stderr)
			);
		}
		if std::time::Instant::now() >= until {
			let _ = child.kill();
			let _ = child.wait();
			panic!("publication marker deadline");
		}
		std::thread::sleep(Duration::from_millis(10));
	}
	let lock = std::fs::OpenOptions::new()
		.read(true)
		.write(true)
		.open(root.join("fence/.owner.lock"))
		.unwrap();
	assert_ne!(
		unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
		0
	);
	child.kill().unwrap();
	assert!(!child.wait().unwrap().success());
	assert_eq!(
		unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
		0
	);
	assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_UN) }, 0);
	let journals: Vec<_> = std::fs::read_dir(root.join("state/weight-cohort-journal-v1"))
		.unwrap()
		.map(|row| row.unwrap().path())
		.collect();
	assert_eq!(journals.len(), 1);
	let seal = json_file(&journals[0].join("scalenet-pt-seal.json"));
	std::fs::write(
		root.join("original-seal.json"),
		serde_json::to_vec(&seal).unwrap(),
	)
	.unwrap();
	assert!(!journals[0].join("scalenet-pt-complete.json").exists());
	(journals[0].clone(), seal)
}

fn restored(root: &Path, expected_status: &str) -> Value {
	let result = json_file(&root.join("result.json"));
	assert_eq!(result["status"], expected_status);
	assert_eq!(result["restoration_verified"], true);
	for field in [
		"promotion",
		"production_eligible",
		"quality_verified",
		"numeric_parity_verified",
		"compiler_execution_authenticated",
		"native_verified_plan_consumed",
		"source_modified",
		"live_pointer_modified",
	] {
		assert_eq!(result[field], false, "{field}");
	}
	let path = Path::new(result["restoration"]["artifact_path"].as_str().unwrap());
	assert_eq!(
		std::fs::read(path).unwrap(),
		crate::mcp::weight_scalenet_pt::test_fixture::bytes().0
	);
	result
}

#[test]
fn scalenet_pt_real_roundtrip_preserves_original_and_false_authority() {
	let temp = setup();
	let root = temp.path();
	let parent = std::fs::read(root.join("workspace/original.pt")).unwrap();
	successful(entry(root, "normal"));
	let result = restored(root, "RESTORED");
	assert_eq!(result["candidate_bytes_and_scope_verified"], true);
	assert_eq!(
		result["budget"]["native_verified_plan_handoff_implemented"],
		false
	);
	assert_eq!(
		std::fs::read(root.join("workspace/original.pt")).unwrap(),
		parent
	);
	assert_eq!(
		std::fs::read_dir(root.join("state/weight-artifacts-v1"))
			.unwrap()
			.count(),
		2
	);
	println!(
		"SCALENET_PT_FILES_PROOF {}",
		json!({"real_owned_roundtrip":true,"original_unchanged":true,"manufactured_model":true,"actual_original_checkpoint":false,"model_forwards":0})
	);
}

#[test]
fn scalenet_pt_sigkill_cold_inverse_full_quota_foreign_owner_and_ack_replay() {
	let temp = setup();
	let root = temp.path();
	let _ = stop_after_publication(root);
	let artifacts = root.join("state/weight-artifacts-v1");
	assert_eq!(std::fs::read_dir(&artifacts).unwrap().count(), 2);
	for index in 0..126 {
		directory(&artifacts.join(format!("other-quota-slot-{index}")));
	}
	std::fs::remove_file(root.join("workspace/original.pt")).unwrap();
	successful(entry(root, "foreign"));
	assert_eq!(
		json_file(&root.join("foreign.json")),
		json!({"uniform_owner_refusal":true})
	);
	successful(entry(root, "wrong-intent"));
	assert_eq!(
		json_file(&root.join("wrong-intent.json")),
		json!({"original_intent_required":true})
	);
	successful(entry(root, "recover-ack"));
	let result = restored(root, "RESTORED");
	assert_eq!(result["candidate_bytes_and_scope_verified"], true);
	assert_eq!(result["errors"].as_array().unwrap().len(), 1);
	let first = std::fs::read(root.join("result.json")).unwrap();
	successful(entry(root, "recover"));
	assert_eq!(std::fs::read(root.join("result.json")).unwrap(), first);
	assert_eq!(std::fs::read_dir(&artifacts).unwrap().count(), 128);
	assert!(!root.join("workspace/original.pt").exists());
	println!(
		"SCALENET_PT_CRASH_PROOF {}",
		json!({"sigkill_after_candidate_rename":true,"effect_fence_held_until_process_death":true,"source_deleted":true,"full_quota_128":true,"foreign_owner_refused":true,"wrong_intent_refused":true,"reserved_inverse_restored":true,"ack_error_replay_identical":true,"manufactured_model":true,"model_forwards":0})
	);
}

#[test]
fn scalenet_pt_corrupted_candidate_still_restores_authenticated_original() {
	let temp = setup();
	let root = temp.path();
	let _ = stop_after_publication(root);
	let artifacts = root.join("state/weight-artifacts-v1");
	let candidate = std::fs::read_dir(&artifacts)
		.unwrap()
		.map(|row| row.unwrap().path())
		.find(|path| {
			path.file_name()
				.unwrap()
				.to_string_lossy()
				.starts_with("wr1_")
		})
		.unwrap()
		.join("model.pt");
	let mut damaged = std::fs::read(&candidate).unwrap();
	*damaged.last_mut().unwrap() ^= 1;
	std::fs::write(&candidate, &damaged).unwrap();
	std::fs::remove_file(root.join("workspace/original.pt")).unwrap();
	successful(entry(root, "recover"));
	let result = restored(root, "RESTORED_WITH_UNVERIFIED_CANDIDATE");
	assert_eq!(result["candidate_bytes_and_scope_verified"], false);
	assert!(result["candidate"].is_null());
	assert_eq!(std::fs::read(&candidate).unwrap(), damaged);
	let first = std::fs::read(root.join("result.json")).unwrap();
	successful(entry(root, "recover"));
	assert_eq!(std::fs::read(root.join("result.json")).unwrap(), first);
	println!(
		"SCALENET_PT_CORRUPTION_PROOF {}",
		json!({"candidate_failure_not_promoted":true,"source_free_original_inverse_verified":true,"candidate_corruption_preserved":true,"model_forwards":0})
	);
}

#[test]
fn scalenet_pt_missing_reserved_original_remains_unknown_without_republishing() {
	let temp = setup();
	let root = temp.path();
	let _ = stop_after_publication(root);
	let artifacts = root.join("state/weight-artifacts-v1");
	let reserved = std::fs::read_dir(&artifacts)
		.unwrap()
		.map(|row| row.unwrap().path())
		.find(|path| {
			path.file_name()
				.unwrap()
				.to_string_lossy()
				.starts_with(".pending-scalenet")
		})
		.unwrap();
	std::fs::remove_file(reserved.join("model.pt")).unwrap();
	std::fs::remove_file(root.join("workspace/original.pt")).unwrap();
	let before: Vec<_> = std::fs::read_dir(&artifacts)
		.unwrap()
		.map(|row| row.unwrap().file_name())
		.collect();
	successful(entry(root, "recover"));
	let result = json_file(&root.join("result.json"));
	assert_eq!(result["status"], "UNKNOWN_INVERSE_REQUIRED");
	assert_eq!(result["restoration_verified"], false);
	assert_eq!(result["promotion"], false);
	assert_eq!(result["automatic_retry"], false);
	assert_eq!(std::fs::read_dir(&artifacts).unwrap().count(), before.len());
	println!(
		"SCALENET_PT_UNKNOWN_PROOF {}",
		json!({"missing_reserved_original_is_unknown":true,"no_new_candidate_publication":true,"no_promotion":true,"model_forwards":0})
	);
}

#[test]
fn scalenet_pt_response_cancellation_retains_effect_fence_and_inverse() {
	let temp = setup();
	successful(entry(temp.path(), "cancel"));
	let result = restored(temp.path(), "RESTORED");
	assert_eq!(result["candidate_bytes_and_scope_verified"], true);
	assert_eq!(
		json_file(&temp.path().join("cancel.json")),
		json!({"response_task_cancelled":true,"effect_fence_remained_held":true,"original_inverse_finished":true})
	);
	println!(
		"SCALENET_PT_CANCEL_PROOF {}",
		json!({"response_task_cancelled":true,"retained_owner_finished_inverse":true,"effect_fence_lifecycle_checked":true,"model_forwards":0})
	);
}

#[test]
#[ignore = "Private entry used only by bounded manufactured-model process controls"]
fn scalenet_pt_process_fixture_entry() {
	let root = PathBuf::from(std::env::var("HEPTA_SCALENET_PT_FIXTURE_ROOT").unwrap());
	let action = std::env::var("HEPTA_SCALENET_PT_FIXTURE_ACTION").unwrap();
	runtime::init_runtime(
		serde_json::from_value(json!({
			"state_dir":root.join("state"),"controller_workspace_roots":[root.join("workspace")],
			"hosts":{"denied":{"ssh_target":"never-connect-scalenet-pt-fixture",
				"remote_state_dir":root.join("not-remote"),"allow_execute":false,
				"allow_pty":false,"allow_write":false,"allow_job_network":false}}
		}))
		.unwrap(),
	)
	.unwrap();
	let owner = if action == "foreign" {
		"foreign-scalenet-fixture-owner"
	} else {
		"original-scalenet-fixture-owner"
	};
	let authority = Authority::fixture_identity(owner).unwrap();
	tokio::runtime::Runtime::new().unwrap().block_on(async move {
		let admission = runtime::effect_owner_fence::admit_new_effect().await.unwrap();
		if ["publish", "normal", "cancel"].contains(&action.as_str()) {
			let original = tokio::fs::read(root.join("workspace/original.pt")).await.unwrap();
			let prepared = model::prepare(OwnedResearchProposal::fixture(crate::mcp::weight_scalenet_pt::test_fixture::proposal()), &authority).unwrap();
			assert_eq!(prepared.parent, original);
			assert_eq!(prepared.intent.byte_transform["original_source_hash_and_fixed_layout_authenticated"], false);
			let id = prepared.intent.id().unwrap();
			let guards = owner_guards_from_admission(admission).await.unwrap();
			let state = root.join("state");
			let future = async move {
				let store = store_root(&state).await?;
				let _lock = lock_store(&store).await?;
				commit_prepared(&store, &state, prepared, &authority, None).await
			};
			if action != "cancel" {
				let result = retained_transaction(guards, future).await.unwrap();
				tokio::fs::write(root.join("result.json"), serde_json::to_vec(&result).unwrap()).await.unwrap();
			} else {
				let request = tokio::spawn(retained_transaction(guards, future));
				let until = tokio::time::Instant::now() + Duration::from_secs(10);
				while !tokio::fs::try_exists(root.join("published.marker")).await.unwrap() {
					assert!(tokio::time::Instant::now() < until);
					tokio::time::sleep(Duration::from_millis(5)).await;
				}
				request.abort();
				assert!(request.await.unwrap_err().is_cancelled());
				let lock = tokio::fs::OpenOptions::new().read(true).write(true).open(root.join("fence/.owner.lock")).await.unwrap();
				assert_ne!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }, 0);
				tokio::fs::write(root.join("release"), b"continue original retained owner").await.unwrap();
				let complete = root.join("state/weight-cohort-journal-v1").join(id).join("scalenet-pt-complete.json");
				loop {
					let completed = tokio::fs::try_exists(&complete).await.unwrap();
					if completed && unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 { break; }
					assert!(tokio::time::Instant::now() < until);
					tokio::time::sleep(Duration::from_millis(5)).await;
				}
				assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_UN) }, 0);
				tokio::fs::copy(complete, root.join("result.json")).await.unwrap();
				tokio::fs::write(root.join("cancel.json"), br#"{"response_task_cancelled":true,"effect_fence_remained_held":true,"original_inverse_finished":true}"#).await.unwrap();
			}
		} else {
			let seal: Value = serde_json::from_slice(&tokio::fs::read(root.join("original-seal.json")).await.unwrap()).unwrap();
			let expected = if action == "wrong-intent" { "0".repeat(64) } else { seal["intent_sha256"].as_str().unwrap().into() };
			let outcome = run(Operation::Recover { journal_id:seal["journal_id"].as_str().unwrap().into(), expected_intent_sha256:expected }, authority, admission).await;
			if action == "foreign" {
				assert_eq!(outcome.unwrap_err().to_string(), "ScaleNet research trial unavailable or not authorized");
				tokio::fs::write(root.join("foreign.json"), br#"{"uniform_owner_refusal":true}"#).await.unwrap();
			} else if action == "wrong-intent" {
				assert!(outcome.unwrap_err().to_string().contains("original trial seal differs"));
				tokio::fs::write(root.join("wrong-intent.json"), br#"{"original_intent_required":true}"#).await.unwrap();
			} else {
				tokio::fs::write(root.join("result.json"), serde_json::to_vec(&outcome.unwrap()).unwrap()).await.unwrap();
			}
		}
	});
}
