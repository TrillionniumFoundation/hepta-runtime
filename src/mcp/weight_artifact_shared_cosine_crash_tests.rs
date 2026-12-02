// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Actual SIGKILL after full-file publication, real effect fence and source-free inverse.
//! The private journal fixture does not authenticate compiler execution or a network caller.
use super::*;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::process::{Child, Command, Stdio};

fn directory(path: &Path) {
	std::fs::create_dir(path).unwrap();
	std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
}
fn entry(root: &Path, action: &str, original: &Path) -> Child {
	let name = format!(
		"{}::shared_cosine_checkpoint_crash_fixture_entry",
		module_path!().split_once("::").unwrap().1
	);
	Command::new(std::env::current_exe().unwrap())
		.args([
			"--exact",
			&name,
			"--include-ignored",
			"--nocapture",
			"--test-threads=1",
		])
		.env("HEPTA_SHARED_PT_FIXTURE_ROOT", root)
		.env("HEPTA_SHARED_PT_FIXTURE_ACTION", action)
		.env("HEPTA_SHARED_PT_137_FIXTURE", original)
		.env(
			"HEPTA_TEST_SHARED_PT_PHASE",
			if action == "publish" {
				"candidate-published"
			} else {
				""
			},
		)
		.env("HEPTA_TEST_SHARED_PT_MARKER", root.join("published.marker"))
		.env(
			"HEPTA_TEST_SHARED_PT_ACK_ERROR",
			if action == "recover" { "1" } else { "0" },
		)
		.env("HEPTA_EFFECT_OWNER_FENCE_DIR", root.join("fence"))
		.env("HEPTA_EFFECT_OWNER_SELF", "v4")
		.env("HEPTA_EFFECT_OWNER_FENCE_REQUIRED", "1")
		.stdout(Stdio::piped())
		.stderr(Stdio::piped())
		.spawn()
		.unwrap()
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
			panic!("bounded checkpoint fixture child did not finish");
		}
		std::thread::sleep(Duration::from_millis(10));
	}
}

#[test]
#[ignore = "Focused owned-checkpoint gate supplies a pinned public parent; actual filesystem fault control only"]
fn shared_cosine_actual_checkpoint_cold_inverse_after_process_death() {
	let parent = std::fs::read(std::env::var("HEPTA_SHARED_PT_137_FIXTURE").unwrap()).unwrap();
	let temp = tempfile::tempdir().unwrap();
	let root = temp.path();
	for name in ["state", "workspace", "fence"] {
		directory(&root.join(name));
	}
	let original = root.join("workspace/original.pt");
	std::fs::write(&original, &parent).unwrap();
	let fence = root.join("fence");
	std::fs::write(fence.join(".owner.lock"), b"").unwrap();
	std::fs::set_permissions(
		fence.join(".owner.lock"),
		std::fs::Permissions::from_mode(0o600),
	)
	.unwrap();
	std::fs::write(
		fence.join(".owner.json"),
		serde_json::to_vec(&json!({
			"schema":"hepta-effect-owner-fence-v1","owner":"v4","epoch":7,"phase":"admitting",
			"state_root":root.join("state"),"predecessor_state_root":null
		}))
		.unwrap(),
	)
	.unwrap();
	std::fs::set_permissions(
		fence.join(".owner.json"),
		std::fs::Permissions::from_mode(0o600),
	)
	.unwrap();
	let mut child = entry(root, "publish", &original);
	let until = std::time::Instant::now() + Duration::from_secs(25);
	while !root.join("published.marker").exists() {
		if let Some(status) = child.try_wait().unwrap() {
			let output = child.wait_with_output().unwrap();
			panic!(
				"fixture ended before publication {status}: {}\n{}",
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
		.open(fence.join(".owner.lock"))
		.unwrap();
	assert_ne!(
		unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
		0
	);
	child.kill().unwrap();
	let exit = child.wait().unwrap();
	assert!(!exit.success());
	assert_eq!(
		unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
		0
	);
	assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_UN) }, 0);
	let journals = root.join("state/weight-cohort-journal-v1");
	let entries: Vec<_> = std::fs::read_dir(&journals)
		.unwrap()
		.map(|x| x.unwrap().path())
		.collect();
	assert_eq!(entries.len(), 1);
	let seal: Value =
		serde_json::from_slice(&std::fs::read(entries[0].join("shared-pt-seal.json")).unwrap())
			.unwrap();
	std::fs::write(
		root.join("original-seal.json"),
		serde_json::to_vec(&seal).unwrap(),
	)
	.unwrap();
	let artifacts = root.join("state/weight-artifacts-v1");
	assert_eq!(std::fs::read_dir(&artifacts).unwrap().count(), 2);
	for index in 0..126 {
		directory(&artifacts.join(format!("other-quota-slot-{index}")));
	}
	assert_eq!(std::fs::read_dir(&artifacts).unwrap().count(), 128);
	std::fs::remove_file(&original).unwrap();
	assert!(!original.exists());
	successful(entry(root, "foreign", &original));
	let denied: Value =
		serde_json::from_slice(&std::fs::read(root.join("foreign.json")).unwrap()).unwrap();
	assert_eq!(denied, json!({"uniform_owner_refusal":true}));
	successful(entry(root, "recover", &original));
	let result: Value =
		serde_json::from_slice(&std::fs::read(root.join("result.json")).unwrap()).unwrap();
	assert_eq!(result["status"], "RESTORED");
	assert_eq!(result["restoration_verified"], true);
	assert_eq!(result["promotion"], false);
	assert_eq!(result["quality_gate_verified"], false);
	let restored = Path::new(result["restoration"]["artifact_path"].as_str().unwrap());
	assert_eq!(std::fs::read(restored).unwrap(), parent);
	assert_eq!(result["errors"].as_array().unwrap().len(), 1);
	let first_result = std::fs::read(root.join("result.json")).unwrap();
	successful(entry(root, "recover-again", &original));
	assert_eq!(
		std::fs::read(root.join("result.json")).unwrap(),
		first_result
	);
	assert_eq!(std::fs::read_dir(&artifacts).unwrap().count(), 128);
	assert!(!root.join("state/shared-cosine-compiler-v1").exists());
	assert!(!original.exists());
	println!("ACTUAL_PT_BYTE_PROOF cold_original_seed=137 actual_sigkill=true original_effect_fence_held=true original_source_deleted=true source_free_inverse=true artifact_count_128=true repeat_after_ack_error_identical=true foreign_owner_refused=true compiler_executions=0 forwards=0 gradients=0 network_caller_authentication_tested=false fixture_not_compiler_execution_evidence=true");
}

#[test]
#[ignore = "Private child entry for the bounded real-process checkpoint fault control"]
fn shared_cosine_checkpoint_crash_fixture_entry() {
	let root = PathBuf::from(std::env::var("HEPTA_SHARED_PT_FIXTURE_ROOT").unwrap());
	let action = std::env::var("HEPTA_SHARED_PT_FIXTURE_ACTION").unwrap();
	let config = serde_json::from_value(json!({
		"state_dir":root.join("state"),"controller_workspace_roots":[root.join("workspace")],
		"hosts":{"denied":{"ssh_target":"never-connect-checkpoint-fixture",
			"remote_state_dir":root.join("not-remote"),"allow_execute":false,
			"allow_pty":false,"allow_write":false,"allow_job_network":false}}
	}))
	.unwrap();
	runtime::init_runtime(config).unwrap();
	let owner = if action == "foreign" {
		"foreign-private-fixture-owner"
	} else {
		"original-private-fixture-owner"
	};
	let authority = Authority::fixture_identity(owner).unwrap();
	tokio::runtime::Runtime::new()
		.unwrap()
		.block_on(async move {
			let admission = runtime::effect_owner_fence::admit_new_effect()
				.await
				.unwrap();
			if action == "publish" {
				let parent = tokio::fs::read(std::env::var("HEPTA_SHARED_PT_137_FIXTURE").unwrap())
					.await
					.unwrap();
				let (plan, candidate) =
					model::tests::journal_fixture(&parent, authority.binding().clone());
				plan.validate(&authority).unwrap();
				let guards = owner_guards_from_admission(admission).await.unwrap();
				retained_transaction(guards, async move {
					let state = root.join("state");
					let store = store_root(&state).await?;
					let _lock = lock_store(&store).await?;
					artifact::reserve_pair(&store).await?;
					let journal = journal_directory(&state, &plan.id()?).await?;
					artifact::write(
						&journal,
						"shared-pt-plan.json",
						&serde_json::to_value(&plan)?,
					)
					.await?;
					artifact::write(&journal, "shared-pt-seal.json", &seal(&plan)?).await?;
					artifact::reserve_inverse(&store, &journal, &plan, &candidate).await?;
					artifact::publish(&store, &journal, &plan, false, &candidate).await?;
					finish(&store, &journal, &plan, Vec::new(), false).await
				})
				.await
				.unwrap();
			} else {
				let seal: Value = serde_json::from_slice(
					&tokio::fs::read(root.join("original-seal.json"))
						.await
						.unwrap(),
				)
				.unwrap();
				let outcome = run(
					Operation::Recover {
						journal_id: seal["journal_id"].as_str().unwrap().into(),
						expected_plan_sha256: seal["plan_sha256"].as_str().unwrap().into(),
					},
					authority,
					admission,
				)
				.await;
				if action == "foreign" {
					let error = outcome.unwrap_err().to_string();
					assert_eq!(error, "checkpoint trial unavailable or not authorized");
					tokio::fs::write(
						root.join("foreign.json"),
						br#"{"uniform_owner_refusal":true}"#,
					)
					.await
					.unwrap();
				} else {
					let result = outcome.unwrap();
					tokio::fs::write(
						root.join("result.json"),
						serde_json::to_vec(&result).unwrap(),
					)
					.await
					.unwrap();
				}
			}
		});
}
