// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Raw completion and the indivisible named fence occupy separate bounded steps.
use super::*;
use std::os::unix::fs::PermissionsExt;

fn fixture() -> (tempfile::TempDir, PathBuf) {
	let owner = tempfile::tempdir().unwrap();
	let root = owner.path().canonicalize().unwrap().join("state");
	std::fs::create_dir(&root).unwrap();
	std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
	std::fs::create_dir(root.join("jobs")).unwrap();
	for index in 0..3 {
		let record = json!({"id":format!("job-{index}"),"host":"main","ssh_target":"PRIVATE",
			"unit":"PRIVATE","remote_job_dir":"/PRIVATE","executable":"/bin/true","args":[],
			"cwd":null,"env_keys":[],"created_unix_ms":1,"idempotency_key":null,"request_fingerprint":0});
		let path = root.join(format!("jobs/job-{index}.json"));
		std::fs::write(&path, serde_json::to_vec(&record).unwrap()).unwrap();
		std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
	}
	(owner, root)
}

#[test]
fn both_fast_and_slow_raw_completion_require_a_separate_complete_fence() {
	for delay in [Duration::ZERO, Duration::from_millis(950)] {
		let (_owner, root) = fixture();
		let limits = InventoryLimits::default();
		let mut progress =
			Progress::begin(&root, limits, None, 32 * 1024 * 1024, |_| Ok(())).unwrap();
		let mut projected = 0usize;
		let raw_started = Instant::now();
		let complete = progress
			.observe_step(
				&root,
				limits,
				|record| {
					projected += 1;
					std::thread::sleep(delay);
					Some(record.id)
				},
				String::capacity,
				|_| Ok(()),
			)
			.unwrap();
		assert!(!complete, "raw completion must not publish a snapshot");
		assert_eq!(projected, 3);
		if !delay.is_zero() {
			assert!(raw_started.elapsed() >= limits.time / 2);
		}
		assert_eq!(progress.read_next, progress.names.len());
		assert!(!progress.complete);
		assert!(progress.content_observation.is_none());
		assert!(progress
			.observe_step(
				&root,
				limits,
				|_| panic!("the final fence must not project or reread originals"),
				String::capacity,
				|_| Ok(())
			)
			.unwrap());
		let (rows, proof) = progress.finish().unwrap();
		assert_eq!(rows.len(), 3);
		assert_eq!(proof.records.len(), 3);
		let mut validation =
			Progress::begin(&root, limits, Some(&proof), 32 * 1024 * 1024, |_| Ok(())).unwrap();
		assert!(!validation.validate_step(&root, limits, &proof).unwrap());
		assert!(!validation.complete);
		assert!(validation.validate_step(&root, limits, &proof).unwrap());
	}
}

#[test]
fn a_member_changed_between_raw_completion_and_final_fence_is_still_refused() {
	let (_owner, root) = fixture();
	let limits = InventoryLimits::default();
	let mut progress =
		Progress::<()>::begin(&root, limits, None, 32 * 1024 * 1024, |_| Ok(())).unwrap();
	assert!(!progress
		.observe_step(&root, limits, |_| None, |_| 0, |_| Ok(()))
		.unwrap());
	std::fs::set_permissions(
		root.join("jobs/job-2.json"),
		std::fs::Permissions::from_mode(0o400),
	)
	.unwrap();
	assert!(progress
		.observe_step(&root, limits, |_| None, |_| 0, |_| Ok(()))
		.is_err());
	assert!(!progress.complete);
	assert!(progress.content_observation.is_none());
	assert!(progress.finish().is_err());
}
