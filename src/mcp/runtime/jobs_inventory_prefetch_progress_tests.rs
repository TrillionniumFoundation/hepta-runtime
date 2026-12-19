// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
use super::*;
use std::os::unix::fs::PermissionsExt;

fn strict_fixture() -> (tempfile::TempDir, PathBuf) {
	let owner = tempfile::tempdir().unwrap();
	let root = owner.path().canonicalize().unwrap().join("state");
	std::fs::create_dir(&root).unwrap();
	std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
	std::fs::create_dir(root.join("jobs")).unwrap();
	for index in 0..parallel::MIN_RECORDS {
		let id = format!("job-{index:04}");
		let host = if index == 0 { "selected" } else { "other" };
		let record = json!({"id":id,"host":host,"ssh_target":"PRIVATE",
			"unit":"PRIVATE","remote_job_dir":"/PRIVATE","executable":"/bin/true",
			"args":["PRIVATE_ORIGINAL"],"cwd":null,"env_keys":[],
			"created_unix_ms":1,"idempotency_key":null,"request_fingerprint":0});
		let path = root.join(format!("jobs/{id}.json"));
		std::fs::write(&path, serde_json::to_vec(&record).unwrap()).unwrap();
		std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
	}
	(owner, root)
}

#[test]
fn strict_initial_prefetch_requires_unselected_schema_and_complete_original_fence() {
	let (_owner, root) = strict_fixture();
	let limits = InventoryLimits::default();
	let mut scan = Progress::begin(
		&root,
		limits,
		None,
		MAX_INVENTORY_RETAINED_BYTES,
		|_| Ok(()),
	)
	.unwrap();
	assert!(
		scan.capture.is_none(),
		"this must exercise the real strict route"
	);
	let owner_thread = std::thread::current().id();
	let mut projected = 0;
	assert!(!scan
		.observe_step(
			&root,
			limits,
			|record| {
				assert_eq!(std::thread::current().id(), owner_thread);
				projected += 1;
				(record.host == "selected").then_some(record.id)
			},
			String::capacity,
			|_| Ok(())
		)
		.unwrap());
	assert_eq!(projected, parallel::MIN_RECORDS);
	assert_eq!(scan.read_next, parallel::MIN_RECORDS);
	assert_eq!(scan.records.len(), parallel::MIN_RECORDS);
	assert_eq!(scan.rows.len(), 1);
	assert!(!scan.complete && scan.content_observation.is_none());
	let unselected = root.join("jobs/job-0001.json");
	std::fs::set_permissions(&unselected, std::fs::Permissions::from_mode(0o400)).unwrap();
	assert!(scan
		.observe_step(&root, limits, |_| None, String::capacity, |_| Ok(()))
		.is_err());
	assert!(
		scan.finish().is_err(),
		"raw IO cannot replace the complete named fence"
	);
	std::fs::set_permissions(&unselected, std::fs::Permissions::from_mode(0o600)).unwrap();
	let mut malformed: Value =
		serde_json::from_slice(&std::fs::read(&unselected).unwrap()).unwrap();
	malformed["args"] = json!([42]);
	std::fs::write(&unselected, serde_json::to_vec(&malformed).unwrap()).unwrap();
	let mut scan = Progress::begin(
		&root,
		limits,
		None,
		MAX_INVENTORY_RETAINED_BYTES,
		|_| Ok(()),
	)
	.unwrap();
	let error = scan
		.observe_step(
			&root,
			limits,
			|record| (record.host == "selected").then_some(record.id),
			String::capacity,
			|_| Ok(()),
		)
		.unwrap_err();
	assert!(error
		.to_string()
		.contains("corrupt durable inventory metadata"));
	assert!(!scan.complete && scan.content_observation.is_none());
	assert!(scan.finish().is_err());
}

#[cfg(target_os = "macos")]
#[test]
fn strict_continuations_use_bounded_original_reads_and_keep_every_final_fence() {
	for change_membership in [false, true] {
		let (_owner, root) = strict_fixture();
		let limits = InventoryLimits::default();
		let mut scan = Progress::<()>::begin(
			&root,
			limits,
			None,
			MAX_INVENTORY_RETAINED_BYTES,
			|_| Ok(()),
		)
		.unwrap();
		while !scan
			.observe_step(&root, limits, |_| None, |_| 0, |_| Ok(()))
			.unwrap()
		{}
		let (_, proof) = scan.finish().unwrap();
		assert!(proof.capture.is_none());
		let mut validation = Progress::begin(
			&root,
			limits,
			Some(&proof),
			MAX_INVENTORY_RETAINED_BYTES,
			|_| Ok(()),
		)
		.unwrap();
		let bounded = InventoryLimits {
			bytes: 128 * 1024,
			..limits
		};
		let mut steps = 0;
		loop {
			steps += 1;
			assert!(steps < 64);
			if validation.validate_step(&root, bounded, &proof).unwrap() {
				break;
			}
			assert!(!validation.complete && validation.content_observation.is_none());
			assert!(
				validation.parallel.is_some(),
				"actual strict dispatch must use original-byte lanes"
			);
		}
		assert!(steps > 2 && validation.complete);
		assert!(validation.content_observation.is_some());
		let mut validation = Progress::begin(
			&root,
			limits,
			Some(&proof),
			MAX_INVENTORY_RETAINED_BYTES,
			|_| Ok(()),
		)
		.unwrap();
		while validation.read_next != proof.names.len() {
			assert!(!validation.validate_step(&root, limits, &proof).unwrap());
		}
		assert!(validation.parallel.is_some());
		assert!(!validation.complete && validation.content_observation.is_none());
		// A final strict step with an exhausted allowance is a typed refusal.
		// It does not receive the captured namespace's bounded retry privilege.
		let expired = InventoryLimits {
			time: Duration::ZERO,
			..limits
		};
		let error = validation
			.validate_step(&root, expired, &proof)
			.unwrap_err();
		assert!(error.is::<SourceTimeBudgetExceeded>());
		assert!(!validation.complete && validation.content_observation.is_none());
		let mut validation = Progress::begin(
			&root,
			limits,
			Some(&proof),
			MAX_INVENTORY_RETAINED_BYTES,
			|_| Ok(()),
		)
		.unwrap();
		while validation.read_next != proof.names.len() {
			assert!(!validation.validate_step(&root, limits, &proof).unwrap());
		}
		let original = root.join("jobs/job-0001.json");
		if change_membership {
			std::fs::remove_file(&original).unwrap();
		} else {
			std::fs::set_permissions(&original, std::fs::Permissions::from_mode(0o400)).unwrap();
		}
		let error = validation.validate_step(&root, limits, &proof).unwrap_err();
		assert!(!error.is::<SourceTimeBudgetExceeded>());
		assert!(!validation.complete && validation.content_observation.is_none());
	}
}
