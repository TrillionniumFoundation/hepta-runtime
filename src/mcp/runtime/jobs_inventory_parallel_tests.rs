// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Complete-byte, aggregate-budget and refusal controls for bounded readers.
use super::*;
use std::os::unix::fs::{symlink, PermissionsExt};

fn fixture(count: usize, payload: usize) -> (tempfile::TempDir, PathBuf, SourceProof) {
	let owner = tempfile::tempdir().unwrap();
	let root = owner.path().canonicalize().unwrap().join("state");
	std::fs::create_dir(&root).unwrap();
	std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
	std::fs::create_dir(root.join("jobs")).unwrap();
	for index in 0..count {
		let id = format!("job-{index:04}");
		let record = json!({"id":id,"host":"main","ssh_target":"PRIVATE",
			"unit":"PRIVATE","remote_job_dir":"/PRIVATE","executable":"/bin/true",
			"args":["A".repeat(payload + index)],"cwd":null,"env_keys":[],
			"created_unix_ms":1,"idempotency_key":null,"request_fingerprint":0});
		let path = root.join(format!("jobs/{id}.json"));
		std::fs::write(&path, serde_json::to_vec(&record).unwrap()).unwrap();
		std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
	}
	let (_, proof) = observe(&root, InventoryLimits::default(), |record| record.id).unwrap();
	(owner, root, proof)
}

fn budget(limits: InventoryLimits) -> Budget {
	Budget {
		started: Instant::now(),
		limits,
	}
}

#[test]
fn original_decoded_private_payloads_are_fully_read_in_all_partitions() {
	assert_eq!(MIN_RECORDS, 4096);
	let (_owner, _root, proof) = fixture(17, 192 * 1024);
	let mut work = Validation::new(proof.names.len());
	let slots = AtomicUsize::new(3);
	assert!(work
		.step_with_slots(
			&proof.directories.jobs,
			&proof.names,
			&proof.records,
			&budget(InventoryLimits::default()),
			&slots
		)
		.unwrap());
	assert_eq!(slots.load(Ordering::Acquire), 3);
	assert!((0..PARTITIONS).all(|lane| work.next[lane] == work.count * (lane + 1) / PARTITIONS));
}

#[test]
fn shared_original_byte_budget_applies_to_all_lanes_together() {
	let (_owner, root, proof) = fixture(29, 4096);
	let lengths: Vec<_> = proof
		.names
		.decoded()
		.unwrap()
		.iter()
		.map(|name| {
			std::fs::metadata(root.join("jobs").join(name))
				.unwrap()
				.len()
		})
		.collect();
	let maximum = lengths.iter().copied().max().unwrap();
	let limits = InventoryLimits {
		bytes: maximum * 2,
		..InventoryLimits::default()
	};
	let slots = AtomicUsize::new(3);
	let mut work = Validation::new(proof.names.len());
	let mut steps = 0;
	loop {
		let before = work.next;
		let complete = work
			.step_with_slots(
				&proof.directories.jobs,
				&proof.names,
				&proof.records,
				&budget(limits),
				&slots,
			)
			.unwrap();
		let bytes: u64 = (0..PARTITIONS)
			.map(|lane| lengths[before[lane]..work.next[lane]].iter().sum::<u64>())
			.sum();
		assert!(bytes > 0 && bytes <= limits.bytes);
		assert_eq!(slots.load(Ordering::Acquire), 3);
		steps += 1;
		if complete {
			break;
		}
		assert!(steps < 30);
	}
	assert!(
		steps >= 15,
		"a per-lane byte budget would incorrectly finish in fewer steps"
	);
}

#[test]
fn zero_time_refuses_without_advancing_or_borrowing_helpers() {
	let (_owner, _root, proof) = fixture(8, 128);
	let mut work = Validation::new(proof.names.len());
	let before = work.next;
	let slots = AtomicUsize::new(3);
	let limits = InventoryLimits {
		time: Duration::ZERO,
		..InventoryLimits::default()
	};
	assert!(work
		.step_with_slots(
			&proof.directories.jobs,
			&proof.names,
			&proof.records,
			&budget(limits),
			&slots
		)
		.is_err());
	assert_eq!(work.next, before);
	assert_eq!(slots.load(Ordering::Acquire), 3);
}

#[test]
fn unavailable_helpers_never_wait_or_reset_a_work_budget() {
	let (_owner, _root, proof) = fixture(11, 128);
	let slots = AtomicUsize::new(0);
	let mut work = Validation::new(proof.names.len());
	assert!(work
		.step_with_slots(
			&proof.directories.jobs,
			&proof.names,
			&proof.records,
			&budget(InventoryLimits::default()),
			&slots
		)
		.unwrap());
	assert_eq!(slots.load(Ordering::Acquire), 0);
}

#[test]
fn exact_original_hash_refuses_private_change_even_with_updated_stamp() {
	let (_owner, root, mut proof) = fixture(16, 128 * 1024);
	for lane in 0..PARTITIONS {
		let index = proof.names.len() * lane / PARTITIONS;
		let path = root
			.join("jobs")
			.join(proof.names.reader().get(index).unwrap());
		let original = std::fs::read(&path).unwrap();
		let mut changed = original.clone();
		let at = changed.iter().rposition(|byte| *byte == b'A').unwrap();
		changed[at] = b'B';
		std::fs::write(&path, changed).unwrap();
		proof.records[index].stamp = stamp_digest(stamp(&std::fs::metadata(&path).unwrap()));
		let slots = AtomicUsize::new(3);
		let mut work = Validation::new(proof.names.len());
		let error = work
			.step_with_slots(
				&proof.directories.jobs,
				&proof.names,
				&proof.records,
				&budget(InventoryLimits::default()),
				&slots,
			)
			.unwrap_err();
		assert!(error.to_string().contains("original content changed"));
		assert_eq!(slots.load(Ordering::Acquire), 3);
		std::fs::write(&path, original).unwrap();
		proof.records[index].stamp = stamp_digest(stamp(&std::fs::metadata(&path).unwrap()));
	}
}

#[test]
fn fifo_symlink_hardlink_and_replacement_all_refuse_with_helpers_released() {
	for kind in 0..4 {
		let (_owner, root, proof) = fixture(16, 128);
		let path = root.join("jobs").join(proof.names.reader().get(5).unwrap());
		let held = root.join("old-original");
		std::fs::rename(&path, &held).unwrap();
		match kind {
			0 => {
				let name = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
				assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
			}
			1 => symlink(&held, &path).unwrap(),
			2 => std::fs::hard_link(&held, &path).unwrap(),
			3 => {
				std::fs::copy(&held, &path).unwrap();
			}
			_ => unreachable!(),
		}
		let slots = AtomicUsize::new(3);
		let mut work = Validation::new(proof.names.len());
		let began = Instant::now();
		assert!(work
			.step_with_slots(
				&proof.directories.jobs,
				&proof.names,
				&proof.records,
				&budget(InventoryLimits::default()),
				&slots
			)
			.is_err());
		assert!(began.elapsed() < Duration::from_secs(5));
		assert_eq!(slots.load(Ordering::Acquire), 3);
	}
}

#[test]
fn partial_or_rebound_proof_cardinality_cannot_skip_a_member() {
	let (_owner, _root, proof) = fixture(9, 128);
	let slots = AtomicUsize::new(3);
	let mut work = Validation::new(proof.names.len());
	assert!(work
		.step_with_slots(
			&proof.directories.jobs,
			&proof.names,
			&proof.records[..8],
			&budget(InventoryLimits::default()),
			&slots
		)
		.is_err());
	work.next[1] = 0;
	assert!(work
		.step_with_slots(
			&proof.directories.jobs,
			&proof.names,
			&proof.records,
			&budget(InventoryLimits::default()),
			&slots
		)
		.is_err());
	assert_eq!(slots.load(Ordering::Acquire), 3);
}

#[test]
fn raw_completion_still_requires_the_original_named_fence() {
	let (_owner, root, proof) = fixture(17, 128);
	let limits = InventoryLimits::default();
	let mut validation =
		Progress::<()>::begin(&root, limits, Some(&proof), 32 * 1024 * 1024, |_| Ok(())).unwrap();
	assert!(!validation
		.validate_parallel_step(&root, limits, &proof)
		.unwrap());
	assert!(validation
		.validate_parallel_step(&root, limits, &proof)
		.unwrap());
	let mut validation =
		Progress::<()>::begin(&root, limits, Some(&proof), 32 * 1024 * 1024, |_| Ok(())).unwrap();
	assert!(!validation
		.validate_parallel_step(&root, limits, &proof)
		.unwrap());
	std::fs::set_permissions(
		root.join("jobs")
			.join(proof.names.reader().get(14).unwrap()),
		std::fs::Permissions::from_mode(0o400),
	)
	.unwrap();
	assert!(validation
		.validate_parallel_step(&root, limits, &proof)
		.is_err());
}

#[test]
fn helper_limit_is_process_wide_and_releases_even_on_unwind() {
	let slots = AtomicUsize::new(3);
	let first = Permit {
		slots: &slots,
		helpers: Helpers::acquire(&slots),
	};
	let second = Permit {
		slots: &slots,
		helpers: Helpers::acquire(&slots),
	};
	assert_eq!(first.helpers.0, 3);
	assert_eq!(second.helpers.0, 0);
	drop(second);
	assert_eq!(slots.load(Ordering::Acquire), 0);
	drop(first);
	assert_eq!(slots.load(Ordering::Acquire), 3);
	let result = std::panic::catch_unwind(|| {
		let _permit = Permit {
			slots: &slots,
			helpers: Helpers::acquire(&slots),
		};
		panic!("owned control unwind");
	});
	assert!(result.is_err());
	assert_eq!(slots.load(Ordering::Acquire), 3);
}
