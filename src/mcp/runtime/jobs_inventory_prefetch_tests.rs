// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Real original reads, ordered projection, shared bounds and complete teardown.
use super::*;
use std::os::unix::fs::PermissionsExt;

enum ReadAction {
	Bytes(usize),
	Interrupted,
	End,
}

struct ScriptedRead<'a> {
	data: &'a [u8],
	actions: std::collections::VecDeque<ReadAction>,
	requests: Vec<usize>,
}

impl Read for ScriptedRead<'_> {
	fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
		self.requests.push(output.len());
		match self
			.actions
			.pop_front()
			.expect("unexpected additional read")
		{
			ReadAction::Bytes(count) => {
				assert!(count <= output.len() && count <= self.data.len());
				output[..count].copy_from_slice(&self.data[..count]);
				self.data = &self.data[count..];
				Ok(count)
			}
			ReadAction::Interrupted => Err(std::io::ErrorKind::Interrupted.into()),
			ReadAction::End => Ok(0),
		}
	}
}

#[test]
fn regular_extent_keeps_short_reads_interruptions_and_the_growth_byte() {
	let mut reader = ScriptedRead {
		data: b"complete",
		actions: [
			ReadAction::Interrupted,
			ReadAction::Bytes(2),
			ReadAction::Bytes(1),
			ReadAction::Bytes(5),
		]
		.into(),
		requests: Vec::new(),
	};
	let mut raw = [0u8; 9];
	assert_eq!(
		read_regular_extent(&mut reader, 8, &mut raw, || true).unwrap(),
		Some(8)
	);
	assert_eq!(&raw[..8], b"complete");
	assert_eq!(reader.requests, [9, 9, 7, 6]);
	assert!(reader.actions.is_empty());
	assert!(reader.data.is_empty());
}

#[test]
fn regular_extent_refuses_early_end_and_extra_bytes_in_first_or_last_read() {
	for actions in [
		vec![ReadAction::Bytes(2), ReadAction::End],
		vec![ReadAction::Bytes(5)],
		vec![ReadAction::Bytes(2), ReadAction::Bytes(3)],
	] {
		let mut reader = ScriptedRead {
			data: b"abcde",
			actions: actions.into(),
			requests: Vec::new(),
		};
		let mut raw = [0u8; 5];
		let error = read_regular_extent(&mut reader, 4, &mut raw, || true).unwrap_err();
		assert!(error
			.to_string()
			.contains("metadata changed during observation"));
		assert_eq!(reader.requests[0], 5);
		if reader.requests.len() == 2 {
			assert_eq!(reader.requests[1], 3);
		}
	}
}

#[test]
fn complete_extent_still_refuses_post_read_descriptor_size_and_mode_changes() {
	for change_size in [true, false] {
		let (_owner, root, proof) = fixture(1, 128);
		let path = root.join("jobs/job-0000.json");
		let mut file = File::open(&path).unwrap();
		let before = stamp(&file.metadata().unwrap());
		let length = before.5 as usize;
		let mut raw = vec![0u8; length + 1];
		let read = read_regular_extent(&mut file, length, &mut raw, || true)
			.unwrap()
			.unwrap();
		raw.truncate(read);
		let observed = checked_extent(&file, before, &raw).unwrap();
		assert_eq!(observed.stamp, proof.records[0].stamp);
		assert_eq!(observed.sha256, proof.records[0].sha256);
		if change_size {
			OpenOptions::new()
				.write(true)
				.open(&path)
				.unwrap()
				.set_len(before.5 + 1)
				.unwrap();
		} else {
			file.set_permissions(std::fs::Permissions::from_mode(0o400))
				.unwrap();
		}
		let error = checked_extent(&file, before, &raw).err().unwrap();
		assert!(error
			.to_string()
			.contains("metadata changed during observation"));
	}
}

fn fixture(count: usize, payload: usize) -> (tempfile::TempDir, PathBuf, SourceProof) {
	let owner = tempfile::tempdir().unwrap();
	let root = owner.path().canonicalize().unwrap().join("state");
	std::fs::create_dir(&root).unwrap();
	std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
	std::fs::create_dir(root.join("jobs")).unwrap();
	for index in 0..count {
		let id = format!("job-{index:04}");
		let host = if index.is_multiple_of(2) {
			"selected"
		} else {
			"other"
		};
		let record = json!({"id":id,"host":host,"ssh_target":"PRIVATE",
			"unit":"PRIVATE","remote_job_dir":"/PRIVATE","executable":"/bin/true",
			"args":["A".repeat(payload+index)],"cwd":null,"env_keys":[],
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

fn read_step(
	proof: &SourceProof,
	first: usize,
	budget: &Budget,
	slots: &AtomicUsize,
	consume: impl FnMut(usize, &[u8], RecordProof) -> Result<()>,
) -> Result<Option<Outcome>> {
	let permit = parallel::Permit::acquire(slots);
	read_with_permit(
		&proof.directories.jobs,
		&proof.names,
		first,
		budget,
		&permit,
		consume,
	)
}

#[test]
fn complete_originals_keep_parent_thread_projection_and_both_digest_positions() {
	let (_owner, _root, proof) = fixture(37, 8192);
	let owner_thread = std::thread::current().id();
	let slots = AtomicUsize::new(3);
	let mut visited = Vec::new();
	let mut selected = Vec::new();
	let outcome = read_step(
		&proof,
		0,
		&budget(InventoryLimits::default()),
		&slots,
		|index, raw, observed| {
			assert_eq!(std::thread::current().id(), owner_thread);
			assert_eq!(index, visited.len());
			assert_eq!(observed.stamp, proof.records[index].stamp);
			assert_eq!(observed.sha256, proof.records[index].sha256);
			let record: JobRecordData<ValidatedJobString> = serde_json::from_slice(raw)?;
			assert_eq!(record.id, format!("job-{index:04}"));
			assert!(valid_name(&record.host));
			visited.push(index);
			if record.host == "selected" {
				selected.push(record.id);
			}
			Ok(())
		},
	)
	.unwrap()
	.unwrap();
	assert_eq!(outcome.next, 37);
	assert_eq!(visited, (0..37).collect::<Vec<_>>());
	assert_eq!(selected.len(), 19);
	assert!(outcome.peak_records <= 4);
	assert!(outcome.peak_bytes <= InventoryLimits::default().record_bytes as usize + 1);
	assert_eq!(slots.load(Ordering::Acquire), 3);
}

#[test]
fn original_step_byte_limit_stops_at_a_prefix_and_every_suffix_is_reobserved() {
	let (_owner, root, proof) = fixture(23, 1024);
	let mut reader = proof.names.reader();
	let lengths = (0..proof.names.len())
		.map(|index| {
			std::fs::metadata(root.join("jobs").join(reader.get(index).unwrap()))
				.unwrap()
				.len()
		})
		.collect::<Vec<_>>();
	let limits = InventoryLimits {
		bytes: lengths.iter().max().unwrap() * 2,
		..InventoryLimits::default()
	};
	let slots = AtomicUsize::new(3);
	let mut next = 0;
	let mut visits = Vec::new();
	let mut steps = 0;
	while next < proof.names.len() {
		let outcome = read_step(&proof, next, &budget(limits), &slots, |index, _, _| {
			assert_eq!(index, visits.len());
			visits.push(index);
			Ok(())
		})
		.unwrap()
		.unwrap();
		assert!(outcome.next > next && outcome.next - next <= 2);
		assert_eq!(
			outcome.consumed,
			lengths[next..outcome.next].iter().sum::<u64>()
		);
		assert!(outcome.consumed <= limits.bytes);
		next = outcome.next;
		steps += 1;
		assert_eq!(slots.load(Ordering::Acquire), 3);
	}
	assert!(steps >= 12);
	assert_eq!(visits, (0..23).collect::<Vec<_>>());
}

#[test]
fn all_concurrent_original_buffers_share_the_former_single_record_capacity() {
	let (_owner, root, proof) = fixture(17, 64 * 1024);
	let maximum = (0..proof.names.len())
		.map(|index| {
			std::fs::metadata(
				root.join("jobs")
					.join(proof.names.reader().get(index).unwrap()),
			)
			.unwrap()
			.len()
		})
		.max()
		.unwrap();
	let limits = InventoryLimits {
		record_bytes: maximum,
		..InventoryLimits::default()
	};
	let slots = AtomicUsize::new(3);
	let outcome = read_step(&proof, 0, &budget(limits), &slots, |_, _, _| Ok(()))
		.unwrap()
		.unwrap();
	assert_eq!(outcome.next, proof.names.len());
	assert!(outcome.owner_reads > 0);
	assert_eq!(outcome.peak_records, 1);
	assert!(outcome.peak_bytes <= maximum as usize + 1);
	assert_eq!(slots.load(Ordering::Acquire), 3);
}

#[test]
fn unavailable_helpers_and_zero_time_never_start_new_original_reads() {
	let (_owner, _root, proof) = fixture(5, 128);
	let slots = AtomicUsize::new(0);
	assert!(read_step(
		&proof,
		0,
		&budget(InventoryLimits::default()),
		&slots,
		|_, _, _| panic!("busy helpers must leave the existing serial path in control")
	)
	.unwrap()
	.is_none());
	assert_eq!(slots.load(Ordering::Acquire), 0);
	let slots = AtomicUsize::new(3);
	let limits = InventoryLimits {
		time: Duration::ZERO,
		..InventoryLimits::default()
	};
	assert!(read_step(&proof, 0, &budget(limits), &slots, |_, _, _| {
		panic!("expired admission must not project a record")
	})
	.is_err());
	assert_eq!(slots.load(Ordering::Acquire), 3);
}

#[test]
fn parent_refusal_and_original_inode_refusal_release_every_helper_and_buffer() {
	let (_owner, root, proof) = fixture(19, 8192);
	let slots = AtomicUsize::new(3);
	let error = read_step(
		&proof,
		0,
		&budget(InventoryLimits::default()),
		&slots,
		|_, _, _| bail!("original owner projection refused"),
	)
	.err()
	.unwrap();
	assert_eq!(error.to_string(), "original owner projection refused");
	assert_eq!(slots.load(Ordering::Acquire), 3);
	std::fs::set_permissions(
		root.join("jobs/job-0001.json"),
		std::fs::Permissions::from_mode(0o400),
	)
	.unwrap();
	let error = read_step(
		&proof,
		0,
		&budget(InventoryLimits::default()),
		&slots,
		|_, _, _| Ok(()),
	)
	.err()
	.unwrap();
	assert!(error
		.to_string()
		.contains("metadata inode or byte bound refused"));
	assert_eq!(slots.load(Ordering::Acquire), 3);
}

#[test]
fn timed_out_unconsumed_suffix_cannot_skip_indices_in_the_next_original_step() {
	let (_owner, _root, proof) = fixture(11, 1024);
	let slots = AtomicUsize::new(3);
	let limits = InventoryLimits {
		time: Duration::from_secs(1),
		..InventoryLimits::default()
	};
	let mut visits = Vec::new();
	let first = read_step(&proof, 0, &budget(limits), &slots, |index, _, _| {
		visits.push(index);
		std::thread::sleep(Duration::from_secs(1));
		Ok(())
	})
	.unwrap()
	.unwrap();
	assert_eq!(first.next, 1);
	assert_eq!(slots.load(Ordering::Acquire), 3);
	let second = read_step(
		&proof,
		first.next,
		&budget(InventoryLimits::default()),
		&slots,
		|index, _, observed| {
			assert_eq!(index, visits.len());
			assert_eq!(observed.sha256, proof.records[index].sha256);
			visits.push(index);
			Ok(())
		},
	)
	.unwrap()
	.unwrap();
	assert_eq!(second.next, proof.names.len());
	assert_eq!(visits, (0..11).collect::<Vec<_>>());
	assert_eq!(slots.load(Ordering::Acquire), 3);
}

#[test]
fn nonwaiting_owner_keeps_the_claim_and_byte_ledger_while_prior_original_is_live() {
	let shared = Arc::new(Shared {
		state: Mutex::new(Admission {
			next: 0,
			stop: 3,
			aborted: false,
			failure: None,
			raw_bytes: 0,
			records: 0,
			consumed: 0,
			peak_bytes: 0,
			peak_records: 0,
		}),
		aborted: AtomicBool::new(false),
		before_wait: None,
		changed: Condvar::new(),
		raw_limit: 33,
		record_limit: 1,
	});
	let budget = budget(InventoryLimits {
		time: Duration::from_secs(1),
		..InventoryLimits::default()
	});
	let first = shared.admit(0, 32, &budget, true).unwrap().unwrap();
	let started = Instant::now();
	assert!(shared.admit(1, 1, &budget, false).unwrap().is_none());
	assert!(started.elapsed() < Duration::from_millis(500));
	{
		let state = shared.state.lock().unwrap();
		assert_eq!(
			(state.next, state.consumed, state.records, state.raw_bytes),
			(1, 32, 1, 33)
		);
	}
	drop(first);
	let next = shared.admit(1, 1, &budget, false).unwrap().unwrap();
	{
		let state = shared.state.lock().unwrap();
		assert_eq!(
			(state.next, state.consumed, state.records, state.raw_bytes),
			(2, 33, 1, 2)
		);
	}
	drop(next);
	let state = shared.state.lock().unwrap();
	assert_eq!((state.records, state.raw_bytes), (0, 0));
}

#[test]
fn abort_and_first_failure_wake_an_admission_blocked_by_a_live_original() {
	for failed in [false, true] {
		let barrier = Arc::new(std::sync::Barrier::new(2));
		let shared = Arc::new(Shared {
			state: Mutex::new(Admission {
				next: 0,
				stop: 3,
				aborted: false,
				failure: None,
				raw_bytes: 0,
				records: 0,
				consumed: 0,
				peak_bytes: 0,
				peak_records: 0,
			}),
			aborted: AtomicBool::new(false),
			before_wait: Some((barrier.clone(), AtomicBool::new(false))),
			changed: Condvar::new(),
			raw_limit: 33,
			record_limit: 1,
		});
		let budget = budget(InventoryLimits::default());
		let first = shared.admit(0, 32, &budget, true).unwrap().unwrap();
		let (sender, receiver) = mpsc::sync_channel(1);
		std::thread::scope(|scope| {
			let waiter_shared = shared.clone();
			scope.spawn(move || {
				let result = waiter_shared.admit(1, 1, &budget, true);
				sender.send(result.map(|lease| lease.is_none())).unwrap();
			});
			// The waiter owns the ledger mutex at this barrier, immediately
			// before Condvar::wait_timeout releases it. Cancellation therefore
			// races the actual sleep transition, with the first raw lease live.
			barrier.wait();
			if failed {
				shared.fail(anyhow::anyhow!("first original read failure"));
				shared.fail(anyhow::anyhow!("later original read failure"));
			} else {
				shared.abort();
			}
			assert!(receiver
				.recv_timeout(Duration::from_secs(1))
				.unwrap()
				.unwrap());
		});
		assert!(shared.aborted());
		drop(first);
		let state = shared.state.lock().unwrap();
		assert_eq!((state.records, state.raw_bytes), (0, 0));
		assert_eq!(state.next, 1);
		if failed {
			assert_eq!(
				state.failure.as_ref().unwrap().to_string(),
				"first original read failure"
			);
		} else {
			assert!(state.failure.is_none());
		}
	}
}
