// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Ordered equivalence, refusal and physical batch custody on Darwin.
use super::*;
use std::future::poll_fn;
use std::pin::Pin;
use std::sync::Condvar;
use std::task::Poll;

fn record(id: &str, key: &str, payload: &str) -> JobRecord {
	serde_json::from_value(json!({
		"id":id,"host":"main","ssh_target":"never-connect.invalid","unit":format!("unit-{id}"),
		"remote_job_dir":format!("/never-launch/{id}"),"executable":"/usr/bin/true",
		"args":[payload],"cwd":null,"env_keys":[],"created_unix_ms":1,
		"idempotency_key":key,"request_fingerprint":1,"request_digest":"a".repeat(64),
		"launch_state":"launched"
	}))
	.unwrap()
}

fn write(root: &Path, id: &str, key: &str) {
	save_record_at(
		&root.join(format!("{id}.json")),
		&record(id, key, "fixture\n\"escaped\""),
	)
	.unwrap();
}

fn fixture_pool(width: usize) -> rayon::ThreadPool {
	rayon::ThreadPoolBuilder::new()
		.num_threads(width)
		.build()
		.unwrap()
}

fn input(root: &Path, id: &str) -> Input {
	Input::File {
		path: root.join(format!("{id}.json")),
		id: id.to_owned(),
	}
}

#[test]
fn parallel_pass_preserves_complete_original_selection_raw_digest_and_cohort_observation() {
	let root = tempfile::tempdir().unwrap();
	for index in 0..11 {
		write(
			root.path(),
			&format!("row-{index:02}"),
			&format!("key-{index:02}"),
		);
	}
	std::fs::write(root.path().join("ordinary-staging.tmp"), b"not a record").unwrap();
	let cohort = || {
		[RegistryColdTarget {
			identity: ("main".into(), "key-09".into()),
			seen: false,
			candidate: None,
		}]
	};
	for fingerprint in [true, false] {
		let mut old_targets = cohort();
		let mut new_targets = cohort();
		let old = scan_registry_records_observed_serial(
			root.path(),
			"main",
			"key-03",
			fingerprint,
			&mut old_targets,
		)
		.unwrap();
		let new = scan_with_pool(
			root.path(),
			"main",
			"key-03",
			fingerprint,
			&mut new_targets,
			&fixture_pool(4),
		)
		.unwrap();
		assert_eq!(old, new);
		assert_eq!(new.0.unwrap().id, "row-03");
		assert!(old_targets[0].seen && new_targets[0].seen);
		assert_eq!(old_targets[0].candidate, new_targets[0].candidate);
	}
}

#[test]
fn duplicate_and_unrelated_bad_schema_retain_exact_original_errors() {
	let root = tempfile::tempdir().unwrap();
	let compare = || {
		let old =
			scan_registry_records_observed_serial(root.path(), "main", "selected", true, &mut [])
				.unwrap_err();
		let new = scan_with_pool(
			root.path(),
			"main",
			"selected",
			true,
			&mut [],
			&fixture_pool(4),
		)
		.unwrap_err();
		assert_eq!(old.to_string(), new.to_string());
		new.to_string()
	};
	write(root.path(), "one", "selected");
	write(root.path(), "two", "selected");
	assert!(compare().contains("duplicate original"));
	std::fs::remove_file(root.path().join("two.json")).unwrap();
	std::fs::write(root.path().join("unrelated.json"), b"{\"args\":[17]}").unwrap();
	assert!(compare().contains("corrupt job record"));
}

#[test]
fn original_file_error_precedes_later_enumeration_error() {
	let root = tempfile::tempdir().unwrap();
	std::fs::write(root.path().join("first.json"), b"{").unwrap();
	let invalid = input(root.path(), "first");
	let enumeration = Input::Error(std::io::Error::from_raw_os_error(libc::EACCES).into());
	let error = scan_inputs(
		[invalid, enumeration].into_iter(),
		"main",
		"missing",
		true,
		&mut [],
		&fixture_pool(4),
		|_| {},
	)
	.unwrap_err();
	assert!(error.to_string().contains("corrupt job record"));
	write(root.path(), "first", "original");
	let enumeration = Input::Error(std::io::Error::from_raw_os_error(libc::EACCES).into());
	let error = scan_inputs(
		[input(root.path(), "first"), enumeration].into_iter(),
		"main",
		"missing",
		true,
		&mut [],
		&fixture_pool(4),
		|_| {},
	)
	.unwrap_err();
	assert_eq!(
		error
			.downcast_ref::<std::io::Error>()
			.unwrap()
			.raw_os_error(),
		Some(libc::EACCES)
	);
}

#[test]
fn symlink_and_oversize_remain_original_fail_closed_reads() {
	let root = tempfile::tempdir().unwrap();
	write(root.path(), "good", "selected");
	let bad = root.path().join("bad.json");
	let compare = || {
		let old =
			scan_registry_records_observed_serial(root.path(), "main", "selected", true, &mut [])
				.unwrap_err();
		let new = scan_with_pool(
			root.path(),
			"main",
			"selected",
			true,
			&mut [],
			&fixture_pool(4),
		)
		.unwrap_err();
		assert_eq!(old.to_string(), new.to_string());
		new.to_string()
	};
	std::os::unix::fs::symlink(root.path().join("good.json"), &bad).unwrap();
	assert!(compare().contains("unsafe durable job record type"));
	std::fs::remove_file(&bad).unwrap();
	File::create(bad)
		.unwrap()
		.set_len(MAX_JOB_RECORD_BYTES + 1)
		.unwrap();
	assert!(compare().contains("oversized durable job record"));
}

type Gate = Arc<(Mutex<bool>, Condvar)>;
struct Release(Gate);
impl Drop for Release {
	fn drop(&mut self) {
		*self.0 .0.lock().unwrap() = true;
		self.0 .1.notify_all();
	}
}
fn gate() -> (Gate, Release) {
	let gate = Arc::new((Mutex::new(false), Condvar::new()));
	(gate.clone(), Release(gate))
}
fn wait(gate: &Gate) {
	let state = gate.0.lock().unwrap();
	let (_state, timeout) = gate
		.1
		.wait_timeout_while(state, Duration::from_secs(10), |open| !*open)
		.unwrap();
	assert!(!timeout.timed_out(), "fixture failed to release reader");
}

#[test]
fn first_error_waits_for_entire_bounded_batch_and_never_reads_next_batch() {
	let root = tempfile::tempdir().unwrap();
	for index in 0..5 {
		write(root.path(), &format!("row-{index}"), "not-selected");
	}
	std::fs::write(root.path().join("row-0.json"), b"{").unwrap();
	let (gate, release) = gate();
	let (entered, started) = std::sync::mpsc::channel();
	let (done, completed) = std::sync::mpsc::channel();
	let path = root.path().to_owned();
	let worker = std::thread::spawn(move || {
		let pool = fixture_pool(4);
		let inputs = (0..5).map(|index| input(&path, &format!("row-{index}")));
		let result = scan_inputs(inputs, "main", "missing", true, &mut [], &pool, |path| {
			entered.send(path.file_name().unwrap().to_owned()).unwrap();
			if path.ends_with("row-3.json") {
				wait(&gate);
			}
		});
		done.send(result).unwrap();
	});
	let names: Vec<_> = (0..4)
		.map(|_| started.recv_timeout(Duration::from_secs(5)).unwrap())
		.collect();
	assert!(names.iter().any(|name| name == "row-3.json"));
	assert!(completed.try_recv().is_err());
	assert!(started.try_recv().is_err());
	drop(release);
	assert!(completed
		.recv_timeout(Duration::from_secs(5))
		.unwrap()
		.unwrap_err()
		.to_string()
		.contains("row-0.json"));
	worker.join().unwrap();
	assert!(started.try_recv().is_err());
}

#[test]
fn worker_panic_resumes_original_payload_only_after_other_reads_drain() {
	let root = tempfile::tempdir().unwrap();
	write(root.path(), "panic", "not-selected");
	write(root.path(), "held", "not-selected");
	let (gate, release) = gate();
	let (entered, started) = std::sync::mpsc::channel();
	let (done, completed) = std::sync::mpsc::channel();
	let path = root.path().to_owned();
	let worker = std::thread::spawn(move || {
		let result = catch_unwind(AssertUnwindSafe(|| {
			scan_inputs(
				[input(&path, "panic"), input(&path, "held")].into_iter(),
				"main",
				"missing",
				true,
				&mut [],
				&fixture_pool(2),
				|path| {
					if path.ends_with("panic.json") {
						std::panic::panic_any(17u8);
					}
					entered.send(()).unwrap();
					wait(&gate);
				},
			)
		}));
		done.send(result).unwrap();
	});
	started.recv_timeout(Duration::from_secs(5)).unwrap();
	assert!(completed.try_recv().is_err());
	drop(release);
	let payload = completed
		.recv_timeout(Duration::from_secs(5))
		.unwrap()
		.unwrap_err();
	assert_eq!(*payload.downcast::<u8>().unwrap(), 17);
	worker.join().unwrap();
}

async fn pending<F: Future>(mut future: Pin<&mut F>) {
	poll_fn(|cx| {
		assert!(future.as_mut().poll(cx).is_pending());
		Poll::Ready(())
	})
	.await;
}

#[tokio::test(flavor = "current_thread")]
async fn cancelled_caller_keeps_slot_until_all_real_parallel_read_tasks_finish() {
	let root = tempfile::tempdir().unwrap();
	for index in 0..4 {
		write(root.path(), &format!("row-{index}"), "not-selected");
	}
	let admission = Arc::new(registry_admission::Admission::default());
	let (gate, release) = gate();
	let (entered, mut started) = tokio::sync::mpsc::unbounded_channel();
	let path = root.path().to_owned();
	let mut first = Box::pin(run_registry_lookup_with_admission(
		admission.clone(),
		move || {
			let pool = fixture_pool(4);
			let inputs = (0..4).map(|index| input(&path, &format!("row-{index}")));
			scan_inputs(inputs, "main", "missing", true, &mut [], &pool, |_| {
				entered.send(()).unwrap();
				wait(&gate);
			})
			.map(|(found, _)| found)
		},
	));
	pending(first.as_mut()).await;
	for _ in 0..4 {
		tokio::time::timeout(Duration::from_secs(5), started.recv())
			.await
			.unwrap()
			.unwrap();
	}
	drop(first);
	let seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
	let observed = seen.clone();
	let mut later = Box::pin(run_registry_lookup_with_admission(admission, move || {
		observed.store(true, Ordering::SeqCst);
		Ok(None)
	}));
	pending(later.as_mut()).await;
	assert!(!seen.load(Ordering::SeqCst));
	drop(release);
	assert!(tokio::time::timeout(Duration::from_secs(5), later)
		.await
		.unwrap()
		.unwrap()
		.is_none());
	assert!(seen.load(Ordering::SeqCst));
}

#[path = "jobs_registry_parallel_bench.rs"]
mod benchmark;
