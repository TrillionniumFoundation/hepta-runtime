// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Dispatch, admission and claiming share the original request deadline.
use super::*;
use std::os::unix::fs::PermissionsExt;
use std::sync::mpsc;

fn fixture() -> (tempfile::TempDir, PathBuf) {
	let owner = tempfile::tempdir().unwrap();
	let root = owner.path().canonicalize().unwrap().join("state");
	std::fs::create_dir(&root).unwrap();
	std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
	std::fs::create_dir(root.join("jobs")).unwrap();
	for index in 0..5 {
		let record = json!({"id":format!("job-{index}"),"host":"main","ssh_target":"PRIVATE",
			"unit":"PRIVATE","remote_job_dir":"/PRIVATE","executable":"/bin/true","args":[],
			"cwd":null,"env_keys":[],"created_unix_ms":1,"idempotency_key":null,"request_fingerprint":0});
		let path = root.join(format!("jobs/job-{index}.json"));
		std::fs::write(&path, serde_json::to_vec(&record).unwrap()).unwrap();
		std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
	}
	(owner, root)
}

fn request() -> ProcessListPageParams {
	ProcessListPageParams {
		limit: Some(128),
		..ProcessListPageParams::default()
	}
}

fn with_elapsed(elapsed: Duration) -> InventoryRequestStart {
	InventoryRequestStart::at(
		Instant::now() - elapsed,
		now_ms()
			.checked_sub(elapsed.as_millis())
			.unwrap()
			.try_into()
			.unwrap(),
	)
}

fn pending_request(initial: &str) -> ProcessListPageParams {
	let initial: Value = serde_json::from_str(initial).unwrap();
	assert_eq!(initial["validation_pending"], true);
	ProcessListPageParams {
		cursor: initial["next_cursor"].as_str().map(str::to_owned),
		..request()
	}
}

#[test]
fn expired_dispatch_cannot_admit_or_start_an_observation() {
	let (_owner, root) = fixture();
	let cache = Arc::new(Mutex::new(SnapshotCache::default()));
	let clock = with_elapsed(MAX_OBSERVATION_TIME + Duration::from_millis(1));
	let error = request_at_started(&root, &request(), InventoryLimits::default(), &cache, clock)
		.unwrap_err();
	assert!(error.to_string().contains("request deadline"));
	let state = cache.lock().unwrap();
	assert!(state.entries.is_empty() && state.pending.is_empty());
	assert_eq!(state.bytes, 0);
}

#[test]
fn admission_lock_wait_consumes_the_original_request_clock() {
	let (_owner, root) = fixture();
	let cache = Arc::new(Mutex::new(SnapshotCache::default()));
	let held = cache.lock().unwrap();
	let worker_cache = cache.clone();
	let (entered, observed) = mpsc::channel();
	let worker = std::thread::spawn(move || {
		let clock = with_elapsed(MAX_OBSERVATION_TIME - Duration::from_millis(150));
		entered.send(()).unwrap();
		request_at_started(
			&root,
			&request(),
			InventoryLimits::default(),
			&worker_cache,
			clock,
		)
	});
	observed.recv_timeout(Duration::from_secs(5)).unwrap();
	std::thread::sleep(Duration::from_millis(200));
	drop(held);
	let error = worker.join().unwrap().unwrap_err();
	assert!(error.to_string().contains("request deadline"));
	let state = cache.lock().unwrap();
	assert!(state.entries.is_empty() && state.pending.is_empty());
	assert_eq!(state.bytes, 0);
}

#[test]
fn background_work_inherits_dispatch_time_without_restarting_the_clock() {
	let (_owner, root) = fixture();
	let cache = Arc::new(Mutex::new(SnapshotCache::default()));
	let mut gate = tests::block_after_step(&root);
	let clock = with_elapsed(Duration::from_secs(10));
	let first = request_at_started(
		&root,
		&request(),
		InventoryLimits {
			bytes: 400,
			..InventoryLimits::default()
		},
		&cache,
		clock.clone(),
	)
	.unwrap();
	gate.wait();
	assert_eq!(
		cache.lock().unwrap().pending.front().unwrap().started.get(),
		Some(&(clock.started, clock.unix_ms))
	);
	gate.release();
	tests::wait_finished(&cache);
	let page: Value = serde_json::from_str(
		&request_at(
			&root,
			&pending_request(&first),
			InventoryLimits::default(),
			&cache,
		)
		.unwrap(),
	)
	.unwrap();
	assert_eq!(page["total"], 5);
	assert!(page["source_validation"]["elapsed_ms"].as_u64().unwrap() >= 10_000);
}

#[test]
fn on_time_result_remains_readable_after_its_work_deadline() {
	let (_owner, root) = fixture();
	let cache = Arc::new(Mutex::new(SnapshotCache::default()));
	let clock = with_elapsed(MAX_OBSERVATION_TIME - Duration::from_secs(2));
	let first = request_at_started(
		&root,
		&request(),
		InventoryLimits::default(),
		&cache,
		clock.clone(),
	)
	.unwrap();
	tests::wait_finished(&cache);
	assert!(clock.check().is_ok());
	std::thread::sleep(
		clock.deadline().saturating_duration_since(Instant::now()) + Duration::from_millis(10),
	);
	assert!(clock.check().is_err());
	let page: Value = serde_json::from_str(
		&request_at(
			&root,
			&pending_request(&first),
			InventoryLimits::default(),
			&cache,
		)
		.unwrap(),
	)
	.unwrap();
	assert_eq!(page["total"], 5);
	assert_eq!(page["inventory_complete"], true);
	assert!(page["source_validation"]["elapsed_ms"].as_u64().unwrap() < 30_000);
}

#[test]
fn expired_poll_cannot_claim_a_completed_result() {
	let (_owner, root) = fixture();
	let cache = Arc::new(Mutex::new(SnapshotCache::default()));
	let first = request_at(&root, &request(), InventoryLimits::default(), &cache).unwrap();
	tests::wait_finished(&cache);
	let poll = pending_request(&first);
	let expired = with_elapsed(MAX_OBSERVATION_TIME + Duration::from_millis(1));
	assert!(
		request_at_started(&root, &poll, InventoryLimits::default(), &cache, expired)
			.unwrap_err()
			.to_string()
			.contains("request deadline")
	);
	assert!(matches!(
		&*cache
			.lock()
			.unwrap()
			.pending
			.front()
			.unwrap()
			.state
			.lock()
			.unwrap(),
		State::Ready(_)
	));
	let page: Value = serde_json::from_str(
		&request_at(&root, &poll, InventoryLimits::default(), &cache).unwrap(),
	)
	.unwrap();
	assert_eq!(page["total"], 5);
}

#[test]
fn result_lock_wait_cannot_claim_a_completion_after_request_expiry() {
	let (_owner, root) = fixture();
	let cache = Arc::new(Mutex::new(SnapshotCache::default()));
	let first = request_at(&root, &request(), InventoryLimits::default(), &cache).unwrap();
	tests::wait_finished(&cache);
	let poll = pending_request(&first);
	let pending = cache.lock().unwrap().pending.front().unwrap().clone();
	let held = pending.state.lock().unwrap();
	assert!(matches!(*held, State::Ready(_)));
	let worker_cache = cache.clone();
	let worker_root = root.clone();
	let worker_poll = poll.clone();
	let (entered, observed) = mpsc::channel();
	let worker = std::thread::spawn(move || {
		let clock = with_elapsed(MAX_OBSERVATION_TIME - Duration::from_millis(150));
		entered.send(()).unwrap();
		request_at_started(
			&worker_root,
			&worker_poll,
			InventoryLimits::default(),
			&worker_cache,
			clock,
		)
	});
	observed.recv_timeout(Duration::from_secs(5)).unwrap();
	std::thread::sleep(Duration::from_millis(200));
	drop(held);
	assert!(worker
		.join()
		.unwrap()
		.unwrap_err()
		.to_string()
		.contains("request deadline"));
	assert!(matches!(*pending.state.lock().unwrap(), State::Ready(_)));
	let page: Value = serde_json::from_str(
		&request_at(&root, &poll, InventoryLimits::default(), &cache).unwrap(),
	)
	.unwrap();
	assert_eq!(page["total"], 5);
}

#[test]
fn unrelated_directory_entries_do_not_exhaust_the_original_record_bound() {
	let (_owner, root) = fixture();
	for index in 0..65_537 {
		std::fs::write(root.join(format!("jobs/sidecar-{index:05}.log")), []).unwrap();
	}
	let cache = Arc::new(Mutex::new(SnapshotCache::default()));
	let mut request = ProcessListPageParams {
		limit: Some(2),
		..ProcessListPageParams::default()
	};
	let mut ids = Vec::new();
	let mut pages = 0;
	loop {
		let text = page_at(&root, &request, InventoryLimits::default(), &cache).unwrap();
		let wire = rmcp::model::CallToolResult::success(vec![rmcp::model::ContentBlock::text(
			text.clone(),
		)]);
		assert!(serde_json::to_vec(&wire).unwrap().len() <= 64 * 1024);
		let value: Value = serde_json::from_str(&text).unwrap();
		assert_eq!(value["total"], 5);
		assert_eq!(value["source_records"], 5);
		assert_eq!(value["validation_pending"], false);
		let rows = value["jobs"].as_array().unwrap();
		assert!(!rows.is_empty() && rows.len() <= 2);
		ids.extend(
			rows.iter()
				.map(|row| row["id"].as_str().unwrap().to_owned()),
		);
		pages += 1;
		request.cursor = value["next_cursor"].as_str().map(str::to_owned);
		if request.cursor.is_none() {
			assert_eq!(value["inventory_complete"], true);
			break;
		}
		assert_eq!(value["inventory_complete"], false);
	}
	assert_eq!(pages, 3);
	assert_eq!(
		ids,
		(0..5)
			.map(|index| format!("job-{index}"))
			.collect::<Vec<_>>()
	);
}
