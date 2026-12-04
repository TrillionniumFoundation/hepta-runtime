// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Only consumed complete source checks renew a captured observation lease.
use super::*;

struct Fixture {
	_parent: tempfile::TempDir,
	root: PathBuf,
	cache: Arc<Mutex<SnapshotCache>>,
	request: ProcessListPageParams,
	first: Value,
}

impl Fixture {
	fn new() -> Self {
		Self::with_record_mutator(|_| {})
	}

	fn with_record_mutator(mut mutate: impl FnMut(&mut JobRecord)) -> Self {
		let parent = tempfile::tempdir().unwrap();
		let root = parent.path().canonicalize().unwrap().join("state");
		install(&root);
		for id in ["a", "b", "c", "d", "e"] {
			let mut value = record(id, "fixture", "PRIVATE_ORIGINAL");
			mutate(&mut value);
			save_record(&value).unwrap();
		}
		save_record(&record("unselected", "other", "PRIVATE_UNSELECTED")).unwrap();
		let cache = Arc::new(Mutex::new(SnapshotCache::default()));
		let mut request = ProcessListPageParams {
			host: Some("fixture".into()),
			cursor: None,
			limit: Some(1),
		};
		let first: Value = serde_json::from_str(
			&page_at(&root, &request, InventoryLimits::default(), &cache).unwrap(),
		)
		.unwrap();
		request.cursor = first["next_cursor"].as_str().map(str::to_owned);
		Self {
			_parent: parent,
			root,
			cache,
			request,
			first,
		}
	}

	fn snapshot(&self) -> Arc<Snapshot> {
		self.cache.lock().unwrap().entries[0].clone()
	}

	fn queue(&self, limits: InventoryLimits) -> ProcessListPageParams {
		let value: Value = serde_json::from_str(
			&request_at(&self.root, &self.request, limits, &self.cache).unwrap(),
		)
		.unwrap();
		assert_eq!(value["validation_pending"], true);
		ProcessListPageParams {
			cursor: value["next_cursor"].as_str().map(str::to_owned),
			..self.request.clone()
		}
	}

	fn claim(&self, request: &ProcessListPageParams) -> Result<String> {
		request_at(&self.root, request, InventoryLimits::default(), &self.cache)
	}
}

#[test]
fn a_wire_budget_refusal_cannot_renew_a_completely_validated_observation() {
	if child("lease::a_wire_budget_refusal_cannot_renew_a_completely_validated_observation") {
		return;
	}
	let fixture = Fixture::with_record_mutator(|record| {
		if record.id == "b" {
			record.launch_state = "x".repeat(64 * 1024);
		}
	});
	let snapshot = fixture.snapshot();
	let anchor = snapshot.lease.lock().unwrap().validated;
	let request = fixture.queue(InventoryLimits::default());
	pending::tests::wait_finished(&fixture.cache);
	let error = fixture.claim(&request).unwrap_err();
	assert!(error
		.to_string()
		.contains("one durable job identity exceeds the inventory page budget"));
	assert_eq!(snapshot.lease.lock().unwrap().validated, anchor);
	assert_eq!(snapshot.lease.lock().unwrap().renewals, 0);
}

#[test]
fn captured_lease_renews_after_complete_validation_beyond_original_absolute_age() {
	if child("lease::captured_lease_renews_after_complete_validation_beyond_original_absolute_age")
	{
		return;
	}
	let fixture = Fixture::new();
	assert_eq!(fixture.first["cursor_protocol"], "captured-membership-v1");
	assert_eq!(
		fixture.first["lease"]["policy"],
		"idle_after_consumed_original_validation"
	);
	assert_eq!(fixture.first["lease"]["renewals"], 0);
	assert!(fixture
		.request
		.cursor
		.as_deref()
		.unwrap()
		.starts_with("capture-v1:"));
	{
		let mut cache = fixture.cache.lock().unwrap();
		let snapshot = Arc::get_mut(&mut cache.entries[0]).unwrap();
		snapshot.created = Instant::now() - SNAPSHOT_TTL - Duration::from_secs(1);
		snapshot.lease.get_mut().unwrap().validated = Instant::now() - Duration::from_secs(299);
	}
	let next: Value = serde_json::from_str(
		&page_at(
			&fixture.root,
			&fixture.request,
			InventoryLimits::default(),
			&fixture.cache,
		)
		.unwrap(),
	)
	.unwrap();
	assert_eq!(next["jobs"][0]["id"], "b");
	assert_eq!(next["lease"]["renewals"], 1);
	assert_eq!(
		next["lease"]["anchor_unix_ms"],
		next["source_validation"]["completed_unix_ms"]
	);
	assert!(fixture.snapshot().created.elapsed() >= SNAPSHOT_TTL);
	assert!(!fixture.snapshot().expired(Instant::now()));
	fixture.snapshot().lease.lock().unwrap().validated = Instant::now() - SNAPSHOT_TTL;
	assert!(
		fixture.claim(&fixture.request).is_err(),
		"idle expiry cannot be resurrected"
	);
}

#[test]
fn pending_polls_unclaimed_results_and_replays_do_not_renew_the_lease() {
	if child("lease::pending_polls_unclaimed_results_and_replays_do_not_renew_the_lease") {
		return;
	}
	let fixture = Fixture::new();
	let snapshot = fixture.snapshot();
	let anchor = snapshot.lease.lock().unwrap().validated;
	let mut gate = pending::tests::block_after_step(&fixture.root);
	let largest_record = std::fs::read_dir(fixture.root.join("jobs"))
		.unwrap()
		.map(|entry| entry.unwrap().metadata().unwrap().len())
		.max()
		.unwrap();
	let request = fixture.queue(InventoryLimits {
		bytes: largest_record,
		..InventoryLimits::default()
	});
	gate.wait();
	for _ in 0..3 {
		let poll: Value = serde_json::from_str(&fixture.claim(&request).unwrap()).unwrap();
		assert_eq!(poll["validation_pending"], true);
		assert_eq!(poll["lease"]["renewals"], 0);
		assert_eq!(snapshot.lease.lock().unwrap().validated, anchor);
	}
	assert_eq!(gate.starts(), 1);
	gate.release();
	pending::tests::wait_finished(&fixture.cache);
	assert_eq!(snapshot.lease.lock().unwrap().validated, anchor);
	let page: Value = serde_json::from_str(&fixture.claim(&request).unwrap()).unwrap();
	assert_eq!(page["validation_pending"], false);
	assert_eq!(page["lease"]["renewals"], 1);
	let renewed = snapshot.lease.lock().unwrap().validated;
	assert!(renewed > anchor);
	assert!(fixture.claim(&request).is_err());
	assert_eq!(snapshot.lease.lock().unwrap().validated, renewed);
	assert_eq!(snapshot.lease.lock().unwrap().renewals, 1);
}

#[test]
fn exhausted_monotonic_work_budget_refuses_even_when_displayed_milliseconds_fit() {
	if child("lease::exhausted_monotonic_work_budget_refuses_even_when_displayed_milliseconds_fit")
	{
		return;
	}
	let fixture = Fixture::new();
	let snapshot = fixture.snapshot();
	let anchor = snapshot.lease.lock().unwrap().validated;
	let request = fixture.queue(InventoryLimits::default());
	pending::tests::wait_finished(&fixture.cache);
	pending::tests::exhaust_completed_validation_budget(&fixture.cache);
	let error = fixture.claim(&request).unwrap_err();
	assert!(error.to_string().contains("source time budget exceeded"));
	assert_eq!(snapshot.lease.lock().unwrap().validated, anchor);
	assert_eq!(snapshot.lease.lock().unwrap().renewals, 0);
}

#[test]
fn unclaimed_validation_cannot_resurrect_an_expired_lease() {
	if child("lease::unclaimed_validation_cannot_resurrect_an_expired_lease") {
		return;
	}
	let fixture = Fixture::new();
	let snapshot = fixture.snapshot();
	let request = fixture.queue(InventoryLimits::default());
	pending::tests::wait_finished(&fixture.cache);
	snapshot.lease.lock().unwrap().validated = Instant::now() - SNAPSHOT_TTL;
	assert!(fixture.claim(&request).is_err());
	assert_eq!(snapshot.lease.lock().unwrap().renewals, 0);
	assert!(snapshot.expired(Instant::now()));
	assert!(fixture.cache.lock().unwrap().bytes >= snapshot.retained_bytes);
	drop(snapshot);
	let mut cache = fixture.cache.lock().unwrap();
	cache.prune(Instant::now());
	assert_eq!(cache.bytes, 0);
}

#[test]
fn protocol_scope_and_unknown_identity_refusals_cannot_create_validation_work() {
	if child("lease::protocol_scope_and_unknown_identity_refusals_cannot_create_validation_work") {
		return;
	}
	let fixture = Fixture::new();
	let snapshot = fixture.snapshot();
	let original = fixture.request.cursor.as_deref().unwrap();
	for cursor in [
		original.strip_prefix("capture-v1:").unwrap().to_owned(),
		format!("capture-v1:{}:absent", snapshot.token),
	] {
		let request = ProcessListPageParams {
			cursor: Some(cursor),
			..fixture.request.clone()
		};
		assert!(fixture.claim(&request).is_err());
		assert!(fixture.cache.lock().unwrap().pending.is_empty());
		assert_eq!(snapshot.lease.lock().unwrap().renewals, 0);
	}
	let wrong_scope = ProcessListPageParams {
		host: None,
		..fixture.request.clone()
	};
	assert!(fixture.claim(&wrong_scope).is_err());
	assert_eq!(snapshot.lease.lock().unwrap().renewals, 0);
}

#[test]
fn completed_validation_cannot_renew_after_an_unselected_original_changes() {
	if child("lease::completed_validation_cannot_renew_after_an_unselected_original_changes") {
		return;
	}
	let fixture = Fixture::new();
	let snapshot = fixture.snapshot();
	let request = fixture.queue(InventoryLimits::default());
	pending::tests::wait_finished(&fixture.cache);
	save_record(&record("unselected", "other", "PRIVATE_CHANGED")).unwrap();
	assert!(fixture.claim(&request).is_err());
	assert_eq!(snapshot.lease.lock().unwrap().renewals, 0);
	assert!(snapshot.expired(Instant::now()));
}

#[test]
fn completed_validation_cannot_renew_after_controller_lock_rebinding() {
	if child("lease::completed_validation_cannot_renew_after_controller_lock_rebinding") {
		return;
	}
	let fixture = Fixture::new();
	let snapshot = fixture.snapshot();
	let request = fixture.queue(InventoryLimits::default());
	pending::tests::wait_finished(&fixture.cache);
	let lock = fixture.root.join("controller.owner.lock");
	std::fs::rename(&lock, fixture.root.join("original-owner-lock")).unwrap();
	std::fs::write(&lock, b"").unwrap();
	std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o600)).unwrap();
	assert!(fixture.claim(&request).is_err());
	assert_eq!(snapshot.lease.lock().unwrap().renewals, 0);
	assert!(snapshot.expired(Instant::now()));
}

#[test]
fn renewed_captured_observations_remain_subject_to_the_idle_count_and_byte_bounds() {
	if child(
		"lease::renewed_captured_observations_remain_subject_to_the_idle_count_and_byte_bounds",
	) {
		return;
	}
	let fixture = Fixture::new();
	page_at(
		&fixture.root,
		&fixture.request,
		InventoryLimits::default(),
		&fixture.cache,
	)
	.unwrap();
	assert_eq!(fixture.snapshot().lease.lock().unwrap().renewals, 1);
	let first = ProcessListPageParams {
		cursor: None,
		..fixture.request.clone()
	};
	for _ in 0..IDLE_SNAPSHOT_TARGET {
		page_at(
			&fixture.root,
			&first,
			InventoryLimits::default(),
			&fixture.cache,
		)
		.unwrap();
		let cache = fixture.cache.lock().unwrap();
		assert!(cache.entries.len() + cache.pending.len() <= IDLE_SNAPSHOT_TARGET);
		assert!(cache.bytes <= MAX_SNAPSHOT_BYTES);
	}
	assert!(
		fixture.claim(&fixture.request).is_err(),
		"renewal must not pin an idle snapshot against eviction"
	);
}

#[test]
fn an_expired_poll_cannot_claim_validation_or_renew_the_captured_lease() {
	if child("lease::an_expired_poll_cannot_claim_validation_or_renew_the_captured_lease") {
		return;
	}
	let fixture = Fixture::new();
	assert_eq!(fixture.first["cursor_protocol"], "captured-membership-v1");
	let snapshot = fixture.snapshot();
	let previous = *snapshot.lease.lock().unwrap();
	let request = fixture.queue(InventoryLimits::default());
	pending::tests::wait_finished(&fixture.cache);
	let expired = InventoryRequestStart::at(
		Instant::now() - INVENTORY_REQUEST_LIMIT - Duration::from_millis(1),
		now_ms().try_into().unwrap(),
	);
	let error = request_at_started(
		&fixture.root,
		&request,
		InventoryLimits::default(),
		&fixture.cache,
		expired,
	)
	.unwrap_err();
	assert!(error.to_string().contains("request deadline"));
	let held = *snapshot.lease.lock().unwrap();
	assert_eq!(held.validated, previous.validated);
	assert_eq!(held.validated_unix_ms, previous.validated_unix_ms);
	assert_eq!(held.renewals, previous.renewals);
	let page: Value = serde_json::from_str(&fixture.claim(&request).unwrap()).unwrap();
	assert_eq!(page["jobs"][0]["id"], "b");
	assert_eq!(
		snapshot.lease.lock().unwrap().renewals,
		previous.renewals + 1
	);
}

#[test]
fn completed_validation_cleanup_does_not_wait_for_the_global_cache_lock() {
	let test = "lease::completed_validation_cleanup_does_not_wait_for_the_global_cache_lock";
	const KEY: &str = "HEPTA_CAPTURE_TEST_CHILD";
	if std::env::var(KEY).ok().as_deref() != Some(test) {
		let qualified = format!(
			"{}::completed_validation_cleanup_does_not_wait_for_the_global_cache_lock",
			module_path!()
		);
		let name = qualified.split_once("::").unwrap().1;
		let output = std::process::Command::new(std::env::current_exe().unwrap())
			.args([name, "--exact", "--nocapture", "--test-threads=1"])
			.env(KEY, test)
			.output()
			.unwrap();
		print!("{}", String::from_utf8_lossy(&output.stdout));
		eprint!("{}", String::from_utf8_lossy(&output.stderr));
		assert!(output.status.success());
		return;
	}
	let legacy = std::env::var("HEPTA_INVENTORY_LEGACY_CLEANUP_CONTROL")
		.ok()
		.as_deref()
		== Some("0602c93a3eca8d5296d7f27e43766110b4e6aefb");
	let fixture = Fixture::new();
	let snapshot = fixture.snapshot();
	let previous = *snapshot.lease.lock().unwrap();
	let poll = fixture.queue(InventoryLimits::default());
	pending::tests::wait_finished(&fixture.cache);
	let mut gate = pending::claim_cleanup_tests::block_cleanup(&fixture.root);
	let root = fixture.root.clone();
	let cache = fixture.cache.clone();
	let clock = InventoryRequestStart::at(
		Instant::now() - INVENTORY_REQUEST_LIMIT + Duration::from_secs(2),
		now_ms().try_into().unwrap(),
	);
	let (finished, observed) = std::sync::mpsc::channel();
	let worker_clock = clock.clone();
	let worker = std::thread::spawn(move || {
		let result = request_at_started(
			&root,
			&poll,
			InventoryLimits::default(),
			&cache,
			worker_clock,
		);
		finished.send(result).unwrap();
	});
	gate.wait();
	let held = fixture.cache.lock().unwrap();
	assert_eq!(
		snapshot.lease.lock().unwrap().renewals,
		previous.renewals + 1
	);
	let charged = held.bytes;
	assert!(charged > snapshot.retained_bytes);
	assert_eq!(held.pending.len(), 1);
	gate.release();
	let early = observed.recv_timeout(Duration::from_millis(500));
	let replied_while_cache_held = early.is_ok();
	if legacy {
		assert!(!replied_while_cache_held);
		std::thread::sleep(
			clock.deadline().saturating_duration_since(Instant::now()) + Duration::from_millis(20),
		);
	}
	let charged_while_locked = held.bytes;
	let retired_without_uncharge = held.pending[0].expired(Instant::now());
	drop(held);
	let result = match early {
		Ok(result) => result,
		Err(_) => observed.recv_timeout(Duration::from_secs(5)).unwrap(),
	};
	worker.join().unwrap();
	let renewals = snapshot.lease.lock().unwrap().renewals;
	eprintln!(
		"{}",
		json!({
			"control":"post_lease_commit_cache_cleanup",
			"legacy_0602_witness":legacy,
			"reply_before_cache_unlock":replied_while_cache_held,
			"request_expired":clock.check().is_err(),
			"result_ok":result.is_ok(),
			"error":result.as_ref().err().map(ToString::to_string),
			"lease_renewals_before":previous.renewals,
			"lease_renewals_after":renewals,
			"snapshot_invalidated":snapshot.invalidated.load(Ordering::Acquire),
			"charged_before":charged,
			"charged_while_locked":charged_while_locked,
			"retired_without_uncharge":retired_without_uncharge
		})
	);
	if legacy {
		assert!(result.unwrap_err().to_string().contains("request deadline"));
		assert_eq!(renewals, previous.renewals + 1);
		assert!(!snapshot.invalidated.load(Ordering::Acquire));
	} else {
		assert!(
			replied_while_cache_held,
			"cleanup waited for the global cache lock"
		);
		let page: Value = serde_json::from_str(&result.unwrap()).unwrap();
		assert_eq!(page["jobs"][0]["id"], "b");
		assert_eq!(charged_while_locked, charged);
		assert!(retired_without_uncharge);
	}
	let mut state = fixture.cache.lock().unwrap();
	state.prune(Instant::now());
	assert!(state.pending.is_empty());
	assert_eq!(state.bytes, snapshot.retained_bytes);
}

fn late_control_child(name: &str) -> bool {
	const KEY: &str = "HEPTA_CAPTURE_TEST_CHILD";
	let identity = format!("lease::{name}");
	if std::env::var(KEY).ok().as_deref() == Some(identity.as_str()) {
		return false;
	}
	let qualified = format!("{}::{name}", module_path!());
	let name = qualified.split_once("::").unwrap().1;
	let output = std::process::Command::new(std::env::current_exe().unwrap())
		.args([name, "--exact", "--nocapture", "--test-threads=1"])
		.env(KEY, identity)
		.output()
		.unwrap();
	print!("{}", String::from_utf8_lossy(&output.stdout));
	eprint!("{}", String::from_utf8_lossy(&output.stderr));
	assert!(output.status.success());
	true
}

fn legacy_cleanup_control() -> bool {
	std::env::var("HEPTA_INVENTORY_LEGACY_CLEANUP_CONTROL")
		.ok()
		.as_deref()
		== Some("0602c93a3eca8d5296d7f27e43766110b4e6aefb")
}

#[test]
fn late_claim_postcheck_invalidates_an_already_committed_lease() {
	if late_control_child("late_claim_postcheck_invalidates_an_already_committed_lease") {
		return;
	}
	let fixture = Fixture::new();
	let snapshot = fixture.snapshot();
	let previous = *snapshot.lease.lock().unwrap();
	let poll = fixture.queue(InventoryLimits::default());
	pending::tests::wait_finished(&fixture.cache);
	let mut gate = pending::claim_cleanup_tests::block_cleanup(&fixture.root);
	let root = fixture.root.clone();
	let cache = fixture.cache.clone();
	let clock = InventoryRequestStart::at(
		Instant::now() - INVENTORY_REQUEST_LIMIT + Duration::from_secs(2),
		now_ms().try_into().unwrap(),
	);
	let worker_clock = clock.clone();
	let worker = std::thread::spawn(move || {
		request_at_started(
			&root,
			&poll,
			InventoryLimits::default(),
			&cache,
			worker_clock,
		)
	});
	gate.wait();
	assert_eq!(
		snapshot.lease.lock().unwrap().renewals,
		previous.renewals + 1
	);
	// No cache lock is held: this isolates post-commit scheduling delay.
	std::thread::sleep(
		clock.deadline().saturating_duration_since(Instant::now()) + Duration::from_millis(20),
	);
	gate.release();
	let error = worker.join().unwrap().unwrap_err();
	assert!(error.to_string().contains("request deadline"));
	let invalidated = snapshot.invalidated.load(Ordering::Acquire);
	eprintln!(
		"{}",
		json!({"control":"late_postcommit_check","legacy":legacy_cleanup_control(),
			"error":error.to_string(),"snapshot_invalidated":invalidated,
			"lease_renewals":snapshot.lease.lock().unwrap().renewals})
	);
	assert_eq!(invalidated, !legacy_cleanup_control());
	if !legacy_cleanup_control() {
		assert!(fixture.claim(&fixture.request).is_err());
	}
}

fn global_pending(
	fixture: &Fixture,
	first: bool,
) -> (Arc<Mutex<SnapshotCache>>, ProcessListPageParams) {
	let cache = SNAPSHOTS
		.get_or_init(|| Arc::new(Mutex::new(SnapshotCache::default())))
		.clone();
	let mut request = ProcessListPageParams {
		host: Some("fixture".into()),
		limit: Some(1),
		..ProcessListPageParams::default()
	};
	if !first {
		let page: Value = serde_json::from_str(
			&page_at(&fixture.root, &request, InventoryLimits::default(), &cache).unwrap(),
		)
		.unwrap();
		request.cursor = page["next_cursor"].as_str().map(str::to_owned);
	}
	let queued: Value = serde_json::from_str(
		&request_at(&fixture.root, &request, InventoryLimits::default(), &cache).unwrap(),
	)
	.unwrap();
	assert_eq!(queued["validation_pending"], true);
	pending::tests::wait_finished(&cache);
	request.cursor = queued["next_cursor"].as_str().map(str::to_owned);
	(cache, request)
}

fn dispatched_expiry(first: bool) {
	let fixture = Fixture::new();
	let (cache, poll) = global_pending(&fixture, first);
	let mut gate = pending::claim_cleanup_tests::block_cleanup(&fixture.root);
	let clock = InventoryRequestStart::at(
		Instant::now() - INVENTORY_REQUEST_LIMIT + Duration::from_secs(2),
		now_ms().try_into().unwrap(),
	);
	let runtime = tokio::runtime::Builder::new_multi_thread()
		.worker_threads(1)
		.enable_all()
		.build()
		.unwrap();
	let (finished, observed) = std::sync::mpsc::channel();
	let worker = runtime.spawn(async move {
		let result = super::super::super::dispatch_jobs_page_started(poll, clock).await;
		finished.send(result).unwrap();
	});
	gate.wait();
	let snapshot = cache.lock().unwrap().entries[0].clone();
	let renewals = snapshot.lease.lock().unwrap().renewals;
	assert_eq!(renewals, if first { 0 } else { 1 });
	// The actual async dispatcher must time out while its blocking claim is
	// still paused. The shared flag must already be invalid before release.
	let result = observed.recv_timeout(Duration::from_secs(4)).unwrap();
	let invalidated_before_release = snapshot.invalidated.load(Ordering::Acquire);
	gate.release();
	runtime.block_on(worker).unwrap();
	runtime.shutdown_timeout(Duration::from_secs(5));
	let error = result.unwrap_err();
	assert!(error.to_string().contains("request deadline"));
	let invalidated = snapshot.invalidated.load(Ordering::Acquire);
	eprintln!(
		"{}",
		json!({"control":"async_postcommit_expiry","first_page":first,
			"legacy":legacy_cleanup_control(),"error":error.to_string(),
			"invalidated_before_worker_release":invalidated_before_release,
			"snapshot_invalidated":invalidated,"lease_renewals":renewals})
	);
	assert_eq!(invalidated_before_release, !legacy_cleanup_control());
	assert_eq!(invalidated, !legacy_cleanup_control());
	let lookup = cache.lock().unwrap().lookup(
		&fixture.root,
		Some("fixture"),
		&snapshot.token,
		Instant::now(),
	);
	assert_eq!(lookup.is_err(), !legacy_cleanup_control());
}

#[test]
fn async_deadline_invalidates_an_already_committed_lease() {
	if late_control_child("async_deadline_invalidates_an_already_committed_lease") {
		return;
	}
	dispatched_expiry(false);
}

#[test]
fn async_deadline_invalidates_an_already_published_first_page() {
	if late_control_child("async_deadline_invalidates_an_already_published_first_page") {
		return;
	}
	dispatched_expiry(true);
}
