// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Captured cohorts retain complete original validation during live publication.
use super::*;
use std::os::unix::fs::PermissionsExt;

#[path = "jobs_inventory_full_walk_tests.rs"]
mod full_walk;

#[path = "jobs_inventory_lease_tests.rs"]
mod lease;

fn install(root: &Path) {
	let config = serde_json::from_value(json!({
		"state_dir": root,
		"hosts": {"fixture": {"ssh_target":"never-connect.invalid", "remote_state_dir":"/fixture", "allow_execute":false}}
	})).unwrap();
	super::super::super::init_runtime(config).unwrap();
}

fn record(id: &str, host: &str, argument: &str) -> JobRecord {
	serde_json::from_value(json!({"id":id,"host":host,"created_unix_ms":0,
		"execution_mode":"operator","ssh_target":"PRIVATE_TARGET","unit":"PRIVATE_UNIT",
		"remote_job_dir":"/PRIVATE_PATH","executable":"/PRIVATE_EXECUTABLE","args":[argument],
		"cwd":null,"env_keys":[],"idempotency_key":null,"request_fingerprint":0,"launch_state":"launched"})).unwrap()
}

fn child(test: &str) -> bool {
	const KEY: &str = "HEPTA_CAPTURE_TEST_CHILD";
	if std::env::var(KEY).ok().as_deref() == Some(test) {
		return false;
	}
	let qualified = format!("{}::{test}", module_path!());
	let name = qualified.split_once("::").unwrap().1;
	let output = std::process::Command::new(std::env::current_exe().unwrap())
		.args([name, "--exact", "--nocapture", "--test-threads=1"])
		.env(KEY, test)
		.output()
		.unwrap();
	assert!(
		output.status.success(),
		"{}\n{}",
		String::from_utf8_lossy(&output.stdout),
		String::from_utf8_lossy(&output.stderr)
	);
	true
}

#[test]
fn captured_membership_excludes_additions_but_rejects_original_changes() {
	if child("captured_membership_excludes_additions_but_rejects_original_changes") {
		return;
	}
	let parent = tempfile::tempdir().unwrap();
	let root = parent.path().canonicalize().unwrap().join("state");
	install(&root);
	for (id, host) in [("a", "fixture"), ("b", "fixture"), ("c", "other")] {
		save_record(&record(id, host, "PRIVATE_ORIGINAL")).unwrap();
	}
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
	assert_eq!(first["membership_mode"], "captured_membership");
	assert_eq!(first["source_records"], 3);
	assert_eq!(first["total"], 2);
	assert_eq!(first["observation_atomic"], false);
	assert!(
		first["membership_capture"]["completed_unix_ms"]
			.as_u64()
			.unwrap() <= first["content_observation"]["started_unix_ms"]
			.as_u64()
			.unwrap()
	);
	request.cursor = first["next_cursor"].as_str().map(str::to_owned);
	save_record(&record("new", "fixture", "PRIVATE_ADDED")).unwrap();
	let next: Value = serde_json::from_str(
		&page_at(&root, &request, InventoryLimits::default(), &cache).unwrap(),
	)
	.unwrap();
	assert_eq!(next["total"], 2);
	assert_eq!(next["source_records"], 3);
	assert_eq!(next["inventory_complete"], true);
	assert_eq!(next["snapshot_sha256"], first["snapshot_sha256"]);
	save_record(&record("c", "other", "PRIVATE_MODIFIED")).unwrap();
	assert!(page_at(&root, &request, InventoryLimits::default(), &cache).is_err());

	// A fresh snapshot validates the added member and all unselected originals.
	request.cursor = None;
	let fresh: Value = serde_json::from_str(
		&page_at(&root, &request, InventoryLimits::default(), &cache).unwrap(),
	)
	.unwrap();
	assert_eq!(fresh["total"], 3);
	assert_eq!(fresh["source_records"], 4);
	request.cursor = fresh["next_cursor"].as_str().map(str::to_owned);
	std::fs::write(
		root.join("jobs/c.json"),
		serde_json::to_vec(&record("c", "other", "PRIVATE_EXTERNAL_MUTATION")).unwrap(),
	)
	.unwrap();
	assert!(page_at(&root, &request, InventoryLimits::default(), &cache).is_err());

	request.cursor = None;
	let fresh: Value = serde_json::from_str(
		&page_at(&root, &request, InventoryLimits::default(), &cache).unwrap(),
	)
	.unwrap();
	request.cursor = fresh["next_cursor"].as_str().map(str::to_owned);
	std::fs::remove_file(root.join("jobs/c.json")).unwrap();
	assert!(page_at(&root, &request, InventoryLimits::default(), &cache).is_err());
}

#[test]
fn captured_membership_covers_replacement_before_first_content_read() {
	if child("captured_membership_covers_replacement_before_first_content_read") {
		return;
	}
	let parent = tempfile::tempdir().unwrap();
	let root = parent.path().canonicalize().unwrap().join("state");
	install(&root);
	save_record(&record("original", "fixture", "PRIVATE_ORIGINAL")).unwrap();
	let mut progress = inventory_source::Progress::<()>::begin(
		&root,
		InventoryLimits::default(),
		None,
		MAX_SNAPSHOT_BYTES,
		|_| Ok(()),
	)
	.unwrap();
	save_record(&record("original", "fixture", "PRIVATE_REPLACED")).unwrap();
	assert!(progress
		.observe_step(
			&root,
			InventoryLimits::default(),
			|_| None,
			|_| 0,
			|_| Ok(())
		)
		.is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn captured_membership_invalidates_before_native_receipt_admission_failure() {
	if child("captured_membership_invalidates_before_native_receipt_admission_failure") {
		return;
	}
	let parent = tempfile::tempdir().unwrap();
	let root = parent.path().canonicalize().unwrap().join("state");
	install(&root);
	let mut original = record("original", "fixture", "PRIVATE_ORIGINAL");
	original.idempotency_key = Some(format!("hia-agent-{}", "a".repeat(64)));
	save_record(&original).unwrap();
	let path = root.join("jobs/original.json");
	let before = std::fs::read(&path).unwrap();
	let mut progress = inventory_source::Progress::<()>::begin(
		&root,
		InventoryLimits::default(),
		None,
		MAX_SNAPSHOT_BYTES,
		|_| Ok(()),
	)
	.unwrap();
	// Enter the real native-publisher branch, but fail admission before any
	// child exists. Even this failed attempt must invalidate an old captured
	// member and must never fall back to the Rust writer.
	std::env::set_var(
		"HIA_LOCAL_MCP_JOB_RECEIPT_IMAGE",
		root.join("missing-native-image"),
	);
	std::env::set_var("HIA_LOCAL_MCP_JOB_RECEIPT_SHA256", "0".repeat(64));
	original.args = vec!["PRIVATE_CHANGED".into()];
	assert!(crate::mcp::hia_job_receipt::selected(
		original.idempotency_key.as_deref()
	));
	assert!(save_record(&original).is_err());
	assert_eq!(std::fs::read(&path).unwrap(), before);
	let error = progress
		.observe_step(
			&root,
			InventoryLimits::default(),
			|_| None,
			|_| 0,
			|_| Ok(()),
		)
		.err()
		.unwrap();
	assert!(error
		.to_string()
		.contains("captured inventory member changed"));
}

#[test]
fn captured_membership_publication_gate_wait_uses_the_original_time_budget() {
	if child("captured_membership_publication_gate_wait_uses_the_original_time_budget") {
		return;
	}
	let parent = tempfile::tempdir().unwrap();
	let root = parent.path().canonicalize().unwrap().join("state");
	install(&root);
	let held = REGISTRY_ACCESS.write().unwrap();
	let limits = InventoryLimits {
		time: Duration::from_millis(10),
		..InventoryLimits::default()
	};
	let started = Instant::now();
	let result = inventory_source::Progress::<()>::begin(
		&root,
		limits,
		None,
		MAX_SNAPSHOT_BYTES,
		|_| Ok(()),
	);
	assert!(result
		.err()
		.unwrap()
		.to_string()
		.contains("source time budget exceeded"));
	assert!(started.elapsed() < Duration::from_secs(1));
	drop(held);
}

#[test]
fn captured_membership_cursors_still_refuse_expiry_and_cache_restart() {
	if child("captured_membership_cursors_still_refuse_expiry_and_cache_restart") {
		return;
	}
	let parent = tempfile::tempdir().unwrap();
	let root = parent.path().canonicalize().unwrap().join("state");
	install(&root);
	for id in ["a", "b"] {
		save_record(&record(id, "fixture", "PRIVATE_ORIGINAL")).unwrap();
	}
	let cache = Arc::new(Mutex::new(SnapshotCache::default()));
	let mut request = ProcessListPageParams {
		host: None,
		cursor: None,
		limit: Some(1),
	};
	let first: Value = serde_json::from_str(
		&page_at(&root, &request, InventoryLimits::default(), &cache).unwrap(),
	)
	.unwrap();
	request.cursor = first["next_cursor"].as_str().map(str::to_owned);
	let restarted = Arc::new(Mutex::new(SnapshotCache::default()));
	assert!(page_at(&root, &request, InventoryLimits::default(), &restarted).is_err());
	{
		let mut held = cache.lock().unwrap();
		let snapshot = Arc::get_mut(&mut held.entries[0]).unwrap();
		snapshot.created = Instant::now() - SNAPSHOT_TTL;
		snapshot.lease.get_mut().unwrap().validated = snapshot.created;
	}
	assert!(page_at(&root, &request, InventoryLimits::default(), &cache).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn captured_member_watch_keeps_external_changes_before_first_read() {
	if child("captured_member_watch_keeps_external_changes_before_first_read") {
		return;
	}
	let parent = tempfile::tempdir().unwrap();
	let root = parent.path().canonicalize().unwrap().join("state");
	install(&root);
	save_record(&record("a", "fixture", "PRIVATE_ORIGINAL")).unwrap();
	let mut progress = inventory_source::Progress::<()>::begin(
		&root,
		InventoryLimits::default(),
		None,
		MAX_SNAPSHOT_BYTES,
		|_| Ok(()),
	)
	.unwrap();
	let path = root.join("jobs/a.json");
	let original = std::fs::read(&path).unwrap();
	// Same final bytes cannot erase the retained captured-member event.
	std::fs::write(path, original).unwrap();
	let error = progress
		.observe_step(
			&root,
			InventoryLimits::default(),
			|_| None,
			|_| 0,
			|_| Ok(()),
		)
		.unwrap_err();
	assert!(error
		.to_string()
		.contains("captured inventory member changed"));
}

#[test]
#[ignore = "explicit private real-cohort qualification; owns this root and publishes new fixture records"]
fn real_cohort_live_inventory_qualification() {
	let root = PathBuf::from(
		std::env::var_os("HEPTA_CAPTURE_BENCH_ROOT").expect("explicit private qualification root"),
	);
	assert!(root.is_absolute());
	assert_eq!(
		std::fs::metadata(&root).unwrap().permissions().mode() & 0o777,
		0o700
	);
	install(&root);
	let original_count = std::fs::read_dir(root.join("jobs"))
		.unwrap()
		.filter(|entry| {
			entry
				.as_ref()
				.unwrap()
				.path()
				.extension()
				.is_some_and(|value| value == "json")
		})
		.count();
	assert!(
		original_count > 65_536,
		"qualification requires the complete real cohort"
	);
	for id in ["capture-selected-a", "capture-selected-b"] {
		save_record(&record(id, "fixture", "PRIVATE_QUALIFICATION")).unwrap();
	}
	let running = Arc::new(AtomicBool::new(true));
	let published = Arc::new(AtomicU64::new(0));
	let writer_running = running.clone();
	let writer_published = published.clone();
	let writer = std::thread::spawn(move || {
		let mut index = 0u64;
		while writer_running.load(Ordering::Acquire) {
			let id = format!("capture-background-{}-{index:08}", std::process::id());
			save_record(&record(&id, "background", "PRIVATE_QUALIFICATION")).unwrap();
			index += 1;
			writer_published.store(index, Ordering::Release);
			std::thread::sleep(Duration::from_millis(20));
		}
	});
	let started = Instant::now();
	let result = (|| -> Result<()> {
		for selected in [false, true] {
			let mut request = ProcessListPageParams {
				host: selected.then(|| "fixture".into()),
				cursor: None,
				limit: Some(if selected { 1 } else { 32 }),
			};
			let before = published.load(Ordering::Acquire);
			let mut pages = 0;
			let mut peak = 0;
			for _ in 0..4000 {
				// The actual public API owns admission, pending work and continuation
				// validation. No alternate cache, budgets or ownership bypasses.
				let text = super::super::list_jobs_page(request.clone())?;
				let value: Value = serde_json::from_str(&text)?;
				peak = peak.max(SNAPSHOTS.get().unwrap().lock().unwrap().bytes);
				if value["validation_pending"] == true {
					std::thread::sleep(Duration::from_millis(20));
				} else {
					pages += 1;
					assert_eq!(value["membership_mode"], "captured_membership");
					assert!(value["source_records"].as_u64().unwrap() >= original_count as u64);
					assert!(peak <= MAX_SNAPSHOT_BYTES);
					if pages == 2 {
						assert!(published.load(Ordering::Acquire) > before);
						if selected {
							assert_eq!(value["inventory_complete"], true);
							assert_eq!(value["total"], 2);
						}
						println!(
							"{}",
							json!({"benchmark":"private_real_cohort_live_inventory", "accepted":true, "selected_fixture":selected,
							"pages":pages, "original_records":original_count, "source_records":value["source_records"], "total":value["total"],
							"inventory_complete":value["inventory_complete"], "peak_retained_bytes":peak,
							"publications_during_observation":published.load(Ordering::Acquire)-before,
							"membership_capture":value["membership_capture"], "content_observation":value["content_observation"],
							"source_validation":value["source_validation"], "elapsed_ms":started.elapsed().as_millis()})
						);
						break;
					}
				}
				request.cursor = value["next_cursor"].as_str().map(str::to_owned);
			}
			assert_eq!(
				pages, 2,
				"qualification did not complete its original source validations"
			);
		}
		Ok(())
	})();
	running.store(false, Ordering::Release);
	writer.join().unwrap();
	if let Err(error) = &result {
		let text = error.to_string();
		let reason = [
			"durable inventory source time budget exceeded; no partial inventory returned",
			"durable inventory observation deadline exceeded; no partial inventory returned",
			"durable inventory progress cache byte bound exceeded",
			"captured inventory member changed; restart from the first page",
			"durable inventory metadata changed",
			"durable inventory membership changed during capture",
			"controller inventory ownership changed",
		]
		.into_iter()
		.find(|candidate| *candidate == text)
		.unwrap_or("unclassified_refusal");
		println!(
			"{}",
			json!({"benchmark":"private_real_cohort_live_inventory", "accepted":false,
			"refusal_reason":reason, "published":published.load(Ordering::Acquire), "elapsed_ms":started.elapsed().as_millis()})
		);
	}
	assert!(
		result.is_ok(),
		"private real-cohort qualification refused; inspect aggregate result"
	);
}
