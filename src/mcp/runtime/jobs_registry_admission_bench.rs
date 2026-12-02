// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Explicit isolated four-scan/publication comparison; never reads the live registry.
use super::super::super::{
	find_idempotent_in, run_registry_lookup_with_admission, run_registry_write_io_with_admission,
	run_start_io, save_record_at, save_record_with_registry_gate, with_registry_read, JobRecord,
	ReuseHitCache,
};
use super::*;
use std::path::Path;
use std::time::Instant;

fn record(id: &str, payload: &str) -> JobRecord {
	serde_json::from_value(serde_json::json!({
		"id":id, "host":"main", "ssh_target":"never-connect.invalid",
		"unit":format!("unit-{id}"), "remote_job_dir":format!("/never-launch/jobs/{id}"),
		"executable":"/usr/bin/true", "args":[payload], "cwd":null, "env_keys":[],
		"created_unix_ms":1, "idempotency_key":format!("key-{id}"), "request_fingerprint":1,
		"request_digest":"a".repeat(64), "launch_state":"launched"
	}))
	.unwrap()
}

async fn comparison(root: &Path, admitted: bool, repetition: usize, source_bytes: u64) {
	let admission = Arc::new(Admission::default());
	let rw = Arc::new(RwLock::new(()));
	let (gate, release) = gate();
	let (entered, mut started) = tokio::sync::mpsc::unbounded_channel();
	let active = Arc::new(AtomicUsize::new(0));
	let maximum = Arc::new(AtomicUsize::new(0));
	let mut lookups = Vec::new();
	let publication_path = root.join("publication.json");
	assert!(!publication_path.exists());
	for index in 0..4 {
		let dir = root.to_owned();
		let gate = gate.clone();
		let rw = rw.clone();
		let entered = entered.clone();
		let active = active.clone();
		let maximum = maximum.clone();
		let lookup = move || {
			with_registry_read(&rw, || {
				let now = active.fetch_add(1, Ordering::SeqCst) + 1;
				maximum.fetch_max(now, Ordering::SeqCst);
				entered.send(()).unwrap();
				wait(&gate)?;
				let result = find_idempotent_in(
					&dir,
					"main",
					&format!("absent-comparison-{index}"),
					&Mutex::new(ReuseHitCache::default()),
				);
				active.fetch_sub(1, Ordering::SeqCst);
				result
			})
		};
		let mut future: Pin<Box<dyn Future<Output = Result<Option<JobRecord>>> + Send>> =
			if admitted {
				Box::pin(run_registry_lookup_with_admission(
					admission.clone(),
					lookup,
				))
			} else {
				// Exact r3 bridge: submit this independent lookup immediately.
				Box::pin(async move { tokio::task::spawn_blocking(lookup).await.unwrap() })
			};
		pending(future.as_mut()).await;
		lookups.push(future);
	}
	for _ in 0..if admitted { 1 } else { 4 } {
		bounded(started.recv()).await.unwrap();
	}
	let publication = record("publication", "bounded exact publication");
	let writer_rw = rw.clone();
	let writer_path = publication_path.clone();
	let operation =
		move || save_record_with_registry_gate(&publication, &writer_rw, || Ok(writer_path));
	let mut writer: Pin<Box<dyn Future<Output = Result<()>> + Send>> = if admitted {
		Box::pin(run_registry_write_io_with_admission(
			admission,
			(),
			operation,
		))
	} else {
		Box::pin(run_start_io((), operation))
	};
	pending(writer.as_mut()).await;
	let began = Instant::now();
	drop(release);
	tokio::time::timeout(Duration::from_secs(120), writer)
		.await
		.unwrap()
		.unwrap();
	let writer_seconds = began.elapsed().as_secs_f64();
	for lookup in lookups {
		assert!(tokio::time::timeout(Duration::from_secs(120), lookup)
			.await
			.unwrap()
			.unwrap()
			.is_none());
	}
	let total_seconds = began.elapsed().as_secs_f64();
	assert_eq!(active.load(Ordering::SeqCst), 0);
	assert_eq!(maximum.load(Ordering::SeqCst), if admitted { 1 } else { 4 });
	std::fs::remove_file(&publication_path).unwrap();
	std::fs::File::open(root).unwrap().sync_all().unwrap();
	println!(
		"REGISTRY_ADMISSION_COMPARISON {}",
		serde_json::json!({
			"schema":"hepta-isolated-registry-admission-benchmark/v1", "repetition":repetition,
			"mode":if admitted {"r4_admission"} else {"r3_original_bridge"},
			"records":16384, "source_bytes":source_bytes, "concurrent_demands":4,
			"max_actual_fullscan_workers":maximum.load(Ordering::SeqCst),
			"durable_writer_seconds":writer_seconds, "all_four_lookup_seconds":total_seconds,
			"each_lookup_keeps_original_two_full_scans":true,
			"live_registry_accessed":false, "remote_effects":0
		})
	);
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "manual isolated original two-pass filesystem comparison; zero live registry/remote effects"]
async fn four_fullscans_and_queued_publication_comparison() {
	let root = tempfile::tempdir().unwrap();
	let payload = "escaped\n\"local source\"\n".repeat(160);
	let mut source_bytes = 0;
	for index in 0..16384 {
		let row = record(&format!("fixture-{index:05}"), &payload);
		let path = root.path().join(format!("{}.json", row.id));
		save_record_at(&path, &row).unwrap();
		source_bytes += std::fs::metadata(path).unwrap().len();
	}
	// Alternate order on the same immutable inputs rather than claiming cold-cache equivalence.
	for (repetition, admitted) in [(0, false), (0, true), (1, true), (1, false)] {
		comparison(root.path(), admitted, repetition, source_bytes).await;
	}
}
