// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Explicit full traversal of a real private cohort with continuous publication.
use super::*;

fn identity_digest(ids: impl IntoIterator<Item = impl AsRef<str>>) -> [u8; 32] {
	let mut hash = Sha256::new();
	hash.update(b"hepta-inventory-full-walk-identities-v1\0");
	for id in ids {
		let id = id.as_ref();
		hash.update((id.len() as u64).to_le_bytes());
		hash.update(id.as_bytes());
	}
	hash.finalize().into()
}

#[test]
#[ignore = "explicit full real-cohort walk; owns private root and runs a supported fixture publisher"]
fn real_cohort_full_walk_qualification() {
	let root = PathBuf::from(
		std::env::var_os("HEPTA_CAPTURE_BENCH_ROOT").expect("explicit private qualification root"),
	);
	assert!(root.is_absolute());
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
	assert!(original_count > 65_536);
	let limits = InventoryLimits::default();
	assert_eq!(limits.time, Duration::from_secs(5));
	assert_eq!(limits.bytes, 128 * 1024 * 1024);
	assert_eq!(MAX_SNAPSHOT_BYTES, 32 * 1024 * 1024);
	assert_eq!(SNAPSHOT_TTL, Duration::from_secs(300));
	let running = Arc::new(AtomicBool::new(true));
	let published = Arc::new(AtomicU64::new(0));
	let writer_running = running.clone();
	let writer_published = published.clone();
	let nonce = format!("{:x}-{}", now_ms(), std::process::id());
	let writer = std::thread::spawn(move || -> Result<()> {
		let mut index = 0u64;
		while writer_running.load(Ordering::Acquire) {
			save_record(&record(
				&format!("walk-{nonce}-{index:08}"),
				"background",
				"PRIVATE_FULL_WALK",
			))?;
			index += 1;
			writer_published.store(index, Ordering::Release);
			std::thread::sleep(Duration::from_millis(20));
		}
		Ok(())
	});
	let started = Instant::now();
	let mut pages = 0usize;
	let mut received = 0usize;
	let mut peak = 0usize;
	let mut pending_polls = 0usize;
	let mut expected_count = None;
	let mut expected_digest = None;
	let mut snapshot_created = None;
	let mut first_observation = Value::Null;
	let mut last_validation = Value::Null;
	let mut previous = String::new();
	let mut observed = Sha256::new();
	observed.update(b"hepta-inventory-full-walk-identities-v1\0");
	let mut request = ProcessListPageParams {
		host: None,
		cursor: None,
		limit: Some(128),
	};
	let result = (|| -> Result<()> {
		loop {
			if started.elapsed() > Duration::from_secs(7200) {
				bail!("qualification external watchdog exceeded");
			}
			let text = super::super::super::list_jobs_page(request.clone())?;
			let value: Value = serde_json::from_str(&text)?;
			peak = peak.max(SNAPSHOTS.get().unwrap().lock().unwrap().bytes);
			if peak > MAX_SNAPSHOT_BYTES {
				bail!("qualification retained payload bound failed");
			}
			if value["validation_pending"] == true {
				pending_polls += 1;
				request.cursor = value["next_cursor"].as_str().map(str::to_owned);
				std::thread::sleep(Duration::from_millis(20));
				continue;
			}
			if pages == 0 {
				let cache = SNAPSHOTS.get().unwrap().lock().unwrap();
				let snapshot = cache
					.entries
					.iter()
					.find(|entry| {
						entry.root == root
							&& entry.host.is_none()
							&& value["snapshot_sha256"].as_str() == Some(entry.fingerprint.as_str())
					})
					.context("qualification original snapshot unavailable")?;
				expected_count = Some(snapshot.rows.len());
				expected_digest = Some(identity_digest(
					snapshot.rows.iter().map(|row| row.id.as_str()),
				));
				snapshot_created = Some(snapshot.created);
				first_observation = json!({"membership_mode":value["membership_mode"], "membership_capture":value["membership_capture"],
					"content_observation":value["content_observation"], "lease":value["lease"]});
			}
			let expected = expected_count.context("qualification expected cohort unavailable")?;
			if value["total"].as_u64() != Some(expected as u64)
				|| value["source_records"].as_u64() != Some(expected as u64)
			{
				bail!("qualification captured cohort count changed");
			}
			let jobs = value["jobs"]
				.as_array()
				.context("qualification jobs unavailable")?;
			if jobs.is_empty() || jobs.len() > 128 {
				bail!("qualification page size invalid");
			}
			for job in jobs {
				let id = job["id"]
					.as_str()
					.context("qualification identity unavailable")?;
				if id <= previous.as_str() {
					bail!("qualification duplicate or unordered identity");
				}
				observed.update((id.len() as u64).to_le_bytes());
				observed.update(id.as_bytes());
				previous = id.to_owned();
				received += 1;
			}
			pages += 1;
			last_validation = value["source_validation"].clone();
			request.cursor = value["next_cursor"].as_str().map(str::to_owned);
			if pages.is_multiple_of(10) || request.cursor.is_none() {
				println!(
					"{}",
					json!({"benchmark":"private_real_cohort_full_walk", "phase":"progress", "pages":pages,
					"rows_seen":received, "captured_total":expected, "elapsed_ms":started.elapsed().as_millis(),
					"snapshot_age_ms":snapshot_created.unwrap().elapsed().as_millis(), "published":published.load(Ordering::Acquire),
					"peak_retained_bytes":peak, "lease":value["lease"]})
				);
			}
			if request.cursor.is_none() {
				let actual: [u8; 32] = observed.clone().finalize().into();
				if value["inventory_complete"] != true
					|| received != expected
					|| Some(actual) != expected_digest
				{
					bail!("qualification full captured identity digest mismatch");
				}
				if published.load(Ordering::Acquire) == 0 {
					bail!("qualification publisher made no progress");
				}
				return Ok(());
			}
		}
	})();
	running.store(false, Ordering::Release);
	let writer_ok = writer.join().map(|result| result.is_ok()).unwrap_or(false);
	let refusal = result.as_ref().err().map(ToString::to_string);
	let reason =
		refusal.as_deref().map(|text| {
			[
		"inventory snapshot unavailable, expired or invalidated; restart from the first page",
		"inventory snapshot expired or invalidated; restart from the first page",
		"durable inventory observation deadline exceeded; no partial inventory returned",
		"durable inventory source time budget exceeded; no partial inventory returned",
		"captured inventory member changed; restart from the first page",
		"durable inventory metadata changed",
		"durable inventory original content changed; restart from the first page",
	].into_iter().find(|candidate| *candidate == text).unwrap_or("unclassified_refusal")
		});
	println!(
		"{}",
		json!({"benchmark":"private_real_cohort_full_walk", "phase":"complete", "accepted":result.is_ok() && writer_ok,
		"refusal_reason":reason, "writer_ok":writer_ok, "original_records":original_count, "captured_total":expected_count,
		"pages":pages, "rows_seen":received, "pending_polls":pending_polls, "elapsed_ms":started.elapsed().as_millis(),
		"snapshot_age_ms":snapshot_created.map(|created| created.elapsed().as_millis()), "configured_ttl_seconds":SNAPSHOT_TTL.as_secs(),
		"published":published.load(Ordering::Acquire), "peak_retained_bytes":peak, "first_observation":first_observation,
		"last_validation":last_validation, "full_identity_digest_verified":result.is_ok(), "expected_identity_sha256":expected_digest.map(|digest| digest.iter().map(|byte| format!("{byte:02x}")).collect::<String>()),
		"observed_identity_sha256":observed.finalize().iter().map(|byte| format!("{byte:02x}")).collect::<String>(), "next_cursor_is_null":request.cursor.is_none()})
	);
	assert!(
		writer_ok && result.is_ok(),
		"full real-cohort inventory walk refused; inspect aggregate result"
	);
}
