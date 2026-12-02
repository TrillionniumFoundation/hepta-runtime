// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Complete no-watch validation must bind the bytes actually read without re-encoding them.
use super::*;
use std::time::Instant;

fn original(id: &str, key: &str, payload: String) -> JobRecord {
	serde_json::from_value(json!({
		"id":id,"host":"main","ssh_target":"never-connect.invalid",
		"unit":"fixture-unit","remote_job_dir":"/never-launch/fixture",
		"executable":"/usr/bin/true","args":[payload],"cwd":null,"env_keys":[],
		"created_unix_ms":1,"idempotency_key":key,"request_fingerprint":7,
		"request_digest":"a".repeat(64),"launch_state":"launched"
	}))
	.unwrap()
}

#[test]
fn no_watch_fingerprint_binds_complete_raw_bytes_even_when_decoded_fields_are_equal() {
	let root = tempfile::tempdir().unwrap();
	let record = original("first", "first-key", "escaped \"source\"\n".repeat(32));
	let path = root.path().join("first.json");
	save_record_at(&path, &record).unwrap();
	let (before, first) = scan_registry_records(root.path(), "main", "first-key", true).unwrap();
	let mut bytes = std::fs::read(&path).unwrap();
	bytes.insert(0, b' ');
	std::fs::write(&path, &bytes).unwrap();
	let (after, second) = scan_registry_records(root.path(), "main", "first-key", true).unwrap();
	assert_eq!(before, Some(record));
	assert_eq!(before, after);
	assert_ne!(
		first, second,
		"a no-watch fence must compare all verified source bytes"
	);
}

#[test]
fn no_watch_raw_digest_keeps_unselected_schema_and_duplicate_owner_refusals() {
	let root = tempfile::tempdir().unwrap();
	let first = original("first", "selected-key", "selected original".to_owned());
	let second = original(
		"second",
		"unrelated-key",
		"large unrelated source".repeat(2048),
	);
	let first_path = root.path().join("first.json");
	let second_path = root.path().join("second.json");
	save_record_at(&first_path, &first).unwrap();
	save_record_at(&second_path, &second).unwrap();
	for key in ["selected-key", "absent-key"] {
		let result = scan_registry_records(root.path(), "main", key, true).unwrap();
		assert_eq!(result.0.is_some(), key == "selected-key");
	}
	let mut invalid = serde_json::to_value(&second).unwrap();
	invalid["args"] = json!(["valid prefix", false]);
	std::fs::write(&second_path, serde_json::to_vec(&invalid).unwrap()).unwrap();
	for key in ["selected-key", "absent-key"] {
		assert!(scan_registry_records(root.path(), "main", key, true).is_err());
	}
	let mut duplicate = second;
	duplicate.idempotency_key = first.idempotency_key.clone();
	save_record_at(&second_path, &duplicate).unwrap();
	let error = scan_registry_records(root.path(), "main", "selected-key", true)
		.unwrap_err()
		.to_string();
	assert!(
		error.contains("duplicate original idempotency binding"),
		"{error}"
	);
}

fn cpu_seconds() -> f64 {
	let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
	assert_eq!(unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) }, 0);
	usage.ru_utime.tv_sec as f64
		+ usage.ru_utime.tv_usec as f64 / 1_000_000.0
		+ usage.ru_stime.tv_sec as f64
		+ usage.ru_stime.tv_usec as f64 / 1_000_000.0
}

#[test]
#[ignore = "isolated no-watch double-scan large-receipt CPU benchmark; zero remote effects"]
fn large_receipt_no_watch_benchmark() {
	let root = tempfile::tempdir().unwrap();
	let records = 1024;
	// Quoted multiline source resembles retained explicit Python/shell argv.
	// The small plain suffix also exercises strings borrowed without decoding.
	let payload = "def task():\n    return {\"source\": \"bounded fixture\"}\n".repeat(576);
	let mut total_bytes = 0u64;
	for index in 0..records {
		let record = original(
			&format!("fixture-{index:05}"),
			&format!("key-{index:05}"),
			payload.clone(),
		);
		let path = root.path().join(format!("{}.json", record.id));
		save_record_at(&path, &record).unwrap();
		total_bytes += std::fs::metadata(path).unwrap().len();
	}
	for repetition in 0..3 {
		for key in ["key-01023", "absent-key"] {
			let cache = Mutex::new(ReuseHitCache::default());
			let before = cpu_seconds();
			let started = Instant::now();
			let result = find_idempotent_in_with_probe(
				root.path(),
				"main",
				key,
				&cache,
				|directory| {
					let mut epoch = registry_epoch(directory)?;
					epoch.content = None;
					Ok(epoch)
				},
				|| {},
			)
			.unwrap();
			assert_eq!(result.is_some(), key != "absent-key");
			println!(
				"NO_WATCH_LARGE_RECEIPT_BENCH {}",
				json!({"records":records,"source_bytes":total_bytes,"repetition":repetition,
					"key_kind":if result.is_some(){"positive"}else{"absent"},
					"wall_seconds":started.elapsed().as_secs_f64(),
					"cpu_seconds":cpu_seconds()-before,"remote_effects":0})
			);
		}
	}
}
