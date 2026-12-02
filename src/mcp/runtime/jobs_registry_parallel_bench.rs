// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Explicit synthetic ABBA. Both passes reopen and validate every original file.
use super::*;

#[test]
#[ignore = "explicit 55k-record Darwin ABBA performance fixture"]
fn original_registry_full_validation_abba() {
	const RECORDS: usize = 54_974;
	const SELECTED: &str = "synthetic-selected";
	let root = tempfile::tempdir().unwrap();
	let mut fixture_bytes = 0;
	for index in 0..RECORDS {
		let id = format!("fixture-row-{index:05}");
		let key = if index == 12_345 {
			SELECTED.to_owned()
		} else {
			format!("fixture-key-{index:05}")
		};
		let payload = "escaped \"fixture\"\n".repeat(29 + (index * 73 % 257));
		let bytes = serde_json::to_vec(&record(&id, &key, &payload)).unwrap();
		std::fs::write(root.path().join(format!("{id}.json")), &bytes).unwrap();
		fixture_bytes += bytes.len();
	}
	let four = fixture_pool(4);
	let eight = fixture_pool(8);
	let mut reference = None;
	let mut measurements = Vec::new();
	for (block, width) in [
		("serial_vs_four", 1),
		("serial_vs_four", 4),
		("serial_vs_four", 4),
		("serial_vs_four", 1),
		("four_vs_eight", 4),
		("four_vs_eight", 8),
		("four_vs_eight", 8),
		("four_vs_eight", 4),
	] {
		let begin = std::time::Instant::now();
		let mut passes_ns = Vec::new();
		for _ in 0..2 {
			let pass = std::time::Instant::now();
			let outcome = match width {
				1 => scan_registry_records_observed_serial(
					root.path(),
					"main",
					SELECTED,
					true,
					&mut [],
				),
				4 => scan_with_pool(root.path(), "main", SELECTED, true, &mut [], &four),
				8 => scan_with_pool(root.path(), "main", SELECTED, true, &mut [], &eight),
				_ => unreachable!(),
			}
			.unwrap();
			passes_ns.push(pass.elapsed().as_nanos() as u64);
			assert_eq!(outcome.0.as_ref().unwrap().id, "fixture-row-12345");
			assert!(outcome.1.is_some());
			assert_eq!(&outcome, reference.get_or_insert_with(|| outcome.clone()));
		}
		let measurement = json!({
			"block": block, "readers": width, "passes_ns": passes_ns,
			"two_pass_wall_ns": begin.elapsed().as_nanos() as u64,
		});
		println!("REGISTRY_ABBA_SAMPLE {measurement}");
		measurements.push(measurement);
	}
	println!(
		"REGISTRY_ABBA_RESULT {}",
		json!({
			"fixture_records": RECORDS, "fixture_bytes": fixture_bytes,
			"full_validated_passes_per_sample": 2, "all_selection_and_raw_digests_equal": true,
			"synthetic_new_disposable_files": true, "controlled_cold_cache": false,
			"measurements": measurements,
		})
	);
}
