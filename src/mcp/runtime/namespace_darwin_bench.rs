// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Disposable native APFS archive-member observation benchmark; no historical ledger is read.
use super::*;
use std::time::Instant;

fn cpu_seconds() -> f64 {
	let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
	assert_eq!(unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) }, 0);
	usage.ru_utime.tv_sec as f64
		+ usage.ru_utime.tv_usec as f64 / 1_000_000.0
		+ usage.ru_stime.tv_sec as f64
		+ usage.ru_stime.tv_usec as f64 / 1_000_000.0
}

#[test]
#[ignore = "native APFS directory-namespace benchmark; never reads or changes live request archives"]
fn archive_member_namespace_benchmark() {
	let root = tempfile::tempdir().unwrap();
	let records = 16384;
	let observations = 64;
	for index in 0..records {
		std::fs::write(
			root.path().join(format!("fixture-{index:08}.json")),
			b"fixture",
		)
		.unwrap();
	}
	let directory = File::open(root.path()).unwrap();
	let initial = version(&directory).unwrap();
	for repetition in 0..3 {
		let before = cpu_seconds();
		let started = Instant::now();
		for _ in 0..observations {
			assert_eq!(version(&directory).unwrap(), initial);
		}
		println!(
			"APFS_ARCHIVE_NAMESPACE_BENCH {}",
			serde_json::json!({
				"records":records,"observations":observations,"repetition":repetition,
				"wall_seconds":started.elapsed().as_secs_f64(),"cpu_seconds":cpu_seconds()-before,
				"epoch":format!("{initial:?}"),"payload_authority":false,"remote_effects":0
			})
		);
	}
}
