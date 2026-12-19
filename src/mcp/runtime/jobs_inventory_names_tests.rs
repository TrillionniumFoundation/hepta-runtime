// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
use super::*;

fn original_budget() -> Budget {
	Budget {
		started: Instant::now(),
		limits: InventoryLimits::default(),
	}
}

fn compact(mut values: Vec<String>) -> Names {
	values.sort_unstable();
	Names::from_sorted(
		values,
		&original_budget(),
		MAX_INVENTORY_RETAINED_BYTES,
		|_| Ok(()),
	)
	.unwrap()
}

#[test]
fn every_original_name_survives_and_keeps_its_byte_sort_position() {
	let mut expected = vec![
		".json",
		"a.json",
		"a-.json",
		"a0.json",
		"f.json",
		"ff--ff.json",
		"A.json",
		"UPPER_case.json",
		"bad name.json",
		"abc.json.json",
		"é.json",
		"ê.json",
		"😀.json",
		"😁.json",
		"a.\"quote.json",
	]
	.into_iter()
	.map(str::to_owned)
	.collect::<Vec<_>>();
	expected
		.extend((0..137).map(|index| format!("1a246a6cf{:02x}-774e-{:04x}.json", index, index)));
	expected.push(format!("{}.json", "nonhex".repeat(100)));
	expected.sort_unstable();
	let names = compact(expected.clone());
	assert_eq!(names.decoded().unwrap(), expected);
	let mut reader = names.reader();
	for index in (0..expected.len()).rev() {
		assert_eq!(reader.get(index).unwrap(), expected[index]);
		assert_eq!(names.find(&expected[index]).unwrap(), Some(index));
	}
	let mut finder = names.reader();
	for step in 0..expected.len() * 3 {
		let index = (step * 67) % expected.len();
		assert_eq!(finder.find(&expected[index]).unwrap(), Some(index));
	}
	for absent in [
		"",
		".jso",
		"0.json",
		"a00.json",
		"a.json.json",
		"zzz.json",
		"😂.json",
	] {
		assert_eq!(names.find(absent).unwrap(), None, "{absent}");
		assert_eq!(finder.find(absent).unwrap(), None, "{absent}");
	}
}

#[test]
fn block_boundaries_and_all_sequential_restart_positions_remain_exact() {
	let expected = (0..129)
		.map(|index| format!("1a246a6cf5a-774e-{index:04x}.json"))
		.collect::<Vec<_>>();
	let names = compact(expected.clone());
	for first in 0..expected.len() {
		let mut reader = names.reader();
		for (index, value) in expected.iter().enumerate().skip(first) {
			assert_eq!(reader.get(index).unwrap(), value);
		}
	}
	// A helper receives interleaved positions from the shared work counter.
	// Exercise short forward gaps, independent anchors and backward reuse.
	for stride in [2, 3, 4, 7, 31, 32, 33, 67] {
		for first in 0..33 {
			let mut reader = names.reader();
			for index in (first..expected.len()).step_by(stride) {
				assert_eq!(reader.get(index).unwrap(), expected[index]);
			}
			for index in (0..expected.len()).rev().step_by(stride) {
				assert_eq!(reader.get(index).unwrap(), expected[index]);
			}
		}
	}
	assert!(names.reader().get(names.len()).is_err());
}

#[test]
fn empty_membership_has_a_real_accounted_allocation_and_no_match() {
	let names = compact(Vec::new());
	assert_eq!(names.len(), 0);
	assert_eq!(names.decoded().unwrap(), Vec::<String>::new());
	assert_eq!(names.find("a.json").unwrap(), None);
	assert!(names.reader().get(0).is_err());
	assert!(Names::from_sorted(
		Vec::new(),
		&original_budget(),
		names.retained_bytes() - 1,
		|_| Ok(())
	)
	.is_err());
}

#[test]
fn construction_charges_old_and_new_allocations_before_publication() {
	let values = (0..129)
		.map(|index| format!("1a246a6cf5a-774e-{index:04x}.json"))
		.collect::<Vec<_>>();
	let mut charges = Vec::new();
	let limit = 64 * 1024;
	let names = Names::from_sorted(values.clone(), &original_budget(), limit, |bytes| {
		assert!(bytes <= limit);
		charges.push(bytes);
		Ok(())
	})
	.unwrap();
	assert_eq!(charges.last().copied(), Some(names.retained_bytes()));
	assert!(charges.iter().copied().max().unwrap() > names.retained_bytes());
	let constrained = values.clone();
	let original = constrained.iter().map(String::capacity).sum::<usize>()
		+ constrained.capacity() * std::mem::size_of::<String>()
		+ std::mem::size_of::<Vec<String>>();
	assert!(Names::from_sorted(constrained, &original_budget(), original - 1, |_| Ok(())).is_err());
	let result = Names::from_sorted(values, &original_budget(), limit, |_| {
		bail!("reservation rejected")
	});
	assert!(result
		.unwrap_err()
		.to_string()
		.contains("reservation rejected"));
}

#[test]
fn original_time_limit_applies_to_name_compaction_too() {
	let budget = Budget {
		started: Instant::now(),
		limits: InventoryLimits {
			time: Duration::ZERO,
			..InventoryLimits::default()
		},
	};
	let result = Names::from_sorted(
		vec!["a.json".into()],
		&budget,
		MAX_INVENTORY_RETAINED_BYTES,
		|_| Ok(()),
	);
	assert!(result.unwrap_err().is::<SourceTimeBudgetExceeded>());
}

#[test]
fn observed_cardinality_can_fit_with_both_original_digests_in_a_synthetic_corpus() {
	// Representation/byte bound control, not production-content or throughput
	// qualification. Selected public rows remain separately charged.
	const COUNT: usize = 450_308;
	let values = (0..COUNT)
		.map(|index| {
			format!(
				"{:x}-774e-{:x}.json",
				0x1a246a6cf5au64 + index as u64,
				0x6000 + index
			)
			.into_boxed_str()
			.into_string()
		})
		.collect::<Vec<_>>();
	let old_minimum = MAX_INVENTORY_RETAINED_BYTES / (std::mem::size_of::<String>() + 64 + 6);
	assert!(COUNT > old_minimum);
	assert!(COUNT <= InventoryLimits::default().records);
	let names = compact(values);
	assert_eq!(names.len(), COUNT);
	assert_eq!(std::mem::size_of::<RecordProof>(), 64);
	assert!(
		names.retained_bytes() + COUNT * std::mem::size_of::<RecordProof>()
			< MAX_INVENTORY_RETAINED_BYTES
	);
	assert!(names.retained_bytes() < COUNT * 9);
	let mut reader = names.reader();
	for index in [0, 31, 32, 65_535, COUNT - 1] {
		let name = format!(
			"{:x}-774e-{:x}.json",
			0x1a246a6cf5au64 + index as u64,
			0x6000 + index
		);
		assert_eq!(reader.get(index).unwrap(), name);
		assert_eq!(names.find(&name).unwrap(), Some(index));
	}
}
