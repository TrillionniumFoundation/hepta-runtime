// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0

use super::*;

fn fixture(near_orthogonal: bool) -> packet::Inputs {
	let mut hidden = vec![0_u32; semantic::HEADS * semantic::WIDTH];
	for row in 0..semantic::ROWS {
		let at = (row * semantic::OPTIONS + 1) * semantic::WIDTH;
		hidden[at] = if near_orthogonal {
			(1_f32 / 4096.0).to_bits()
		} else {
			1_f32.to_bits()
		};
		if near_orthogonal {
			hidden[at + 1] = 1_f32.to_bits();
		}
	}
	let mut base = vec![0_u32; semantic::WIDTH];
	base[0] = 1_f32.to_bits();
	packet::Inputs {
		hidden,
		targets: vec![0; semantic::ROWS],
		base_weight: base.clone(),
		base_bias: 0,
		parent_a: vec![0; semantic::WIDTH],
		fixed_b: 1_f32.to_bits(),
		parent_merged_head: base,
		frozen_merged_first_layer: vec![1_f32.to_bits(); semantic::FIRST_LAYER_WORDS],
		frozen_merged_act: vec![1_f32.to_bits(); semantic::ACT_WORDS],
	}
}

#[test]
fn actual_baseline_at_upper_is_required_for_raw_accuracy_exclusion() {
	let excluded = measure(&fixture(false), Instant::now() + Duration::from_secs(30)).unwrap();
	assert!(matches!(
		excluded.conclusion,
		Conclusion::NativeNestedF32CapacityExcluded
	));
	assert_eq!(
		excluded
			.native_parent_baseline
			.as_ref()
			.unwrap()
			.correct_count,
		0
	);
	assert_eq!(
		excluded
			.capacity_screen
			.as_ref()
			.unwrap()
			.optimistic_training32_argmax_correct_upper,
		0
	);
	assert!(excluded.raw_accuracy_strict_improvement_excluded);
	let ceiling = measure(&fixture(true), Instant::now() + Duration::from_secs(30)).unwrap();
	assert!(matches!(ceiling.conclusion, Conclusion::RawAccuracyCeiling));
	assert_eq!(
		ceiling
			.native_parent_baseline
			.as_ref()
			.unwrap()
			.correct_count,
		0
	);
	assert_eq!(
		ceiling
			.capacity_screen
			.as_ref()
			.unwrap()
			.optimistic_training32_argmax_correct_upper,
		32
	);
	assert!(!ceiling.raw_accuracy_strict_improvement_excluded);
	for report in [&excluded, &ceiling] {
		assert!(
			!report.pair_gap_loss_improvement_excluded
				&& !report.brier_or_calibration_improvement_excluded
				&& !report.ndu_or_economic_improvement_excluded
		);
	}
}

#[test]
fn domain_and_overflow_premise_refusals_are_not_capacity_exclusion() {
	let mut invalid = fixture(false);
	invalid.hidden[0] = 1;
	let domain = measure(&invalid, Instant::now() + Duration::from_secs(30)).unwrap();
	assert!(matches!(domain.conclusion, Conclusion::IneligibleDomain));
	assert!(domain.capacity_screen.is_none() && domain.native_parent_baseline.is_none());
	assert!(!domain.raw_accuracy_strict_improvement_excluded);
	let mut overflow = fixture(false);
	for row in 0..semantic::ROWS {
		overflow.hidden[(row * semantic::OPTIONS + 1) * semantic::WIDTH] = 0x7f00_0000;
	}
	let report = measure(&overflow, Instant::now() + Duration::from_secs(30)).unwrap();
	assert!(matches!(
		report.conclusion,
		Conclusion::InconclusiveOverflow
	));
	assert!(
		report
			.capacity_screen
			.as_ref()
			.unwrap()
			.inconclusive_overflow_pairs
			> 0
	);
	assert!(
		report.native_parent_baseline.is_none() && !report.raw_accuracy_strict_improvement_excluded
	);
}
