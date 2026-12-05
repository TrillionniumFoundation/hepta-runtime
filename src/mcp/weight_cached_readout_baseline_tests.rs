// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0

use super::*;
use std::time::Duration;

#[test]
fn parent_branch_matches_the_existing_complete_numerical_kernel() {
	let mut hidden = vec![0_u32; semantic::HEADS * semantic::WIDTH];
	for (head, row) in hidden.chunks_exact_mut(semantic::WIDTH).enumerate() {
		row[0] = ((head % semantic::OPTIONS) as f32 * 0.125).to_bits();
		row[1] = (-0.5_f32).to_bits();
	}
	let targets = vec![0_u8; semantic::ROWS];
	let mut base = vec![0_u32; semantic::WIDTH];
	base[0] = 1_f32.to_bits();
	let mut parent_a = vec![0_u32; semantic::WIDTH];
	parent_a[1] = 0.25_f32.to_bits();
	let mut candidate_a = parent_a.clone();
	candidate_a[0] = (1_f32 / 4096.0).to_bits();
	let fixed_b = 0.5_f32.to_bits();
	let bias = (-0.25_f32).to_bits();
	let merged = base
		.iter()
		.zip(&parent_a)
		.map(|(w, a)| {
			semantic::software_add(*w, semantic::software_mul(fixed_b, *a).unwrap()).unwrap()
		})
		.collect::<Vec<_>>();
	let mut first = vec![0_u32; semantic::FIRST_LAYER_WORDS];
	first[0] = 1_f32.to_bits();
	let mut act = vec![0_u32; semantic::ACT_WORDS];
	act[0] = 1_f32.to_bits();
	let input = capacity::Input {
		hidden: &hidden,
		targets: &targets,
		base_weight: &base,
		base_bias: bias,
		parent_a: &parent_a,
		fixed_b,
		parent_merged_head: &merged,
	};
	let deadline = Instant::now() + Duration::from_secs(30);
	let observed = evaluate(&input, deadline).unwrap();
	let original = semantic::evaluate(
		&semantic::Packet {
			hidden: &hidden,
			targets: &targets,
			base_weight: &base,
			base_bias: bias,
			parent_a: &parent_a,
			candidate_a: &candidate_a,
			fixed_b,
			parent_merged_head: &merged,
			frozen_merged_first_layer: &first,
			frozen_merged_act: &act,
		},
		deadline,
	)
	.unwrap();
	assert_eq!(
		observed.logits_bits,
		original.software_f32_before_logits_bits
	);
	assert_eq!(observed.correct_count, original.software_f32_before_correct);
	assert!(!observed.candidate_logits_computed && !observed.torch_hip_equivalence_claimed);
}

#[test]
fn equal_and_signed_zero_logits_keep_the_first_class() {
	let mut logits = vec![0_u32; semantic::HEADS];
	for row in logits.chunks_exact_mut(semantic::OPTIONS) {
		row[0] = 0x8000_0000;
	}
	let (predictions, correct) = classify(&logits, &[0; semantic::ROWS]).unwrap();
	assert_eq!(predictions, vec![0; semantic::ROWS]);
	assert_eq!(correct, (0..semantic::ROWS).collect::<Vec<_>>());
	logits[1] = 1_f32.to_bits();
	let (predictions, correct) = classify(&logits, &[0; semantic::ROWS]).unwrap();
	assert_eq!(predictions[0], 1);
	assert_eq!(correct.len(), semantic::ROWS - 1);
	logits[2] = 0x7fc0_0000;
	assert!(classify(&logits, &[0; semantic::ROWS]).is_err());
}

#[test]
fn missing_geometry_and_expired_deadline_never_produce_a_baseline() {
	let input = capacity::Input {
		hidden: &[],
		targets: &[],
		base_weight: &[],
		base_bias: 0,
		parent_a: &[],
		fixed_b: 0,
		parent_merged_head: &[],
	};
	assert!(evaluate(&input, Instant::now() + Duration::from_secs(1)).is_err());
	assert!(evaluate(&input, Instant::now() - Duration::from_secs(1)).is_err());
}
