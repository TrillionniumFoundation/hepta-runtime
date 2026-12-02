// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Synthetic controls only. No private checkpoint, cache or original score payload.
use super::*;

fn labels(values: &[i64]) -> Vec<u8> {
	values
		.iter()
		.flat_map(|value| value.to_le_bytes())
		.collect()
}

fn uniform_expected() -> [metrics::Group; 3] {
	[metrics::Group {
		n: 1,
		correct: 0,
		nll: 72.0f32.ln(),
		top1: 0.0,
	}; 3]
}

#[test]
fn finite_f32_bytes_preserve_signed_zero_and_subnormal() {
	let input = [0.0, -0.0, f32::from_bits(1), -f32::from_bits(1), 1.0];
	let bytes = encode_f32(&input).unwrap();
	let output = decode_f32(&bytes).unwrap();
	assert_eq!(
		input.map(f32::to_bits).as_slice(),
		output.iter().map(|x| x.to_bits()).collect::<Vec<_>>()
	);
}

#[test]
fn nonfinite_and_truncated_f32_storage_is_rejected() {
	assert!(decode_f32(&[0; 3]).is_err());
	assert!(decode_f32(&f32::INFINITY.to_le_bytes()).is_err());
	assert!(encode_f32(&[f32::NAN]).is_err());
}

#[test]
fn normalization_has_finite_epsilon_and_no_overflow_acceptance() {
	assert_eq!(normalize_f32(&[3.0, 4.0], 2).unwrap(), vec![0.6, 0.8]);
	assert_eq!(
		normalize_f32(&[0.0, -0.0], 2).unwrap()[1].to_bits(),
		(-0.0f32).to_bits()
	);
	assert!(normalize_f32(&[f32::MAX, f32::MAX], 2).is_err());
	assert!(normalize_f32(&[1.0], 0).is_err());
}

#[test]
fn selected_head_projects_in_native_output_input_layout() {
	let mut head = vec![0.0; profile::HEAD_WORDS];
	head[0] = 1.0;
	head[profile::WIDTH + 1] = 1.0;
	let mut row = vec![0.0; profile::WIDTH];
	row[0] = 3.0;
	row[1] = 4.0;
	let projected = project(&row, &head).unwrap();
	assert_eq!(&projected[..2], &[0.6, 0.8]);
	assert!(projected[2..].iter().all(|x| *x == 0.0));
}

#[test]
fn similarity_preserves_text_order_and_post_dot_scale() {
	let mut query = vec![0.0; profile::EMBED];
	query[0] = 1.0;
	let mut text = vec![0.0; profile::TEXT_ROWS * profile::EMBED];
	text[profile::EMBED] = -1.0;
	text[2 * profile::EMBED] = 0.5;
	let output = similarity(&query, &text).unwrap();
	assert_eq!(&output[..3], &[0.0, -12.0, 6.0]);
	assert_eq!(output.len(), 72);
}

#[test]
fn target_rotation_and_future_exclusion_have_closed_boundaries() {
	for (label, target, group) in [
		(0, 1, Some(1)),
		(5, 0, Some(1)),
		(23, 18, Some(1)),
		(24, 25, Some(0)),
		(29, 24, Some(0)),
		(30, 30, None),
		(35, 35, None),
		(36, 36, Some(2)),
		(71, 71, Some(2)),
	] {
		assert_eq!(metrics::target_and_group(label).unwrap(), (target, group));
	}
	assert!(metrics::target_and_group(-1).is_err());
	assert!(metrics::target_and_group(72).is_err());
}

#[test]
fn first_argmax_ties_are_not_last_index_or_nan() {
	assert_eq!(metrics::first_argmax(&[1.0, 1.0, -1.0]).unwrap(), 0);
	assert_eq!(metrics::first_argmax(&[-0.0, 0.0]).unwrap(), 0);
	assert!(metrics::first_argmax(&[1.0, f32::NAN]).is_err());
}

#[test]
fn reductions_remain_f32_and_cross_entropy_is_shift_stable() {
	assert_eq!(
		metrics::sum_f32(&[16_777_216.0, 1.0, -16_777_216.0, 1.0]).unwrap(),
		1.0
	);
	assert!(metrics::sum_f32(&[f32::MAX, f32::MAX]).is_err());
	let plain = metrics::cross_entropy_f32(&[0.0; 72], 31).unwrap();
	let shifted = metrics::cross_entropy_f32(&[1000.0; 72], 31).unwrap();
	assert_eq!(plain.to_bits(), 72.0f32.ln().to_bits());
	assert_eq!(plain.to_bits(), shifted.to_bits());
}

#[test]
fn complete_score_comparison_counts_future_without_quality_loss() {
	let scores = vec![0.0; 4 * 72];
	let observed = metrics::observe(
		&scores,
		&labels(&[24, 0, 36, 30]),
		&scores,
		4,
		uniform_expected(),
		1,
	)
	.unwrap();
	assert!(observed.passed);
	assert_eq!(observed.excluded_future_rows, 1);
	assert_eq!(observed.groups.map(|group| group.n), [1, 1, 1]);
	assert_eq!(observed.max_logit_error, 0.0);
}

#[test]
fn a_small_logit_change_does_not_excuse_an_argmax_change() {
	let scores = vec![0.0; 3 * 72];
	let mut candidate = scores.clone();
	candidate[25] = 0.000001;
	let observed = metrics::observe(
		&candidate,
		&labels(&[24, 0, 36]),
		&scores,
		3,
		uniform_expected(),
		0,
	)
	.unwrap();
	assert!(observed.max_logit_error < metrics::LOGIT_TOLERANCE);
	assert_eq!(observed.argmax_mismatches, 1);
	assert!(!observed.passed);
}

#[test]
fn metric_gate_and_label_extent_are_independent_of_logit_parity() {
	let scores = vec![0.0; 3 * 72];
	let mut expected = uniform_expected();
	expected[2].nll += 0.01;
	let observed =
		metrics::observe(&scores, &labels(&[24, 0, 36]), &scores, 3, expected, 0).unwrap();
	assert_eq!(observed.max_logit_error, 0.0);
	assert_eq!(observed.argmax_mismatches, 0);
	assert!(!observed.passed);
	assert!(metrics::observe(
		&scores,
		&labels(&[24, 0, 72]),
		&scores,
		3,
		uniform_expected(),
		0
	)
	.is_err());
}

#[test]
fn fixed_packet_and_kernel_bind_reject_uncommitted_inputs() {
	assert!(profile::validate(&[]).is_err());
	let mut fake = vec![0; profile::PACKET_BYTES];
	fake[..8].copy_from_slice(b"AVHEADP1");
	assert!(profile::validate(&fake).is_err());
	assert!(bind(&fake, &vec![0.0; profile::HEAD_WORDS], false).is_err());
	fake[..profile::HEADER_BYTES].copy_from_slice(&profile::header().unwrap());
	assert!(
		matches!(profile::validate(&fake), Err(error) if error.contains("selected_head_256x96"))
	);
}

#[test]
fn the_last_excluded_row_score_is_still_compared() {
	let reference = vec![0.0; 4 * 72];
	let mut scores = reference.clone();
	scores[4 * 72 - 1] = -0.001;
	let observed = metrics::observe(
		&scores,
		&labels(&[24, 0, 36, 30]),
		&reference,
		4,
		uniform_expected(),
		1,
	)
	.unwrap();
	assert_eq!(observed.argmax_mismatches, 0);
	assert!(observed.max_logit_error > metrics::LOGIT_TOLERANCE);
	assert!(!observed.passed);
}
