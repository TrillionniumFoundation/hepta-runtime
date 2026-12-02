// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Primitive parity, signed-zero and first-index boundary controls for the new family.

use super::*;

fn model() -> Model {
	let mut network = Network {
		w1: vec![vec![0.; 85]; 48],
		b1: vec![0.; 48],
		w2: vec![vec![0.; 48]; 4],
		b2: vec![0.125, -0.0625, 0.03125, -0.125],
	};
	for (index, (weights, bias)) in network.w1.iter_mut().zip(&mut network.b1).enumerate() {
		weights[index % 85] = (index as f64 - 24.) / 128.;
		weights[83] = (index as f64 - 23.) / 256.;
		*bias = (index as f64 - 17.) / 512.;
	}
	for (head, weights) in network.w2.iter_mut().enumerate() {
		for (index, value) in weights.iter_mut().enumerate() {
			*value = ((index + head * 7) % 17) as f64 / 128. - 0.0625;
		}
	}
	Model { network }
}

fn full_hidden(network: &Network, input: &[f64; 85]) -> [f64; 48] {
	std::array::from_fn(|index| (dot(&network.w1[index], input) + network.b1[index]).tanh())
}

#[test]
fn sparse_hidden_matches_full85_fold_with_finite_omitted_features() {
	let mut row = [0.; 85];
	row[83] = KAPPA;
	for bank7 in [
		-0.,
		0.,
		0.25,
		0.5,
		0.5000000000000001,
		1.,
		1.0000000000000002,
	] {
		let mut features: [f64; 85] = std::array::from_fn(|index| {
			if index % 2 == 0 {
				-(index as f64) * 1e100
			} else {
				(index as f64) * 1e100
			}
		});
		features[83] = bank7;
		let expected_dot = dot(&row, &features);
		let expected_affine = expected_dot + -1.;
		let expected_hidden = expected_affine.tanh();
		let mut counts = Counters::default();
		let actual = common_hidden(bank7, &mut counts).unwrap();
		assert_eq!(actual.dot.to_bits(), expected_dot.to_bits());
		assert_eq!(actual.affine.to_bits(), expected_affine.to_bits());
		assert_eq!(actual.hidden.to_bits(), expected_hidden.to_bits());
		assert_eq!(counts.hidden_dot_requested, 1);
		assert_eq!(counts.hidden_dot_returned, 1);
		assert_eq!(counts.hidden_affine_additions, 1);
		assert_eq!(counts.tanh_requested, 1);
		assert_eq!(counts.tanh_returned, 1);
		assert_eq!(counts.head_dot_requested, 0);
	}
}

#[test]
fn partial_readouts_match_the_full_edited_body_and_original_fold() {
	let baseline = model();
	let input: [f64; 85] = std::array::from_fn(|index| (index as f64 - 40.) / 128.);
	let before_hidden = full_hidden(&baseline.network, &input);
	let mut counts = Counters::default();
	let family = baseline.family(17, 0.0625, &mut counts).unwrap();
	let common = common_hidden(input[83], &mut counts).unwrap();
	let partial = baseline
		.readouts(&family, &before_hidden, common.hidden, &mut counts)
		.unwrap();
	let mut edited = baseline.network.clone();
	edited.w1[17].fill(0.);
	edited.w1[17][83] = KAPPA;
	edited.b1[17] = -1.;
	edited.w2[3].fill(0.);
	edited.w2[3][17] = BELIEF_SCALE;
	edited.b2[3] = 0.;
	edited.b2[..3].copy_from_slice(&family.q_bias());
	let after_hidden = full_hidden(&edited, &input);
	for (index, (before, after)) in before_hidden.iter().zip(&after_hidden).enumerate() {
		if index == family.row() {
			assert_eq!(after.to_bits(), common.hidden.to_bits());
		} else {
			assert_eq!(before.to_bits(), after.to_bits());
		}
	}
	let expected_heads: [f64; 4] =
		std::array::from_fn(|index| dot(&edited.w2[index], &after_hidden) + edited.b2[index]);
	let expected_before: [f64; 4] = std::array::from_fn(|index| {
		dot(&baseline.network.w2[index], &before_hidden) + baseline.network.b2[index]
	});
	for (actual, expected) in partial.candidate_heads.iter().zip(expected_heads) {
		assert_eq!(actual.to_bits(), expected.to_bits());
	}
	for (actual, expected) in partial.before_heads.iter().zip(expected_before) {
		assert_eq!(actual.to_bits(), expected.to_bits());
	}
	assert_eq!(counts.head_dot_requested, 8);
	assert_eq!(counts.head_dot_returned, 8);
	assert_eq!(counts.head_bias_additions, 8);
	assert_eq!(counts.parameter_bias_additions, 3);
	assert_eq!(counts.sigmoid_requested, 2);
	assert_eq!(counts.sigmoid_returned, 2);
	let dots: [f64; 3] = partial.candidate_dots[..3].try_into().unwrap();
	let (realized_heads, realized_scores) = baseline
		.realize_bias(&family, &dots, partial.candidate_heads[3], &mut counts)
		.unwrap();
	for (actual, expected) in realized_heads.iter().zip(partial.candidate_heads) {
		assert_eq!(actual.to_bits(), expected.to_bits());
	}
	for (actual, expected) in realized_scores.iter().zip(partial.candidate_scores) {
		assert_eq!(actual.to_bits(), expected.to_bits());
	}
	assert_eq!(counts.head_dot_requested, 8);
	assert_eq!(counts.head_bias_additions, 11);
	assert_eq!(counts.sigmoid_requested, 3);
}

#[test]
fn common_bias_can_collapse_a_continuation_tie_in_actual_binary64() {
	let mut baseline = model();
	baseline.network.b2[..3].fill(0.);
	let dots = [0., 2_f64.powi(-57), -1.];
	let legal = [true; 6];
	let mut counts = Counters::default();
	let unshifted = baseline.family(0, 0., &mut counts).unwrap();
	let shifted = baseline.family(0, BETA_LIMIT, &mut counts).unwrap();
	let (_, before) = baseline
		.realize_bias(&unshifted, &dots, 0., &mut counts)
		.unwrap();
	let (_, after) = baseline
		.realize_bias(&shifted, &dots, 0., &mut counts)
		.unwrap();
	assert_eq!(action(&before, &legal).unwrap(), 2);
	assert_eq!(after[1].to_bits(), after[2].to_bits());
	assert_eq!(action(&after, &legal).unwrap(), 1);
	assert_eq!(counts.head_dot_requested, 0);
}

#[test]
fn invalid_inputs_do_not_silently_consume_hidden_or_head_calculations() {
	let baseline = model();
	let mut counts = Counters::default();
	assert!(baseline.family(48, 0., &mut counts).is_err());
	assert!(baseline
		.family(0, BETA_LIMIT + f64::EPSILON, &mut counts)
		.is_err());
	assert_eq!(counts.parameter_bias_additions, 0);
	assert!(common_hidden(f64::NAN, &mut counts).is_err());
	assert!(common_hidden(-0.25, &mut counts).is_err());
	assert_eq!(counts.hidden_dot_requested, 0);
	let family = baseline.family(0, 0., &mut counts).unwrap();
	let mut hidden = [0.; 48];
	hidden[2] = f64::INFINITY;
	assert!(baseline
		.readouts(&family, &hidden, 0., &mut counts)
		.is_err());
	assert_eq!(counts.head_dot_requested, 0);
	assert!(action(&[0.; 6], &[true, true, true, true, false, true]).is_err());
	assert!(action(&[f64::NAN; 6], &[true; 6]).is_err());
}

#[test]
fn finite_overflow_preserves_the_requested_and_returned_primitive_prefix() {
	let mut counts = Counters::default();
	assert!(common_hidden(f64::MAX, &mut counts).is_err());
	assert_eq!(counts.hidden_dot_requested, 1);
	assert_eq!(counts.hidden_dot_returned, 1);
	assert_eq!(counts.hidden_affine_additions, 0);
	assert_eq!(counts.tanh_requested, 0);
}
