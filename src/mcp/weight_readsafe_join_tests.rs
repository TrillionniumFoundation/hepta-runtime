// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Exact sign, tie, rounding-envelope and incomplete-join counterexamples.

use super::*;

fn budget() -> Budget {
	Budget::new(16384, 1_000_000, Duration::from_secs(5))
}

fn row(scores: [f64; 6], legal: [bool; 6]) -> NativePolicyRow {
	let mut hidden = [0_u64; 49];
	hidden[0] = 1_f64.to_bits();
	hidden[48] = 1_f64.to_bits();
	let action = (0..6)
		.filter(|index| legal[*index])
		.fold(None, |best, index| {
			if best.is_none_or(|old: usize| scores[index] > scores[old]) {
				Some(index)
			} else {
				best
			}
		})
		.unwrap();
	NativePolicyRow {
		source_row: 0,
		state: core::State {
			tick: 0,
			budget: 2,
			pending: None,
			broken: false,
			last_symbol: -1,
			last_reliability: 0.,
			history: vec![],
			elapsed: 0.,
			charges: 0.,
			terminal: false,
			submitted: None,
		},
		state_key_hex: "literal".into(),
		state_sha256: "0".repeat(64),
		legal,
		hidden_words: hidden,
		hidden_f64_le_hex: hex_words(&hidden),
		hidden_sha256: "1".repeat(64),
		score_words: scores.map(f64::to_bits),
		scores_f64_le_hex: hex_words(&scores.map(f64::to_bits)),
		actual_policy_action: action,
	}
}

#[test]
fn ordered_rounding_envelope_retains_the_half_subnormal_term_exactly() {
	let mut b = budget();
	let actual = error_bound(&Rational::integer(0), &mut b).unwrap();
	let denominator = num_bigint::BigInt::from((1_u64 << 53) - 97) << 1022;
	let expected = Rational::parse(
		&RationalHex {
			numerator_hex: "61".into(),
			denominator_hex: format!("{denominator:x}"),
		},
		4096,
		&mut b,
	)
	.unwrap();
	assert_eq!(actual, expected);
	assert!(!actual.is_zero());
	assert!(error_bound(&Rational::integer(-1), &mut b).is_err());
}

#[test]
fn exact_division_normalizes_signs_and_rejects_zero() {
	let mut b = budget();
	assert_eq!(
		Rational::integer(-6)
			.divide(&Rational::integer(-3), &mut b)
			.unwrap(),
		Rational::integer(2)
	);
	assert_eq!(
		Rational::integer(6)
			.divide(&Rational::integer(-3), &mut b)
			.unwrap(),
		Rational::integer(-2)
	);
	assert!(Rational::integer(1)
		.divide(&Rational::integer(0), &mut b)
		.is_err());
}

#[test]
fn forbidden_read_uses_negative_hidden_including_negative_zero_words() {
	let mut b = budget();
	let old = row([0., 2., 1., -1., 0.5, -0.5], [true; 6]);
	let anchor = vec![Rational::integer(0); 49];
	let epsilon = Rational::power_of_two(-3, &mut b).unwrap();
	let (a, rhs) = state_halfspace(
		10,
		&old,
		&anchor,
		&[false, true, false, false, false, false],
		&epsilon,
		&Rational::integer(4),
		&mut b,
	)
	.unwrap()
	.unwrap();
	assert_eq!(a[0], (-1_f64).to_bits());
	assert_eq!(a[1], (-0_f64).to_bits());
	assert_eq!(a[48], (-1_f64).to_bits());
	let expected = Rational::parse(
		&RationalHex {
			numerator_hex: "-1dfffffffff".into(),
			denominator_hex: "10000000000".into(),
		},
		4096,
		&mut b,
	)
	.unwrap();
	// -2 + 1/8 + 2^-40 = -(15 * 2^37 - 1) / 2^40.
	assert_eq!(rhs, expected);
}

#[test]
fn forced_read_and_fixed_state_one_use_distinct_prespecified_strict_margins() {
	let mut b = budget();
	let old = row([0., 2., 3., -1., 0.5, -0.5], [true; 6]);
	let anchor = vec![Rational::integer(0); 49];
	let epsilon = Rational::power_of_two(-3, &mut b).unwrap();
	let (a, ordinary) = state_halfspace(
		10,
		&old,
		&anchor,
		&[false, false, true, false, false, false],
		&epsilon,
		&Rational::integer(4),
		&mut b,
	)
	.unwrap()
	.unwrap();
	assert_eq!(a, old.hidden_words);
	let expected = Rational::parse(
		&RationalHex {
			numerator_hex: "22000000001".into(),
			denominator_hex: "10000000000".into(),
		},
		4096,
		&mut b,
	)
	.unwrap();
	assert_eq!(ordinary, expected);
	let (_, target) = state_halfspace(
		1,
		&old,
		&anchor,
		&[false, true, true, false, false, false],
		&epsilon,
		&Rational::integer(4),
		&mut b,
	)
	.unwrap()
	.unwrap();
	let expected = Rational::parse(
		&RationalHex {
			numerator_hex: "220001".into(),
			denominator_hex: "100000".into(),
		},
		4096,
		&mut b,
	)
	.unwrap();
	assert_eq!(target, expected);
}

#[test]
fn no_halfspace_is_added_when_both_possible_winners_are_safe_or_read_is_illegal() {
	let mut b = budget();
	let anchor = vec![Rational::integer(0); 49];
	let epsilon = Rational::power_of_two(-3, &mut b).unwrap();
	let mut old = row([0., 2., 1., -1., 0.5, -0.5], [true; 6]);
	let safe = [false, true, true, false, false, false];
	assert!(state_halfspace(
		10,
		&old,
		&anchor,
		&safe,
		&epsilon,
		&Rational::integer(4),
		&mut b
	)
	.unwrap()
	.is_none());
	old.legal[2] = false;
	assert!(state_halfspace(
		10,
		&old,
		&anchor,
		&[false, true, false, false, false, false],
		&epsilon,
		&Rational::integer(4),
		&mut b
	)
	.unwrap()
	.is_none());
	assert!(state_halfspace(
		1,
		&old,
		&anchor,
		&[false, true, false, false, false, false],
		&epsilon,
		&Rational::integer(4),
		&mut b
	)
	.is_err());
}

#[test]
fn missing_baseline_identity_illegal_safety_and_failed_rounding_premises_refuse() {
	let mut b = budget();
	let anchor = vec![Rational::integer(0); 49];
	let epsilon = Rational::integer(1);
	let old = row([0., 2., 1., -1., 0.5, -0.5], [true; 6]);
	assert!(state_halfspace(
		10,
		&old,
		&anchor,
		&[false, false, true, false, false, false],
		&epsilon,
		&Rational::integer(4),
		&mut b
	)
	.is_err());
	assert!(state_halfspace(
		10,
		&old,
		&anchor,
		&[false, true, true, false, false, false],
		&epsilon,
		&Rational::integer(0),
		&mut b
	)
	.is_err());
	let wrong_root = row([0., 1., 0.5, 2., -1., 1.], [true; 6]);
	assert!(state_halfspace(
		0,
		&wrong_root,
		&anchor,
		&[false, true, true, true, false, false],
		&epsilon,
		&Rational::integer(4),
		&mut b
	)
	.is_err());
}

#[test]
fn expired_composite_deadline_refuses_all_subproofs_before_parsing() {
	let past = Instant::now();
	assert!(weight_readsafe_certificate::verify_until(b"{}", &"0".repeat(64), past).is_err());
	assert!(weight_ndu_graph::verify_until(b"{}", &"0".repeat(64), past).is_err());
	let input = Inputs {
		original: b"{}",
		candidate: b"{}",
		public: b"{}",
		traces: b"{}",
		read: b"{}",
		graphs: [b"{}", b"{}"],
	};
	let pins = Pins {
		original_sha256: "0".repeat(64),
		candidate_sha256: "0".repeat(64),
		public_sha256: "0".repeat(64),
		traces_sha256: "0".repeat(64),
		read_sha256: "0".repeat(64),
		graph_request_sha256: ["0".repeat(64), "0".repeat(64)],
	};
	assert!(evaluate(input, &pins, past).is_err());
}
