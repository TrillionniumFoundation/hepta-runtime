// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Literal arithmetic controls independent of scientific input artifacts.

use super::*;

fn budget() -> Budget {
	Budget::new(16384, 100_000, Duration::from_secs(5))
}

fn fraction(n: &str, d: &str, b: &mut Budget) -> Rational {
	Rational::parse(
		&RationalHex {
			numerator_hex: n.into(),
			denominator_hex: d.into(),
		},
		4096,
		b,
	)
	.unwrap()
}

#[test]
fn ieee_subnormal_negative_zero_and_normal_words_are_exact() {
	let mut b = budget();
	assert_eq!(Rational::binary64(0, &mut b).unwrap(), Rational::integer(0));
	assert_eq!(
		Rational::binary64(1_u64 << 63, &mut b).unwrap(),
		Rational::integer(0)
	);
	assert_eq!(
		Rational::binary64(1, &mut b).unwrap(),
		Rational::power_of_two(-1074, &mut b).unwrap()
	);
	assert_eq!(
		Rational::binary64((-1.5_f64).to_bits(), &mut b).unwrap(),
		fraction("-3", "2", &mut b)
	);
	assert!(Rational::binary64(f64::NAN.to_bits(), &mut b).is_err());
	assert!(Rational::binary64(f64::INFINITY.to_bits(), &mut b).is_err());
}

#[test]
fn rational_arithmetic_preserves_nonbinary_denominators_and_signs() {
	let mut b = budget();
	let a = fraction("-2", "3", &mut b);
	let c = fraction("5", "7", &mut b);
	assert_eq!(a.add(&c, &mut b).unwrap(), fraction("1", "15", &mut b));
	assert_eq!(
		a.multiply(&c, &mut b).unwrap(),
		fraction("-a", "15", &mut b)
	);
	assert_eq!(
		a.subtract(&c, &mut b).unwrap(),
		fraction("-1d", "15", &mut b)
	);
	assert_eq!(a.compare(&c, &mut b).unwrap(), Ordering::Less);
	assert_eq!(a.absolute(), fraction("2", "3", &mut b));
}

#[test]
fn exact_difference_does_not_round_away_a_small_opposite_sign_operand() {
	let mut b = budget();
	let a = Rational::binary64(1_f64.to_bits(), &mut b).unwrap();
	let old = Rational::binary64((-1e-200_f64).to_bits(), &mut b).unwrap();
	let delta = a.subtract(&old, &mut b).unwrap();
	assert_eq!(1_f64 - (-1e-200_f64), 1_f64);
	assert_eq!(delta.compare(&a, &mut b).unwrap(), Ordering::Greater);
}

#[test]
fn noncanonical_and_nonpositive_denominators_are_refused() {
	for (n, d) in [
		("01", "2"),
		("-0", "1"),
		("1", "0"),
		("1", "-1"),
		("2", "4"),
		("0", "2"),
		("A", "1"),
	] {
		let mut b = budget();
		assert!(Rational::parse(
			&RationalHex {
				numerator_hex: n.into(),
				denominator_hex: d.into()
			},
			4096,
			&mut b
		)
		.is_err());
	}
}

#[test]
fn integer_product_and_work_limits_fail_closed() {
	let mut b = Budget::new(16, 100, Duration::from_secs(5));
	let a = Rational::integer(1 << 12);
	assert!(a.multiply(&a, &mut b).is_err());
	let mut b = Budget::new(16384, 0, Duration::from_secs(5));
	assert!(Rational::integer(0)
		.add(&Rational::integer(1), &mut b)
		.is_err());
	let mut b = Budget::new(16384, 10, Duration::ZERO);
	assert!(b.step().is_err());
}

#[test]
fn half_minimum_subnormal_is_a_nonzero_rational() {
	let mut b = budget();
	let half = Rational::power_of_two(-1075, &mut b).unwrap();
	assert!(!half.is_zero());
	assert_eq!(
		half.add(&half, &mut b).unwrap(),
		Rational::binary64(1, &mut b).unwrap()
	);
}
