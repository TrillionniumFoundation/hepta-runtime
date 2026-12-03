// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0

//! Exact stored-parameter RNE32. No host floating-point arithmetic is used.
//! The quantizer searches the monotone finite-word lattice; tests also check
//! independent rounding-cell inequalities, including gradual underflow.
use crate::math::Word;
use anyhow::{ensure, Result};
use hepta_exact_core::integer::Integer;
use std::cmp::Ordering;

const MAX_FINITE: u32 = 0x7f7f_ffff;
const INFINITY: u32 = 0x7f80_0000;
const SIGN: u32 = 0x8000_0000;

pub(crate) fn round_dyadic(numerator: &Integer, scale: usize, negative_zero: bool) -> Result<u32> {
	ensure!(
		(149..=596).contains(&scale),
		"RNE32 dyadic arithmetic profile"
	);
	let negative = numerator < &Integer::zero() || (numerator.is_zero() && negative_zero);
	let sign = if negative { SIGN } else { 0 };
	let magnitude = numerator.abs();
	if magnitude.is_zero() {
		return Ok(sign);
	}
	let maximum = Word::f32(MAX_FINITE)?.large_fixed(scale)?;
	if magnitude > maximum {
		// The next ideal power of two has an even significand. At the
		// overflow midpoint, ties-to-even therefore selects infinity.
		let midpoint = Integer::from_u64((1 << 25) - 1).checked_shl(scale + 103)?;
		return Ok(sign
			| if magnitude < midpoint {
				MAX_FINITE
			} else {
				INFINITY
			});
	}
	let (mut low, mut high) = (0u32, MAX_FINITE);
	while high - low > 1 {
		let middle = low + (high - low) / 2;
		match magnitude.cmp(&Word::f32(middle)?.large_fixed(scale)?) {
			Ordering::Equal => return Ok(sign | middle),
			Ordering::Less => high = middle,
			Ordering::Greater => low = middle,
		}
	}
	let below = magnitude.checked_sub(&Word::f32(low)?.large_fixed(scale)?)?;
	let above = Word::f32(high)?
		.large_fixed(scale)?
		.checked_sub(&magnitude)?;
	let selected = match below.cmp(&above) {
		Ordering::Less => low,
		Ordering::Greater => high,
		Ordering::Equal => {
			if low & 1 == 0 {
				low
			} else {
				high
			}
		}
	};
	Ok(sign | selected)
}

pub(crate) fn widen16(bits: u16) -> Result<u32> {
	let exponent = (bits >> 10) & 31;
	ensure!(exponent != 31, "nonfinite F16 parameter");
	let sign = u32::from(bits & 0x8000) << 16;
	let fraction = u32::from(bits & 1023);
	if exponent != 0 {
		return Ok(sign | ((u32::from(exponent) + 112) << 23) | (fraction << 13));
	}
	if fraction == 0 {
		return Ok(sign);
	}
	let top = 31 - fraction.leading_zeros();
	Ok(sign | ((top + 103) << 23) | ((fraction << (23 - top)) & 0x7f_ffff))
}

pub(crate) fn multiply32(left: u32, right: u32) -> Result<u32> {
	let product = Word::f32(left)?
		.large_fixed(149)?
		.checked_mul(&Word::f32(right)?.large_fixed(149)?)?;
	round_dyadic(&product, 298, (left ^ right) & SIGN != 0)
}

pub(crate) fn add32(left: u32, right: u32) -> Result<u32> {
	let sum = Word::f32(left)?
		.large_fixed(149)?
		.checked_add(&Word::f32(right)?.large_fixed(149)?)?;
	// Exact nonzero cancellation is +0; only -0 + -0 remains -0.
	round_dyadic(&sum, 149, left == SIGN && right == SIGN)
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::math::integer;

	fn cell(n: &Integer, scale: usize, result: u32, zero_sign: bool) {
		let sign = result & SIGN != 0;
		assert_eq!(sign, n < &Integer::zero() || (n.is_zero() && zero_sign));
		let word = result & !SIGN;
		let value = n.abs();
		let overflow = Integer::from_u64((1 << 25) - 1)
			.checked_shl(scale + 103)
			.unwrap();
		if word == INFINITY {
			assert!(value >= overflow);
			return;
		}
		if word == 0 {
			assert!(
				value.checked_mul_u64(2).unwrap()
					<= Integer::from_u64(1).checked_shl(scale - 149).unwrap()
			);
			return;
		}
		let number = Word::f32(word).unwrap().large_fixed(scale).unwrap();
		let previous = Word::f32(word - 1).unwrap().large_fixed(scale).unwrap();
		let following = if word == MAX_FINITE {
			Integer::from_u64(1).checked_shl(scale + 128).unwrap()
		} else {
			Word::f32(word + 1).unwrap().large_fixed(scale).unwrap()
		};
		let doubled = value.checked_mul_u64(2).unwrap();
		let lower = previous.checked_add(&number).unwrap();
		let upper = following.checked_add(&number).unwrap();
		assert!(lower <= doubled && doubled <= upper);
		if doubled == lower || doubled == upper {
			assert_eq!(word & 1, 0);
		}
	}

	#[test]
	fn quantizer_covers_midpoints_underflow_and_overflow() {
		let scale = 298;
		let dyadic = |n: i128, power: i32| {
			integer(n)
				.unwrap()
				.checked_shl((scale as i32 + power) as usize)
				.unwrap()
		};
		let cases = [
			(Integer::zero(), false, 0),
			(Integer::zero(), true, SIGN),
			(dyadic(1, -150), false, 0),
			(dyadic(-1, -150), false, SIGN),
			(dyadic(3, -150), false, 2),
			(dyadic(-3, -150), false, SIGN | 2),
			(dyadic((1 << 24) + 1, -24), false, 0x3f80_0000),
			(dyadic((1 << 24) + 3, -24), false, 0x3f80_0002),
			(dyadic((1 << 24) - 1, -150), false, 0x0080_0000),
			(dyadic((1 << 25) - 1, 103), false, INFINITY),
			(dyadic(-((1 << 25) - 1), 103), false, SIGN | INFINITY),
			(dyadic((1 << 24) - 1, 104), false, MAX_FINITE),
		];
		for (number, zero_sign, expected) in cases {
			let result = round_dyadic(&number, scale, zero_sign).unwrap();
			assert_eq!(result, expected);
			cell(&number, scale, result, zero_sign);
		}
	}

	#[test]
	fn signed_zero_arithmetic_and_finite_input_rejection() {
		assert_eq!(multiply32(SIGN, 0x3f80_0000).unwrap(), SIGN);
		assert_eq!(multiply32(SIGN, 0xbf80_0000).unwrap(), 0);
		assert_eq!(add32(SIGN, SIGN).unwrap(), SIGN);
		assert_eq!(add32(SIGN, 0).unwrap(), 0);
		assert_eq!(add32(0x3f80_0000, 0xbf80_0000).unwrap(), 0);
		assert_eq!(multiply32(1, 0xbf00_0000).unwrap(), SIGN);
		for bad in [INFINITY, SIGN | INFINITY, 0x7fc0_0000] {
			assert!(multiply32(bad, 0).is_err());
			assert!(add32(0, bad).is_err());
		}
		assert!(widen16(0x7c00).is_err());
		assert!(widen16(0xfc00).is_err());
		assert!(round_dyadic(&Integer::zero(), 148, false).is_err());
	}

	#[test]
	fn f16_widening_is_exact_including_signed_subnormals() {
		for bits in [
			0u16, 0x8000, 1, 0x8001, 1023, 0x83ff, 1024, 0x8400, 0x3c00, 0xbc00, 0x7bff, 0xfbff,
		] {
			let word = widen16(bits).unwrap();
			assert_eq!(
				Word::f16(bits).unwrap().large_fixed(149).unwrap(),
				Word::f32(word).unwrap().large_fixed(149).unwrap()
			);
			assert_eq!(word >> 31, u32::from(bits >> 15));
		}
	}
}
