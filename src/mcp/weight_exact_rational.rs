// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Bounded exact rational arithmetic for fixed weight-policy witnesses.
//!
//! This module supplies arithmetic, not source authentication or authorization.
//! Limits are checked before products and every Euclidean-reduction iteration.

use anyhow::{bail, Result};
use num_bigint::{BigInt, BigUint, Sign};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
#[cfg(test)]
use std::time::Duration;
use std::time::Instant;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RationalHex {
	pub numerator_hex: String,
	pub denominator_hex: String,
}

pub(crate) struct Budget {
	maximum_bits: u64,
	remaining: u64,
	initial_work: u64,
	deadline: Instant,
}

impl Budget {
	#[cfg(test)]
	pub(crate) fn new(maximum_bits: u64, work: u64, duration: Duration) -> Self {
		Self::until(maximum_bits, work, Instant::now() + duration)
	}

	pub(crate) fn until(maximum_bits: u64, work: u64, deadline: Instant) -> Self {
		Self {
			maximum_bits,
			remaining: work,
			initial_work: work,
			deadline,
		}
	}

	pub(crate) fn step(&mut self) -> Result<()> {
		if self.remaining == 0 || Instant::now() >= self.deadline {
			bail!("exact rational work or cooperative deadline exhausted");
		}
		self.remaining -= 1;
		Ok(())
	}

	pub(crate) fn work_used(&self) -> u64 {
		self.initial_work - self.remaining
	}

	fn check(&mut self, value: &BigInt) -> Result<()> {
		self.step()?;
		if value.magnitude().bits() > self.maximum_bits {
			bail!("exact rational integer bit limit exceeded");
		}
		Ok(())
	}

	fn product(&mut self, a: &BigInt, b: &BigInt) -> Result<BigInt> {
		self.step()?;
		if a.sign() != Sign::NoSign
			&& b.sign() != Sign::NoSign
			&& a.magnitude().bits() + b.magnitude().bits() > self.maximum_bits
		{
			bail!("exact rational multiplication operand limit exceeded");
		}
		let product = a * b;
		self.check(&product)?;
		Ok(product)
	}

	fn sum(&mut self, a: &BigInt, b: &BigInt) -> Result<BigInt> {
		self.step()?;
		if a.magnitude().bits().max(b.magnitude().bits()) + 1 > self.maximum_bits {
			bail!("exact rational addition operand limit exceeded");
		}
		let sum = a + b;
		self.check(&sum)?;
		Ok(sum)
	}
}

fn gcd(mut a: BigUint, mut b: BigUint, budget: &mut Budget) -> Result<BigInt> {
	while b != BigUint::from(0_u8) {
		budget.step()?;
		let remainder = &a % &b;
		a = b;
		b = remainder;
	}
	Ok(BigInt::from_biguint(Sign::Plus, a))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Rational {
	numerator: BigInt,
	denominator: BigInt,
}

impl Rational {
	pub(crate) fn integer(value: i64) -> Self {
		Self {
			numerator: BigInt::from(value),
			denominator: BigInt::from(1_u8),
		}
	}

	fn reduced(numerator: BigInt, denominator: BigInt, budget: &mut Budget) -> Result<Self> {
		budget.check(&numerator)?;
		budget.check(&denominator)?;
		if denominator.sign() != Sign::Plus {
			bail!("exact rational denominator must be positive");
		}
		let common = gcd(
			numerator.magnitude().clone(),
			denominator.magnitude().clone(),
			budget,
		)?;
		Ok(Self {
			numerator: numerator / &common,
			denominator: denominator / common,
		})
	}

	pub(crate) fn parse(wire: &RationalHex, input_bits: u64, budget: &mut Budget) -> Result<Self> {
		fn integer(text: &str, positive: bool, bits: u64) -> Result<BigInt> {
			let negative = text.starts_with('-');
			let body = if negative { &text[1..] } else { text };
			if body.is_empty()
				|| body.len() as u64 > bits.div_ceil(4)
				|| !body
					.bytes()
					.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
				|| (body.len() > 1 && body.starts_with('0'))
				|| (negative && body == "0")
				|| (positive && (negative || body == "0"))
			{
				bail!("invalid or oversized canonical rational integer");
			}
			let value = BigInt::parse_bytes(text.as_bytes(), 16)
				.ok_or_else(|| anyhow::anyhow!("invalid rational integer"))?;
			if value.magnitude().bits() > bits {
				bail!("rational input integer bit limit exceeded");
			}
			Ok(value)
		}
		budget.step()?;
		let numerator = integer(&wire.numerator_hex, false, input_bits)?;
		let denominator = integer(&wire.denominator_hex, true, input_bits)?;
		let result = Self::reduced(numerator.clone(), denominator.clone(), budget)?;
		if result.numerator != numerator || result.denominator != denominator {
			bail!("rational input must be reduced with zero encoded as 0/1");
		}
		Ok(result)
	}

	pub(crate) fn binary64(word: u64, budget: &mut Budget) -> Result<Self> {
		budget.step()?;
		let exponent = ((word >> 52) & 0x7ff) as i32;
		if exponent == 0x7ff {
			bail!("exact rational input requires finite binary64 words");
		}
		let fraction = word & ((1_u64 << 52) - 1);
		let significand = if exponent == 0 {
			fraction
		} else {
			fraction | (1_u64 << 52)
		};
		let power = if exponent == 0 {
			-1074
		} else {
			exponent - 1075
		};
		let mut numerator = BigInt::from(significand);
		let denominator = if power < 0 {
			BigInt::from(1_u8) << (-power as usize)
		} else {
			numerator <<= power as usize;
			BigInt::from(1_u8)
		};
		if word >> 63 != 0 {
			numerator = -numerator;
		}
		Self::reduced(numerator, denominator, budget)
	}

	pub(crate) fn power_of_two(power: i32, budget: &mut Budget) -> Result<Self> {
		budget.step()?;
		let shift = u64::from(power.unsigned_abs());
		if shift + 1 > budget.maximum_bits {
			bail!("exact rational binary exponent limit exceeded");
		}
		let scale = BigInt::from(1_u8) << (shift as usize);
		if power < 0 {
			Self::reduced(BigInt::from(1_u8), scale, budget)
		} else {
			Self::reduced(scale, BigInt::from(1_u8), budget)
		}
	}

	pub(crate) fn negative(&self) -> Self {
		Self {
			numerator: -&self.numerator,
			denominator: self.denominator.clone(),
		}
	}

	pub(crate) fn absolute(&self) -> Self {
		Self {
			numerator: BigInt::from_biguint(Sign::Plus, self.numerator.magnitude().clone()),
			denominator: self.denominator.clone(),
		}
	}

	pub(crate) fn is_negative(&self) -> bool {
		self.numerator.sign() == Sign::Minus
	}

	pub(crate) fn is_zero(&self) -> bool {
		self.numerator.sign() == Sign::NoSign
	}

	pub(crate) fn add(&self, other: &Self, budget: &mut Budget) -> Result<Self> {
		budget.step()?;
		if self.is_zero() {
			return Ok(other.clone());
		}
		if other.is_zero() {
			return Ok(self.clone());
		}
		let common = gcd(
			self.denominator.magnitude().clone(),
			other.denominator.magnitude().clone(),
			budget,
		)?;
		let left_scale = &other.denominator / &common;
		let right_scale = &self.denominator / &common;
		let left = budget.product(&self.numerator, &left_scale)?;
		let right = budget.product(&other.numerator, &right_scale)?;
		let numerator = budget.sum(&left, &right)?;
		let denominator = budget.product(&self.denominator, &left_scale)?;
		Self::reduced(numerator, denominator, budget)
	}

	pub(crate) fn subtract(&self, other: &Self, budget: &mut Budget) -> Result<Self> {
		self.add(&other.negative(), budget)
	}

	pub(crate) fn multiply(&self, other: &Self, budget: &mut Budget) -> Result<Self> {
		budget.step()?;
		if self.is_zero() || other.is_zero() {
			return Ok(Self::integer(0));
		}
		let a = gcd(
			self.numerator.magnitude().clone(),
			other.denominator.magnitude().clone(),
			budget,
		)?;
		let b = gcd(
			other.numerator.magnitude().clone(),
			self.denominator.magnitude().clone(),
			budget,
		)?;
		let numerator = budget.product(&(&self.numerator / &a), &(&other.numerator / &b))?;
		let denominator = budget.product(&(&self.denominator / &b), &(&other.denominator / &a))?;
		Self::reduced(numerator, denominator, budget)
	}

	pub(crate) fn divide(&self, other: &Self, budget: &mut Budget) -> Result<Self> {
		if other.is_zero() {
			bail!("exact rational division by zero");
		}
		let mut reciprocal = Self {
			numerator: other.denominator.clone(),
			denominator: other.numerator.clone(),
		};
		if reciprocal.denominator.sign() == Sign::Minus {
			reciprocal.numerator = -reciprocal.numerator;
			reciprocal.denominator = -reciprocal.denominator;
		}
		self.multiply(&reciprocal, budget)
	}

	pub(crate) fn compare(&self, other: &Self, budget: &mut Budget) -> Result<Ordering> {
		budget.step()?;
		if self.denominator == other.denominator {
			return Ok(self.numerator.cmp(&other.numerator));
		}
		let left = budget.product(&self.numerator, &other.denominator)?;
		let right = budget.product(&other.numerator, &self.denominator)?;
		Ok(left.cmp(&right))
	}

	pub(crate) fn wire(&self) -> RationalHex {
		RationalHex {
			numerator_hex: self.numerator.to_str_radix(16),
			denominator_hex: self.denominator.to_str_radix(16),
		}
	}
}

#[cfg(test)]
#[path = "weight_exact_rational_tests.rs"]
mod weight_exact_rational_tests;
