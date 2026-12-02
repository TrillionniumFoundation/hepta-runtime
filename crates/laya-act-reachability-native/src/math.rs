// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Integer-only dyadic decoding and bounded exact rational comparison.
//! Fractions are not reduced by an approximate floating-point operation.
use anyhow::{ensure, Context, Result};
use hepta_exact_core::integer::Integer;
use serde_json::{json, Value};
use std::cmp::Ordering;

pub fn integer(value: i128) -> Result<Integer> {
	let magnitude = value.unsigned_abs();
	let result = Integer::from_u64(magnitude as u64)
		.checked_add(&Integer::from_u64((magnitude >> 64) as u64).checked_shl(64)?)?;
	Ok(if value < 0 { result.negated() } else { result })
}

pub fn shift(value: i128, bits: usize) -> Result<i128> {
	ensure!(
		bits < 127,
		"checked signed shift exceeds arithmetic profile"
	);
	value
		.checked_mul(1i128 << bits)
		.context("checked signed shift overflow")
}

#[derive(Clone, Copy, Debug)]
pub struct Word {
	pub mantissa: i64,
	pub exponent: i32,
}

impl Word {
	pub fn f16(bits: u16) -> Result<Self> {
		let exponent = (bits >> 10) & 31;
		ensure!(exponent != 31, "nonfinite F16 word");
		let fraction = bits & 1023;
		let (mantissa, power) = if exponent == 0 {
			(i64::from(fraction), -24)
		} else {
			(i64::from(fraction | 1024), i32::from(exponent) - 25)
		};
		Ok(Self {
			mantissa: if bits >> 15 == 0 { mantissa } else { -mantissa },
			exponent: power,
		})
	}

	pub fn f32(bits: u32) -> Result<Self> {
		let exponent = (bits >> 23) & 255;
		ensure!(exponent != 255, "nonfinite F32 word");
		let fraction = bits & 0x7f_ffff;
		let (mantissa, power) = if exponent == 0 {
			(i64::from(fraction), -149)
		} else {
			(i64::from(fraction | 0x80_0000), exponent as i32 - 150)
		};
		Ok(Self {
			mantissa: if bits >> 31 == 0 { mantissa } else { -mantissa },
			exponent: power,
		})
	}

	pub fn denominator_power(self) -> usize {
		if self.mantissa == 0 {
			0
		} else {
			let exponent = self.exponent + self.mantissa.unsigned_abs().trailing_zeros() as i32;
			(-exponent).max(0) as usize
		}
	}

	pub fn fixed(self, scale: usize) -> Result<i128> {
		if self.mantissa == 0 {
			return Ok(0);
		}
		let power = self.exponent + i32::try_from(scale)?;
		if power >= 0 {
			shift(i128::from(self.mantissa), power as usize)
		} else {
			let bits = usize::try_from(-power)?;
			ensure!(bits < 63, "fixed scale loses nonzero word bits");
			let divisor = 1i128 << bits;
			ensure!(
				i128::from(self.mantissa) % divisor == 0,
				"inexact fixed word"
			);
			Ok(i128::from(self.mantissa) / divisor)
		}
	}

	pub fn large_fixed(self, scale: usize) -> Result<Integer> {
		if self.mantissa == 0 {
			return Ok(Integer::zero());
		}
		let power = self.exponent + i32::try_from(scale)?;
		ensure!(power >= 0, "large fixed scale would discard word bits");
		Ok(integer(i128::from(self.mantissa))?.checked_shl(power as usize)?)
	}
}

#[derive(Clone, Debug)]
pub struct Ratio {
	pub numerator: Integer,
	pub denominator: Integer,
}

impl Ratio {
	pub fn new(numerator: Integer, denominator: Integer) -> Result<Self> {
		ensure!(
			denominator > Integer::zero(),
			"positive exact denominator required"
		);
		Ok(Self {
			numerator,
			denominator,
		})
	}

	pub fn small(numerator: u64, denominator: u64) -> Result<Self> {
		Self::new(Integer::from_u64(numerator), Integer::from_u64(denominator))
	}

	pub fn dyadic(numerator: Integer, scale: usize) -> Result<Self> {
		Self::new(numerator, Integer::from_u64(1).checked_shl(scale)?)
	}

	pub fn add(&self, rhs: &Self) -> Result<Self> {
		Self::new(
			self.numerator
				.checked_mul(&rhs.denominator)?
				.checked_add(&rhs.numerator.checked_mul(&self.denominator)?)?,
			self.denominator.checked_mul(&rhs.denominator)?,
		)
	}

	pub fn sub(&self, rhs: &Self) -> Result<Self> {
		Self::new(
			self.numerator
				.checked_mul(&rhs.denominator)?
				.checked_sub(&rhs.numerator.checked_mul(&self.denominator)?)?,
			self.denominator.checked_mul(&rhs.denominator)?,
		)
	}

	pub fn mul(&self, rhs: &Self) -> Result<Self> {
		Self::new(
			self.numerator.checked_mul(&rhs.numerator)?,
			self.denominator.checked_mul(&rhs.denominator)?,
		)
	}

	pub fn div(&self, rhs: &Self) -> Result<Self> {
		ensure!(
			rhs.numerator > Integer::zero(),
			"positive exact divisor required"
		);
		Self::new(
			self.numerator.checked_mul(&rhs.denominator)?,
			self.denominator.checked_mul(&rhs.numerator)?,
		)
	}

	pub fn cmp(&self, rhs: &Self) -> Result<Ordering> {
		Ok(self
			.numerator
			.checked_mul(&rhs.denominator)?
			.cmp(&rhs.numerator.checked_mul(&self.denominator)?))
	}

	pub fn positive(&self) -> bool {
		self.numerator > Integer::zero()
	}

	pub fn json(&self) -> Result<Value> {
		let (coefficient, numerator_twos) = self.numerator.normalized_hex()?;
		let (denominator, denominator_twos) = self.denominator.normalized_hex()?;
		Ok(
			json!({"coefficient_hex":coefficient,"denominator_hex":denominator,
			"exponent":i64::try_from(numerator_twos)?-i64::try_from(denominator_twos)?}),
		)
	}
}

/// Smallest integer c with (c / precision)^2 >= value. Every comparison is exact.
pub fn sqrt_upper(value: &Ratio, precision: u64) -> Result<u64> {
	ensure!(
		value.numerator >= Integer::zero() && precision > 0,
		"nonnegative square required"
	);
	if value.numerator.is_zero() {
		return Ok(0);
	}
	let target = value
		.numerator
		.checked_mul_u64(precision)?
		.checked_mul_u64(precision)?;
	let covers = |bound: u64| -> Result<bool> {
		Ok(Integer::from_u64(bound)
			.checked_mul_u64(bound)?
			.checked_mul(&value.denominator)?
			>= target)
	};
	let (mut low, mut high) = (0u64, 1u64);
	while !covers(high)? {
		high = high
			.checked_mul(2)
			.context("integer norm cap exceeds profile")?;
	}
	while high - low > 1 {
		let middle = low + (high - low) / 2;
		if covers(middle)? {
			high = middle;
		} else {
			low = middle;
		}
	}
	Ok(high)
}

pub fn sum_squares(words: &[Word], scale: usize) -> Result<Ratio> {
	let mut sum = Integer::zero();
	for word in words {
		let value = word.large_fixed(scale)?;
		sum = sum.checked_add(&value.checked_mul(&value)?)?;
	}
	Ratio::dyadic(sum, scale.checked_mul(2).context("norm scale overflow")?)
}
