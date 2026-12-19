// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Exact L2 budgets for at most 1024 finite F64 before/after pairs.
//!
//! Each finite F64 equals an integer times 2^-1074 with magnitude < 2^2098.
//! A difference has magnitude < 2^2099. At most 1024 squared differences
//! sum to < 2^4208 units of 2^-2148; 66 u64 limbs (4224 bits) suffice.
//! The radius is decomposed and squared with the same exact integers. No
//! floating subtraction, multiplication, accumulation, or epsilon admits edits.
//! This is represented-value feasibility, not authentication or task quality.

use anyhow::{bail, Result};
use serde::Serialize;
use std::cmp::Ordering;

const LIMBS: usize = 66;
const MAX_ELEMENTS: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Integer([u64; LIMBS]);

impl Integer {
	fn zero() -> Self {
		Self([0; LIMBS])
	}

	fn shifted(value: u64, shift: usize) -> Result<Self> {
		let mut result = Self::zero();
		if value == 0 {
			return Ok(result);
		}
		let word = shift / 64;
		let bit = shift % 64;
		if word >= LIMBS {
			bail!("exact F64 norm integer shift exceeded its proven width");
		}
		result.0[word] = value << bit;
		if bit != 0 {
			let upper = value >> (64 - bit);
			if word + 1 < LIMBS {
				result.0[word + 1] = upper;
			} else if upper != 0 {
				bail!("exact F64 norm integer shift overflow");
			}
		}
		Ok(result)
	}

	fn compare(&self, other: &Self) -> Ordering {
		self.0.iter().rev().cmp(other.0.iter().rev())
	}

	fn add(&mut self, other: &Self) -> Result<()> {
		let mut carry = false;
		for (left, right) in self.0.iter_mut().zip(other.0) {
			let (sum, first) = left.overflowing_add(right);
			let (sum, second) = sum.overflowing_add(u64::from(carry));
			*left = sum;
			carry = first || second;
		}
		if carry {
			bail!("exact F64 norm integer addition overflow");
		}
		Ok(())
	}

	fn subtract(&self, other: &Self) -> Result<Self> {
		let mut result = *self;
		let mut borrow = false;
		for (left, right) in result.0.iter_mut().zip(other.0) {
			let (difference, first) = left.overflowing_sub(right);
			let (difference, second) = difference.overflowing_sub(u64::from(borrow));
			*left = difference;
			borrow = first || second;
		}
		if borrow {
			bail!("exact F64 norm integer subtraction underflow");
		}
		Ok(result)
	}

	fn square(&self) -> Result<Self> {
		let mut result = Self::zero();
		for i in 0..LIMBS {
			let mut carry = 0_u128;
			for j in 0..LIMBS - i {
				// (2^64-1)^2 + two (2^64-1) terms fits exactly in u128.
				let value = u128::from(self.0[i]) * u128::from(self.0[j])
					+ u128::from(result.0[i + j])
					+ carry;
				result.0[i + j] = value as u64;
				carry = value >> 64;
			}
			if carry != 0 || (self.0[i] != 0 && self.0[LIMBS - i..].iter().any(|x| *x != 0)) {
				bail!("exact F64 norm integer square overflow");
			}
		}
		Ok(result)
	}

	fn hex(&self) -> String {
		let text: String = self.0.iter().rev().map(|x| format!("{x:016x}")).collect();
		let text = text.trim_start_matches('0');
		if text.is_empty() {
			"0".into()
		} else {
			text.into()
		}
	}

	fn within_squared_radius(&self, radius: f64) -> Result<bool> {
		let bound = f64_magnitude(radius)?.square()?;
		Ok(self.compare(&bound) != Ordering::Greater)
	}
}

fn f64_magnitude(value: f64) -> Result<Integer> {
	if !value.is_finite() {
		bail!("exact F64 update budget requires finite original and replacement values");
	}
	let bits = value.to_bits();
	let exponent = ((bits >> 52) & 0x7ff) as usize;
	let fraction = bits & ((1_u64 << 52) - 1);
	if exponent == 0 {
		Integer::shifted(fraction, 0)
	} else {
		Integer::shifted(fraction | (1_u64 << 52), exponent - 1)
	}
}

pub(super) fn validate_radius(radius: f64) -> Result<()> {
	if !radius.is_finite() || radius < 0.0 {
		bail!("maximum update L2 norm must be finite and nonnegative");
	}
	Ok(())
}

#[derive(Debug, Serialize)]
pub(super) struct F64UpdateBudget {
	pub maximum_update_l2_norm: f64,
	pub radius_f64_bits: String,
	pub squared_update_units_hex: String,
	pub squared_update_unit_exponent: i32,
	pub elements_checked: usize,
	pub within_budget: bool,
	pub arithmetic: &'static str,
}

pub(super) fn check_pairs(
	pairs: impl IntoIterator<Item = (f64, f64)>,
	radius: f64,
) -> Result<F64UpdateBudget> {
	validate_radius(radius)?;
	let mut sum = Integer::zero();
	let mut count = 0;
	for (before, after) in pairs {
		count += 1;
		if count > MAX_ELEMENTS {
			bail!("exact F64 update budget supports at most 1024 elements");
		}
		let left = f64_magnitude(before)?;
		let right = f64_magnitude(after)?;
		let difference = if before.is_sign_negative() != after.is_sign_negative() {
			let mut magnitude = left;
			magnitude.add(&right)?;
			magnitude
		} else if left.compare(&right) == Ordering::Less {
			right.subtract(&left)?
		} else {
			left.subtract(&right)?
		};
		sum.add(&difference.square()?)?;
	}
	Ok(F64UpdateBudget {
		maximum_update_l2_norm: radius,
		radius_f64_bits: format!("{:016x}", radius.to_bits()),
		squared_update_units_hex: sum.hex(),
		squared_update_unit_exponent: -2148,
		elements_checked: count,
		within_budget: sum.within_squared_radius(radius)?,
		arithmetic: "exact_4224_bit_integer_F64_differences_and_exact_F64_radius_square",
	})
}

#[cfg(test)]
#[path = "weight_norm_f64_tests.rs"]
mod tests;
