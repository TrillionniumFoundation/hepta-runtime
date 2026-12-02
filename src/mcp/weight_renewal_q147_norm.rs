// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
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
//! Exact represented-F64 half-radius for exactly 147 Renewal continuation words.
//!
//! Finite F64 values are integers n*2^-1074 with |n|<2^2098. A difference has
//! magnitude <2^2099. Thus 4*sum(delta^2) for 147<2^8 words is <2^4208;
//! 66 u64 limbs (4224 bits) suffice. No difference or square is rounded to F64.
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

const LIMBS: usize = 66;
const WORDS: usize = 147;

#[derive(Clone, Debug, PartialEq, Eq)]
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
		let (word, bit) = (shift / 64, shift % 64);
		ensure!(word < LIMBS, "exact Renewal integer shift width");
		result.0[word] = value << bit;
		if bit != 0 {
			let upper = value >> (64 - bit);
			if word + 1 < LIMBS {
				result.0[word + 1] = upper;
			} else {
				ensure!(upper == 0, "exact Renewal integer shift overflow");
			}
		}
		Ok(result)
	}
	fn compare(&self, rhs: &Self) -> Ordering {
		self.0.iter().rev().cmp(rhs.0.iter().rev())
	}
	fn add(&mut self, rhs: &Self) -> Result<()> {
		let mut carry = false;
		for (left, right) in self.0.iter_mut().zip(rhs.0) {
			let (sum, first) = left.overflowing_add(right);
			let (sum, second) = sum.overflowing_add(u64::from(carry));
			*left = sum;
			carry = first || second;
		}
		ensure!(!carry, "exact Renewal integer addition overflow");
		Ok(())
	}
	fn subtract(&self, rhs: &Self) -> Result<Self> {
		let mut result = self.clone();
		let mut borrow = false;
		for (left, right) in result.0.iter_mut().zip(rhs.0) {
			let (difference, first) = left.overflowing_sub(right);
			let (difference, second) = difference.overflowing_sub(u64::from(borrow));
			*left = difference;
			borrow = first || second;
		}
		ensure!(!borrow, "exact Renewal integer subtraction underflow");
		Ok(result)
	}
	fn square(&self) -> Result<Self> {
		let mut result = Self::zero();
		for i in 0..LIMBS {
			let mut carry = 0_u128;
			for j in 0..LIMBS - i {
				// One 64x64 product and two 64-bit additions fit exactly in u128.
				let value = u128::from(self.0[i]) * u128::from(self.0[j])
					+ u128::from(result.0[i + j])
					+ carry;
				result.0[i + j] = value as u64;
				carry = value >> 64;
			}
			ensure!(
				carry == 0 && (self.0[i] == 0 || self.0[LIMBS - i..].iter().all(|v| *v == 0)),
				"exact Renewal integer square overflow"
			);
		}
		Ok(result)
	}
	fn hex(&self) -> String {
		let raw: String = self
			.0
			.iter()
			.rev()
			.map(|word| format!("{word:016x}"))
			.collect();
		let compact = raw.trim_start_matches('0');
		if compact.is_empty() {
			"0".into()
		} else {
			compact.into()
		}
	}
}

fn magnitude(value: f64) -> Result<Integer> {
	ensure!(
		value.is_finite(),
		"finite represented F64 radius operands required"
	);
	let bits = value.to_bits();
	let exponent = ((bits >> 52) & 0x7ff) as usize;
	let fraction = bits & ((1_u64 << 52) - 1);
	if exponent == 0 {
		Integer::shifted(fraction, 0)
	} else {
		Integer::shifted(fraction | (1_u64 << 52), exponent - 1)
	}
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Budget {
	pub relative_radius: String,
	pub squared_parent_units_hex: String,
	pub squared_update_units_hex: String,
	pub scaled_update_units_hex: String,
	pub squared_unit_exponent: i32,
	pub elements_checked: usize,
	pub within_budget: bool,
	pub arithmetic: String,
}

pub(super) fn check(pairs: impl IntoIterator<Item = (f64, f64)>) -> Result<Budget> {
	let mut parent = Integer::zero();
	let mut update = Integer::zero();
	let mut count = 0;
	for (before, after) in pairs {
		count += 1;
		ensure!(count <= WORDS, "exactly 147 represented F64 pairs required");
		let left = magnitude(before)?;
		let right = magnitude(after)?;
		parent.add(&left.square()?)?;
		let difference = if before.is_sign_negative() != after.is_sign_negative() {
			let mut result = left;
			result.add(&right)?;
			result
		} else if left.compare(&right) == Ordering::Less {
			right.subtract(&left)?
		} else {
			left.subtract(&right)?
		};
		update.add(&difference.square()?)?;
	}
	ensure!(count == WORDS, "exactly 147 represented F64 pairs required");
	let mut scaled = update.clone();
	scaled.add(&update)?;
	let twice = scaled.clone();
	scaled.add(&twice)?;
	Ok(Budget {
		relative_radius: "1/2".into(),
		squared_parent_units_hex: parent.hex(),
		squared_update_units_hex: update.hex(),
		scaled_update_units_hex: scaled.hex(),
		squared_unit_exponent: -2148,
		elements_checked: count,
		within_budget: scaled.compare(&parent) != Ordering::Greater,
		arithmetic: "exact_4224_bit_integer_4_delta_square_le_parent_square".into(),
	})
}

#[cfg(test)]
#[path = "weight_renewal_q147_norm_tests.rs"]
mod tests;
