// Copyright 2026 Muvon Un Limited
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
//! Exact Euclidean budgets for binary32 edits and a binary64 radius.

use std::cmp::Ordering;

/// Squared edit norm in units of 2^-298. A finite binary32 magnitude in
/// units of 2^-149 is <2^277. One squared difference is <2^556, so even
/// 2^64 pairs fit in ten limbs, including the two positive terms before
/// cancellation. Overflow or invalid input permanently rejects the budget.
#[derive(Default)]
pub(crate) struct ExactEnergy {
	words: [u64; 10],
	invalid: bool,
}

impl ExactEnergy {
	/// Returns signed mantissa and nonnegative shift in binary32 subnormal units.
	fn parts(x: f32) -> (i64, u32) {
		let bits = x.to_bits();
		let exponent = (bits >> 23) & 255;
		let fraction = i64::from(bits & 0x7f_ffff);
		let m = fraction + if exponent == 0 { 0 } else { 1 << 23 };
		let signed = if bits >> 31 == 0 { m } else { -m };
		(signed, exponent.saturating_sub(1))
	}

	/// The coefficient has at most 49 magnitude bits. The first accumulator
	/// has at most 112, leaving space for one full limb and a signed carry.
	fn accumulate(&mut self, coefficient: i64, shift: u32) {
		let mut carry = i128::from(coefficient) << (shift % 64);
		for word in self.words.iter_mut().skip((shift / 64) as usize) {
			carry += i128::from(*word);
			*word = carry as u64;
			carry >>= 64;
			if carry == 0 {
				return;
			}
		}
		self.invalid = true;
	}

	pub(crate) fn add(&mut self, before: f32, after: f32) {
		if !before.is_finite() || !after.is_finite() {
			self.invalid = true;
			return;
		}
		if before == after {
			return;
		}
		let (a, i) = Self::parts(before);
		let (b, j) = Self::parts(after);
		self.accumulate(a * a, 2 * i);
		self.accumulate(b * b, 2 * j);
		// Adding the cross term last keeps the running sum nonnegative.
		self.accumulate(-2 * a * b, i + j);
	}

	pub(crate) fn within(&self, radius: f64) -> bool {
		if self.invalid || !radius.is_finite() || radius < 0.0 {
			return false;
		}
		let bits = radius.to_bits();
		let exponent = ((bits >> 52) & 2047) as i32;
		let fraction = u128::from(bits & ((1_u64 << 52) - 1));
		let m = fraction + if exponent == 0 { 0 } else { 1 << 52 };
		// radius^2 * 2^298 = m^2 * 2^(2*(max(exponent,1)-1075)+298).
		// Only the floor is needed because the accumulated energy is integral.
		let square = m * m;
		let shift = 2 * exponent.max(1) - 1852;
		let width = 128 - square.leading_zeros() as i32;
		if width + shift > 640 {
			return true;
		}
		for (index, &word) in self.words.iter().enumerate().rev() {
			let offset = 64 * index as i32 - shift;
			let bound = match offset {
				0..=127 => (square >> offset) as u64,
				-63..=-1 => (square << -offset) as u64,
				_ => 0,
			};
			match word.cmp(&bound) {
				Ordering::Less => return true,
				Ordering::Greater => return false,
				Ordering::Equal => {}
			}
		}
		true
	}
}

#[cfg(test)]
#[path = "energy_tests.rs"]
mod energy_tests;
