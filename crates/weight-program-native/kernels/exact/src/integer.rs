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

//! Bounded canonical signed-magnitude integer. Every arithmetic operation checks
//! discarded carries and bits; release builds do not saturate or wrap.
use crate::{Error, Result};
use std::cmp::Ordering;

pub const LIMBS: usize = 128;
pub const BITS: usize = LIMBS * 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Integer {
	negative: bool,
	limbs: [u64; LIMBS],
}

impl Integer {
	pub fn zero() -> Self {
		Self {
			negative: false,
			limbs: [0; LIMBS],
		}
	}

	pub fn from_u64(value: u64) -> Self {
		let mut result = Self::zero();
		result.limbs[0] = value;
		result
	}

	pub fn is_zero(&self) -> bool {
		self.limbs.iter().all(|&limb| limb == 0)
	}

	pub fn negated(&self) -> Self {
		let mut result = self.clone();
		if !result.is_zero() {
			result.negative = !result.negative;
		}
		result
	}

	pub fn abs(&self) -> Self {
		let mut result = self.clone();
		result.negative = false;
		result
	}

	fn magnitude_cmp(&self, other: &Self) -> Ordering {
		for i in (0..LIMBS).rev() {
			match self.limbs[i].cmp(&other.limbs[i]) {
				Ordering::Equal => {}
				answer => return answer,
			}
		}
		Ordering::Equal
	}

	fn magnitude_add(&self, other: &Self, negative: bool) -> Result<Self> {
		let mut result = Self::zero();
		let mut carry = 0u128;
		for i in 0..LIMBS {
			let total = u128::from(self.limbs[i]) + u128::from(other.limbs[i]) + carry;
			result.limbs[i] = total as u64;
			carry = total >> 64;
		}
		if carry != 0 {
			return Err(Error::Overflow);
		}
		result.negative = negative && !result.is_zero();
		Ok(result)
	}

	fn magnitude_sub(&self, other: &Self, negative: bool) -> Result<Self> {
		if self.magnitude_cmp(other) == Ordering::Less {
			return Err(Error::Invalid("magnitude subtraction order"));
		}
		let mut result = Self::zero();
		let mut borrow = false;
		for i in 0..LIMBS {
			let (first, b1) = self.limbs[i].overflowing_sub(other.limbs[i]);
			let (second, b2) = first.overflowing_sub(u64::from(borrow));
			result.limbs[i] = second;
			borrow = b1 || b2;
		}
		if borrow {
			return Err(Error::Overflow);
		}
		result.negative = negative && !result.is_zero();
		Ok(result)
	}

	pub fn checked_add(&self, other: &Self) -> Result<Self> {
		if self.negative == other.negative {
			self.magnitude_add(other, self.negative)
		} else {
			match self.magnitude_cmp(other) {
				Ordering::Less => other.magnitude_sub(self, other.negative),
				Ordering::Equal => Ok(Self::zero()),
				Ordering::Greater => self.magnitude_sub(other, self.negative),
			}
		}
	}

	pub fn checked_sub(&self, other: &Self) -> Result<Self> {
		self.checked_add(&other.negated())
	}

	pub fn checked_mul_u64(&self, scalar: u64) -> Result<Self> {
		if scalar == 0 || self.is_zero() {
			return Ok(Self::zero());
		}
		let mut result = Self::zero();
		let mut carry = 0u128;
		for i in 0..LIMBS {
			let total = u128::from(self.limbs[i]) * u128::from(scalar) + carry;
			result.limbs[i] = total as u64;
			carry = total >> 64;
		}
		if carry != 0 {
			return Err(Error::Overflow);
		}
		result.negative = self.negative;
		Ok(result)
	}

	/// Multiply complete magnitudes without dropping high words or carries.
	/// A u64 product plus a u64 output word and a u64 carry fits exactly in u128.
	pub fn checked_mul(&self, other: &Self) -> Result<Self> {
		if self.is_zero() || other.is_zero() {
			return Ok(Self::zero());
		}
		let left_last = self
			.limbs
			.iter()
			.rposition(|&w| w != 0)
			.ok_or(Error::Invalid("left nonzero coefficient missing"))?;
		let right_last = other
			.limbs
			.iter()
			.rposition(|&w| w != 0)
			.ok_or(Error::Invalid("right nonzero coefficient missing"))?;
		if left_last.checked_add(right_last).ok_or(Error::Overflow)? >= LIMBS {
			return Err(Error::Overflow);
		}
		let mut result = Self::zero();
		for i in 0..=left_last {
			if self.limbs[i] == 0 {
				continue;
			}
			let mut carry = 0u128;
			for j in 0..=right_last {
				let index = i.checked_add(j).ok_or(Error::Overflow)?;
				if index >= LIMBS {
					return Err(Error::Overflow);
				}
				let total = u128::from(self.limbs[i]) * u128::from(other.limbs[j])
					+ u128::from(result.limbs[index])
					+ carry;
				result.limbs[index] = total as u64;
				carry = total >> 64;
			}
			let mut index = i + right_last + 1;
			while carry != 0 {
				if index >= LIMBS {
					return Err(Error::Overflow);
				}
				let total = u128::from(result.limbs[index]) + carry;
				result.limbs[index] = total as u64;
				carry = total >> 64;
				index += 1;
			}
		}
		result.negative = (self.negative != other.negative) && !result.is_zero();
		Ok(result)
	}

	pub fn checked_shl(&self, bits: usize) -> Result<Self> {
		if self.is_zero() {
			return Ok(Self::zero());
		}
		if bits >= BITS {
			return Err(Error::Overflow);
		}
		let whole = bits / 64;
		let partial = bits % 64;
		let mut result = Self::zero();
		for (i, &word) in self.limbs.iter().enumerate() {
			if word == 0 {
				continue;
			}
			let dest = i.checked_add(whole).ok_or(Error::Overflow)?;
			if dest >= LIMBS {
				return Err(Error::Overflow);
			}
			result.limbs[dest] |= word << partial;
			if partial != 0 {
				let high = word >> (64 - partial);
				if high != 0 {
					if dest + 1 >= LIMBS {
						return Err(Error::Overflow);
					}
					result.limbs[dest + 1] |= high;
				}
			}
		}
		result.negative = self.negative;
		Ok(result)
	}

	/// Return a signed hexadecimal odd coefficient and removed power of two.
	/// This is a canonical lossless display, not approximate division.
	pub fn normalized_hex(&self) -> Result<(String, usize)> {
		if self.is_zero() {
			return Ok(("0".to_owned(), 0));
		}
		let first = self
			.limbs
			.iter()
			.position(|&word| word != 0)
			.ok_or(Error::Invalid("nonzero coefficient missing"))?;
		let trailing = first * 64 + self.limbs[first].trailing_zeros() as usize;
		let whole = trailing / 64;
		let partial = trailing % 64;
		let mut words = [0u64; LIMBS];
		for (i, target) in words.iter_mut().enumerate().take(LIMBS - whole) {
			*target = self.limbs[i + whole] >> partial;
			if partial != 0 && i + whole + 1 < LIMBS {
				*target |= self.limbs[i + whole + 1] << (64 - partial);
			}
		}
		let last = words
			.iter()
			.rposition(|&word| word != 0)
			.ok_or(Error::Invalid("normalized coefficient missing"))?;
		let mut out = if self.negative {
			"-".to_owned()
		} else {
			String::new()
		};
		use std::fmt::Write;
		write!(&mut out, "{:x}", words[last])
			.map_err(|_| Error::Invalid("coefficient formatting"))?;
		for i in (0..last).rev() {
			write!(&mut out, "{:016x}", words[i])
				.map_err(|_| Error::Invalid("coefficient formatting"))?;
		}
		Ok((out, trailing))
	}
}

impl Ord for Integer {
	fn cmp(&self, other: &Self) -> Ordering {
		match (self.negative, other.negative) {
			(true, false) => Ordering::Less,
			(false, true) => Ordering::Greater,
			(false, false) => self.magnitude_cmp(other),
			(true, true) => self.magnitude_cmp(other).reverse(),
		}
	}
}

impl PartialOrd for Integer {
	fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
		Some(self.cmp(other))
	}
}
