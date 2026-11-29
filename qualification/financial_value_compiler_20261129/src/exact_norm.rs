// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Exact F32 radius admission: 100 times the sum of squared words is at most one.

const LIMBS: usize = 9;

fn add_at(words: &mut [u64; LIMBS], mut index: usize, mut value: u64) -> bool {
	while value != 0 {
		if index >= LIMBS {
			return false;
		}
		let (sum, carry) = words[index].overflowing_add(value);
		words[index] = sum;
		value = u64::from(carry);
		index += 1;
	}
	true
}

/// Each finite F32 is an integer multiple of 2^-149. Squaring and summing 769
/// words, with a factor of 100, needs fewer than 571 bits, even at F32::MAX.
/// This compares exact stored words with the decimal radius 1/10.
pub fn within_radius(words: &[f32]) -> bool {
	if words.len() != 769 {
		return false;
	}
	let mut sum = [0_u64; LIMBS];
	for word in words {
		let bits = word.to_bits() & 0x7fff_ffff;
		let exponent = (bits >> 23) as usize;
		if exponent == 255 {
			return false;
		}
		let fraction = u64::from(bits & 0x7f_ffff);
		let (mantissa, shift) = if exponent == 0 {
			(fraction, 0)
		} else {
			(fraction + (1 << 23), 2 * (exponent - 1))
		};
		let coefficient = 100 * mantissa * mantissa;
		let index = shift / 64;
		let offset = shift % 64;
		if !add_at(&mut sum, index, coefficient << offset) {
			return false;
		}
		if offset != 0 && !add_at(&mut sum, index + 1, coefficient >> (64 - offset)) {
			return false;
		}
	}
	let mut limit = [0_u64; LIMBS];
	limit[298 / 64] = 1 << (298 % 64);
	for index in (0..LIMBS).rev() {
		if sum[index] != limit[index] {
			return sum[index] < limit[index];
		}
	}
	true
}

pub fn toward_zero(word: f32) -> f32 {
	let bits = word.to_bits();
	let magnitude = bits & 0x7fff_ffff;
	if magnitude == 0 {
		word
	} else {
		f32::from_bits((bits & 0x8000_0000) | (magnitude - 1))
	}
}
