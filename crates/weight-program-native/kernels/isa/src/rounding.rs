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

//! Bounded IEEE 754 binary32 storage conversion and a fail-closed binary64 profile.
//!
//! No binary32 hardware arithmetic or cast is used. Binary64 operations require
//! the calling x86_64 thread to use round-to-nearest/even and gradual underflow.

use crate::Error;

const F64_FRAC: u64 = (1_u64 << 52) - 1;

/// Convert one finite binary32 word exactly, including signed zero/subnormals.
pub fn decode_f32(word: u32) -> Result<f64, Error> {
	let sign = u64::from(word >> 31) << 63;
	let exp = (word >> 23) & 0xff;
	let frac = word & 0x7f_ffff;
	if exp == 0xff {
		return Err(Error::NonfiniteInput);
	}
	let bits = if exp == 0 {
		if frac == 0 {
			sign
		} else {
			let leading = 31 - frac.leading_zeros();
			let exponent = u64::from(leading + 874);
			let remainder = u64::from(frac - (1_u32 << leading));
			sign | (exponent << 52) | (remainder << (52 - leading))
		}
	} else {
		sign | (u64::from(exp + 896) << 52) | (u64::from(frac) << 29)
	};
	Ok(f64::from_bits(bits))
}

fn rounded_right(value: u64, shift: u32) -> u64 {
	if shift == 0 {
		return value;
	}
	// The caller supplies at most 53 significant bits.
	if shift >= 64 {
		return 0;
	}
	let truncated = value >> shift;
	let remainder = value & ((1_u64 << shift) - 1);
	let half = 1_u64 << (shift - 1);
	truncated + u64::from(remainder > half || (remainder == half && truncated & 1 != 0))
}

/// Round a finite binary64 value once to binary32, ties to even.
/// A result which would be infinity is rejected, exactly as the author's
/// post-cast finite gate rejects a storage overflow.
pub fn round_f32(value: f64) -> Result<u32, Error> {
	let bits = value.to_bits();
	let sign = ((bits >> 63) as u32) << 31;
	let exponent = ((bits >> 52) & 0x7ff) as i32;
	let fraction = bits & F64_FRAC;
	if exponent == 0x7ff {
		return Err(Error::ArithmeticOverflow);
	}
	let (mantissa, power) = if exponent == 0 {
		(fraction, -1074)
	} else {
		((1_u64 << 52) | fraction, exponent - 1075)
	};
	if mantissa == 0 {
		return Ok(sign);
	}
	let leading = 63 - mantissa.leading_zeros() as i32;
	let mut unbiased = leading + power;
	if unbiased > 127 {
		return Err(Error::StorageOverflow);
	}
	if unbiased >= -126 {
		let mut significand = if leading >= 23 {
			rounded_right(mantissa, (leading - 23) as u32)
		} else {
			mantissa << (23 - leading)
		};
		if significand == 1_u64 << 24 {
			significand >>= 1;
			unbiased += 1;
		}
		if unbiased > 127 {
			return Err(Error::StorageOverflow);
		}
		let target_exp = (unbiased + 127) as u32;
		return Ok(sign | (target_exp << 23) | ((significand as u32) & 0x7f_ffff));
	}
	// In this branch power+149 is strictly negative: the result is measured
	// in units of 2^-149. Rounding may produce the smallest normal word.
	let shift = -(power + 149);
	if shift <= 0 {
		return Err(Error::InternalInvariant);
	}
	let significand = rounded_right(mantissa, shift as u32);
	if significand > 1_u64 << 23 {
		return Err(Error::InternalInvariant);
	}
	Ok(sign | significand as u32)
}

#[inline(never)]
pub fn multiply(a: f64, b: f64) -> Result<f64, Error> {
	let value = a * b;
	if value.is_finite() {
		Ok(value)
	} else {
		Err(Error::ArithmeticOverflow)
	}
}

#[inline(never)]
pub fn add(a: f64, b: f64) -> Result<f64, Error> {
	let value = a + b;
	if value.is_finite() {
		Ok(value)
	} else {
		Err(Error::ArithmeticOverflow)
	}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NumericProfile {
	pub mxcsr_control: u32,
	pub separated_word: u64,
	pub fused_word: u64,
	pub underflow_word: u64,
	pub tiny_add_word: u64,
}

/// Observe but do not change the calling thread's floating-point controls.
/// Unsupported architecture, rounding, FTZ, DAZ, or unmasked exceptions reject.
pub fn check_numeric_profile() -> Result<NumericProfile, Error> {
	#[cfg(not(target_arch = "x86_64"))]
	{
		Err(Error::NumericalProfile)
	}
	#[cfg(target_arch = "x86_64")]
	{
		let mut csr: u32 = 0;
		// SAFETY: STMXCSR writes exactly four bytes to a live aligned u32.
		// It does not change the floating-point environment.
		unsafe {
			core::arch::asm!(
				"stmxcsr [{address}]",
				address = in(reg) &mut csr,
				options(nostack, preserves_flags),
			);
		}
		let controls = csr & 0xffc0;
		if controls != 0x1f80 {
			return Err(Error::NumericalProfile);
		}
		let a = std::hint::black_box(f64::from_bits(0x3ff0_0000_0200_0000));
		let b = std::hint::black_box(f64::from_bits(0x3fef_ffff_fc00_0000));
		let separated = add(multiply(a, b)?, -1.0)?;
		let fused = a.mul_add(b, -1.0);
		let underflow = multiply(
			std::hint::black_box(f64::from_bits(0x0010_0000_0000_0000)),
			0.5,
		)?;
		let tiny = std::hint::black_box(f64::from_bits(1));
		let tiny_add = add(tiny, tiny)?;
		let tie = add(
			std::hint::black_box(1.0),
			f64::from_bits(0x3ca0_0000_0000_0000),
		)?;
		if separated.to_bits() != 0
			|| fused.to_bits() != 0xbc90_0000_0000_0000
			|| underflow.to_bits() != 0x0008_0000_0000_0000
			|| tiny_add.to_bits() != 2
			|| tie.to_bits() != 1.0_f64.to_bits()
		{
			return Err(Error::NumericalProfile);
		}
		Ok(NumericProfile {
			mxcsr_control: controls,
			separated_word: separated.to_bits(),
			fused_word: fused.to_bits(),
			underflow_word: underflow.to_bits(),
			tiny_add_word: tiny_add.to_bits(),
		})
	}
}
