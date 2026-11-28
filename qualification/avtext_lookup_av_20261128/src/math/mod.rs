// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Pure Rust scalar kernels pinned to compiler-builtins/libm.

macro_rules! force_eval {
	($value:expr) => {
		std::hint::black_box($value);
	};
}

mod erff;
mod expf;
mod expm1f;
mod log1pf;
mod tanhf;

pub use erff::erff;
use expf::expf;
use expm1f::expm1f;
pub use log1pf::log1pf;
pub use tanhf::tanhf;

fn fabsf(value: f32) -> f32 {
	f32::from_bits(value.to_bits() & 0x7fff_ffff)
}

// erff only reaches expf for |x| < 6. Its two exponent arguments are
// finite and reduce to normal scale factors. This is intentionally not
// a public/general-purpose scalbn implementation.
fn scalbnf(value: f32, exponent: i32) -> f32 {
	assert!((-126..=127).contains(&exponent), "erff exp scale domain");
	value * f32::from_bits(((127 + exponent) as u32) << 23)
}

pub fn gelu(value: f32) -> f32 {
	(0.5_f32 * value) * (1.0_f32 + erff(value * std::f32::consts::FRAC_1_SQRT_2))
}

#[cfg(test)]
#[path = "math_tests.rs"]
mod math_tests;
