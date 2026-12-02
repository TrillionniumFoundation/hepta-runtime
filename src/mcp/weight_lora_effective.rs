// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Exact real effective-matrix radius for two jointly edited finite F32 factors.
//!
//! This does not certify equality to a staged, rounded GPU forward. In particular,
//! a factor gauge can preserve BA while changing floating-point reduction order.

use anyhow::{ensure, Context, Result};
use num_bigint::BigInt;
use serde::Serialize;
use std::time::{Duration, Instant};

const MAX_OUTPUTS: usize = 4;
const MAX_RANK: usize = 2;
const MAX_INPUTS: usize = 768;
const MAX_EFFECTIVE_ELEMENTS: usize = 4096;
const MAX_SQUARED_INTEGER_BITS: u64 = 1124;
const SQUARED_DENOMINATOR_POWER: i32 = 596;

#[derive(Clone, Debug, Serialize)]
pub struct ExactEffectiveBudget {
	pub within_budget: bool,
	pub effective_delta_is_exactly_zero: bool,
	pub effective_elements: usize,
	pub rows: usize,
	pub rank: usize,
	pub columns: usize,
	pub squared_numerator_decimal: String,
	pub squared_denominator_power: i32,
	pub maximum_update_l2_norm_f64_bits_hex: String,
	pub cross_term_included: bool,
	pub rounded_forward_equivalence_claimed: bool,
}

fn f32_units(raw: &[u8], expected: usize) -> Result<Vec<BigInt>> {
	ensure!(raw.len() == expected * 4, "F32 factor length differs from its shape");
	raw.chunks_exact(4)
		.map(|bytes| {
			let word = u32::from_le_bytes(bytes.try_into().context("F32 word width")?);
			let exponent = (word >> 23) & 255;
			let fraction = word & 0x7f_ffff;
			ensure!(exponent != 255, "effective matrix requires finite F32 factors");
			let magnitude = if exponent == 0 {
				BigInt::from(fraction)
			} else {
				BigInt::from((1_u32 << 23) | fraction) << (exponent - 1) as usize
			};
			ensure!(magnitude.bits() <= 277, "finite F32 integer bound");
			Ok(if word >> 31 == 0 { magnitude } else { -magnitude })
		})
		.collect()
}

fn radius_parts(radius: f64) -> Result<(u64, i32)> {
	ensure!(radius.is_finite() && radius >= 0.0, "effective radius must be finite and nonnegative");
	let bits = radius.to_bits();
	let fraction = bits & ((1_u64 << 52) - 1);
	let exponent = ((bits >> 52) & 2047) as i32;
	Ok(if exponent == 0 {
		(fraction, -1074)
	} else {
		((1_u64 << 52) | fraction, exponent - 1075)
	})
}

fn within_radius(squared: &BigInt, radius: f64) -> Result<bool> {
	let (mantissa, power) = radius_parts(radius)?;
	let integer = BigInt::from(mantissa);
	let bound = &integer * &integer;
	let shift = 2 * power + SQUARED_DENOMINATOR_POWER;
	let (left, right) = if shift >= 0 {
		(squared.clone(), bound << shift as usize)
	} else {
		(squared << (-shift) as usize, bound)
	};
	ensure!(left.bits() <= 4096 && right.bits() <= 4096, "effective radius comparison bound");
	Ok(left <= right)
}

/// The same complete before/after factors are used for every component. Computing
/// B'A' - BA includes B delta-A, delta-B A and delta-B delta-A exactly.
pub(super) fn evaluate(
	shape: [usize; 3],
	before_a: &[u8],
	before_b: &[u8],
	after_a: &[u8],
	after_b: &[u8],
	radius: f64,
) -> Result<ExactEffectiveBudget> {
	let started = Instant::now();
	let [rows, rank, columns] = shape;
	ensure!((1..=MAX_OUTPUTS).contains(&rows), "effective output dimension bound");
	ensure!((1..=MAX_RANK).contains(&rank), "effective rank bound");
	ensure!((1..=MAX_INPUTS).contains(&columns), "effective input dimension bound");
	let count = rows * columns;
	ensure!(count <= MAX_EFFECTIVE_ELEMENTS, "effective element bound");
	radius_parts(radius)?;
	let a0 = f32_units(before_a, rank * columns)?;
	let b0 = f32_units(before_b, rows * rank)?;
	let a1 = f32_units(after_a, rank * columns)?;
	let b1 = f32_units(after_b, rows * rank)?;
	let mut squared = BigInt::from(0);
	for row in 0..rows {
		for column in 0..columns {
			if (row * columns + column).is_multiple_of(64) {
				ensure!(started.elapsed() < Duration::from_secs(5), "effective arithmetic deadline exceeded");
			}
			let mut delta = BigInt::from(0);
			for inner in 0..rank {
				delta += &b1[row * rank + inner] * &a1[inner * columns + column];
				delta -= &b0[row * rank + inner] * &a0[inner * columns + column];
			}
			ensure!(delta.bits() <= 556, "effective component integer bound");
			squared += &delta * &delta;
			ensure!(squared.bits() <= MAX_SQUARED_INTEGER_BITS, "effective squared-sum bound");
		}
	}
	Ok(ExactEffectiveBudget {
		within_budget: within_radius(&squared, radius)?,
		effective_delta_is_exactly_zero: squared == BigInt::from(0),
		effective_elements: count,
		rows,
		rank,
		columns,
		squared_numerator_decimal: squared.to_str_radix(10),
		squared_denominator_power: SQUARED_DENOMINATOR_POWER,
		maximum_update_l2_norm_f64_bits_hex: format!("{:016x}", radius.to_bits()),
		cross_term_included: true,
		rounded_forward_equivalence_claimed: false,
	})
}

#[cfg(test)]
#[path = "weight_lora_effective_tests.rs"]
mod tests;
