// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Exact sufficient stability of a saved six-action first-legal argmax.
//! Old dot-error qualification and fixed-H/terminal provenance are separate inputs
//! to the owner. No floating-point arithmetic or new dot evaluation occurs here.

use anyhow::{bail, Result};
use num_bigint::{BigInt, BigUint, Sign};
use serde_json::{json, Value};

const GAMMA_DENOMINATOR: u64 = (1_u64 << 53) - 100;
const F64_TO_F32_UNIT_SHIFT: usize = 1074 - 149;

fn f32_units(bits: u32) -> Result<BigInt> {
	let exponent = ((bits >> 23) & 255) as usize;
	if exponent == 255 {
		bail!("saved-head screen requires finite F32 weights");
	}
	let fraction = bits & ((1 << 23) - 1);
	let magnitude = if exponent == 0 {
		BigUint::from(fraction)
	} else {
		BigUint::from(fraction | (1 << 23)) << (exponent - 1)
	};
	Ok(BigInt::from_biguint(
		if bits >> 31 == 0 {
			Sign::Plus
		} else {
			Sign::Minus
		},
		magnitude,
	))
}

fn f64_units(bits: u64) -> Result<BigInt> {
	let exponent = ((bits >> 52) & 2047) as usize;
	if exponent == 2047 {
		bail!("saved-head screen requires all six finite F64 scores");
	}
	let fraction = bits & ((1_u64 << 52) - 1);
	let magnitude = if exponent == 0 {
		BigUint::from(fraction)
	} else {
		BigUint::from(fraction | (1_u64 << 52)) << (exponent - 1)
	};
	Ok(BigInt::from_biguint(
		if bits >> 63 == 0 {
			Sign::Plus
		} else {
			Sign::Minus
		},
		magnitude,
	))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Decision {
	pub saved_action: u8,
	pub stable: bool,
}

pub(super) struct Screen {
	// Each value is E * (2^53 - 100) * 2^149, exactly.
	error_numerators: [BigUint; 6],
	difference_l1: [BigUint; 3],
	parent_l1: [BigUint; 3],
	candidate_l1: [BigUint; 3],
}

impl Screen {
	pub(super) fn new(parent: &[u32], candidate: &[u32]) -> Result<Self> {
		if parent.len() != 147 || candidate.len() != 147 {
			bail!("saved-head screen requires two complete Q147 word arrays");
		}
		let mut screen = Self {
			error_numerators: std::array::from_fn(|_| BigUint::from(0_u8)),
			difference_l1: std::array::from_fn(|_| BigUint::from(0_u8)),
			parent_l1: std::array::from_fn(|_| BigUint::from(0_u8)),
			candidate_l1: std::array::from_fn(|_| BigUint::from(0_u8)),
		};
		for index in 0..147 {
			let head = index / 49;
			let old = f32_units(parent[index])?;
			let new = f32_units(candidate[index])?;
			screen.parent_l1[head] += old.magnitude();
			screen.candidate_l1[head] += new.magnitude();
			screen.difference_l1[head] += (&new - &old).magnitude();
		}
		for head in 0..3 {
			screen.error_numerators[head + 1] = &screen.difference_l1[head] * GAMMA_DENOMINATOR
				+ (&screen.parent_l1[head] + &screen.candidate_l1[head]) * 100_u8;
		}
		Ok(screen)
	}

	pub(super) fn decide(&self, words: &[u64; 6], mask: u8) -> Result<Decision> {
		if mask == 0 || mask > 63 {
			bail!("saved-head screen requires a nonempty six-action legal mask");
		}
		let scores = words
			.iter()
			.map(|bits| f64_units(*bits))
			.collect::<Result<Vec<_>>>()?;
		let mut winner = mask.trailing_zeros() as usize;
		for action in winner + 1..6 {
			if mask & (1 << action) != 0 && scores[action] > scores[winner] {
				winner = action;
			}
		}
		let mut stable = true;
		for action in 0..6 {
			if action == winner || mask & (1 << action) == 0 {
				continue;
			}
			let left = (&scores[winner] - &scores[action]) * GAMMA_DENOMINATOR;
			let right = BigInt::from(
				(&self.error_numerators[winner] + &self.error_numerators[action])
					<< F64_TO_F32_UNIT_SHIFT,
			);
			if if action < winner {
				left <= right
			} else {
				left < right
			} {
				stable = false;
			}
		}
		Ok(Decision {
			saved_action: winner as u8,
			stable,
		})
	}

	pub(super) fn receipt(&self) -> Value {
		let words = |values: &[BigUint]| {
			values
				.iter()
				.map(|value| value.to_str_radix(16))
				.collect::<Vec<_>>()
		};
		json!({
			"schema":"hepta.weight.saved-head-exact-stability.v1",
			"gamma_numerator":"100", "gamma_denominator":GAMMA_DENOMINATOR.to_string(),
			"norm_unit_binary_exponent":-149,
			"difference_l1_units_hex":words(&self.difference_l1),
			"parent_l1_units_hex":words(&self.parent_l1),
			"candidate_l1_units_hex":words(&self.candidate_l1),
			"error_numerator_units_hex":words(&self.error_numerators),
			"error_denominator":GAMMA_DENOMINATOR.to_string(),
			"strict_when_competitor_index_less_than_winner":true,
			"fixed_terminal_error_is_zero":true,
			"unchanged_editable_rows_keep_roundoff_reserve":true,
			"old_error_bound_checked_here":false,
			"hidden_recomputed":false, "quality_admission":false
		})
	}
}

#[cfg(test)]
#[path = "weight_saved_head_exact_tests.rs"]
mod tests;
