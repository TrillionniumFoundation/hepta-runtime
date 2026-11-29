// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Exact 1/5 relative radius for one fixed 96-by-256 research head; no write authority.

use super::{f32_magnitude, Integer};
use anyhow::{bail, Result};
use serde::Serialize;
use std::cmp::Ordering;

const WORDS: usize = 96 * 256;

#[derive(Debug, Serialize)]
pub(in crate::mcp) struct RelativeBudget {
	pub relative_radius: &'static str,
	pub squared_update_units_hex: String,
	pub squared_parent_units_hex: String,
	pub scaled_update_units_hex: String,
	pub squared_unit_exponent: i32,
	pub elements_checked: usize,
	pub within_budget: bool,
	pub arithmetic: &'static str,
}

/// A difference is <2^278 in units 2^-149. Since 24576<2^15 and 25<2^5,
/// the scaled squared sum is strictly <2^576 and fits the existing nine limbs.
/// This closed counter does not change check_pairs/check_edits or their 1024 cap.
pub(in crate::mcp) fn check_shared_cosine_ratio(
	pairs: impl IntoIterator<Item = (f32, f32)>,
) -> Result<RelativeBudget> {
	let mut update = Integer::zero();
	let mut parent = Integer::zero();
	let mut count = 0;
	for (before, after) in pairs {
		count += 1;
		if count > WORDS {
			bail!("shared-cosine radius requires exactly 24576 F32 pairs");
		}
		let left = f32_magnitude(before)?;
		let right = f32_magnitude(after)?;
		parent.add(&left.square()?)?;
		let difference = if before.is_sign_negative() != after.is_sign_negative() {
			let mut value = left;
			value.add(&right)?;
			value
		} else if left.compare(&right) == Ordering::Less {
			right.subtract(&left)?
		} else {
			left.subtract(&right)?
		};
		update.add(&difference.square()?)?;
	}
	if count != WORDS {
		bail!("shared-cosine radius requires exactly 24576 F32 pairs");
	}
	let mut scaled = Integer::zero();
	for _ in 0..25 {
		scaled.add(&update)?;
	}
	Ok(RelativeBudget {
		relative_radius: "1/5",
		squared_update_units_hex: update.hex(),
		squared_parent_units_hex: parent.hex(),
		scaled_update_units_hex: scaled.hex(),
		squared_unit_exponent: -298,
		elements_checked: count,
		within_budget: scaled.compare(&parent) != Ordering::Greater,
		arithmetic: "exact_576_bit_integer_25_delta_square_le_parent_square",
	})
}

#[cfg(test)]
#[path = "weight_norm_shared_cosine_tests.rs"]
mod tests;
