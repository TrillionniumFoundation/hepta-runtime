// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Finite-horizon first-exit probability partition, including surviving mass.
//!
//! The caller supplies mutually exclusive upper-first, lower-first and no-exit
//! events at the same horizon. This checks their numeric partition; it does not
//! establish that those event semantics, dynamics or reset rules are correct.

pub(super) fn valid_tolerance(tolerance: f64) -> bool {
	tolerance.is_finite() && (0.0..1.0).contains(&tolerance)
}

/// 1: conserved, 0: invalid probability or mass defect, 2: invalid tolerance.
/// Uses ((upper + lower) + survival) - 1 in separate rounded F64 operations.
/// Signed zeros are admitted. No clipping, renormalization or state change occurs.
pub(super) fn mass_status(upper: f64, lower: f64, survival: f64, tolerance: f64) -> u64 {
	if !valid_tolerance(tolerance) {
		return 2;
	}
	if [upper, lower, survival]
		.iter()
		.any(|value| !value.is_finite() || !(0.0..=1.0).contains(value))
	{
		return 0;
	}
	let exits = upper + lower;
	let total = exits + survival;
	u64::from((total - 1.0).abs() <= tolerance)
}

#[cfg(test)]
#[path = "weight_first_passage_tests.rs"]
mod tests;
