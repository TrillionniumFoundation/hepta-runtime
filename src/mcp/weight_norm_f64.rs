// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Serialized exact binary64 budgets for immutable mixed-precision cohorts.
//!
//! The dependency-free arithmetic module owns all numeric decisions. This
//! adapter preserves the existing owner error type and receipt field names.

use anyhow::Result;
use serde::Serialize;

#[path = "weight_norm_f64_arithmetic.rs"]
mod arithmetic;

#[derive(Debug, Serialize)]
pub(super) struct F64UpdateBudget {
	pub maximum_update_l2_norm: f64,
	pub radius_f64_bits: String,
	pub squared_update_units_hex: String,
	pub squared_update_unit_exponent: i32,
	pub elements_checked: usize,
	pub within_budget: bool,
	pub arithmetic: &'static str,
}

pub(super) fn check_pairs(
	pairs: impl IntoIterator<Item = (f64, f64)>,
	radius: f64,
) -> Result<F64UpdateBudget> {
	let exact = arithmetic::check_pairs(pairs, radius)?;
	Ok(F64UpdateBudget {
		maximum_update_l2_norm: exact.maximum_update_l2_norm,
		radius_f64_bits: exact.radius_f64_bits,
		squared_update_units_hex: exact.squared_update_units_hex,
		squared_update_unit_exponent: exact.squared_update_unit_exponent,
		elements_checked: exact.elements_checked,
		within_budget: exact.within_budget,
		arithmetic: exact.arithmetic,
	})
}
