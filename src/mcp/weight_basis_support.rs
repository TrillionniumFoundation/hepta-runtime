// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Narrow in-process access to the existing duplicate-safe JSON and exact F32
//! norm primitives. This adds no MCP endpoint or artifact authority.

use anyhow::{bail, Result};
use serde_json::Value;

pub(crate) fn unique_header(bytes: &[u8]) -> Result<Value> {
	super::rea_evidence::parse_unique_json(bytes)
}

pub(crate) fn exact_f32_budget(
	before: &[f32],
	after: &[f32],
	radius: f64,
) -> Result<(bool, String)> {
	if before.len() != after.len() {
		bail!("F32 norm source and candidate widths differ");
	}
	let checked =
		super::weight_norm::check_pairs(before.iter().copied().zip(after.iter().copied()), radius)?;
	Ok((checked.within_budget, checked.squared_update_units_hex))
}
