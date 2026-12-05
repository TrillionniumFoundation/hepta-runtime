// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Parent-only observation of the existing sequential software binary32 graph.
//! The cached inputs are caller-owned authenticated bytes, not encoder provenance.

use anyhow::{ensure, Result};
use serde::Serialize;
use std::time::Instant;

use super::{capacity, deadline, semantic};

pub(super) const PROFILE: &str = "hepta.laya.cached-parent-sequential-software-f32.v1";

#[derive(Debug, Serialize)]
pub(super) struct Report {
	pub profile: &'static str,
	pub numerical_operator_profile: &'static str,
	pub examples: usize,
	pub option_heads: usize,
	pub logits_bits: Vec<u32>,
	pub argmax_classes: Vec<u8>,
	pub correct_rows: Vec<usize>,
	pub correct_count: usize,
	pub ties_keep_first_class: bool,
	pub candidate_logits_computed: bool,
	pub torch_hip_equivalence_claimed: bool,
	pub activation_authority: bool,
}

fn classify(logits: &[u32], targets: &[u8]) -> Result<(Vec<u8>, Vec<usize>)> {
	ensure!(
		logits.len() == semantic::HEADS
			&& targets.len() == semantic::ROWS
			&& targets
				.iter()
				.all(|target| (*target as usize) < semantic::OPTIONS),
		"parent baseline classification geometry differs"
	);
	let mut predictions = Vec::with_capacity(semantic::ROWS);
	let mut correct = Vec::new();
	for (row, (values, target)) in logits
		.chunks_exact(semantic::OPTIONS)
		.zip(targets)
		.enumerate()
	{
		let mut best = 0;
		let mut best_value = semantic::f32_units(values[0])?;
		for (class, word) in values.iter().enumerate().skip(1) {
			let value = semantic::f32_units(*word)?;
			if value > best_value {
				best = class;
				best_value = value;
			}
		}
		predictions.push(best as u8);
		if best == *target as usize {
			correct.push(row);
		}
	}
	Ok((predictions, correct))
}

pub(super) fn evaluate(input: &capacity::Input<'_>, until: Instant) -> Result<Report> {
	deadline(until)?;
	ensure!(
		input.hidden.len() == semantic::HEADS * semantic::WIDTH
			&& input.base_weight.len() == semantic::WIDTH
			&& input.parent_a.len() == semantic::WIDTH,
		"parent baseline fixed geometry differs"
	);
	let mut logits = Vec::with_capacity(semantic::HEADS);
	for hidden in input.hidden.chunks_exact(semantic::WIDTH) {
		deadline(until)?;
		let mut base = 0_u32;
		let mut inner = 0_u32;
		for (index, word) in hidden.iter().enumerate() {
			if index % 64 == 0 {
				deadline(until)?;
			}
			base = semantic::software_add(
				base,
				semantic::software_mul(input.base_weight[index], *word)?,
			)?;
			inner = semantic::software_add(
				inner,
				semantic::software_mul(input.parent_a[index], *word)?,
			)?;
		}
		// The same five operations/order as the parent branch in semantic::evaluate:
		// two separate ordered dot products, then base+bias, B*inner, final add.
		base = semantic::software_add(base, input.base_bias)?;
		logits.push(semantic::software_add(
			base,
			semantic::software_mul(input.fixed_b, inner)?,
		)?);
	}
	let (argmax_classes, correct_rows) = classify(&logits, input.targets)?;
	deadline(until)?;
	let correct_count = correct_rows.len();
	Ok(Report {
		profile: PROFILE,
		numerical_operator_profile: semantic::PROFILE,
		examples: semantic::ROWS,
		option_heads: semantic::HEADS,
		logits_bits: logits,
		argmax_classes,
		correct_rows,
		correct_count,
		ties_keep_first_class: true,
		candidate_logits_computed: false,
		torch_hip_equivalence_claimed: false,
		activation_authority: false,
	})
}

#[cfg(test)]
#[path = "weight_cached_readout_baseline_tests.rs"]
mod tests;
