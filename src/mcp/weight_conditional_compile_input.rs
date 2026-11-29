// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Raw JSON number lexemes prevent rounding an admitted 80-bit integer.

use anyhow::{bail, ensure, Context, Result};
use num_bigint::{BigInt, Sign};
use serde::Deserialize;
use serde_json::value::RawValue;

use super::exact::{Budget, Rational};
use super::MAX_INPUT_BYTES;

/// Typed conditional-law request. Deserialize with the byte entrypoint for the
/// ingress bound. Every field is revalidated by the pure typed analyzer.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConditionalCompileInput {
	schema: String,
	probabilities: Box<RawValue>,
	increments: Box<RawValue>,
	next_utilities: Box<RawValue>,
	next_observation_cells: Box<RawValue>,
}

pub(super) struct Data {
	pub(super) probabilities: Vec<Rational>,
	pub(super) drivers: Vec<Vec<Rational>>,
	pub(super) utilities: Vec<Vec<Rational>>,
	pub(super) cells: Vec<usize>,
	pub(super) cell_count: usize,
}

fn unsigned_integer(text: &str) -> bool {
	text == "0"
		|| (text
			.as_bytes()
			.first()
			.is_some_and(|b| (b'1'..=b'9').contains(b))
			&& text.bytes().all(|b| b.is_ascii_digit()))
}

fn signed_integer(text: &str) -> bool {
	unsigned_integer(text.strip_prefix('-').unwrap_or(text))
}

fn rational(raw: &RawValue, budget: &Budget) -> Result<Rational> {
	budget.check_deadline()?;
	let token = raw.get();
	let value = if token.starts_with('"') {
		let text: String =
			serde_json::from_str(token).context("EXACT_INTEGER_OR_RATIONAL_REQUIRED")?;
		ensure!(text.len() <= 30, "EXACT_INTEGER_OR_RATIONAL_REQUIRED");
		let (numerator, denominator) = match text.split_once('/') {
			Some((n, d)) => {
				ensure!(
					signed_integer(n) && unsigned_integer(d) && d != "0",
					"EXACT_INTEGER_OR_RATIONAL_REQUIRED"
				);
				(n, d)
			}
			None => {
				ensure!(signed_integer(&text), "EXACT_INTEGER_OR_RATIONAL_REQUIRED");
				(text.as_str(), "1")
			}
		};
		let value = Rational::new(
			BigInt::parse_bytes(numerator.as_bytes(), 10)
				.context("EXACT_INTEGER_OR_RATIONAL_REQUIRED")?,
			BigInt::parse_bytes(denominator.as_bytes(), 10)
				.context("EXACT_INTEGER_OR_RATIONAL_REQUIRED")?,
			budget,
		)?;
		ensure!(value.to_string() == text, "NONCANONICAL_RATIONAL");
		value
	} else {
		ensure!(signed_integer(token), "EXACT_INTEGER_OR_RATIONAL_REQUIRED");
		ensure!(
			token.strip_prefix('-').unwrap_or(token).len() <= 25,
			"INPUT_RATIONAL_EXCEEDS_PROFILE"
		);
		Rational::new(
			BigInt::parse_bytes(token.as_bytes(), 10)
				.context("EXACT_INTEGER_OR_RATIONAL_REQUIRED")?,
			BigInt::from(1),
			budget,
		)?
	};
	ensure!(
		value.numerator.bits() <= 80 && value.denominator.bits() <= 80,
		"INPUT_RATIONAL_EXCEEDS_PROFILE"
	);
	Ok(value)
}

fn matrix(
	raw: &RawValue,
	count: usize,
	max_width: usize,
	name: &str,
	budget: &Budget,
) -> Result<Vec<Vec<Rational>>> {
	let rows: Vec<Box<RawValue>> =
		serde_json::from_str(raw.get()).with_context(|| format!("{name}_ROWS"))?;
	ensure!(rows.len() == count, "{name}_ROWS");
	let first = rows.first().with_context(|| format!("{name}_ROWS"))?;
	let first_values: Vec<Box<RawValue>> =
		serde_json::from_str(first.get()).with_context(|| format!("{name}_VECTORS_REQUIRED"))?;
	let width = first_values.len();
	ensure!((1..=max_width).contains(&width), "{name}_WIDTH");
	let vectors = rows
		.iter()
		.map(|row| {
			let values: Vec<Box<RawValue>> =
				serde_json::from_str(row.get()).with_context(|| format!("{name}_RAGGED"))?;
			ensure!(values.len() == width, "{name}_RAGGED");
			Ok(values)
		})
		.collect::<Result<Vec<_>>>()?;
	vectors
		.iter()
		.map(|row| row.iter().map(|value| rational(value, budget)).collect())
		.collect()
}

pub(super) fn decode(input: &ConditionalCompileInput, budget: &mut Budget) -> Result<Data> {
	budget.check_deadline()?;
	let length = input
		.schema
		.len()
		.saturating_add(input.probabilities.get().len())
		.saturating_add(input.increments.get().len())
		.saturating_add(input.next_utilities.get().len())
		.saturating_add(input.next_observation_cells.get().len());
	ensure!(length <= MAX_INPUT_BYTES, "INPUT_BYTE_BUDGET");
	ensure!(
		input.schema == "hepta.ndu.conditional_compile_input.v1",
		"UNSUPPORTED_SCHEMA"
	);
	let raw: Vec<Box<RawValue>> =
		serde_json::from_str(input.probabilities.get()).context("SUPPORT_BOUND_2_TO_32")?;
	ensure!((2..=32).contains(&raw.len()), "SUPPORT_BOUND_2_TO_32");
	let probabilities = raw
		.iter()
		.map(|value| rational(value, budget))
		.collect::<Result<Vec<_>>>()?;
	ensure!(
		probabilities
			.iter()
			.all(|p| p.numerator.sign() == Sign::Plus),
		"POSITIVE_NORMALIZED_COMPLETE_SUPPORT_REQUIRED"
	);
	let mut total = Rational::zero();
	for p in &probabilities {
		total = budget.add(&total, p)?;
	}
	ensure!(
		total == Rational::one(),
		"POSITIVE_NORMALIZED_COMPLETE_SUPPORT_REQUIRED"
	);
	let n = probabilities.len();
	let drivers = matrix(&input.increments, n, 4, "DRIVER", budget)?;
	let utilities = matrix(&input.next_utilities, n, 8, "UTILITY", budget)?;
	let raw_cells: Vec<Box<RawValue>> = serde_json::from_str(input.next_observation_cells.get())
		.context("OBSERVATION_PARTITION_REQUIRED")?;
	ensure!(raw_cells.len() == n, "OBSERVATION_PARTITION_REQUIRED");
	let mut cells = Vec::with_capacity(n);
	for raw in raw_cells {
		// Bare numeric -0 is Python integer zero; strings and bools are not cells.
		let token = raw.get();
		ensure!(signed_integer(token), "OBSERVATION_PARTITION_REQUIRED");
		let cell = if token == "-0" {
			0
		} else {
			token
				.parse::<usize>()
				.context("OBSERVATION_PARTITION_REQUIRED")?
		};
		ensure!(cell < n, "OBSERVATION_PARTITION_REQUIRED");
		cells.push(cell);
	}
	let mut unique = cells.clone();
	unique.sort_unstable();
	unique.dedup();
	let cell_count = unique.len();
	if unique != (0..cell_count).collect::<Vec<_>>() {
		bail!("CANONICAL_CONTIGUOUS_CELL_LABELS_REQUIRED");
	}
	Ok(Data {
		probabilities,
		drivers,
		utilities,
		cells,
		cell_count,
	})
}
