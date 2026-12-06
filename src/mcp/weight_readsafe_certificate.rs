// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Exact checking of two supplied READ49 LP witnesses and serialized parameters.
//!
//! The original and serialization-guard systems use A delta >= b. Continuous
//! primal/dual optimality and the actual F64 candidate are separate results.
//! No solver, neural forward, file writer, source authenticator or admission
//! token is provided. A semantic owner must independently reconstruct the rows.

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::time::{Duration, Instant};

use super::weight_exact_rational::{Budget, Rational, RationalHex};

pub const MAX_INPUT_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_OUTPUT_BYTES: usize = 128 * 1024;
const PROFILE: &str = "hepta.readsafe49.frozen-primal-dual-and-serialized.v1";
const COLUMNS: usize = 49;
const ADMISSION_ROWS: usize = 2 * COLUMNS;
const MAX_ROWS: usize = 192 + ADMISSION_ROWS;
const INPUT_BITS: u64 = 4096;
const INTERMEDIATE_BITS: u64 = 16384;
const MAX_WORK: u64 = 2_000_000;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SourceBindings {
	original_checkpoint_sha256: String,
	candidate_checkpoint_sha256: String,
	constraints_sha256: String,
	original_witness_sha256: String,
	guard_witness_sha256: String,
	native_capture_sha256: String,
	ndu_graph_sha256: [String; 2],
}

impl SourceBindings {
	fn validate(&self) -> Result<()> {
		for value in [
			&self.original_checkpoint_sha256,
			&self.candidate_checkpoint_sha256,
			&self.constraints_sha256,
			&self.original_witness_sha256,
			&self.guard_witness_sha256,
			&self.native_capture_sha256,
			&self.ndu_graph_sha256[0],
			&self.ndu_graph_sha256[1],
		] {
			if !digest_shape(value) {
				bail!("invalid declared READ certificate source digest");
			}
		}
		Ok(())
	}
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Witness {
	primal_delta: Vec<RationalHex>,
	dual_lambda: Vec<RationalHex>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
	schema: String,
	row_count: usize,
	matrix_f64_le_hex: String,
	anchor_f64_le_hex: String,
	candidate_f64_le_hex: String,
	original_rhs: Vec<RationalHex>,
	guard_rhs: Vec<RationalHex>,
	original_witness: Witness,
	guard_witness: Witness,
	declared_sources: SourceBindings,
}

fn digest_shape(text: &str) -> bool {
	text.len() == 64
		&& text
			.bytes()
			.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn request_sha256(raw: &[u8]) -> String {
	Sha256::digest(raw)
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect()
}

fn word_digest(words: &[u64]) -> String {
	let mut digest = Sha256::new();
	for word in words {
		digest.update(word.to_le_bytes());
	}
	digest
		.finalize()
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect()
}

fn words(text: &str, count: usize, budget: &mut Budget) -> Result<(Vec<u64>, Vec<Rational>)> {
	if text.len() != count * 16 {
		bail!("READ certificate F64 word extent mismatch");
	}
	fn digit(b: u8) -> Result<u8> {
		match b {
			b'0'..=b'9' => Ok(b - b'0'),
			b'a'..=b'f' => Ok(b - b'a' + 10),
			_ => bail!("READ certificate words require lowercase hexadecimal"),
		}
	}
	let mut stored = Vec::with_capacity(count);
	let mut exact = Vec::with_capacity(count);
	for text in text.as_bytes().chunks_exact(16) {
		budget.step()?;
		let mut bytes = [0_u8; 8];
		for (index, pair) in text.chunks_exact(2).enumerate() {
			bytes[index] = (digit(pair[0])? << 4) | digit(pair[1])?;
		}
		let word = u64::from_le_bytes(bytes);
		exact.push(Rational::binary64(word, budget)?);
		stored.push(word);
	}
	Ok((stored, exact))
}

fn rationals(values: &[RationalHex], budget: &mut Budget) -> Result<Vec<Rational>> {
	values
		.iter()
		.map(|v| Rational::parse(v, INPUT_BITS, budget))
		.collect()
}

fn dot(a: &[Rational], b: &[Rational], budget: &mut Budget) -> Result<Rational> {
	if a.len() != b.len() {
		bail!("exact READ dot-product dimension mismatch");
	}
	let mut result = Rational::integer(0);
	for (a, b) in a.iter().zip(b) {
		result = result.add(&a.multiply(b, budget)?, budget)?;
	}
	Ok(result)
}

fn norm(values: &[Rational], budget: &mut Budget) -> Result<Rational> {
	let mut result = Rational::integer(0);
	for value in values {
		result = result.add(&value.absolute(), budget)?;
	}
	Ok(result)
}

struct Feasibility {
	violated_rows: Vec<usize>,
	minimum_slack: Rational,
}

impl Feasibility {
	fn passed(&self) -> bool {
		self.violated_rows.is_empty()
	}

	fn report(&self) -> Value {
		json!({"all_halfspaces_passed":self.passed(), "violated_rows":self.violated_rows,
			"minimum_slack_exact":self.minimum_slack.wire()})
	}
}

fn feasible(
	matrix: &[Rational],
	rhs: &[Rational],
	point: &[Rational],
	budget: &mut Budget,
) -> Result<Feasibility> {
	let mut minimum: Option<Rational> = None;
	let mut violated_rows = Vec::new();
	for (index, (row, right)) in matrix.chunks_exact(COLUMNS).zip(rhs).enumerate() {
		let slack = dot(row, point, budget)?.subtract(right, budget)?;
		if slack.is_negative() {
			violated_rows.push(index);
		}
		let replace = match &minimum {
			None => true,
			Some(value) => slack.compare(value, budget)? == Ordering::Less,
		};
		if replace {
			minimum = Some(slack);
		}
	}
	Ok(Feasibility {
		violated_rows,
		minimum_slack: minimum.ok_or_else(|| anyhow::anyhow!("READ system has no rows"))?,
	})
}

fn check_admission_rows(
	matrix: &[Rational],
	rhs: &[Rational],
	anchor: &[Rational],
	budget: &mut Budget,
) -> Result<()> {
	let offset = rhs.len() - ADMISSION_ROWS;
	let limit = Rational::integer(1_000_000);
	for (coordinate, center) in anchor.iter().enumerate() {
		for (side, sign) in [(0, 1), (1, -1)] {
			let index = offset + 2 * coordinate + side;
			for column in 0..COLUMNS {
				let expected = Rational::integer(if column == coordinate { sign } else { 0 });
				if matrix[index * COLUMNS + column] != expected {
					bail!("READ certificate admission matrix suffix differs");
				}
			}
			let expected = if sign == 1 {
				limit.negative().subtract(center, budget)?
			} else {
				center.subtract(&limit, budget)?
			};
			if rhs[index] != expected {
				bail!("READ certificate admission RHS suffix differs");
			}
		}
	}
	Ok(())
}

fn serialization_guard(
	matrix: &[Rational],
	original: &[Rational],
	supplied: &[Rational],
	anchor: &[Rational],
	budget: &mut Budget,
) -> Result<(bool, Rational)> {
	let unit = Rational::power_of_two(-53, budget)?;
	let half_subnormal = Rational::power_of_two(-1075, budget)?;
	let two = Rational::integer(2);
	let mut radii = Vec::with_capacity(COLUMNS);
	for value in anchor {
		let radius = unit
			.multiply(&value.absolute().add(&two, budget)?, budget)?
			.add(&half_subnormal, budget)?;
		radii.push(radius);
	}
	let guard_radius = two.subtract(&norm(&radii, budget)?, budget)?;
	if guard_radius.is_negative() || guard_radius.is_zero() {
		bail!("READ serialization guard has no positive norm domain");
	}
	let mut matches = true;
	for ((row, old), guard) in matrix.chunks_exact(COLUMNS).zip(original).zip(supplied) {
		let absolute: Vec<_> = row.iter().map(Rational::absolute).collect();
		let expected = old.add(&dot(&absolute, &radii, budget)?, budget)?;
		matches &= expected == *guard;
	}
	Ok((matches, guard_radius))
}

struct CheckedWitness {
	report: Value,
	primal: Vec<Rational>,
	lower: Option<Rational>,
	optimal: bool,
	within_cap: bool,
}

fn witness_report(
	matrix: &[Rational],
	rhs: &[Rational],
	witness: &Witness,
	radius: &Rational,
	budget: &mut Budget,
) -> Result<CheckedWitness> {
	let primal = rationals(&witness.primal_delta, budget)?;
	let dual = rationals(&witness.dual_lambda, budget)?;
	let primal_check = feasible(matrix, rhs, &primal, budget)?;
	let upper = norm(&primal, budget)?;
	let objective = dot(rhs, &dual, budget)?;
	let mut infinity = Rational::integer(0);
	for column in 0..COLUMNS {
		let mut value = Rational::integer(0);
		for (row, multiplier) in matrix.chunks_exact(COLUMNS).zip(&dual) {
			value = value.add(&row[column].multiply(multiplier, budget)?, budget)?;
		}
		let absolute = value.absolute();
		if absolute.compare(&infinity, budget)? == Ordering::Greater {
			infinity = absolute;
		}
	}
	let negative_rows: Vec<_> = dual
		.iter()
		.enumerate()
		.filter_map(|(i, v)| v.is_negative().then_some(i))
		.collect();
	let dual_feasible = negative_rows.is_empty()
		&& infinity.compare(&Rational::integer(1), budget)? != Ordering::Greater;
	let difference = upper.subtract(&objective, budget)?;
	let both = primal_check.passed() && dual_feasible;
	if both && difference.is_negative() {
		bail!("READ primal-dual weak-duality consistency failed");
	}
	let optimal = both && difference.is_zero();
	let within_cap = upper.compare(radius, budget)? != Ordering::Greater;
	let report = json!({
		"primal":primal_check.report(), "primal_L1_exact":upper.wire(),
		"primal_within_named_norm_domain":within_cap,
		"negative_dual_rows":negative_rows, "dual_norm_infinity_exact":infinity.wire(),
		"dual_feasible":dual_feasible, "dual_objective_exact":objective.wire(),
		"certified_lower_bound_exact":dual_feasible.then(|| objective.wire()),
		"objective_difference_exact":difference.wire(),
		"certified_gap_exact":both.then(|| difference.wire()),
		"exact_continuous_L1_optimality_certified":optimal,
		"named_system_minimum_L1_exceeds_two":dual_feasible && objective.compare(&Rational::integer(2), budget)? == Ordering::Greater,
		"solver_calls":0, "basis_searches":0, "primal_or_dual_changed":false
	});
	Ok(CheckedWitness {
		report,
		primal,
		lower: dual_feasible.then_some(objective),
		optimal,
		within_cap,
	})
}

fn nearest_even(target: &Rational, word: u64, budget: &mut Budget) -> Result<bool> {
	if target.is_zero() {
		return Ok(word == 0);
	}
	let value = Rational::binary64(word, budget)?;
	if value.is_zero() && (word >> 63 != 0) != target.is_negative() {
		return Ok(false);
	}
	fn neighbor(word: u64, up: bool, value: &Rational, budget: &mut Budget) -> Result<Rational> {
		let next = if word & 0x7fff_ffff_ffff_ffff == 0 {
			if up {
				1
			} else {
				(1_u64 << 63) | 1
			}
		} else if up == (word >> 63 == 0) {
			word + 1
		} else {
			word - 1
		};
		if (next >> 52) & 0x7ff == 0x7ff {
			// A virtual next grid point supplies the overflow midpoint. The
			// greatest finite word is odd, so a midpoint itself is refused.
			let ulp = Rational::power_of_two(971, budget)?;
			if up {
				value.add(&ulp, budget)
			} else {
				value.subtract(&ulp, budget)
			}
		} else {
			Rational::binary64(next, budget)
		}
	}
	let previous = neighbor(word, false, &value, budget)?;
	let next = neighbor(word, true, &value, budget)?;
	let half = Rational::power_of_two(-1, budget)?;
	let lower = previous.add(&value, budget)?.multiply(&half, budget)?;
	let upper = next.add(&value, budget)?.multiply(&half, budget)?;
	let lower_cmp = target.compare(&lower, budget)?;
	let upper_cmp = target.compare(&upper, budget)?;
	let even = word & 1 == 0;
	Ok(
		(lower_cmp == Ordering::Greater || (lower_cmp == Ordering::Equal && even))
			&& (upper_cmp == Ordering::Less || (upper_cmp == Ordering::Equal && even)),
	)
}

/// Check one fixed request without model/file access or an optimization step.
pub fn verify(raw: &[u8], expected_request_sha256: &str) -> Result<String> {
	verify_until(
		raw,
		expected_request_sha256,
		Instant::now() + Duration::from_secs(10),
	)
}

/// Preserve the composite owner's original deadline across every sub-proof.
pub(crate) fn verify_until(
	raw: &[u8],
	expected_request_sha256: &str,
	outer_end: Instant,
) -> Result<String> {
	let started = Instant::now();
	if started >= outer_end {
		bail!("proof deadline expired before admission");
	}
	if raw.is_empty() || raw.len() > MAX_INPUT_BYTES || !digest_shape(expected_request_sha256) {
		bail!("READ certificate request size or digest shape refused");
	}
	if request_sha256(raw) != expected_request_sha256 {
		bail!("READ certificate request SHA256 mismatch");
	}
	let request: Request = serde_json::from_slice(raw)
		.map_err(|_| anyhow::anyhow!("invalid READ certificate JSON"))?;
	let rows = request.row_count;
	if request.schema != PROFILE
		|| !(ADMISSION_ROWS..=MAX_ROWS).contains(&rows)
		|| request.original_rhs.len() != rows
		|| request.guard_rhs.len() != rows
		|| request.original_witness.primal_delta.len() != COLUMNS
		|| request.guard_witness.primal_delta.len() != COLUMNS
		|| request.original_witness.dual_lambda.len() != rows
		|| request.guard_witness.dual_lambda.len() != rows
	{
		bail!("READ certificate profile or dimensions refused");
	}
	request.declared_sources.validate()?;
	let mut budget = Budget::until(
		INTERMEDIATE_BITS,
		MAX_WORK,
		outer_end.min(started + Duration::from_secs(10)),
	);
	let (matrix_words, matrix) = words(&request.matrix_f64_le_hex, rows * COLUMNS, &mut budget)?;
	let (anchor_words, anchor) = words(&request.anchor_f64_le_hex, COLUMNS, &mut budget)?;
	let (candidate_words, candidate) = words(&request.candidate_f64_le_hex, COLUMNS, &mut budget)?;
	for value in &matrix {
		if value
			.absolute()
			.compare(&Rational::integer(1), &mut budget)?
			== Ordering::Greater
		{
			bail!("READ matrix coefficient magnitude exceeds one");
		}
	}
	for value in &anchor {
		if value
			.absolute()
			.compare(&Rational::integer(1_000_000), &mut budget)?
			== Ordering::Greater
		{
			bail!("READ anchor parameter magnitude exceeds the fixed domain");
		}
	}
	let original_rhs = rationals(&request.original_rhs, &mut budget)?;
	let guard_rhs = rationals(&request.guard_rhs, &mut budget)?;
	check_admission_rows(&matrix, &original_rhs, &anchor, &mut budget)?;
	let (guard_matches, guard_radius) =
		serialization_guard(&matrix, &original_rhs, &guard_rhs, &anchor, &mut budget)?;
	let original = witness_report(
		&matrix,
		&original_rhs,
		&request.original_witness,
		&Rational::integer(2),
		&mut budget,
	)?;
	let guarded = witness_report(
		&matrix,
		&guard_rhs,
		&request.guard_witness,
		&guard_radius,
		&mut budget,
	)?;
	let delta = candidate
		.iter()
		.zip(&anchor)
		.map(|(after, before)| after.subtract(before, &mut budget))
		.collect::<Result<Vec<_>>>()?;
	let actual_norm = norm(&delta, &mut budget)?;
	let original_check = feasible(&matrix, &original_rhs, &delta, &mut budget)?;
	let guard_check = feasible(&matrix, &guard_rhs, &delta, &mut budget)?;
	let within_budget =
		actual_norm.compare(&Rational::integer(2), &mut budget)? != Ordering::Greater;
	let mut parameter_domain = true;
	for value in &candidate {
		parameter_domain &= value
			.absolute()
			.compare(&Rational::integer(1_000_000), &mut budget)?
			!= Ordering::Greater;
	}
	let changed_words: Vec<_> = anchor_words
		.iter()
		.zip(&candidate_words)
		.enumerate()
		.filter_map(|(i, (a, b))| (a != b).then_some(i))
		.collect();
	let mut rounding_mismatches = Vec::new();
	for (index, ((center, displacement), word)) in anchor
		.iter()
		.zip(&guarded.primal)
		.zip(&candidate_words)
		.enumerate()
	{
		if !nearest_even(&center.add(displacement, &mut budget)?, *word, &mut budget)? {
			rounding_mismatches.push(index);
		}
	}
	let actual_gap = if original_check.passed() {
		original
			.lower
			.as_ref()
			.map(|lower| actual_norm.subtract(lower, &mut budget))
			.transpose()?
	} else {
		None
	};
	if actual_gap.as_ref().is_some_and(Rational::is_negative) {
		bail!("serialized READ weak-duality consistency failed");
	}
	let arithmetic_gate = original_check.passed() && within_budget && parameter_domain;
	let combined_gate = arithmetic_gate
		&& guard_matches
		&& original.optimal
		&& guarded.optimal
		&& guarded.within_cap
		&& rounding_mismatches.is_empty();
	budget.step()?;
	let output = serde_json::Value::Object(
		[
			(
				"schema",
				json!("hepta.readsafe49.frozen-certificate-result.v1"),
			),
			("profile", json!(PROFILE)),
			("request_sha256", json!(expected_request_sha256)),
			("request_bytes", json!(raw.len())),
			(
				"implementation_source_sha256",
				json!(request_sha256(include_bytes!(
					"weight_readsafe_certificate.rs"
				))),
			),
			(
				"arithmetic_source_sha256",
				json!(request_sha256(include_bytes!("weight_exact_rational.rs"))),
			),
			("declared_sources", json!(request.declared_sources)),
			("rows", json!(rows)),
			("columns", json!(COLUMNS)),
			("orientation", json!("A_delta_greater_or_equal_b")),
			("admission_rows_verified", json!(ADMISSION_ROWS)),
			("matrix_f64_sha256", json!(word_digest(&matrix_words))),
			("anchor_f64_sha256", json!(word_digest(&anchor_words))),
			("candidate_f64_sha256", json!(word_digest(&candidate_words))),
			("changed_READ_word_coordinates", json!(changed_words)),
			("original_continuous", json!(original.report)),
			("guard_continuous", json!(guarded.report)),
			(
				"serialization_guard_rhs_reconstructed",
				json!(guard_matches),
			),
			("guard_L1_radius_exact", json!(guard_radius.wire())),
			("serialized_original_system", json!(original_check.report())),
			("serialized_guard_system", json!(guard_check.report())),
			("serialized_effective_L1_exact", json!(actual_norm.wire())),
			("serialized_L1_budget_passed", json!(within_budget)),
			(
				"serialized_original_system_certified_gap_exact",
				json!(actual_gap.as_ref().map(Rational::wire)),
			),
			(
				"serialized_nearest_even_guard_point_mismatches",
				json!(rounding_mismatches),
			),
			(
				"serialized_parameter_domain_passed",
				json!(parameter_domain),
			),
			(
				"serialized_candidate_arithmetic_gate_passed",
				json!(arithmetic_gate),
			),
			(
				"supplied_witnesses_and_serialized_candidate_verified",
				json!(combined_gate),
			),
			("source_authenticated", json!(false)),
			("native_features_or_safe_sets_reconstructed", json!(false)),
			("non_READ_checkpoint_protection_verified", json!(false)),
			("native_value_retention_verified", json!(false)),
			("admitted", json!(false)),
			("production_eligible", json!(false)),
			("serialized_exact_optimality_claimed", json!(false)),
			("solver_calls", json!(0)),
			("optimizer_steps", json!(0)),
			("neural_forwards", json!(0)),
			("file_writes", json!(0)),
			("arithmetic_work_units", json!(budget.work_used())),
			("arithmetic_work_budget", json!(MAX_WORK)),
			("input_integer_bit_budget", json!(INPUT_BITS)),
			("intermediate_integer_bit_budget", json!(INTERMEDIATE_BITS)),
			("cooperative_arithmetic_deadline_seconds", json!(10)),
			(
				"wall_seconds_before_serialization",
				json!(started.elapsed().as_secs_f64()),
			),
		]
		.into_iter()
		.map(|(name, value)| (name.to_owned(), value))
		.collect(),
	);
	let encoded = serde_json::to_string(&output)?;
	if encoded.len() > MAX_OUTPUT_BYTES {
		bail!("READ certificate result byte budget exceeded");
	}
	budget.step()?;
	Ok(encoded)
}

#[cfg(test)]
#[path = "weight_readsafe_certificate_tests.rs"]
mod weight_readsafe_certificate_tests;
