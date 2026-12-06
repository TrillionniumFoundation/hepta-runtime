// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Read-only exact feasible-candidate and L1 gap verification for a supplied LP.
//!
//! Profile: 49 displacement coordinates, Linf <= 16 and L1 <= 128.
//! Original final rational RHS values gate primal feasibility. Only the dual
//! objective uses the upward 2^-128 envelope. No solver, model execution, file
//! path, authority token, candidate writer, or MCP registration is present.

use anyhow::{bail, Result};
use num_bigint::{BigInt, BigUint, Sign};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};

pub const MAX_INPUT_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_OUTPUT_BYTES: usize = 64 * 1024;
const COLUMNS: usize = 49;
const MAX_ROWS: usize = 2048;
const RHS_BITS: u64 = 4096;
const INTEGER_BITS: u64 = 8192;
const UNIT: usize = 1074;
const CEILING_BITS: usize = 128;
const MAX_SCALAR_PRODUCTS: usize = 2 * MAX_ROWS * COLUMNS;
const PROFILE: &str = "hepta.belief49.frozen-final-l1-gap.v1";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SourcePins {
	matrix_npz_sha256: String,
	constraints_gzip_sha256: String,
	constraints_raw_sha256: String,
	original_checkpoint_sha256: String,
	candidate_checkpoint_sha256: String,
	optimizer_sha256: String,
	fit_seal_sha256: String,
	original_manifest_sha256: String,
}

impl SourcePins {
	fn check(&self) -> Result<()> {
		for value in [
			&self.matrix_npz_sha256,
			&self.constraints_gzip_sha256,
			&self.constraints_raw_sha256,
			&self.original_checkpoint_sha256,
			&self.candidate_checkpoint_sha256,
			&self.optimizer_sha256,
			&self.fit_seal_sha256,
			&self.original_manifest_sha256,
		] {
			if !is_digest(value) {
				bail!("invalid declared source digest");
			}
		}
		Ok(())
	}
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RationalHex {
	numerator_hex: String,
	denominator_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
	schema: String,
	row_count: usize,
	matrix_f64_le_hex: String,
	anchor_f64_le_hex: String,
	candidate_f64_le_hex: String,
	dual_f64_le_hex: String,
	final_rhs: Vec<RationalHex>,
	declared_sources: SourcePins,
}

struct Deadline(Instant);

impl Deadline {
	fn check(&self) -> Result<()> {
		if self.0.elapsed() >= Duration::from_secs(10) {
			bail!("certificate cooperative deadline exceeded");
		}
		Ok(())
	}
}

fn is_digest(value: &str) -> bool {
	value.len() == 64
		&& value
			.bytes()
			.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn request_sha256(raw: &[u8]) -> String {
	Sha256::digest(raw)
		.iter()
		.map(|byte| format!("{byte:02x}"))
		.collect()
}

// This function BODY is a byte-for-byte copy of the pinned PR418 source's
// units body. UNIT_ORIGIN.json records both full-file and function-body SHA.
// This is a reviewed copy, not a call through the production module.
#[rustfmt::skip]
fn units(bits: u64) -> Result<BigInt> {
	let exponent = ((bits >> 52) & 0x7ff) as usize;
	if exponent == 0x7ff {
		bail!("certificate requires finite binary64 encodings");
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

fn cap(value: BigInt) -> Result<BigInt> {
	if value.magnitude().bits() > INTEGER_BITS {
		bail!("certificate integer bit limit exceeded");
	}
	Ok(value)
}

fn add(a: &BigInt, b: &BigInt) -> Result<BigInt> {
	if a.magnitude().bits().max(b.magnitude().bits()) + 1 > INTEGER_BITS {
		bail!("certificate addition operand bound exceeded");
	}
	cap(a + b)
}

fn sub(a: &BigInt, b: &BigInt) -> Result<BigInt> {
	if a.magnitude().bits().max(b.magnitude().bits()) + 1 > INTEGER_BITS {
		bail!("certificate subtraction operand bound exceeded");
	}
	cap(a - b)
}

fn mul(a: &BigInt, b: &BigInt) -> Result<BigInt> {
	if a.magnitude().bits() + b.magnitude().bits() > INTEGER_BITS {
		bail!("certificate multiplication operand bound exceeded");
	}
	cap(a * b)
}

fn shift(a: &BigInt, bits: usize) -> Result<BigInt> {
	if bits > INTEGER_BITS as usize || a.magnitude().bits() + bits as u64 > INTEGER_BITS {
		bail!("certificate shift operand bound exceeded");
	}
	cap(a << bits)
}

fn magnitude(a: &BigInt) -> BigInt {
	BigInt::from_biguint(Sign::Plus, a.magnitude().clone())
}

fn digit(value: u8) -> Result<u8> {
	match value {
		b'0'..=b'9' => Ok(value - b'0'),
		b'a'..=b'f' => Ok(value - b'a' + 10),
		_ => bail!("F64 words require lowercase hexadecimal"),
	}
}

fn words(text: &str, count: usize, deadline: &Deadline) -> Result<Vec<u64>> {
	let expected = count
		.checked_mul(16)
		.ok_or_else(|| anyhow::anyhow!("word count overflow"))?;
	if text.len() != expected {
		bail!("F64 word extent mismatch");
	}
	let mut result = Vec::with_capacity(count);
	for (index, chunk) in text.as_bytes().chunks_exact(16).enumerate() {
		if index.is_multiple_of(64) {
			deadline.check()?;
		}
		let mut encoded = [0_u8; 8];
		for (j, pair) in chunk.chunks_exact(2).enumerate() {
			encoded[j] = (digit(pair[0])? << 4) | digit(pair[1])?;
		}
		let word = u64::from_le_bytes(encoded);
		if ((word >> 52) & 0x7ff) == 0x7ff {
			bail!("certificate requires finite F64 words");
		}
		result.push(word);
	}
	Ok(result)
}

fn parse_integer(text: &str, positive: bool) -> Result<BigInt> {
	let negative = text.starts_with('-');
	let body = if negative { &text[1..] } else { text };
	if body.is_empty()
		|| body.len() > (RHS_BITS / 4) as usize
		|| !body
			.bytes()
			.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
		|| (body.len() > 1 && body.starts_with('0'))
		|| (negative && body == "0")
		|| (positive && (negative || body == "0"))
	{
		bail!("invalid or oversized canonical RHS integer");
	}
	// Length and syntax are checked before this bounded allocation.
	let value = BigInt::parse_bytes(text.as_bytes(), 16)
		.ok_or_else(|| anyhow::anyhow!("RHS integer parse failed"))?;
	if value.magnitude().bits() > RHS_BITS {
		bail!("RHS integer bit limit exceeded");
	}
	Ok(value)
}

fn ceil_rhs(numerator: &BigInt, denominator: &BigInt) -> Result<BigInt> {
	if denominator.sign() != Sign::Plus {
		bail!("RHS denominator must be positive");
	}
	let scaled = shift(numerator, CEILING_BITS)?;
	// BigInt division truncates toward zero; only a positive remainder needs
	// +1 for ceiling. In particular negative RHS values round toward +infinity.
	let truncated = cap(&scaled / denominator)?;
	let remainder = sub(&scaled, &mul(&truncated, denominator)?)?;
	let ceiling = if remainder.sign() == Sign::Plus {
		add(&truncated, &BigInt::from(1_u8))?
	} else {
		truncated
	};
	let check = sub(&mul(&ceiling, denominator)?, &scaled)?;
	if check.sign() == Sign::Minus || &check >= denominator {
		bail!("internal upward RHS envelope verification failed");
	}
	Ok(ceiling)
}

fn exact(numerator: &BigInt, exponent: i32, denominator: &BigInt) -> Result<Value> {
	if denominator.sign() != Sign::Plus {
		bail!("exact output denominator must be positive");
	}
	cap(numerator.clone())?;
	cap(denominator.clone())?;
	if numerator.sign() == Sign::NoSign {
		return Ok(json!({"numerator_hex": "0", "binary_exponent": 0, "denominator_hex": "1"}));
	}
	let trailing = numerator.magnitude().trailing_zeros().unwrap_or(0);
	let exponent = exponent
		.checked_add(i32::try_from(trailing)?)
		.ok_or_else(|| anyhow::anyhow!("exact output exponent overflow"))?;
	Ok(json!({
		"numerator_hex": (numerator >> usize::try_from(trailing)?).to_str_radix(16),
		"binary_exponent": exponent,
		"denominator_hex": denominator.to_str_radix(16),
	}))
}

pub fn verify(raw: &[u8], expected_request_sha256: &str) -> Result<Value> {
	let deadline = Deadline(Instant::now());
	if raw.len() > MAX_INPUT_BYTES || raw.is_empty() {
		bail!("certificate input byte limit exceeded");
	}
	if !is_digest(expected_request_sha256) {
		bail!("invalid expected request digest");
	}
	let digest = request_sha256(raw);
	if digest != expected_request_sha256 {
		bail!("request SHA-256 mismatch");
	}
	// Bounded bytes limit parsing allocations; dimensions and packed-word
	// extents are checked before decoding any matrix or rational integers.
	let request: Request = serde_json::from_slice(raw)
		.map_err(|_| anyhow::anyhow!("invalid certificate JSON schema"))?;
	deadline.check()?;
	if request.schema != PROFILE
		|| !(1..=MAX_ROWS).contains(&request.row_count)
		|| request.final_rhs.len() != request.row_count
	{
		bail!("certificate profile or row extent mismatch");
	}
	request.declared_sources.check()?;
	let extent = request
		.row_count
		.checked_mul(COLUMNS)
		.ok_or_else(|| anyhow::anyhow!("matrix extent overflow"))?;
	let matrix = words(&request.matrix_f64_le_hex, extent, &deadline)?;
	let anchors = words(&request.anchor_f64_le_hex, COLUMNS, &deadline)?;
	let candidates = words(&request.candidate_f64_le_hex, COLUMNS, &deadline)?;
	let raw_dual = words(&request.dual_f64_le_hex, request.row_count, &deadline)?;
	let one = BigInt::from(1_u8);
	let one_unit = shift(&one, UNIT)?;
	let coefficient_cap = shift(&BigInt::from(1_000_000_u64), UNIT)?;
	let mut displacement = Vec::with_capacity(COLUMNS);
	let mut upper_units = BigInt::from(0_u8);
	let mut linf_units = BigInt::from(0_u8);
	let mut changed_words = 0_usize;
	let mut nonzero_displacements = 0_usize;
	for (&anchor, &candidate) in anchors.iter().zip(&candidates) {
		let anchor_units = cap(units(anchor)?)?;
		let candidate_units = cap(units(candidate)?)?;
		if magnitude(&anchor_units) > coefficient_cap
			|| magnitude(&candidate_units) > coefficient_cap
		{
			bail!("anchor or candidate exceeds native coefficient box");
		}
		let difference = sub(&candidate_units, &anchor_units)?;
		let absolute = magnitude(&difference);
		upper_units = add(&upper_units, &absolute)?;
		linf_units = linf_units.max(absolute);
		changed_words += usize::from(anchor != candidate);
		nonzero_displacements += usize::from(difference.sign() != Sign::NoSign);
		displacement.push(difference);
	}
	if linf_units > shift(&BigInt::from(16_u8), UNIT)? {
		bail!("candidate violates original Linf displacement budget");
	}
	if upper_units > shift(&BigInt::from(128_u8), UNIT)? {
		bail!("candidate violates original L1 displacement budget");
	}
	let mut dual = Vec::with_capacity(request.row_count);
	for word in raw_dual {
		let multiplier = cap(units(word)?)?;
		if multiplier.sign() == Sign::Minus {
			bail!("negative dual multiplier is not clipped");
		}
		dual.push(multiplier);
	}
	let nonzero_multipliers = dual.iter().filter(|x| x.sign() != Sign::NoSign).count();
	let mut adjoint = vec![BigInt::from(0_u8); COLUMNS];
	let mut weighted_rhs = BigInt::from(0_u8);
	let mut scalar_products = 0_usize;
	for (i, ((row, rhs), multiplier)) in matrix
		.chunks_exact(COLUMNS)
		.zip(&request.final_rhs)
		.zip(&dual)
		.enumerate()
	{
		deadline.check()?;
		let numerator = parse_integer(&rhs.numerator_hex, false)?;
		let denominator = parse_integer(&rhs.denominator_hex, true)?;
		if magnitude(&numerator) > mul(&denominator, &BigInt::from(1_000_000_u64))? {
			bail!("final RHS magnitude exceeds profile cap");
		}
		let mut lhs_units = BigInt::from(0_u8);
		for (j, &word) in row.iter().enumerate() {
			let coefficient = cap(units(word)?)?;
			if magnitude(&coefficient) > one_unit {
				bail!("matrix exceeds frozen tanh-plus-bias coefficient domain");
			}
			lhs_units = add(&lhs_units, &mul(&coefficient, &displacement[j])?)?;
			scalar_products += 1;
			if multiplier.sign() != Sign::NoSign {
				adjoint[j] = add(&adjoint[j], &mul(&coefficient, multiplier)?)?;
				scalar_products += 1;
			}
			if scalar_products > MAX_SCALAR_PRODUCTS {
				bail!("matrix scalar-product limit exceeded");
			}
		}
		// Original exact rational RHS is the primal gate. No ceiling here.
		if mul(&lhs_units, &denominator)? > shift(&numerator, 2 * UNIT)? {
			bail!("candidate violates original final constraint row {i}");
		}
		let ceiling = ceil_rhs(&numerator, &denominator)?;
		weighted_rhs = add(&weighted_rhs, &mul(&ceiling, multiplier)?)?;
	}
	deadline.check()?;
	let mut max_adjoint = BigInt::from(0_u8);
	for coefficient in &adjoint {
		max_adjoint = max_adjoint.max(magnitude(coefficient));
	}
	let scale_numerator = shift(&one, 2 * UNIT)?.max(max_adjoint.clone());
	if scale_numerator.sign() != Sign::Plus
		|| adjoint.iter().any(|x| magnitude(x) > scale_numerator)
	{
		bail!("internal exact scaled-dual feasibility verification failed");
	}
	let gap_numerator = add(
		&mul(&upper_units, &scale_numerator)?,
		&shift(&weighted_rhs, 2 * UNIT - CEILING_BITS)?,
	)?;
	if gap_numerator.sign() == Sign::Minus {
		bail!("internal negative certified gap");
	}
	let negative_weighted_rhs = cap(-&weighted_rhs)?;
	let result = json!({
		"schema": "hepta.belief49.supplied-frozen-lp-gap-result.v1",
		"status": "SUPPLIED_FROZEN_LP_FEASIBLE_CANDIDATE_AND_GAP_VERIFIED",
		"request_sha256": digest,
		"declared_sources": request.declared_sources,
		"objective": "L1 of exact serialized-candidate minus anchor displacement",
		"profile": PROFILE,
		"columns": COLUMNS,
		"constraints_checked": request.row_count,
		"scalar_products": scalar_products,
		"nonzero_retained_dual_multipliers": nonzero_multipliers,
		"changed_parameter_words": changed_words,
		"nonzero_exact_displacements": nonzero_displacements,
		"Linf_displacement_budget": 16,
		"L1_displacement_budget": 128,
		"rhs_dual_ceiling_precision_bits": CEILING_BITS,
		"primal_checked_against_original_rational_rhs": true,
		"rhs_ceiling_used_only_for_dual_objective": true,
		"candidate_Linf": exact(&linf_units, -(UNIT as i32), &one)?,
		"candidate_L1_upper": exact(&upper_units, -(UNIT as i32), &one)?,
		"dual_scaling": exact(&scale_numerator, -(2 * UNIT as i32), &one)?,
		"scaled_dual_infinity_norm": exact(&max_adjoint, 0, &scale_numerator)?,
		"certified_lower": exact(&negative_weighted_rhs, (UNIT - CEILING_BITS) as i32, &scale_numerator)?,
		"candidate_suboptimality_upper": exact(&gap_numerator, -(UNIT as i32), &scale_numerator)?,
		"candidate_suboptimality_lower": 0,
		"source_authenticated": false,
		"admission": false,
		"quality_verified": false,
		"uniqueness_claimed": false,
		"minimum_L0_claimed": false,
		"neural_NDU_optimality_claimed": false,
		"heldout_generalization_claimed": false,
		"writes_performed": 0,
		"optimizer_calls": 0,
		"model_forwards": 0,
		"negative_duals_clipped": 0,
		"elapsed_microseconds": u64::try_from(deadline.0.elapsed().as_micros())?,
	});
	deadline.check()?;
	if serde_json::to_vec(&result)?.len() + 1 > MAX_OUTPUT_BYTES {
		bail!("certificate output byte limit exceeded");
	}
	Ok(result)
}

#[cfg(test)]
#[path = "weight_belief_l1_certificate_tests.rs"]
mod tests;
