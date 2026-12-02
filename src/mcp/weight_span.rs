// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Exact F64 preflight for protected linear edits; a surviving request is not an accepted edit.
//!
//! For column-oriented parameter displacements D, the constraints are C D = 0
//! and K D = R. Integer row operations detect incompatible targets without a
//! floating projector. Each reduced row supplies a Cauchy lower bound on ||D||F.
//! The same input bytes therefore cannot acquire an editable direction merely
//! because I - U U+ contains floating-point cancellation residuals.

use anyhow::{bail, ensure, Context, Result};
use num_bigint::{BigInt, Sign};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};

const MAX_ROWS: usize = 256;
const MAX_COLUMNS: usize = 256;
const MAX_OUTPUTS: usize = 8;
const MAX_INTEGER_BITS: u64 = 8192;
const MAX_WORK: u64 = 8_000_000;
const MAX_SECONDS: u64 = 15;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SpanParams {
	/// Caller-declared parent and feature-generator identities; this core performs no file I/O.
	pub parent_sha256: String,
	pub feature_generator_sha256: String,
	pub columns: usize,
	pub outputs: usize,
	pub protected_rows: usize,
	pub edit_rows: usize,
	/// Row-major C, K and R, with respectively [protected_rows,columns],
	/// [edit_rows,columns] and [edit_rows,outputs] finite IEEE binary64 words.
	pub protected_f64_le_hex: String,
	pub expected_protected_sha256: String,
	pub edit_f64_le_hex: String,
	pub expected_edit_sha256: String,
	pub residual_f64_le_hex: String,
	pub expected_residual_sha256: String,
	/// One joint Frobenius radius for the complete displacement D.
	pub maximum_update_l2_norm: f64,
}

struct Budget {
	end: Instant,
	work: u64,
}

impl Budget {
	fn spend(&mut self) -> Result<()> {
		self.work = self.work.checked_add(1).context("span work overflow")?;
		ensure!(self.work <= MAX_WORK, "exact span arithmetic work bound");
		ensure!(Instant::now() < self.end, "exact span deadline exceeded");
		Ok(())
	}
}

fn sha(raw: &[u8]) -> String {
	Sha256::digest(raw)
		.iter()
		.map(|byte| format!("{byte:02x}"))
		.collect()
}

fn valid_sha(pin: &str) -> bool {
	pin.len() == 64
		&& pin
			.bytes()
			.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn nibble(byte: u8) -> Result<u8> {
	match byte {
		b'0'..=b'9' => Ok(byte - b'0'),
		b'a'..=b'f' => Ok(byte - b'a' + 10),
		_ => bail!("span matrix requires lowercase hexadecimal bytes"),
	}
}

/// Finite binary64 is exactly signed_mantissa * 2^power, including subnormals.
fn dyadic(word: u64) -> Result<(i64, i32)> {
	let exponent = (word >> 52) & 0x7ff;
	let fraction = word & ((1_u64 << 52) - 1);
	ensure!(
		exponent != 0x7ff,
		"span rejects NaN and infinite coefficients"
	);
	let (mut mantissa, mut power) = if exponent == 0 {
		(fraction, -1074)
	} else {
		((1_u64 << 52) | fraction, exponent as i32 - 1075)
	};
	if mantissa == 0 {
		return Ok((0, 0));
	}
	let trailing = mantissa.trailing_zeros();
	mantissa >>= trailing;
	power += trailing as i32;
	let signed = if word >> 63 == 0 {
		mantissa as i64
	} else {
		-(mantissa as i64)
	};
	Ok((signed, power))
}

fn decode(hex: &str, expected: &str, words: usize, budget: &mut Budget) -> Result<Vec<(i64, i32)>> {
	ensure!(valid_sha(expected), "span matrix SHA256 encoding");
	ensure!(
		hex.len() == words * 16,
		"span matrix bytes differ from declared dimensions"
	);
	let raw = hex
		.as_bytes()
		.chunks_exact(2)
		.map(|pair| Ok((nibble(pair[0])? << 4) | nibble(pair[1])?))
		.collect::<Result<Vec<_>>>()?;
	ensure!(
		sha(&raw) == expected,
		"span matrix complete byte identity differs"
	);
	raw.chunks_exact(8)
		.map(|bytes| {
			budget.spend()?;
			dyadic(u64::from_le_bytes(
				bytes.try_into().context("span word length")?,
			))
		})
		.collect()
}

fn positive(value: &BigInt) -> BigInt {
	if value.sign() == Sign::Minus {
		-value
	} else {
		value.clone()
	}
}

fn gcd(mut a: BigInt, mut b: BigInt, budget: &mut Budget) -> Result<BigInt> {
	while b != BigInt::from(0) {
		budget.spend()?;
		let remainder = &a % &b;
		a = b;
		b = remainder;
	}
	Ok(a)
}

fn normalize(row: &mut [BigInt], budget: &mut Budget) -> Result<()> {
	let mut divisor = BigInt::from(0);
	for value in row.iter() {
		budget.spend()?;
		ensure!(
			value.bits() <= 2 * MAX_INTEGER_BITS + 1,
			"span transient integer bound"
		);
		if *value != BigInt::from(0) {
			divisor = gcd(divisor, positive(value), budget)?;
			if divisor == BigInt::from(1) {
				break;
			}
		}
	}
	if divisor == BigInt::from(0) {
		return Ok(());
	}
	if row
		.iter()
		.find(|x| **x != BigInt::from(0))
		.is_some_and(|x| x.sign() == Sign::Minus)
	{
		divisor = -divisor;
	}
	for value in row {
		budget.spend()?;
		*value /= &divisor;
		ensure!(
			value.bits() <= MAX_INTEGER_BITS,
			"span reduced integer bound"
		);
	}
	Ok(())
}

fn integer_row(
	values: impl Iterator<Item = (i64, i32)>,
	budget: &mut Budget,
) -> Result<Vec<BigInt>> {
	let words: Vec<_> = values.collect();
	let exponent = words
		.iter()
		.filter(|(m, _)| *m != 0)
		.map(|(_, e)| *e)
		.min()
		.unwrap_or(0);
	let mut row: Vec<_> = words
		.into_iter()
		.map(|(m, e)| {
			if m == 0 {
				BigInt::from(0)
			} else {
				BigInt::from(m) << ((e - exponent) as usize)
			}
		})
		.collect();
	normalize(&mut row, budget)?;
	Ok(row)
}

fn square_sum(values: &[BigInt], budget: &mut Budget) -> Result<BigInt> {
	let mut sum = BigInt::from(0);
	for value in values {
		budget.spend()?;
		sum += value * value;
	}
	Ok(sum)
}

fn radius_exceeded(numerator: &BigInt, denominator: &BigInt, radius: f64) -> Result<bool> {
	let (m, e) = dyadic(radius.to_bits())?;
	let m = BigInt::from(m);
	let square = &m * &m;
	Ok(if e >= 0 {
		numerator > &(denominator * (square << (2 * e) as usize))
	} else {
		(numerator << (-2 * e) as usize) > denominator * square
	})
}

/// Bareiss elimination in fixed column order. Every remaining row is scaled,
/// including rows whose current pivot coefficient is zero. Exact division by
/// the preceding pivot cancels intermediate factors before they accumulate.
fn eliminate(
	matrix: &mut [Vec<BigInt>],
	columns: usize,
	outputs: usize,
	budget: &mut Budget,
) -> Result<Vec<usize>> {
	let mut pivots = Vec::new();
	let mut previous = BigInt::from(1);
	for column in 0..columns {
		let rank = pivots.len();
		let Some(selected) =
			(rank..matrix.len()).find(|row| matrix[*row][column] != BigInt::from(0))
		else {
			continue;
		};
		matrix.swap(rank, selected);
		let pivot_row = matrix[rank].clone();
		let pivot = pivot_row[column].clone();
		for (row_index, row) in matrix.iter_mut().enumerate().skip(rank + 1) {
			let coefficient = row[column].clone();
			for j in 0..columns + outputs {
				budget.spend()?;
				let numerator = &pivot * &row[j] - &coefficient * &pivot_row[j];
				ensure!(
					numerator.bits() <= 2 * MAX_INTEGER_BITS + 1,
					"span Bareiss transient integer bound at row {row_index}, column {j}"
				);
				ensure!(
					&numerator % &previous == BigInt::from(0),
					"span Bareiss division is not exact at row {row_index}, column {j}"
				);
				row[j] = numerator / &previous;
				ensure!(
					row[j].bits() <= MAX_INTEGER_BITS,
					"span Bareiss reduced integer bound at row {row_index}, column {j}: {} bits",
					row[j].bits()
				);
			}
		}
		previous = pivot;
		pivots.push(column);
	}
	Ok(pivots)
}

fn evaluate_inner(params: &SpanParams, budget: &mut Budget) -> Result<Value> {
	ensure!(
		valid_sha(&params.parent_sha256) && valid_sha(&params.feature_generator_sha256),
		"span parent or feature-generator identity encoding"
	);
	ensure!(
		(1..=MAX_COLUMNS).contains(&params.columns)
			&& (1..=MAX_OUTPUTS).contains(&params.outputs)
			&& params.protected_rows <= MAX_ROWS
			&& (1..=MAX_ROWS).contains(&params.edit_rows)
			&& params.protected_rows + params.edit_rows <= MAX_ROWS,
		"span dimensions outside bounded profile"
	);
	ensure!(
		params.maximum_update_l2_norm.is_finite() && params.maximum_update_l2_norm >= 0.,
		"span radius must be finite and nonnegative"
	);
	let n = params.columns;
	let o = params.outputs;
	let protected = decode(
		&params.protected_f64_le_hex,
		&params.expected_protected_sha256,
		params.protected_rows * n,
		budget,
	)?;
	let edits = decode(
		&params.edit_f64_le_hex,
		&params.expected_edit_sha256,
		params.edit_rows * n,
		budget,
	)?;
	let residuals = decode(
		&params.residual_f64_le_hex,
		&params.expected_residual_sha256,
		params.edit_rows * o,
		budget,
	)?;
	let total = params.protected_rows + params.edit_rows;
	let mut matrix = Vec::with_capacity(total);
	for index in 0..total {
		budget.spend()?;
		let row = if index < params.protected_rows {
			integer_row(
				protected[index * n..(index + 1) * n]
					.iter()
					.copied()
					.chain(std::iter::repeat_n((0, 0), o)),
				budget,
			)?
		} else {
			let i = index - params.protected_rows;
			integer_row(
				edits[i * n..(i + 1) * n]
					.iter()
					.copied()
					.chain(residuals[i * o..(i + 1) * o].iter().copied()),
				budget,
			)?
		};
		matrix.push(row);
	}
	let mut protection = matrix[..params.protected_rows].to_vec();
	let rank_protected = eliminate(&mut protection, n, o, budget)?.len();
	let pivots = eliminate(&mut matrix, n, o, budget)?;
	for row in &mut matrix {
		normalize(row, budget)?;
	}
	let mut contradiction = None;
	for (index, row) in matrix.iter().enumerate().skip(pivots.len()) {
		ensure!(
			row[..n].iter().all(|x| *x == BigInt::from(0)),
			"span echelon invariant"
		);
		if let Some(output) = (0..o).find(|j| row[n + *j] != BigInt::from(0)) {
			contradiction = Some(json!({"reduced_row":index,
				"output":output,"zero_coefficient_row":true,"nonzero_rhs_integer":row[n+output].to_string()}));
			break;
		}
	}
	let mut lower_num = BigInt::from(0);
	let mut lower_den = BigInt::from(1);
	let mut lower_pivot = None;
	if contradiction.is_none() {
		for (pivot, row) in pivots.iter().zip(&matrix) {
			let numerator = square_sum(&row[n..], budget)?;
			let denominator = square_sum(&row[..n], budget)?;
			ensure!(denominator > BigInt::from(0), "span nonzero basis row");
			if &numerator * &lower_den > &lower_num * &denominator {
				let common = gcd(numerator.clone(), denominator.clone(), budget)?;
				lower_num = numerator / &common;
				lower_den = denominator / &common;
				lower_pivot = Some(*pivot);
			}
		}
	}
	let exceeds = contradiction.is_none()
		&& radius_exceeded(&lower_num, &lower_den, params.maximum_update_l2_norm)?;
	let status = if contradiction.is_some() {
		"EXACT_INCONSISTENT"
	} else if exceeds {
		"LOWER_BOUND_EXCEEDS_RADIUS"
	} else {
		"NOT_EXCLUDED"
	};
	let result = json!({
		"schema":"hepta.weight.exact-span-preflight.v1","status":status,
		"parent_sha256":params.parent_sha256,"feature_generator_sha256":params.feature_generator_sha256,
		"parent_and_feature_generator_independently_verified":false,
		"input_matrix_byte_identities_verified":true,"protected_sha256":params.expected_protected_sha256,
		"edit_sha256":params.expected_edit_sha256,"residual_sha256":params.expected_residual_sha256,
		"request_sha256":sha(&serde_json::to_vec(params)?),"columns":n,"outputs":o,
		"protected_rows":params.protected_rows,"edit_rows":params.edit_rows,"rows_processed":total,
		"exact_protected_rank":rank_protected,"exact_protected_nullity":n-rank_protected,
		"exact_coefficient_rank_of_processed_rows":pivots.len(),
		"exact_linear_system_consistent":contradiction.is_none(),"contradiction":contradiction,
		"squared_frobenius_lower_bound":if contradiction.is_none() {Some(json!({
			"numerator":lower_num.to_string(),"denominator":lower_den.to_string(),"basis_pivot":lower_pivot,
			"derivation":"For each exact reduced equation a D = b, ||D||F^2 >= ||b||2^2 / ||a||2^2; take their maximum"}))} else {None},
		"lower_bound_exceeds_radius":exceeds,"radius_f64_bits":format!("{:016x}",params.maximum_update_l2_norm.to_bits()),
		"radius_feasibility_proved":false,"candidate_produced":false,"artifacts_published":false,
		"production_eligible":false,"model_forward_calls":0,"gradient_steps":0,
		"work_units":budget.work,"work_limit":MAX_WORK,"maximum_seconds":MAX_SECONDS,
		"scope":"Exact real-linear constraints on frozen finite F64 coefficients. NOT_EXCLUDED is not proof of a radius-feasible edit, an accepted represented-weight change, held-out quality, nonlinear preservation or external checkpoint identity."
	});
	ensure!(
		serde_json::to_vec(&result)?.len() <= 64 * 1024,
		"span response byte bound"
	);
	Ok(result)
}

/// Native planner preflight; all mathematical rejections are explicit result states.
/// Malformed input, exhausted time or exhausted integer work returns an error.
pub fn evaluate(params: SpanParams) -> Result<Value> {
	let start = Instant::now();
	let mut budget = Budget {
		end: start + Duration::from_secs(MAX_SECONDS),
		work: 0,
	};
	let mut result = evaluate_inner(&params, &mut budget)?;
	result["native_wall_seconds"] = json!(start.elapsed().as_secs_f64());
	Ok(result)
}

#[path = "weight_span_candidate.rs"]
pub mod candidate;

#[cfg(test)]
#[path = "weight_span_tests.rs"]
mod tests;
