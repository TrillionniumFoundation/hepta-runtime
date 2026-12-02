// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Verify actual represented displacements, independently of existential span survival.
//! Every before/after operand is an exact binary64 value. Subtraction, products,
//! sums and the radius comparison use integers, never a rounded floating delta.

use super::*;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateParams {
	pub constraints: SpanParams,
	/// Complete before/after difference operands in D[coordinate,output] order.
	/// An unchanged coordinate may use identical zero operands. Source admission
	/// must independently authenticate every nonzero/edited coordinate.
	pub before_f64_le_hex: String,
	pub expected_before_sha256: String,
	pub after_f64_le_hex: String,
	pub expected_after_sha256: String,
}

fn exponent(values: impl Iterator<Item = (i64, i32)>) -> i32 {
	values
		.filter(|(m, _)| *m != 0)
		.map(|(_, e)| e)
		.min()
		.unwrap_or(0)
}

fn scaled((mantissa, power): (i64, i32), unit: i32) -> BigInt {
	if mantissa == 0 {
		BigInt::from(0)
	} else {
		BigInt::from(mantissa) << ((power - unit) as usize)
	}
}

fn equations(
	coefficients: &[(i64, i32)],
	targets: Option<&[(i64, i32)]>,
	delta: &[BigInt],
	delta_power: i32,
	dimensions: (usize, usize),
	budget: &mut Budget,
) -> Result<(usize, Option<Value>)> {
	let (columns, outputs) = dimensions;
	let mut failures = 0;
	let mut first = None;
	for (row_index, row) in coefficients.chunks_exact(columns).enumerate() {
		let unit = exponent(row.iter().copied());
		let integer_row: Vec<_> = row.iter().map(|value| scaled(*value, unit)).collect();
		for output in 0..outputs {
			let mut sum = BigInt::from(0);
			for coordinate in 0..columns {
				budget.spend()?;
				sum += &integer_row[coordinate] * &delta[coordinate * outputs + output];
			}
			let target = targets.map_or((0, 0), |values| values[row_index * outputs + output]);
			let power = unit + delta_power;
			let common = if target.0 == 0 {
				power
			} else {
				power.min(target.1)
			};
			let defect = (sum << ((power - common) as usize)) - scaled(target, common);
			ensure!(
				defect.bits() <= MAX_INTEGER_BITS,
				"represented span row integer bound"
			);
			if defect != BigInt::from(0) {
				failures += 1;
				if first.is_none() {
					first = Some(json!({"row":row_index,"output":output,
						"defect_integer":defect.to_string(),"defect_unit_exponent":common}));
				}
			}
		}
	}
	Ok((failures, first))
}

/// Verify the supplied represented candidate and the same existential preflight
/// under one bounded arithmetic budget. Neither result authenticates file bytes.
pub fn evaluate(params: CandidateParams) -> Result<Value> {
	let started = Instant::now();
	let mut budget = Budget {
		end: started + Duration::from_secs(MAX_SECONDS),
		work: 0,
	};
	let p = &params.constraints;
	let preflight = evaluate_inner(p, &mut budget)?;
	let length = p.columns * p.outputs;
	let before = decode(
		&params.before_f64_le_hex,
		&params.expected_before_sha256,
		length,
		&mut budget,
	)?;
	let after = decode(
		&params.after_f64_le_hex,
		&params.expected_after_sha256,
		length,
		&mut budget,
	)?;
	let delta_power = exponent(before.iter().chain(&after).copied());
	let delta: Vec<_> = before
		.iter()
		.zip(&after)
		.map(|(old, new)| scaled(*new, delta_power) - scaled(*old, delta_power))
		.collect();
	let protected = decode(
		&p.protected_f64_le_hex,
		&p.expected_protected_sha256,
		p.protected_rows * p.columns,
		&mut budget,
	)?;
	let edits = decode(
		&p.edit_f64_le_hex,
		&p.expected_edit_sha256,
		p.edit_rows * p.columns,
		&mut budget,
	)?;
	let residuals = decode(
		&p.residual_f64_le_hex,
		&p.expected_residual_sha256,
		p.edit_rows * p.outputs,
		&mut budget,
	)?;
	let dimensions = (p.columns, p.outputs);
	let (protected_failures, first_protected) = equations(
		&protected,
		None,
		&delta,
		delta_power,
		dimensions,
		&mut budget,
	)?;
	let (target_failures, first_target) = equations(
		&edits,
		Some(&residuals),
		&delta,
		delta_power,
		dimensions,
		&mut budget,
	)?;
	let squared = square_sum(&delta, &mut budget)?;
	ensure!(
		squared.bits() <= MAX_INTEGER_BITS,
		"represented span norm integer bound"
	);
	let radius = dyadic(p.maximum_update_l2_norm.to_bits())?;
	let radius_square = BigInt::from(radius.0) * BigInt::from(radius.0);
	let common = (2 * delta_power).min(2 * radius.1);
	let within_radius = (&squared << ((2 * delta_power - common) as usize))
		<= (radius_square << ((2 * radius.1 - common) as usize));
	let passed = protected_failures == 0 && target_failures == 0 && within_radius;
	ensure!(
		!passed || preflight["status"] == "NOT_EXCLUDED",
		"represented witness contradicts existential preflight"
	);
	let status = if protected_failures != 0 {
		"REPRESENTED_PROTECTION_VIOLATION"
	} else if target_failures != 0 {
		"REPRESENTED_TARGET_VIOLATION"
	} else if !within_radius {
		"REPRESENTED_RADIUS_EXCEEDED"
	} else {
		"REPRESENTED_LINEAR_CONSTRAINTS_SATISFIED"
	};
	let report = json!({"schema":"hepta.weight.represented-span-candidate.v1","status":status,
		"candidate_equations_and_radius_verified":passed,"preflight":preflight,
		"protected_violations":protected_failures,"target_violations":target_failures,
		"first_protected_violation":first_protected,"first_target_violation":first_target,
		"within_radius":within_radius,"squared_displacement_integer":squared.to_string(),
		"squared_displacement_unit_exponent":2*delta_power,
		"before_operand_bytes_sha256":params.expected_before_sha256,"after_operand_bytes_sha256":params.expected_after_sha256,
		"request_sha256":sha(&serde_json::to_vec(&params)?),"represented_parameters_independently_authenticated":false,
		"floating_forward_preservation_verified":false,"nonlinear_preservation_verified":false,
		"quality_improvement_verified":false,"production_eligible":false,"checkpoint_writes":0,
		"model_forward_calls":0,"gradient_steps":0,"work_units":budget.work,"maximum_seconds":MAX_SECONDS,
		"native_wall_seconds":started.elapsed().as_secs_f64(),
		"scope":"Exact real-linear equations for the supplied represented before/after operands. File admission, floating forward behavior and model quality require separate checks."});
	ensure!(
		serde_json::to_vec(&report)?.len() <= 64 * 1024,
		"represented span response bound"
	);
	Ok(report)
}

#[cfg(test)]
#[path = "weight_span_candidate_tests.rs"]
mod tests;
