// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Independently ported dual working set; no neural gradients or warm start.

use crate::dependency::exact_dependency;
use crate::{
	FEASIBILITY_TOL, GAP_TOL, Limits, MAX_DIMENSION, MAX_ROWS, RANK_RATIO, Work, dot, norm,
};
use nalgebra::{DMatrix, DVector, linalg::SVD};
use serde_json::json;

#[derive(Debug)]
pub struct Solution {
	pub point: Vec<f64>,
	pub multipliers: Vec<f64>,
}

/// Caller supplies a cooperative deadline; hard process bounds belong to its owner.
pub fn solve(
	matrix: &[f64],
	rhs: &[f64],
	dimension: usize,
	work: &mut Work,
	budget: &mut impl FnMut() -> Result<(), String>,
) -> Result<Solution, String> {
	solve_with_limits(matrix, rhs, dimension, work, budget, Limits::default())
}

pub(crate) fn solve_with_limits(
	matrix: &[f64],
	rhs: &[f64],
	dimension: usize,
	work: &mut Work,
	budget: &mut impl FnMut() -> Result<(), String>,
	limits: Limits,
) -> Result<Solution, String> {
	if !work.counts.is_empty()
		|| !work.trace.is_empty()
		|| work.refusal.is_some()
		|| work.last_event.is_some()
	{
		return Err("fresh work ledger required".into());
	}
	let result = run(matrix, rhs, dimension, work, budget, limits);
	if let Err(reason) = &result {
		work.refusal = Some(reason.clone());
	}
	result
}

fn direction(
	rows: &[&[f64]],
	row: &[f64],
	length: f64,
	work: &mut Work,
	budget: &mut impl FnMut() -> Result<(), String>,
	limits: Limits,
) -> Result<(Vec<f64>, Vec<f64>, bool), String> {
	if rows.is_empty() {
		return Ok((Vec::new(), row.to_vec(), false));
	}
	if work.count("active_svd_calls") >= limits.svds as u64 {
		return Err("fixed SVD cap".into());
	}
	work.charge("active_svd_calls", 1);
	work.charge("active_svd_input_entries", rows.len() * row.len());
	let matrix = DMatrix::from_fn(rows.len(), row.len(), |i, j| rows[i][j]);
	let svd = SVD::try_new(matrix, true, true, f64::EPSILON, limits.svd_iterations)
		.ok_or("bounded SVD did not converge")?;
	budget()?;
	let singular = svd.singular_values;
	if !singular.iter().all(|v| v.is_finite())
		|| singular[singular.len() - 1] <= RANK_RATIO * singular[0]
	{
		return Err("active numerical rank unconfirmed".into());
	}
	let u = svd.u.ok_or("SVD left vectors missing")?;
	let vt = svd.v_t.ok_or("SVD right vectors missing")?;
	let projection = |vector: &[f64]| {
		let mut coordinates = &vt * DVector::from_column_slice(vector);
		for (v, sigma) in coordinates.iter_mut().zip(singular.iter()) {
			*v /= sigma;
		}
		(&u * coordinates).as_slice().to_vec()
	};
	let mut coefficients = projection(row);
	let mut z = row.to_vec();
	for (r, coefficient) in rows.iter().zip(&coefficients) {
		for (v, a) in z.iter_mut().zip(*r) {
			*v -= a * coefficient;
		}
	}
	let correction = projection(&z);
	for (coefficient, c) in coefficients.iter_mut().zip(&correction) {
		*coefficient += c;
	}
	for (r, c) in rows.iter().zip(&correction) {
		for (v, a) in z.iter_mut().zip(*r) {
			*v -= a * c;
		}
	}
	work.charge("active_projection_matvec_calls", 6);
	if norm(&z) <= RANK_RATIO * length {
		return Ok((
			exact_dependency(rows, row, work, limits, budget)?,
			vec![0.0; row.len()],
			true,
		));
	}
	let maximum = rows.iter().map(|r| dot(r, &z).abs()).fold(0.0, f64::max);
	let rows_norm = rows.iter().map(|r| dot(r, r)).sum::<f64>().sqrt();
	if maximum > 1e-9 * rows_norm * norm(&z) {
		return Err("projected direction orthogonality unconfirmed".into());
	}
	Ok((coefficients, z, false))
}

fn run(
	matrix: &[f64],
	rhs: &[f64],
	dimension: usize,
	work: &mut Work,
	budget: &mut impl FnMut() -> Result<(), String>,
	limits: Limits,
) -> Result<Solution, String> {
	let m = rhs.len();
	let n = dimension;
	if m == 0 || m > MAX_ROWS || n == 0 || n > MAX_DIMENSION || matrix.len() != m * n {
		return Err("bounded QP dimensions".into());
	}
	if !matrix.iter().chain(rhs).all(|v| v.is_finite()) {
		return Err("finite QP required".into());
	}
	budget()?;
	work.charge("constraint_norm_rows", m);
	let rows: Vec<&[f64]> = matrix.chunks_exact(n).collect();
	let mut lengths = Vec::with_capacity(m);
	for row in &rows {
		let square = dot(row, row);
		if !square.is_finite() || square <= 0.0 {
			return Err("finite positive row norms required".into());
		}
		lengths.push(square.sqrt());
	}
	let mut multipliers = vec![0.0; m];
	let mut x = vec![0.0; n];
	let mut active: Vec<usize> = Vec::new();
	for scan in 0..limits.scans {
		budget()?;
		work.charge("global_constraint_scans", 1);
		work.charge("global_scan_rows", m);
		work.charge("global_scan_scalar_products", 2 * m * n);
		x.fill(0.0);
		for (row, lambda) in rows.iter().zip(&multipliers) {
			for (value, a) in x.iter_mut().zip(*row) {
				*value += a * lambda;
			}
		}
		let residual: Vec<f64> = rows.iter().zip(rhs).map(|(r, b)| b - dot(r, &x)).collect();
		if !x.iter().chain(&residual).all(|v| v.is_finite()) {
			return Err("nonfinite full scan".into());
		}
		let primal = dot(&x, &x) / 2.0;
		let linear = dot(rhs, &multipliers);
		work.charge("global_objective_scalar_products", m + n);
		let dual = linear - primal;
		let gap = 2.0 * primal - linear;
		let violation = residual.iter().copied().fold(0.0, f64::max);
		if ![primal, dual, gap].iter().all(|v| v.is_finite()) {
			return Err("nonfinite objective".into());
		}
		work.trace
			.push(json!({"scan": scan + 1, "active": active.len(),
			"maximum_violation": violation, "primal": primal, "dual": dual, "gap": gap}));
		if violation <= FEASIBILITY_TOL && gap.abs() <= GAP_TOL * (1.0 + primal) {
			return Ok(Solution {
				point: x,
				multipliers,
			});
		}
		let mut choice = None;
		let mut largest = f64::NEG_INFINITY;
		for (i, value) in residual.iter().enumerate() {
			if *value > FEASIBILITY_TOL && value / lengths[i] > largest {
				choice = Some(i);
				largest = value / lengths[i];
			}
		}
		let pending =
			choice.ok_or("raw feasibility passed but numerical complementarity did not")?;
		if active.contains(&pending) {
			return Err("active equality drift exceeds original feasibility tolerance".into());
		}
		let mut pending_multiplier = 0.0;
		loop {
			budget()?;
			if work.count("active_pivots") >= limits.pivots as u64 {
				return Err("fixed pivot cap".into());
			}
			work.charge("active_pivots", 1);
			let row = rows[pending];
			let residual_pending = rhs[pending] - dot(row, &x);
			if residual_pending <= FEASIBILITY_TOL && pending_multiplier > 0.0 {
				add(&mut active, pending, work, limits)?;
				break;
			}
			let working_rows: Vec<&[f64]> = active.iter().map(|&i| rows[i]).collect();
			let (coefficients, z, dependent) =
				direction(&working_rows, row, lengths[pending], work, budget, limits)?;
			if !coefficients.iter().chain(&z).all(|v| v.is_finite()) {
				return Err("nonfinite direction".into());
			}
			let denominator = dot(&z, &z);
			if !dependent && (!denominator.is_finite() || denominator <= 0.0) {
				return Err("projected curvature unconfirmed".into());
			}
			let full_step = if dependent {
				f64::INFINITY
			} else {
				residual_pending / denominator
			};
			let mut partial_step = f64::INFINITY;
			let mut blocker = None;
			for (&i, &r) in active.iter().zip(&coefficients) {
				if r > 0.0 {
					let value = multipliers[i] / r;
					if value < partial_step
						|| (value == partial_step && blocker.is_none_or(|old| i < old))
					{
						partial_step = value;
						blocker = Some(i);
					}
				}
			}
			let step = partial_step.min(full_step);
			if !step.is_finite() || step < 0.0 {
				return Err("no finite dual-feasible step; infeasibility is not certified".into());
			}
			let previous_x = x.clone();
			let values: Vec<f64> = active
				.iter()
				.zip(&coefficients)
				.map(|(&i, r)| multipliers[i] - step * r)
				.collect();
			pending_multiplier += step;
			let scale = values
				.iter()
				.map(|v| v.abs())
				.fold(pending_multiplier.abs(), f64::max);
			let tolerance = 1e-12 * (1.0 + scale);
			if !values.iter().all(|v| v.is_finite() && *v >= -tolerance)
				|| !pending_multiplier.is_finite()
			{
				return Err("dual nonnegativity or finiteness lost".into());
			}
			for (&i, value) in active.iter().zip(&values) {
				multipliers[i] = value.max(0.0);
			}
			multipliers[pending] = pending_multiplier;
			let partial = partial_step <= full_step;
			if partial {
				multipliers[blocker.ok_or("missing blocking row")?] = 0.0;
			}
			x.fill(0.0);
			for &i in &active {
				for (value, a) in x.iter_mut().zip(rows[i]) {
					*value += a * multipliers[i];
				}
			}
			for (value, a) in x.iter_mut().zip(row) {
				*value += a * pending_multiplier;
			}
			work.charge(
				"active_reconstruction_scalar_products",
				(active.len() + 1) * n,
			);
			let difference: Vec<f64> = x
				.iter()
				.zip(&previous_x)
				.zip(&z)
				.map(|((now, previous), z)| now - (previous + step * z))
				.collect();
			if !x.iter().chain(&multipliers).all(|v| v.is_finite())
				|| norm(&difference) > 1e-9 * (1.0 + norm(&x))
			{
				return Err("stationarity/primal-step consistency unconfirmed".into());
			}
			work.last_event = Some(json!({"pending": pending, "step": step,
				"pending_multiplier": pending_multiplier, "dependent": dependent, "partial": partial}));
			if partial {
				let blocker = blocker.ok_or("missing blocking row")?;
				active.retain(|&i| i != blocker);
				work.charge("active_row_deletions", 1);
			} else {
				add(&mut active, pending, work, limits)?;
				break;
			}
		}
	}
	Err("fixed global scan cap".into())
}

fn add(
	active: &mut Vec<usize>,
	pending: usize,
	work: &mut Work,
	limits: Limits,
) -> Result<(), String> {
	if active.len() >= limits.active {
		return Err("active support cap".into());
	}
	active.push(pending);
	work.charge("active_row_additions", 1);
	Ok(())
}
