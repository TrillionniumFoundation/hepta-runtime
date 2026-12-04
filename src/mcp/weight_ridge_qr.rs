// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Bounded square-root least squares when a formed Gram matrix loses its ridge.
//! The original penalty is retained as sqrt(lambda) diagonal rows; no jitter,
//! feature rescaling, gradient step or implicit penalty change is introduced.
//! This fallback is only for the unconstrained planner. A requested joint trust
//! region continues to use its own solver and exact represented-F32 budget.

use super::{deadline, finite, Dimensions, RidgePlanParams, MAX_WORK};
use anyhow::{bail, Result};
use serde_json::{json, Value};
use std::time::Instant;

pub(super) struct Solution {
	pub weights: Vec<f64>,
	pub diagnostics: Value,
}

fn work_units(dims: Dimensions) -> u64 {
	let (n, p) = (dims.rows as u64, dims.features as u64);
	// Weighted centered rows, rotations, triangular solve, and residual checks.
	n * (8 * p * p + 32 * p + 32) + 64 * p * p + 128 * p
}

pub(super) fn solve(
	params: &RidgePlanParams,
	dims: Dimensions,
	head: usize,
	end: Instant,
	charged_work: &mut u64,
) -> Result<Solution> {
	deadline(end)?;
	let additional = work_units(dims);
	let admitted = charged_work
		.checked_add(additional)
		.filter(|work| *work <= MAX_WORK);
	let Some(admitted) = admitted else {
		bail!("augmented QR fallback exceeds the shared ridge arithmetic budget; no extra work admitted");
	};
	*charged_work = admitted;
	let p = dims.features;
	// Incremental Givens QR needs p*p + 2*p scalars, not an n*p augmented copy.
	let mut triangle = vec![0.0; p * p];
	let mut projected = vec![0.0; p];
	let mut row = vec![0.0; p];
	let penalty_scale = params.lambda.sqrt();
	for j in 0..p {
		triangle[j * p + j] = penalty_scale;
	}
	for i in 0..dims.rows {
		deadline(end)?;
		let weight = params.sample_weights[i][head];
		if weight == 0.0 {
			continue;
		}
		let prediction = params.features[i]
			.iter()
			.zip(&params.base_weights[head])
			.fold(0.0_f64, |sum, (x, base)| x.mul_add(*base, sum));
		let scale = weight.sqrt();
		let residual = finite(params.targets[i][head] - prediction, "QR centered target")?;
		let mut target = finite(scale * residual, "QR weighted centered target")?;
		for (value, feature) in row.iter_mut().zip(&params.features[i]) {
			*value = finite(scale * feature, "QR weighted feature")?;
		}
		for j in 0..p {
			let diagonal = triangle[j * p + j];
			let radius = finite(diagonal.hypot(row[j]), "QR rotation norm")?;
			if radius <= 0.0 {
				bail!("augmented QR lost positive definiteness at F64 precision");
			}
			let cosine = diagonal / radius;
			let sine = row[j] / radius;
			triangle[j * p + j] = radius;
			for k in j + 1..p {
				let previous = triangle[j * p + k];
				triangle[j * p + k] = finite(
					cosine.mul_add(previous, sine * row[k]),
					"QR triangular rotation",
				)?;
				row[k] = finite(
					(-sine).mul_add(previous, cosine * row[k]),
					"QR residual row rotation",
				)?;
			}
			let previous = projected[j];
			projected[j] = finite(
				cosine.mul_add(previous, sine * target),
				"QR projected target",
			)?;
			target = finite(
				(-sine).mul_add(previous, cosine * target),
				"QR residual target rotation",
			)?;
		}
	}
	let largest_diagonal = (0..p).map(|j| triangle[j * p + j]).fold(0.0_f64, f64::max);
	let smallest_diagonal = (0..p)
		.map(|j| triangle[j * p + j])
		.fold(f64::INFINITY, f64::min);
	let relative_diagonal = finite(smallest_diagonal / largest_diagonal, "QR relative diagonal")?;
	// This is a conservative rank screen, not a condition-number or error bound.
	let rank_threshold = 32.0 * f64::EPSILON * (dims.rows + p) as f64;
	if relative_diagonal <= rank_threshold {
		bail!("augmented QR cannot resolve positive definiteness at F64 precision; no jitter or penalty change was applied");
	}
	let mut delta = vec![0.0; p];
	for j in (0..p).rev() {
		let mut value = projected[j];
		for k in j + 1..p {
			value = (-triangle[j * p + k]).mul_add(delta[k], value);
		}
		delta[j] = finite(value / triangle[j * p + j], "QR back substitution")?;
	}
	let mut maximum_residual = 0.0_f64;
	for j in 0..p {
		let mut residual = -projected[j];
		let mut denominator = projected[j].abs();
		for k in j..p {
			residual = triangle[j * p + k].mul_add(delta[k], residual);
			denominator = finite(
				triangle[j * p + k]
					.abs()
					.mul_add(delta[k].abs(), denominator),
				"QR triangular residual scale",
			)?;
		}
		finite(residual, "QR triangular residual")?;
		let relative = if denominator == 0.0 {
			residual.abs()
		} else {
			residual.abs() / denominator
		};
		maximum_residual = maximum_residual.max(relative);
	}
	if maximum_residual > super::MAX_RELATIVE_RESIDUAL {
		bail!("augmented QR triangular residual exceeds 1e-10");
	}
	let weights = params.base_weights[head]
		.iter()
		.zip(delta)
		.map(|(base, delta)| finite(base + delta, "QR anchored candidate"))
		.collect::<Result<_>>()?;
	deadline(end)?;
	Ok(Solution {
		weights,
		diagnostics: json!({
			"method":"augmented_centered_givens_qr_f64",
			"formulation":"[sqrt(D) X; sqrt(lambda) I] delta = [sqrt(D) (y-X base); 0]",
			"relative_smallest_triangular_diagonal_f64":relative_diagonal,
			"relative_diagonal_rank_screen_threshold":rank_threshold,
			"maximum_relative_triangular_residual_f64":maximum_residual,
			"additional_operation_budget_units":additional,
			"principal_buffer_bytes_upper_bound":8 * (p * p + 4 * p),
			"numerical_error_bound_certified":false,
			"penalty_changed":false,
			"gradient_steps":0
		}),
	})
}

#[cfg(test)]
#[path = "weight_ridge_qr_tests.rs"]
mod tests;
