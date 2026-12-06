// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Bounded LoRA right-subspace removal: A' = A - (A P) P^T.
//!
//! A is an F32 factor with shape [rank, input_dimension]; P is a caller-frozen
//! F64 basis with shape [input_dimension, protected_rank]. No basis selection,
//! labels, gradients, checkpoint reads, publication or model activation occurs.
//! The factor B and LoRA scale are outside this operation and must be unchanged
//! by the owner. An A-space norm is not the effective s B delta-A update norm.
//! Orthogonality and post-rounding leakage are numerical diagnostics, not exact
//! subspace annihilation or a model-quality guarantee. In particular, a proposal
//! exceeding the existing 1024-coordinate artifact tool cannot be made atomic
//! by splitting it into several independent patch calls.

use std::fmt;
use std::time::{Duration, Instant};

const MAX_RANK: usize = 64;
const MAX_INPUTS: usize = 4096;
const MAX_PROTECTED_RANK: usize = 64;
const MAX_FACTOR_ELEMENTS: usize = 65_536;
const MAX_MATRIX_PAIRS: u64 = 16_777_216;
pub const ORTHOGONALITY_TOLERANCE: f64 = 1e-10;
pub const SINGLE_PATCH_COORDINATE_LIMIT: usize = 1024;

/// Input or numerical rejection; no proposal is returned on any failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProjectionError {
	Dimensions,
	Shape,
	NonFinite,
	NonOrthonormal,
	WorkBudget,
	Deadline,
	F32Overflow,
}

impl fmt::Display for ProjectionError {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		let message = match self {
			Self::Dimensions => "LoRA projection dimensions exceed the bounded factor domain",
			Self::Shape => {
				"LoRA factor and protected basis must be rectangular with matching input dimensions"
			}
			Self::NonFinite => {
				"LoRA projection requires finite factor, basis and arithmetic values"
			}
			Self::NonOrthonormal => {
				"LoRA protected basis fails the fixed F64 orthogonality tolerance"
			}
			Self::WorkBudget => "LoRA projection exceeds its matrix arithmetic budget",
			Self::Deadline => "LoRA projection exceeded its 30-second compute deadline",
			Self::F32Overflow => "LoRA projected factor cannot be represented as finite F32",
		};
		f.write_str(message)
	}
}

impl std::error::Error for ProjectionError {}

/// Exact row-major F32 words for a subsequent independently authorized owner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElementEdit {
	pub index: usize,
	pub expected_bits: u32,
	pub replacement_bits: u32,
}

/// Unbound proposal. All norms concern A, not B A or full-model behavior.
#[derive(Clone, Debug)]
pub struct ProjectionProposal {
	pub projected_a_f32: Vec<Vec<f32>>,
	pub edits: Vec<ElementEdit>,
	pub rank: usize,
	pub input_dimension: usize,
	pub protected_rank: usize,
	pub orthogonality_max_absolute_error_f64: f64,
	pub a_frobenius_norm_before_f64: f64,
	pub a_frobenius_norm_after_f64: f64,
	pub a_update_l2_norm_f64: f64,
	pub protected_component_norm_before_f64: f64,
	pub protected_component_norm_after_f32_f64: f64,
	pub maximum_f32_rounding_error_f64: f64,
	pub matrix_multiply_accumulate_pairs: u64,
	pub operation_wall_seconds: f64,
}

impl ProjectionProposal {
	/// Count compatibility only: source authentication, whole-model budgets and
	/// evaluation are still required. An empty proposal needs no patch call.
	pub fn fits_existing_single_patch_coordinate_count(&self) -> bool {
		(1..=SINGLE_PATCH_COORDINATE_LIMIT).contains(&self.edits.len())
	}
}

fn check_deadline(end: Instant) -> Result<(), ProjectionError> {
	if Instant::now() >= end {
		return Err(ProjectionError::Deadline);
	}
	Ok(())
}

fn finite(value: f64) -> Result<f64, ProjectionError> {
	if !value.is_finite() {
		return Err(ProjectionError::NonFinite);
	}
	Ok(value)
}

fn coefficients(row: &[f32], basis: &[Vec<f64>], k: usize) -> Vec<f64> {
	let mut values = vec![0.0; k];
	for (x, p) in row.iter().zip(basis) {
		for (sum, coefficient) in values.iter_mut().zip(p) {
			// Explicit ordered multiply then add; no BLAS or fused-MA contract.
			*sum += f64::from(*x) * coefficient;
		}
	}
	values
}

fn project_until(
	a: &[Vec<f32>],
	basis: &[Vec<f64>],
	started: Instant,
	end: Instant,
) -> Result<ProjectionProposal, ProjectionError> {
	check_deadline(end)?;
	let rank = a.len();
	let inputs = a.first().map_or(0, Vec::len);
	let k = basis.first().map_or(0, Vec::len);
	if !(1..=MAX_RANK).contains(&rank)
		|| !(1..=MAX_INPUTS).contains(&inputs)
		|| k > MAX_PROTECTED_RANK
		|| k > inputs
		|| rank * inputs > MAX_FACTOR_ELEMENTS
	{
		return Err(ProjectionError::Dimensions);
	}
	if basis.len() != inputs
		|| a.iter().any(|row| row.len() != inputs)
		|| basis.iter().any(|row| row.len() != k)
	{
		return Err(ProjectionError::Shape);
	}
	if a.iter().flatten().any(|value| !value.is_finite())
		|| basis.iter().flatten().any(|value| !value.is_finite())
	{
		return Err(ProjectionError::NonFinite);
	}
	// Dimensions are bounded before multiplication. Three matrix passes cover
	// A P, removal and the independent post-F32 protected-component diagnostic.
	let matrix_pairs = (inputs * k * (k + 1) / 2 + 3 * rank * inputs * k) as u64;
	if matrix_pairs > MAX_MATRIX_PAIRS {
		return Err(ProjectionError::WorkBudget);
	}
	let mut orthogonality_error = 0.0_f64;
	for i in 0..k {
		check_deadline(end)?;
		for j in 0..=i {
			let dot = finite(basis.iter().fold(0.0, |sum, row| sum + row[i] * row[j]))?;
			let expected = if i == j { 1.0 } else { 0.0 };
			orthogonality_error = orthogonality_error.max((dot - expected).abs());
		}
	}
	if orthogonality_error > ORTHOGONALITY_TOLERANCE {
		return Err(ProjectionError::NonOrthonormal);
	}
	let mut proposal = ProjectionProposal {
		projected_a_f32: Vec::with_capacity(rank),
		edits: Vec::new(),
		rank,
		input_dimension: inputs,
		protected_rank: k,
		orthogonality_max_absolute_error_f64: orthogonality_error,
		a_frobenius_norm_before_f64: 0.0,
		a_frobenius_norm_after_f64: 0.0,
		a_update_l2_norm_f64: 0.0,
		protected_component_norm_before_f64: 0.0,
		protected_component_norm_after_f32_f64: 0.0,
		maximum_f32_rounding_error_f64: 0.0,
		matrix_multiply_accumulate_pairs: matrix_pairs,
		operation_wall_seconds: 0.0,
	};
	for (row_index, row) in a.iter().enumerate() {
		check_deadline(end)?;
		let components = coefficients(row, basis, k);
		for value in &components {
			proposal.protected_component_norm_before_f64 =
				finite(proposal.protected_component_norm_before_f64.hypot(*value))?;
		}
		let mut projected = Vec::with_capacity(inputs);
		for (column, (before, p)) in row.iter().zip(basis).enumerate() {
			let correction = finite(
				components
					.iter()
					.zip(p)
					.fold(0.0, |sum, (coefficient, direction)| {
						sum + coefficient * direction
					}),
			)?;
			let value = finite(f64::from(*before) - correction)?;
			// Preserve exact source words, including signed zero, for numeric no-ops.
			let lowered = if correction == 0.0 {
				*before
			} else {
				value as f32
			};
			if !lowered.is_finite() {
				return Err(ProjectionError::F32Overflow);
			}
			let after = f64::from(lowered);
			proposal.a_frobenius_norm_before_f64 = finite(
				proposal
					.a_frobenius_norm_before_f64
					.hypot(f64::from(*before)),
			)?;
			proposal.a_frobenius_norm_after_f64 =
				finite(proposal.a_frobenius_norm_after_f64.hypot(after))?;
			proposal.a_update_l2_norm_f64 = finite(
				proposal
					.a_update_l2_norm_f64
					.hypot(after - f64::from(*before)),
			)?;
			proposal.maximum_f32_rounding_error_f64 = proposal
				.maximum_f32_rounding_error_f64
				.max((after - value).abs());
			if lowered.to_bits() != before.to_bits() {
				proposal.edits.push(ElementEdit {
					index: row_index * inputs + column,
					expected_bits: before.to_bits(),
					replacement_bits: lowered.to_bits(),
				});
			}
			projected.push(lowered);
		}
		for value in coefficients(&projected, basis, k) {
			proposal.protected_component_norm_after_f32_f64 =
				finite(proposal.protected_component_norm_after_f32_f64.hypot(value))?;
		}
		proposal.projected_a_f32.push(projected);
	}
	check_deadline(end)?;
	proposal.operation_wall_seconds = started.elapsed().as_secs_f64();
	Ok(proposal)
}

/// Form one proposal from a previously frozen basis. The returned F32 values
/// must be evaluated after exact source-bound serialization by an artifact owner.
/// This synchronous CPU function must run in its caller's bounded worker.
pub fn project(
	a: &[Vec<f32>],
	protected_basis: &[Vec<f64>],
) -> Result<ProjectionProposal, ProjectionError> {
	let started = Instant::now();
	project_until(
		a,
		protected_basis,
		started,
		started + Duration::from_secs(30),
	)
}

#[cfg(test)]
#[path = "weight_lora_project_tests.rs"]
mod tests;
