// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Plan a bounded continuous coefficient edit from an explicit frozen design.
//! No labels, objective or independent authorization are inferred from hashes.
//! This module never publishes. Materialization reuses the exact F32 radius gate.

#[path = "weight_least_squares_numeric.rs"]
mod numeric;

use crate::weight_laya_basis::{
	compile_laya_basis_edit, is_effective_radius_rejection, CompiledLayaBasisEdit,
	LayaBasisEditReceipt, LayaEditBudget, ValidatedLayaBasis, LAYA_MAX_BASIS_RANK,
};
use crate::weight_owner::{
	sha256, valid_digest, EvaluationBinding, EvaluationContext, IsolatedWeightOwner,
	PinnedWeightSnapshot, Result, WeightSnapshot,
};
use serde::Serialize;
use std::io;

pub const LEAST_SQUARES_PROFILE: &str = "hepta.wsp.laya.frozen-rows.trust-region.f64.v1";
pub const MAX_DESIGN_ROWS: usize = 65_536;
pub const SHRINK_POWERS: [Option<u32>; 5] = [None, Some(24), Some(20), Some(16), Some(12)];

fn reject(message: &str) -> io::Error {
	io::Error::other(message.to_owned())
}

fn f64_hash(values: &[f64]) -> String {
	sha256(
		&values
			.iter()
			.flat_map(|x| x.to_le_bytes())
			.collect::<Vec<_>>(),
	)
}

/// The trusted host must authenticate these identities together, including the
/// target recipe, ordered source rows, full model and evaluation semantics.
/// Their mere presence or a matching hash does not establish provenance.
#[derive(Clone, Debug, Serialize)]
pub struct FrozenPlanProvenance {
	pub predecessor: WeightSnapshot,
	pub basis_sha256: String,
	pub design_sha256: String,
	pub residual_sha256: String,
	pub source_dataset_sha256: String,
	pub target_recipe_sha256: String,
	pub protocol_sha256: String,
	pub evaluation_context: EvaluationContext,
}

impl FrozenPlanProvenance {
	fn validate(&self) -> Result<()> {
		self.predecessor.validate()?;
		for digest in [
			&self.basis_sha256,
			&self.design_sha256,
			&self.residual_sha256,
			&self.source_dataset_sha256,
			&self.target_recipe_sha256,
			&self.protocol_sha256,
			&self.evaluation_context.dataset,
			&self.evaluation_context.evaluator_program,
			&self.evaluation_context.metric_schema,
			&self.evaluation_context.cost_model,
		] {
			valid_digest(digest)?;
		}
		Ok(())
	}
}

/// This API deliberately accepts rows, never a caller-supplied Gram matrix.
/// Full column rank and numerical conditioning are required for this profile.
pub struct FrozenLeastSquaresDesign {
	provenance: FrozenPlanProvenance,
	rank: usize,
	rows: Vec<f64>,
	residual: Vec<f64>,
	gram: Vec<f64>,
	rhs: Vec<f64>,
	condition_inf_diagnostic: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct LeastSquaresSolution {
	pub coefficients: Vec<f64>,
	pub coefficients_sha256: String,
	pub continuous_radius: f64,
	pub norm_diagnostic: f64,
	pub norm_upper: f64,
	pub dual_eta: f64,
	pub stationarity_l2_diagnostic: f64,
	pub complementarity_abs_diagnostic: f64,
	pub objective_diagnostic: f64,
	pub objective_lower: f64,
	pub objective_upper: f64,
	pub convex_gap_upper: f64,
	pub supporting_lower_bound: f64,
	pub gradient_norm_upper: f64,
	pub condition_inf_diagnostic: f64,
	pub bisection_iterations: u32,
}

impl FrozenLeastSquaresDesign {
	pub fn from_rows(
		rank: usize,
		row_major_x: &[f64],
		residual_b: &[f64],
		provenance: FrozenPlanProvenance,
	) -> Result<Self> {
		provenance.validate()?;
		if !(1..=LAYA_MAX_BASIS_RANK).contains(&rank)
			|| residual_b.len() < rank
			|| residual_b.len() > MAX_DESIGN_ROWS
			|| row_major_x.len() != residual_b.len() * rank
			|| !row_major_x.iter().chain(residual_b).all(|x| x.is_finite())
		{
			return Err(reject("invalid least-squares dimensions or nonfinite rows"));
		}
		if f64_hash(row_major_x) != provenance.design_sha256
			|| f64_hash(residual_b) != provenance.residual_sha256
		{
			return Err(reject(
				"ordered design or target residual identity mismatch",
			));
		}
		let (gram, rhs, condition_inf_diagnostic) =
			numeric::form_normal_equations(rank, row_major_x, residual_b)?;
		Ok(Self {
			provenance,
			rank,
			rows: row_major_x.to_vec(),
			residual: residual_b.to_vec(),
			gram,
			rhs,
			condition_inf_diagnostic,
		})
	}

	pub fn rank(&self) -> usize {
		self.rank
	}
	pub fn row_count(&self) -> usize {
		self.residual.len()
	}
	pub fn provenance(&self) -> &FrozenPlanProvenance {
		&self.provenance
	}

	/// Minimize 0.5 ||X alpha - b||² over the continuous Euclidean ball.
	/// The numerical diagnostics are distinct from the outward enclosures.
	pub fn solve(&self, radius: f64) -> Result<LeastSquaresSolution> {
		numeric::solve(self, radius)
	}
}

#[derive(Clone, Debug, Serialize)]
pub enum MaterializationStatus {
	RepresentedEffectiveRadiusExceeded,
	MaterializedPendingIndependentEvaluation,
}

#[derive(Clone, Debug, Serialize)]
pub struct LeastSquaresAttempt {
	pub shrink_power: Option<u32>,
	pub solution: LeastSquaresSolution,
	pub gap_upper_against_original_continuous_ball: f64,
	pub status: MaterializationStatus,
}

#[derive(Clone, Debug, Serialize)]
pub struct LeastSquaresPlanReceipt {
	pub profile: String,
	pub provenance: FrozenPlanProvenance,
	pub rows: usize,
	pub rank: usize,
	pub budget: LayaEditBudget,
	pub attempts: Vec<LeastSquaresAttempt>,
	pub materialization: Option<LayaBasisEditReceipt>,
}

/// Coefficients, attempts, and compiled bytes cannot be replaced independently.
/// Accessors allow review; `prepare` stages the exact plan for evaluation only.
pub struct LayaLeastSquaresPlan {
	receipt: LeastSquaresPlanReceipt,
	compiled: Option<CompiledLayaBasisEdit>,
}

impl LayaLeastSquaresPlan {
	pub fn receipt(&self) -> &LeastSquaresPlanReceipt {
		&self.receipt
	}
	pub fn bytes(&self) -> Option<&[u8]> {
		self.compiled.as_ref().map(CompiledLayaBasisEdit::bytes)
	}

	pub fn prepare(&self, owner: &IsolatedWeightOwner, nonce: &str) -> Result<EvaluationBinding> {
		valid_digest(nonce)?;
		let compiled = self
			.compiled
			.as_ref()
			.ok_or_else(|| reject("no represented edit within the original budget"))?;
		let encoded = serde_json::to_vec(&(LEAST_SQUARES_PROFILE, &self.receipt, nonce))
			.map_err(io::Error::other)?;
		compiled.prepare(
			owner,
			self.receipt.provenance.evaluation_context.clone(),
			&sha256(&encoded),
		)
	}
}

/// Retry only the typed F32 effective-radius miss. All retries preserve the
/// original storage budgets. A different identity, malformed adapter, error
/// budget failure or parameter-norm violation is immediately fatal.
pub fn plan_laya_edit(
	parent: &PinnedWeightSnapshot,
	basis: &ValidatedLayaBasis,
	design: &FrozenLeastSquaresDesign,
	budget: LayaEditBudget,
) -> Result<LayaLeastSquaresPlan> {
	if parent.snapshot != design.provenance.predecessor
		|| basis.predecessor() != &parent.snapshot
		|| basis.rank() != design.rank
		|| basis.sha256() != design.provenance.basis_sha256
		|| sha256(&parent.model) != parent.snapshot.binding.model
	{
		return Err(reject(
			"least-squares predecessor, basis or parent identity mismatch",
		));
	}
	let original = budget.maximum_effective_delta_l2;
	let mut attempts = Vec::with_capacity(SHRINK_POWERS.len());
	let mut compiled = None;
	for shrink_power in SHRINK_POWERS {
		let factor = shrink_power.map_or(1.0, |power| 1.0 - 1.0 / (1_u64 << power) as f64);
		let solution = design.solve(original * factor)?;
		let original_gap = numeric::original_ball_gap(&solution, original)?;
		let status =
			match compile_laya_basis_edit(parent, basis, &solution.coefficients, budget.clone()) {
				Ok(edit) => {
					compiled = Some(edit);
					MaterializationStatus::MaterializedPendingIndependentEvaluation
				}
				Err(error) if is_effective_radius_rejection(&error) => {
					MaterializationStatus::RepresentedEffectiveRadiusExceeded
				}
				Err(error) => return Err(error),
			};
		attempts.push(LeastSquaresAttempt {
			shrink_power,
			solution,
			gap_upper_against_original_continuous_ball: original_gap,
			status,
		});
		if compiled.is_some() {
			break;
		}
	}
	let receipt = LeastSquaresPlanReceipt {
		profile: LEAST_SQUARES_PROFILE.to_owned(),
		provenance: design.provenance.clone(),
		rows: design.row_count(),
		rank: design.rank,
		budget,
		attempts,
		materialization: compiled.as_ref().map(|edit| edit.receipt().clone()),
	};
	Ok(LayaLeastSquaresPlan { receipt, compiled })
}
