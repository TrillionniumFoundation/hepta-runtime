// Copyright 2026 TrillionniumFoundation
// Licensed under the Apache License, Version 2.0.

//! A strict-only numerical problem P+; stored candidate slacks still use P.
//! This token cannot be deserialized from any caller request.

use super::{planner, strict};
use crate::{exact, json as encoding};
use anyhow::{ensure, Result};
use hepta_bounded_qr_planner::{solver, wire};
use serde_json::{json, Value};

pub(super) const PROFILE: &str = "original-trunk.fixed-B49.semantic-P.numerical-Pplus.rho-2m30.v1";
pub(super) const CLEARANCE: f64 = f64::from_bits(0x3e10_0000_0000_0000);
pub(super) const TOLERANCE_WORD: u64 = 0x3ddb_7cdf_d9d7_bdbb;
pub(super) const BINDING_DOMAIN: &str = "hepta.weight.strict-numerical-clearance-binding.v1";
pub(super) const PROBLEM_SOURCE: &str = "native_strict_numerical_problem";
pub(super) const CERTIFICATE_SOURCE: &str = "native_strict_clearance_certificate";

#[derive(Debug)]
pub(super) struct PreparedClearance {
	pub(super) report: Value,
	pub(super) certificate_sha256: String,
	pub(super) problem: Option<StrictNumericalProblem>,
}

#[derive(Debug)]
pub(super) struct StrictNumericalProblem {
	semantic_sha256: String,
	numerical_sha256: String,
	numerical_bytes: usize,
	certificate_sha256: String,
	certificate_bytes: usize,
	reference: Value,
	problem: solver::Problem,
}

impl StrictNumericalProblem {
	pub(super) fn for_semantic(&self, sha256: &str) -> Result<&solver::Problem> {
		ensure!(
			self.semantic_sha256 == sha256,
			"strict numerical problem is detached from its semantic problem"
		);
		Ok(&self.problem)
	}

	pub(super) fn reference(&self) -> Value {
		self.reference.clone()
	}

	pub(super) fn sources(&self) -> [planner::SourceReference; 2] {
		[
			planner::SourceReference {
				name: PROBLEM_SOURCE.into(),
				bytes: self.numerical_bytes as u64,
				sha256: self.numerical_sha256.clone(),
			},
			planner::SourceReference {
				name: CERTIFICATE_SOURCE.into(),
				bytes: self.certificate_bytes as u64,
				sha256: self.certificate_sha256.clone(),
			},
		]
	}
}

pub(super) fn prepare(
	semantic_wire: &[u8],
	anchor_sha256: &str,
	goal_sha256: &str,
	row_binding_sha256: &str,
) -> Result<PreparedClearance> {
	for sha256 in [anchor_sha256, goal_sha256, row_binding_sha256] {
		ensure!(
			encoding::valid_sha(sha256),
			"strict clearance source digest"
		);
	}
	ensure!(
		solver::FEASIBILITY_TOL.to_bits() == TOLERANCE_WORD,
		"strict clearance proof requires the bound original solver tolerance"
	);
	let semantic = wire::decode(semantic_wire).map_err(anyhow::Error::msg)?;
	ensure!(
		semantic.dimensions == planner::DIMENSIONS && semantic.rows <= planner::MAX_ROWS,
		"complete bounded strict semantic problem required"
	);
	let semantic_sha256 = encoding::sha(semantic_wire);
	let mut numerical_wire = semantic_wire.to_vec();
	let clearance = exact::scaled(CLEARANCE)?.checked_shl(1074)?;
	let cap = exact::scaled(256.)?.checked_shl(1074)?;
	let mut rows = Vec::with_capacity(semantic.rows);
	let mut outside = Vec::new();
	let mut comparisons = 0usize;
	for (index, coefficients) in semantic
		.matrix
		.chunks_exact(planner::DIMENSIONS)
		.enumerate()
	{
		ensure!(
			coefficients.iter().all(|value| value.abs() <= 1.)
				&& coefficients.iter().filter(|value| **value != 0.).count() <= 98,
			"strict clearance requires the two bounded H49-block row domain"
		);
		let rhs = semantic.rhs[index];
		let exact_sum = exact::scaled(rhs)?
			.checked_shl(1074)?
			.checked_add(&clearance)?;
		let start = 16 + index * (planner::DIMENSIONS + 1) * 8;
		let end = start + (planner::DIMENSIONS + 1) * 8;
		let mut numerical_word = None;
		let mut numerical_row_sha256 = None;
		if exact_sum.abs() > cap {
			outside.push(index);
		} else {
			let (rounded, count) = strict::upward_rhs(&exact_sum)?;
			comparisons += count;
			ensure!(
				exact::scaled(rounded)?.checked_shl(1074)? >= exact_sum,
				"strict numerical RHS failed exact upward comparison"
			);
			numerical_wire[start..start + 8].copy_from_slice(&rounded.to_le_bytes());
			numerical_word = Some(format!("{:016x}", rounded.to_bits()));
			numerical_row_sha256 = Some(encoding::sha(&numerical_wire[start..end]));
		}
		ensure!(
			semantic_wire[start + 8..end] == numerical_wire[start + 8..end],
			"strict strengthening altered a coefficient storage word"
		);
		rows.push(json!({
			"row":index,"semantic_rhs_word":format!("{:016x}",rhs.to_bits()),
			"exact_semantic_rhs_plus_clearance":exact::scalar(&exact_sum,2148)?,
			"numerical_rhs_word":numerical_word,
			"semantic_row_sha256":encoding::sha(&semantic_wire[start..end]),
			"numerical_row_sha256":numerical_row_sha256
		}));
	}
	let available = outside.is_empty();
	let numerical_sha256 = available.then(|| encoding::sha(&numerical_wire));
	let rows_sha256 = encoding::sha(&serde_json::to_vec(&rows)?);
	let relation_binding = encoding::framed_sha(
		BINDING_DOMAIN,
		&[
			PROFILE.as_bytes(),
			anchor_sha256.as_bytes(),
			goal_sha256.as_bytes(),
			row_binding_sha256.as_bytes(),
			semantic_sha256.as_bytes(),
			numerical_sha256.as_deref().unwrap_or("").as_bytes(),
			&(semantic.rows as u64).to_le_bytes(),
			&CLEARANCE.to_bits().to_le_bytes(),
			&TOLERANCE_WORD.to_le_bytes(),
			rows_sha256.as_bytes(),
			if available {
				b"available=true"
			} else {
				b"available=false"
			},
		],
	);
	let report = json!({
		"schema":"hepta.weight.strict-numerical-clearance.v1","numerical_profile":PROFILE,
		"available":available,"unavailable_rows":outside,
		"unavailable_reason":if available {None} else {Some("complete P+ RHS exceeds the original +/-256 domain; no clipping or alternative target")},
		"original_anchor_sha256":anchor_sha256,"goal_evidence_sha256":goal_sha256,
		"semantic_row_binding_sha256":row_binding_sha256,
		"semantic_problem_sha256":semantic_sha256,"numerical_problem_sha256":numerical_sha256,
		"semantic_problem_wire_hex":(!available).then(||encoding::hex(semantic_wire)),
		"semantic_problem_wire_location":if available {"generated_summary.problem_wire_hex"} else {"numerical_planning.semantic_problem_wire_hex"},
		"numerical_problem_wire_hex":available.then(||encoding::hex(&numerical_wire)),
		"dimensions":planner::DIMENSIONS,"rows":semantic.rows,
		"clearance_word":format!("{:016x}",CLEARANCE.to_bits()),
		"solver_feasibility_tolerance_word":format!("{TOLERANCE_WORD:016x}"),
		"rhs_rule":"least finite F64 >= original upward semantic RHS + exact 2^-30",
		"coefficient_words_and_row_order_preserved":true,"truncated_rows":0,
		"semantic_variable":"exact actual stored Q147 minus original Q147",
		"numerical_variable":"finite solver proposal d before the existing RNE64 parameter add",
		"exact_stored_acceptance_problem":"semantic_P","numerical_solver_problem":"numerical_Pplus",
		"relation_rows":rows,"relation_rows_sha256":rows_sha256,
		"relation_binding_sha256":relation_binding,
		"work":{"rhs_binary_search_comparisons":comparisons,"complete_rows":semantic.rows},
		"conditional_semantic_slack_lower_bound":{"coefficient_hex":"37f","exponent":-40},
		"lower_bound_requires_original_stored_radius_and_normal_finite_solver_return":true,
		"exact_Pplus_feasibility_verified":false,"optimizer_global_optimality_verified":false,
		"candidate_existence_proved":false,"global_weight_family_infeasibility_claimed":false,
		"acceptance_gate_relaxed":false,"alternative_target_retry_permitted":false
	});
	let certificate_bytes = serde_json::to_vec(&report)?;
	let certificate_sha256 = encoding::sha(&certificate_bytes);
	let problem = if available {
		let numerical_sha256 = numerical_sha256.expect("available P+ identity");
		let numerical = wire::decode(&numerical_wire).map_err(anyhow::Error::msg)?;
		let reference = json!({
			"schema":"hepta.weight.strict-numerical-clearance-reference.v1","numerical_profile":PROFILE,
			"semantic_problem_sha256":semantic_sha256,"numerical_problem_sha256":numerical_sha256,
			"clearance_certificate_sha256":certificate_sha256,"clearance_certificate_bytes":certificate_bytes.len(),
			"relation_binding_sha256":relation_binding,"clearance_word":format!("{:016x}",CLEARANCE.to_bits()),
			"exact_stored_acceptance_problem":"semantic_P","numerical_solver_problem":"numerical_Pplus"
		});
		Some(StrictNumericalProblem {
			semantic_sha256,
			numerical_sha256,
			numerical_bytes: numerical_wire.len(),
			certificate_sha256: certificate_sha256.clone(),
			certificate_bytes: certificate_bytes.len(),
			reference,
			problem: numerical,
		})
	} else {
		None
	};
	Ok(PreparedClearance {
		report,
		certificate_sha256,
		problem,
	})
}

#[cfg(test)]
#[path = "full_network_clearance_tests.rs"]
mod tests;
