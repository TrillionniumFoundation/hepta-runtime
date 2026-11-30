// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//! Assemble only internally derived rows, solve once, then verify final words.
use super::{
	Caps, FEASIBILITY_TOL, GeneratedCandidate, Identity, PROFILE, ProposalWork, cell, sha, solver,
	source_sha, word_sha,
};
use anyhow::{Context, Result, ensure};
use std::time::Instant;

pub(crate) fn guarded_rhs(inner: f64) -> Result<f64> {
	ensure!(inner.is_finite(), "finite directed inner RHS");
	// This fixed extra slack is a proposal heuristic, never a substitute for
	// checking the original exact rational inner row on final stored words.
	let guard = 16. * FEASIBILITY_TOL * (1. + inner.abs());
	let value = (inner + guard).next_up();
	ensure!(
		guard.is_finite() && guard > 0. && value.is_finite() && value > inner,
		"finite strictly tightened numerical RHS"
	);
	Ok(value)
}

pub(crate) fn dense_bytes(rows: usize, caps: &Caps) -> Result<usize> {
	ensure!(
		rows <= caps.rows,
		"fixed proposal row cap; no infeasibility claim"
	);
	let bytes = rows
		.checked_mul(149)
		.and_then(|x| x.checked_mul(8))
		.context("bounded dense input size")?;
	ensure!(bytes <= caps.dense_input_bytes, "dense input byte cap");
	Ok(bytes)
}

pub(crate) fn serialize(
	parent: &[u8],
	point: &[f64],
	work: &mut ProposalWork,
) -> Result<(Vec<u8>, usize)> {
	ensure!(
		parent.len() == 196 * 8 && point.len() == 147,
		"fixed represented-head shape"
	);
	let mut candidate = parent.to_vec();
	let mut changed = 0;
	for (index, delta) in point.iter().enumerate() {
		work.charge("serialized_q_words_attempted", 1)?;
		ensure!(delta.is_finite(), "finite numerical proposal");
		if *delta == 0. {
			// Preserve both zero words and every unchanged original word exactly.
			continue;
		}
		let at = index * 8;
		let before: [u8; 8] = parent[at..at + 8].try_into()?;
		let old = f64::from_le_bytes(before);
		work.charge("candidate_f64_additions_attempted", 1)?;
		let value = old + delta;
		ensure!(
			old.is_finite() && value.is_finite(),
			"finite serialized candidate"
		);
		let after = value.to_le_bytes();
		candidate[at..at + 8].copy_from_slice(&after);
		changed += usize::from(before != after);
		work.charge("candidate_f64_additions_completed", 1)?;
	}
	ensure!(
		candidate[147 * 8..] == parent[147 * 8..],
		"B49 byte protection"
	);
	work.candidate_prefix = Some(candidate.clone());
	Ok((candidate, changed))
}

pub fn generate(
	cell: &cell::FixedBCell<'_>,
	work: &mut ProposalWork,
) -> Result<GeneratedCandidate> {
	ensure!(
		work.counts.is_empty() && work.candidate_prefix.is_none() && work.refusal.is_none(),
		"fresh single-attempt proposal ledger required"
	);
	let result = run(cell, work);
	if let Err(error) = &result {
		work.refusal = Some(error.to_string());
	}
	result
}

fn run(cell: &cell::FixedBCell<'_>, work: &mut ProposalWork) -> Result<GeneratedCandidate> {
	work.charge("proposal_attempted", 1)?;
	let rows = cell.rows().len();
	let dense = dense_bytes(rows, &work.caps)?;
	work.charge("bounded_dense_input_bytes", dense as u64)?;
	let mut matrix = Vec::with_capacity(rows * 147);
	let mut original_rhs = Vec::with_capacity(rows);
	let mut rhs = Vec::with_capacity(rows);
	for (index, row) in cell.rows().iter().enumerate() {
		work.charge("opaque_rows_materialized_attempted", 1)?;
		let coefficients = cell.dense_row(index)?;
		ensure!(
			coefficients.iter().all(|x| x.is_finite()),
			"finite internal H49 row"
		);
		let inner = row.inner_upper_f64()?;
		let numerical = guarded_rhs(inner)?;
		matrix.extend_from_slice(&coefficients);
		original_rhs.push(inner);
		rhs.push(numerical);
		work.charge("opaque_rows_materialized_completed", 1)?;
	}
	// Original and tightened RHS arrays are both retained; account for the extra
	// original vector before dispatch, independently of the dense solver input.
	work.charge("original_rhs_evidence_bytes", (rows * 8) as u64)?;
	let matrix_sha = word_sha(&matrix);
	let original_rhs_sha = word_sha(&original_rhs);
	let guarded_rhs_sha = word_sha(&rhs);
	let point = if rows == 0 {
		work.charge("empty_system_keep_attempted", 1)?;
		vec![0.; 147]
	} else {
		work.charge("numerical_solver_calls_attempted", 1)?;
		let deadline = work.deadline;
		let mut budget = || {
			if Instant::now() < deadline {
				Ok(())
			} else {
				Err("shared proposal deadline during existing active solver".to_string())
			}
		};
		let solution = solver::solve(&matrix, &rhs, 147, &mut work.optimizer, &mut budget)
			.map_err(anyhow::Error::msg)?;
		work.charge("numerical_solver_calls_returned", 1)?;
		ensure!(
			solution.multipliers.len() == rows
				&& solution
					.multipliers
					.iter()
					.all(|x| x.is_finite() && *x >= 0.),
			"finite nonnegative returned numerical multipliers"
		);
		solution.point
	};
	let parent = cell.parent_head_f64_le();
	let (candidate, changed) = serialize(&parent, &point, work)?;
	work.charge("independent_stored_gate_attempted", 1)?;
	let stored = cell::verify_stored(cell, &candidate, &mut work.exact)?;
	work.charge("independent_stored_gate_returned", 1)?;
	let identity = Identity {
		profile: PROFILE,
		cell_program_sha256: cell.identity().program_sha256().to_string(),
		checkpoint_json_sha256: cell.identity().checkpoint_json_sha256().to_string(),
		parent_head196_f64_le_sha256: cell.identity().head196_f64_le_sha256().to_string(),
		candidate_head196_f64_le_sha256: sha(&candidate),
		proposal_algorithm_source_sha256: source_sha(),
		numerical_matrix_sha256: matrix_sha,
		original_directed_inner_rhs_sha256: original_rhs_sha,
		guarded_numerical_rhs_sha256: guarded_rhs_sha,
		stored_feasible_evidence_sha256: stored.evidence_sha256().to_string(),
		rows,
		solver_calls: work.count("numerical_solver_calls_attempted"),
		changed_q147_words: changed,
		numerical_solver_reported_success: rows != 0,
		empty_system_keep_without_solver: rows == 0,
		final_exact_and_observed_stored_gates_passed: true,
		numerical_kkt_is_not_an_exact_certificate: true,
		rhs_guard_is_only_a_numerical_proposal_heuristic: true,
		floating_environment_attested: false,
		original_numpy_parity_authenticated: false,
		external_source_owner_authenticated: false,
		complete_executable_closure_authenticated: false,
		full_checkpoint_materialized: false,
		global_q147_minimum_edit_proved: false,
		global_ndu_optimum_proved: false,
		model_write_authority_granted: false,
		production_adoption_eligible: false,
	};
	let encoded = serde_json::to_vec(&identity)?;
	ensure!(
		encoded.len() <= work.caps.receipt_bytes,
		"final proposal receipt byte cap"
	);
	let evidence_sha256 = sha(&encoded);
	work.charge("proposal_final_budget_checks_attempted", 1)?;
	work.counts.insert("proposal_completed", 1);
	Ok(GeneratedCandidate {
		head196_f64_le: candidate,
		stored,
		identity,
		evidence_sha256,
	})
}
