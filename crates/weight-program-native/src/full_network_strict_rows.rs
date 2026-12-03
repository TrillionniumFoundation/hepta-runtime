// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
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

//! Exact sufficient halfspaces, with upward RHS rounding and complete membership.
//! Variables mean actual stored q_candidate-q_original, not the QR proposal.
use super::{gate, planner, FullImage, PROFILE};
use crate::{exact, json as encoding};
use anyhow::{ensure, Result};
use hepta_exact_core::{integer::Integer, SafeImprovement};
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub(super) const SCORE_ERROR: f64 = f64::from_bits(0x3d70_0000_0000_0000); // 2^-40
pub(super) const TIE_MARGIN: f64 = f64::from_bits(0x3db0_0000_0000_0000); // 2^-36
const ROW_SCALE: usize = 2148;

pub(in crate::full_network) struct CompiledRows {
	pub(in crate::full_network) wire: Option<Vec<u8>>,
	pub(in crate::full_network) report: Value,
	pub(in crate::full_network) binding: String,
}

/// Correct directed rounding by ordered finite-word search. All comparisons are
/// exact integers at 2^-2148; hardware conversion and current rounding mode do
/// not choose the RHS. Tiny negative nonzero values may round upward to -0.
pub(super) fn upward_rhs(value: &Integer) -> Result<(f64, usize)> {
	let cap = exact::scaled(256.)?.checked_shl(1074)?;
	ensure!(
		value.abs() <= cap,
		"exact affine RHS exceeds the declared domain"
	);
	if value.is_zero() {
		return Ok((0., 0));
	}
	let negative = *value < Integer::zero();
	let magnitude = value.abs();
	let mut low = 0u64;
	let mut high = 256f64.to_bits();
	let mut comparisons = 0usize;
	if !negative {
		while low < high {
			let middle = low + (high - low) / 2;
			let exact = exact::scaled(f64::from_bits(middle))?.checked_shl(1074)?;
			comparisons += 1;
			if exact >= magnitude {
				high = middle;
			} else {
				low = middle + 1;
			}
		}
		Ok((f64::from_bits(low), comparisons))
	} else {
		while low < high {
			let middle = low + (high - low).div_ceil(2);
			let exact = exact::scaled(f64::from_bits(middle))?.checked_shl(1074)?;
			comparisons += 1;
			if exact <= magnitude {
				low = middle;
			} else {
				high = middle - 1;
			}
		}
		Ok((f64::from_bits(low | (1u64 << 63)), comparisons))
	}
}

fn is_q(action: u8) -> bool {
	(1..=3).contains(&action)
}

fn terminal_score(prepared: &gate::PreparedParent, state: usize, action: u8) -> Result<f64> {
	let column = match action {
		0 => 0,
		4 => 1,
		5 => 2,
		_ => anyhow::bail!("terminal score requested for a continuing action"),
	};
	let value = f64::from_bits(prepared.readout.terminal_score_words[state][column]);
	ensure!(
		value.is_finite() && value.abs() <= 1.,
		"bounded fixed terminal score required"
	);
	Ok(value)
}

struct Row {
	coefficients: [f64; planner::DIMENSIONS],
	rhs: f64,
	exact_rhs: Integer,
	bytes: Vec<u8>,
}

fn row(
	image: &FullImage,
	prepared: &gate::PreparedParent,
	state: usize,
	witness: u8,
	competitor: u8,
) -> Result<(Row, usize, usize)> {
	ensure!(
		witness != competitor && witness < 6 && competitor < 6,
		"distinct covered action indices required"
	);
	let mut coefficients = [0.; planner::DIMENSIONS];
	for (action, sign) in [(witness, 1.), (competitor, -1.)] {
		if is_q(action) {
			let start = (usize::from(action) - 1) * 49;
			for (column, &hidden) in prepared.hidden[state].iter().enumerate() {
				// Mathematical zeros have one canonical coefficient encoding. The
				// original signed H words remain bound in the separate H digest.
				coefficients[start + column] = if hidden == 0. {
					0.
				} else if sign < 0. {
					-hidden
				} else {
					hidden
				};
			}
		}
	}
	let mut gap = Integer::zero();
	let mut products = 0usize;
	for (&coefficient, &word) in coefficients.iter().zip(&image.parameters[1].words()[..147]) {
		if coefficient != 0. {
			gap = gap.checked_add(
				&exact::scaled(coefficient)?.checked_mul(&exact::scaled(f64::from_bits(word))?)?,
			)?;
			products += 1;
		}
	}
	if !is_q(witness) {
		gap = gap.checked_add(
			&exact::scaled(terminal_score(prepared, state, witness)?)?.checked_shl(1074)?,
		)?;
	}
	if !is_q(competitor) {
		gap = gap.checked_sub(
			&exact::scaled(terminal_score(prepared, state, competitor)?)?.checked_shl(1074)?,
		)?;
	}
	let error_count = u64::from(is_q(witness)) + u64::from(is_q(competitor));
	let mut required = exact::scaled(SCORE_ERROR)?
		.checked_mul_u64(error_count)?
		.checked_shl(1074)?;
	if witness > competitor {
		required = required.checked_add(&exact::scaled(TIE_MARGIN)?.checked_shl(1074)?)?;
	}
	let exact_rhs = required.checked_sub(&gap)?;
	let (rhs, comparisons) = upward_rhs(&exact_rhs)?;
	ensure!(
		exact::scaled(rhs)?.checked_shl(1074)? >= exact_rhs,
		"directed RHS failed exact upward comparison"
	);
	let mut bytes = Vec::with_capacity((planner::DIMENSIONS + 1) * 8);
	bytes.extend(rhs.to_le_bytes());
	for coefficient in coefficients {
		bytes.extend(coefficient.to_le_bytes());
	}
	Ok((
		Row {
			coefficients,
			rhs,
			exact_rhs,
			bytes,
		},
		products,
		comparisons,
	))
}

pub(in crate::full_network) fn compile(
	image: &FullImage,
	prepared: &gate::PreparedParent,
	goal: &SafeImprovement,
	goal_evidence_sha: &str,
) -> Result<CompiledRows> {
	ensure!(
		goal.target.is_some(),
		"an actual strict target is required before compiling rows"
	);
	let mut unique: Vec<Row> = Vec::new();
	let mut lookup: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
	let mut memberships = Vec::new();
	let mut products = 0usize;
	let mut comparisons = 0usize;
	for state in 0..prepared.graph().node_count() {
		let locked = goal.required_actions[state];
		let witness = locked.unwrap_or(goal.ordinary_witnesses[state]);
		ensure!(
			goal.safe_masks[state] & (1 << witness) != 0,
			"every compiled witness must have nonnegative exact advantage"
		);
		for competitor in 0..6u8 {
			if competitor == witness || goal.cover_masks[state] & (1 << competitor) == 0 {
				continue;
			}
			if locked.is_none() && goal.safe_masks[state] & (1 << competitor) != 0 {
				continue; // Preserve the complete ordinary safe-action freedom.
			}
			let (candidate, row_products, row_comparisons) =
				row(image, prepared, state, witness, competitor)?;
			products += row_products;
			comparisons += row_comparisons;
			let index = if let Some(&index) = lookup.get(&candidate.bytes) {
				index
			} else {
				let index = unique.len();
				lookup.insert(candidate.bytes.clone(), index);
				unique.push(candidate);
				index
			};
			memberships.push(
				json!({"state":state,"witness":witness,"competitor":competitor,
				"branch":if locked.is_some(){"path_or_target"}else{"ordinary_safe_witness"},"row":index}),
			);
		}
	}
	ensure!(
		!unique.is_empty(),
		"strict target generated no separating row"
	);
	ensure!(
		memberships.len() <= 3 * prepared.graph().node_count(),
		"covered-action membership bound"
	);
	let origin_feasible = unique.iter().all(|row| row.rhs <= 0.);
	ensure!(
		!origin_feasible,
		"internal strict target failed to exclude the original stored Q words"
	);
	let mut complete_wire = b"HNPLAN01".to_vec();
	complete_wire.extend((planner::DIMENSIONS as u32).to_le_bytes());
	complete_wire.extend(u32::try_from(unique.len())?.to_le_bytes());
	for row in &unique {
		complete_wire.extend(&row.bytes);
	}
	let complete_sha = encoding::sha(&complete_wire);
	let membership_bytes = serde_json::to_vec(&memberships)?;
	let membership_sha = encoding::sha(&membership_bytes);
	let binding = encoding::framed_sha(
		"hepta.weight.native-strict-rows.v1",
		&[
			PROFILE.as_bytes(),
			image.model.sha().as_bytes(),
			goal_evidence_sha.as_bytes(),
			complete_sha.as_bytes(),
			membership_sha.as_bytes(),
			&(unique.len() as u64).to_le_bytes(),
			&(memberships.len() as u64).to_le_bytes(),
		],
	);
	let available = unique.len() <= planner::MAX_ROWS;
	let identities = unique
		.iter()
		.enumerate()
		.map(|(index, row)| {
			Ok(
				json!({"row":index,"rhs_word":format!("{:016x}",row.rhs.to_bits()),
			"exact_unrounded_rhs":exact::scalar(&row.exact_rhs,ROW_SCALE)?,
			"complete_row_bytes_sha256":encoding::sha(&row.bytes)}),
			)
		})
		.collect::<Result<Vec<Value>>>()?;
	if available {
		let problem =
			hepta_bounded_qr_planner::wire::decode(&complete_wire).map_err(anyhow::Error::msg)?;
		ensure!(
			problem.rows == unique.len() && problem.dimensions == planner::DIMENSIONS,
			"generated planner packet extent differs"
		);
		// Independent in-memory construction must retain every generated stored
		// coefficient. The exact RHS comparison above uses the unrounded bound.
		for (index, row) in unique.iter().enumerate() {
			ensure!(
				problem.matrix[index * 147..(index + 1) * 147]
					.iter()
					.zip(&row.coefficients)
					.all(|(a, b)| a.to_bits() == b.to_bits()),
				"compiled coefficient words changed"
			);
		}
	}
	let reason = (!available)
		.then_some("complete unique halfspace count exceeds 2048; nothing was truncated");
	let report = json!({
		"schema":"hepta.weight.native-strict-halfspaces.v1","available":available,"unavailable_reason":reason,
		"dimensions":147,"complete_unique_rows":unique.len(),"complete_memberships":memberships.len(),
		"maximum_unique_rows":planner::MAX_ROWS,"truncated_rows":0,"truncated_memberships":0,
		"complete_problem_sha256":complete_sha,"memberships_sha256":membership_sha,
		"row_binding_sha256":binding,"memberships":memberships,"unique_rows":identities,
		"ordinary_rule":"one native KEEP safe witness suppresses only unsafe covered competitors",
		"path_and_target_rule":"the fixed action suppresses every other covered action",
		"rhs_rounding":"least finite F64 >= exact RHS; -0 allowed for negative underflow",
		"coefficient_zero_profile":"canonical +0 coefficients; original H signed words are separately bound",
		"score_error_word":format!("{:016x}",SCORE_ERROR.to_bits()),
		"higher_index_tie_margin_word":format!("{:016x}",TIE_MARGIN.to_bits()),
		"origin_satisfies_all_compiled_rows":origin_feasible,
		"planning_variable":"actual exact stored candidate minus original Q147 words",
		"exact_affine_products":products,"rhs_binary_search_comparisons":comparisons,
		"global_infeasibility_claimed":false,"candidate_existence_proved":false,
		"constraint_derivation_from_admitted_graph_and_native_scores_verified":true
	});
	Ok(CompiledRows {
		wire: if available { Some(complete_wire) } else { None },
		report,
		binding,
	})
}

#[cfg(test)]
#[path = "full_network_strict_rows_tests.rs"]
mod tests;
