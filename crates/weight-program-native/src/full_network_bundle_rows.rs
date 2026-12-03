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

//! Lossless ordered union of two native sufficient systems, with scoped exact
//! obstructions. No caller rows, floating comparison tolerance or target search.
use super::{planner, strict, FullImage, GRAPH_COUNT, PROFILE};
use crate::{exact, json as encoding};
use anyhow::{ensure, Context, Result};
use hepta_bounded_qr_planner::{solver, wire};
use hepta_exact_core::integer::Integer;
use serde_json::{json, Value};
use std::collections::BTreeMap;

const ROW_BYTES: usize = (planner::DIMENSIONS + 1) * 8;
pub(super) const BINDING_DOMAIN: &str = "hepta.weight.strict-two-graph-semantic-union.v1";

pub(super) struct SourceRows<'a> {
	pub(super) graph_sha256: &'a str,
	pub(super) goal_sha256: &'a str,
	pub(super) state_ids: &'a [String],
	pub(super) compiled: &'a strict::rows::CompiledRows,
}

pub(super) struct MergedRows {
	pub(super) wire: Option<Vec<u8>>,
	pub(super) report: Value,
	pub(super) binding: String,
}

fn count(value: &Value) -> Result<usize> {
	usize::try_from(value.as_u64().context("complete source row index")?).map_err(Into::into)
}

/// Only exact row bytes are deduplicated. Identical rows retain all graph,
/// original-row and membership origins in first-seen graph/row order.
pub(super) fn merge(sources: &[SourceRows<'_>], anchor_sha: &str) -> Result<MergedRows> {
	ensure!(
		sources.len() == GRAPH_COUNT,
		"exactly two complete native row sources"
	);
	let mut unique: Vec<Vec<u8>> = Vec::new();
	let mut lookup: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
	let mut origins = Vec::new();
	let mut memberships = Vec::new();
	let mut graph_maps = Vec::new();
	let mut original_rows = 0usize;
	for (graph_index, source) in sources.iter().enumerate() {
		let raw = source
			.compiled
			.wire
			.as_ref()
			.context("unavailable source system")?;
		let problem = wire::decode(raw).map_err(anyhow::Error::msg)?;
		ensure!(
			problem.dimensions == planner::DIMENSIONS,
			"common Q147 coordinates"
		);
		ensure!(
			source.compiled.report["complete_problem_sha256"] == encoding::sha(raw)
				&& source.compiled.report["complete_unique_rows"] == problem.rows,
			"internal source row extent or byte identity changed"
		);
		let mut map = Vec::with_capacity(problem.rows);
		for (row_index, bytes) in raw[16..].chunks_exact(ROW_BYTES).enumerate() {
			let union_index = match lookup.get(bytes) {
				Some(&index) => index,
				None => {
					let index = unique.len();
					lookup.insert(bytes.to_vec(), index);
					unique.push(bytes.to_vec());
					index
				}
			};
			map.push(union_index);
			origins.push(
				json!({"graph":graph_index,"graph_sha256":source.graph_sha256,
				"source_row":row_index,"union_row":union_index,
				"complete_row_bytes_sha256":encoding::sha(bytes)}),
			);
		}
		ensure!(
			map.len() == problem.rows,
			"all source rows must have a union index"
		);
		original_rows += problem.rows;
		let members = source.compiled.report["memberships"]
			.as_array()
			.context("complete internal source memberships")?;
		ensure!(
			source.compiled.report["complete_memberships"] == members.len(),
			"all source memberships must be retained"
		);
		for (index, member) in members.iter().enumerate() {
			let state = count(&member["state"])?;
			let row = count(&member["row"])?;
			ensure!(
				state < source.state_ids.len() && row < map.len(),
				"source membership extent"
			);
			memberships.push(
				json!({"graph":graph_index,"graph_sha256":source.graph_sha256,
				"source_membership":index,"source_row":row,"union_row":map[row],
				"state":state,"state_id":source.state_ids[state],
				"witness":member["witness"],"competitor":member["competitor"],"branch":member["branch"]}),
			);
		}
		graph_maps.push(
			json!({"graph":graph_index,"graph_sha256":source.graph_sha256,
			"goal_evidence_sha256":source.goal_sha256,"source_row_binding_sha256":source.compiled.binding,
			"source_problem_sha256":encoding::sha(raw),"source_rows":problem.rows,
			"source_memberships":members.len(),"source_row_to_union_row":map}),
		);
	}
	ensure!(
		!unique.is_empty() && origins.len() == original_rows,
		"nonempty complete semantic union"
	);
	let mut raw = b"HNPLAN01".to_vec();
	raw.extend((planner::DIMENSIONS as u32).to_le_bytes());
	raw.extend(u32::try_from(unique.len())?.to_le_bytes());
	for bytes in &unique {
		raw.extend(bytes);
	}
	let problem_sha = encoding::sha(&raw);
	let origins_sha = encoding::sha(&serde_json::to_vec(&origins)?);
	let members_sha = encoding::sha(&serde_json::to_vec(&memberships)?);
	let maps_sha = encoding::sha(&serde_json::to_vec(&graph_maps)?);
	let unique_rows = unique
		.iter()
		.enumerate()
		.map(|(row, bytes)| -> Result<Value> {
			let rhs = u64::from_le_bytes(bytes[..8].try_into().context("complete union RHS word")?);
			Ok(json!({"row":row,"rhs_word":format!("{rhs:016x}"),
			"complete_row_bytes_sha256":encoding::sha(bytes)}))
		})
		.collect::<Result<Vec<_>>>()?;
	let binding = encoding::framed_sha(
		BINDING_DOMAIN,
		&[
			PROFILE.as_bytes(),
			anchor_sha.as_bytes(),
			problem_sha.as_bytes(),
			origins_sha.as_bytes(),
			members_sha.as_bytes(),
			maps_sha.as_bytes(),
			&(original_rows as u64).to_le_bytes(),
			&(unique.len() as u64).to_le_bytes(),
			&(memberships.len() as u64).to_le_bytes(),
		],
	);
	let available = unique.len() <= planner::MAX_ROWS;
	if available {
		let decoded = wire::decode(&raw).map_err(anyhow::Error::msg)?;
		ensure!(
			decoded.rows == unique.len(),
			"complete bounded union extent"
		);
	}
	let report = json!({
		"schema":"hepta.weight.strict-two-graph-semantic-union.v1","available":available,
		"unavailable_reason":if available {None} else {Some("complete unique union exceeds 2048; no rows or memberships were truncated")},
		"dimensions":planner::DIMENSIONS,"graphs":GRAPH_COUNT,"source_rows":original_rows,
		"complete_unique_rows":unique.len(),"complete_memberships":memberships.len(),
		"maximum_unique_rows":planner::MAX_ROWS,"truncated_rows":0,"truncated_memberships":0,
		"complete_problem_sha256":problem_sha,"unique_rows":unique_rows,"source_row_origins":origins,
		"source_row_origins_sha256":origins_sha,"memberships":memberships,
		"memberships_sha256":members_sha,"graph_maps":graph_maps,"graph_maps_sha256":maps_sha,
		"row_binding_sha256":binding,"deduplication":"complete F64 RHS and all 147 coefficient bytes only",
		"row_order":"first occurrence in ordered graph then original source row order",
		"graph_permutation_invariance_claimed":false,"one_shared_storage_delta":true,
		"candidate_existence_proved":false,"global_weight_family_infeasibility_claimed":false,
	});
	Ok(MergedRows {
		wire: available.then_some(raw),
		report,
		binding,
	})
}

/// These certificates exclude only this fixed sufficient semantic P within the
/// original ball. No assertion about different safe witnesses or wider weights.
pub(super) fn presolve(problem: &solver::Problem, anchor: &FullImage) -> Result<Value> {
	let mut q_squared = Integer::zero();
	for &word in &anchor.parameters[1].words()[..planner::DIMENSIONS] {
		let x = exact::scaled(f64::from_bits(word))?;
		q_squared = q_squared.checked_add(&x.checked_mul(&x)?)?;
	}
	let mut opposite: BTreeMap<Vec<u64>, (usize, Integer)> = BTreeMap::new();
	let mut certificate = Value::Null;
	let mut processed = 0usize;
	let mut products = planner::DIMENSIONS;
	for (row, coefficients) in problem.matrix.chunks_exact(planner::DIMENSIONS).enumerate() {
		processed += 1;
		let rhs = exact::scaled(problem.rhs[row])?;
		let key: Vec<u64> = coefficients
			.iter()
			.map(|x| if *x == 0. { 0 } else { x.to_bits() })
			.collect();
		if key.iter().all(|&x| x == 0) && rhs > Integer::zero() {
			certificate = json!({"kind":"zero_row_positive_rhs","rows":[row],
				"positive_rhs":exact::scalar(&rhs,1074)?});
			break;
		}
		let reverse: Vec<u64> = key
			.iter()
			.map(|&w| if w == 0 { 0 } else { w ^ (1u64 << 63) })
			.collect();
		if let Some((other, other_rhs)) = opposite.get(&reverse) {
			let sum = rhs.checked_add(other_rhs)?;
			if sum > Integer::zero() {
				certificate = json!({"kind":"exact_opposite_rows_positive_rhs_sum","rows":[other,row],
					"positive_rhs_sum":exact::scalar(&sum,1074)?});
				break;
			}
		}
		if rhs > Integer::zero() {
			let mut norm = Integer::zero();
			for &a in coefficients {
				let a = exact::scaled(a)?;
				norm = norm.checked_add(&a.checked_mul(&a)?)?;
				products += 1;
			}
			let lhs = rhs.checked_mul(&rhs)?.checked_shl(2150)?;
			let bound = q_squared.checked_mul(&norm)?;
			products += 2;
			if lhs > bound {
				certificate = json!({"kind":"row_cauchy_excludes_original_ball","rows":[row],
					"positive_rhs_squared":exact::scalar(&lhs,4298)?,
					"radius_squared_times_row_norm_squared":exact::scalar(&bound,4298)?});
				break;
			}
		}
		match opposite.get_mut(&key) {
			Some((index, old_rhs)) if rhs > *old_rhs => {
				*index = row;
				*old_rhs = rhs;
			}
			None => {
				opposite.insert(key, (row, rhs));
			}
			_ => {}
		}
	}
	Ok(json!({
		"schema":"hepta.weight.strict-two-graph-scoped-presolve.v1",
		"fixed_semantic_family_in_original_ball_excluded":!certificate.is_null(),
		"certificate":certificate,"rows_processed":processed,"complete_rows":problem.rows,
		"exact_multiplications":products,"parameter_coordinates":planner::DIMENSIONS,
		"numeric_zero_profile":"both signed zero words map to exact zero; full P bytes remain separately bound",
		"scope":"only the two fixed native safe-witness/BFS sufficient branches in the original Q147 ball",
		"no_certificate_means_feasible":false,"Pplus_was_tested":false,
		"global_weight_family_infeasibility_claimed":false,
	}))
}

#[cfg(test)]
#[path = "full_network_bundle_rows_tests.rs"]
mod tests;
