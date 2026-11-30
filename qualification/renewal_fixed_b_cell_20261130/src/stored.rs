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
//! Verify represented final words, exact inner rows and observed canonical actions.
use super::{hex, sha, Dyadic, FixedBCell, Work, DENOMINATOR};
use anyhow::{ensure, Context, Result};
use num_bigint::BigInt;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::cmp::Ordering;

#[path = "attainment.rs"]
mod attainment;
pub use attainment::{
	certify_initial_attainment, InitialAttainmentEvidence, InitialAttainmentIdentity,
};

pub const STORED_PROFILE: &str = "hepta.renewal.stored-fixed-b-cell-feasible.v1";

#[derive(Clone, Debug, Serialize)]
pub struct StoredIdentity {
	profile: &'static str,
	cell_program_sha256: String,
	checkpoint_json_sha256: String,
	parent_head196_f64_le_sha256: String,
	candidate_head196_f64_le_sha256: String,
	checker_source_sha256: String,
	observed_support_transcript_sha256: String,
	exact_inner_transcript_sha256: String,
	exact_delta_squared: Dyadic,
	exact_radius_squared: Dyadic,
	inner_rows_verified: usize,
	canonical_support_nodes_verified: usize,
	finite196_words_verified: bool,
	belief49_preserved_bitwise: bool,
	exact_represented_q147_radius_verified: bool,
	exact_inner_cell_verified: bool,
	observed_canonical_support_actions_verified: bool,
	conditional_rn_gradual_inner_guarantee: bool,
	floating_environment_attested: bool,
	original_numpy_parity_authenticated: bool,
	external_source_owner_authenticated: bool,
	solver_executed: bool,
	full_checkpoint_materialized: bool,
	global_q147_optimum_proved: bool,
	model_write_authority_granted: bool,
	production_adoption_eligible: bool,
}

/// No caller-deserializable proof, plan or mutation capability.
pub struct StoredFeasibleEvidence {
	identity: StoredIdentity,
	evidence_sha256: String,
}
impl StoredFeasibleEvidence {
	pub fn identity(&self) -> &StoredIdentity {
		&self.identity
	}
	pub fn evidence_sha256(&self) -> &str {
		&self.evidence_sha256
	}
}

fn checker_sha() -> String {
	let mut digest = Sha256::new();
	digest.update(b"hepta.stored-fixed-b-checker.source.v1\0");
	for raw in [
		include_bytes!("stored.rs").as_slice(),
		include_bytes!("lib.rs").as_slice(),
		include_bytes!("../../../src/mcp/weight_semantic/fixed_dyadic.rs").as_slice(),
	] {
		digest.update((raw.len() as u64).to_le_bytes());
		digest.update(raw);
	}
	hex(&digest.finalize())
}

fn decode(raw: &[u8], parent: &[f64], work: &mut Work) -> Result<[f64; 196]> {
	work.add("stored_decode_attempted", 1)?;
	ensure!(
		raw.len() == 196 * 8 && parent.len() == 196,
		"exact196 LE F64 words"
	);
	let mut head = [0.; 196];
	for (index, (word, bytes)) in head.iter_mut().zip(raw.chunks_exact(8)).enumerate() {
		work.add("stored_words_checked", 1)?;
		*word = f64::from_le_bytes(bytes.try_into()?);
		ensure!(word.is_finite(), "all final196 words must be finite");
		ensure!(
			index < 147 || word.to_bits() == parent[index].to_bits(),
			"original B49 word protection"
		);
	}
	Ok(head)
}

fn difference_and_ball(
	parent: &[f64],
	head: &[f64],
	radius: &Dyadic,
	work: &mut Work,
) -> Result<(Vec<Dyadic>, Dyadic)> {
	ensure!(parent.len() == 196 && head.len() == 196, "bound head shape");
	let mut delta = Vec::with_capacity(147);
	let mut squared = Dyadic::zero();
	for (old, new) in parent[..147].iter().zip(&head[..147]) {
		// Do not round new-old in F64 before constructing the exact represented delta.
		let value = Dyadic::from_f64(*new, work)?.sub(&Dyadic::from_f64(*old, work)?, work)?;
		squared = squared.add(&value.mul(&value, work)?, work)?;
		delta.push(value);
	}
	ensure!(
		squared.cmp(radius, work)? != Ordering::Greater,
		"exact final Q147 ball exceeded"
	);
	work.add("stored_radius_verified", 1)?;
	Ok((delta, squared))
}

fn delta_dot(action: u8, hidden: &[f64], delta: &[Dyadic], work: &mut Work) -> Result<Dyadic> {
	if !(1..=3).contains(&action) {
		return Ok(Dyadic::zero());
	}
	ensure!(
		hidden.len() == 49 && delta.len() == 147,
		"opaque hidden and delta shape"
	);
	let offset = (action as usize - 1) * 49;
	let mut value = Dyadic::zero();
	for (h, d) in hidden.iter().zip(&delta[offset..offset + 49]) {
		value = value.add(&Dyadic::from_f64(*h, work)?.mul(d, work)?, work)?;
	}
	Ok(value)
}

fn exact_inner(cell: &FixedBCell<'_>, delta: &[Dyadic], work: &mut Work) -> Result<String> {
	let denominator = Dyadic::normalized(BigInt::from(DENOMINATOR), 0, work)?;
	let mut digest = Sha256::new();
	let domain = b"hepta.stored-fixed-b-inner.v1\0";
	work.add("canonical_stream_bytes_attempted", domain.len() as u64)?;
	digest.update(domain);
	for row in &cell.rows {
		work.add("stored_inner_rows_attempted", 1)?;
		ensure!(
			row.inner.denominator == DENOMINATOR,
			"exact non-dyadic inner denominator"
		);
		let h = &cell.worlds[row.world].graph.nodes()[row.node].hidden;
		let left = delta_dot(row.winner, h, delta, work)?
			.sub(&delta_dot(row.rival, h, delta, work)?, work)?
			.mul(&denominator, work)?;
		let slack = left.sub(&row.inner.numerator, work)?;
		ensure!(
			slack.cmp(&Dyadic::zero(), work)? != Ordering::Less,
			"stored candidate fails exact inner row"
		);
		let encoded = serde_json::to_vec(&(row.world, row.node, row.winner, row.rival, &slack))?;
		work.add("canonical_stream_bytes_attempted", 8 + encoded.len() as u64)?;
		digest.update((encoded.len() as u64).to_le_bytes());
		digest.update(&encoded);
		work.add("stored_inner_rows_verified", 1)?;
	}
	Ok(hex(&digest.finalize()))
}

fn add_f64(left: f64, right: f64, work: &mut Work) -> Result<f64> {
	work.add("candidate_f64_additions_attempted", 1)?;
	let value = left + right;
	ensure!(value.is_finite(), "finite candidate pairwise addition");
	work.add("candidate_f64_additions_completed", 1)?;
	Ok(value)
}

// Same fixed49 NumPy tree used by the bound native graph: 48 bulk terms, bias tail,
// then the reduction's +0. Multiplications are separate, never mul_add.
fn pairwise_q49(row: &[f64], hidden: &[f64], work: &mut Work) -> Result<f64> {
	ensure!(row.len() == 49 && hidden.len() == 49, "known49 readout");
	let mut products = [0.; 49];
	for ((product, weight), h) in products.iter_mut().zip(row).zip(hidden) {
		work.add("candidate_f64_products_attempted", 1)?;
		*product = std::hint::black_box(*weight * *h);
		ensure!(product.is_finite(), "finite candidate product");
		work.add("candidate_f64_products_completed", 1)?;
	}
	let mut lanes = [0.; 8];
	lanes.copy_from_slice(&products[..8]);
	for chunk in products[8..48].chunks_exact(8) {
		for (lane, value) in lanes.iter_mut().zip(chunk) {
			*lane = add_f64(*lane, *value, work)?;
		}
	}
	let a = add_f64(lanes[0], lanes[1], work)?;
	let b = add_f64(lanes[2], lanes[3], work)?;
	let c = add_f64(lanes[4], lanes[5], work)?;
	let d = add_f64(lanes[6], lanes[7], work)?;
	let left = add_f64(a, b, work)?;
	let right = add_f64(c, d, work)?;
	let sum = add_f64(left, right, work)?;
	let tail = add_f64(sum, products[48], work)?;
	add_f64(tail, 0., work)
}

fn argmax(scores: &[f64; 6], legal: &[bool; 6]) -> Result<u8> {
	ensure!(
		scores.iter().all(|x| x.is_finite()),
		"finite observed six scores"
	);
	let mut winner: Option<usize> = None;
	for (index, value) in scores.iter().enumerate() {
		if legal[index] && winner.is_none_or(|old| *value > scores[old]) {
			winner = Some(index);
		}
	}
	Ok(winner.context("nonempty legal actions")? as u8)
}

fn observed_support(
	cell: &FixedBCell<'_>,
	head: &[f64; 196],
	work: &mut Work,
) -> Result<(String, usize)> {
	let mut digest = Sha256::new();
	let domain = b"hepta.stored-fixed-b-observed-support.v1\0";
	work.add("canonical_stream_bytes_attempted", domain.len() as u64)?;
	digest.update(domain);
	let mut count = 0;
	for (world, support) in cell.supports.iter().enumerate() {
		for index in support {
			work.add("candidate_q_readout_contexts_attempted", 1)?;
			let node = &cell.worlds[world].graph.nodes()[*index];
			let mut scores = node.network_scores;
			for (row, score) in head[..147].chunks_exact(49).zip(&mut scores[1..4]) {
				*score = pairwise_q49(row, &node.hidden, work)?;
			}
			work.add("candidate_q_readout_contexts_completed", 1)?;
			let winner = argmax(&scores, &node.legal)?;
			ensure!(
				winner == cell.worlds[world].envelope.nodes()[*index].canonical_optimal_action,
				"stored candidate observed action differs from canonical UB support"
			);
			work.add("canonical_stream_bytes_attempted", 8 + 8 + 48 + 6 + 1)?;
			digest.update((world as u64).to_le_bytes());
			digest.update((*index as u64).to_le_bytes());
			for score in scores {
				digest.update(score.to_le_bytes());
			}
			for legal in node.legal {
				digest.update([u8::from(legal)]);
			}
			digest.update([winner]);
			count += 1;
			work.add("stored_observed_support_nodes_verified", 1)?;
		}
	}
	Ok((hex(&digest.finalize()), count))
}

pub fn verify_stored(
	cell: &FixedBCell<'_>,
	head196_f64_le: &[u8],
	work: &mut Work,
) -> Result<StoredFeasibleEvidence> {
	work.add("stored_verification_attempted", 1)?;
	let head = decode(head196_f64_le, &cell.parent_head, work)?;
	let (delta, squared) =
		difference_and_ball(&cell.parent_head, &head, &cell.radius_squared, work)?;
	let inner_sha = exact_inner(cell, &delta, work)?;
	let (observed_sha, support_nodes) = observed_support(cell, &head, work)?;
	let identity = StoredIdentity {
		profile: STORED_PROFILE,
		cell_program_sha256: cell.identity.program_sha256.clone(),
		checkpoint_json_sha256: cell.identity.checkpoint_json_sha256.clone(),
		parent_head196_f64_le_sha256: cell.identity.head196_f64_le_sha256.clone(),
		candidate_head196_f64_le_sha256: sha(head196_f64_le),
		checker_source_sha256: checker_sha(),
		observed_support_transcript_sha256: observed_sha,
		exact_inner_transcript_sha256: inner_sha,
		exact_delta_squared: squared,
		exact_radius_squared: cell.radius_squared.clone(),
		inner_rows_verified: cell.rows.len(),
		canonical_support_nodes_verified: support_nodes,
		finite196_words_verified: true,
		belief49_preserved_bitwise: true,
		exact_represented_q147_radius_verified: true,
		exact_inner_cell_verified: true,
		observed_canonical_support_actions_verified: true,
		conditional_rn_gradual_inner_guarantee: true,
		floating_environment_attested: false,
		original_numpy_parity_authenticated: false,
		external_source_owner_authenticated: false,
		solver_executed: false,
		full_checkpoint_materialized: false,
		global_q147_optimum_proved: false,
		model_write_authority_granted: false,
		production_adoption_eligible: false,
	};
	let encoded = serde_json::to_vec(&identity)?;
	ensure!(encoded.len() <= 64 * 1024, "stored evidence byte cap");
	work.add("canonical_stream_bytes_attempted", encoded.len() as u64)?;
	work.add("stored_verification_completed", 1)?;
	Ok(StoredFeasibleEvidence {
		identity,
		evidence_sha256: sha(&encoded),
	})
}

#[cfg(test)]
#[path = "stored_tests.rs"]
mod tests;
