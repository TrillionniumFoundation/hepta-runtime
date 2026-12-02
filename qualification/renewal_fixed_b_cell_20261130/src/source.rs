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
//! Authenticate internal graph identities and derive the canonical support cell.
use super::envelope::{core::numeric_profile::NumericProfile, exact_envelope::EXACT_PROFILE};
use super::{
	bounds, hex, method_sha, sha, CompleteGraph, ExactEnvelope, FixedBCell, Identity, Row, Work,
	World, PROFILE,
};
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::io::{Error, Write};

fn head(raw: &[u8], work: &mut Work) -> Result<Vec<f64>> {
	work.add("checkpoint_bytes_hashed_and_parsed", raw.len() as u64)?;
	ensure!(raw.len() <= 1024 * 1024, "known checkpoint byte cap");
	let value: Value = serde_json::from_slice(raw)?;
	let rows = value["network"]["w2"]
		.as_array()
		.context("known network.w2")?;
	let biases = value["network"]["b2"]
		.as_array()
		.context("known network.b2")?;
	ensure!(rows.len() == 4 && biases.len() == 4, "known four head rows");
	let mut head = Vec::with_capacity(196);
	for (row, bias) in rows.iter().zip(biases) {
		let row = row.as_array().context("known head row")?;
		ensure!(row.len() == 48, "known head width");
		for item in row.iter().chain(std::iter::once(bias)) {
			let value = item.as_f64().context("represented head F64")?;
			ensure!(value.is_finite(), "finite original head");
			head.push(value);
		}
	}
	Ok(head)
}

fn support(graph: &CompleteGraph, exact: &ExactEnvelope, work: &mut Work) -> Result<Vec<usize>> {
	let mut reached = vec![false; graph.nodes().len()];
	reached[0] = true;
	for (index, node) in graph.nodes().iter().enumerate() {
		work.add("support_nodes_checked", 1)?;
		let winner = exact.nodes()[index].canonical_optimal_action;
		ensure!(
			winner < 6 && node.legal[winner as usize],
			"legal internal UB action"
		);
		if !reached[index] || !(1..=3).contains(&winner) {
			continue;
		}
		let continuation = node
			.continuations
			.iter()
			.find(|a| a.action == winner)
			.context("internal UB continuation")?;
		ensure!(
			!continuation.outcomes.is_empty(),
			"complete positive continuation"
		);
		for edge in &continuation.outcomes {
			work.add("support_positive_edges_checked", 1)?;
			ensure!(
				edge.probability.is_finite()
					&& edge.probability > 0.
					&& edge.target > index
					&& edge.target < reached.len(),
				"internal positive topological edge"
			);
			reached[edge.target] = true;
		}
	}
	ensure!(
		reached.as_slice() == exact.canonical_positive_support(),
		"opaque support replay mismatch"
	);
	Ok(reached
		.iter()
		.enumerate()
		.filter_map(|(i, reached)| reached.then_some(i))
		.collect())
}

struct BoundedDigest<'a> {
	digest: Sha256,
	bytes: usize,
	work: &'a mut Work,
}
impl Write for BoundedDigest<'_> {
	fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
		self.work
			.add("canonical_stream_bytes_attempted", bytes.len() as u64)
			.map_err(Error::other)?;
		self.digest.update(bytes);
		self.bytes += bytes.len();
		Ok(bytes.len())
	}
	fn flush(&mut self) -> std::io::Result<()> {
		Ok(())
	}
}

pub fn derive<'a>(
	pairs: &[(&'a CompleteGraph, &'a ExactEnvelope)],
	original_checkpoint_json: &[u8],
	work: &mut Work,
) -> Result<FixedBCell<'a>> {
	work.add("derive_attempted", 1)?;
	ensure!(
		!pairs.is_empty() && pairs.len() <= 32,
		"fixed source cohort size"
	);
	let total = pairs.iter().try_fold(0usize, |sum, (graph, _)| {
		sum.checked_add(graph.nodes().len())
			.context("cohort node overflow")
	})?;
	ensure!(total > 0 && total <= 20_000, "complete cohort node cap");
	ensure!(
		original_checkpoint_json.len() <= 1024 * 1024,
		"source byte cap"
	);
	let checkpoint_sha256 = sha(original_checkpoint_json);
	let first = pairs[0].0.identity();
	NumericProfile::from_graph_profile(first.profile)?;
	ensure!(
		checkpoint_sha256 == first.checkpoint_sha256,
		"original source checkpoint binding"
	);
	let parent_head = head(original_checkpoint_json, work)?;
	let head_bytes: Vec<u8> = parent_head.iter().flat_map(|x| x.to_le_bytes()).collect();
	let head_sha256 = sha(&head_bytes);
	ensure!(
		head_sha256 == first.head_f64_le_sha256,
		"complete196 head-word binding"
	);
	let (radius_squared, radius_l1_upper) = bounds::radii(&parent_head[..147], work)?;
	let mut worlds = Vec::with_capacity(pairs.len());
	let mut evidence = Vec::with_capacity(pairs.len());
	let mut supports = Vec::with_capacity(pairs.len());
	let mut rows = Vec::new();
	let mut seen_public = BTreeSet::new();
	for (world_index, (graph, exact)) in pairs.iter().enumerate() {
		work.add("source_worlds_attempted", 1)?;
		let identity = graph.identity();
		let proof = exact.identity();
		ensure!(
			identity.profile == first.profile
				&& identity.checkpoint_sha256 == checkpoint_sha256
				&& identity.head_f64_le_sha256 == head_sha256
				&& identity.source_sha256 == first.source_sha256
				&& identity.numeric_math_source_sha256 == first.numeric_math_source_sha256
				&& identity.score_arithmetic == first.score_arithmetic
				&& identity.encoder_arithmetic == first.encoder_arithmetic,
			"cohort original graph profile binding"
		);
		ensure!(
			seen_public.insert(identity.public_sha256.clone()),
			"duplicate source world"
		);
		ensure!(
			proof.profile == EXACT_PROFILE
				&& proof.graph_content_sha256 == identity.content_sha256
				&& proof.graph_source_sha256 == identity.source_sha256
				&& proof.checkpoint_sha256 == checkpoint_sha256
				&& proof.public_sha256 == identity.public_sha256
				&& proof.exact_values_for_represented_graph
				&& exact.nodes().len() == graph.nodes().len()
				&& !graph.nodes().is_empty(),
			"typed envelope-to-source binding"
		);
		let positive = support(graph, exact, work)?;
		for index in &positive {
			work.add("support_constraint_nodes_attempted", 1)?;
			let node = &graph.nodes()[*index];
			let winner = exact.nodes()[*index].canonical_optimal_action;
			let mut terminal_winner: Option<usize> = None;
			for action in [0_usize, 4, 5] {
				if node.legal[action]
					&& terminal_winner
						.is_none_or(|old| node.network_scores[action] > node.network_scores[old])
				{
					terminal_winner = Some(action);
				}
			}
			let terminal_winner = terminal_winner.context("original legal fixed terminal")?;
			ensure!(
				terminal_winner == node.fixed_terminal_action as usize,
				"internal fixed-B terminal winner"
			);
			ensure!(
				(1..=3).contains(&winner) || winner as usize == terminal_winner,
				"requested fixed terminal cannot win under original tie order"
			);
			let enclosure = bounds::enclosures(
				&parent_head[..147],
				&node.hidden,
				[
					node.network_scores[0],
					node.network_scores[4],
					node.network_scores[5],
				],
				&radius_l1_upper,
				work,
			)?;
			for rival in 0_u8..6 {
				if rival == winner || !node.legal[rival as usize] {
					continue;
				}
				work.add("legal_rival_comparisons", 1)?;
				if !(1..=3).contains(&winner) && !(1..=3).contains(&rival) {
					work.add("fixed_rival_relations_reused", 1)?;
					continue;
				}
				work.add("rows_attempted", 1)?;
				let (inner, outer) = bounds::row_bounds(&enclosure, winner, rival, work)?;
				let retained = [&inner, &outer]
					.iter()
					.map(|bound| {
						bound
							.numerator
							.coefficient_hex()
							.trim_start_matches('-')
							.len()
							.div_ceil(2)
					})
					.sum::<usize>();
				work.add("retained_numerator_bytes_upper", retained as u64)?;
				let inner_word = bounds::directed(&inner, true, work)?;
				let outer_word = bounds::directed(&outer, false, work)?;
				rows.push(Row {
					world: world_index,
					node: *index,
					winner,
					rival,
					strict_tie_margin_required: winner > rival,
					inner,
					outer,
					inner_upper_f64_le_hex: hex(&inner_word.to_le_bytes()),
					outer_lower_f64_le_hex: hex(&outer_word.to_le_bytes()),
				});
				work.add("rows_completed", 1)?;
			}
		}
		evidence.push(json!({
			"graph_content": identity.content_sha256, "graph_source": identity.source_sha256,
			"public": identity.public_sha256, "head": identity.head_f64_le_sha256,
			"encoder_arithmetic": identity.encoder_arithmetic, "score_arithmetic": identity.score_arithmetic,
			"envelope": proof.exact_proof_content_sha256, "envelope_source": proof.source_sha256,
			"unique_optimum_on_canonical_support": exact.unique_optimum_on_canonical_support(),
		}));
		worlds.push(World {
			graph,
			envelope: exact,
		});
		supports.push(positive);
		work.add("source_worlds_completed", 1)?;
	}
	let method_sha256 = method_sha();
	let mut writer = BoundedDigest {
		digest: Sha256::new(),
		bytes: 0,
		work,
	};
	serde_json::to_writer(
		&mut writer,
		&(
			PROFILE,
			&method_sha256,
			&checkpoint_sha256,
			&head_sha256,
			&radius_squared,
			&radius_l1_upper,
			&evidence,
			&supports,
			&rows,
		),
	)?;
	let canonical_stream_bytes = writer.bytes;
	let program_sha256 = hex(&writer.digest.finalize());
	work.add("derive_completed", 1)?;
	let identity = Identity {
		profile: PROFILE,
		checkpoint_json_sha256: checkpoint_sha256,
		head196_f64_le_sha256: head_sha256,
		method_source_sha256: method_sha256,
		program_sha256,
		canonical_stream_bytes,
		worlds: worlds.len(),
		rows: rows.len(),
		conditional_rn_gradual_error_enclosures: true,
		graph_and_envelope_bindings_verified: true,
		caller_h_scores_policy_matrix_or_proof_accepted: false,
		external_source_owner_authenticated: false,
		original_numpy_parity_authenticated: false,
		floating_environment_attested: false,
		solver_executed: false,
		final_stored_candidate_or_argmax_checked: false,
		full_checkpoint_materialized: false,
		global_q147_optimum_proved: false,
		model_write_authority_granted: false,
		production_adoption_eligible: false,
	};
	Ok(FixedBCell {
		worlds,
		rows,
		supports,
		parent_head,
		radius_squared,
		radius_l1_upper,
		identity,
	})
}
