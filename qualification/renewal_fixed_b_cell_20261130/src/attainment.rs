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
//! Same-source positive-support attainment, without another forward or value DP.
use super::{checker_sha, StoredFeasibleEvidence, STORED_PROFILE};
use crate::envelope::{
	complete_graph::{CompleteGraph, MAX_GRAPH_NODES},
	core::numeric_profile::NumericProfile,
	exact_envelope::{Dyadic as ExactValue, ExactEnvelope, EXACT_PROFILE},
};
use crate::{hex, FixedBCell, Work};
use anyhow::{ensure, Context, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::io::{Error, Write};

const PROFILE: &str = "hepta.renewal.stored-canonical-initial-attainment.v1";
const MAX_EDGES: usize = 1_000_000;
const MAX_RECEIPT_BYTES: usize = 64 * 1024;

#[derive(Debug, Serialize)]
pub struct InitialAttainmentIdentity {
	profile: &'static str,
	cell_program_sha256: String,
	checkpoint_json_sha256: String,
	parent_head196_f64_le_sha256: String,
	candidate_head196_f64_le_sha256: String,
	stored_feasible_evidence_sha256: String,
	graph_content_sha256: String,
	graph_source_sha256: String,
	public_law_sha256: String,
	exact_envelope_content_sha256: String,
	support_transcript_sha256: String,
	algorithm_source_sha256: String,
	complete_graph_nodes: usize,
	complete_positive_edges_checked: usize,
	canonical_support_nodes: usize,
	canonical_support_edges_checked: usize,
	initial_node: usize,
	attained_initial_value: ExactValue,
	parent_initial_value: ExactValue,
	initial_upper_minus_parent: ExactValue,
	attains_bound_fixed_b_initial_upper: bool,
	all_states_optimality_proved: bool,
	exact_values_for_represented_native_graph: bool,
	original_numpy_parity_authenticated: bool,
	floating_environment_reattested: bool,
	external_source_owner_authenticated: bool,
	complete_executable_closure_authenticated: bool,
	actual_quality_or_fresh_data_measured: bool,
	global_q147_minimum_edit_proved: bool,
	global_ndu_optimum_proved: bool,
	model_write_authority_granted: bool,
	production_adoption_eligible: bool,
}

/// Only the typed consumer below constructs this. It is not a Plan or grant.
pub struct InitialAttainmentEvidence {
	identity: InitialAttainmentIdentity,
	evidence_sha256: String,
}
impl InitialAttainmentEvidence {
	pub fn identity(&self) -> &InitialAttainmentIdentity {
		&self.identity
	}
	pub fn evidence_sha256(&self) -> &str {
		&self.evidence_sha256
	}
}

struct BoundedHash<'a> {
	digest: Sha256,
	bytes: usize,
	kind: &'static str,
	work: &'a mut Work,
}
impl Write for BoundedHash<'_> {
	fn write(&mut self, raw: &[u8]) -> std::io::Result<usize> {
		self.work
			.add("canonical_stream_bytes_attempted", raw.len() as u64)
			.map_err(Error::other)?;
		self.work
			.add(self.kind, raw.len() as u64)
			.map_err(Error::other)?;
		self.bytes = self
			.bytes
			.checked_add(raw.len())
			.context("stream length overflow")
			.map_err(Error::other)?;
		self.digest.update(raw);
		Ok(raw.len())
	}
	fn flush(&mut self) -> std::io::Result<()> {
		Ok(())
	}
}
fn bounded_sha<T: Serialize>(value: &T, kind: &'static str, work: &mut Work) -> Result<String> {
	let mut writer = BoundedHash {
		digest: Sha256::new(),
		bytes: 0,
		kind,
		work,
	};
	serde_json::to_writer(&mut writer, value)?;
	Ok(hex(&writer.digest.finalize()))
}

fn source_sha(work: &mut Work) -> Result<String> {
	let mut digest = Sha256::new();
	digest.update(b"hepta.initial-attainment.algorithm-not-executable.v1\0");
	for raw in [
		include_bytes!("attainment.rs").as_slice(),
		include_bytes!("stored.rs").as_slice(),
		include_bytes!("lib.rs").as_slice(),
		include_bytes!("../../../src/mcp/weight_semantic/complete_graph.rs").as_slice(),
		include_bytes!("../../../src/mcp/weight_semantic/exact_envelope.rs").as_slice(),
	] {
		work.add("attainment_algorithm_bytes_hashed", raw.len() as u64)?;
		digest.update((raw.len() as u64).to_le_bytes());
		digest.update(raw);
	}
	Ok(hex(&digest.finalize()))
}

fn canonical(mask: u8, action: u8) -> Result<()> {
	ensure!(
		mask != 0 && mask & !0x3f == 0 && action < 6,
		"finite fixed-six optimal action mask"
	);
	ensure!(
		action == mask.trailing_zeros() as u8,
		"canonical lowest-index optimal tie"
	);
	Ok(())
}

fn audit_support(
	graph: &CompleteGraph,
	exact: &ExactEnvelope,
	expected: &[usize],
	work: &mut Work,
) -> Result<(Vec<usize>, usize, usize)> {
	let n = graph.nodes().len();
	ensure!(
		n > 0 && n <= MAX_GRAPH_NODES && exact.nodes().len() == n,
		"single complete bound graph size"
	);
	let mut reached = vec![false; n];
	reached[0] = true;
	let (mut edges, mut support_edges) = (0_usize, 0_usize);
	for (index, node) in graph.nodes().iter().enumerate() {
		work.add("attainment_nodes_checked", 1)?;
		let value = &exact.nodes()[index];
		canonical(value.optimal_action_mask, value.canonical_optimal_action)?;
		ensure!(
			[0, 4, 5].contains(&node.fixed_terminal_action)
				&& node.legal[node.fixed_terminal_action as usize],
			"fixed-B terminal action"
		);
		let mut family_mask = 1_u8 << node.fixed_terminal_action;
		let mut seen = [false; 6];
		for continuation in &node.continuations {
			let action = continuation.action;
			ensure!(
				(1..=3).contains(&action)
					&& node.legal[action as usize]
					&& !seen[action as usize]
					&& !continuation.outcomes.is_empty(),
				"one nonempty continuation for each legal mutable action"
			);
			seen[action as usize] = true;
			family_mask |= 1 << action;
			for edge in &continuation.outcomes {
				work.add("attainment_positive_edges_checked", 1)?;
				edges = edges.checked_add(1).context("edge count overflow")?;
				ensure!(
					edges <= MAX_EDGES,
					"attainment edge cap; no incomplete certificate"
				);
				ensure!(
					edge.probability.is_finite()
						&& edge.probability > 0.
						&& edge.fee.is_finite()
						&& edge.fee >= 0. && edge.target > index
						&& edge.target < n,
					"complete positive topological source edge"
				);
				if reached[index] && action == value.canonical_optimal_action {
					work.add("attainment_canonical_support_edges_checked", 1)?;
					support_edges += 1;
					reached[edge.target] = true;
				}
			}
		}
		ensure!(
			(1..=3).all(|action| seen[action] == node.legal[action]),
			"no legal continuation omitted"
		);
		ensure!(
			value.optimal_action_mask & !family_mask == 0,
			"optimal mask stays inside fixed-B action family"
		);
	}
	ensure!(
		edges == graph.work().positive_edges,
		"complete source edge accounting"
	);
	ensure!(
		reached.as_slice() == exact.canonical_positive_support(),
		"complete envelope positive-support closure"
	);
	let support: Vec<_> = reached
		.iter()
		.enumerate()
		.filter_map(|(index, bit)| bit.then_some(index))
		.collect();
	ensure!(
		support == expected,
		"stored cell omits or adds a canonical positive successor"
	);
	Ok((support, edges, support_edges))
}

/// Read-only structural proof. No H, score, target, candidate words or caller proof is accepted.
pub fn certify_initial_attainment(
	cell: &FixedBCell<'_>,
	stored: &StoredFeasibleEvidence,
	work: &mut Work,
) -> Result<InitialAttainmentEvidence> {
	work.add("initial_attainment_attempted", 1)?;
	ensure!(
		cell.worlds.len() == 1 && cell.supports.len() == 1,
		"one explicitly bound world only"
	);
	let (graph, exact) = (cell.worlds[0].graph, cell.worlds[0].envelope);
	let (g, e, s) = (graph.identity(), exact.identity(), &stored.identity);
	ensure!(
		s.profile == STORED_PROFILE
			&& s.cell_program_sha256 == cell.identity.program_sha256
			&& s.checkpoint_json_sha256 == cell.identity.checkpoint_json_sha256
			&& s.parent_head196_f64_le_sha256 == cell.identity.head196_f64_le_sha256
			&& s.checker_source_sha256 == checker_sha(),
		"same cell, parent and stored checker binding"
	);
	ensure!(
		s.finite196_words_verified
			&& s.belief49_preserved_bitwise
			&& s.exact_represented_q147_radius_verified
			&& s.exact_inner_cell_verified
			&& s.observed_canonical_support_actions_verified
			&& s.inner_rows_verified == cell.rows.len()
			&& s.canonical_support_nodes_verified == cell.supports[0].len(),
		"complete stored feasibility evidence"
	);
	ensure!(
		bounded_sha(s, "attainment_stored_evidence_bytes_hashed", work)? == stored.evidence_sha256,
		"immutable stored evidence commitment"
	);
	NumericProfile::from_graph_profile(g.profile)?;
	ensure!(
		g.checkpoint_sha256 == s.checkpoint_json_sha256
			&& g.head_f64_le_sha256 == s.parent_head196_f64_le_sha256
			&& e.profile == EXACT_PROFILE
			&& e.graph_content_sha256 == g.content_sha256
			&& e.graph_source_sha256 == g.source_sha256
			&& e.checkpoint_sha256 == g.checkpoint_sha256
			&& e.public_sha256 == g.public_sha256
			&& e.exact_values_for_represented_graph,
		"complete graph and envelope source binding"
	);
	let graph_hash = bounded_sha(
		&(
			g.profile,
			&g.checkpoint_sha256,
			&g.public_sha256,
			g.score_arithmetic,
			g.encoder_arithmetic,
			graph.nodes(),
		),
		"attainment_graph_bytes_hashed",
		work,
	)?;
	ensure!(
		graph_hash == g.content_sha256,
		"complete graph content commitment"
	);
	let envelope_hash = bounded_sha(
		&(
			EXACT_PROFILE,
			&g.content_sha256,
			&g.source_sha256,
			exact.nodes(),
			exact.canonical_positive_support(),
			exact.all_optimal_positive_union(),
			exact.initial_upper_minus_current(),
		),
		"attainment_envelope_bytes_hashed",
		work,
	)?;
	ensure!(
		envelope_hash == e.exact_proof_content_sha256,
		"complete envelope content commitment"
	);
	let (support, edges, support_edges) = audit_support(graph, exact, &cell.supports[0], work)?;
	let support_hash = bounded_sha(
		&(&g.content_sha256, &e.exact_proof_content_sha256, &support),
		"attainment_support_bytes_hashed",
		work,
	)?;
	let initial = exact.nodes().first().context("initial exact value")?;
	let identity = InitialAttainmentIdentity {
		profile: PROFILE,
		cell_program_sha256: cell.identity.program_sha256.clone(),
		checkpoint_json_sha256: g.checkpoint_sha256.clone(),
		parent_head196_f64_le_sha256: g.head_f64_le_sha256.clone(),
		candidate_head196_f64_le_sha256: s.candidate_head196_f64_le_sha256.clone(),
		stored_feasible_evidence_sha256: stored.evidence_sha256.clone(),
		graph_content_sha256: g.content_sha256.clone(),
		graph_source_sha256: g.source_sha256.clone(),
		public_law_sha256: g.public_sha256.clone(),
		exact_envelope_content_sha256: e.exact_proof_content_sha256.clone(),
		support_transcript_sha256: support_hash,
		algorithm_source_sha256: source_sha(work)?,
		complete_graph_nodes: graph.nodes().len(),
		complete_positive_edges_checked: edges,
		canonical_support_nodes: support.len(),
		canonical_support_edges_checked: support_edges,
		initial_node: 0,
		attained_initial_value: initial.upper_value.clone(),
		parent_initial_value: initial.current_policy_value.clone(),
		initial_upper_minus_parent: exact.initial_upper_minus_current().clone(),
		attains_bound_fixed_b_initial_upper: true,
		all_states_optimality_proved: false,
		exact_values_for_represented_native_graph: true,
		original_numpy_parity_authenticated: false,
		floating_environment_reattested: false,
		external_source_owner_authenticated: false,
		complete_executable_closure_authenticated: false,
		actual_quality_or_fresh_data_measured: false,
		global_q147_minimum_edit_proved: false,
		global_ndu_optimum_proved: false,
		model_write_authority_granted: false,
		production_adoption_eligible: false,
	};
	let encoded = serde_json::to_vec(&identity)?;
	ensure!(encoded.len() <= MAX_RECEIPT_BYTES, "attainment receipt cap");
	work.add("canonical_stream_bytes_attempted", encoded.len() as u64)?;
	work.add("attainment_receipt_bytes", encoded.len() as u64)?;
	work.add("initial_attainment_completed", 1)?;
	Ok(InitialAttainmentEvidence {
		identity,
		evidence_sha256: hex(&Sha256::digest(encoded)),
	})
}

#[cfg(test)]
#[path = "attainment_tests.rs"]
mod attainment_tests;
