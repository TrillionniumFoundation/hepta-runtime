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
//! Exact fixed-B policy-space envelope for a source-generated complete graph.
//!
//! All arithmetic below treats the already represented finite edge weights,
//! fees and terminal payoffs as exact dyadic numbers. No graph, score, action,
//! occupancy or halfspace supplied by a caller can construct this input type.
//! This is an upper bound over arbitrary deterministic continuation policies;
//! it does not prove that bounded Q147 weights can realize its actions.

use super::complete_graph::{CompleteGraph, MAX_GRAPH_NODES};
use anyhow::{ensure, Context, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::io::{Error, Write};
use std::time::{Duration, Instant};

#[path = "fixed_dyadic.rs"]
mod dyadic;
pub use dyadic::Dyadic;

fn hex(bytes: &[u8]) -> String {
	bytes.iter().map(|value| format!("{value:02x}")).collect()
}

pub const EXACT_PROFILE: &str = "hepta.renewal.complete-fixed-b-exact-envelope.v1";
const MAX_BITS: u64 = 8192;
const MAX_OPERATIONS: usize = 1_000_000;
const MAX_PROOF_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Serialize)]
pub struct Work {
	pub arithmetic_operations_attempted: usize,
	pub operations_by_kind: BTreeMap<&'static str, usize>,
	pub maximum_integer_bits: u64,
	pub decision_nodes_completed: usize,
	pub positive_outcomes_evaluated: usize,
	pub support_edges_visited: usize,
	pub hidden_forwards: usize,
	pub head_forwards: usize,
	pub neural_gradients: usize,
	pub numerical_optimizer_calls: usize,
	#[serde(skip)]
	deadline: Instant,
}

impl Work {
	fn new(deadline: Instant) -> Self {
		Self {
			arithmetic_operations_attempted: 0,
			operations_by_kind: BTreeMap::new(),
			maximum_integer_bits: 0,
			decision_nodes_completed: 0,
			positive_outcomes_evaluated: 0,
			support_edges_visited: 0,
			hidden_forwards: 0,
			head_forwards: 0,
			neural_gradients: 0,
			numerical_optimizer_calls: 0,
			deadline,
		}
	}
	fn check(&self) -> Result<()> {
		ensure!(
			Instant::now() < self.deadline,
			"exact envelope deadline exceeded"
		);
		Ok(())
	}
	fn operation(&mut self, kind: &'static str) -> Result<()> {
		self.check()?;
		ensure!(
			self.arithmetic_operations_attempted < MAX_OPERATIONS,
			"exact envelope operation cap"
		);
		self.arithmetic_operations_attempted += 1;
		*self.operations_by_kind.entry(kind).or_default() += 1;
		Ok(())
	}
}

#[derive(Debug, Serialize)]
pub struct ExactNode {
	pub upper_value: Dyadic,
	pub current_policy_value: Dyadic,
	pub optimal_action_mask: u8,
	pub canonical_optimal_action: u8,
	pub current_policy_action: u8,
}

#[derive(Debug, Serialize)]
pub struct Identity {
	pub profile: &'static str,
	pub graph_content_sha256: String,
	pub graph_source_sha256: String,
	pub checkpoint_sha256: String,
	pub public_sha256: String,
	pub source_sha256: String,
	pub source_hash_scope: [&'static str; 2],
	pub exact_proof_content_sha256: String,
	pub exact_proof_bytes: usize,
	pub external_source_authenticated: bool,
	pub original_host_numeric_parity_verified: bool,
	pub exact_values_for_represented_graph: bool,
	pub optimum_over_bounded_neural_parameters_proved: bool,
	pub actual_quality_or_fresh_data_measured: bool,
	pub weight_edit_authority_granted: bool,
	pub production_adoption_eligible: bool,
}

/// Source-bound values and support. No Deserialize or mutable accessor exists.
#[derive(Debug, Serialize)]
pub struct ExactEnvelope {
	identity: Identity,
	nodes: Vec<ExactNode>,
	canonical_positive_support: Vec<bool>,
	all_optimal_positive_union: Vec<bool>,
	unique_optimum_on_canonical_support: bool,
	initial_upper_minus_current: Dyadic,
	work: Work,
	wall_seconds_before_external_encoding: f64,
}

impl ExactEnvelope {
	pub fn identity(&self) -> &Identity {
		&self.identity
	}
	pub fn nodes(&self) -> &[ExactNode] {
		&self.nodes
	}
	pub fn canonical_positive_support(&self) -> &[bool] {
		&self.canonical_positive_support
	}
	pub fn all_optimal_positive_union(&self) -> &[bool] {
		&self.all_optimal_positive_union
	}
	pub fn unique_optimum_on_canonical_support(&self) -> bool {
		self.unique_optimum_on_canonical_support
	}
	pub fn initial_upper_minus_current(&self) -> &Dyadic {
		&self.initial_upper_minus_current
	}
	pub fn work(&self) -> &Work {
		&self.work
	}
}

struct BoundedDigest {
	digest: Sha256,
	bytes: usize,
}

impl Write for BoundedDigest {
	fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
		if bytes.len() > MAX_PROOF_BYTES.saturating_sub(self.bytes) {
			return Err(Error::other("exact envelope proof byte cap"));
		}
		self.digest.update(bytes);
		self.bytes += bytes.len();
		Ok(bytes.len())
	}
	fn flush(&mut self) -> std::io::Result<()> {
		Ok(())
	}
}

fn support(
	graph: &CompleteGraph,
	values: &[ExactNode],
	union: bool,
	work: &mut Work,
) -> Result<Vec<bool>> {
	let mut reached = vec![false; values.len()];
	reached[0] = true;
	for (index, node) in graph.nodes().iter().enumerate() {
		work.check()?;
		if !reached[index] {
			continue;
		}
		for action in &node.continuations {
			let selected = if union {
				values[index].optimal_action_mask & (1 << action.action) != 0
			} else {
				values[index].canonical_optimal_action == action.action
			};
			if selected {
				for edge in &action.outcomes {
					work.support_edges_visited += 1;
					// The typed constructor already ensures every stored p is >0.
					// Boolean closure avoids underflowing products along a path.
					reached[edge.target] = true;
				}
			}
		}
	}
	Ok(reached)
}

pub fn evaluate(graph: &CompleteGraph) -> Result<ExactEnvelope> {
	evaluate_until(graph, Instant::now() + Duration::from_secs(30))
}

/// The source constructor and exact consumer can share one admitted deadline.
pub fn evaluate_until(graph: &CompleteGraph, outer_end: Instant) -> Result<ExactEnvelope> {
	let started = Instant::now();
	let deadline = outer_end.min(started + Duration::from_secs(30));
	let mut work = Work::new(deadline);
	work.check()?;
	ensure!(
		!graph.nodes().is_empty() && graph.nodes().len() <= MAX_GRAPH_NODES,
		"exact envelope source graph size"
	);
	let mut values: Vec<Option<ExactNode>> = std::iter::repeat_with(|| None)
		.take(graph.nodes().len())
		.collect();
	for index in (0..graph.nodes().len()).rev() {
		work.check()?;
		let node = &graph.nodes()[index];
		ensure!(
			node.legal[0] && node.legal[4] && node.legal[5],
			"exact envelope terminal legality contract"
		);
		let terminal_index = match node.fixed_terminal_action {
			0 => 0,
			4 => 1,
			5 => 2,
			_ => anyhow::bail!("invalid fixed terminal action"),
		};
		let reward = Dyadic::from_f64(node.terminal_payoffs[terminal_index], &mut work)?;
		let mut upper = reward.clone();
		let mut optimal_mask = 1_u8 << node.fixed_terminal_action;
		let mut canonical = node.fixed_terminal_action;
		let mut current = if node.policy_action == node.fixed_terminal_action {
			Some(reward)
		} else {
			ensure!(
				(1..=3).contains(&node.policy_action) && node.legal[node.policy_action as usize],
				"source policy is outside fixed-B action family"
			);
			None
		};
		for continuation in &node.continuations {
			let mut option = Dyadic::zero();
			let selected = continuation.action == node.policy_action;
			let mut selected_value = Dyadic::zero();
			for edge in &continuation.outcomes {
				ensure!(
					edge.target > index
						&& edge.target < values.len()
						&& edge.probability.is_finite()
						&& edge.probability > 0.,
					"source graph edge contract"
				);
				let child = values[edge.target]
					.as_ref()
					.context("source graph is not topological")?;
				let probability = Dyadic::from_f64(edge.probability, &mut work)?;
				let fee = Dyadic::from_f64(edge.fee, &mut work)?;
				let net = child.upper_value.sub(&fee, &mut work)?;
				let contribution = probability.mul(&net, &mut work)?;
				option = option.add(&contribution, &mut work)?;
				if selected {
					let net = child.current_policy_value.sub(&fee, &mut work)?;
					let contribution = probability.mul(&net, &mut work)?;
					selected_value = selected_value.add(&contribution, &mut work)?;
				}
				work.positive_outcomes_evaluated += 1;
			}
			match option.cmp(&upper, &mut work)? {
				Ordering::Greater => {
					upper = option;
					optimal_mask = 1 << continuation.action;
					canonical = continuation.action;
				}
				Ordering::Equal => {
					optimal_mask |= 1 << continuation.action;
					canonical = canonical.min(continuation.action);
				}
				Ordering::Less => {}
			}
			if selected {
				current = Some(selected_value);
			}
		}
		let current = current.context("current policy continuation is missing")?;
		ensure!(
			upper.cmp(&current, &mut work)? != Ordering::Less,
			"exact policy envelope invariant failed"
		);
		values[index] = Some(ExactNode {
			upper_value: upper,
			current_policy_value: current,
			optimal_action_mask: optimal_mask,
			canonical_optimal_action: canonical,
			current_policy_action: node.policy_action,
		});
		work.decision_nodes_completed += 1;
	}
	let nodes: Vec<ExactNode> = values
		.into_iter()
		.map(|value| value.context("incomplete exact envelope"))
		.collect::<Result<_>>()?;
	let canonical_positive_support = support(graph, &nodes, false, &mut work)?;
	let all_optimal_positive_union = support(graph, &nodes, true, &mut work)?;
	let unique_optimum_on_canonical_support = canonical_positive_support
		.iter()
		.zip(&nodes)
		.all(|(reached, node)| !reached || node.optimal_action_mask.count_ones() == 1);
	let initial_upper_minus_current = nodes[0]
		.upper_value
		.sub(&nodes[0].current_policy_value, &mut work)?;
	let mut digest = BoundedDigest {
		digest: Sha256::new(),
		bytes: 0,
	};
	serde_json::to_writer(
		&mut digest,
		&(
			EXACT_PROFILE,
			&graph.identity().content_sha256,
			&graph.identity().source_sha256,
			&nodes,
			&canonical_positive_support,
			&all_optimal_positive_union,
			&initial_upper_minus_current,
		),
	)?;
	work.check()?;
	let mut source = Sha256::new();
	for bytes in [
		include_bytes!("exact_envelope.rs").as_slice(),
		include_bytes!("fixed_dyadic.rs").as_slice(),
	] {
		source.update((bytes.len() as u64).to_le_bytes());
		source.update(bytes);
	}
	Ok(ExactEnvelope {
		identity: Identity {
			profile: EXACT_PROFILE,
			graph_content_sha256: graph.identity().content_sha256.clone(),
			graph_source_sha256: graph.identity().source_sha256.clone(),
			checkpoint_sha256: graph.identity().checkpoint_sha256.clone(),
			public_sha256: graph.identity().public_sha256.clone(),
			source_sha256: hex(&source.finalize()),
			source_hash_scope: [
				"weight_semantic/exact_envelope.rs",
				"weight_semantic/fixed_dyadic.rs",
			],
			exact_proof_content_sha256: hex(&digest.digest.finalize()),
			exact_proof_bytes: digest.bytes,
			external_source_authenticated: false,
			original_host_numeric_parity_verified: false,
			exact_values_for_represented_graph: true,
			optimum_over_bounded_neural_parameters_proved: false,
			actual_quality_or_fresh_data_measured: false,
			weight_edit_authority_granted: false,
			production_adoption_eligible: false,
		},
		nodes,
		canonical_positive_support,
		all_optimal_positive_union,
		unique_optimum_on_canonical_support,
		initial_upper_minus_current,
		work,
		wall_seconds_before_external_encoding: started.elapsed().as_secs_f64(),
	})
}

#[cfg(test)]
#[path = "exact_envelope_tests.rs"]
mod exact_envelope_tests;
