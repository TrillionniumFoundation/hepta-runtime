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

//! One deterministic sufficient strict-improvement family on a stored-weight DAG.
//! Terminal winners must come from the native fixed-B readout at the call site;
//! this graph kernel does not claim to authenticate a neural score or its source.
use super::{decode_word, scale, ExactValue, Graph, TERMINAL_ACTIONS};
use crate::{Error, Result};
use std::collections::VecDeque;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafePathStep {
	pub state: usize,
	pub action: u8,
	pub edge_index: usize,
	pub successor: usize,
	pub probability_word: u64,
}

#[derive(Clone, Debug)]
pub struct SafeTarget {
	pub state: usize,
	pub action: u8,
	pub advantage: ExactValue,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SafeImprovementWork {
	pub policy_evaluations: usize,
	pub policy_selected_action_rows: usize,
	pub policy_selected_edge_terms: usize,
	pub cover_action_rows: usize,
	pub cover_edge_terms: usize,
	pub bfs_visited_states: usize,
	pub bfs_examined_edge_terms: usize,
	pub strict_bound_edge_products: usize,
}

#[derive(Clone, Debug)]
pub struct SafeImprovement {
	pub baseline_values: Vec<ExactValue>,
	pub action_advantages: Vec<[Option<ExactValue>; 6]>,
	pub cover_masks: Vec<u8>,
	pub safe_masks: Vec<u8>,
	/// Only the selected positive-weight path and target are fixed. None means
	/// that any safe covered action may win, not that KEEP must remain the winner.
	pub required_actions: Vec<Option<u8>>,
	pub ordinary_witnesses: Vec<u8>,
	pub path: Vec<SafePathStep>,
	pub target: Option<SafeTarget>,
	pub strict_root_gain_lower_bound: Option<ExactValue>,
	pub work: SafeImprovementWork,
}

impl Graph {
	/// Compute V_KEEP once, every covered action advantage, then the first
	/// positive-advantage target in FIFO order. Expand only safe continuing
	/// actions with positive stored edge mass, action index then original edge
	/// order. A state keeps its first predecessor. There is no fallback search.
	///
	/// Every resulting policy stays in the safe sets, so reverse DAG induction
	/// gives V_policy >= V_KEEP at every state. Fixing the path and target gives
	/// the exact strictly positive root lower bound product(p_path)*A_target.
	/// Missing a target makes this sufficient family unavailable, not all weights.
	pub fn compile_safe_improvement(
		&self,
		baseline_policy: &[u8],
		terminal_winners: &[u8],
	) -> Result<SafeImprovement> {
		self.validate_actions(baseline_policy)?;
		let n = self.nodes.len();
		if terminal_winners.len() != n {
			return Err(Error::Invalid("complete native terminal winners required"));
		}
		let mut cover_masks = Vec::with_capacity(n);
		for (index, &terminal) in terminal_winners.iter().enumerate() {
			if !TERMINAL_ACTIONS.contains(&usize::from(terminal)) {
				return Err(Error::Invalid("fixed-B winner must be terminal"));
			}
			let mask = (self.nodes[index].mask & 0b001110) | (1 << terminal);
			if mask & !self.nodes[index].mask != 0 || mask & (1 << baseline_policy[index]) == 0 {
				return Err(Error::Invalid("baseline outside fixed-B legal cover"));
			}
			cover_masks.push(mask);
		}
		let baseline_values = self.evaluate(baseline_policy)?;
		let mut work = SafeImprovementWork {
			policy_evaluations: 1,
			policy_selected_action_rows: n,
			..SafeImprovementWork::default()
		};
		for (index, &action) in baseline_policy.iter().enumerate() {
			if !TERMINAL_ACTIONS.contains(&usize::from(action)) {
				work.policy_selected_edge_terms +=
					self.nodes[index].edges[usize::from(action) - 1].len();
			}
		}
		let mut action_advantages = Vec::with_capacity(n);
		let mut safe_masks = Vec::with_capacity(n);
		for index in 0..n {
			let mut row = std::array::from_fn(|_| None);
			let mut safe = 0u8;
			for (action, slot) in row.iter_mut().enumerate() {
				if cover_masks[index] & (1 << action) == 0 {
					continue;
				}
				let value = self.action_integer(index, action, &baseline_values)?;
				let integer = value.checked_sub(&baseline_values[index].integer)?;
				work.cover_action_rows += 1;
				if !TERMINAL_ACTIONS.contains(&action) {
					work.cover_edge_terms += self.nodes[index].edges[action - 1].len();
				}
				if integer >= crate::integer::Integer::zero() {
					safe |= 1 << action;
				}
				if action == usize::from(baseline_policy[index]) && !integer.is_zero() {
					return Err(Error::Invalid("baseline Bellman identity differs"));
				}
				*slot = Some(ExactValue {
					integer,
					scale: baseline_values[index].scale,
				});
			}
			if safe & (1 << baseline_policy[index]) == 0 {
				return Err(Error::Invalid("KEEP must be a safe witness"));
			}
			action_advantages.push(row);
			safe_masks.push(safe);
		}
		let mut queue = VecDeque::from([self.initial]);
		let mut seen = vec![false; n];
		seen[self.initial] = true;
		let mut predecessors: Vec<Option<SafePathStep>> = vec![None; n];
		let mut target = None;
		while let Some(state) = queue.pop_front() {
			work.bfs_visited_states += 1;
			for (action, advantage) in action_advantages[state].iter().enumerate() {
				if let Some(advantage) = advantage {
					if advantage.integer > crate::integer::Integer::zero() {
						target = Some(SafeTarget {
							state,
							action: action as u8,
							advantage: advantage.clone(),
						});
						break;
					}
				}
			}
			if target.is_some() {
				break;
			}
			for action in 1..=3 {
				if safe_masks[state] & (1 << action) == 0 {
					continue;
				}
				for (edge_index, edge) in self.nodes[state].edges[action - 1].iter().enumerate() {
					work.bfs_examined_edge_terms += 1;
					if decode_word(edge.probability_word)?.mantissa == 0 || seen[edge.after] {
						continue;
					}
					seen[edge.after] = true;
					predecessors[edge.after] = Some(SafePathStep {
						state,
						action: action as u8,
						edge_index,
						successor: edge.after,
						probability_word: edge.probability_word,
					});
					queue.push_back(edge.after);
				}
			}
		}
		let mut path = Vec::new();
		let mut required_actions = vec![None; n];
		let mut strict_root_gain_lower_bound = None;
		if let Some(target) = &target {
			required_actions[target.state] = Some(target.action);
			let mut current = target.state;
			while current != self.initial {
				let step = predecessors[current]
					.clone()
					.ok_or(Error::Invalid("positive target lacks its safe predecessor"))?;
				if path.len() >= 6 || required_actions[step.state].is_some() {
					return Err(Error::Invalid(
						"safe path must follow six-tick acyclic order",
					));
				}
				required_actions[step.state] = Some(step.action);
				current = step.state;
				path.push(step);
			}
			path.reverse();
			let mut bound = target.advantage.clone();
			for step in path.iter().rev() {
				let probability = decode_word(step.probability_word)?;
				let shift = usize::try_from(probability.exponent + 1074)
					.map_err(|_| Error::Invalid("strict path probability shift"))?;
				bound.integer = bound
					.integer
					.checked_mul_u64(probability.mantissa)?
					.checked_shl(shift)?;
				bound.scale = scale(self.nodes[step.state].tick);
				work.strict_bound_edge_products += 1;
			}
			if bound.scale != scale(0) || bound.integer <= crate::integer::Integer::zero() {
				return Err(Error::Invalid("strict root lower bound must be positive"));
			}
			strict_root_gain_lower_bound = Some(bound);
		}
		Ok(SafeImprovement {
			baseline_values,
			action_advantages,
			cover_masks,
			safe_masks,
			required_actions,
			ordinary_witnesses: baseline_policy.to_vec(),
			path,
			target,
			strict_root_gain_lower_bound,
			work,
		})
	}
}

#[cfg(test)]
#[path = "graph_safe_improvement_tests.rs"]
mod tests;
