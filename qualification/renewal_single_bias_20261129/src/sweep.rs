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
//! Enumerate all source-derived bias cells and replay exact safe policy values.
use crate::arithmetic::{displacement, first_winner, from_key, key};
use crate::{method_sha, sha, Dyadic, Plan, Program, VerifiedPlan, Work, World, PROFILE};
use anyhow::{ensure, Context, Result};
use num_bigint::BigInt;
use std::cmp::Ordering;
use std::collections::BTreeMap;

fn imported(
	value: &hepta_renewal_exact_envelope_research::exact_envelope::Dyadic,
	work: &mut Work,
) -> Result<Dyadic> {
	work.operation("envelope_imports")?;
	let coefficient = BigInt::parse_bytes(value.coefficient_hex().as_bytes(), 16)
		.context("typed envelope coefficient")?;
	Dyadic::normalized(coefficient, value.exponent2(), work)
}

fn evaluate(world: &World<'_>, actions: &[u8], work: &mut Work) -> Result<Dyadic> {
	work.add("policy_dps_attempted", 1)?;
	let nodes = world.graph.nodes();
	ensure!(actions.len() == nodes.len(), "complete action vector");
	let mut values = vec![Dyadic::zero(); nodes.len()];
	for index in (0..nodes.len()).rev() {
		work.add("dp_nodes", 1)?;
		let node = &nodes[index];
		let action = actions[index];
		ensure!(
			action < 6 && node.legal[action as usize],
			"legal derived policy action"
		);
		values[index] = if matches!(action, 0 | 4 | 5) {
			ensure!(
				action == node.fixed_terminal_action,
				"protected B terminal choice"
			);
			let column = match action {
				0 => 0,
				4 => 1,
				_ => 2,
			};
			Dyadic::from_f64(node.terminal_payoffs[column], work)?
		} else {
			let continuation = node
				.continuations
				.iter()
				.find(|a| a.action == action)
				.context("complete source continuation")?;
			let mut value = Dyadic::zero();
			for edge in &continuation.outcomes {
				ensure!(
					edge.target > index && edge.target < nodes.len() && edge.probability > 0.,
					"source positive topological edge"
				);
				let p = Dyadic::from_f64(edge.probability, work)?;
				let fee = Dyadic::from_f64(edge.fee, work)?;
				let term = values[edge.target].sub(&fee, work)?.mul(&p, work)?;
				value = value.add(&term, work)?;
				work.add("policy_edges", 1)?;
			}
			value
		};
		work.add("dp_nodes_completed", 1)?;
	}
	work.add("policy_dps_completed", 1)?;
	values.first().cloned().context("source initial node")
}

fn objective(program: &Program<'_>, values: &[Dyadic], work: &mut Work) -> Result<Dyadic> {
	let mut result = Dyadic::zero();
	for (world, value) in program.worlds.iter().zip(values) {
		result = result.add(&world.weight.mul(value, work)?, work)?;
	}
	Ok(result)
}

fn preferred(candidate: u64, best: u64, center: u64, work: &mut Work) -> Result<bool> {
	let left = displacement(candidate, center, work)?;
	let right = displacement(best, center, work)?;
	Ok(match left.cmp(&right, work)? {
		Ordering::Less => true,
		Ordering::Greater => false,
		Ordering::Equal => (candidate != center, candidate) <= (best != center, best),
	})
}

pub fn sweep(program: &Program<'_>, work: &mut Work) -> Result<Plan> {
	work.add("sweeps_attempted", 1)?;
	let mut events: BTreeMap<u64, Vec<(usize, usize)>> = BTreeMap::new();
	let mut policies = Vec::with_capacity(program.worlds.len());
	let mut original = Vec::with_capacity(program.worlds.len());
	for (world_index, world) in program.worlds.iter().enumerate() {
		let mut policy = Vec::with_capacity(world.graph.nodes().len());
		for (node_index, node) in world.graph.nodes().iter().enumerate() {
			work.add("threshold_rows_attempted", 1)?;
			let rival = world.rivals[node_index];
			let threshold = first_winner(
				world.carries[node_index],
				node.network_scores[rival as usize],
				program.action,
				rival,
				&program.span,
				work,
			)?;
			let threshold = if node.legal[program.action as usize] {
				threshold
			} else {
				None
			};
			policy.push(if threshold == Some(program.span.low) {
				program.action
			} else {
				rival
			});
			if let Some(event) = threshold.filter(|x| *x > program.span.low) {
				events
					.entry(event)
					.or_default()
					.push((world_index, node_index));
			}
			work.add("threshold_rows_completed", 1)?;
		}
		policies.push(policy);
		original.push(imported(
			&world.envelope.nodes()[0].current_policy_value,
			work,
		)?);
	}
	let mut values = program
		.worlds
		.iter()
		.zip(&policies)
		.map(|(world, policy)| evaluate(world, policy, work))
		.collect::<Result<Vec<_>>>()?;
	let original_objective = objective(program, &original, work)?;
	let mut best_value = original_objective.clone();
	let mut best_key = program.span.center;
	let mut best_values = original.clone();
	let mut best_region = None;
	let schedule: Vec<_> = events
		.iter()
		.map(|(k, rows)| Ok((from_key(*k)?.to_bits(), rows)))
		.collect::<Result<_>>()?;
	let event_schedule_sha256 = sha(&serde_json::to_vec(&schedule)?);
	let keys: Vec<u64> = events
		.keys()
		.copied()
		.chain(std::iter::once(program.span.high + 1))
		.collect();
	let mut cell_left = program.span.low;
	let mut original_cell_replayed = false;
	for event in keys {
		work.check()?;
		let cell_right = event - 1;
		ensure!(
			cell_left <= cell_right,
			"complete nonempty represented cell"
		);
		if cell_left <= program.span.center && program.span.center <= cell_right {
			for (value, old) in values.iter().zip(&original) {
				ensure!(
					value.cmp(old, work)? == Ordering::Equal,
					"original policy cell replay differs"
				);
			}
			original_cell_replayed = true;
		}
		let mut safe = true;
		for (value, old) in values.iter().zip(&original) {
			if value.cmp(old, work)? == Ordering::Less {
				safe = false;
			}
		}
		let value = objective(program, &values, work)?;
		let mut candidate = program.span.center.clamp(cell_left, cell_right);
		let negative_zero = key(-0.)?;
		if candidate != program.span.center
			&& from_key(candidate)?.to_bits() == 0
			&& cell_left <= negative_zero
			&& negative_zero <= cell_right
		{
			candidate = negative_zero;
		}
		let order = value.cmp(&best_value, work)?;
		if safe
			&& (order == Ordering::Greater
				|| order == Ordering::Equal
					&& preferred(candidate, best_key, program.span.center, work)?)
		{
			best_value = value;
			best_key = candidate;
			best_values = values.clone();
			best_region = Some([cell_left, cell_right]);
		}
		work.add("policy_cells_completed", 1)?;
		if let Some(rows) = events.get(&event) {
			let mut affected = vec![false; program.worlds.len()];
			for (world, node) in rows {
				policies[*world][*node] = program.action;
				affected[*world] = true;
				work.add("state_switches", 1)?;
			}
			// No objective is observed between individual simultaneous switches.
			for (index, changed) in affected.into_iter().enumerate() {
				if changed {
					values[index] = evaluate(&program.worlds[index], &policies[index], work)?;
				}
			}
			work.add("event_groups_completed", 1)?;
			cell_left = event;
		}
	}
	ensure!(
		original_cell_replayed,
		"original policy cell was not replayed"
	);
	let region = best_region.context("original feasible cell was not visited")?;
	let four = Dyadic::from_f64(4., work)?;
	let distance = displacement(best_key, program.span.center, work)?.mul(&four, work)?;
	ensure!(
		distance.cmp(&program.span.norm2, work)? != Ordering::Greater
			&& best_value.cmp(&original_objective, work)? != Ordering::Less,
		"final represented radius and objective"
	);
	for ((world, value), old) in program.worlds.iter().zip(&best_values).zip(&original) {
		let upper = imported(&world.envelope.nodes()[0].upper_value, work)?;
		ensure!(
			value.cmp(old, work)? != Ordering::Less
				&& value.cmp(&upper, work)? != Ordering::Greater,
			"final per-world incumbent/envelope bracket"
		);
	}
	let selected_word = from_key(best_key)?.to_bits();
	let changed_index = (program.action as usize - 1) * 49 + 48;
	let mut candidate_head = program.original_head_words.clone();
	candidate_head[changed_index] = selected_word;
	let changed_words = candidate_head
		.iter()
		.zip(&program.original_head_words)
		.filter(|(a, b)| a != b)
		.count();
	ensure!(
		changed_words <= 1
			&& candidate_head
				.iter()
				.zip(&program.original_head_words)
				.enumerate()
				.all(|(i, (a, b))| i == changed_index || a == b),
		"protected Q146/B49 bytes"
	);
	let candidate_bytes: Vec<u8> = candidate_head
		.iter()
		.flat_map(|w| w.to_le_bytes())
		.collect();
	let mut finished = work.clone();
	finished.add("sweeps_completed", 1)?;
	let answer = Plan {
		profile: PROFILE,
		status: "COMPLETE_CONDITIONAL_ORIGINAL_BIAS_OPTIMUM",
		program_sha256: program.program_sha256.clone(),
		method_sha256: method_sha(),
		source_hash_scope: [
			"lib.rs",
			"arithmetic.rs",
			"source.rs",
			"sweep.rs",
			"unchanged_runtime_fixed_dyadic.rs",
		],
		checkpoint_sha256: program.checkpoint_sha256.clone(),
		original_head_sha256: program.head_sha256.clone(),
		candidate_head_sha256: sha(&candidate_bytes),
		coordinate: format!("network.b2[{}]", program.action - 1),
		selected_bias_word: selected_word,
		original_bias_word: from_key(program.span.center)?.to_bits(),
		low_bias_word: from_key(program.span.low)?.to_bits(),
		high_bias_word: from_key(program.span.high)?.to_bits(),
		selected_cell_words: [
			from_key(region[0])?.to_bits(),
			from_key(region[1])?.to_bits(),
		],
		event_schedule_sha256,
		event_groups: events.len(),
		state_events: events.values().map(Vec::len).sum(),
		policy_cells: events.len() + 1,
		original_values: original,
		selected_values: best_values,
		original_objective,
		optimal_objective: best_value,
		original_q_norm2: program.span.norm2.clone(),
		four_displacement2: distance,
		protected_head_words_identical: true,
		candidate_head_words_changed: changed_words,
		external_parameter_writes: 0,
		all_world_non_degradation: true,
		complete_coordinate_domain_covered: true,
		external_source_authenticated: false,
		original_numpy_parity_authenticated: false,
		floating_environment_authenticated: false,
		stored_full_checkpoint_verified: false,
		global_q147_optimum_claimed: false,
		model_write_authority_granted: false,
		production_adoption_eligible: false,
		work: finished,
	};
	ensure!(
		serde_json::to_vec(&answer)?.len() <= work.caps.certificate_bytes,
		"final certificate byte cap including completed ledger"
	);
	work.add("sweeps_completed", 1)?;
	Ok(answer)
}

pub fn verify(program: &Program<'_>, claimed: &Plan, work: &mut Work) -> Result<VerifiedPlan> {
	work.add("verifications_attempted", 1)?;
	let mut rebuilt = sweep(program, work)?;
	let mut expected = serde_json::to_value(claimed)?;
	let mut actual = serde_json::to_value(&rebuilt)?;
	expected
		.as_object_mut()
		.context("plan object")?
		.remove("work");
	actual
		.as_object_mut()
		.context("plan object")?
		.remove("work");
	ensure!(
		actual == expected,
		"complete source-derived optimum replay differs"
	);
	let mut finished = work.clone();
	finished.add("verifications_completed", 1)?;
	rebuilt.work = finished;
	ensure!(
		serde_json::to_vec(&rebuilt)?.len() <= work.caps.certificate_bytes,
		"verified certificate final byte cap"
	);
	work.add("verifications_completed", 1)?;
	Ok(VerifiedPlan(rebuilt))
}
