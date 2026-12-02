// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Exact policy-improvement guard for a finite nonnegative weighted DAG.
//! Model-law guarantees only. No checkpoint mutation or live-action authority.
use super::selector_exact::{Dyadic, Work};
use std::cmp::Ordering;

pub type Result<T> = std::result::Result<T, String>;
#[derive(Clone, Debug)]
pub struct Edge {
	pub child: usize,
	pub weight: Dyadic,
	pub fee: Dyadic,
}
#[derive(Clone, Debug)]
pub struct Action {
	pub id: u8,
	pub terminal: Dyadic,
	pub edges: Vec<Edge>,
}
#[derive(Clone, Debug)]
pub struct Node {
	pub actions: Vec<Action>,
	pub baseline: u8,
	pub proposal: u8,
}
#[cfg(test)]
pub struct Report {
	pub proposal: Vec<Dyadic>,
	pub guarded: Vec<Dyadic>,
	pub optimal: Vec<Dyadic>,
	pub guarded_actions: Vec<u8>,
	pub weighted_advantage_sum: Dyadic,
}
fn zero(work: &mut Work) -> Result<Dyadic> {
	Dyadic::from_scaled_i64(0, 0, work).map_err(|e| format!("{e:?}"))
}
fn compare(a: &Dyadic, b: &Dyadic, work: &mut Work) -> Result<Ordering> {
	a.compare(b, work).map_err(|e| format!("{e:?}"))
}
fn action(node: &Node, id: u8) -> Result<&Action> {
	node.actions
		.iter()
		.find(|a| a.id == id)
		.ok_or("ILLEGAL_POLICY_ACTION".into())
}
pub(super) fn value(a: &Action, continuation: &[Dyadic], work: &mut Work) -> Result<Dyadic> {
	let mut out = a.terminal.clone();
	for edge in &a.edges {
		let continuation = continuation[edge.child]
			.subtract(&edge.fee, work)
			.map_err(|e| format!("{e:?}"))?;
		let term = edge
			.weight
			.multiply(&continuation, work)
			.map_err(|e| format!("{e:?}"))?;
		out = out.add(&term, work).map_err(|e| format!("{e:?}"))?;
	}
	Ok(out)
}
pub(super) fn evaluate(nodes: &[Node], choices: &[u8], work: &mut Work) -> Result<Vec<Dyadic>> {
	let mut values = vec![zero(work)?; nodes.len()];
	for i in (0..nodes.len()).rev() {
		values[i] = value(action(&nodes[i], choices[i])?, &values, work)?;
	}
	Ok(values)
}
pub fn validate(nodes: &[Node], root: usize, work: &mut Work) -> Result<()> {
	if nodes.is_empty() || nodes.len() > 4096 || root >= nodes.len() {
		return Err("NODE_OR_ROOT_BOUND".into());
	}
	let z = zero(work)?;
	for (i, node) in nodes.iter().enumerate() {
		if node.actions.is_empty() || node.actions.len() > 6 {
			return Err("ACTION_COUNT_BOUND".into());
		}
		let mut last = None;
		for a in &node.actions {
			if a.id > 5 || last.is_some_and(|id| id >= a.id) || a.edges.len() > 8 {
				return Err("ORDERED_UNIQUE_ACTIONS_AND_EDGE_BOUND".into());
			}
			last = Some(a.id);
			for e in &a.edges {
				if e.child <= i || e.child >= nodes.len() {
					return Err("STRICT_TOPOLOGICAL_EDGES_REQUIRED".into());
				}
				if compare(&e.weight, &z, work)? == Ordering::Less {
					return Err("NONNEGATIVE_WEIGHT_REQUIRED".into());
				}
			}
		}
		action(node, node.baseline)?;
		action(node, node.proposal)?;
	}
	Ok(())
}
#[cfg(test)]
pub fn run(nodes: &[Node], root: usize, work: &mut Work) -> Result<Report> {
	validate(nodes, root, work)?;
	let baseline_actions = nodes.iter().map(|n| n.baseline).collect::<Vec<_>>();
	let proposal_actions = nodes.iter().map(|n| n.proposal).collect::<Vec<_>>();
	let baseline = evaluate(nodes, &baseline_actions, work)?;
	let proposal = evaluate(nodes, &proposal_actions, work)?;
	let mut guarded_actions = Vec::with_capacity(nodes.len());
	let mut improved_actions = Vec::with_capacity(nodes.len());
	let mut advantages = Vec::with_capacity(nodes.len());
	let z = zero(work)?;
	for (i, node) in nodes.iter().enumerate() {
		let mut q = Vec::with_capacity(node.actions.len());
		let mut best = 0;
		for (j, a) in node.actions.iter().enumerate() {
			q.push(value(a, &baseline, work)?);
			if compare(&q[j], &q[best], work)? == Ordering::Greater {
				best = j;
			}
		}
		let pos = node
			.actions
			.iter()
			.position(|a| a.id == node.proposal)
			.unwrap();
		let chosen = if compare(&q[pos], &baseline[i], work)? == Ordering::Less {
			node.baseline
		} else {
			node.proposal
		};
		let advantage = value(action(node, chosen)?, &baseline, work)?
			.subtract(&baseline[i], work)
			.map_err(|e| format!("{e:?}"))?;
		if compare(&advantage, &z, work)? == Ordering::Less {
			return Err("GUARD_LOCAL_MONOTONICITY_FAILED".into());
		}
		guarded_actions.push(chosen);
		improved_actions.push(node.actions[best].id);
		advantages.push(advantage);
	}
	let guarded = evaluate(nodes, &guarded_actions, work)?;
	let improved = evaluate(nodes, &improved_actions, work)?;
	let mut optimal = vec![z.clone(); nodes.len()];
	for i in (0..nodes.len()).rev() {
		let node = &nodes[i];
		let mut best = value(&node.actions[0], &optimal, work)?;
		for a in &node.actions[1..] {
			let q = value(a, &optimal, work)?;
			if compare(&q, &best, work)? == Ordering::Greater {
				best = q;
			}
		}
		optimal[i] = best;
	}
	// This is a weighted reachability measure. Normalization is not assumed.
	let mut occupancy = vec![z.clone(); nodes.len()];
	occupancy[root] = Dyadic::from_scaled_i64(1, 0, work).map_err(|e| format!("{e:?}"))?;
	let mut total = z;
	for (i, node) in nodes.iter().enumerate() {
		let term = occupancy[i]
			.multiply(&advantages[i], work)
			.map_err(|e| format!("{e:?}"))?;
		total = total.add(&term, work).map_err(|e| format!("{e:?}"))?;
		for e in &action(node, guarded_actions[i])?.edges {
			let flow = occupancy[i]
				.multiply(&e.weight, work)
				.map_err(|e| format!("{e:?}"))?;
			occupancy[e.child] = occupancy[e.child]
				.add(&flow, work)
				.map_err(|e| format!("{e:?}"))?;
		}
		if compare(&guarded[i], &baseline[i], work)? == Ordering::Less
			|| compare(&improved[i], &baseline[i], work)? == Ordering::Less
			|| compare(&optimal[i], &guarded[i], work)? == Ordering::Less
			|| compare(&optimal[i], &improved[i], work)? == Ordering::Less
		{
			return Err("EXACT_GLOBAL_VALUE_ORDER_FAILED".into());
		}
	}
	let difference = guarded[root]
		.subtract(&baseline[root], work)
		.map_err(|e| format!("{e:?}"))?;
	if compare(&difference, &total, work)? != Ordering::Equal {
		return Err("PERFORMANCE_DIFFERENCE_IDENTITY_FAILED".into());
	}
	Ok(Report {
		proposal,
		guarded,
		optimal,
		guarded_actions,
		weighted_advantage_sum: total,
	})
}

/// A fixed-envelope controller, with the proposal retained whenever it is safe.
/// It never changes either reference policy or claims to solve neural realizability.
pub struct EnvelopeReport {
	pub baseline: Vec<Dyadic>,
	pub reference: Vec<Dyadic>,
	pub lower: Vec<Dyadic>,
	pub selected: Vec<Dyadic>,
	pub actions: Vec<u8>,
	pub safe_masks: Vec<u8>,
	pub witnesses: Vec<u8>,
	pub q_lower: Vec<Vec<Dyadic>>,
}

pub fn envelope(
	nodes: &[Node],
	root: usize,
	work: &mut Work,
	mut checkpoint: impl FnMut() -> Result<()>,
) -> Result<EnvelopeReport> {
	checkpoint()?;
	validate(nodes, root, work)?;
	let baseline_actions = nodes.iter().map(|n| n.baseline).collect::<Vec<_>>();
	let reference_actions = nodes.iter().map(|n| n.proposal).collect::<Vec<_>>();
	let baseline = evaluate(nodes, &baseline_actions, work)?;
	checkpoint()?;
	let reference = evaluate(nodes, &reference_actions, work)?;
	checkpoint()?;
	let mut lower = Vec::with_capacity(nodes.len());
	let mut witnesses = Vec::with_capacity(nodes.len());
	for i in 0..nodes.len() {
		checkpoint()?;
		let keep = compare(&baseline[i], &reference[i], work)? != Ordering::Less;
		lower.push(if keep {
			baseline[i].clone()
		} else {
			reference[i].clone()
		});
		witnesses.push(if keep {
			baseline_actions[i]
		} else {
			reference_actions[i]
		});
	}
	let mut safe_masks = Vec::with_capacity(nodes.len());
	let mut actions = Vec::with_capacity(nodes.len());
	let mut q_lower = Vec::with_capacity(nodes.len());
	for (i, node) in nodes.iter().enumerate() {
		checkpoint()?;
		let mut mask = 0_u8;
		let mut row = Vec::with_capacity(node.actions.len());
		for a in &node.actions {
			let q = value(a, &lower, work)?;
			if compare(&q, &lower[i], work)? != Ordering::Less {
				mask |= 1 << a.id;
			}
			row.push(q);
		}
		if mask == 0 || mask & (1 << witnesses[i]) == 0 {
			return Err("EXACT_ENVELOPE_WITNESS_FAILED".into());
		}
		let chosen = if mask & (1 << node.proposal) != 0 {
			node.proposal
		} else {
			// If the proposal is unsafe, it cannot attain the envelope here;
			// hence the baseline attains it and is the nonempty-set witness.
			node.baseline
		};
		if mask & (1 << chosen) == 0 {
			return Err("EXACT_ENVELOPE_BASELINE_FALLBACK_FAILED".into());
		}
		safe_masks.push(mask);
		actions.push(chosen);
		q_lower.push(row);
	}
	let selected = evaluate(nodes, &actions, work)?;
	for i in 0..nodes.len() {
		checkpoint()?;
		if compare(&selected[i], &lower[i], work)? == Ordering::Less
			|| compare(&selected[i], &baseline[i], work)? == Ordering::Less
			|| compare(&selected[i], &reference[i], work)? == Ordering::Less
		{
			return Err("EXACT_ENVELOPE_GLOBAL_DOMINANCE_FAILED".into());
		}
	}
	Ok(EnvelopeReport {
		baseline,
		reference,
		lower,
		selected,
		actions,
		safe_masks,
		witnesses,
		q_lower,
	})
}

#[cfg(test)]
#[path = "selector_graph_tests.rs"]
mod tests;
