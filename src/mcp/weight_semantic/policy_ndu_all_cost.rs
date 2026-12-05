// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Exact common-knot verification of every nonnegative extra accumulated cost.
//!
//! Endpoint enclosures hold for every admitted law. For each fixed law the two
//! policy values, and therefore their difference, are affine between common
//! suffix knots. We interpolate that fixed-law difference, not interval extrema.

use super::{
	expectation, fee_q32, terminal, terminal_delta, terminal_value, CostEdge, Counts, Evaluated,
	Exact, Interval, Node, Result, MAX_WORLD_AUGMENTED, S,
};
use anyhow::{ensure, Context};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::time::Instant;

#[path = "policy_ndu_all_cost_domain.rs"]
mod domain;

fn hex(bytes: &[u8]) -> String {
	bytes.iter().map(|v| format!("{v:02x}")).collect()
}

struct Graph {
	edges: Vec<[Vec<CostEdge>; 3]>,
	endpoints: Vec<Interval>,
	fee_sha256: String,
	policy_sha256: String,
	max_error: Exact,
}

fn convert(nodes: &[Node], deadline: Instant) -> Result<Graph> {
	let mut result = Graph {
		edges: Vec::new(),
		endpoints: Vec::new(),
		fee_sha256: String::new(),
		policy_sha256: String::new(),
		max_error: Exact::integer(0),
	};
	let mut fees = Sha256::new();
	fees.update(b"hepta.ndu-cost-only.actual-fee-words.v1\0");
	let mut policies = Sha256::new();
	policies.update(b"hepta.ndu-cost-only.policy-score-action-words.v1\0");
	for (i, node) in nodes.iter().enumerate() {
		ensure!(
			Instant::now() < deadline,
			"all-cost conversion deadline exceeded"
		);
		ensure!(
			node.state.tick <= 6 && node.before_action <= 5 && node.after_action <= 5,
			"all-cost native state or action domain"
		);
		policies.update((i as u64).to_le_bytes());
		for word in node.before_scores.iter().chain(&node.after_scores) {
			ensure!(word.is_finite(), "all-cost policy score must be finite");
			policies.update(word.to_le_bytes());
		}
		policies.update((node.before_action as u64).to_le_bytes());
		policies.update((node.after_action as u64).to_le_bytes());
		// These bands come from the internally proved fixed-reference law.
		// Intersecting with [0,1] does not admit arbitrary caller probabilities.
		result.endpoints.push(Interval::probability(
			node.endpoint_band.lo,
			node.endpoint_band.hi,
		)?);
		let mut row: [Vec<CostEdge>; 3] = std::array::from_fn(|_| Vec::new());
		for (a, group) in node.edges.iter().enumerate() {
			ensure!(
				group.len() <= 3,
				"all-cost branch row exceeds declared domain"
			);
			for edge in group {
				ensure!(
					edge.next < nodes.len()
						&& nodes[edge.next].state.tick > node.state.tick
						&& nodes[edge.next].state.tick <= 6,
					"all-cost requires complete strict tick DAG"
				);
				let fee = fee_q32(edge.fee)?;
				let error = Exact::from_f64(edge.fee)?.sub(&Exact::q32(fee as i64)?)?;
				result.max_error = result.max_error.max(if error.is_negative() {
					error.neg()
				} else {
					error
				});
				fees.update((i as u64).to_le_bytes());
				fees.update((a as u64 + 1).to_le_bytes());
				fees.update((edge.next as u64).to_le_bytes());
				fees.update(edge.fee.to_le_bytes());
				fees.update(fee.to_le_bytes());
				row[a].push(CostEdge {
					next: edge.next,
					fee,
					mass: Interval::probability(edge.mass.lo, edge.mass.hi)?,
				});
			}
			if !row[a].is_empty() {
				expectation(
					&row[a].iter().map(|e| e.mass.clone()).collect::<Vec<_>>(),
					&vec![Interval::zero(); row[a].len()],
				)?;
			}
		}
		result.edges.push(row);
	}
	ensure!(
		result.max_error <= Exact::from_f64(2_f64.powi(-33))?,
		"all-cost fee error exceeds half one Q32 unit"
	);
	result.fee_sha256 = hex(&fees.finalize());
	result.policy_sha256 = hex(&policies.finalize());
	Ok(result)
}

fn selected(
	domain: &domain::Domain,
	edges: &[CostEdge],
	cost: u64,
	values: &[Interval],
) -> Result<Interval> {
	let masses: Vec<_> = edges.iter().map(|edge| edge.mass.clone()).collect();
	let children = edges
		.iter()
		.map(|edge| {
			let c = cost
				.checked_add(edge.fee)
				.context("all-cost DP fee overflow")?
				.min(2 * S);
			let j = domain
				.index
				.get(&(edge.next, c))
				.context("all-cost DP omitted a selected child")?;
			Ok(values[*j].clone())
		})
		.collect::<Result<Vec<_>>>()?;
	expectation(&masses, &children)
}

fn hash_row(
	hash: &mut Sha256,
	key: (usize, u64),
	before: &Interval,
	after: &Interval,
	delta: &Interval,
) {
	hash.update((key.0 as u64).to_le_bytes());
	hash.update(key.1.to_le_bytes());
	before.hash(hash);
	after.hash(hash);
	delta.hash(hash);
}

pub(in super::super) fn evaluate(
	nodes: &[Node],
	limit: usize,
	deadline: Instant,
) -> Result<Evaluated> {
	let limit = limit.min(MAX_WORLD_AUGMENTED);
	ensure!(
		!nodes.is_empty() && nodes.len() <= limit / 2,
		"all-cost native endpoint coverage exceeds budget"
	);
	let graph = convert(nodes, deadline)?;
	let domain = domain::construct(nodes, &graph.edges, limit, deadline)?;
	let mut order: Vec<_> = (0..domain.queries.len()).collect();
	order.sort_by_key(|j| std::cmp::Reverse((nodes[domain.queries[*j].0].state.tick, *j)));
	let mut baseline = vec![Interval::zero(); domain.queries.len()];
	let mut candidate = baseline.clone();
	let mut joint = baseline.clone();
	for j in order {
		ensure!(
			Instant::now() < deadline,
			"all-cost exact policy DP deadline exceeded"
		);
		let (i, cost) = domain.queries[j];
		let (old, new) = (nodes[i].before_action, nodes[i].after_action);
		if cost == 2 * S {
			baseline[j] = Interval::point(Exact::integer(-1));
			candidate[j] = baseline[j].clone();
			continue;
		}
		baseline[j] = if terminal(old) {
			terminal_value(&graph.endpoints[i], old, cost)?
		} else {
			selected(&domain, &graph.edges[i][old - 1], cost, &baseline)?
		};
		candidate[j] = if terminal(new) {
			terminal_value(&graph.endpoints[i], new, cost)?
		} else {
			selected(&domain, &graph.edges[i][new - 1], cost, &candidate)?
		};
		let independent = candidate[j].sub(&baseline[j])?;
		let coupled = if terminal(old) && terminal(new) {
			terminal_delta(&graph.endpoints[i], old, new, cost)?
		} else if old == new {
			selected(&domain, &graph.edges[i][new - 1], cost, &joint)?
		} else {
			independent.clone()
		};
		joint[j] = independent.intersect(&coupled)?;
	}
	let mut canonical: Vec<_> = (0..domain.queries.len()).collect();
	canonical.sort_by_key(|j| domain.queries[*j]);
	let mut query_counts = Counts::default();
	let mut knot_counts = Counts::default();
	let mut zero_counts = Counts::default();
	let mut witness = None;
	let mut values_hash = Sha256::new();
	values_hash.update(b"hepta.ndu-all-cost.query-values.v1\0");
	let mut knots_hash = Sha256::new();
	knots_hash.update(b"hepta.ndu-all-cost.comparison-values.v1\0");
	for j in canonical {
		ensure!(
			Instant::now() < deadline,
			"all-cost complete digest deadline exceeded"
		);
		let (i, cost) = domain.queries[j];
		query_counts.add(&joint[j]);
		if cost == 0 {
			zero_counts.add(&joint[j]);
		}
		hash_row(
			&mut values_hash,
			(i, cost),
			&baseline[j],
			&candidate[j],
			&joint[j],
		);
		if domain.knots[i].contains(&cost) {
			hash_row(
				&mut knots_hash,
				(i, cost),
				&baseline[j],
				&candidate[j],
				&joint[j],
			);
			knot_counts.add(&joint[j]);
			if witness.is_none() && joint[j].lo.is_negative() {
				let state_key = super::super::super::b49::full_key(&nodes[i].state)?;
				witness = Some(
					json!({"native_state_index":i,"extra_cost_raw":cost,"state":nodes[i].state,
					"state_sha256":hex(&Sha256::digest(state_key)),"baseline_action":nodes[i].before_action,"candidate_action":nodes[i].after_action,
					"baseline_value":baseline[j].report(1),"candidate_value":candidate[j].report(1),"joint_delta":joint[j].report(1),"certified_negative":joint[j].hi.is_negative()}),
				);
			}
		}
	}
	let root = *domain
		.index
		.get(&(0, 0))
		.context("all-cost root is absent")?;
	let accepted = knot_counts.nonnegative == knot_counts.total;
	let report = json!({"accepted":accepted,"native_states":nodes.len(),"evaluation_queries":domain.queries.len(),
		"comparison_knots":knot_counts.total,"all_comparison_knots":knot_counts.report(),"zero_cost_states":zero_counts.report(),"evaluation_query_diagnostics":query_counts.report(),
		"all_native_states_all_nonnegative_costs_proved":accepted,"complete_fixed_policy_suffixes":true,
		"baseline_terminal_type_fee_terms":domain.terms[0],"candidate_terminal_type_fee_terms":domain.terms[1],
		"canonical_suffix_terms_sha256":domain.term_sha256,"canonical_comparison_knots_sha256":domain.knot_sha256,"canonical_query_domain_sha256":domain.query_sha256,
		"canonical_query_values_sha256":hex(&values_hash.finalize()),"canonical_comparison_values_sha256":hex(&knots_hash.finalize()),
		"first_counterexample_or_unresolved":witness,"root_cost_only_ndu_gain":joint[root].report(1),"root_baseline_value":baseline[root].report(1),"root_candidate_value":candidate[root].report(1),
		"policy_score_action_words_sha256":graph.policy_sha256,"fee_conversion_sha256":graph.fee_sha256,"maximum_individual_fee_conversion_error":graph.max_error.report(1),
		"continuous_nonnegative_cost_extension":true,"comparison_interval_raw":[0,2*S],"cost_at_or_above_2S":"both values exactly -1; difference exactly zero",
		"cost_at_or_above_2S_merged":true,"extra_cost_changes_policy_features":false,"extra_cost_changes_legality_or_law":false,
		"native_charges_feature_preserved":true,"maximum_evaluation_queries":limit,"maximum_suffix_terms":domain::MAX_TERMS});
	Ok(Evaluated {
		root: joint[root].clone(),
		accepted,
		native_states: nodes.len(),
		augmented_states: domain.queries.len(),
		report,
	})
}

#[cfg(test)]
#[path = "policy_ndu_all_cost_tests.rs"]
mod tests;
