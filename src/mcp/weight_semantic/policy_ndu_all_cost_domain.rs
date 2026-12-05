// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Complete fixed-policy suffix knots and their bounded evaluation closure.
//!
//! Extra cost is absent from State, policy, legality and transition generation.
//! A fixed path contributes -1 plus a positive-part hinge with threshold S
//! (STOP) or 2S (correct submission), shifted by its exact future fee sum.

use super::{terminal, CostEdge, Node, Result, S};
use anyhow::{ensure, Context};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::time::Instant;

pub(super) const MAX_TERMS: usize = 262_144;
type Suffixes = Vec<BTreeSet<(u64, u64)>>;

pub(super) struct Domain {
	pub knots: Vec<BTreeSet<u64>>,
	pub queries: Vec<(usize, u64)>,
	pub index: HashMap<(usize, u64), usize>,
	pub terms: [usize; 2],
	pub term_sha256: String,
	pub knot_sha256: String,
	pub query_sha256: String,
}

fn hex(bytes: &[u8]) -> String {
	bytes.iter().map(|v| format!("{v:02x}")).collect()
}

pub(super) fn term_insert(
	set: &mut BTreeSet<(u64, u64)>,
	key: (u64, u64),
	total: &mut usize,
	deadline: Instant,
) -> Result<()> {
	ensure!(
		Instant::now() < deadline,
		"all-cost suffix deadline exceeded"
	);
	if !set.contains(&key) {
		ensure!(
			*total < MAX_TERMS,
			"all-cost complete suffix term budget exceeded"
		);
		set.insert(key);
		*total += 1;
	}
	Ok(())
}

fn query_insert(
	domain: &mut Domain,
	key: (usize, u64),
	limit: usize,
	deadline: Instant,
) -> Result<()> {
	ensure!(
		Instant::now() < deadline,
		"all-cost closure deadline exceeded"
	);
	if let std::collections::hash_map::Entry::Vacant(entry) = domain.index.entry(key) {
		ensure!(
			domain.queries.len() < limit,
			"all-cost complete query budget exceeded"
		);
		entry.insert(domain.queries.len());
		domain.queries.push(key);
	}
	Ok(())
}

pub(super) fn construct(
	nodes: &[Node],
	edges: &[[Vec<CostEdge>; 3]],
	limit: usize,
	deadline: Instant,
) -> Result<Domain> {
	ensure!(
		!nodes.is_empty() && nodes.len() <= limit / 2 && edges.len() == nodes.len(),
		"all-cost budget cannot seed both endpoints of every native state"
	);
	let mut order: Vec<_> = (0..nodes.len()).collect();
	order.sort_by_key(|i| std::cmp::Reverse((nodes[*i].state.tick, *i)));
	let mut suffix: [Suffixes; 2] = std::array::from_fn(|_| vec![BTreeSet::new(); nodes.len()]);
	let mut total = 0;
	for i in order {
		for (policy, action) in [nodes[i].before_action, nodes[i].after_action]
			.into_iter()
			.enumerate()
		{
			ensure!(action <= 5, "all-cost policy action outside domain");
			let mut terms = BTreeSet::new();
			if terminal(action) {
				term_insert(
					&mut terms,
					(if action == 0 { S } else { 2 * S }, 0),
					&mut total,
					deadline,
				)?;
			} else {
				ensure!(
					!edges[i][action - 1].is_empty(),
					"all-cost selected continuation has no successors"
				);
				for edge in &edges[i][action - 1] {
					ensure!(
						!suffix[policy][edge.next].is_empty(),
						"all-cost suffix DAG is incomplete"
					);
					for (threshold, future) in &suffix[policy][edge.next] {
						let fee = future
							.checked_add(edge.fee)
							.context("all-cost suffix fee overflow")?;
						ensure!(
							fee <= 6 * S,
							"all-cost suffix fee exceeds strict six-tick domain"
						);
						term_insert(&mut terms, (*threshold, fee), &mut total, deadline)?;
					}
				}
			}
			suffix[policy][i] = terms;
		}
	}
	let mut term_hash = Sha256::new();
	term_hash.update(b"hepta.ndu-all-cost.suffix-terms.v1\0");
	for (policy, table) in suffix.iter().enumerate() {
		term_hash.update((policy as u64).to_le_bytes());
		for (i, terms) in table.iter().enumerate() {
			ensure!(
				Instant::now() < deadline,
				"all-cost suffix digest deadline exceeded"
			);
			term_hash.update((i as u64).to_le_bytes());
			term_hash.update((terms.len() as u64).to_le_bytes());
			for (threshold, fee) in terms {
				term_hash.update(threshold.to_le_bytes());
				term_hash.update(fee.to_le_bytes());
			}
		}
	}
	let mut domain = Domain {
		knots: Vec::with_capacity(nodes.len()),
		queries: Vec::new(),
		index: HashMap::new(),
		terms: std::array::from_fn(|p| suffix[p].iter().map(BTreeSet::len).sum()),
		term_sha256: hex(&term_hash.finalize()),
		knot_sha256: String::new(),
		query_sha256: String::new(),
	};
	let mut knot_hash = Sha256::new();
	knot_hash.update(b"hepta.ndu-all-cost.comparison-knots.v1\0");
	for (i, _) in nodes.iter().enumerate() {
		let mut knots = BTreeSet::from([0, 2 * S]);
		for table in &suffix {
			for (threshold, fee) in &table[i] {
				ensure!(Instant::now() < deadline, "all-cost knot deadline exceeded");
				if threshold > fee {
					ensure!(
						knots.len() < limit || knots.contains(&(threshold - fee)),
						"all-cost knot budget exceeded"
					);
					knots.insert(threshold - fee);
				}
			}
		}
		knot_hash.update((i as u64).to_le_bytes());
		knot_hash.update((knots.len() as u64).to_le_bytes());
		for cost in &knots {
			knot_hash.update(cost.to_le_bytes());
			query_insert(&mut domain, (i, *cost), limit, deadline)?;
		}
		domain.knots.push(knots);
	}
	domain.knot_sha256 = hex(&knot_hash.finalize());
	let mut cursor = 0;
	while cursor < domain.queries.len() {
		ensure!(
			Instant::now() < deadline,
			"all-cost closure deadline exceeded"
		);
		let (i, cost) = domain.queries[cursor];
		if cost < 2 * S {
			for (j, action) in [nodes[i].before_action, nodes[i].after_action]
				.into_iter()
				.enumerate()
			{
				if terminal(action) || (j == 1 && action == nodes[i].before_action) {
					continue;
				}
				for edge in &edges[i][action - 1] {
					let c = cost
						.checked_add(edge.fee)
						.context("all-cost query fee overflow")?
						.min(2 * S);
					query_insert(&mut domain, (edge.next, c), limit, deadline)?;
				}
			}
		}
		cursor += 1;
	}
	let mut canonical = domain.queries.clone();
	canonical.sort_unstable();
	let mut query_hash = Sha256::new();
	query_hash.update(b"hepta.ndu-all-cost.query-domain.v1\0");
	for (i, cost) in canonical {
		ensure!(
			Instant::now() < deadline,
			"all-cost query digest deadline exceeded"
		);
		query_hash.update((i as u64).to_le_bytes());
		query_hash.update(cost.to_le_bytes());
	}
	domain.query_sha256 = hex(&query_hash.finalize());
	Ok(domain)
}
