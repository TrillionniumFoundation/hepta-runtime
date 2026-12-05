// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Complete integer-cell coverage and exact lexical global-score decisions.

use super::{certificate::Certificate, json, valid_sha, Budget, Graph, Rat, CAP, SCALE};
use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use std::collections::BTreeSet;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity {
	graph_sha256: String,
	network_sha256: String,
	policy_sha256: String,
	prior_whole_domain_proof_sha256: String,
	source_graph_sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Branch {
	action: usize,
	fee_q32: u64,
	next: usize,
	occurrence: usize,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
	state: usize,
	id: String,
	tick: u8,
	legal: [bool; 6],
	baseline: usize,
	branches: Vec<Branch>,
	cells: Vec<[u64; 3]>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTable {
	schema: String,
	scale: u64,
	cap: u64,
	identity: Identity,
	states: Vec<State>,
	cost_grid_policy_exact: bool,
	native_execution_qualified: bool,
	neural_weight_constructions: u64,
}
pub(super) struct Cell {
	pub first: u64,
	pub last: u64,
	pub action: usize,
}
pub(super) struct VerifiedTable {
	pub states: Vec<Vec<Cell>>,
	pub checked_ranges: u64,
}

fn selected(cert: &Certificate, graph: &Graph, state: usize, cost: u64) -> Result<usize> {
	let c = Rat::q32(cost)?;
	let row = &graph.rows[state];
	let scores = &cert.states[state];
	let mut best: Option<(Rat, usize)> = None;
	for action in 0..6 {
		if row.legal[action] {
			let value = scores.score(action)?.value(&c)?;
			if best.as_ref().is_none_or(|(old, _)| value > *old) {
				best = Some((value, action));
			}
		}
	}
	let (maximum, action) = best.context("no legal table action")?;
	ensure!(
		maximum >= Rat::integer(0),
		"negative certified gain maximum"
	);
	if maximum.is_zero() {
		ensure!(
			scores.score(row.baseline)?.value(&c)?.is_zero(),
			"zero maximum misses baseline"
		);
		Ok(row.baseline)
	} else {
		Ok(action)
	}
}

pub(super) fn verify(
	graph: &Graph,
	cert: &Certificate,
	raw: &[u8],
	network_sha: &str,
	budget: &mut Budget,
) -> Result<VerifiedTable> {
	let table: RawTable = json::decode(raw)?;
	ensure!(
		table.schema == "hepta.frozen-global-gain.q32-decision-table.v1"
			&& table.scale == SCALE
			&& table.cap == CAP,
		"integer table profile"
	);
	ensure!(
		table.cost_grid_policy_exact
			&& !table.native_execution_qualified
			&& table.neural_weight_constructions == 0,
		"integer table declared scope"
	);
	ensure!(
		table.identity.graph_sha256 == graph.environment_sha
			&& table.identity.network_sha256 == network_sha
			&& table.identity.source_graph_sha256 == graph.provenance_sha,
		"integer table source binding"
	);
	ensure!(
		valid_sha(&table.identity.policy_sha256)
			&& valid_sha(&table.identity.prior_whole_domain_proof_sha256),
		"historical proof identity format"
	);
	ensure!(
		table.states.len() == graph.rows.len(),
		"integer table state coverage"
	);
	let mut states = Vec::with_capacity(table.states.len());
	let mut checked_ranges = 0_u64;
	let mut total_cells = 0_usize;
	for (i, state) in table.states.into_iter().enumerate() {
		budget.charge(1)?;
		let row = &graph.rows[i];
		ensure!(
			state.state == i
				&& state.id == row.id
				&& state.tick == row.tick
				&& state.legal == row.legal
				&& state.baseline == row.baseline,
			"integer table native binding"
		);
		ensure!(
			state.branches.len() == row.edges.len(),
			"integer table edge cardinality"
		);
		for (a, b) in state.branches.iter().zip(&row.edges) {
			ensure!(
				a.action == b.action
					&& a.next == b.next
					&& a.fee_q32 == b.fee_q32
					&& a.occurrence == b.occurrence,
				"integer table bound edge/fee differs"
			);
		}
		ensure!(
			!state.cells.is_empty() && state.cells.len() <= 4096,
			"integer table row budget"
		);
		total_cells = total_cells
			.checked_add(state.cells.len())
			.context("integer cell overflow")?;
		ensure!(total_cells <= 10000, "integer table total cell budget");
		let mut cells = Vec::with_capacity(state.cells.len());
		let mut next = 0;
		let mut cuts = BTreeSet::from([0, CAP + 1]);
		for [first, last, action] in state.cells {
			budget.charge(1)?;
			ensure!(
				first == next
					&& first <= last
					&& last <= CAP && action < 6
					&& row.legal[action as usize],
				"integer table hole/overlap/illegal action"
			);
			next = last + 1;
			cuts.insert(first);
			cuts.insert(next);
			cells.push(Cell {
				first,
				last,
				action: action as usize,
			});
		}
		ensure!(
			next == CAP + 1 && cells.last().context("empty cells")?.action == row.baseline,
			"integer tail coverage"
		);
		// Refine at both sides of every score/gain knot on the integer grid.
		// On every resulting integer range each score is affine. Correct endpoint
		// decisions then prove all intervening points, including strict tie rules.
		for source in cert.states[i]
			.scores
			.iter()
			.flatten()
			.chain(std::iter::once(&cert.states[i].gain))
		{
			for segment in &source.rows {
				for knot in [&segment.l, &segment.r] {
					budget.charge(1)?;
					let floor = knot.q32_floor()?;
					ensure!(floor <= CAP, "score knot outside cost grid");
					cuts.insert(floor);
					cuts.insert(floor + 1);
				}
			}
		}
		ensure!(cuts.len() <= 32768, "integer verification range budget");
		let cuts: Vec<_> = cuts.into_iter().collect();
		let mut cursor = 0;
		for interval in cuts.windows(2) {
			budget.charge(1)?;
			let first = interval[0];
			let last = interval[1] - 1;
			while cells[cursor].last < first {
				cursor += 1;
			}
			ensure!(
				cells[cursor].first <= first && last <= cells[cursor].last,
				"unrefined table boundary"
			);
			for endpoint in [first, last] {
				ensure!(
					selected(cert, graph, i, endpoint)? == cells[cursor].action,
					"wrong global decision on integer range"
				);
			}
			checked_ranges = checked_ranges
				.checked_add(1)
				.context("grid range overflow")?;
		}
		states.push(cells);
	}
	Ok(VerifiedTable {
		states,
		checked_ranges,
	})
}
