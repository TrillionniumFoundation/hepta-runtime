// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Prove every rational neural score equals its complete total-gain curve.

use super::certificate::Certificate;
use super::curve::{self, Line};
use super::{json, Budget, Graph, Rat};
use anyhow::{ensure, Result};
use serde::Deserialize;
use std::collections::BTreeSet;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
	state: usize,
	state_sha256: String,
	legal: [bool; 6],
	baseline_action: usize,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Hidden {
	state: usize,
	state_column: usize,
	knot: String,
	state_weight: String,
	cost_weight: String,
	bias: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Output {
	channel: usize,
	bias: String,
	weights: Vec<(usize, String)>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Network {
	schema: String,
	graph_slice_sha256: String,
	states: Vec<State>,
	cost_column: usize,
	hidden: Vec<Hidden>,
	outputs: Vec<Output>,
	semantics: String,
	floating_execution_qualified: bool,
	native_owner_qualified: bool,
}

pub(super) fn verify(
	graph: &Graph,
	cert: &Certificate,
	raw: &[u8],
	budget: &mut Budget,
) -> Result<()> {
	let network: Network = json::decode(raw)?;
	ensure!(
		network.schema == "hepta.rational-global-gain-network.v1"
			&& network.graph_slice_sha256 == graph.provenance_sha,
		"network provenance/schema"
	);
	ensure!(
		network.states.len() == graph.rows.len() && network.cost_column == graph.rows.len(),
		"network input dimension"
	);
	ensure!(network.semantics=="exact rational total-gain scores; positive ties smallest action; zero maximum baseline"
		&& !network.floating_execution_qualified && !network.native_owner_qualified,"network declared scope");
	for (i, state) in network.states.iter().enumerate() {
		budget.charge(1)?;
		let row = &graph.rows[i];
		ensure!(
			state.state == i
				&& state.state_sha256 == row.id
				&& state.legal == row.legal
				&& state.baseline_action == row.baseline,
			"network native state binding"
		);
	}
	ensure!(
		!network.hidden.is_empty() && network.hidden.len() <= 4096 && network.outputs.len() == 6,
		"network cardinality"
	);
	let mut hidden = Vec::with_capacity(network.hidden.len());
	let mut unique = BTreeSet::new();
	for item in network.hidden {
		budget.charge(1)?;
		ensure!(
			item.state < graph.rows.len() && item.state_column == item.state,
			"network state gate"
		);
		let knot = Rat::parse(&item.knot)?;
		ensure!(
			knot > Rat::integer(0) && knot <= Rat::integer(2),
			"network hinge domain"
		);
		ensure!(
			Rat::parse(&item.state_weight)? == Rat::integer(2)
				&& Rat::parse(&item.cost_weight)? == Rat::integer(-1)
				&& Rat::parse(&item.bias)? == knot.sub(&Rat::integer(2))?,
			"network one-hot isolation"
		);
		ensure!(
			unique.insert((item.state, knot.clone())),
			"duplicate network hinge"
		);
		hidden.push((item.state, knot));
	}
	let mut terms: Vec<[Vec<(Rat, Rat)>; 6]> = (0..graph.rows.len())
		.map(|_| std::array::from_fn(|_| Vec::new()))
		.collect();
	let mut used = BTreeSet::new();
	let mut total = 0_usize;
	for (a, output) in network.outputs.into_iter().enumerate() {
		ensure!(
			output.channel == a && Rat::parse(&output.bias)?.is_zero(),
			"network output channel/bias"
		);
		let mut previous = None;
		for (index, text) in output.weights {
			budget.charge(1)?;
			total += 1;
			ensure!(total <= 32768, "network sparse weight cap");
			ensure!(
				index < hidden.len() && previous.is_none_or(|old| index > old),
				"network sparse index order"
			);
			previous = Some(index);
			used.insert(index);
			let (state, knot) = &hidden[index];
			let weight = Rat::parse(&text)?;
			ensure!(
				!weight.is_zero() && graph.rows[*state].legal[a],
				"zero/illegal network weight"
			);
			terms[*state][a].push((knot.clone(), weight));
		}
	}
	ensure!(used.len() == hidden.len(), "unused network hinge");
	for (i, row) in graph.rows.iter().enumerate() {
		let mut knots = BTreeSet::from([Rat::integer(0), Rat::integer(2)]);
		for (a, action_terms) in terms[i].iter().enumerate() {
			if row.legal[a] {
				for segment in &cert.states[i].score(a)?.rows {
					knots.insert(segment.l.clone());
					knots.insert(segment.r.clone());
				}
				for (k, _) in action_terms {
					knots.insert(k.clone());
				}
			}
		}
		ensure!(knots.len() <= 8192, "network common-cell cap");
		let ordered: Vec<_> = knots.into_iter().collect();
		for endpoints in ordered.windows(2) {
			budget.charge(1)?;
			let c = curve::mid(&endpoints[0], &endpoints[1])?;
			for (a, action_terms) in terms[i].iter().enumerate() {
				if row.legal[a] {
					let mut line = Line::zero();
					for (k, w) in action_terms {
						budget.charge(1)?;
						if *k > c {
							line = line.add(&Line {
								b: k.mul(w)?,
								m: w.neg(),
							})?;
						}
					}
					ensure!(
						line == cert.states[i].score(a)?.line(&c, &Rat::integer(0))?,
						"rational network is not the certified total-gain function"
					);
				}
			}
		}
	}
	Ok(())
}
