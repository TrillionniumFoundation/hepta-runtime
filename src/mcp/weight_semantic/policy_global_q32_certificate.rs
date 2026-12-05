// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Verify complete baseline, gain-promise and optimistic-value recurrences.

use super::curve::{self, Curve, Line};
use super::{graph::Row, json, Budget, Graph, Rat};
use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use std::collections::BTreeMap;

type RawCurve = Vec<[String; 4]>;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAction {
	score: RawCurve,
	optimistic_upper: RawCurve,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMaximum {
	upper: String,
	cost: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawState {
	state: usize,
	baseline_action: usize,
	baseline_lower: RawCurve,
	baseline_upper: RawCurve,
	actions: BTreeMap<String, RawAction>,
	gain: RawCurve,
	optimistic_value: RawCurve,
	optimality_gap_upper: RawCurve,
	gap_max: RawMaximum,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCertificate {
	states: Vec<RawState>,
}

pub(super) struct StateCertificate {
	pub baseline_lower: Curve,
	pub baseline_upper: Curve,
	pub scores: [Option<Curve>; 6],
	pub upper_actions: [Option<Curve>; 6],
	pub gain: Curve,
	pub optimistic: Curve,
	pub gap: Curve,
	claimed_maximum: (Rat, Rat),
}
impl StateCertificate {
	pub fn score(&self, action: usize) -> Result<&Curve> {
		self.scores[action].as_ref().context("absent action score")
	}
	fn upper(&self, action: usize) -> Result<&Curve> {
		self.upper_actions[action]
			.as_ref()
			.context("absent action upper")
	}
}
pub(super) struct Certificate {
	pub states: Vec<StateCertificate>,
	pub maximum_gap: Rat,
}

fn parse(graph: &Graph, raw: &[u8], budget: &mut Budget) -> Result<Certificate> {
	let input: RawCertificate = json::decode(raw)?;
	ensure!(
		input.states.len() == graph.rows.len(),
		"certificate state coverage"
	);
	let mut states = Vec::with_capacity(input.states.len());
	for (i, item) in input.states.into_iter().enumerate() {
		budget.charge(1)?;
		let row = &graph.rows[i];
		ensure!(
			item.state == i && item.baseline_action == row.baseline,
			"certificate baseline binding"
		);
		let mut scores = std::array::from_fn(|_| None);
		let mut upper_actions = std::array::from_fn(|_| None);
		ensure!(
			item.actions.len() == row.legal.iter().filter(|x| **x).count(),
			"certificate legal cardinality"
		);
		for (key, action) in item.actions {
			let a: usize = key.parse().context("certificate action id")?;
			ensure!(
				a < 6 && a.to_string() == key && row.legal[a],
				"certificate illegal action"
			);
			scores[a] = Some(Curve::parse(&action.score, 0, -14, 14, 7, budget)?);
			upper_actions[a] = Some(Curve::parse(
				&action.optimistic_upper,
				-1,
				-1,
				1,
				1,
				budget,
			)?);
		}
		states.push(StateCertificate {
			baseline_lower: Curve::parse(&item.baseline_lower, -1, -1, 1, 1, budget)?,
			baseline_upper: Curve::parse(&item.baseline_upper, -1, -1, 1, 1, budget)?,
			scores,
			upper_actions,
			gain: Curve::parse(&item.gain, 0, 0, 2, 7, budget)?,
			optimistic: Curve::parse(&item.optimistic_value, -1, -1, 1, 1, budget)?,
			gap: Curve::parse(&item.optimality_gap_upper, 0, 0, 16, 8, budget)?,
			claimed_maximum: (
				Rat::parse(&item.gap_max.upper)?,
				Rat::parse(&item.gap_max.cost)?,
			),
		});
	}
	Ok(Certificate {
		states,
		maximum_gap: Rat::integer(0),
	})
}

fn terminal(row: &Row, action: usize, upper: bool, mid: &Rat) -> Result<Line> {
	ensure!(matches!(action, 0 | 4 | 5), "terminal action kind");
	if action == 0 {
		return Ok(if *mid < Rat::integer(1) {
			Line {
				b: Rat::integer(0),
				m: Rat::integer(-1),
			}
		} else {
			Line {
				b: Rat::integer(-1),
				m: Rat::integer(0),
			}
		});
	}
	let probability = if action == 4 {
		Rat::integer(1).sub(if upper {
			&row.endpoint.0
		} else {
			&row.endpoint.1
		})?
	} else {
		if upper {
			row.endpoint.1.clone()
		} else {
			row.endpoint.0.clone()
		}
	};
	Ok(Line {
		b: probability.mul(&Rat::integer(2))?.sub(&Rat::integer(1))?,
		m: probability.neg(),
	})
}

fn baseline_choices(
	graph: &Graph,
	cert: &Certificate,
	i: usize,
	a: usize,
	upper: bool,
	mid: &Rat,
	budget: &mut Budget,
) -> Result<Vec<Line>> {
	let row = &graph.rows[i];
	if matches!(a, 0 | 4 | 5) {
		return Ok(vec![terminal(row, a, upper, mid)?]);
	}
	let lines: Result<Vec<_>> = row
		.edges
		.iter()
		.filter(|e| e.action == a)
		.map(|e| {
			let child = &cert.states[e.next];
			let source = if upper {
				&child.baseline_upper
			} else {
				&child.baseline_lower
			};
			source.line(mid, &e.fee)
		})
		.collect();
	curve::mixtures(&lines?, &row.corners[a - 1], budget)
}

fn verify_baseline(
	graph: &Graph,
	cert: &Certificate,
	i: usize,
	upper: bool,
	budget: &mut Budget,
) -> Result<()> {
	let row = &graph.rows[i];
	let state = &cert.states[i];
	let action = row.baseline;
	let claim = if upper {
		&state.baseline_upper
	} else {
		&state.baseline_lower
	};
	let mut sources = vec![(claim, Rat::integer(0))];
	for e in row.edges.iter().filter(|e| e.action == action) {
		let child = &cert.states[e.next];
		sources.push((
			if upper {
				&child.baseline_upper
			} else {
				&child.baseline_lower
			},
			e.fee.clone(),
		));
	}
	for (l, r) in curve::cells(&sources, budget)? {
		budget.charge(1)?;
		let c = curve::mid(&l, &r)?;
		let choices = baseline_choices(graph, cert, i, action, upper, &c, budget)?;
		curve::extreme(
			&claim.line(&c, &Rat::integer(0))?,
			&choices,
			&l,
			&r,
			upper,
			budget,
		)?;
	}
	Ok(())
}

pub(super) fn separate_minimum_sums(
	first: &[Line],
	second: &[Line],
	own_upper: &Line,
	budget: &mut Budget,
) -> Result<Vec<Line>> {
	let mut totals = Vec::new();
	// This theorem uses min(f)+min(g), not min(f+g) under a shared vertex.
	for left in first {
		for right in second {
			budget.charge(1)?;
			totals.push(left.sub(own_upper)?.add(right)?);
		}
	}
	Ok(totals)
}

fn verify_action(
	graph: &Graph,
	cert: &Certificate,
	i: usize,
	action: usize,
	budget: &mut Budget,
) -> Result<()> {
	let row = &graph.rows[i];
	let state = &cert.states[i];
	let score = state.score(action)?;
	let upper = state.upper(action)?;
	let mut sources = vec![
		(score, Rat::integer(0)),
		(upper, Rat::integer(0)),
		(&state.baseline_upper, Rat::integer(0)),
	];
	for e in row.edges.iter().filter(|e| e.action == action) {
		let child = &cert.states[e.next];
		for c in [&child.baseline_lower, &child.gain, &child.optimistic] {
			sources.push((c, e.fee.clone()));
		}
	}
	for (l, r) in curve::cells(&sources, budget)? {
		budget.charge(1)?;
		let c = curve::mid(&l, &r)?;
		let own_upper = state.baseline_upper.line(&c, &Rat::integer(0))?;
		let (total_choices, optimistic_choices) = if matches!(action, 0 | 4 | 5) {
			let a = if action == row.baseline {
				Line::zero()
			} else {
				terminal(row, action, false, &c)?.sub(&own_upper)?
			};
			(vec![a], vec![terminal(row, action, true, &c)?])
		} else {
			let mut gain_lines = Vec::new();
			let mut optimistic_lines = Vec::new();
			for e in row.edges.iter().filter(|e| e.action == action) {
				gain_lines.push(cert.states[e.next].gain.line(&c, &e.fee)?);
				optimistic_lines.push(cert.states[e.next].optimistic.line(&c, &e.fee)?);
			}
			let future = curve::mixtures(&gain_lines, &row.corners[action - 1], budget)?;
			let optimistic = curve::mixtures(&optimistic_lines, &row.corners[action - 1], budget)?;
			if action == row.baseline {
				(future, optimistic)
			} else {
				let baseline = baseline_choices(graph, cert, i, action, false, &c, budget)?;
				let totals = separate_minimum_sums(&baseline, &future, &own_upper, budget)?;
				(totals, optimistic)
			}
		};
		curve::extreme(
			&score.line(&c, &Rat::integer(0))?,
			&total_choices,
			&l,
			&r,
			false,
			budget,
		)?;
		curve::extreme(
			&upper.line(&c, &Rat::integer(0))?,
			&optimistic_choices,
			&l,
			&r,
			true,
			budget,
		)?;
	}
	Ok(())
}

fn verify_state_maxima(
	graph: &Graph,
	cert: &Certificate,
	i: usize,
	budget: &mut Budget,
) -> Result<Rat> {
	let state = &cert.states[i];
	let row = &graph.rows[i];
	let mut sources = vec![
		(&state.gain, Rat::integer(0)),
		(&state.optimistic, Rat::integer(0)),
		(&state.baseline_lower, Rat::integer(0)),
		(&state.baseline_upper, Rat::integer(0)),
		(&state.gap, Rat::integer(0)),
	];
	for action in 0..6 {
		if row.legal[action] {
			sources.push((state.score(action)?, Rat::integer(0)));
			sources.push((state.upper(action)?, Rat::integer(0)));
		}
	}
	let mut worst = Rat::integer(0);
	let mut worst_cost = Rat::integer(0);
	for (l, r) in curve::cells(&sources, budget)? {
		budget.charge(1)?;
		let c = curve::mid(&l, &r)?;
		let mut scores = Vec::new();
		let mut uppers = Vec::new();
		for action in 0..6 {
			if row.legal[action] {
				scores.push(state.score(action)?.line(&c, &Rat::integer(0))?);
				uppers.push(state.upper(action)?.line(&c, &Rat::integer(0))?);
			}
		}
		let gain = state.gain.line(&c, &Rat::integer(0))?;
		let upper = state.optimistic.line(&c, &Rat::integer(0))?;
		let lower = state.baseline_lower.line(&c, &Rat::integer(0))?;
		curve::extreme(&gain, &scores, &l, &r, true, budget)?;
		curve::extreme(&upper, &uppers, &l, &r, true, budget)?;
		ensure!(
			state.gap.line(&c, &Rat::integer(0))? == upper.sub(&lower)?.sub(&gain)?,
			"global gap identity"
		);
		for point in [&l, &r] {
			ensure!(
				state.baseline_lower.value(point)? <= state.baseline_upper.value(point)?,
				"baseline interval inversion"
			);
			let gap = state.gap.value(point)?;
			if gap > worst || (gap == worst && *point < worst_cost) {
				worst = gap;
				worst_cost = point.clone();
			}
		}
	}
	ensure!(
		state.claimed_maximum == (worst.clone(), worst_cost),
		"claimed whole-domain maximum differs"
	);
	Ok(worst)
}

pub(super) fn verify(graph: &Graph, raw: &[u8], budget: &mut Budget) -> Result<Certificate> {
	let mut cert = parse(graph, raw, budget)?;
	let mut order: Vec<_> = (0..graph.rows.len()).collect();
	order.sort_by_key(|i| std::cmp::Reverse((graph.rows[*i].tick, *i)));
	for i in order {
		verify_baseline(graph, &cert, i, false, budget)
			.with_context(|| format!("state {i} baseline lower"))?;
		verify_baseline(graph, &cert, i, true, budget)
			.with_context(|| format!("state {i} baseline upper"))?;
		for a in 0..6 {
			if graph.rows[i].legal[a] {
				verify_action(graph, &cert, i, a, budget)
					.with_context(|| format!("state {i} action {a}"))?;
			}
		}
		let maximum = verify_state_maxima(graph, &cert, i, budget)
			.with_context(|| format!("state {i} maxima"))?;
		if maximum > cert.maximum_gap {
			cert.maximum_gap = maximum;
		}
	}
	Ok(cert)
}
