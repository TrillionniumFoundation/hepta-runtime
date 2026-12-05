// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Bounded, exact construction from an admitted graph, without old curves,
//! policy tables, weights, model forwards, or gradients as construction inputs.
//! The caller must still use the separate verifier before any publication.

use super::curve::{self, Curve, Line, Segment};
use super::{Budget, Graph, Rat, CAP, MAX_DOCUMENT, SCALE};
use anyhow::{ensure, Context, Result};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

#[path = "policy_global_q32_construct_emit.rs"]
mod emit;
#[cfg(test)]
#[path = "policy_global_q32_construct_tests.rs"]
mod tests;

#[derive(Default, Serialize)]
pub(in super::super) struct ConstructionStats {
	pub construction_calls_started: u64,
	pub construction_calls_completed: u64,
	pub baseline_lower_states_completed: u64,
	pub baseline_upper_states_completed: u64,
	pub global_gain_states_completed: u64,
	pub optimistic_upper_states_completed: u64,
	pub curves_materialized: u64,
	pub envelope_calls_started: u64,
	pub envelope_calls_completed: u64,
	pub line_pairs_tested: u64,
	pub interior_intersections_inserted: u64,
	pub neural_weight_constructions_started: u64,
	pub neural_weight_constructions_completed: u64,
	pub decision_compilations_started: u64,
	pub decision_compilations_completed: u64,
	pub hidden_units: usize,
	pub nonzero_output_weights: usize,
	pub negative_output_weights: usize,
	pub dense_parameters: usize,
	pub baseline_channels_with_future_gain: usize,
	pub integer_atoms: usize,
	pub integer_cells: usize,
	pub arithmetic_work: u64,
	pub materialized_segments: usize,
}

pub(in super::super) struct Constructed {
	pub certificate: Vec<u8>,
	pub network: Vec<u8>,
	pub partitions: Vec<u8>,
	pub table: Vec<u8>,
}

#[derive(Clone, Copy)]
enum Kind {
	Value,
	Score,
	Gain,
	Gap,
}

struct State {
	lower: Curve,
	upper: Curve,
	scores: BTreeMap<usize, Curve>,
	optimistic_actions: BTreeMap<usize, Curve>,
	gain: Curve,
	optimistic: Curve,
	gap: Curve,
	maximum: (Rat, Rat),
}

fn raw_curve(curve: &Curve) -> Vec<[String; 4]> {
	curve
		.rows
		.iter()
		.map(|r| [r.l.text(), r.r.text(), r.line.b.text(), r.line.m.text()])
		.collect()
}

fn finish_curve(
	rows: Vec<Segment>,
	kind: Kind,
	budget: &mut Budget,
	stats: &mut ConstructionStats,
) -> Result<Curve> {
	let raw: Vec<_> = rows
		.iter()
		.map(|r| [r.l.text(), r.r.text(), r.line.b.text(), r.line.m.text()])
		.collect();
	let (tail, lo, hi, slope) = match kind {
		Kind::Value => (-1, -1, 1, 1),
		Kind::Score => (0, -14, 14, 7),
		Kind::Gain => (0, 0, 2, 7),
		Kind::Gap => (0, 0, 16, 8),
	};
	let value = Curve::parse(&raw, tail, lo, hi, slope, budget)?;
	stats.curves_materialized += 1;
	Ok(value)
}

fn append(rows: &mut Vec<Segment>, l: Rat, r: Rat, line: Line) -> Result<()> {
	ensure!(l < r, "constructed segment is empty");
	if let Some(previous) = rows.last_mut() {
		ensure!(
			previous.r == l && previous.line.value(&l)? == line.value(&l)?,
			"constructed curve discontinuity"
		);
		if previous.line == line {
			previous.r = r;
			return Ok(());
		}
	}
	ensure!(rows.len() < 512, "constructed curve segment cap");
	rows.push(Segment { l, r, line });
	Ok(())
}

fn common_cells(sources: &[(&Curve, Rat)], budget: &mut Budget) -> Result<Vec<(Rat, Rat)>> {
	// Include only actual source knots. Adding an unrelated STOP knot would
	// preserve values but alter the canonical policy boundary document.
	ensure!(
		!sources.is_empty() && sources.len() <= 6,
		"construction source arity"
	);
	let mut knots = BTreeSet::from([Rat::integer(0), Rat::integer(2)]);
	for (source, shift) in sources {
		ensure!(
			*shift >= Rat::integer(0) && *shift <= Rat::integer(1),
			"construction fee domain"
		);
		for row in &source.rows {
			budget.charge(1)?;
			for point in [&row.l, &row.r] {
				let shifted = point.sub(shift)?;
				if shifted > Rat::integer(0) && shifted < Rat::integer(2) {
					ensure!(
						knots.len() < 8192 || knots.contains(&shifted),
						"construction knot cap"
					);
					knots.insert(shifted);
				}
			}
		}
	}
	let points: Vec<_> = knots.into_iter().collect();
	Ok(points
		.windows(2)
		.map(|w| (w[0].clone(), w[1].clone()))
		.collect())
}

fn refine(
	l: &Rat,
	r: &Rat,
	lines: &[Line],
	budget: &mut Budget,
	stats: &mut ConstructionStats,
) -> Result<Vec<(Rat, Rat)>> {
	ensure!(
		!lines.is_empty() && lines.len() <= 12,
		"construction affine arity"
	);
	let mut points = BTreeSet::from([l.clone(), r.clone()]);
	for (i, left) in lines.iter().enumerate() {
		for right in lines.iter().skip(i + 1) {
			budget.charge(1)?;
			stats.line_pairs_tested += 1;
			let difference = left.m.sub(&right.m)?;
			if difference.is_zero() {
				continue;
			}
			let crossing = right.b.sub(&left.b)?.div(&difference)?;
			if crossing > *l && crossing < *r {
				ensure!(
					points.len() < 8192 || points.contains(&crossing),
					"construction crossing cap"
				);
				if points.insert(crossing) {
					stats.interior_intersections_inserted += 1;
				}
			}
		}
	}
	let points: Vec<_> = points.into_iter().collect();
	Ok(points
		.windows(2)
		.map(|w| (w[0].clone(), w[1].clone()))
		.collect())
}

fn append_extreme(
	rows: &mut Vec<Segment>,
	interval: (&Rat, &Rat),
	lines: &[Line],
	upper: bool,
	budget: &mut Budget,
	stats: &mut ConstructionStats,
) -> Result<()> {
	for (l, r) in refine(interval.0, interval.1, lines, budget, stats)? {
		budget.charge(1)?;
		let mid = curve::mid(&l, &r)?;
		let mut index = 0;
		let mut value = lines[0].value(&mid)?;
		for (candidate, line) in lines.iter().enumerate().skip(1) {
			let next = line.value(&mid)?;
			if if upper { next > value } else { next < value } {
				index = candidate;
				value = next;
			}
		}
		curve::extreme(&lines[index], lines, &l, &r, upper, budget)?;
		append(rows, l, r, lines[index].clone())?;
	}
	Ok(())
}

fn envelope(
	sources: &[(&Curve, Rat)],
	corners: Option<&[Vec<Rat>]>,
	upper: bool,
	kind: Kind,
	budget: &mut Budget,
	stats: &mut ConstructionStats,
) -> Result<Curve> {
	stats.envelope_calls_started += 1;
	let mut result = Vec::new();
	for (l, r) in common_cells(sources, budget)? {
		let mid = curve::mid(&l, &r)?;
		let lines: Result<Vec<_>> = sources
			.iter()
			.map(|(c, shift)| c.line(&mid, shift))
			.collect();
		let lines = lines?;
		let choices = match corners {
			Some(vertices) => curve::mixtures(&lines, vertices, budget)?,
			None => lines,
		};
		append_extreme(&mut result, (&l, &r), &choices, upper, budget, stats)?;
	}
	let curve = finish_curve(result, kind, budget, stats)?;
	stats.envelope_calls_completed += 1;
	Ok(curve)
}

fn linear_sum(
	sources: &[(&Curve, i64)],
	kind: Kind,
	budget: &mut Budget,
	stats: &mut ConstructionStats,
) -> Result<Curve> {
	let shifted: Vec<_> = sources.iter().map(|(c, _)| (*c, Rat::integer(0))).collect();
	let mut result = Vec::new();
	for (l, r) in common_cells(&shifted, budget)? {
		budget.charge(1)?;
		let mid = curve::mid(&l, &r)?;
		let mut sum = Line::zero();
		for (source, weight) in sources {
			sum = sum.add(
				&source
					.line(&mid, &Rat::integer(0))?
					.weighted(&Rat::integer(*weight))?,
			)?;
		}
		append(&mut result, l, r, sum)?;
	}
	finish_curve(result, kind, budget, stats)
}

fn zero(budget: &mut Budget, stats: &mut ConstructionStats) -> Result<Curve> {
	finish_curve(
		vec![Segment {
			l: Rat::integer(0),
			r: Rat::integer(2),
			line: Line::zero(),
		}],
		Kind::Score,
		budget,
		stats,
	)
}

fn terminal(
	endpoint: &(Rat, Rat),
	action: usize,
	upper: bool,
	budget: &mut Budget,
	stats: &mut ConstructionStats,
) -> Result<Curve> {
	ensure!(matches!(action, 0 | 4 | 5), "construct terminal action");
	if action == 0 {
		return finish_curve(
			vec![
				Segment {
					l: Rat::integer(0),
					r: Rat::integer(1),
					line: Line {
						b: Rat::integer(0),
						m: Rat::integer(-1),
					},
				},
				Segment {
					l: Rat::integer(1),
					r: Rat::integer(2),
					line: Line {
						b: Rat::integer(-1),
						m: Rat::integer(0),
					},
				},
			],
			Kind::Value,
			budget,
			stats,
		);
	}
	let p = match (action, upper) {
		(4, false) => Rat::integer(1).sub(&endpoint.1)?,
		(4, true) => Rat::integer(1).sub(&endpoint.0)?,
		(5, false) => endpoint.0.clone(),
		(5, true) => endpoint.1.clone(),
		_ => unreachable!(),
	};
	finish_curve(
		vec![Segment {
			l: Rat::integer(0),
			r: Rat::integer(2),
			line: Line {
				b: p.mul(&Rat::integer(2))?.sub(&Rat::integer(1))?,
				m: p.neg(),
			},
		}],
		Kind::Value,
		budget,
		stats,
	)
}

#[derive(Clone, Copy)]
enum Child {
	Lower,
	Upper,
	Gain,
	Optimistic,
}

fn continuation(
	graph: &Graph,
	states: &[Option<State>],
	index: usize,
	action: usize,
	child: Child,
	budget: &mut Budget,
	stats: &mut ConstructionStats,
) -> Result<Curve> {
	ensure!((1..=3).contains(&action), "construct continuation action");
	let row = &graph.rows[index];
	let mut sources = Vec::new();
	for edge in row.edges.iter().filter(|e| e.action == action) {
		let state = states[edge.next]
			.as_ref()
			.context("construct child precedes parent")?;
		let curve = match child {
			Child::Lower => &state.lower,
			Child::Upper => &state.upper,
			Child::Gain => &state.gain,
			Child::Optimistic => &state.optimistic,
		};
		sources.push((curve, edge.fee.clone()));
	}
	let upper = matches!(child, Child::Upper | Child::Optimistic);
	let kind = if matches!(child, Child::Gain) {
		Kind::Gain
	} else {
		Kind::Value
	};
	envelope(
		&sources,
		Some(&row.corners[action - 1]),
		upper,
		kind,
		budget,
		stats,
	)
}

fn state_curves(
	graph: &Graph,
	states: &[Option<State>],
	index: usize,
	budget: &mut Budget,
	stats: &mut ConstructionStats,
) -> Result<State> {
	let row = &graph.rows[index];
	let lower = if matches!(row.baseline, 0 | 4 | 5) {
		terminal(&row.endpoint, row.baseline, false, budget, stats)?
	} else {
		continuation(
			graph,
			states,
			index,
			row.baseline,
			Child::Lower,
			budget,
			stats,
		)?
	};
	stats.baseline_lower_states_completed += 1;
	let upper = if matches!(row.baseline, 0 | 4 | 5) {
		terminal(&row.endpoint, row.baseline, true, budget, stats)?
	} else {
		continuation(
			graph,
			states,
			index,
			row.baseline,
			Child::Upper,
			budget,
			stats,
		)?
	};
	stats.baseline_upper_states_completed += 1;
	let mut scores = BTreeMap::new();
	let mut optimistic_actions = BTreeMap::new();
	for action in 0..6 {
		if !row.legal[action] {
			continue;
		}
		budget.charge(1)?;
		let advantage = if action == row.baseline {
			zero(budget, stats)?
		} else {
			let action_lower = if matches!(action, 0 | 4 | 5) {
				terminal(&row.endpoint, action, false, budget, stats)?
			} else {
				continuation(graph, states, index, action, Child::Lower, budget, stats)?
			};
			linear_sum(
				&[(&action_lower, 1), (&upper, -1)],
				Kind::Score,
				budget,
				stats,
			)?
		};
		let (score, optimistic) = if matches!(action, 0 | 4 | 5) {
			(
				advantage,
				terminal(&row.endpoint, action, true, budget, stats)?,
			)
		} else {
			// This fixed comparison contract has two independent minima.
			// A shared probability vector defines a different, potentially
			// tighter recurrence and requires its own proof and qualification.
			let future = continuation(graph, states, index, action, Child::Gain, budget, stats)?;
			let total = linear_sum(&[(&advantage, 1), (&future, 1)], Kind::Score, budget, stats)?;
			let optimistic = continuation(
				graph,
				states,
				index,
				action,
				Child::Optimistic,
				budget,
				stats,
			)?;
			(total, optimistic)
		};
		scores.insert(action, score);
		optimistic_actions.insert(action, optimistic);
	}
	let base = &scores[&row.baseline];
	for segment in &base.rows {
		for c in [&segment.l, &segment.r] {
			ensure!(
				base.value(c)? >= Rat::integer(0),
				"baseline future gain became negative"
			);
		}
	}
	if base.rows.iter().any(|r| r.line != Line::zero()) {
		stats.baseline_channels_with_future_gain += 1;
	}
	let score_sources: Vec<_> = scores.values().map(|c| (c, Rat::integer(0))).collect();
	let gain = envelope(&score_sources, None, true, Kind::Gain, budget, stats)?;
	stats.global_gain_states_completed += 1;
	let upper_sources: Vec<_> = optimistic_actions
		.values()
		.map(|c| (c, Rat::integer(0)))
		.collect();
	let optimistic = envelope(&upper_sources, None, true, Kind::Value, budget, stats)?;
	stats.optimistic_upper_states_completed += 1;
	let gap = linear_sum(
		&[(&optimistic, 1), (&lower, -1), (&gain, -1)],
		Kind::Gap,
		budget,
		stats,
	)?;
	let mut maximum = (Rat::integer(0), Rat::integer(0));
	for segment in &gap.rows {
		for point in [&segment.l, &segment.r] {
			budget.charge(1)?;
			let value = gap.value(point)?;
			if value > maximum.0 || (value == maximum.0 && *point < maximum.1) {
				maximum = (value, point.clone());
			}
		}
	}
	Ok(State {
		lower,
		upper,
		scores,
		optimistic_actions,
		gain,
		optimistic,
		gap,
		maximum,
	})
}

fn encode(value: &Value) -> Result<Vec<u8>> {
	// serde_json::Map uses BTreeMap with the pinned default feature set.
	// All generated strings are ASCII. This is Python sort_keys compact JSON.
	let mut raw = serde_json::to_vec(value)?;
	raw.push(b'\n');
	ensure!(raw.len() <= MAX_DOCUMENT, "constructed document cap");
	Ok(raw)
}

fn build(
	graph: &Graph,
	historical_proof: &str,
	budget: &mut Budget,
	stats: &mut ConstructionStats,
) -> Result<Constructed> {
	budget.charge(1)?;
	ensure!(
		super::valid_sha(historical_proof),
		"historical provenance SHA format"
	);
	let mut states: Vec<Option<State>> = (0..graph.rows.len()).map(|_| None).collect();
	let mut order: Vec<_> = (0..graph.rows.len()).collect();
	order.sort_by_key(|i| std::cmp::Reverse((graph.rows[*i].tick, *i)));
	for index in order {
		states[index] = Some(
			state_curves(graph, &states, index, budget, stats)
				.with_context(|| format!("native construction state {index}"))?,
		);
	}
	let states: Result<Vec<_>> = states
		.into_iter()
		.map(|s| s.context("constructed state missing"))
		.collect();
	emit::documents(graph, &states?, historical_proof, budget, stats)
}

pub(in super::super) fn construct(
	graph: &Graph,
	historical_proof: &str,
	deadline: Instant,
	stats: &mut ConstructionStats,
) -> Result<Constructed> {
	ensure!(
		stats.construction_calls_started == 0,
		"construction receipt is single use"
	);
	stats.construction_calls_started += 1;
	let mut budget = Budget::new(deadline);
	let result = build(graph, historical_proof, &mut budget, stats);
	// Copy partial accounting even on failure. No candidate is published here.
	stats.arithmetic_work = budget.work;
	stats.materialized_segments = budget.segments;
	if result.is_ok() {
		stats.construction_calls_completed += 1;
	}
	result
}
