// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Deterministic neural hinge synthesis and exact integer policy compilation.

use super::*;

fn certificate(graph: &Graph, states: &[State], budget: &mut Budget) -> Result<Vec<u8>> {
	let mut records = Vec::new();
	for (index, state) in states.iter().enumerate() {
		budget.charge(1)?;
		let actions: BTreeMap<_, _> = state
			.scores
			.iter()
			.map(|(a, score)| {
				(
					a.to_string(),
					json!({"score":raw_curve(score),
                "optimistic_upper":raw_curve(&state.optimistic_actions[a])}),
				)
			})
			.collect();
		records.push(
			json!({"state":index,"baseline_action":graph.rows[index].baseline,
            "baseline_lower":raw_curve(&state.lower),"baseline_upper":raw_curve(&state.upper),
            "actions":actions,"gain":raw_curve(&state.gain),
            "optimistic_value":raw_curve(&state.optimistic),
            "optimality_gap_upper":raw_curve(&state.gap),
            "gap_max":{"upper":state.maximum.0.text(),"cost":state.maximum.1.text()}}),
		);
	}
	encode(&json!({"states":records}))
}

fn network(
	graph: &Graph,
	states: &[State],
	budget: &mut Budget,
	stats: &mut ConstructionStats,
) -> Result<Vec<u8>> {
	stats.neural_weight_constructions_started += 1;
	let mut coefficients = BTreeMap::new();
	let mut knots = BTreeSet::new();
	for (i, state) in states.iter().enumerate() {
		for (action, curve) in &state.scores {
			for (j, segment) in curve.rows.iter().enumerate() {
				budget.charge(1)?;
				let next = curve
					.rows
					.get(j + 1)
					.map(|r| r.line.m.clone())
					.unwrap_or_else(|| Rat::integer(0));
				let coefficient = next.sub(&segment.line.m)?;
				if coefficient.is_zero() {
					continue;
				}
				ensure!(coefficients.len() < 32768, "constructed sparse weight cap");
				coefficients.insert((i, segment.r.clone(), *action), coefficient);
				knots.insert((i, segment.r.clone()));
				ensure!(knots.len() <= 4096, "constructed hidden unit cap");
			}
		}
	}
	ensure!(
		!knots.is_empty(),
		"ABSTAIN_ZERO_NETWORK: no nonzero global-gain score weights"
	);
	let mut hidden = Vec::new();
	let mut ids = BTreeMap::new();
	for (i, knot) in knots {
		budget.charge(1)?;
		ids.insert((i, knot.clone()), hidden.len());
		hidden.push(json!({"state":i,"state_column":i,"knot":knot.text(),
            "state_weight":"2","cost_weight":"-1","bias":knot.sub(&Rat::integer(2))?.text()}));
	}
	let mut weights: [Vec<(usize, String)>; 6] = std::array::from_fn(|_| Vec::new());
	for ((i, k, a), w) in &coefficients {
		budget.charge(1)?;
		weights[*a].push((ids[&(*i, k.clone())], w.text()));
	}
	let outputs: Vec<_> = weights
		.into_iter()
		.enumerate()
		.map(|(a, mut terms)| {
			terms.sort_by_key(|(i, _)| *i);
			json!({"channel":a,"bias":"0","weights":terms})
		})
		.collect();
	let state_records: Vec<_> = graph.rows.iter().enumerate().map(|(i, row)|
        json!({"state":i,"state_sha256":row.id,"legal":row.legal,"baseline_action":row.baseline})).collect();
	stats.hidden_units = hidden.len();
	stats.nonzero_output_weights = coefficients.len();
	stats.negative_output_weights = coefficients
		.values()
		.filter(|w| **w < Rat::integer(0))
		.count();
	stats.dense_parameters = (graph.rows.len() + 8) * hidden.len() + 6;
	let raw = encode(&json!({"schema":"hepta.rational-global-gain-network.v1",
        "graph_slice_sha256":graph.provenance_sha,"states":state_records,
        "cost_column":graph.rows.len(),"hidden":hidden,"outputs":outputs,
        "semantics":"exact rational total-gain scores; positive ties smallest action; zero maximum baseline",
        "floating_execution_qualified":false,"native_owner_qualified":false}))?;
	stats.neural_weight_constructions_completed += 1;
	Ok(raw)
}

pub(super) fn choose(scores: &BTreeMap<usize, Curve>, baseline: usize, c: &Rat) -> Result<usize> {
	let mut best: Option<(Rat, usize)> = None;
	for (action, curve) in scores {
		let value = curve.value(c)?;
		if best.as_ref().is_none_or(|(old, _)| value > *old) {
			best = Some((value, *action));
		}
	}
	let (maximum, action) = best.context("constructed selector has no actions")?;
	let baseline_value = scores
		.get(&baseline)
		.context("constructed selector baseline missing")?
		.value(c)?;
	ensure!(
		maximum >= Rat::integer(0) && baseline_value >= Rat::integer(0),
		"negative constructed gain"
	);
	if maximum.is_zero() {
		ensure!(
			baseline_value.is_zero(),
			"constructed zero tie misses baseline"
		);
		Ok(baseline)
	} else {
		Ok(action)
	}
}

pub(super) struct Partition {
	pub(super) open: Vec<(Rat, Rat, usize)>,
	pub(super) boundary: Vec<(Rat, usize)>,
	baseline: usize,
}
impl Partition {
	fn document(&self) -> Value {
		let open: Vec<_> = self
			.open
			.iter()
			.map(|(l, r, a)| json!([l.text(), r.text(), a]))
			.collect();
		let boundary: Vec<_> = self
			.boundary
			.iter()
			.map(|(c, a)| json!([c.text(), a]))
			.collect();
		json!({"open_cells":open,"boundary_actions":boundary,"tail_from":"2","tail_action":self.baseline})
	}
}

pub(super) fn partition(
	scores: &BTreeMap<usize, Curve>,
	baseline: usize,
	budget: &mut Budget,
	stats: &mut ConstructionStats,
) -> Result<Partition> {
	let sources: Vec<_> = scores.values().map(|c| (c, Rat::integer(0))).collect();
	let mut open: Vec<(Rat, Rat, usize)> = Vec::new();
	let mut boundaries = BTreeSet::from([Rat::integer(0), Rat::integer(2)]);
	for (left, right) in common_cells(&sources, budget)? {
		let mid = curve::mid(&left, &right)?;
		let lines: Result<Vec<_>> = scores
			.values()
			.map(|c| c.line(&mid, &Rat::integer(0)))
			.collect();
		for (l, r) in refine(&left, &right, &lines?, budget, stats)? {
			budget.charge(1)?;
			let action = choose(scores, baseline, &curve::mid(&l, &r)?)?;
			boundaries.insert(l.clone());
			boundaries.insert(r.clone());
			ensure!(boundaries.len() <= 8192, "constructed policy boundary cap");
			if let Some(previous) = open.last_mut() {
				if previous.2 == action && previous.1 == l {
					previous.1 = r;
					continue;
				}
			}
			open.push((l, r, action));
		}
	}
	let boundary: Result<Vec<_>> = boundaries
		.into_iter()
		.map(|c| {
			budget.charge(1)?;
			let action = choose(scores, baseline, &c)?;
			Ok((c, action))
		})
		.collect();
	Ok(Partition {
		open,
		boundary: boundary?,
		baseline,
	})
}

pub(super) fn integer_cells(
	part: &Partition,
	budget: &mut Budget,
	stats: &mut ConstructionStats,
) -> Result<Vec<[u64; 3]>> {
	let scale = Rat::integer(SCALE as i64);
	let mut atoms = Vec::new();
	for (point, action) in &part.boundary {
		budget.charge(1)?;
		let scaled = point.mul(&scale)?;
		let floor = scaled.floor_nonnegative_u64()?;
		if scaled == Rat::integer(i64::try_from(floor)?) {
			atoms.push([floor, floor, *action as u64]);
		}
	}
	for pair in part.boundary.windows(2) {
		budget.charge(1)?;
		let (l, r) = (&pair[0].0, &pair[1].0);
		let mut matches = part.open.iter().filter(|(x, y, _)| x <= l && r <= y);
		let action = matches.next().context("fine policy cell missing")?.2;
		ensure!(matches.next().is_none(), "fine policy cell overlaps");
		let lo = l
			.q32_floor()?
			.checked_add(1)
			.context("integer lower overflow")?;
		let scaled = r.mul(&scale)?;
		let floor = scaled.floor_nonnegative_u64()?;
		let ceil = floor + u64::from(scaled != Rat::integer(i64::try_from(floor)?));
		let hi = ceil.checked_sub(1).context("integer upper underflow")?;
		if lo <= hi {
			atoms.push([lo, hi, action as u64]);
		}
	}
	stats.integer_atoms += atoms.len();
	ensure!(stats.integer_atoms <= 20000, "constructed integer atom cap");
	atoms.sort();
	let mut next = 0;
	let mut merged: Vec<[u64; 3]> = Vec::new();
	for [lo, hi, action] in atoms {
		budget.charge(1)?;
		ensure!(
			lo == next && lo <= hi && hi <= CAP,
			"constructed integer hole or overlap"
		);
		next = hi + 1;
		if let Some(previous) = merged.last_mut() {
			if previous[2] == action {
				previous[1] = hi;
				continue;
			}
		}
		ensure!(merged.len() < 4096, "constructed integer row cap");
		merged.push([lo, hi, action]);
	}
	ensure!(
		next == CAP + 1
			&& merged.last().context("constructed empty table")?[2] == part.baseline as u64,
		"constructed integer tail coverage"
	);
	stats.integer_cells += merged.len();
	ensure!(
		stats.integer_cells <= 10000,
		"constructed integer total cell cap"
	);
	Ok(merged)
}

pub(super) fn documents(
	graph: &Graph,
	states: &[State],
	historical_proof: &str,
	budget: &mut Budget,
	stats: &mut ConstructionStats,
) -> Result<Constructed> {
	let certificate = certificate(graph, states, budget)?;
	let network = network(graph, states, budget, stats)?;
	stats.decision_compilations_started += 1;
	let mut partitions = BTreeMap::new();
	let mut table_states = Vec::new();
	for (i, state) in states.iter().enumerate() {
		let row = &graph.rows[i];
		let part = partition(&state.scores, row.baseline, budget, stats)?;
		let cells = integer_cells(&part, budget, stats)?;
		partitions.insert(i.to_string(), part.document());
		let branches: Vec<_> = row
			.edges
			.iter()
			.map(|e| {
				json!({"occurrence":e.occurrence,
            "action":e.action,"next":e.next,"fee_q32":e.fee_q32})
			})
			.collect();
		table_states.push(
			json!({"state":i,"id":row.id,"tick":row.tick,"baseline":row.baseline,
            "legal":row.legal,"cells":cells,"branches":branches}),
		);
	}
	let partitions = encode(&json!(partitions))?;
	let table = encode(
		&json!({"schema":"hepta.frozen-global-gain.q32-decision-table.v1",
        "identity":{"graph_sha256":graph.environment_sha,"network_sha256":super::super::sha(&network),
            "policy_sha256":super::super::sha(&partitions),"source_graph_sha256":graph.provenance_sha,
            "prior_whole_domain_proof_sha256":historical_proof},
        "scale":SCALE,"cap":CAP,"states":table_states,"neural_weight_constructions":0,
        "cost_grid_policy_exact":true,"native_execution_qualified":false}),
	)?;
	// neural_weight_constructions=0 is the table phase's fixed schema field.
	// The complete construction receipt above reports the one neural synthesis.
	budget.charge(1)?;
	stats.decision_compilations_completed += 1;
	Ok(Constructed {
		certificate,
		network,
		partitions,
		table,
	})
}
