// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Finite frozen-graph validation of READ policy edits under clipped Q32 NDU.
//!
//! The supplied transition graph is rehashed, its entire all-origin cost
//! closure is rebuilt, and both policies use the same normalized law boxes.
//! This is not graph reconstruction from a model or an authenticated law. It
//! grants no edit permission and does not change the additive Bellman API.

use anyhow::{bail, Result};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use super::weight_exact_rational::{Budget, Rational, RationalHex};

#[path = "weight_ndu_graph_math.rs"]
mod math;
use math::{advantage, expectation, terminal, terminal_difference, terminal_value, Band, BandWire};

pub const MAX_INPUT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_OUTPUT_BYTES: usize = 128 * 1024;
const PROFILE: &str = "hepta.readsafe.frozen-graph-clipped-q32-shared-law.v1";
const SCALE: u64 = 1_u64 << 32;
const MAX_STATES: usize = 256;
const MAX_CONTEXTS: usize = 4096;
const MAX_WORK: u64 = 50_000_000;
const INTERMEDIATE_BITS: u64 = 65536;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EdgeWire {
	action: u8,
	next_native_state_index: usize,
	fee_f64_le_hex: String,
	fee_q32: u64,
	probability_f64_le_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RowWire {
	native_state_index: usize,
	state_key_hex: String,
	state_sha256: String,
	tick: u8,
	legal: [bool; 6],
	baseline_scores_f64_le_hex: String,
	candidate_scores_f64_le_hex: String,
	baseline_action: u8,
	candidate_action: u8,
	endpoint_f64_le_hex: String,
	branches: Vec<EdgeWire>,
	costs_q32: Vec<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Witness {
	native_state_index: usize,
	cost_q32: u64,
	baseline_value: BandWire,
	candidate_value: BandWire,
	direct_difference: BandWire,
	coupled_difference: Option<BandWire>,
	one_step_advantage: BandWire,
	performance_difference: BandWire,
	delta_intersection: BandWire,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
	schema: String,
	law: String,
	world_id: String,
	public_sha256: String,
	original_checkpoint_sha256: String,
	candidate_checkpoint_sha256: String,
	native_capture_sha256: String,
	legacy_graph_sha256: String,
	expected_witness_source_sha256: String,
	rows: Vec<RowWire>,
	expected_records: Vec<Witness>,
}

struct Edge {
	target: usize,
	fee: u64,
	probability: Band,
}

struct Row {
	baseline: u8,
	candidate: u8,
	posterior: Band,
	groups: [Vec<Edge>; 3],
}

struct Record {
	baseline: Band,
	candidate: Band,
	direct: Band,
	coupled: Option<Band>,
	advantage: Band,
	performance: Band,
	delta: Band,
}

fn digest_shape(text: &str) -> bool {
	text.len() == 64
		&& text
			.bytes()
			.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn request_sha256(raw: &[u8]) -> String {
	Sha256::digest(raw)
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect()
}

fn hex_bytes(text: &str, maximum: usize) -> Result<Vec<u8>> {
	if text.is_empty() || !text.len().is_multiple_of(2) || text.len() / 2 > maximum {
		bail!("NDU hexadecimal extent refused");
	}
	fn digit(value: u8) -> Result<u8> {
		match value {
			b'0'..=b'9' => Ok(value - b'0'),
			b'a'..=b'f' => Ok(value - b'a' + 10),
			_ => bail!("NDU hexadecimal requires canonical lowercase digits"),
		}
	}
	text.as_bytes()
		.chunks_exact(2)
		.map(|x| Ok((digit(x[0])? << 4) | digit(x[1])?))
		.collect()
}

fn words(text: &str, count: usize, budget: &mut Budget) -> Result<(Vec<u64>, Vec<Rational>)> {
	if text.len() != count * 16 {
		bail!("NDU binary64 word extent mismatch");
	}
	let raw = hex_bytes(text, count * 8)?;
	let mut stored = Vec::with_capacity(count);
	let mut exact = Vec::with_capacity(count);
	for bytes in raw.chunks_exact(8) {
		let word = u64::from_le_bytes(
			bytes
				.try_into()
				.map_err(|_| anyhow::anyhow!("NDU word width"))?,
		);
		exact.push(Rational::binary64(word, budget)?);
		stored.push(word);
	}
	Ok((stored, exact))
}

fn probability(text: &str, budget: &mut Budget) -> Result<Band> {
	let (_, values) = words(text, 2, budget)?;
	let band = Band::new(values[0].clone(), values[1].clone(), budget)?;
	if band.lo.is_negative() || band.hi.compare(&Rational::integer(1), budget)? == Ordering::Greater
	{
		bail!("NDU posterior or edge probability outside zero to one");
	}
	Ok(band)
}

fn q32(text: &str, budget: &mut Budget) -> Result<u64> {
	let (words, values) = words(text, 1, budget)?;
	if values[0].is_negative()
		|| values[0].compare(&Rational::integer(1), budget)? == Ordering::Greater
	{
		bail!("NDU fee must be a represented number between zero and one");
	}
	let word = words[0];
	let exponent = ((word >> 52) & 0x7ff) as i32;
	let fraction = word & ((1_u64 << 52) - 1);
	let significand = if exponent == 0 {
		fraction
	} else {
		fraction | (1_u64 << 52)
	};
	let power = if exponent == 0 {
		-1074
	} else {
		exponent - 1075
	} + 32;
	let rounded = if power >= 0 {
		significand
			.checked_shl(power as u32)
			.ok_or_else(|| anyhow::anyhow!("NDU fee shift refused"))?
	} else if power <= -64 {
		0
	} else {
		let shift = (-power) as u32;
		let integral = significand >> shift;
		let remainder = significand & ((1_u64 << shift) - 1);
		let half = 1_u64 << (shift - 1);
		integral + u64::from(remainder > half || (remainder == half && integral & 1 == 1))
	};
	if rounded > SCALE {
		bail!("NDU rounded Q32 fee is outside its domain");
	}
	Ok(rounded)
}

fn winner(scores: &[Rational], legal: &[bool; 6], budget: &mut Budget) -> Result<u8> {
	let mut best = legal
		.iter()
		.position(|x| *x)
		.ok_or_else(|| anyhow::anyhow!("NDU state has no legal action"))?;
	for (action, enabled) in legal.iter().enumerate() {
		if *enabled && scores[action].compare(&scores[best], budget)? == Ordering::Greater {
			best = action;
		}
	}
	Ok(best as u8)
}

fn parse_graph(request: &Request, budget: &mut Budget) -> Result<(Vec<Row>, Vec<usize>)> {
	#[derive(Deserialize)]
	struct StateFacts {
		tick: u8,
		terminal: bool,
	}
	let mut graph = Sha256::new();
	graph.update(b"hepta.fit53.reference-law-full-state-graph.v1\0");
	let mut rows = Vec::with_capacity(request.rows.len());
	let mut keys = BTreeSet::new();
	for (index, source) in request.rows.iter().enumerate() {
		budget.step()?;
		if source.native_state_index != index
			|| source.tick > 6
			|| !source.legal[0]
			|| source.branches.len() > 9
			|| source.costs_q32.is_empty()
			|| source.costs_q32.len() > MAX_CONTEXTS
		{
			bail!("NDU graph row shape or finite tick domain refused");
		}
		let key = hex_bytes(&source.state_key_hex, 8192)?;
		if !digest_shape(&source.state_sha256)
			|| request_sha256(&key) != source.state_sha256
			|| !keys.insert(source.state_sha256.clone())
		{
			bail!("NDU physical state digest mismatch or duplicate state");
		}
		let facts: StateFacts = serde_json::from_slice(&key)
			.map_err(|_| anyhow::anyhow!("NDU state key lacks finite decision facts"))?;
		if facts.tick != source.tick || facts.terminal {
			bail!("NDU supplied tick disagrees with its nonterminal state key");
		}
		let (old_words, old_scores) = words(&source.baseline_scores_f64_le_hex, 6, budget)?;
		let (new_words, new_scores) = words(&source.candidate_scores_f64_le_hex, 6, budget)?;
		if old_words
			.iter()
			.zip(&new_words)
			.enumerate()
			.any(|(a, (old, new))| a != 2 && old != new)
		{
			bail!("NDU READ-only profile requires five protected score words unchanged");
		}
		let baseline = winner(&old_scores, &source.legal, budget)?;
		let candidate = winner(&new_scores, &source.legal, budget)?;
		if source.baseline_action != baseline || source.candidate_action != candidate {
			bail!("NDU declared policy differs from strict-first-legal score selection");
		}
		let posterior = probability(&source.endpoint_f64_le_hex, budget)?;
		let mut groups: [Vec<Edge>; 3] = std::array::from_fn(|_| Vec::new());
		for edge in &source.branches {
			if !(1..=3).contains(&edge.action)
				|| !source.legal[usize::from(edge.action)]
				|| edge.next_native_state_index >= request.rows.len()
				|| request.rows[edge.next_native_state_index].tick <= source.tick
			{
				bail!("NDU edge must be a legal strictly advancing continuation");
			}
			let fee = q32(&edge.fee_f64_le_hex, budget)?;
			if fee != edge.fee_q32 {
				bail!("NDU declared fee differs from exact Q32 ties-to-even conversion");
			}
			let group = &mut groups[usize::from(edge.action - 1)];
			if group.len() >= 3 {
				bail!("NDU continuation has more than three branches");
			}
			group.push(Edge {
				target: edge.next_native_state_index,
				fee,
				probability: probability(&edge.probability_f64_le_hex, budget)?,
			});
		}
		graph.update((index as u64).to_le_bytes());
		graph.update((key.len() as u64).to_le_bytes());
		graph.update(&key);
		graph.update(hex_bytes(&source.endpoint_f64_le_hex, 16)?);
		for (offset, group) in groups.iter().enumerate() {
			if group.is_empty() == source.legal[offset + 1] {
				bail!("NDU graph omits a legal continuation or supplies an illegal one");
			}
			if !group.is_empty() {
				let probabilities: Vec<_> = group.iter().map(|e| e.probability.clone()).collect();
				if expectation(&probabilities, &vec![Band::point(0); group.len()], budget)?
					!= Band::point(0)
				{
					bail!("NDU normalized-law zero identity failed");
				}
			}
			graph.update(((offset + 1) as u64).to_le_bytes());
			graph.update((group.len() as u64).to_le_bytes());
			for edge in source
				.branches
				.iter()
				.filter(|e| usize::from(e.action) == offset + 1)
			{
				graph.update((edge.next_native_state_index as u64).to_le_bytes());
				graph.update(hex_bytes(&edge.probability_f64_le_hex, 16)?);
				graph.update(hex_bytes(&edge.fee_f64_le_hex, 8)?);
			}
		}
		rows.push(Row {
			baseline,
			candidate,
			posterior,
			groups,
		});
	}
	let computed: String = graph
		.finalize()
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect();
	if computed != request.legacy_graph_sha256 {
		bail!("NDU complete supplied graph digest mismatch");
	}
	let mut order: Vec<_> = (0..rows.len()).collect();
	order.sort_by_key(|index| (request.rows[*index].tick, *index));
	Ok((rows, order))
}

fn closure(
	request: &Request,
	rows: &[Row],
	order: &[usize],
	budget: &mut Budget,
) -> Result<Vec<BTreeSet<u64>>> {
	let mut costs = vec![BTreeSet::from([0_u64]); rows.len()];
	let mut total = rows.len();
	for &index in order {
		let own: Vec<_> = costs[index].iter().copied().collect();
		for cost in own {
			for edge in rows[index].groups.iter().flatten() {
				budget.step()?;
				let next = cost
					.checked_add(edge.fee)
					.ok_or_else(|| anyhow::anyhow!("NDU cost overflow"))?;
				if next > 6 * SCALE {
					bail!("NDU all-origin cost closure exceeds six units");
				}
				if !costs[edge.target].contains(&next) {
					if total >= MAX_CONTEXTS {
						bail!("NDU all-origin context count exceeds the fixed bound");
					}
					costs[edge.target].insert(next);
					total += 1;
				}
			}
		}
	}
	for (declared, actual) in request.rows.iter().zip(&costs) {
		if declared
			.costs_q32
			.iter()
			.copied()
			.ne(actual.iter().copied())
		{
			bail!("NDU declared contexts differ from the complete all-origin legal closure");
		}
	}
	Ok(costs)
}

type Table = BTreeMap<(usize, u64), Band>;

fn continuation(group: &[Edge], cost: u64, table: &Table, budget: &mut Budget) -> Result<Band> {
	let probabilities: Vec<_> = group.iter().map(|e| e.probability.clone()).collect();
	let values = group
		.iter()
		.map(|e| {
			table
				.get(&(e.target, cost + e.fee))
				.cloned()
				.ok_or_else(|| anyhow::anyhow!("NDU reverse-tick descendant missing"))
		})
		.collect::<Result<Vec<_>>>()?;
	expectation(&probabilities, &values, budget)
}

fn action_value(
	action: u8,
	cost: u64,
	row: &Row,
	table: &Table,
	budget: &mut Budget,
) -> Result<Band> {
	if cost >= 2 * SCALE {
		Ok(Band::point(-1))
	} else if terminal(action) {
		terminal_value(action, cost, &row.posterior, budget)
	} else {
		continuation(&row.groups[usize::from(action - 1)], cost, table, budget)
	}
}

type Evaluation = (BTreeMap<(usize, u64), Record>, Vec<[bool; 6]>, usize);

fn evaluate(
	request: &Request,
	rows: &[Row],
	order: &[usize],
	costs: &[BTreeSet<u64>],
	budget: &mut Budget,
) -> Result<Evaluation> {
	let mut baseline_values = Table::new();
	let mut candidate_values = Table::new();
	let mut deltas = Table::new();
	let mut records = BTreeMap::new();
	let mut safe: Vec<_> = request.rows.iter().map(|r| r.legal).collect();
	let mut action_records = 0;
	for &index in order.iter().rev() {
		let row = &rows[index];
		for &cost in &costs[index] {
			let mut q: [Option<Band>; 6] = std::array::from_fn(|_| None);
			for (action, enabled) in request.rows[index].legal.iter().enumerate() {
				if *enabled {
					q[action] = Some(action_value(
						action as u8,
						cost,
						row,
						&baseline_values,
						budget,
					)?);
					action_records += 1;
				}
			}
			let baseline = q[usize::from(row.baseline)]
				.clone()
				.ok_or_else(|| anyhow::anyhow!("NDU baseline action has no value"))?;
			let mut selected_advantage = None;
			for (action, value) in q.iter().enumerate() {
				if let Some(value) = value {
					let band = advantage(
						action as u8,
						row.baseline,
						cost,
						&row.posterior,
						value,
						&baseline,
						budget,
					)?;
					safe[index][action] &= !band.lo.is_negative();
					if action == usize::from(row.candidate) {
						selected_advantage = Some(band);
					}
				}
			}
			let selected = selected_advantage
				.ok_or_else(|| anyhow::anyhow!("NDU candidate action has no advantage"))?;
			let candidate = action_value(row.candidate, cost, row, &candidate_values, budget)?;
			let direct = candidate.subtract(&baseline, budget)?;
			let (performance, coupled) = if cost >= 2 * SCALE {
				(Band::point(0), Some(Band::point(0)))
			} else if terminal(row.candidate) {
				let coupled = if terminal(row.baseline) {
					Some(terminal_difference(
						row.candidate,
						row.baseline,
						cost,
						&row.posterior,
						budget,
					)?)
				} else {
					None
				};
				(selected.clone(), coupled)
			} else {
				let future = continuation(
					&row.groups[usize::from(row.candidate - 1)],
					cost,
					&deltas,
					budget,
				)?;
				let coupled = (row.candidate == row.baseline).then(|| future.clone());
				(selected.add(&future, budget)?, coupled)
			};
			let mut delta = direct.intersect(&performance, budget)?;
			if let Some(bound) = &coupled {
				delta = delta.intersect(bound, budget)?;
			}
			let key = (index, cost);
			baseline_values.insert(key, baseline.clone());
			candidate_values.insert(key, candidate.clone());
			deltas.insert(key, delta.clone());
			records.insert(
				key,
				Record {
					baseline,
					candidate,
					direct,
					coupled,
					advantage: selected,
					performance,
					delta,
				},
			);
		}
	}
	for (i, row) in rows.iter().enumerate() {
		if !safe[i][usize::from(row.baseline)] {
			bail!("NDU baseline failed its own all-context identity certificate");
		}
	}
	Ok((records, safe, action_records))
}

fn record_bands(record: &Record) -> [&Band; 6] {
	[
		&record.baseline,
		&record.candidate,
		&record.direct,
		&record.advantage,
		&record.performance,
		&record.delta,
	]
}

fn witness_matches(expected: &Witness, record: &Record, budget: &mut Budget) -> Result<bool> {
	let supplied = [
		&expected.baseline_value,
		&expected.candidate_value,
		&expected.direct_difference,
		&expected.one_step_advantage,
		&expected.performance_difference,
		&expected.delta_intersection,
	];
	let mut matches = true;
	for (wire, actual) in supplied.into_iter().zip(record_bands(record)) {
		matches &= Band::parse(wire, budget)? == *actual;
	}
	let coupled = expected
		.coupled_difference
		.as_ref()
		.map(|b| Band::parse(b, budget))
		.transpose()?;
	Ok(matches && coupled == record.coupled)
}

fn hash_band(digest: &mut Sha256, band: &Band) {
	for value in [&band.lo, &band.hi] {
		let wire = value.wire();
		for text in [wire.numerator_hex, wire.denominator_hex] {
			digest.update((text.len() as u64).to_le_bytes());
			digest.update(text.as_bytes());
		}
	}
}

/// Recompute one frozen law and compare every supplied exact context witness.
pub fn verify(raw: &[u8], expected_request_sha256: &str) -> Result<String> {
	verify_until(
		raw,
		expected_request_sha256,
		Instant::now() + Duration::from_secs(60),
	)
}

/// Preserve the composite owner's original deadline across every sub-proof.
pub(crate) fn verify_until(
	raw: &[u8],
	expected_request_sha256: &str,
	outer_end: Instant,
) -> Result<String> {
	let started = Instant::now();
	if started >= outer_end {
		bail!("proof deadline expired before admission");
	}
	if raw.is_empty()
		|| raw.len() > MAX_INPUT_BYTES
		|| !digest_shape(expected_request_sha256)
		|| request_sha256(raw) != expected_request_sha256
	{
		bail!("NDU request size or SHA256 refused");
	}
	let request: Request =
		serde_json::from_slice(raw).map_err(|_| anyhow::anyhow!("invalid NDU graph JSON"))?;
	if request.schema != PROFILE
		|| !["stored_normalized", "fixed_reference"].contains(&request.law.as_str())
		|| request.world_id.is_empty()
		|| request.world_id.len() > 256
		|| !(1..=MAX_STATES).contains(&request.rows.len())
		|| request.expected_records.is_empty()
		|| request.expected_records.len() > MAX_CONTEXTS
	{
		bail!("NDU graph profile or dimensions refused");
	}
	for pin in [
		&request.public_sha256,
		&request.original_checkpoint_sha256,
		&request.candidate_checkpoint_sha256,
		&request.native_capture_sha256,
		&request.legacy_graph_sha256,
		&request.expected_witness_source_sha256,
	] {
		if !digest_shape(pin) {
			bail!("invalid declared NDU source digest");
		}
	}
	let mut budget = Budget::until(
		INTERMEDIATE_BITS,
		MAX_WORK,
		outer_end.min(started + Duration::from_secs(60)),
	);
	let (rows, order) = parse_graph(&request, &mut budget)?;
	let costs = closure(&request, &rows, &order, &mut budget)?;
	let (records, safe, action_records) = evaluate(&request, &rows, &order, &costs, &mut budget)?;
	if records.len() != request.expected_records.len() {
		bail!("NDU exact witness does not cover the entire cost closure");
	}
	let mut digest = Sha256::new();
	digest.update(b"hepta.readsafe.ndu-rational-context-table.v1\0");
	let mut mismatches = Vec::new();
	let mut mismatch_count = 0;
	let mut nonnegative = true;
	let mut strict_positive = 0;
	let mut strict_negative = 0;
	let mut exact_zero = 0;
	let mut minimum: Option<((usize, u64), Rational)> = None;
	for ((key, record), witness) in records.iter().zip(&request.expected_records) {
		budget.step()?;
		if *key != (witness.native_state_index, witness.cost_q32) {
			bail!("NDU exact witness order or context identity differs");
		}
		if !witness_matches(witness, record, &mut budget)? {
			mismatch_count += 1;
			if mismatches.len() < 16 {
				mismatches.push(*key);
			}
		}
		digest.update((key.0 as u64).to_le_bytes());
		digest.update(key.1.to_le_bytes());
		for band in record_bands(record) {
			hash_band(&mut digest, band);
		}
		digest.update([u8::from(record.coupled.is_some())]);
		if let Some(band) = &record.coupled {
			hash_band(&mut digest, band);
		}
		nonnegative &= !record.delta.lo.is_negative();
		strict_positive += usize::from(
			record
				.delta
				.lo
				.compare(&Rational::integer(0), &mut budget)?
				== Ordering::Greater,
		);
		strict_negative += usize::from(record.delta.hi.is_negative());
		exact_zero += usize::from(record.delta == Band::point(0));
		if match &minimum {
			None => true,
			Some((_, low)) => record.delta.lo.compare(low, &mut budget)? == Ordering::Less,
		} {
			minimum = Some((*key, record.delta.lo.clone()));
		}
	}
	let all_safe = rows
		.iter()
		.enumerate()
		.all(|(i, row)| safe[i][usize::from(row.candidate)]);
	if all_safe && !nonnegative {
		bail!("NDU sufficient-safe-policy induction disagrees with whole-policy enclosure");
	}
	let minimum = minimum.ok_or_else(|| anyhow::anyhow!("NDU context table is empty"))?;
	let root = records
		.get(&(0, 0))
		.ok_or_else(|| anyhow::anyhow!("NDU root context is missing"))?;
	let table_sha: String = digest
		.finalize()
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect();
	let output = serde_json::Value::Object(
		[
			(
				"schema",
				json!("hepta.readsafe.frozen-graph-clipped-q32-result.v1"),
			),
			("profile", json!(PROFILE)),
			("request_sha256", json!(expected_request_sha256)),
			("request_bytes", json!(raw.len())),
			(
				"implementation_source_sha256",
				json!(request_sha256(include_bytes!("weight_ndu_graph.rs"))),
			),
			(
				"math_source_sha256",
				json!(request_sha256(include_bytes!("weight_ndu_graph_math.rs"))),
			),
			(
				"arithmetic_source_sha256",
				json!(request_sha256(include_bytes!("weight_exact_rational.rs"))),
			),
			("law", json!(request.law)),
			("world_id", json!(request.world_id)),
			("declared_public_sha256", json!(request.public_sha256)),
			(
				"declared_original_checkpoint_sha256",
				json!(request.original_checkpoint_sha256),
			),
			(
				"declared_candidate_checkpoint_sha256",
				json!(request.candidate_checkpoint_sha256),
			),
			(
				"declared_native_capture_sha256",
				json!(request.native_capture_sha256),
			),
			(
				"declared_expected_witness_source_sha256",
				json!(request.expected_witness_source_sha256),
			),
			(
				"supplied_legacy_graph_sha256_recomputed",
				json!(request.legacy_graph_sha256),
			),
			("states", json!(rows.len())),
			("all_origin_cost_contexts", json!(records.len())),
			("legal_baseline_Q_records", json!(action_records)),
			("complete_legal_cost_closure_verified", json!(true)),
			("exact_witness_mismatches", json!(mismatch_count)),
			("first_witness_mismatch_contexts", json!(mismatches)),
			(
				"all_exact_context_witnesses_reproduced",
				json!(mismatch_count == 0),
			),
			("exact_context_table_sha256", json!(table_sha)),
			("all_context_noninferiority", json!(nonnegative)),
			("strictly_positive_contexts", json!(strict_positive)),
			("strictly_negative_contexts", json!(strict_negative)),
			("exact_zero_contexts", json!(exact_zero)),
			("minimum_gain_lower_context", json!(minimum.0)),
			("minimum_gain_lower_exact", json!(minimum.1.wire())),
			("root_baseline_value", json!(root.baseline.wire())),
			("root_candidate_value", json!(root.candidate.wire())),
			("root_gain", json!(root.delta.wire())),
			(
				"root_strict_gain_certified",
				json!(
					root.delta.lo.compare(&Rational::integer(0), &mut budget)? == Ordering::Greater
				),
			),
			("sufficient_safe_action_masks_all_costs", json!(safe)),
			("candidate_in_all_sufficient_safe_sets", json!(all_safe)),
			("same_law_kernel_used_for_both_policies", json!(true)),
			("independent_robust_lower_difference_claimed", json!(false)),
			("supplied_non_READ_score_words_unchanged", json!(true)),
			("strict_first_legal_policy_selection_verified", json!(true)),
			("graph_rebuilt_by_current_semantic_kernel", json!(false)),
			("physical_state_codec_semantics_verified", json!(false)),
			("native_encoder_and_head_execution_verified", json!(false)),
			("source_authenticated", json!(false)),
			("file_writes", json!(0)),
			("neural_forwards", json!(0)),
			("optimizer_calls", json!(0)),
			("general_NDU_or_market_claimed", json!(false)),
			("all_real_initial_costs_claimed", json!(false)),
			("admitted", json!(false)),
			("production_eligible", json!(false)),
			("arithmetic_work_units", json!(budget.work_used())),
			("arithmetic_work_budget", json!(MAX_WORK)),
			("intermediate_integer_bit_budget", json!(INTERMEDIATE_BITS)),
			("cooperative_arithmetic_deadline_seconds", json!(60)),
			(
				"wall_seconds_before_serialization",
				json!(started.elapsed().as_secs_f64()),
			),
		]
		.into_iter()
		.map(|(name, value)| (name.to_owned(), value))
		.collect(),
	);
	let encoded = serde_json::to_string(&output)?;
	if encoded.len() > MAX_OUTPUT_BYTES {
		bail!("NDU result byte budget exceeded");
	}
	budget.step()?;
	Ok(encoded)
}

#[cfg(test)]
#[path = "weight_ndu_graph_tests.rs"]
mod weight_ndu_graph_tests;
