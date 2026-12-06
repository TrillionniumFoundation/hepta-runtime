// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Join fresh native READ-only policies to fixed rational witnesses and graphs.
//!
//! Current encoder/state execution and supplied graph arithmetic are separate
//! evidence. This module does not reconstruct graph edges or probability laws
//! from the current semantic kernel, authenticate external sources, or adopt a
//! production model. Fixed root WAIT and state-one READ targets are explicit.

use anyhow::{anyhow, bail, ensure, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::cmp::Ordering;
use std::time::{Duration, Instant};

use super::weight_exact_rational::{Budget, Rational, RationalHex};
use super::weight_json_f64::{self, Comparison};
use super::weight_semantic::core::{
	self,
	policy_inspect::{self, NativePolicyRow},
};
use super::{weight_ndu_graph, weight_readsafe_certificate};

pub(crate) const PROFILE: &str = "hepta.readsafe192.native-policy-frozen-graph-join.v1";
pub(crate) const MAX_TRACES_BYTES: usize = 256 * 1024;
pub(crate) const MAX_PUBLIC_BYTES: usize = 16 * 1024;
const STATES: usize = 192;

pub(crate) struct Inputs<'a> {
	pub original: &'a [u8],
	pub candidate: &'a [u8],
	pub public: &'a [u8],
	pub traces: &'a [u8],
	pub read: &'a [u8],
	pub graphs: [&'a [u8]; 2],
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Pins {
	pub original_sha256: String,
	pub candidate_sha256: String,
	pub public_sha256: String,
	pub traces_sha256: String,
	pub read_sha256: String,
	pub graph_request_sha256: [String; 2],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Traces {
	world_id: String,
	traces: Vec<core::Trace>,
}

fn text<'a>(value: &'a Value, field: &str) -> Result<&'a str> {
	value
		.get(field)
		.and_then(Value::as_str)
		.ok_or_else(|| anyhow!("READ join required string field missing"))
}

fn require_true(value: &Value, field: &str) -> Result<()> {
	ensure!(
		value.get(field).and_then(Value::as_bool) == Some(true),
		"READ join required proof gate did not pass"
	);
	Ok(())
}

fn parse(raw: &[u8]) -> Result<Value> {
	super::rea_evidence::parse_unique_json(raw)
		.map_err(|_| anyhow!("READ join JSON is invalid or has duplicate fields"))
}

fn check_hash(raw: &[u8], expected: &str, maximum: usize) -> Result<()> {
	ensure!(
		!raw.is_empty()
			&& raw.len() <= maximum
			&& super::weight_config::valid_sha256(expected)
			&& weight_json_f64::digest(raw) == expected,
		"READ join complete input identity or extent mismatch"
	);
	Ok(())
}

fn hex_words(words: &[u64]) -> String {
	words
		.iter()
		.flat_map(|word| word.to_le_bytes())
		.map(|byte| format!("{byte:02x}"))
		.collect()
}

fn native_rows(
	checkpoint: &[u8],
	input: &Inputs<'_>,
	pins: &Pins,
	traces: &Traces,
	expected_checkpoint: &str,
	deadline: Instant,
) -> Result<Vec<NativePolicyRow>> {
	let checkpoint_json = std::str::from_utf8(checkpoint)
		.map_err(|_| anyhow!("READ join checkpoint is not UTF-8"))?;
	let public_json = std::str::from_utf8(input.public)
		.map_err(|_| anyhow!("READ join public bytes are not UTF-8"))?;
	let mut rows = Vec::with_capacity(STATES);
	for batch in traces.traces.chunks(128) {
		let request = core::ReplayParams {
			profile: policy_inspect::PROFILE.into(),
			checkpoint_json: checkpoint_json.into(),
			expected_checkpoint_sha256: expected_checkpoint.into(),
			public_json: public_json.into(),
			expected_public_sha256: pins.public_sha256.clone(),
			traces: batch.to_vec(),
		};
		let inspected = policy_inspect::inspect_until(&request, deadline)?;
		ensure!(
			inspected.encoder_evaluations_completed == batch.len()
				&& !inspected.teacher_program_reexecuted,
			"READ join native inspection did not execute its fixed policy-only batch"
		);
		rows.extend(inspected.rows);
	}
	ensure!(
		rows.len() == STATES
			&& rows
				.iter()
				.enumerate()
				.all(|(index, row)| row.source_row as usize == index),
		"READ join native row identity mismatch"
	);
	Ok(rows)
}

fn bind_graph(
	request: &Value,
	law: &str,
	traces: &Traces,
	pins: &Pins,
	original: &[NativePolicyRow],
	candidate: &[NativePolicyRow],
) -> Result<()> {
	ensure!(
		text(request, "law")? == law
			&& text(request, "world_id")? == traces.world_id
			&& text(request, "public_sha256")? == pins.public_sha256
			&& text(request, "original_checkpoint_sha256")? == pins.original_sha256
			&& text(request, "candidate_checkpoint_sha256")? == pins.candidate_sha256,
		"READ join graph model, public, world or law binding differs"
	);
	let rows = request
		.get("rows")
		.and_then(Value::as_array)
		.ok_or_else(|| anyhow!("READ join graph rows missing"))?;
	ensure!(
		rows.len() == STATES,
		"READ join requires the complete fixed 192-state graph"
	);
	for (index, ((row, old), new)) in rows.iter().zip(original).zip(candidate).enumerate() {
		ensure!(
			row["native_state_index"].as_u64() == Some(index as u64)
				&& text(row, "state_key_hex")? == old.state_key_hex
				&& text(row, "state_sha256")? == old.state_sha256
				&& row["legal"] == serde_json::to_value(old.legal)?
				&& row["tick"].as_u64() == Some(old.state.tick as u64)
				&& text(row, "baseline_scores_f64_le_hex")? == old.scores_f64_le_hex
				&& text(row, "candidate_scores_f64_le_hex")? == new.scores_f64_le_hex
				&& row["baseline_action"].as_u64() == Some(old.actual_policy_action as u64)
				&& row["candidate_action"].as_u64() == Some(new.actual_policy_action as u64),
			"READ join supplied graph state, legal mask or actual policy words differ from current native execution"
		);
	}
	Ok(())
}

fn safe_masks(result: &Value) -> Result<Vec<[bool; 6]>> {
	let masks: Vec<[bool; 6]> = serde_json::from_value(
		result
			.get("sufficient_safe_action_masks_all_costs")
			.ok_or_else(|| anyhow!("READ join sufficient-action masks missing"))?
			.clone(),
	)
	.map_err(|_| anyhow!("READ join sufficient-action mask shape refused"))?;
	ensure!(
		masks.len() == STATES,
		"READ join sufficient-action coverage differs"
	);
	Ok(masks)
}

fn sum_abs(values: &[Rational], budget: &mut Budget) -> Result<Rational> {
	let mut result = Rational::integer(0);
	for value in values {
		result = result.add(&value.absolute(), budget)?;
	}
	Ok(result)
}

fn error_bound(norm: &Rational, budget: &mut Budget) -> Result<Rational> {
	ensure!(
		!norm.is_negative(),
		"READ error envelope requires a nonnegative norm"
	);
	let ku = Rational::integer(97).multiply(&Rational::power_of_two(-53, budget)?, budget)?;
	let numerator = ku.multiply(norm, budget)?.add(
		&Rational::integer(97).multiply(&Rational::power_of_two(-1075, budget)?, budget)?,
		budget,
	)?;
	numerator.divide(&Rational::integer(1).subtract(&ku, budget)?, budget)
}

fn dot(a: &[Rational], b: &[Rational], budget: &mut Budget) -> Result<Rational> {
	ensure!(a.len() == b.len(), "READ exact affine dimensions differ");
	let mut result = Rational::integer(0);
	for (a, b) in a.iter().zip(b) {
		result = result.add(&a.multiply(b, budget)?, budget)?;
	}
	Ok(result)
}

fn state_halfspace(
	index: usize,
	row: &NativePolicyRow,
	anchor: &[Rational],
	safe: &[bool; 6],
	epsilon: &Rational,
	baseline_epsilon: &Rational,
	budget: &mut Budget,
) -> Result<Option<([u64; 49], Rational)>> {
	ensure!(
		safe[row.actual_policy_action]
			&& safe
				.iter()
				.zip(row.legal)
				.all(|(safe, legal)| !safe || legal),
		"READ sufficient set lacks its baseline identity action or includes an illegal action"
	);
	let scores = row.score_words.map(f64::from_bits);
	let mut best = None;
	for (index, allowed) in row.legal.iter().enumerate() {
		if index != 2
			&& *allowed
			&& best.is_none_or(|previous: usize| scores[index] > scores[previous])
		{
			best = Some(index);
		}
	}
	let best = best.ok_or_else(|| anyhow!("READ halfspace requires a legal non-READ action"))?;
	let mut force = if !row.legal[2] {
		ensure!(
			safe[best],
			"illegal READ does not leave a verified safe winner"
		);
		None
	} else if safe[2] && !safe[best] {
		Some(true)
	} else if !safe[2] && safe[best] {
		Some(false)
	} else if safe[2] && safe[best] {
		None
	} else {
		bail!("READ-only possible winners are both outside the sufficient set");
	};
	let mut margin = Rational::power_of_two(-40, budget)?;
	if index == 0 {
		ensure!(
			row.legal[2] && best == 1 && row.actual_policy_action == 1 && safe[1],
			"READ fixed root-WAIT premise failed"
		);
		force = Some(false);
	}
	if index == 1 {
		ensure!(
			row.legal[2] && safe[2],
			"READ fixed state-one READ premise failed"
		);
		force = Some(true);
		margin = Rational::power_of_two(-20, budget)?;
	}
	let hidden = row
		.hidden_words
		.iter()
		.map(|word| Rational::binary64(*word, budget))
		.collect::<Result<Vec<_>>>()?;
	let ideal = dot(&hidden, anchor, budget)?;
	let old_native = Rational::binary64(row.score_words[2], budget)?;
	ensure!(
		old_native
			.subtract(&ideal, budget)?
			.absolute()
			.compare(baseline_epsilon, budget)?
			!= Ordering::Greater,
		"READ original native score lies outside its ordered binary64 envelope"
	);
	let Some(force) = force else {
		return Ok(None);
	};
	let best_score = Rational::binary64(row.score_words[best], budget)?;
	let common = epsilon.add(&margin, budget)?;
	let rhs = if force {
		best_score.add(&common, budget)?.subtract(&ideal, budget)?
	} else {
		ideal.add(&common, budget)?.subtract(&best_score, budget)?
	};
	let matrix = row
		.hidden_words
		.map(|word| if force { word } else { word ^ (1_u64 << 63) });
	Ok(Some((matrix, rhs)))
}

fn rebuild_halfspaces(
	read: &Value,
	comparison: &Comparison,
	rows: &[NativePolicyRow],
	masks: [&[[bool; 6]]; 2],
	deadline: Instant,
) -> Result<Value> {
	let mut budget = Budget::until(
		16384,
		4_000_000,
		deadline.min(Instant::now() + Duration::from_secs(15)),
	);
	let anchor = comparison
		.original_read_words
		.iter()
		.map(|word| Rational::binary64(*word, &mut budget))
		.collect::<Result<Vec<_>>>()?;
	let norm = sum_abs(&anchor, &mut budget)?;
	let maximum = norm.add(&Rational::integer(2), &mut budget)?;
	let epsilon = error_bound(&maximum, &mut budget)?;
	let baseline_epsilon = error_bound(&norm, &mut budget)?;
	let finite_max = Rational::binary64(f64::MAX.to_bits(), &mut budget)?;
	ensure!(
		maximum
			.add(&epsilon, &mut budget)?
			.compare(&finite_max, &mut budget)?
			!= Ordering::Greater,
		"READ ordered binary64 sufficient no-overflow condition failed"
	);
	let mut matrix = Vec::new();
	let mut rhs = Vec::new();
	let mut state_rows = Vec::new();
	for (index, row) in rows.iter().enumerate() {
		let safe = std::array::from_fn(|action| masks[0][index][action] && masks[1][index][action]);
		if let Some((a, b)) = state_halfspace(
			index,
			row,
			&anchor,
			&safe,
			&epsilon,
			&baseline_epsilon,
			&mut budget,
		)? {
			state_rows.push(index);
			matrix.extend(a);
			rhs.push(b);
		}
	}
	for (index, coordinate) in anchor.iter().enumerate() {
		for positive in [true, false] {
			let mut a = [0_u64; 49];
			a[index] = if positive {
				1.0_f64.to_bits()
			} else {
				(-1.0_f64).to_bits()
			};
			let b = if positive {
				Rational::integer(-1_000_000).subtract(coordinate, &mut budget)?
			} else {
				coordinate.subtract(&Rational::integer(1_000_000), &mut budget)?
			};
			matrix.extend(a);
			rhs.push(b);
		}
	}
	let supplied: Vec<RationalHex> = serde_json::from_value(
		read.get("original_rhs")
			.ok_or_else(|| anyhow!("READ original RHS missing"))?
			.clone(),
	)
	.map_err(|_| anyhow!("READ original RHS shape refused"))?;
	ensure!(
		read["row_count"].as_u64() == Some(rhs.len() as u64)
			&& supplied.len() == rhs.len()
			&& text(read, "matrix_f64_le_hex")? == hex_words(&matrix),
		"READ matrix does not equal the complete current native/safe-set construction"
	);
	for (given, exact) in supplied.iter().zip(&rhs) {
		ensure!(
			Rational::parse(given, 4096, &mut budget)? == *exact,
			"READ rational RHS differs from current native/safe-set construction"
		);
	}
	Ok(
		json!({"all_states_checked":STATES, "state_halfspaces":state_rows.len(), "state_halfspace_indices":state_rows,
		"admission_halfspaces":98, "ordered_binary64_head_operations":97, "rounding_envelope_exact":epsilon.wire(),
		"original_native_rounding_envelope_exact":baseline_epsilon.wire(), "head_norm_plus_budget_exact":maximum.wire(),
		"matrix_negative_zero_signs_preserved":true, "original_rhs_rebuilt_exactly":true,
		"source_of_safe_masks":"current_rational_recomputation_on_supplied_frozen_graphs",
		"fixed_root_action":1, "fixed_state_one_action":2, "uniform_margin_power_of_two":-40,
		"state_one_margin_power_of_two":-20, "arithmetic_work_units":budget.work_used()}),
	)
}

/// Execute exactly the fixed four batches, then join all finite supplied evidence.
pub(crate) fn evaluate(input: Inputs<'_>, pins: &Pins, outer_end: Instant) -> Result<Value> {
	let started = Instant::now();
	ensure!(
		started < outer_end,
		"READ join deadline expired before admission"
	);
	check_hash(input.public, &pins.public_sha256, MAX_PUBLIC_BYTES)?;
	check_hash(input.traces, &pins.traces_sha256, MAX_TRACES_BYTES)?;
	check_hash(
		input.read,
		&pins.read_sha256,
		weight_readsafe_certificate::MAX_INPUT_BYTES,
	)?;
	for (raw, pin) in input.graphs.iter().zip(&pins.graph_request_sha256) {
		check_hash(raw, pin, weight_ndu_graph::MAX_INPUT_BYTES)?;
	}
	let comparison = weight_json_f64::compare(
		input.original,
		input.candidate,
		&pins.original_sha256,
		&pins.candidate_sha256,
	)?;
	let traces: Traces = serde_json::from_slice(input.traces)
		.map_err(|_| anyhow!("READ join causal trace schema refused"))?;
	ensure!(
		traces.traces.len() == STATES
			&& !traces.world_id.is_empty()
			&& traces.world_id.len() <= 256
			&& traces
				.traces
				.iter()
				.enumerate()
				.all(|(index, t)| t.source_row as usize == index && t.steps.len() <= 6)
			&& traces.traces[0].steps.is_empty()
			&& traces.traces[1].steps.len() == 1
			&& traces.traces[1].steps[0].action == 1
			&& traces.traces[1].steps[0].completion.is_none(),
		"READ join fixed causal trace order or root/state-one target differs"
	);
	let read = parse(input.read)?;
	let graphs = [parse(input.graphs[0])?, parse(input.graphs[1])?];
	ensure!(
		text(&read, "anchor_f64_le_hex")? == comparison.original_read_f64_le_hex
			&& text(&read, "candidate_f64_le_hex")? == comparison.candidate_read_f64_le_hex
			&& read["declared_sources"]["original_checkpoint_sha256"] == pins.original_sha256
			&& read["declared_sources"]["candidate_checkpoint_sha256"] == pins.candidate_sha256,
		"READ certificate does not bind the complete current checkpoint words"
	);
	for (index, graph) in graphs.iter().enumerate() {
		ensure!(
			read["declared_sources"]["ndu_graph_sha256"][index].as_str()
				== Some(text(graph, "legacy_graph_sha256")?),
			"READ certificate and NDU graph identities differ"
		);
	}
	let original = native_rows(
		input.original,
		&input,
		pins,
		&traces,
		&pins.original_sha256,
		outer_end,
	)?;
	let candidate = native_rows(
		input.candidate,
		&input,
		pins,
		&traces,
		&pins.candidate_sha256,
		outer_end,
	)?;
	for (old, new) in original.iter().zip(&candidate) {
		ensure!(
			old.state_key_hex == new.state_key_hex
				&& old.state_sha256 == new.state_sha256
				&& old.legal == new.legal
				&& old.hidden_words == new.hidden_words
				&& old
					.score_words
					.iter()
					.zip(new.score_words)
					.enumerate()
					.all(|(index, (a, b))| index == 2 || *a == b),
			"READ candidate changed a protected actual state, hidden or non-READ score word"
		);
	}
	let mut ndu = Vec::with_capacity(2);
	for (index, law) in ["stored_normalized", "fixed_reference"].iter().enumerate() {
		bind_graph(&graphs[index], law, &traces, pins, &original, &candidate)?;
		let report = weight_ndu_graph::verify_until(
			input.graphs[index],
			&pins.graph_request_sha256[index],
			outer_end,
		)?;
		let mut report = parse(report.as_bytes())?;
		for field in [
			"all_exact_context_witnesses_reproduced",
			"complete_legal_cost_closure_verified",
			"all_context_noninferiority",
			"candidate_in_all_sufficient_safe_sets",
			"root_strict_gain_certified",
		] {
			require_true(&report, field)?;
		}
		report
			.as_object_mut()
			.ok_or_else(|| anyhow!("NDU report object missing"))?
			.remove("wall_seconds_before_serialization");
		ndu.push(report);
	}
	let safe0 = safe_masks(&ndu[0])?;
	let safe1 = safe_masks(&ndu[1])?;
	let rebuilt = rebuild_halfspaces(&read, &comparison, &original, [&safe0, &safe1], outer_end)?;
	let read_report =
		weight_readsafe_certificate::verify_until(input.read, &pins.read_sha256, outer_end)?;
	let mut read_report = parse(read_report.as_bytes())?;
	require_true(
		&read_report,
		"supplied_witnesses_and_serialized_candidate_verified",
	)?;
	read_report
		.as_object_mut()
		.ok_or_else(|| anyhow!("READ certificate report object missing"))?
		.remove("wall_seconds_before_serialization");
	let records: Vec<_> = original.iter().zip(&candidate).map(|(old,new)| json!({
		"source_row":old.source_row, "state":old.state, "state_key_hex":old.state_key_hex, "state_sha256":old.state_sha256,
		"legal":old.legal, "hidden_f64_le_hex":old.hidden_f64_le_hex, "hidden_sha256":old.hidden_sha256,
		"baseline_scores_f64_le_hex":old.scores_f64_le_hex, "candidate_scores_f64_le_hex":new.scores_f64_le_hex,
		"baseline_action":old.actual_policy_action, "candidate_action":new.actual_policy_action})).collect();
	let records_sha = weight_json_f64::digest(&serde_json::to_vec(&records)?);
	let result = json!({"schema":"hepta.readsafe192.native-policy-frozen-graph-join-result.v1", "profile":PROFILE,
		"input_pins":pins, "representation":comparison, "READ_certificate":read_report, "native_halfspace_reconstruction":rebuilt,
		"NDU":ndu, "native_records":records, "native_records_sha256":records_sha,
		"native_encoder_evaluations":384, "native_batches":4, "teacher_evaluations":0, "optimizer_calls":0,
		"current_native_states_hidden_and_both_policy_words_joined":true, "complete_supplied_graph_value_retention_verified":true,
		"READ_original_safe_halfspaces_rebuilt_from_current_native_and_frozen_graph":true,
		"supplied_frozen_graph_milestone_passed":true, "graph_rebuilt_by_current_semantic_kernel":false,
		"physical_probability_law_authenticated":false, "general_NDU_or_market_claimed":false,
		"all_real_initial_costs_claimed":false, "admitted":false, "production_eligible":false,
		"named_core_source_sha256":weight_json_f64::digest(include_bytes!("weight_semantic/lib.rs")),
		"named_inspector_source_sha256":weight_json_f64::digest(include_bytes!("weight_semantic/policy_inspect.rs")),
		"named_contract_sha256":weight_json_f64::digest(include_bytes!("weight_semantic/target_contract.json")),
		"join_source_sha256":weight_json_f64::digest(include_bytes!("weight_readsafe_join.rs"))});
	ensure!(
		serde_json::to_vec(&result)?.len() <= 1024 * 1024,
		"READ join report exceeds 1 MiB"
	);
	ensure!(
		Instant::now() < outer_end,
		"READ join original deadline expired before result publication"
	);
	Ok(result)
}

#[cfg(test)]
#[path = "weight_readsafe_join_tests.rs"]
mod weight_readsafe_join_tests;
