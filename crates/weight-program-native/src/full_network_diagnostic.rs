// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Bound native Belief readout and exact whole-Q-family diagnostics.
//!
//! The restriction contains every finite Q-only policy on this stored graph.
//! A component copy is a materialized proposal, never an accepted transaction.
//! No supplied hidden states, logits, score caches or value floors enter here.

use super::{budget, hidden, views, FullCheckpoint, FullImage, HEAD_NAME};
use crate::{exact, forward, json as encoding};
use anyhow::{ensure, Context, Result};
use hepta_exact_core::{ExactValue, Graph};
use hepta_wisa_typed_qualification::{rounding, Parameter, Storage};
use serde::Deserialize;
use serde_json::{json, Value};
use std::cmp::Ordering;

const FEATURE_PROFILE: &str = "hepta.renewal.bound-supplied-x85.native-hidden.v1";
const BINDING_DOMAIN: &str = "hepta.weight.native-fixed-b-q-family.x85.v1";

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
	pub graph_wire_hex: String,
	pub graph_sha256: String,
	pub feature_f64_le_hex: String,
	pub feature_sha256: String,
	pub state_ids: Vec<String>,
	pub state_order_sha256: String,
	pub feature_binding_sha256: String,
}

struct AdmittedEvidence {
	graph: Graph,
	baseline_policy: Vec<u8>,
	features: Vec<[f64; 85]>,
	state_sha256: String,
	binding_sha256: String,
}

fn admit_evidence(
	baseline: &FullImage,
	current: &FullImage,
	anchor: &FullImage,
	input: &Evidence,
) -> Result<AdmittedEvidence> {
	let wire = encoding::unhex(
		&input.graph_wire_hex,
		hepta_exact_core::wire::MAX_INPUT_BYTES,
	)?;
	encoding::bind(&wire, &input.graph_sha256)?;
	let (graph, mut policies) = hepta_exact_core::wire::decode(&wire)?;
	let n = graph.node_count();
	ensure!(
		n <= forward::MAX_STATES && policies.len() == 1,
		"one baseline policy and a bounded complete DAG required"
	);
	ensure!(
		input.state_ids.len() == n && input.state_ids.iter().all(|id| encoding::valid_sha(id)),
		"complete ordered state identities required"
	);
	let mut unique = input.state_ids.clone();
	unique.sort();
	ensure!(
		!unique.windows(2).any(|pair| pair[0] == pair[1]),
		"duplicate state identity"
	);
	let parts: Vec<_> = input.state_ids.iter().map(|id| id.as_bytes()).collect();
	let state_sha256 = encoding::framed_sha("hepta.weight.state-sequence.v1", &parts);
	ensure!(
		state_sha256 == input.state_order_sha256,
		"ordered state identity mismatch"
	);
	let raw = encoding::unhex(&input.feature_f64_le_hex, forward::MAX_STATES * 85 * 8)?;
	encoding::bind(&raw, &input.feature_sha256)?;
	ensure!(raw.len() == n * 85 * 8, "complete bound X85 rows required");
	let count = (n as u64).to_le_bytes();
	let binding_sha256 = encoding::framed_sha(
		BINDING_DOMAIN,
		&[
			FEATURE_PROFILE.as_bytes(),
			baseline.model.sha().as_bytes(),
			current.model.sha().as_bytes(),
			anchor.model.sha().as_bytes(),
			current.fixed_identity.as_bytes(),
			input.graph_sha256.as_bytes(),
			state_sha256.as_bytes(),
			input.feature_sha256.as_bytes(),
			&count,
		],
	);
	ensure!(
		binding_sha256 == input.feature_binding_sha256,
		"three-model feature evidence binding mismatch"
	);
	let mut features = Vec::with_capacity(n);
	for bytes in raw.chunks_exact(85 * 8) {
		let mut row = [0.; 85];
		for (index, word) in bytes.as_chunks::<8>().0.iter().enumerate() {
			row[index] = f64::from_le_bytes(*word);
		}
		ensure!(
			row.iter().all(|v| v.is_finite() && v.abs() <= 8192.),
			"finite bounded X85 rows required"
		);
		features.push(row);
	}
	Ok(AdmittedEvidence {
		graph,
		baseline_policy: policies.remove(0),
		features,
		state_sha256,
		binding_sha256,
	})
}

fn exact_value(value: &ExactValue) -> Result<Value> {
	let (coefficient_hex, exponent) = value.canonical_parts()?;
	Ok(json!({"coefficient_hex":coefficient_hex,"exponent":exponent}))
}

fn value_trace(values: &[ExactValue], state_ids: &[String]) -> Result<String> {
	ensure!(
		values.len() == state_ids.len(),
		"complete exact value trace"
	);
	let mut parts = Vec::with_capacity(values.len() * 4);
	for (index, (value, state_id)) in values.iter().zip(state_ids).enumerate() {
		let (coefficient, exponent) = value.canonical_parts()?;
		parts.push((index as u64).to_le_bytes().to_vec());
		parts.push(state_id.as_bytes().to_vec());
		parts.push(coefficient.into_bytes());
		parts.push(i64::from(exponent).to_le_bytes().to_vec());
	}
	let references: Vec<_> = parts.iter().map(Vec::as_slice).collect();
	Ok(encoding::framed_sha(
		"hepta.weight.fixed-b-diagnostic.exact-values.v1",
		&references,
	))
}

fn relation(left: &ExactValue, right: &ExactValue) -> Result<&'static str> {
	Ok(match left.compare_gain(right, 0)? {
		Ordering::Less => "below",
		Ordering::Equal => "equal",
		Ordering::Greater => "above",
	})
}

fn floor_comparison(
	values: &[ExactValue],
	floor: &[ExactValue],
	state_ids: &[String],
	root: usize,
) -> Result<Value> {
	ensure!(
		values.len() == floor.len() && values.len() == state_ids.len(),
		"complete values and baseline floor required"
	);
	let mut below = Vec::new();
	let mut above = 0usize;
	let mut equal = 0usize;
	for (i, (value, baseline)) in values.iter().zip(floor).enumerate() {
		match value.compare_gain(baseline, 0)? {
			Ordering::Less => below.push(i),
			Ordering::Equal => equal += 1,
			Ordering::Greater => above += 1,
		}
	}
	let witness = if let Some(&i) = below.first() {
		json!({"state_index":i,"state_id":state_ids[i],
			"value":exact_value(&values[i])?,"baseline_floor":exact_value(&floor[i])?,
			"difference":exact_value(&values[i].checked_difference(&floor[i])?)?})
	} else {
		Value::Null
	};
	Ok(json!({
		"root_relation_to_baseline":relation(&values[root],&floor[root])?,
		"root_difference_from_baseline":exact_value(&values[root].checked_difference(&floor[root])?)?,
		"below_baseline_state_indices":below,
		"above_baseline_states":above,
		"equal_baseline_states":equal,
		"first_below_baseline_exact_witness":witness
	}))
}

fn words_sha(words: &[u64]) -> String {
	let raw: Vec<_> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
	encoding::sha(&raw)
}

fn component_cost(words: &[u64], anchor: &[u64], start: usize, end: usize) -> Result<Value> {
	ensure!(
		words.len() == 196 && anchor.len() == 196 && start < end && end <= 196,
		"fixed Q or B word range required"
	);
	let p = Parameter::new(
		"component".into(),
		Storage::F64,
		1,
		end - start,
		words[start..end].to_vec(),
	)?;
	let a = Parameter::new(
		"component".into(),
		Storage::F64,
		1,
		end - start,
		anchor[start..end].to_vec(),
	)?;
	exact::scalar(&exact::squared_distance(&[p], &[a])?, 2148)
}

fn component_plan(
	name: &str,
	baseline: &FullImage,
	current: &FullImage,
	anchor: &FullImage,
	baseline_q: bool,
) -> Result<Value> {
	let (q, b) = if baseline_q {
		(baseline, current)
	} else {
		(current, baseline)
	};
	let mut words = q.parameters[1].words()[..147].to_vec();
	words.extend_from_slice(&b.parameters[1].words()[147..]);
	let head = Parameter::new(HEAD_NAME.into(), Storage::F64, 4, 49, words)?;
	let parameters = vec![current.parameters[0].clone(), head];
	let candidate = current.candidate(&parameters)?;
	let (cost, pass) = budget(&candidate.parameters, &anchor.parameters)?;
	let original_center = baseline.parameters[1].words() == anchor.parameters[1].words();
	if original_center {
		// The two disjoint blocks are subsets of the current displacement from
		// the original anchor. This implication is not assumed for other floors.
		ensure!(
			pass,
			"orthogonal original-anchor component subset exceeded budget"
		);
	}
	Ok(json!({
		"name":name,
		"operation":"copy_exact_q147_and_b49_words",
		"q_source_sha256":q.model.sha(),
		"b_source_sha256":b.model.sha(),
		"candidate_checkpoint_sha256":candidate.model.sha(),
		"candidate_checkpoint_hex":encoding::hex(candidate.model.bytes()),
		"candidate_head_f64_le_sha256":words_sha(candidate.parameters[1].words()),
		"complete_model_serialize_readmit_words_verified":true,
		"all_nonhead_words_and_semantics_preserved":true,
		"head_q_anchor_squared_distance":component_cost(candidate.parameters[1].words(),anchor.parameters[1].words(),0,147)?,
		"head_b_anchor_squared_distance":component_cost(candidate.parameters[1].words(),anchor.parameters[1].words(),147,196)?,
		"original_anchor_budget":cost,
		"original_anchor_budget_pass":pass,
		"baseline_head_is_original_anchor":original_center,
		"orthogonal_zero_anchor_subset_theorem_applies":original_center,
		"candidate_hidden_or_head_forwards":0,
		"candidate_policy_evaluations":0,
		"quality_verified":false,
		"accepted":false,
		"outcome":"proposal_only_requires_actual_native_transaction_quality_gate"
	}))
}

pub fn diagnose(
	baseline: FullCheckpoint,
	current: FullCheckpoint,
	anchor: FullCheckpoint,
	evidence: Evidence,
	include_component_plans: bool,
) -> Result<Value> {
	let profile = rounding::check_numeric_profile()?;
	let baseline = FullImage::admit(&baseline)?;
	let current = FullImage::admit(&current)?;
	let anchor = FullImage::admit(&anchor)?;
	baseline.same_family(&current)?;
	current.same_family(&anchor)?;
	ensure!(
		baseline.parameters[0] == current.parameters[0],
		"baseline and current require identical complete trunks including charge column"
	);
	let (baseline_budget, baseline_pass) = budget(&baseline.parameters, &anchor.parameters)?;
	let (current_budget, current_pass) = budget(&current.parameters, &anchor.parameters)?;
	ensure!(
		baseline_pass && current_pass,
		"supplied models exceed original anchor budgets"
	);
	let admitted = admit_evidence(&baseline, &current, &anchor, &evidence)?;
	let graph = &admitted.graph;
	let n = graph.node_count();
	let words = views::views(&current.value)?;
	let hidden = hidden::evaluate_hidden(&words.w1, &words.b1, &admitted.features)?;
	let baseline_readout = forward::head_readout(&baseline.parameters[1], &hidden, graph)?;
	ensure!(
		baseline_readout.actions == admitted.baseline_policy,
		"supplied graph baseline policy differs from native baseline readout"
	);
	let current_readout = forward::head_readout(&current.parameters[1], &hidden, graph)?;
	let mut allowed = Vec::with_capacity(n);
	for (i, &terminal) in current_readout.terminal_actions.iter().enumerate() {
		ensure!(
			[0, 4, 5].contains(&terminal),
			"native terminal winner must be 0, 4 or 5"
		);
		let mask = (graph.action_mask(i)? & 0x0e) | (1 << terminal);
		ensure!(
			mask & (1 << current_readout.actions[i]) != 0,
			"native current policy is outside the fixed-B relaxation"
		);
		allowed.push(mask);
	}
	let baseline_values = graph.evaluate(&baseline_readout.actions)?;
	let current_values = graph.evaluate(&current_readout.actions)?;
	let maximum = graph.maximize(&allowed)?;
	for (value, actual) in maximum.values.iter().zip(&current_values) {
		ensure!(
			value.compare_gain(actual, 0)? != Ordering::Less,
			"restricted Bellman maximum is below its contained current policy"
		);
	}
	let root = graph.initial();
	let root_order = maximum.values[root].compare_gain(&baseline_values[root], 0)?;
	let upper_comparison =
		floor_comparison(&maximum.values, &baseline_values, &evidence.state_ids, root)?;
	let all_state_no_go = maximum
		.values
		.iter()
		.zip(&baseline_values)
		.map(|(a, b)| a.compare_gain(b, 0))
		.collect::<hepta_exact_core::Result<Vec<_>>>()?
		.contains(&Ordering::Less);
	let upper_values = maximum
		.values
		.iter()
		.map(exact_value)
		.collect::<Result<Vec<_>>>()?;
	let terminal_score_words: Vec<_> = current_readout
		.terminal_score_words
		.iter()
		.map(|row| {
			row.iter()
				.map(|word| format!("{word:016x}"))
				.collect::<Vec<_>>()
		})
		.collect();
	let belief_logit_words: Vec<_> = current_readout
		.belief_logit_words
		.iter()
		.map(|word| format!("{word:016x}"))
		.collect();
	let mut component_plans = Vec::new();
	if include_component_plans {
		component_plans.push(component_plan(
			"BASELINE_Q_CURRENT_B",
			&baseline,
			&current,
			&anchor,
			true,
		)?);
		component_plans.push(component_plan(
			"CURRENT_Q_BASELINE_B",
			&baseline,
			&current,
			&anchor,
			false,
		)?);
	}
	let after = rounding::check_numeric_profile()?;
	ensure!(
		after.mxcsr_control == profile.mxcsr_control,
		"diagnostic numerical control drift"
	);
	let hidden_raw: Vec<_> = hidden
		.iter()
		.flatten()
		.flat_map(|v| v.to_le_bytes())
		.collect();
	let mut report = json!({
		"schema":"hepta.weight.native-fixed-b-q-family-diagnostic.v1",
		"status":"CERTIFICATE_COMPUTED",
		"baseline_checkpoint_sha256":baseline.model.sha(),
		"current_checkpoint_sha256":current.model.sha(),
		"original_anchor_checkpoint_sha256":anchor.model.sha(),
		"fixed_noneditable_model_semantics_sha256":current.fixed_identity,
		"same_complete_trunk_verified":true,
		"baseline_budget":baseline_budget,
		"current_budget":current_budget,
		"graph_sha256":evidence.graph_sha256,
		"state_order_sha256":admitted.state_sha256,
		"feature_sha256":evidence.feature_sha256,
		"feature_binding_sha256":admitted.binding_sha256,
		"feature_binding_domain":BINDING_DOMAIN,
		"native_hidden_f64_le_sha256":encoding::sha(&hidden_raw),
		"states":n,"initial_state_index":root,
		"baseline_actions":baseline_readout.actions,
		"current_actions":current_readout.actions,
		"baseline_logit_score_trace_sha256":baseline_readout.trace_sha256,
		"current_logit_score_trace_sha256":current_readout.trace_sha256,
	});
	let certificate = json!({
		"baseline_value_trace_sha256":value_trace(&baseline_values,&evidence.state_ids)?,
		"current_value_trace_sha256":value_trace(&current_values,&evidence.state_ids)?,
		"baseline_root_value":exact_value(&baseline_values[root])?,
		"current_root_value":exact_value(&current_values[root])?,
		"current_vs_baseline":floor_comparison(&current_values,&baseline_values,&evidence.state_ids,root)?,
		"current_belief_logit_words":belief_logit_words,
		"current_terminal_score_words_order_0_4_5":terminal_score_words,
		"current_terminal_winners":current_readout.terminal_actions,
		"allowed_action_masks":allowed,
		"upper_values":upper_values,
		"upper_value_trace_sha256":value_trace(&maximum.values,&evidence.state_ids)?,
		"upper_witness_policy":maximum.actions,
		"upper_optimal_tie_masks":maximum.optimal_masks,
		"upper_vs_baseline":upper_comparison,
		"q_only_root_floor_impossible":root_order==Ordering::Less,
		"q_only_strict_root_improvement_over_baseline_impossible":root_order!=Ordering::Greater,
		"q_only_all_state_baseline_floor_impossible":all_state_no_go,
		"q_family_scope":"all finite Q-only policies with fixed stored non-Q scores, legal masks and dynamics; the relaxation drops all shared-head, parameter and norm restrictions",
		"shared_q147_realizability_proved":false,
		"does_not_exclude_belief_or_representation_edits":true,
	});
	let scope = json!({
		"component_plans":component_plans,
		"work":{"hidden_forward_rows":n,"head_forward_rows":2*n,
			"exact_policy_evaluations":2,"exact_restricted_maximizations":1,
			"restricted_bellman_action_evaluations":allowed.iter().map(|m|m.count_ones() as usize).sum::<usize>(),
			"private_candidate_materializations":if include_component_plans {2}else{0},
			"gradient_steps":0,"optimizer_steps":0,"new_worlds":0},
		"numeric_profile":{"mxcsr_control":after.mxcsr_control,
			"separated_word":format!("{:016x}",after.separated_word),
			"fused_word":format!("{:016x}",after.fused_word),
			"underflow_word":format!("{:016x}",after.underflow_word),
			"tiny_add_word":format!("{:016x}",after.tiny_add_word)},
		"feature_origin_authenticated_here":false,
		"graph_generation_or_law_proved_here":false,
		"independent_new_world_evidence":false,
		"source_modified":false,"source_parameter_writes":0,
		"automatic_rollback_executed":false,"durable_receipt":false,
		"live_pointer_changed":false,"production_eligible":false
	});
	let object = report.as_object_mut().context("diagnostic report object")?;
	object.extend(
		certificate
			.as_object()
			.context("diagnostic certificate object")?
			.clone(),
	);
	object.extend(
		scope
			.as_object()
			.context("diagnostic scope object")?
			.clone(),
	);
	Ok(report)
}

#[cfg(test)]
#[path = "full_network_diagnostic_tests.rs"]
mod full_network_diagnostic_tests;
