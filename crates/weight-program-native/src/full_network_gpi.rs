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

//! Model-bound sufficient GPI actions; no supplied H, scores, values or teacher.
//! Two native policies are evaluated exactly on the complete supplied graph.
//! This operation neither solves a shared Q147 cell nor accepts a candidate.

use super::{budget, hidden, views, FullCheckpoint, FullImage};
use crate::{forward, json as encoding};
use anyhow::{ensure, Context, Result};
use hepta_exact_core::{ExactValue, GpiPolicySource, Graph};
use hepta_wisa_typed_qualification::rounding::{self, NumericProfile};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;

const MAX_GPI_STATES: usize = 512;
const FEATURE_PROFILE: &str = "hepta.renewal.bound-supplied-x85.native-hidden.v1";
const HEAD_PROFILE: &str = "hepta.renewal.sum49-separated.native-exp.first-index.v1";
const BINDING_DOMAIN: &str = "hepta.weight.native-gpi.x85-models.v1";
const NUMERIC_DOMAIN: &str = "hepta.weight.native-gpi.numeric-profile.v1";

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
	pub graph_wire_hex: String,
	pub graph_sha256: String,
	pub feature_f64_le_hex: String,
	pub feature_sha256: String,
	pub state_ids: Vec<String>,
	pub state_order_sha256: String,
	pub numeric_profile_sha256: String,
	pub feature_binding_sha256: String,
}

struct AdmittedEvidence {
	graph: Graph,
	baseline_policy: Vec<u8>,
	features: Vec<[f64; 85]>,
	state_sha256: String,
	binding_sha256: String,
}

fn numeric_digest(profile: &NumericProfile) -> String {
	encoding::framed_sha(
		NUMERIC_DOMAIN,
		&[
			&u64::from(profile.mxcsr_control).to_le_bytes(),
			&profile.separated_word.to_le_bytes(),
			&profile.fused_word.to_le_bytes(),
			&profile.underflow_word.to_le_bytes(),
			&profile.tiny_add_word.to_le_bytes(),
		],
	)
}

fn admit_evidence(
	baseline: &FullImage,
	component: &FullImage,
	anchor: &FullImage,
	input: &Evidence,
	profile: &NumericProfile,
) -> Result<AdmittedEvidence> {
	let wire = encoding::unhex(
		&input.graph_wire_hex,
		hepta_exact_core::wire::MAX_INPUT_BYTES,
	)?;
	encoding::bind(&wire, &input.graph_sha256)?;
	let (graph, mut policies) = hepta_exact_core::wire::decode(&wire)?;
	let n = graph.node_count();
	ensure!(
		n <= MAX_GPI_STATES && policies.len() == 1,
		"one baseline policy and at most 512 complete graph states required"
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
	let profile_sha = numeric_digest(profile);
	ensure!(
		profile_sha == input.numeric_profile_sha256,
		"native numerical profile binding mismatch"
	);
	let raw = encoding::unhex(&input.feature_f64_le_hex, MAX_GPI_STATES * 85 * 8)?;
	encoding::bind(&raw, &input.feature_sha256)?;
	ensure!(raw.len() == n * 85 * 8, "complete bound X85 rows required");
	let binding_sha256 = encoding::framed_sha(
		BINDING_DOMAIN,
		&[
			FEATURE_PROFILE.as_bytes(),
			HEAD_PROFILE.as_bytes(),
			baseline.model.sha().as_bytes(),
			component.model.sha().as_bytes(),
			anchor.model.sha().as_bytes(),
			component.fixed_identity.as_bytes(),
			input.graph_sha256.as_bytes(),
			state_sha256.as_bytes(),
			input.feature_sha256.as_bytes(),
			profile_sha.as_bytes(),
			&(n as u64).to_le_bytes(),
		],
	);
	ensure!(
		binding_sha256 == input.feature_binding_sha256,
		"three-model GPI evidence binding mismatch"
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

fn exact_vector(values: &[ExactValue]) -> Result<Vec<Value>> {
	values.iter().map(exact_value).collect()
}

fn words_sha(words: &[u64]) -> String {
	let raw: Vec<_> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
	encoding::sha(&raw)
}

/// Equal H with different legal masks cannot be intersected as the same
/// action decision. All other context is common in this admitted operation.
fn same_hidden_and_mask_groups(
	hidden: &[[f64; 49]],
	graph: &Graph,
	safe_fixed_b: &[u8],
) -> Result<(Vec<Value>, bool)> {
	ensure!(
		hidden.len() == graph.node_count() && hidden.len() == safe_fixed_b.len(),
		"complete group input"
	);
	let mut groups: BTreeMap<Vec<u8>, Vec<usize>> = BTreeMap::new();
	for (index, row) in hidden.iter().enumerate() {
		let mut key: Vec<_> = row.iter().flat_map(|v| v.to_le_bytes()).collect();
		key.push(graph.action_mask(index)?);
		groups.entry(key).or_default().push(index);
	}
	let mut report = Vec::new();
	let mut conflict = false;
	for (key, indices) in groups {
		if indices.len() < 2 {
			continue;
		}
		let mut intersection = 0x3f;
		for &index in &indices {
			intersection &= safe_fixed_b[index];
		}
		conflict |= intersection == 0;
		report.push(json!({
			"state_indices":indices,"hidden_f64_le_sha256":encoding::sha(&key[..49*8]),
			"legal_action_mask":key[49*8],"safe_fixed_b_intersection":intersection,
			"empty_intersection":intersection==0,
		}));
	}
	Ok((report, conflict))
}

pub fn compile(
	baseline: FullCheckpoint,
	component: FullCheckpoint,
	anchor: FullCheckpoint,
	evidence: Evidence,
) -> Result<Value> {
	let profile = rounding::check_numeric_profile()?;
	let baseline = FullImage::admit(&baseline)?;
	let component = FullImage::admit(&component)?;
	let anchor = FullImage::admit(&anchor)?;
	baseline.same_family(&component)?;
	component.same_family(&anchor)?;
	ensure!(
		baseline.parameters[0] == component.parameters[0],
		"GPI baseline and component require identical complete trunks including charge column"
	);
	ensure!(
		baseline.parameters[1].words()[147..] == component.parameters[1].words()[147..]
			&& component.parameters[1].words()[147..] == anchor.parameters[1].words()[147..],
		"GPI v1 requires fixed original-anchor B49 words including signed zero"
	);
	let (baseline_budget, baseline_pass) = budget(&baseline.parameters, &anchor.parameters)?;
	let (component_budget, component_pass) = budget(&component.parameters, &anchor.parameters)?;
	ensure!(
		baseline_pass && component_pass,
		"GPI supplied models exceed original anchor budgets"
	);
	let admitted = admit_evidence(&baseline, &component, &anchor, &evidence, &profile)?;
	let graph = &admitted.graph;
	let n = graph.node_count();
	let words = views::views(&component.value)?;
	let hidden = hidden::evaluate_hidden(&words.w1, &words.b1, &admitted.features)?;
	let baseline_readout = forward::head_readout(&baseline.parameters[1], &hidden, graph)?;
	ensure!(
		baseline_readout.actions == admitted.baseline_policy,
		"GPI graph baseline policy differs from native complete-model readout"
	);
	let component_readout = forward::head_readout(&component.parameters[1], &hidden, graph)?;
	ensure!(
		baseline_readout.terminal_actions == component_readout.terminal_actions
			&& baseline_readout.terminal_score_words == component_readout.terminal_score_words
			&& baseline_readout.belief_logit_words == component_readout.belief_logit_words,
		"fixed B and common H did not reproduce identical native terminal words"
	);
	let gpi = graph.compile_gpi(&baseline_readout.actions, &component_readout.actions)?;
	let mut fixed_b_cover = Vec::with_capacity(n);
	let mut safe_fixed_b = Vec::with_capacity(n);
	for (index, &terminal) in baseline_readout.terminal_actions.iter().enumerate() {
		ensure!(
			[0, 4, 5].contains(&terminal),
			"native fixed terminal winner required"
		);
		let cover = (graph.action_mask(index)? & 0x0e) | (1 << terminal);
		ensure!(
			cover & (1 << baseline_readout.actions[index]) != 0
				&& cover & (1 << component_readout.actions[index]) != 0,
			"native policy outside fixed-B whole-Q cover"
		);
		let safe = cover & gpi.safe_masks[index];
		ensure!(
			safe != 0 && safe & (1 << gpi.teacher_actions[index]) != 0,
			"fixed-B GPI winning-policy witness missing"
		);
		fixed_b_cover.push(cover);
		safe_fixed_b.push(safe);
	}
	let (groups, safe_shared_score_excluded) =
		same_hidden_and_mask_groups(&hidden, graph, &safe_fixed_b)?;
	let after = rounding::check_numeric_profile()?;
	ensure!(
		after == profile,
		"GPI numerical control or primitive probe drift"
	);
	let hidden_raw: Vec<_> = hidden
		.iter()
		.flatten()
		.flat_map(|v| v.to_le_bytes())
		.collect();
	let qg: Vec<Vec<Value>> = gpi
		.action_values
		.iter()
		.map(|row| {
			row.iter()
				.map(|value| {
					value
						.as_ref()
						.map(exact_value)
						.transpose()
						.map(|v| v.unwrap_or(Value::Null))
				})
				.collect()
		})
		.collect::<Result<_>>()?;
	let teacher_sources: Vec<_> = gpi
		.teacher_sources
		.iter()
		.map(|s| match s {
			GpiPolicySource::Baseline => "baseline",
			GpiPolicySource::Component => "component",
		})
		.collect();
	let terminal_words: Vec<_> = baseline_readout
		.terminal_score_words
		.iter()
		.map(|row| {
			row.iter()
				.map(|word| format!("{word:016x}"))
				.collect::<Vec<_>>()
		})
		.collect();
	let mut report = json!({
		"schema":"hepta.weight.native-gpi-safe-action-certificate.v1","status":"CERTIFICATE_COMPUTED",
		"baseline_checkpoint_sha256":baseline.model.sha(),"component_checkpoint_sha256":component.model.sha(),
		"original_anchor_checkpoint_sha256":anchor.model.sha(),
		"fixed_noneditable_model_semantics_sha256":component.fixed_identity,
		"same_complete_trunk_verified":true,"fixed_original_anchor_B49_verified":true,
		"baseline_budget":baseline_budget,"component_budget":component_budget,
		"baseline_head_f64_le_sha256":words_sha(baseline.parameters[1].words()),
		"component_head_f64_le_sha256":words_sha(component.parameters[1].words()),
		"original_anchor_head_f64_le_sha256":words_sha(anchor.parameters[1].words()),
		"fixed_b49_f64_le_sha256":words_sha(component.parameters[1].words().get(147..).context("B49")?),
		"graph_sha256":evidence.graph_sha256,"feature_sha256":evidence.feature_sha256,
		"state_ids":evidence.state_ids,"state_order_sha256":admitted.state_sha256,
		"feature_binding_sha256":admitted.binding_sha256,"feature_binding_domain":BINDING_DOMAIN,
		"feature_profile":FEATURE_PROFILE,"head_profile":HEAD_PROFILE,
		"numeric_profile_sha256":numeric_digest(&after),
		"native_hidden_f64_le_sha256":encoding::sha(&hidden_raw),"native_hidden_f64_le_hex":encoding::hex(&hidden_raw),
		"states":n,"initial_state_index":graph.initial(),
		"baseline_actions":baseline_readout.actions,"component_actions":component_readout.actions,
		"baseline_logit_score_trace_sha256":baseline_readout.trace_sha256,
		"component_logit_score_trace_sha256":component_readout.trace_sha256,
	});
	let certificate = json!({
		"baseline_values":exact_vector(&gpi.baseline_values)?,"component_values":exact_vector(&gpi.component_values)?,
		"floor_values":exact_vector(&gpi.floor_values)?,"action_values":qg,
		"safe_action_masks":gpi.safe_masks,"fixed_b_whole_q_action_cover":fixed_b_cover,
		"safe_fixed_b_action_masks":safe_fixed_b,"teacher_actions":gpi.teacher_actions,"teacher_sources":teacher_sources,
		"teacher_value_tie_rule":"component_on_exact_value_tie_not_neural_score_tie",
		"native_score_tie_rule":"first_legal_index",
		"fixed_terminal_winners":baseline_readout.terminal_actions,"terminal_score_words_order_0_4_5":terminal_words,
		"belief_logit_words":baseline_readout.belief_logit_words.iter().map(|w|format!("{w:016x}")).collect::<Vec<_>>(),
		"same_hidden_and_legal_mask_groups":groups,
		"sufficient_safe_family_shared_score_excluded":safe_shared_score_excluded,
		"all_state_floor_abstract_policy_exists":true,"shared_q147_realizability_proved":false,
		"full_value_floor_family_no_go":false,
		"fixed_b_cover_scope":"all legal Q1..3 plus exactly the native first-index terminal winner; no additional STOP",
		"safe_family_scope":"Q_g >= g is sufficient, not necessary, for all-state V >= g",
		"alias_scope":"empty intersection excludes only this sufficient safe family under the common H and same legal mask; different-mask priority compatibility is not checked",
	});
	let scope = json!({
		"work":{"hidden_forward_rows":n,"head_forward_rows":2*n,
			"exact_policy_evaluations":gpi.work.policy_evaluations,
			"policy_selected_action_rows":gpi.work.policy_selected_action_rows,
			"policy_selected_edge_terms":gpi.work.policy_selected_edge_terms,
			"safe_action_rows":gpi.work.safe_action_rows,"safe_edge_terms":gpi.work.safe_edge_terms,
			"gradient_steps":0,"optimizer_steps":0,"new_worlds":0,"candidate_materializations":0},
		"numeric_profile":{"mxcsr_control":after.mxcsr_control,
			"separated_word":format!("{:016x}",after.separated_word),"fused_word":format!("{:016x}",after.fused_word),
			"underflow_word":format!("{:016x}",after.underflow_word),"tiny_add_word":format!("{:016x}",after.tiny_add_word)},
		"feature_origin_authenticated_here":false,"graph_generation_or_law_proved_here":false,
		"independent_new_world_evidence":false,"candidate_quality_verified":false,"accepted":false,
		"source_modified":false,"source_parameter_writes":0,"automatic_rollback_executed":false,
		"durable_receipt":false,"live_pointer_changed":false,"production_eligible":false,
	});
	let object = report.as_object_mut().context("GPI report object")?;
	for section in [certificate, scope] {
		object.extend(section.as_object().context("GPI report section")?.clone());
	}
	ensure!(
		serde_json::to_vec(&report)?.len() <= crate::MAX_OUTPUT_BYTES,
		"complete GPI report exceeds native output bound"
	);
	Ok(report)
}

#[cfg(test)]
#[path = "full_network_gpi_tests.rs"]
mod full_network_gpi_tests;
