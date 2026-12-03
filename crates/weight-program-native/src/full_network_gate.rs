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

//! Full hidden/readout/action/DAG gate over immutable, bound supplied X85.
//! Features are external evidence. No supplied H, logits or candidate policy
//! enters the arithmetic. Original parent-policy binding is checked natively.

use super::{hidden, views, FullGate, FullImage};
use crate::{forward, json as encoding};
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::cmp::Ordering;

const FEATURE_PROFILE: &str = "hepta.renewal.bound-supplied-x85.native-hidden.v1";

fn canonical_trace_parts(
	coefficient: &str,
	exponent: impl std::fmt::Display,
) -> Result<(String, i64)> {
	let exponent = exponent
		.to_string()
		.parse::<i64>()
		.context("canonical value exponent does not fit signed i64")?;
	let (negative, magnitude) = match coefficient.strip_prefix('-') {
		Some(rest) => (true, rest),
		None => (false, coefficient),
	};
	let magnitude = magnitude.strip_prefix("0x").unwrap_or(magnitude);
	ensure!(
		!magnitude.is_empty()
			&& magnitude.len() <= 2048
			&& magnitude.bytes().all(|byte| byte.is_ascii_hexdigit()),
		"bounded hexadecimal exact coefficient required"
	);
	let magnitude = magnitude.trim_start_matches('0').to_ascii_lowercase();
	if magnitude.is_empty() {
		return Ok(("0".into(), 0));
	}
	let low = magnitude
		.chars()
		.last()
		.and_then(|last| last.to_digit(16))
		.context("exact coefficient low digit missing")?;
	ensure!(
		low & 1 == 1,
		"nonzero canonical exact coefficient must be odd"
	);
	Ok((
		if negative {
			format!("-{magnitude}")
		} else {
			magnitude
		},
		exponent,
	))
}

fn hidden_sha(rows: &[[f64; 49]]) -> String {
	let mut raw = Vec::with_capacity(rows.len() * 49 * 8);
	for row in rows {
		for value in row {
			raw.extend(value.to_le_bytes());
		}
	}
	encoding::sha(&raw)
}

pub(super) struct Evidence {
	pub(super) graph: hepta_exact_core::Graph,
	parent_policy: Vec<u8>,
	features: Vec<[f64; 85]>,
	state_sha: String,
	binding: String,
	margin: f64,
}

/// Same-call arithmetic only. No Deserialize implementation, public constructor,
/// caller cache, persistent activation or cross-request reuse is provided.
pub(super) struct PreparedParent {
	evidence: Evidence,
	pub(super) hidden: Vec<[f64; 49]>,
	pub(super) readout: forward::NativeReadout,
	baseline_values: Option<Vec<hepta_exact_core::ExactValue>>,
	parent_sha: String,
	anchor_sha: String,
	gate_request_sha: String,
	strict_family: Option<PreparedStrictFamily>,
}

struct PreparedStrictFamily {
	safe_masks: Vec<u8>,
	required_actions: Vec<Option<u8>>,
	root_lower_bound: hepta_exact_core::ExactValue,
}

impl PreparedParent {
	pub(super) fn graph(&self) -> &hepta_exact_core::Graph {
		&self.evidence.graph
	}

	pub(super) fn compile_safe_improvement(&mut self) -> Result<hepta_exact_core::SafeImprovement> {
		ensure!(
			self.baseline_values.is_none(),
			"parent policy DP already prepared"
		);
		let compiled = self
			.evidence
			.graph
			.compile_safe_improvement(&self.readout.actions, &self.readout.terminal_actions)?;
		self.baseline_values = Some(compiled.baseline_values.clone());
		if let Some(bound) = &compiled.strict_root_gain_lower_bound {
			self.strict_family = Some(PreparedStrictFamily {
				safe_masks: compiled.safe_masks.clone(),
				required_actions: compiled.required_actions.clone(),
				root_lower_bound: bound.clone(),
			});
		}
		Ok(compiled)
	}
}

/// Admission only: no hidden/readout evaluation, policy DP or parameter write.
pub(super) fn admit_evidence(
	parent: &FullImage,
	anchor: &FullImage,
	params: &FullGate,
) -> Result<Evidence> {
	parent.same_family(anchor)?;
	let wire = encoding::unhex(
		&params.graph_wire_hex,
		hepta_exact_core::wire::MAX_INPUT_BYTES,
	)?;
	encoding::bind(&wire, &params.graph_sha256)?;
	let (graph, policies) = hepta_exact_core::wire::decode(&wire)?;
	let n = graph.node_count();
	ensure!(
		n <= forward::MAX_STATES && policies.len() == 1,
		"one original parent policy and bounded complete DAG required"
	);
	ensure!(
		params.state_ids.len() == n && params.state_ids.iter().all(|id| encoding::valid_sha(id)),
		"complete ordered state identities required"
	);
	let mut unique = params.state_ids.clone();
	unique.sort();
	ensure!(
		!unique.windows(2).any(|pair| pair[0] == pair[1]),
		"duplicate state identity"
	);
	let id_parts: Vec<_> = params.state_ids.iter().map(|id| id.as_bytes()).collect();
	let state_sha = encoding::framed_sha("hepta.weight.state-sequence.v1", &id_parts);
	ensure!(
		state_sha == params.state_order_sha256,
		"ordered state identity mismatch"
	);
	let raw = encoding::unhex(&params.feature_f64_le_hex, forward::MAX_STATES * 85 * 8)?;
	encoding::bind(&raw, &params.feature_sha256)?;
	ensure!(raw.len() == n * 85 * 8, "complete fixed X85 rows required");
	let count = (n as u64).to_le_bytes();
	let binding = encoding::framed_sha(
		"hepta.weight.native-full-hidden-x85.v1",
		&[
			FEATURE_PROFILE.as_bytes(),
			parent.model.sha().as_bytes(),
			anchor.model.sha().as_bytes(),
			parent.fixed_identity.as_bytes(),
			params.graph_sha256.as_bytes(),
			state_sha.as_bytes(),
			params.feature_sha256.as_bytes(),
			&count,
		],
	);
	ensure!(
		binding == params.feature_binding_sha256,
		"full feature evidence binding mismatch"
	);
	let margin = encoding::f64_word(&params.minimum_gain_word)?;
	ensure!(
		margin.is_finite() && (0.0..=4.0).contains(&margin),
		"finite strict-gain margin in [0,4] required"
	);

	let mut features = Vec::with_capacity(n);
	for bytes in raw.chunks_exact(85 * 8) {
		let mut row = [0.; 85];
		for (index, word) in bytes.as_chunks::<8>().0.iter().enumerate() {
			row[index] = f64::from_le_bytes(*word);
		}
		ensure!(
			row.iter()
				.all(|value| value.is_finite() && value.abs() <= 8192.),
			"finite bounded fixed X85 row required"
		);
		features.push(row);
	}
	Ok(Evidence {
		graph,
		parent_policy: policies
			.into_iter()
			.next()
			.context("one parent policy required")?,
		features,
		state_sha,
		binding,
		margin,
	})
}

pub(super) fn prepare(
	parent: &FullImage,
	anchor: &FullImage,
	params: &FullGate,
) -> Result<PreparedParent> {
	let evidence = admit_evidence(parent, anchor, params)?;
	let words = views::views(&parent.value)?;
	let hidden = hidden::evaluate_hidden(&words.w1, &words.b1, &evidence.features)?;
	let readout = forward::head_readout(&parent.parameters[1], &hidden, &evidence.graph)?;
	ensure!(
		readout.actions == evidence.parent_policy,
		"graph parent policy differs from the complete native parent model"
	);
	Ok(PreparedParent {
		evidence,
		hidden,
		readout,
		baseline_values: None,
		parent_sha: parent.model.sha().to_owned(),
		anchor_sha: anchor.model.sha().to_owned(),
		gate_request_sha: encoding::sha(&serde_json::to_vec(params)?),
		strict_family: None,
	})
}

pub(super) fn verify(
	parent: &FullImage,
	anchor: &FullImage,
	candidate: &FullImage,
	params: &FullGate,
) -> Result<Value> {
	parent.same_family(candidate)?;
	let prepared = prepare(parent, anchor, params)?;
	verify_prepared(parent, anchor, candidate, params, prepared)
}

pub(super) fn verify_prepared(
	parent: &FullImage,
	anchor: &FullImage,
	candidate: &FullImage,
	params: &FullGate,
	prepared: PreparedParent,
) -> Result<Value> {
	parent.same_family(candidate)?;
	ensure!(
		prepared.parent_sha == parent.model.sha()
			&& prepared.anchor_sha == anchor.model.sha()
			&& prepared.gate_request_sha == encoding::sha(&serde_json::to_vec(params)?),
		"same-call parent arithmetic identity differs"
	);
	let PreparedParent {
		evidence,
		hidden: parent_hidden,
		readout: parent_readout,
		baseline_values,
		strict_family,
		..
	} = prepared;
	let Evidence {
		graph,
		features,
		state_sha,
		binding,
		margin,
		..
	} = evidence;
	let n = graph.node_count();
	let parent_words = views::views(&parent.value)?;
	let candidate_words = views::views(&candidate.value)?;
	// Reuse only activations computed during this call from identical complete
	// trunks. Float equality would erase a changed zero sign, and equality of
	// the editable charge-column view alone would depend on another layer's
	// protected-family contract. Compare every admitted hidden weight and bias.
	let same_hidden_words = parent_words
		.w1
		.iter()
		.flatten()
		.chain(&parent_words.b1)
		.map(|value| value.to_bits())
		.eq(candidate_words
			.w1
			.iter()
			.flatten()
			.chain(&candidate_words.b1)
			.map(|value| value.to_bits()));
	let parent_actions = parent_readout.actions;
	let parent_trace = parent_readout.trace_sha256;
	let candidate_hidden_owned = if same_hidden_words {
		None
	} else {
		Some(hidden::evaluate_hidden(
			&candidate_words.w1,
			&candidate_words.b1,
			&features,
		)?)
	};
	let candidate_hidden = candidate_hidden_owned.as_deref().unwrap_or(&parent_hidden);
	let hidden_forward_rows = if same_hidden_words { n } else { 2 * n };
	let (candidate_actions, candidate_trace) =
		forward::head_actions(&candidate.parameters[1], candidate_hidden, &graph)?;
	if let Some(family) = &strict_family {
		for (index, &action) in candidate_actions.iter().enumerate() {
			ensure!(
				family.safe_masks[index] & (1 << action) != 0
					&& family.required_actions[index].is_none_or(|required| required == action),
				"native candidate action is outside its internally compiled strict family"
			);
		}
	}
	let before = match baseline_values {
		Some(values) => values,
		None => graph.evaluate(&parent_actions)?,
	};
	let after = graph.evaluate(&candidate_actions)?;
	let initial = graph.initial();
	if let Some(family) = &strict_family {
		let actual_gain = after[initial].checked_difference(&before[initial])?;
		ensure!(
			actual_gain.compare_gain(&family.root_lower_bound, 0)? != Ordering::Less,
			"actual root gain is below the internally compiled exact path bound"
		);
	}
	let strict =
		after[initial].compare_gain(&before[initial], margin.to_bits())? == Ordering::Greater;
	let mut negative = Vec::new();
	let mut equal = 0usize;
	let mut positive = 0usize;
	let mut before_value_parts = Vec::with_capacity(n);
	let mut after_value_parts = Vec::with_capacity(n);
	for (index, (p, q)) in before.iter().zip(&after).enumerate() {
		let state_index = (index as u64).to_le_bytes();
		let (pc, pe) = p.canonical_parts()?;
		let (pc, pe) = canonical_trace_parts(&pc, pe)?;
		let (qc, qe) = q.canonical_parts()?;
		let (qc, qe) = canonical_trace_parts(&qc, qe)?;
		before_value_parts.push(encoding::framed_sha(
			"hepta.weight.exact-policy-value-state.v1",
			&[
				&state_index,
				params.state_ids[index].as_bytes(),
				pc.as_bytes(),
				&pe.to_le_bytes(),
			],
		));
		after_value_parts.push(encoding::framed_sha(
			"hepta.weight.exact-policy-value-state.v1",
			&[
				&state_index,
				params.state_ids[index].as_bytes(),
				qc.as_bytes(),
				&qe.to_le_bytes(),
			],
		));
		match q.compare_gain(p, 0)? {
			Ordering::Less => {
				let (coefficient, exponent) = q.checked_difference(p)?.canonical_parts()?;
				negative.push(json!({
					"state_index":index,"state_id":params.state_ids[index],
					"coefficient_hex":coefficient,"exponent":exponent
				}));
			}
			Ordering::Equal => equal += 1,
			Ordering::Greater => positive += 1,
		}
	}
	let before_parts: Vec<_> = before_value_parts
		.iter()
		.map(|part| part.as_bytes())
		.collect();
	let after_parts: Vec<_> = after_value_parts
		.iter()
		.map(|part| part.as_bytes())
		.collect();
	let before_values_sha =
		encoding::framed_sha("hepta.weight.exact-policy-values.v1", &before_parts);
	let after_values_sha =
		encoding::framed_sha("hepta.weight.exact-policy-values.v1", &after_parts);
	let (gain_coefficient, gain_exponent) = after[initial]
		.checked_difference(&before[initial])?
		.canonical_parts()?;
	let (parent_coefficient, parent_exponent) = before[initial].canonical_parts()?;
	let (candidate_coefficient, candidate_exponent) = after[initial].canonical_parts()?;
	let root_relation = match after[initial].compare_gain(&before[initial], 0)? {
		Ordering::Less => "negative",
		Ordering::Equal => "equal",
		Ordering::Greater => "positive",
	};
	let all = negative.is_empty();
	let canonical_zero = candidate_words.charge_words.iter().all(|word| *word == 0);
	let mut report = json!({
		"kind":"f64_native_full_hidden_exact_ndu",
		"accepted":strict && (!params.require_all_states_nondecreasing || all),
		"strict_root_gain":strict,
		"root_relation":root_relation,
		"root_gain":{"coefficient_hex":gain_coefficient,"exponent":gain_exponent},
		"parent_root_value":{"coefficient_hex":parent_coefficient,"exponent":parent_exponent},
		"candidate_root_value":{"coefficient_hex":candidate_coefficient,"exponent":candidate_exponent},
		"all_states_nondecreasing":all,
		"require_all_states_nondecreasing":params.require_all_states_nondecreasing,
		"positive_states":positive,
		"equal_states":equal,
		"negative_states":negative,
		"parent_actions":parent_actions,
		"candidate_actions":candidate_actions,
		"parent_logit_score_trace_sha256":parent_trace,
		"candidate_logit_score_trace_sha256":candidate_trace,
		"parent_exact_values_trace_sha256":before_values_sha,
		"candidate_exact_values_trace_sha256":after_values_sha,
		"exact_value_trace_encoding":"one length-framed state-index-u64-le, state-id-ascii, normalized-signed-odd-coefficient-hex, signed-exponent-i64-le record per state; then a length-framed sequence of lowercase record SHA256 strings",
		"parent_hidden_f64_le_sha256":hidden_sha(&parent_hidden),
		"candidate_hidden_f64_le_sha256":hidden_sha(candidate_hidden),
	});
	let evidence = json!({
		"graph_sha256":params.graph_sha256,
		"feature_sha256":params.feature_sha256,
		"feature_profile":FEATURE_PROFILE,
		"state_order_sha256":state_sha,
		"feature_binding_sha256":binding,
		"feature_binding_session_parent_sha256":parent.model.sha(),
		"feature_binding_anchor_checkpoint_sha256":anchor.model.sha(),
		"fixed_noneditable_model_semantics_sha256":parent.fixed_identity,
		"hidden_forward_profile":hidden::PROFILE,
		"hidden_forward_verified_here":true,
		"full_network_forward_verified_here":true,
		"candidate_actions_from_native_candidate_model":true,
		"hidden_origin_external":false,
		"feature_origin_verified_here":false,
		"physics_feature_construction_verified_here":false,
		"candidate_charge_column_is_canonical_zero":canonical_zero,
		"candidate_conditional_x3_invariance":canonical_zero,
		"candidate_x3_invariance_scope":"fixed other 84 finite bounded features under the checked numeric profile and this exact dot85/tanh path; no claim that wealth/risk state or arbitrary NDU may discard costs",
		"candidate_hidden_reused_from_current_parent":same_hidden_words,
		"hidden_reuse_scope":"same-call X85 and all 48x85 hidden weights plus 48 bias words; exact F64 bits including zero sign; no external or cross-request activation cache",
		"hidden_forwards":hidden_forward_rows,
		"native_hidden_preactivation_words":hidden_forward_rows*48,
		"compatible_tanh_fused_words":hidden_forward_rows*48,
		"discarded_tanh_unfused_diagnostic_words":hidden_forward_rows*48,
		"head_forwards":2*n,
		"exact_policy_evaluations":2,
		"independent_holdout_verified":false,
		"new_worlds_generated":0,
		"model_gradients":0
	});
	if let Some(family) = &strict_family {
		let (coefficient, exponent) = family.root_lower_bound.canonical_parts()?;
		report["internally_compiled_strict_family_membership_verified"] = json!(true);
		report["internally_compiled_strict_root_bound_verified"] = json!(true);
		report["internally_compiled_strict_root_lower_bound"] =
			json!({"coefficient_hex":coefficient,"exponent":exponent});
	}
	report
		.as_object_mut()
		.context("full gate report object required")?
		.extend(
			evidence
				.as_object()
				.context("full gate evidence object required")?
				.clone(),
		);
	Ok(report)
}

#[cfg(test)]
#[path = "full_network_gate_tests.rs"]
mod full_network_gate_tests;
