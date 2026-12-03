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

//! Cross-stage consistency after one authenticated owner/guarded worker frame.
//! This module does not run QR, neural inference or graph DP, and does not
//! authenticate physical laws or the derivation of supplied linear constraints.

use super::{checked_operation, core_json, diagnostic_exact, digest, Intent, MAX_REPORT};
use anyhow::{bail, ensure, Context, Result};
use hepta_weight_program_native::{
	exact,
	full_network::{composed as native, planner},
	request,
};
use serde_json::{json, Value};
use std::{cmp::Ordering, collections::BTreeSet};

pub(super) const SCHEMA: &str = "hepta.weight.native-plan-transaction.v1";
const FALSE_FLAGS: &[&str] = &[
	"caller_supplied_program_accepted",
	"source_modified",
	"durable_receipt",
	"live_pointer_changed",
	"production_eligible",
	"summary_semantic_derivation_verified",
	"semantic_law_verified",
	"market_objective_verified",
	"NDU_general_verified",
	"exact_nonconvex_global_optimality_verified",
	"feature_origin_verified_here",
	"arbitrary_mid_episode_policy_switching_authorized",
];

fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
	value[key]
		.as_str()
		.with_context(|| format!("composed text missing: {key}"))
}

fn complete_bytes(value: &Value) -> Result<Vec<u8>> {
	let raw = core_json::unhex(text(value, "final_checkpoint_hex")?, MAX_REPORT / 2)?;
	ensure!(
		!raw.is_empty() && value["final_sha256"] == core_json::sha(&raw),
		"composed final bytes differ"
	);
	Ok(raw)
}

fn checked_root_values(gate: &Value, margin_word: &str) -> Result<()> {
	const SCALE: usize = 1074 * 7;
	let parse_exact = |value: &Value| -> Result<_> {
		diagnostic_exact(value)?;
		let coefficient = text(value, "coefficient_hex")?;
		let exponent = value["exponent"]
			.as_i64()
			.context("composed exact exponent")?;
		ensure!(
			(-7518..=16).contains(&exponent),
			"composed root scalar outside six-tick profile"
		);
		let mut integer = exact::scaled(0.)?;
		let one = exact::scaled(f64::from_bits(1))?;
		for chunk in coefficient
			.strip_prefix('-')
			.unwrap_or(coefficient)
			.as_bytes()
			.chunks(16)
		{
			let word = u64::from_str_radix(std::str::from_utf8(chunk)?, 16)?;
			integer = integer
				.checked_shl(chunk.len() * 4)?
				.checked_add(&one.checked_mul_u64(word)?)?;
		}
		integer = integer.checked_shl(usize::try_from(SCALE as i64 + exponent)?)?;
		Ok(if coefficient.starts_with('-') {
			integer.negated()
		} else {
			integer
		})
	};
	let parent = parse_exact(&gate["parent_root_value"])?;
	let candidate = parse_exact(&gate["candidate_root_value"])?;
	let gain = parse_exact(&gate["root_gain"])?;
	ensure!(
		candidate.checked_sub(&parent)? == gain,
		"composed root difference is not candidate minus parent"
	);
	let margin = core_json::f64_word(margin_word)?;
	ensure!(
		(0.0..=4.0).contains(&margin),
		"composed strict margin outside profile"
	);
	let threshold = exact::scaled(margin)?.checked_shl(SCALE - exact::SCALE)?;
	ensure!(
		gate["strict_root_gain"] == (gain > threshold),
		"composed strict gain disagrees with exact values and request margin"
	);
	let relation = match gain.cmp(&exact::scaled(0.)?) {
		Ordering::Less => "negative",
		Ordering::Equal => "equal",
		Ordering::Greater => "positive",
	};
	ensure!(
		gate["root_relation"] == relation,
		"composed root relation differs"
	);
	Ok(())
}

pub(super) fn checked_gate(
	gate: &Value,
	evidence: &Value,
	parent: &Value,
	fixed: &Value,
) -> Result<()> {
	ensure!(
		gate["kind"] == "f64_native_full_hidden_exact_ndu",
		"composed gate family differs"
	);
	for key in [
		"graph_sha256",
		"feature_sha256",
		"state_order_sha256",
		"feature_binding_sha256",
	] {
		ensure!(
			gate[key] == evidence[key],
			"composed gate identity differs: {key}"
		);
	}
	ensure!(
		gate["feature_profile"] == "hepta.renewal.bound-supplied-x85.native-hidden.v1"
			&& gate["feature_binding_session_parent_sha256"] == *parent
			&& gate["feature_binding_anchor_checkpoint_sha256"] == *parent
			&& gate["fixed_noneditable_model_semantics_sha256"] == *fixed
			&& gate["require_all_states_nondecreasing"] == true
			&& gate["hidden_forward_verified_here"] == true
			&& gate["full_network_forward_verified_here"] == true
			&& gate["candidate_actions_from_native_candidate_model"] == true
			&& gate["hidden_origin_external"] == false
			&& gate["feature_origin_verified_here"] == false
			&& gate["physics_feature_construction_verified_here"] == false
			&& gate["independent_holdout_verified"] == false,
		"composed native gate authority or parent binding differs"
	);
	let n = evidence["states"]
		.as_u64()
		.context("composed state count")?;
	ensure!(
		(1..=4096).contains(&n),
		"composed state count outside profile"
	);
	let reuse = gate["candidate_hidden_reused_from_current_parent"]
		.as_bool()
		.context("composed hidden-reuse marker missing")?;
	let hidden_rows = if reuse { n } else { 2 * n };
	ensure!(
		gate["hidden_forwards"] == hidden_rows
			&& gate["head_forwards"] == 2 * n
			&& gate["exact_policy_evaluations"] == 2
			&& gate["native_hidden_preactivation_words"] == hidden_rows * 48
			&& gate["compatible_tanh_fused_words"] == hidden_rows * 48
			&& gate["discarded_tanh_unfused_diagnostic_words"] == hidden_rows * 48
			&& gate["new_worlds_generated"] == 0
			&& gate["model_gradients"] == 0,
		"composed complete forward/DP work counters differ"
	);
	let negative = gate["negative_states"]
		.as_array()
		.context("composed negative states")?;
	let positives = gate["positive_states"]
		.as_u64()
		.context("composed positive count")?;
	let equal = gate["equal_states"]
		.as_u64()
		.context("composed equal count")?;
	ensure!(
		positives <= n && equal <= n && negative.len() as u64 <= n,
		"composed per-state counts outside extent"
	);
	ensure!(
		positives + equal + negative.len() as u64 == n
			&& gate["all_states_nondecreasing"] == negative.is_empty(),
		"composed state partition differs"
	);
	let mut indices = BTreeSet::new();
	for row in negative {
		let index = row["state_index"]
			.as_u64()
			.context("composed negative index")?;
		ensure!(
			index < n && indices.insert(index),
			"composed negative index repeated or outside graph"
		);
		digest(text(row, "state_id")?)?;
		let scalar = json!({"coefficient_hex":row["coefficient_hex"],"exponent":row["exponent"]});
		ensure!(
			diagnostic_exact(&scalar)? == Ordering::Less,
			"composed negative state has nonnegative difference"
		);
	}
	for name in ["parent_actions", "candidate_actions"] {
		let actions = gate[name]
			.as_array()
			.context("composed complete action vector")?;
		ensure!(
			actions.len() as u64 == n && actions.iter().all(|v| v.as_u64().is_some_and(|a| a < 6)),
			"composed action extent or values differ"
		);
	}
	for name in [
		"parent_logit_score_trace_sha256",
		"candidate_logit_score_trace_sha256",
		"parent_exact_values_trace_sha256",
		"candidate_exact_values_trace_sha256",
		"parent_hidden_f64_le_sha256",
		"candidate_hidden_f64_le_sha256",
	] {
		digest(text(gate, name)?)?;
	}
	checked_root_values(gate, text(evidence, "minimum_gain_word")?)?;
	ensure!(
		gate["accepted"] == (gate["strict_root_gain"] == true && negative.is_empty()),
		"composed gate acceptance bypasses complete-state protection"
	);
	Ok(())
}

pub(super) fn checked(
	r: &Value,
	limits: &Value,
	intent: &Intent,
) -> Result<(String, Value, Option<Vec<u8>>)> {
	checked_internal(r, limits, intent, false)
}

/// Only the separate graph-derived operation uses the stricter readiness rule.
/// The legacy conditional route keeps its original semantics and request schema.
pub(super) fn checked_strict(
	r: &Value,
	limits: &Value,
	intent: &Intent,
) -> Result<(String, Value, Option<Vec<u8>>)> {
	checked_internal(r, limits, intent, true)
}

fn checked_internal(
	r: &Value,
	limits: &Value,
	intent: &Intent,
	require_exact_stored_halfspaces: bool,
) -> Result<(String, Value, Option<Vec<u8>>)> {
	ensure!(
		r["schema"] == SCHEMA
			&& r["operation"] == native::OPERATION
			&& r["family"] == "hepta_neuron_f64_charge_column_and_head",
		"composed schema or family differs"
	);
	for key in FALSE_FLAGS {
		ensure!(r[*key] == false, "composed scope exceeded: {key}");
	}
	ensure!(
		r["parent_equals_original_anchor"] == true
			&& r["all_state_floor_required"] == true
			&& r["session_parent_sha256"] == r["anchor_checkpoint_sha256"]
			&& r["optimizer_invocations"] == 1,
		"composed parent/optimizer contract differs"
	);
	let parent = &r["session_parent_sha256"];
	let fixed = &r["fixed_noneditable_model_semantics_sha256"];
	digest(parent.as_str().context("composed parent identity")?)?;
	digest(fixed.as_str().context("composed protected identity")?)?;
	let evidence = &r["gate_identity"];
	let profile = text(r, "planning_profile")?;
	ensure!(
		matches!(
			profile,
			planner::ORIGINAL_TRUNK_PROFILE | planner::ZERO_CHARGE_PROFILE
		),
		"unsupported composed planning representation profile"
	);
	ensure!(evidence["objective_profile"] == native::OBJECTIVE_PROFILE
		&& evidence["planning_profile"] == profile
		&& evidence["require_all_states_nondecreasing"] == true
		&& evidence["probability_renormalization_performed"] == false
		&& evidence["recurrence"] == "terminal stored payoff; otherwise sum of each stored p times (successor value minus that edge fee)",
		"composed objective or floor differs");
	let inspection = &r["inspection"];
	ensure!(
		inspection["schema"] == "hepta.weight.native-inspection.v1"
			&& inspection["family"] == r["family"]
			&& inspection["complete_source_sha256"] == *parent
			&& inspection["fixed_noneditable_model_semantics_sha256"] == *fixed
			&& inspection["serialize_readmit_parameters_identical"] == true
			&& inspection["serialize_readmit_noneditable_semantics_identical"] == true
			&& inspection["hidden_forward_verified_here"] == false,
		"composed inspection identity or scope differs"
	);
	ensure!(
		inspection["parameters"]
			== json!([
				{"name":"charge_column","storage":"F64","shape":[48,1],"words":48,"mapping":"network.w1[row][3]"},
				{"name":"readout","storage":"F64","shape":[4,49],"words":196,"mapping":"network.w2[row][0..48] followed by network.b2[row]"}
			]),
		"composed inspected editable-view mapping differs"
	);
	let serialized = core_json::unhex(
		text(inspection, "serialized_checkpoint_hex")?,
		MAX_REPORT / 2,
	)?;
	ensure!(
		!serialized.is_empty()
			&& inspection["serialized_checkpoint_sha256"] == core_json::sha(&serialized),
		"composed inspected serialization binding differs"
	);
	checked_operation(inspection, limits, intent)?;
	let circuit = &r["circuit"];
	ensure!(circuit["schema"] == "hepta.weight.admitted-neuron-circuit-map.v1"
		&& circuit["complete_checkpoint_sha256"] == *parent
		&& circuit["fixed_noneditable_model_semantics_sha256"] == *fixed
		&& circuit["input_dimensions"] == 85 && circuit["hidden_dimensions"] == 48
		&& circuit["scope"] == "admitted fixed architecture and declared feature-profile roles; not causal circuit discovery"
		&& circuit["declared_input_layout"] == json!([
			{"range":[0,43],"role":"public"},{"range":[43,76],"role":"mass"},{"range":[76,85],"role":"bank"}])
		&& circuit["readout_roles"] == json!([
			{"row":0,"role":"WAIT continuation score","words":49},
			{"row":1,"role":"READ continuation score","words":49},
			{"row":2,"role":"REPAIR continuation score","words":49},
			{"row":3,"role":"sigmoid belief for paired binary submit scores","words":49}])
		&& circuit["feature_producer_execution_authenticated"] == false
		&& circuit["physical_reset_or_financial_call_put_semantics_verified"] == false
		&& circuit["general_ndu_aggregator_verified"] == false, "composed circuit scope differs");
	let plan = &r["planning"];
	ensure!(
		require_exact_stored_halfspaces || plan["numerical_planning"].is_null(),
		"legacy conditional composition cannot claim the private strict P+ profile"
	);
	ensure!(
		plan["schema"] == "hepta.weight.native-plan.v1"
			&& plan["anchor_checkpoint_sha256"] == *parent
			&& plan["requires_session_parent_sha256"] == *parent
			&& plan["fixed_noneditable_model_semantics_sha256"] == *fixed
			&& plan["representation_profile"] == profile
			&& plan["condition"] == profile
			&& plan["problem_sha256"] == evidence["planning_problem_sha256"]
			&& plan["summary_binding_sha256"] == evidence["planning_summary_binding_sha256"]
			&& plan["dimensions"] == 147
			&& plan["rows"]
				.as_u64()
				.is_some_and(|n| (1..=2048).contains(&n)),
		"composed conditional plan identity or extent differs"
	);
	let (_, plan_summary, _) = checked_operation(plan, limits, intent)?;
	let numerical_ready = plan["proposal_ready"]
		.as_bool()
		.context("composed planning readiness")?;
	let exact_halfspaces = plan["stored_candidate_halfspaces"]
		["exact_stored_candidate_satisfies_supplied_halfspaces"]
		== true;
	if require_exact_stored_halfspaces {
		ensure!(
			r["strict_stored_halfspaces_required"] == true
				&& r["strict_stored_halfspaces_pass"] == exact_halfspaces,
			"strict composed readiness omitted actual stored halfspaces"
		);
		let stored = &plan["stored_candidate_halfspaces"];
		if !stored.is_null() {
			let rows = plan["rows"]
				.as_u64()
				.context("strict complete halfspace count")?;
			let negative = stored["negative_rows"]
				.as_array()
				.context("strict negative rows")?;
			let mut seen = BTreeSet::new();
			for row in negative {
				let row = row.as_u64().context("strict negative row index")?;
				ensure!(
					row < rows && seen.insert(row),
					"strict negative row extent or duplicate"
				);
			}
			ensure!(
				stored["rows_verified"] == rows
					&& stored["negative_row_count"] == negative.len()
					&& stored["zero_row_count"].as_u64().is_some_and(|n| n <= rows)
					&& exact_halfspaces == negative.is_empty()
					&& (diagnostic_exact(&stored["minimum_slack"])? != Ordering::Less)
						== negative.is_empty(),
				"strict stored halfspace boolean disagrees with its complete exact slacks"
			);
		}
		if numerical_ready && !exact_halfspaces {
			ensure!(
				r["strict_planning_refusal"]
					== "stored candidate fails one or more internally derived exact halfspaces",
				"strict composed exact-halfspace refusal missing"
			);
		} else {
			ensure!(
				r["strict_planning_refusal"].is_null(),
				"unexpected strict planning refusal"
			);
		}
	}
	let ready = numerical_ready && (!require_exact_stored_halfspaces || exact_halfspaces);
	let accepted = r["accepted"].as_bool().context("composed acceptance")?;
	let bytes = complete_bytes(r)?;
	let mut transaction_summary = Value::Null;
	if !ready {
		ensure!(
			!accepted
				&& r["status"] == "PLANNING_ABSTAINED_PARENT_RETAINED"
				&& r["transaction"].is_null()
				&& r["full_transaction_invocations"] == 0
				&& r["program_sha256"].is_null()
				&& r["planned_candidate_sha256"].is_null()
				&& r["actual_candidate_sha256"].is_null()
				&& r["candidate_identity_join_verified"] == false
				&& r["parent_retained_complete_bytes_verified"] == true
				&& r["transaction_rollback_verified"] == false
				&& r["final_sha256"] == *parent,
			"composed abstention claims an edit or lost the parent"
		);
	} else {
		let tx = &r["transaction"];
		ensure!(
			tx["schema"] == "hepta.weight.native-transaction.v1"
				&& tx["family"] == r["family"]
				&& tx["session_parent_sha256"] == *parent
				&& tx["anchor_checkpoint_sha256"] == *parent
				&& tx["fixed_noneditable_model_semantics_sha256"] == *fixed
				&& tx["accepted"] == accepted
				&& r["full_transaction_invocations"] == 1,
			"composed transaction parent or stage differs"
		);
		let (status, summary, final_bytes) = checked_operation(tx, limits, intent)?;
		transaction_summary = summary;
		ensure!(
			r["status"] == status
				&& final_bytes.as_deref() == Some(bytes.as_slice())
				&& r["final_sha256"] == tx["final_sha256"]
				&& r["final_checkpoint_hex"] == tx["final_checkpoint_hex"]
				&& r["program_sha256"] == plan["program_sha256"]
				&& r["planned_candidate_sha256"] == plan["planned_candidate_sha256"]
				&& r["actual_candidate_sha256"] == tx["candidate_sha256"],
			"composed program/candidate/final identity join differs"
		);
		let joined = !tx["candidate_sha256"].is_null();
		ensure!(
			r["candidate_identity_join_verified"] == joined
				&& (!joined || tx["candidate_sha256"] == plan["planned_candidate_sha256"])
				&& (joined || (!accepted && tx["gate"].is_null())),
			"composed actual candidate was substituted"
		);
		ensure!(
			r["parent_retained_complete_bytes_verified"] == !accepted
				&& r["transaction_rollback_verified"] == !accepted,
			"composed restoration marker differs"
		);
		if !tx["gate"].is_null() {
			checked_gate(&tx["gate"], evidence, parent, fixed)?;
			if profile == planner::ORIGINAL_TRUNK_PROFILE {
				ensure!(
					tx["gate"]["candidate_hidden_reused_from_current_parent"] == true,
					"original-trunk profile changed hidden storage"
				);
			}
		}
		if accepted {
			ensure!(
				tx["gate"]["all_states_nondecreasing"] == true
					&& tx["gate"]["strict_root_gain"] == true,
				"composed accepted without complete value gate"
			);
		}
	}
	let fields = [
		native::OBJECTIVE_PROFILE,
		profile,
		parent.as_str().unwrap(),
		fixed.as_str().unwrap(),
		text(evidence, "planning_summary_binding_sha256")?,
		text(evidence, "planning_problem_sha256")?,
		text(evidence, "graph_sha256")?,
		text(evidence, "feature_sha256")?,
		text(evidence, "state_order_sha256")?,
		text(evidence, "feature_binding_sha256")?,
		text(evidence, "minimum_gain_word")?,
		"require_all_states_nondecreasing=true",
		r["program_sha256"].as_str().unwrap_or(""),
		r["planned_candidate_sha256"].as_str().unwrap_or(""),
	];
	let parts: Vec<_> = fields.iter().map(|v| v.as_bytes()).collect();
	ensure!(
		r["composition_binding_sha256"] == native::binding(&parts),
		"composed complete stage commitment differs"
	);
	Ok((
		text(r, "status")?.to_owned(),
		json!({
			"worker_report_validated":true,"program_accepted":accepted,"composed_status":r["status"],
			"planning_profile":profile,
			"session_parent_sha256":parent,"anchor_checkpoint_sha256":parent,"final_sha256":r["final_sha256"],
			"program_sha256":r["program_sha256"],"planned_candidate_sha256":r["planned_candidate_sha256"],
			"actual_candidate_sha256":r["actual_candidate_sha256"],"composition_binding_sha256":r["composition_binding_sha256"],
			"gate_identity":evidence,"planning":plan_summary,"transaction":transaction_summary,
			"parent_retained_complete_bytes_verified":r["parent_retained_complete_bytes_verified"],
			"transaction_rollback_verified":r["transaction_rollback_verified"],
			"summary_semantic_derivation_verified":false,"semantic_law_verified":false,
			"market_objective_verified":false,"NDU_general_verified":false,
			"owner_recomputed_neural_or_DP":false,"arbitrary_mid_episode_policy_switching_authorized":false,
			"post_read_guard_applied":true,"reported_limits":limits
		}),
		Some(bytes),
	))
}

pub(super) fn check_request(r: &Value, bytes: &[u8], request_sha: &str) -> Result<()> {
	ensure!(
		core_json::sha(bytes) == request_sha,
		"captured composed request SHA differs"
	);
	let request::Request::PlanTransactNeuronCharge244Q147 {
		anchor,
		objective_profile,
		planning_profile,
		summary,
		gate,
	} = request::parse(bytes)?
	else {
		bail!("composed report is detached from its typed request");
	};
	ensure!(
		objective_profile == native::OBJECTIVE_PROFILE && gate.require_all_states_nondecreasing,
		"captured composed objective or all-state requirement differs"
	);
	ensure!(
		matches!(
			planning_profile.as_str(),
			planner::ORIGINAL_TRUNK_PROFILE | planner::ZERO_CHARGE_PROFILE
		) && r["planning_profile"] == planning_profile
			&& r["gate_identity"]["planning_profile"] == planning_profile,
		"captured composed representation profile differs"
	);
	let original = core_json::unhex(
		&anchor.bytes_hex,
		hepta_weight_program_native::admission::MAX_CHECKPOINT_BYTES,
	)?;
	ensure!(
		core_json::sha(&original) == anchor.sha256
			&& r["anchor_checkpoint_sha256"] == anchor.sha256,
		"composed original anchor capture differs"
	);
	if r["accepted"] == false {
		ensure!(
			complete_bytes(r)? == original,
			"composed retained parent differs from captured bytes"
		);
	}
	let graph = core_json::unhex(&gate.graph_wire_hex, 8 * 1024 * 1024)?;
	let features = core_json::unhex(&gate.feature_f64_le_hex, 4096 * 85 * 8)?;
	ensure!(
		graph.starts_with(b"HNDAG001")
			&& graph.len() >= 20
			&& core_json::sha(&graph) == gate.graph_sha256
			&& core_json::sha(&features) == gate.feature_sha256,
		"composed complete graph/feature capture differs"
	);
	let n = u32::from_le_bytes(graph[8..12].try_into()?) as usize;
	ensure!(
		(1..=4096).contains(&n) && gate.state_ids.len() == n && features.len() == n * 85 * 8,
		"composed graph/X/state extents differ"
	);
	let mut ids = BTreeSet::new();
	for id in &gate.state_ids {
		digest(id)?;
		ensure!(ids.insert(id), "composed duplicate state identity");
	}
	let parts: Vec<_> = gate.state_ids.iter().map(|s| s.as_bytes()).collect();
	ensure!(
		core_json::framed_sha("hepta.weight.state-sequence.v1", &parts) == gate.state_order_sha256,
		"composed captured state order differs"
	);
	let binding = core_json::framed_sha(
		"hepta.weight.native-full-hidden-x85.v1",
		&[
			b"hepta.renewal.bound-supplied-x85.native-hidden.v1",
			anchor.sha256.as_bytes(),
			anchor.sha256.as_bytes(),
			text(r, "fixed_noneditable_model_semantics_sha256")?.as_bytes(),
			gate.graph_sha256.as_bytes(),
			gate.state_order_sha256.as_bytes(),
			gate.feature_sha256.as_bytes(),
			&(n as u64).to_le_bytes(),
		],
	);
	ensure!(
		binding == gate.feature_binding_sha256,
		"composed captured parent/evidence binding differs"
	);
	let evidence = &r["gate_identity"];
	for (key, value) in [
		("graph_sha256", &gate.graph_sha256),
		("feature_sha256", &gate.feature_sha256),
		("state_order_sha256", &gate.state_order_sha256),
		("feature_binding_sha256", &gate.feature_binding_sha256),
		("minimum_gain_word", &gate.minimum_gain_word),
		("planning_problem_sha256", &summary.problem_sha256),
		(
			"planning_summary_binding_sha256",
			&summary.summary_binding_sha256,
		),
	] {
		ensure!(
			evidence[key] == *value,
			"composed captured evidence field differs: {key}"
		);
	}
	ensure!(
		evidence["states"] == n,
		"composed reported state count differs"
	);
	let problem = core_json::unhex(&summary.problem_wire_hex, 16 + 2048 * 148 * 8)?;
	ensure!(
		problem.starts_with(b"HNPLAN01")
			&& problem.len() >= 16
			&& core_json::sha(&problem) == summary.problem_sha256,
		"composed captured planning problem differs"
	);
	let dimension = u32::from_le_bytes(problem[8..12].try_into()?) as usize;
	let rows = u32::from_le_bytes(problem[12..16].try_into()?) as usize;
	ensure!(
		dimension == 147
			&& (1..=2048).contains(&rows)
			&& problem.len() == 16 + rows * 148 * 8
			&& r["planning"]["rows"] == rows
			&& r["planning"]["dimensions"] == dimension,
		"composed planning rows were omitted, truncated or relabeled"
	);
	ensure!(
		summary.fixed_b_words.len() == 49
			&& !summary.sources.is_empty()
			&& summary.sources.len() <= 32,
		"composed fixed B or source extent differs"
	);
	let mut b = Vec::with_capacity(49 * 8);
	for word in &summary.fixed_b_words {
		let x = core_json::f64_word(word)?;
		ensure!(x.abs() <= 8192., "composed fixed B cap");
		b.extend(x.to_le_bytes());
	}
	if planning_profile == planner::ORIGINAL_TRUNK_PROFILE {
		let before = protected_trunk_and_b49(&original)?;
		let supplied: Vec<_> = summary
			.fixed_b_words
			.iter()
			.map(|word| core_json::f64_word(word).map(f64::to_bits))
			.collect::<Result<_>>()?;
		ensure!(
			before[before.len() - 49..] == supplied,
			"captured original B49 condition changed storage words"
		);
		if r["accepted"] == true {
			ensure!(
				protected_trunk_and_b49(&complete_bytes(r)?)? == before,
				"accepted final checkpoint changed protected complete trunk or B49 words"
			);
		}
	}
	let b_sha = core_json::sha(&b);
	let mut names = BTreeSet::new();
	let mut records = Vec::new();
	for source in &summary.sources {
		ensure!(
			!source.name.is_empty()
				&& source.name.len() <= 64
				&& source
					.name
					.bytes()
					.all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
				&& names.insert(&source.name)
				&& (1..=1024 * 1024 * 1024).contains(&source.bytes),
			"composed named source domain differs"
		);
		digest(&source.sha256)?;
		records.push(core_json::framed_sha(
			"hepta.weight.conditional-q147-source.v1",
			&[
				source.name.as_bytes(),
				&source.bytes.to_le_bytes(),
				source.sha256.as_bytes(),
			],
		));
	}
	for (name, sha, size) in [
		(native::GRAPH_SOURCE_NAME, &gate.graph_sha256, graph.len()),
		(
			native::FEATURE_SOURCE_NAME,
			&gate.feature_sha256,
			features.len(),
		),
	] {
		ensure!(
			summary
				.sources
				.iter()
				.any(|s| s.name == name && s.sha256 == *sha && s.bytes == size as u64),
			"composed problem source does not identify the actual gate bytes"
		);
	}
	let count = (records.len() as u64).to_le_bytes();
	let mut source_parts: Vec<&[u8]> = vec![&count];
	source_parts.extend(records.iter().map(|s| s.as_bytes()));
	let sources_sha =
		core_json::framed_sha("hepta.weight.conditional-q147-sources.v1", &source_parts);
	let summary_sha = core_json::framed_sha(
		"hepta.weight.conditional-q147-summary.v1",
		&[
			planning_profile.as_bytes(),
			anchor.sha256.as_bytes(),
			text(r, "fixed_noneditable_model_semantics_sha256")?.as_bytes(),
			summary.problem_sha256.as_bytes(),
			b_sha.as_bytes(),
			sources_sha.as_bytes(),
			&(rows as u64).to_le_bytes(),
			&(dimension as u64).to_le_bytes(),
		],
	);
	ensure!(
		summary.summary_binding_sha256 == summary_sha
			&& r["planning"]["fixed_b49_words_sha256"] == b_sha
			&& r["planning"]["named_sources_sha256"] == sources_sha,
		"composed actual source/fixed-B/problem binding differs"
	);
	if let Some(negative) = r["transaction"]["gate"]["negative_states"].as_array() {
		for row in negative {
			let index = row["state_index"]
				.as_u64()
				.context("composed negative state index")? as usize;
			ensure!(
				index < n && row["state_id"] == gate.state_ids[index],
				"composed negative state identity differs"
			);
		}
	}
	Ok(())
}

// Complete bit comparison, not Value/f64 equality: -0 and +0 remain distinct.
// This is admission/storage inspection only; no neural or graph arithmetic.
fn protected_trunk_and_b49(raw: &[u8]) -> Result<Vec<u64>> {
	let model = core_json::parse(raw)?;
	let network = &model["network"];
	let rows = network["w1"].as_array().context("captured W1 missing")?;
	let biases = network["b1"].as_array().context("captured b1 missing")?;
	let heads = network["w2"].as_array().context("captured head missing")?;
	let head_biases = network["b2"]
		.as_array()
		.context("captured head bias missing")?;
	ensure!(
		rows.len() == 48 && biases.len() == 48 && heads.len() == 4 && head_biases.len() == 4,
		"captured protected shape differs"
	);
	let mut result = Vec::with_capacity(48 * 85 + 48 + 49);
	let mut add = |value: &Value| -> Result<()> {
		let number = value
			.as_f64()
			.context("captured nonnumeric protected word")?;
		ensure!(
			number.is_finite() && number.abs() <= 8192.,
			"captured protected word outside profile"
		);
		result.push(number.to_bits());
		Ok(())
	};
	for row in rows {
		let row = row.as_array().context("captured W1 row")?;
		ensure!(row.len() == 85, "captured W1 width");
		for value in row {
			add(value)?;
		}
	}
	for value in biases {
		add(value)?;
	}
	let belief = heads[3].as_array().context("captured B49 row")?;
	ensure!(belief.len() == 48, "captured B49 width");
	for value in belief {
		add(value)?;
	}
	add(&head_biases[3])?;
	Ok(result)
}

#[cfg(test)]
#[path = "weight_program_composed_tests.rs"]
pub(super) mod tests;
