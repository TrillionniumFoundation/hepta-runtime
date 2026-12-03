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

//! Same owner authorization/durable intent and one worker frame, with a separate
//! graph-derived profile. This checker does not run hidden/head inference, QR or
//! policy DP. Native safe-advantage derivation remains a pinned worker obligation.
use super::{composed, core_json, diagnostic_exact, digest, Intent, MAX_REPORT};
use anyhow::{bail, ensure, Context, Result};
use hepta_weight_program_native::{
	exact,
	full_network::{self, composed as composed_native, planner, strict as native},
	request,
};
use serde_json::{json, Value};
use std::{cmp::Ordering, collections::BTreeSet};

#[path = "weight_program_strict_clearance.rs"]
mod clearance;

pub(super) const SCHEMA: &str = native::SCHEMA;
const FALSE_FLAGS: &[&str] = &[
	"production_eligible",
	"source_modified",
	"durable_receipt",
	"live_pointer_changed",
	"semantic_law_verified",
	"market_objective_verified",
	"NDU_general_verified",
	"feature_origin_verified_here",
	"exact_nonconvex_global_optimality_verified",
	"arbitrary_mid_episode_policy_switching_authorized",
	"caller_teacher_or_goal_accepted",
	"global_weight_family_infeasibility_verified",
];

fn text<'a>(r: &'a Value, key: &str) -> Result<&'a str> {
	r[key]
		.as_str()
		.with_context(|| format!("strict string missing: {key}"))
}
fn number(value: &Value) -> Result<usize> {
	usize::try_from(value.as_u64().context("strict unsigned integer")?).map_err(Into::into)
}
fn array<'a>(r: &'a Value, key: &str, n: usize) -> Result<&'a [Value]> {
	let a = r[key]
		.as_array()
		.with_context(|| format!("strict array missing: {key}"))?;
	ensure!(a.len() == n, "strict complete array extent differs: {key}");
	Ok(a)
}
fn action(value: &Value) -> Result<u8> {
	let x = number(value)?;
	ensure!(x < 6, "strict action index");
	Ok(x as u8)
}
fn mask(value: &Value) -> Result<u8> {
	let x = number(value)?;
	ensure!(x < 64, "strict six-bit mask");
	Ok(x as u8)
}
fn complete_bytes(r: &Value) -> Result<Vec<u8>> {
	let raw = core_json::unhex(text(r, "final_checkpoint_hex")?, MAX_REPORT / 2)?;
	ensure!(
		!raw.is_empty() && r["final_sha256"] == core_json::sha(&raw),
		"strict final byte identity differs"
	);
	Ok(raw)
}

pub(super) fn check_goal(r: &Value) -> Result<usize> {
	let g = &r["goal"];
	let n = number(&g["states"])?;
	ensure!(
		(1..=4096).contains(&n) && number(&g["initial_state_index"])? < n,
		"strict graph extent"
	);
	ensure!(
		g["schema"] == "hepta.weight.native-safe-strict-goal.v1"
			&& g["goal_profile"] == native::PROFILE
			&& g["objective_profile"] == composed_native::OBJECTIVE_PROFILE
			&& g["parent_and_original_anchor_sha256"] == r["session_parent_sha256"]
			&& g["fixed_noneditable_model_semantics_sha256"]
				== r["fixed_noneditable_model_semantics_sha256"],
		"strict goal identity or profile differs"
	);
	for key in [
		"supplied_feature_semantics_verified",
		"physical_law_verified",
		"probability_renormalization_performed",
		"global_optimality_verified",
	] {
		ensure!(g[key] == false, "strict goal scope exceeded: {key}");
	}
	for key in [
		"fixed_b49_words_sha256",
		"graph_sha256",
		"feature_sha256",
		"state_order_sha256",
		"feature_binding_sha256",
		"native_hidden_f64_le_sha256",
		"native_parent_score_trace_sha256",
		"native_parent_exact_values_trace_sha256",
	] {
		digest(text(g, key)?)?;
	}
	ensure!(g["unavailable_scope"]=="only this deterministic sufficient safe-path family; no global weight-family infeasibility claim"
		&&g["target_selection"]=="first positive covered advantage in FIFO safe positive-mass reachability; action-index then original-edge order; first predecessor; no alternative target retry",
		"strict sufficient-family scope differs");
	for key in [
		"terminal_winners",
		"terminal_score_words_order_0_4_5",
		"legal_action_masks",
		"baseline_actions",
		"cover_masks",
		"safe_masks",
		"required_actions",
		"ordinary_witnesses",
	] {
		array(g, key, n)?;
	}
	let mut cover_rows = 0usize;
	for i in 0..n {
		let legal = mask(&g["legal_action_masks"][i])?;
		ensure!(legal & 0x31 == 0x31, "strict terminal legality");
		let terminal = action(&g["terminal_winners"][i])?;
		let scores = g["terminal_score_words_order_0_4_5"][i]
			.as_array()
			.context("strict terminal score row")?;
		ensure!(scores.len() == 3, "strict complete terminal score row");
		let mut best = None;
		for (a, word) in [0u8, 4, 5].into_iter().zip(scores) {
			let x = core_json::f64_word(word.as_str().context("strict terminal score word")?)?;
			ensure!(x.abs() <= 1., "strict fixed terminal score cap");
			if best.is_none_or(|(_, score)| x > score) {
				best = Some((a, x));
			}
		}
		ensure!(
			best.is_some_and(|(a, _)| a == terminal),
			"strict terminal first-index winner differs"
		);
		let cover = mask(&g["cover_masks"][i])?;
		let safe = mask(&g["safe_masks"][i])?;
		let keep = action(&g["baseline_actions"][i])?;
		ensure!(
			cover == ((legal & 0x0e) | (1 << terminal))
				&& safe != 0 && safe & !cover == 0
				&& safe & (1 << keep) != 0,
			"strict fixed-B cover, safe subset or KEEP witness differs"
		);
		ensure!(
			g["ordinary_witnesses"][i] == keep,
			"ordinary strict witness is not native KEEP"
		);
		if !g["required_actions"][i].is_null() {
			ensure!(
				safe & (1 << action(&g["required_actions"][i])?) != 0,
				"unsafe locked action"
			);
		}
		cover_rows += cover.count_ones() as usize;
	}
	let available = g["available"]
		.as_bool()
		.context("strict goal availability")?;
	let path = g["path"].as_array().context("strict path")?;
	ensure!(path.len() <= 6, "strict six-tick path cap");
	let mut locked = BTreeSet::new();
	if available {
		let target = &g["target"];
		let target_index = number(&target["state"])?;
		let a = action(&target["action"])?;
		ensure!(
			target_index < n
				&& diagnostic_exact(&target["exact_advantage"])? == Ordering::Greater
				&& diagnostic_exact(&g["strict_root_gain_lower_bound"])? == Ordering::Greater,
			"strict target or bound is not positive"
		);
		digest(text(target, "state_id")?)?;
		let mut state = number(&g["initial_state_index"])?;
		for step in path {
			let current = number(&step["state"])?;
			let next = number(&step["successor"])?;
			let action = action(&step["action"])?;
			ensure!(
				current == state
					&& current < n && next < n
					&& (1..=3).contains(&action)
					&& locked.insert(current)
					&& g["required_actions"][current] == action,
				"strict path order, uniqueness or locked action differs"
			);
			let probability = core_json::f64_word(text(step, "probability_word")?)?;
			ensure!(
				probability > 0. && probability < 2. && number(&step["edge_index"])? < 3,
				"strict positive path edge domain"
			);
			state = next;
		}
		ensure!(
			state == target_index
				&& locked.insert(target_index)
				&& g["required_actions"][target_index] == a,
			"strict target is detached from its path"
		);
	} else {
		ensure!(
			path.is_empty() && g["target"].is_null() && g["strict_root_gain_lower_bound"].is_null(),
			"unavailable strict target claims a positive path"
		);
	}
	for i in 0..n {
		ensure!(
			g["required_actions"][i].is_null() != locked.contains(&i),
			"ordinary safe state was silently locked"
		);
	}
	let work = &g["work"];
	ensure!(
		work["exact_policy_evaluations"] == 1
			&& work["policy_selected_action_rows"] == n
			&& work["cover_action_rows"] == cover_rows
			&& work["strict_bound_edge_products"] == path.len()
			&& number(&work["bfs_visited_states"])? <= n
			&& number(&work["bfs_examined_edge_terms"])? <= 9 * n,
		"strict exact goal work differs"
	);
	ensure!(
		r["goal_evidence_sha256"] == core_json::sha(&serde_json::to_vec(g)?),
		"strict goal payload commitment differs"
	);
	Ok(n)
}

pub(super) fn check_rows(r: &Value, n: usize) -> Result<String> {
	let h = &r["compiled_halfspaces"];
	if h.is_null() {
		ensure!(
			r["goal"]["available"] == false,
			"positive goal omitted its complete rows"
		);
		return Ok(String::new());
	}
	ensure!(
		r["goal"]["available"] == true
			&& h["schema"] == "hepta.weight.native-strict-halfspaces.v1"
			&& h["dimensions"] == 147
			&& h["maximum_unique_rows"] == 2048
			&& h["truncated_rows"] == 0
			&& h["truncated_memberships"] == 0
			&& h["origin_satisfies_all_compiled_rows"] == false
			&& h["global_infeasibility_claimed"] == false
			&& h["candidate_existence_proved"] == false
			&& h["constraint_derivation_from_admitted_graph_and_native_scores_verified"] == true,
		"strict row profile or scope differs"
	);
	ensure!(
		h["ordinary_rule"]
			== "one native KEEP safe witness suppresses only unsafe covered competitors"
			&& h["path_and_target_rule"]
				== "the fixed action suppresses every other covered action"
			&& h["rhs_rounding"]
				== "least finite F64 >= exact RHS; -0 allowed for negative underflow"
			&& h["coefficient_zero_profile"]
				== "canonical +0 coefficients; original H signed words are separately bound"
			&& h["score_error_word"] == "3d70000000000000"
			&& h["higher_index_tie_margin_word"] == "3db0000000000000"
			&& h["planning_variable"] == "actual exact stored candidate minus original Q147 words",
		"strict halfspace mathematical profile differs"
	);
	let count = number(&h["complete_unique_rows"])?;
	let members = number(&h["complete_memberships"])?;
	ensure!(
		(1..=3 * n).contains(&count) && (count..=3 * n).contains(&members),
		"strict complete row/member bounds"
	);
	let identities = array(h, "unique_rows", count)?;
	let memberships = array(h, "memberships", members)?;
	let mut referenced = BTreeSet::new();
	let mut position = 0usize;
	for state in 0..n {
		let g = &r["goal"];
		let locked = !g["required_actions"][state].is_null();
		let witness = action(
			&g[if locked {
				"required_actions"
			} else {
				"ordinary_witnesses"
			}][state],
		)?;
		let cover = mask(&g["cover_masks"][state])?;
		let safe = mask(&g["safe_masks"][state])?;
		for competitor in 0..6u8 {
			if competitor == witness
				|| cover & (1 << competitor) == 0
				|| (!locked && safe & (1 << competitor) != 0)
			{
				continue;
			}
			let member = memberships
				.get(position)
				.context("strict generated membership omitted")?;
			let row = number(&member["row"])?;
			ensure!(
				row < count
					&& member["state"] == state
					&& member["witness"] == witness
					&& member["competitor"] == competitor
					&& member["branch"]
						== if locked {
							"path_or_target"
						} else {
							"ordinary_safe_witness"
						},
				"strict membership changed, reordered or locked all safe competitors"
			);
			referenced.insert(row);
			position += 1;
		}
	}
	ensure!(
		position == members && referenced.len() == count,
		"strict membership extent or unused row differs"
	);
	let mut positive_rhs = false;
	for (index, row) in identities.iter().enumerate() {
		ensure!(row["row"] == index, "strict unique row order");
		digest(text(row, "complete_row_bytes_sha256")?)?;
		let rhs = core_json::f64_word(text(row, "rhs_word")?)?;
		ensure!(rhs.abs() <= 256., "strict RHS cap");
		positive_rhs |= rhs > 0.;
		diagnostic_exact(&row["exact_unrounded_rhs"])?;
	}
	ensure!(positive_rhs, "strict origin was not excluded");
	let available = count <= 2048;
	ensure!(
		h["available"] == available,
		"strict row resource limit differs"
	);
	if available {
		ensure!(
			h["unavailable_reason"].is_null(),
			"unexpected strict row unavailability"
		);
	} else {
		ensure!(
			h["unavailable_reason"]
				== "complete unique halfspace count exceeds 2048; nothing was truncated",
			"strict row-cap scope differs"
		);
	}
	let membership_sha = core_json::sha(&serde_json::to_vec(&h["memberships"])?);
	ensure!(
		h["memberships_sha256"] == membership_sha,
		"strict complete membership commitment differs"
	);
	digest(text(h, "complete_problem_sha256")?)?;
	let binding = core_json::framed_sha(
		"hepta.weight.native-strict-rows.v1",
		&[
			native::PROFILE.as_bytes(),
			text(r, "session_parent_sha256")?.as_bytes(),
			text(r, "goal_evidence_sha256")?.as_bytes(),
			text(h, "complete_problem_sha256")?.as_bytes(),
			membership_sha.as_bytes(),
			&(count as u64).to_le_bytes(),
			&(members as u64).to_le_bytes(),
		],
	);
	ensure!(
		h["row_binding_sha256"] == binding,
		"strict row binding differs"
	);
	Ok(binding)
}

pub(super) fn check_domain_and_circuit(r: &Value) -> Result<()> {
	let domain = &r["domain"];
	ensure!(
		domain["original_q147_squared_norm_strictly_below_four"] == true
			&& domain["rational_error_bound_verified"] == true
			&& domain["opaque_backend_conformance_claimed"] == false
			&& domain["candidate_q147_norm_strict_upper_bound_if_budget_passes"] == 3
			&& domain["hidden_l2_upper_bound"] == 7
			&& domain["absolute_Q_dot_upper_bound"] == 21
			&& domain["finite_Q_intermediate_absolute_upper_bound"] == 22
			&& domain["readout_multiplications"] == 49
			&& domain["readout_additions"] == 49
			&& domain["unit_roundoff_exponent"] == -53
			&& domain["absolute_underflow_exponent"] == -1075
			&& domain["uniform_score_error_word"] == "3d70000000000000",
		"strict rounding-domain contract differs"
	);
	let circuit = &r["circuit"];
	ensure!(circuit["schema"]=="hepta.weight.admitted-neuron-circuit-map.v1"
		&&circuit["complete_checkpoint_sha256"]==r["session_parent_sha256"]
		&&circuit["fixed_noneditable_model_semantics_sha256"]==r["fixed_noneditable_model_semantics_sha256"]
		&&circuit["input_dimensions"]==85&&circuit["hidden_dimensions"]==48
		&&circuit["scope"]=="admitted fixed architecture and declared feature-profile roles; not causal circuit discovery"
		&&circuit["feature_producer_execution_authenticated"]==false
		&&circuit["physical_reset_or_financial_call_put_semantics_verified"]==false
		&&circuit["general_ndu_aggregator_verified"]==false,"strict circuit identity or claimed authority differs");
	Ok(())
}

pub(super) fn checked(
	r: &Value,
	limits: &Value,
	intent: &Intent,
) -> Result<(String, Value, Option<Vec<u8>>)> {
	ensure!(
		r["schema"] == SCHEMA
			&& r["operation"] == native::OPERATION
			&& r["family"] == "hepta_neuron_f64_charge_column_and_head"
			&& r["goal_profile"] == native::PROFILE
			&& r["planning_profile"] == planner::ORIGINAL_TRUNK_PROFILE
			&& r["objective_profile"] == composed_native::OBJECTIVE_PROFILE,
		"strict operation identity differs"
	);
	for key in FALSE_FLAGS {
		ensure!(r[*key] == false, "strict scope exceeded: {key}");
	}
	ensure!(
		r["original_parent_equals_norm_anchor"] == true
			&& r["source49_and_all_state_profile_required"] == true
			&& r["stored_candidate_halfspaces_mandatory"] == true
			&& r["session_parent_sha256"] == r["anchor_checkpoint_sha256"]
			&& core_json::f64_word(text(r, "minimum_gain_word")?)? == 0.,
		"strict parent/floor/norm identity differs"
	);
	for key in [
		"session_parent_sha256",
		"fixed_noneditable_model_semantics_sha256",
		"gate_request_binding_sha256",
	] {
		digest(text(r, key)?)?;
	}
	ensure!(
		r["numeric_profile"]
			== json!({"mxcsr_control":0x1f80,"separated_word":"0000000000000000",
		"fused_word":"bc90000000000000","underflow_word":"0008000000000000","tiny_add_word":"0000000000000002"}),
		"strict numeric profile probe differs"
	);
	check_domain_and_circuit(r)?;
	let n = check_goal(r)?;
	let row_binding = check_rows(r, n)?;
	let numerical = clearance::check(r)?;
	let bytes = complete_bytes(r)?;
	let mut composed_summary = Value::Null;
	let mut composed_binding = String::new();
	let mut optimizer = 0usize;
	let mut transactions = 0usize;
	let mut quality = false;
	if r["composed"].is_null() {
		let numerical_unavailable = !r["numerical_planning"].is_null() && !numerical.available;
		ensure!(
			r["generated_summary"].is_null()
				&& r["accepted"] == false
				&& r["status"]
					== if numerical_unavailable {
						"NUMERICAL_CLEARANCE_UNAVAILABLE_PARENT_RETAINED"
					} else {
						"STRICT_GOAL_UNAVAILABLE_PARENT_RETAINED"
					} && (r["goal"]["available"] == false
				|| r["compiled_halfspaces"]["available"] == false
				|| numerical_unavailable)
				&& r["parent_retained_complete_bytes_verified"] == true
				&& r["transaction_rollback_verified"] == false
				&& r["final_sha256"] == r["session_parent_sha256"],
			"strict unavailable family claims a transaction"
		);
	} else {
		ensure!(
			r["goal"]["available"] == true
				&& r["compiled_halfspaces"]["available"] == true
				&& numerical.available
				&& !r["generated_summary"].is_null(),
			"strict transaction lacks its available complete derived problem"
		);
		let inner = &r["composed"];
		ensure!(
			inner["planning"]["numerical_planning"]
				== numerical.reference.context("strict numerical reference")?
				&& inner["planning"]["problem_sha256"]
					== r["numerical_planning"]["semantic_problem_sha256"]
				&& inner["planning"]["solver"]["input_problem_sha256"]
					== r["numerical_planning"]["numerical_problem_sha256"]
				&& inner["planning"]["solver"]["input_problem_role"] == "numerical_Pplus"
				&& inner["planning"]["solver"]["exact_Pplus_feasibility_verified"] == false,
			"strict semantic acceptance and actual numerical solve problem identities differ"
		);
		let (status, summary, final_bytes) = composed::checked_strict(inner, limits, intent)?;
		composed_summary = summary;
		ensure!(
			r["status"] == status && final_bytes.as_deref() == Some(bytes.as_slice()),
			"strict inner final artifact differs"
		);
		for key in [
			"accepted",
			"session_parent_sha256",
			"anchor_checkpoint_sha256",
			"fixed_noneditable_model_semantics_sha256",
			"inspection",
			"circuit",
			"final_sha256",
			"final_checkpoint_hex",
			"parent_retained_complete_bytes_verified",
			"transaction_rollback_verified",
		] {
			ensure!(
				r[key] == inner[key],
				"strict nested stage identity differs: {key}"
			);
		}
		composed_binding = text(inner, "composition_binding_sha256")?.into();
		optimizer = 1;
		transactions = number(&inner["full_transaction_invocations"])?;
		let quality_gate = &inner["transaction"]["gate"];
		quality = !quality_gate.is_null();
		if quality {
			ensure!(
				quality_gate["internally_compiled_strict_family_membership_verified"] == true
					&& quality_gate["internally_compiled_strict_root_bound_verified"] == true
					&& quality_gate["internally_compiled_strict_root_lower_bound"]
						== r["goal"]["strict_root_gain_lower_bound"]
					&& quality_gate["parent_hidden_f64_le_sha256"]
						== r["goal"]["native_hidden_f64_le_sha256"]
					&& quality_gate["parent_logit_score_trace_sha256"]
						== r["goal"]["native_parent_score_trace_sha256"]
					&& quality_gate["parent_exact_values_trace_sha256"]
						== r["goal"]["native_parent_exact_values_trace_sha256"],
				"strict final gate lost its prepared family or source identity"
			);
			for i in 0..n {
				let a = action(&quality_gate["candidate_actions"][i])?;
				ensure!(
					mask(&r["goal"]["safe_masks"][i])? & (1 << a) != 0
						&& (r["goal"]["required_actions"][i].is_null()
							|| r["goal"]["required_actions"][i] == a),
					"strict actual candidate violates the reported sufficient family"
				);
			}
		}
	}
	let work = &r["work"];
	ensure!(
		work["native_hidden_rows"] == n
			&& work["native_full_head_rows_at_least"] == if quality { 2 * n } else { n }
			&& work["native_exact_policy_evaluations_at_least"] == if quality { 2 } else { 1 }
			&& work["arithmetic_call_counts_complete"] == (transactions == 0 || quality)
			&& work["same_call_parent_preparation_reused"] == quality
			&& work["optimizer_invocations"] == optimizer
			&& work["full_transaction_invocations"] == transactions
			&& work["gradient_steps"] == 0
			&& work["new_worlds"] == 0,
		"strict complete or explicitly partial arithmetic work differs"
	);
	let accepted = r["accepted"].as_bool().context("strict acceptance")?;
	let binding = core_json::framed_sha(
		native::BINDING_DOMAIN,
		&[
			native::PROFILE.as_bytes(),
			composed_native::OBJECTIVE_PROFILE.as_bytes(),
			planner::ORIGINAL_TRUNK_PROFILE.as_bytes(),
			text(r, "session_parent_sha256")?.as_bytes(),
			text(r, "fixed_noneditable_model_semantics_sha256")?.as_bytes(),
			text(r, "gate_request_binding_sha256")?.as_bytes(),
			text(r, "goal_evidence_sha256")?.as_bytes(),
			row_binding.as_bytes(),
			numerical.certificate_sha256.as_bytes(),
			composed_binding.as_bytes(),
			text(r, "final_sha256")?.as_bytes(),
			text(r, "status")?.as_bytes(),
			if accepted {
				b"accepted=true"
			} else {
				b"accepted=false"
			},
		],
	);
	ensure!(
		r["strict_composition_binding_sha256"] == binding,
		"strict stage binding differs"
	);
	Ok((
		text(r, "status")?.into(),
		json!({"worker_report_validated":true,"program_accepted":accepted,
		"strict_status":r["status"],"goal_profile":native::PROFILE,"objective_profile":composed_native::OBJECTIVE_PROFILE,
		"session_parent_sha256":r["session_parent_sha256"],"anchor_checkpoint_sha256":r["anchor_checkpoint_sha256"],
		"final_sha256":r["final_sha256"],"strict_composition_binding_sha256":binding,
		"goal_evidence_sha256":r["goal_evidence_sha256"],"composed":composed_summary,
		"numerical_planning_sha256":r["numerical_planning_sha256"],"numerical_profile":native::NUMERICAL_PROFILE,
		"parent_retained_complete_bytes_verified":r["parent_retained_complete_bytes_verified"],
		"transaction_rollback_verified":r["transaction_rollback_verified"],"work":work,
		"semantic_law_verified":false,"NDU_general_verified":false,"owner_recomputed_neural_or_DP":false,
		"owner_independently_recomputed_safe_advantages":false,"post_read_guard_applied":true,"reported_limits":limits}),
		Some(bytes),
	))
}

pub(super) fn check_request(r: &Value, raw: &[u8], expected_sha: &str) -> Result<()> {
	ensure!(
		core_json::sha(raw) == expected_sha,
		"strict original captured request SHA differs"
	);
	let request::Request::PlanStrictTransactNeuronCharge244Q147 {
		anchor,
		objective_profile,
		planning_profile,
		goal_profile,
		gate,
	} = request::parse(raw)?
	else {
		bail!("strict report is detached from its typed original request");
	};
	ensure!(
		objective_profile == composed_native::OBJECTIVE_PROFILE
			&& planning_profile == planner::ORIGINAL_TRUNK_PROFILE
			&& goal_profile == native::PROFILE
			&& gate.require_all_states_nondecreasing
			&& core_json::f64_word(&gate.minimum_gain_word)? == 0.,
		"strict captured profiles or floor differ"
	);
	let original = core_json::unhex(
		&anchor.bytes_hex,
		hepta_weight_program_native::admission::MAX_CHECKPOINT_BYTES,
	)?;
	ensure!(
		core_json::sha(&original) == anchor.sha256 && r["session_parent_sha256"] == anchor.sha256,
		"strict captured model differs"
	);
	// This is typed storage inspection/serialization, not a hidden/head forward.
	let inspection = full_network::inspect(anchor.clone())?;
	ensure!(
		r["inspection"] == inspection
			&& r["fixed_noneditable_model_semantics_sha256"]
				== inspection["fixed_noneditable_model_semantics_sha256"],
		"strict captured complete-model inspection differs"
	);
	let original_value = core_json::parse(&original)?;
	let head = original_value["network"]["w2"]
		.as_array()
		.context("strict captured head")?;
	let bias = original_value["network"]["b2"]
		.as_array()
		.context("strict captured head bias")?;
	ensure!(
		head.len() == 4 && bias.len() == 4,
		"strict captured head shape"
	);
	let mut q_squared = exact::scaled(0.)?;
	for index in 0..3 {
		let row = head[index].as_array().context("strict captured Q row")?;
		ensure!(row.len() == 48, "strict captured Q width");
		for word in row.iter().chain(std::iter::once(&bias[index])) {
			let value = exact::scaled(word.as_f64().context("strict captured Q word")?)?;
			q_squared = q_squared.checked_add(&value.checked_mul(&value)?)?;
		}
	}
	ensure!(
		q_squared < exact::scaled(4.)?.checked_shl(1074)?
			&& r["domain"]["original_q147_squared_norm"] == exact::scalar(&q_squared, 2148)?
			&& r["domain"]["stored_delta_squared_radius"] == exact::scalar(&q_squared, 2150)?,
		"strict original-word Q norm or stored-delta radius differs"
	);
	if r["accepted"] == false {
		ensure!(
			complete_bytes(r)? == original,
			"strict parent bytes not retained"
		);
	}
	ensure!(
		r["gate_request_binding_sha256"] == core_json::sha(&serde_json::to_vec(&gate)?),
		"strict captured gate request binding differs"
	);
	let graph_raw = core_json::unhex(&gate.graph_wire_hex, 8 * 1024 * 1024)?;
	let graph = native::admit_graph_for_owner(&graph_raw, &gate.graph_sha256)?;
	let n = graph.nodes.len();
	let goal = &r["goal"];
	ensure!(
		goal["states"] == n
			&& goal["initial_state_index"] == graph.initial
			&& gate.state_ids.len() == n,
		"strict captured graph extent differs"
	);
	let features = core_json::unhex(&gate.feature_f64_le_hex, 4096 * 85 * 8)?;
	ensure!(
		features.len() == n * 85 * 8 && core_json::sha(&features) == gate.feature_sha256,
		"strict captured feature identity differs"
	);
	let mut ids = BTreeSet::new();
	for id in &gate.state_ids {
		digest(id)?;
		ensure!(ids.insert(id), "strict duplicate state identity");
	}
	let parts: Vec<_> = gate.state_ids.iter().map(|id| id.as_bytes()).collect();
	ensure!(
		core_json::framed_sha("hepta.weight.state-sequence.v1", &parts) == gate.state_order_sha256,
		"strict captured state order differs"
	);
	let feature_binding = core_json::framed_sha(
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
		feature_binding == gate.feature_binding_sha256
			&& r["minimum_gain_word"] == gate.minimum_gain_word,
		"strict captured feature parent binding differs"
	);
	for (key, expected) in [
		("graph_sha256", &gate.graph_sha256),
		("feature_sha256", &gate.feature_sha256),
		("state_order_sha256", &gate.state_order_sha256),
		("feature_binding_sha256", &gate.feature_binding_sha256),
	] {
		ensure!(
			goal[key] == *expected,
			"strict captured evidence differs: {key}"
		);
	}
	let mut cover_edges = 0usize;
	let mut policy_edges = 0usize;
	for (i, node) in graph.nodes.iter().enumerate() {
		ensure!(
			goal["legal_action_masks"][i] == node.mask
				&& goal["baseline_actions"][i] == graph.original_policy[i],
			"strict graph mask or stored KEEP action differs"
		);
		for action in 1..=3 {
			cover_edges += node.edges[action - 1].len();
		}
		if (1..=3).contains(&graph.original_policy[i]) {
			policy_edges += node.edges[usize::from(graph.original_policy[i]) - 1].len();
		}
	}
	ensure!(
		goal["work"]["cover_edge_terms"] == cover_edges
			&& goal["work"]["policy_selected_edge_terms"] == policy_edges,
		"strict actual edge-work extent differs"
	);
	let parse_exact = |value: &Value, scale: usize| -> Result<_> {
		diagnostic_exact(value)?;
		let coefficient = text(value, "coefficient_hex")?;
		let exponent = value["exponent"]
			.as_i64()
			.context("strict exact exponent")?;
		ensure!(
			(-(scale as i64)..=16).contains(&exponent),
			"strict exact scalar scale domain"
		);
		let one = exact::scaled(f64::from_bits(1))?;
		let mut integer = exact::scaled(0.)?;
		for chunk in coefficient
			.strip_prefix('-')
			.unwrap_or(coefficient)
			.as_bytes()
			.chunks(16)
		{
			integer = integer.checked_shl(chunk.len() * 4)?.checked_add(
				&one.checked_mul_u64(u64::from_str_radix(std::str::from_utf8(chunk)?, 16)?)?,
			)?;
		}
		integer = integer.checked_shl(usize::try_from(scale as i64 + exponent)?)?;
		Ok(if coefficient.starts_with('-') {
			integer.negated()
		} else {
			integer
		})
	};
	if goal["available"] == true {
		let target = &goal["target"];
		let index = number(&target["state"])?;
		ensure!(
			index < n && target["state_id"] == gate.state_ids[index],
			"strict target state identity differs"
		);
		let mut lower = parse_exact(
			&target["exact_advantage"],
			1074 * (7 - usize::from(graph.nodes[index].tick)),
		)?;
		let path = goal["path"].as_array().context("strict captured path")?;
		for step in path.iter().rev() {
			let state = number(&step["state"])?;
			let action = action(&step["action"])?;
			let offset = number(&step["edge_index"])?;
			ensure!(
				state < n && (1..=3).contains(&action),
				"strict captured path index"
			);
			let edge = graph.nodes[state].edges[usize::from(action) - 1]
				.get(offset)
				.context("strict captured edge missing")?;
			let word = core_json::f64_word(text(step, "probability_word")?)?.to_bits();
			ensure!(
				word == edge.probability_word && step["successor"] == edge.after,
				"strict path edge bytes or successor differs"
			);
			let field = (word >> 52) & 0x7ff;
			let fraction = word & ((1u64 << 52) - 1);
			let (mantissa, exponent) = if field == 0 {
				(fraction, -1074)
			} else {
				(fraction | (1u64 << 52), field as i64 - 1023 - 52)
			};
			lower = lower
				.checked_mul_u64(mantissa)?
				.checked_shl(usize::try_from(exponent + 1074)?)?;
		}
		ensure!(
			lower == parse_exact(&goal["strict_root_gain_lower_bound"], 7518)?
				&& lower > exact::scaled(0.)?,
			"strict exact path product bound differs"
		);
		let final_gate = &r["composed"]["transaction"]["gate"];
		if !final_gate.is_null() {
			ensure!(
				parse_exact(&final_gate["root_gain"], 7518)? >= lower,
				"strict actual root gain below path bound"
			);
		}
	}
	if !r["composed"].is_null() {
		let summary: planner::ConditionalQ147 =
			serde_json::from_value(r["generated_summary"].clone())?;
		let wire = core_json::unhex(&summary.problem_wire_hex, 16 + 2048 * 148 * 8)?;
		ensure!(
			core_json::sha(&wire) == summary.problem_sha256
				&& r["compiled_halfspaces"]["complete_problem_sha256"] == summary.problem_sha256,
			"strict internally generated problem identity differs"
		);
		let count = number(&r["compiled_halfspaces"]["complete_unique_rows"])?;
		ensure!(
			wire.len() == 16 + count * 148 * 8 && &wire[..8] == b"HNPLAN01",
			"strict complete generated wire extent differs"
		);
		for (index, chunk) in wire[16..].chunks_exact(148 * 8).enumerate() {
			let row = &r["compiled_halfspaces"]["unique_rows"][index];
			let rhs = f64::from_le_bytes(chunk[..8].try_into()?);
			ensure!(
				row["complete_row_bytes_sha256"] == core_json::sha(chunk)
					&& row["rhs_word"] == format!("{:016x}", rhs.to_bits()),
				"strict compiled row bytes differ"
			);
			ensure!(
				exact::scaled(rhs)?.checked_shl(1074)?
					>= parse_exact(&row["exact_unrounded_rhs"], 2148)?,
				"strict compiled RHS is not rounded upward"
			);
		}
		for (name, bytes, sha) in [
			(
				"native_hidden_h49",
				n * 49 * 8,
				text(goal, "native_hidden_f64_le_sha256")?,
			),
			(
				"native_strict_goal",
				serde_json::to_vec(goal)?.len(),
				text(r, "goal_evidence_sha256")?,
			),
			(
				"native_strict_numerical_problem",
				text(&r["numerical_planning"], "numerical_problem_wire_hex")?.len() / 2,
				text(&r["numerical_planning"], "numerical_problem_sha256")?,
			),
			(
				"native_strict_clearance_certificate",
				serde_json::to_vec(&r["numerical_planning"])?.len(),
				text(r, "numerical_planning_sha256")?,
			),
		] {
			ensure!(
				summary
					.sources
					.iter()
					.filter(|s| s.name == name && s.bytes == bytes as u64 && s.sha256 == sha)
					.count() == 1,
				"strict internal source join differs"
			);
		}
		// A semantic projection of the already captured request, not a second
		// authenticated frame or a caller-supplied summary. No worker is dispatched.
		let view = json!({"operation":composed_native::OPERATION,"anchor":{"sha256":anchor.sha256,"bytes_hex":anchor.bytes_hex},
			"objective_profile":objective_profile,"planning_profile":planning_profile,"summary":r["generated_summary"],"gate":gate});
		let view_bytes = serde_json::to_vec(&view)?;
		composed::check_request(&r["composed"], &view_bytes, &core_json::sha(&view_bytes))?;
	}
	Ok(())
}

/// Reuse the exact P/P+ relation checker on an explicit internal projection.
/// This creates no authority frame and performs no worker or neural call.
pub(super) fn check_numerical_projection(r: &Value) -> Result<(bool, String, Option<Value>)> {
	let checked = clearance::check(r)?;
	Ok((
		checked.available,
		checked.certificate_sha256,
		checked.reference,
	))
}

#[cfg(test)]
#[path = "weight_program_strict_tests.rs"]
pub(super) mod tests;
