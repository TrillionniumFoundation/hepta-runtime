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

//! Graph-derived strict goals followed by one bounded proposal and full gate.
//! No caller H, V, action target, affine teacher, path or candidate is admitted.
use super::{clearance, composed, gate, planner, FullCheckpoint, FullGate, FullImage, FAMILY};
use crate::{exact, json as encoding};
use anyhow::{ensure, Context, Result};
use hepta_exact_core::{integer::Integer, ExactValue, SafeImprovement};
use hepta_wisa_typed_qualification::rounding;
use serde_json::{json, Value};

#[path = "full_network_strict_rows.rs"]
pub(super) mod rows;

pub const OPERATION: &str = "plan_strict_transact_neuron_charge244_q147";
pub const SCHEMA: &str = "hepta.weight.native-strict-plan-transaction.v2";
pub const PROFILE: &str = "original-trunk.fixed-B49.native-safe-bfs-strict-source49.v1";
pub const BINDING_DOMAIN: &str = "hepta.weight.native-strict-plan-transaction-binding.v2";
pub const NUMERICAL_PROFILE: &str = clearance::PROFILE;

pub(super) fn upward_rhs(value: &Integer) -> Result<(f64, usize)> {
	rows::upward_rhs(value)
}

/// A bounded read-only admission view for the owner. Its graph domain is checked
/// by the existing typed decoder; no policy value or neural output is computed.
pub struct OwnerGraph {
	pub initial: usize,
	pub nodes: Vec<hepta_exact_core::Node>,
	pub original_policy: Vec<u8>,
}

pub fn admit_graph_for_owner(raw: &[u8], expected_sha: &str) -> Result<OwnerGraph> {
	encoding::bind(raw, expected_sha)?;
	let (graph, mut policies) = hepta_exact_core::wire::decode(raw)?;
	ensure!(
		graph.node_count() <= crate::forward::MAX_STATES && policies.len() == 1,
		"one bounded complete original-policy graph required"
	);
	Ok(OwnerGraph {
		initial: graph.initial(),
		nodes: graph.admitted_nodes().to_vec(),
		original_policy: policies.remove(0),
	})
}

fn scalar(value: &ExactValue) -> Result<Value> {
	let (coefficient, exponent) = value.canonical_parts()?;
	Ok(json!({"coefficient_hex":coefficient,"exponent":exponent}))
}

fn baseline_trace(values: &[ExactValue], state_ids: &[String]) -> Result<String> {
	ensure!(
		values.len() == state_ids.len(),
		"complete baseline trace identity"
	);
	let mut records = Vec::with_capacity(values.len());
	for (index, value) in values.iter().enumerate() {
		let (coefficient, exponent) = value.canonical_parts()?;
		records.push(encoding::framed_sha(
			"hepta.weight.exact-policy-value-state.v1",
			&[
				&(index as u64).to_le_bytes(),
				state_ids[index].as_bytes(),
				coefficient.as_bytes(),
				&i64::from(exponent).to_le_bytes(),
			],
		));
	}
	let parts: Vec<_> = records.iter().map(|record| record.as_bytes()).collect();
	Ok(encoding::framed_sha(
		"hepta.weight.exact-policy-values.v1",
		&parts,
	))
}

/// The cap is a profile admission, not an inferred property of all checkpoints.
/// Candidate norm is enforced later using actual stored q-q0, never solver delta.
pub(super) fn anchor_domain(image: &FullImage) -> Result<Value> {
	let mut squared = Integer::zero();
	for &word in &image.parameters[1].words()[..147] {
		let value = exact::scaled(f64::from_bits(word))?;
		squared = squared.checked_add(&value.checked_mul(&value)?)?;
	}
	ensure!(
		squared < Integer::from_u64(4).checked_shl(2148)?,
		"strict source49 profile requires original Q147 squared norm below four"
	);
	// These checked integer comparisons establish the uniform rational error
	// bound, including the optional conservative inverse-add allowance:
	// 21*gamma98+98*eta/(1-98u)+(21u+49eta)/(1-u)
	// < 2101u+149eta < 2102u < 2^-40.
	// Since 50 < 98*99, this stronger comparison also proves 50 < 2^53.
	ensure!(
		98u64 * 99 < 1u64 << 53,
		"source49 rational denominator bound"
	);
	ensure!(
		Integer::from_u64(149) < Integer::from_u64(1).checked_shl(1022)? && 2102u64 < 1u64 << 13,
		"source49 absolute error bridge"
	);
	Ok(json!({
		"original_q147_squared_norm":exact::scalar(&squared,2148)?,
		"stored_delta_squared_radius":exact::scalar(&squared,2150)?,
		"original_q147_squared_norm_strictly_below_four":true,
		"candidate_q147_norm_strict_upper_bound_if_budget_passes":3,
		"hidden_l2_upper_bound":7,"absolute_Q_dot_upper_bound":21,
		"finite_Q_intermediate_absolute_upper_bound":22,
		"readout_multiplications":49,"readout_additions":49,
		"unit_roundoff_exponent":-53,"absolute_underflow_exponent":-1075,
		"uniform_score_error_word":format!("{:016x}",rows::SCORE_ERROR.to_bits()),
		"rational_error_bound_verified":true,
		"ISA_rounding_treatment":"final exact stored q-q0 is mandatory; uniform epsilon also conservatively includes inverse-add allowance",
		"opaque_backend_conformance_claimed":false
	}))
}

pub(super) fn goal_report(
	image: &FullImage,
	params: &FullGate,
	prepared: &gate::PreparedParent,
	goal: &SafeImprovement,
) -> Result<Value> {
	let hidden_bytes: Vec<u8> = prepared
		.hidden
		.iter()
		.flatten()
		.flat_map(|x| x.to_le_bytes())
		.collect();
	let fixed_b: Vec<u8> = image.parameters[1].words()[147..]
		.iter()
		.flat_map(|x| x.to_le_bytes())
		.collect();
	let target = goal
		.target
		.as_ref()
		.map(|target| -> Result<Value> {
			Ok(json!({
				"state":target.state,"state_id":params.state_ids[target.state],"action":target.action,
				"exact_advantage":scalar(&target.advantage)?
			}))
		})
		.transpose()?;
	let legal = (0..prepared.graph().node_count())
		.map(|index| prepared.graph().action_mask(index))
		.collect::<std::result::Result<Vec<_>, _>>()?;
	let terminal_words: Vec<Vec<String>> = prepared
		.readout
		.terminal_score_words
		.iter()
		.map(|row| row.iter().map(|word| format!("{word:016x}")).collect())
		.collect();
	let path: Vec<_> = goal
		.path
		.iter()
		.map(|step| {
			json!({
				"state":step.state,"action":step.action,"edge_index":step.edge_index,
				"successor":step.successor,"probability_word":format!("{:016x}",step.probability_word)
			})
		})
		.collect();
	let lower = goal
		.strict_root_gain_lower_bound
		.as_ref()
		.map(scalar)
		.transpose()?;
	Ok(json!({
		"schema":"hepta.weight.native-safe-strict-goal.v1","goal_profile":PROFILE,
		"available":goal.target.is_some(),
		"initial_state_index":prepared.graph().initial(),"states":prepared.graph().node_count(),
		"unavailable_scope":"only this deterministic sufficient safe-path family; no global weight-family infeasibility claim",
		"objective_profile":composed::OBJECTIVE_PROFILE,
		"parent_and_original_anchor_sha256":image.model.sha(),
		"fixed_noneditable_model_semantics_sha256":image.fixed_identity,
		"fixed_b49_words_sha256":encoding::sha(&fixed_b),
		"graph_sha256":params.graph_sha256,"feature_sha256":params.feature_sha256,
		"state_order_sha256":params.state_order_sha256,"feature_binding_sha256":params.feature_binding_sha256,
		"native_hidden_f64_le_sha256":encoding::sha(&hidden_bytes),
		"native_parent_score_trace_sha256":prepared.readout.trace_sha256,
		"native_parent_exact_values_trace_sha256":baseline_trace(&goal.baseline_values,&params.state_ids)?,
		"terminal_winners":prepared.readout.terminal_actions,
		"terminal_score_words_order_0_4_5":terminal_words,"legal_action_masks":legal,
		"baseline_actions":prepared.readout.actions,
		"cover_masks":goal.cover_masks,"safe_masks":goal.safe_masks,
		"required_actions":goal.required_actions,"ordinary_witnesses":goal.ordinary_witnesses,
		"target":target,"path":path,"strict_root_gain_lower_bound":lower,
		"target_selection":"first positive covered advantage in FIFO safe positive-mass reachability; action-index then original-edge order; first predecessor; no alternative target retry",
		"work":{
			"exact_policy_evaluations":goal.work.policy_evaluations,
			"policy_selected_action_rows":goal.work.policy_selected_action_rows,
			"policy_selected_edge_terms":goal.work.policy_selected_edge_terms,
			"cover_action_rows":goal.work.cover_action_rows,"cover_edge_terms":goal.work.cover_edge_terms,
			"bfs_visited_states":goal.work.bfs_visited_states,"bfs_examined_edge_terms":goal.work.bfs_examined_edge_terms,
			"strict_bound_edge_products":goal.work.strict_bound_edge_products
		},
		"supplied_feature_semantics_verified":false,"physical_law_verified":false,
		"probability_renormalization_performed":false,"global_optimality_verified":false
	}))
}

pub(super) fn source(name: &str, bytes: usize, sha256: &str) -> planner::SourceReference {
	planner::SourceReference {
		name: name.into(),
		bytes: bytes as u64,
		sha256: sha256.into(),
	}
}

pub fn plan_transact(
	anchor: FullCheckpoint,
	objective_profile: String,
	planning_profile: String,
	goal_profile: String,
	params: FullGate,
) -> Result<Value> {
	ensure!(
		objective_profile == composed::OBJECTIVE_PROFILE
			&& planning_profile == planner::ORIGINAL_TRUNK_PROFILE
			&& goal_profile == PROFILE,
		"strict operation requires the exact objective, original-trunk and goal profiles"
	);
	ensure!(
		params.require_all_states_nondecreasing,
		"strict operation requires the complete all-state floor"
	);
	ensure!(
		encoding::f64_word(&params.minimum_gain_word)? == 0.,
		"this strict-path profile uses the original strict-greater-than-zero gate"
	);
	let image = FullImage::admit(&anchor)?;
	let domain = anchor_domain(&image)?;
	let before = rounding::check_numeric_profile()?;
	let mut prepared = gate::prepare(&image, &image, &params)?;
	let states = prepared.graph().node_count();
	ensure!(
		prepared
			.hidden
			.iter()
			.all(|row| row.iter().all(|x| x.is_finite() && x.abs() <= 1.)
				&& row[48].to_bits() == 1f64.to_bits()),
		"complete bounded native H49 and bias-one required"
	);
	ensure!(
		prepared
			.readout
			.terminal_score_words
			.iter()
			.flatten()
			.all(|word| {
				let x = f64::from_bits(*word);
				x.is_finite() && x.abs() <= 1.
			}),
		"complete fixed terminal scores must lie in minus one through one"
	);
	let goal = prepared.compile_safe_improvement()?;
	let evidence = goal_report(&image, &params, &prepared, &goal)?;
	let evidence_bytes = serde_json::to_vec(&evidence)?;
	let evidence_sha = encoding::sha(&evidence_bytes);
	let request_binding = encoding::sha(&serde_json::to_vec(&params)?);
	let mut report = json!({
		"schema":SCHEMA,"operation":OPERATION,"family":FAMILY,
		"goal_profile":PROFILE,"planning_profile":planner::ORIGINAL_TRUNK_PROFILE,
		"objective_profile":composed::OBJECTIVE_PROFILE,
		"session_parent_sha256":image.model.sha(),"anchor_checkpoint_sha256":image.model.sha(),
		"fixed_noneditable_model_semantics_sha256":image.fixed_identity,
		"gate_request_binding_sha256":request_binding,
		"status":"STRICT_GOAL_UNAVAILABLE_PARENT_RETAINED","accepted":false,
		"inspection":super::inspect(anchor.clone())?,"circuit":composed::circuit(&image),
		"domain":domain,"goal":evidence,"goal_evidence_sha256":evidence_sha,
		"compiled_halfspaces":Value::Null,"generated_summary":Value::Null,
		"numerical_profile":NUMERICAL_PROFILE,"numerical_planning":Value::Null,
		"numerical_planning_sha256":Value::Null,
		"composed":Value::Null,"final_sha256":image.model.sha(),"final_checkpoint_hex":anchor.bytes_hex,
		"parent_retained_complete_bytes_verified":true,"transaction_rollback_verified":false
	});
	for key in [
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
	] {
		report[key] = json!(false);
	}
	report["original_parent_equals_norm_anchor"] = json!(true);
	report["source49_and_all_state_profile_required"] = json!(true);
	report["stored_candidate_halfspaces_mandatory"] = json!(true);
	report["minimum_gain_word"] = json!(params.minimum_gain_word);
	report["scope"]=json!("one deterministic graph-derived sufficient strict family, bounded numerical Q147 proposal and complete stored-DAG transaction; same-call native H/parent readout/value preparation; no physical provenance, market utility, general NDU or production activation claim");
	let mut row_binding = String::new();
	let mut numerical_certificate_sha = String::new();
	let mut compose_binding = String::new();
	let mut optimizer_calls = 0u64;
	let mut transactions = 0u64;
	let mut quality_gate = false;
	if goal.target.is_some() {
		let compiled = rows::compile(&image, &prepared, &goal, &evidence_sha)?;
		row_binding = compiled.binding.clone();
		report["compiled_halfspaces"] = compiled.report;
		if let Some(wire) = compiled.wire {
			let numerical =
				clearance::prepare(&wire, image.model.sha(), &evidence_sha, &row_binding)?;
			numerical_certificate_sha = numerical.certificate_sha256.clone();
			report["numerical_planning"] = numerical.report;
			report["numerical_planning_sha256"] = json!(numerical_certificate_sha);
			if numerical.problem.is_none() {
				report["status"] = json!("NUMERICAL_CLEARANCE_UNAVAILABLE_PARENT_RETAINED");
			}
			if let Some(numerical_problem) = numerical.problem {
				let mut sources = vec![
					source(
						composed::GRAPH_SOURCE_NAME,
						params.graph_wire_hex.len() / 2,
						&params.graph_sha256,
					),
					source(
						composed::FEATURE_SOURCE_NAME,
						params.feature_f64_le_hex.len() / 2,
						&params.feature_sha256,
					),
					source(
						"native_hidden_h49",
						states * 49 * 8,
						report["goal"]["native_hidden_f64_le_sha256"]
							.as_str()
							.context("hidden identity")?,
					),
					source("native_strict_goal", evidence_bytes.len(), &evidence_sha),
				];
				sources.extend(numerical_problem.sources());
				let summary = planner::bind_generated_summary(&image, wire, sources)?;
				report["generated_summary"] = serde_json::to_value(&summary)?;
				let composed = composed::plan_transact_prepared(
					anchor,
					objective_profile,
					summary,
					params,
					prepared,
					numerical_problem,
				)?;
				optimizer_calls = composed["optimizer_invocations"]
					.as_u64()
					.context("optimizer work")?;
				transactions = composed["full_transaction_invocations"]
					.as_u64()
					.context("transaction work")?;
				quality_gate = !composed["transaction"]["gate"].is_null();
				if quality_gate {
					ensure!(
						composed["transaction"]["gate"]["parent_hidden_f64_le_sha256"]
							== report["goal"]["native_hidden_f64_le_sha256"]
							&& composed["transaction"]["gate"]["parent_exact_values_trace_sha256"]
								== report["goal"]["native_parent_exact_values_trace_sha256"],
						"prepared H and baseline value identity did not join the final gate"
					);
				}
				if composed["accepted"] == true {
					ensure!(
						composed["strict_stored_halfspaces_pass"] == true
							&& composed["transaction"]["gate"]
								["internally_compiled_strict_family_membership_verified"]
								== true && composed["transaction"]["gate"]
							["internally_compiled_strict_root_bound_verified"]
							== true,
						"strict acceptance lacks stored-delta, family or lower-bound evidence"
					);
				}
				for key in [
					"accepted",
					"status",
					"final_sha256",
					"final_checkpoint_hex",
					"parent_retained_complete_bytes_verified",
					"transaction_rollback_verified",
				] {
					report[key] = composed[key].clone();
				}
				compose_binding = composed["composition_binding_sha256"]
					.as_str()
					.context("composition identity")?
					.into();
				report["composed"] = composed;
			}
		}
	}
	let after = rounding::check_numeric_profile()?;
	ensure!(
		before.mxcsr_control == after.mxcsr_control,
		"strict compilation numerical control drift"
	);
	report["numeric_profile"] = json!({"mxcsr_control":after.mxcsr_control,
		"separated_word":format!("{:016x}",after.separated_word),"fused_word":format!("{:016x}",after.fused_word),
		"underflow_word":format!("{:016x}",after.underflow_word),"tiny_add_word":format!("{:016x}",after.tiny_add_word)});
	report["work"] = json!({
		"native_hidden_rows":states,"native_full_head_rows_at_least":if quality_gate{2*states}else{states},
		"native_exact_policy_evaluations_at_least":if quality_gate{2}else{1},
		"arithmetic_call_counts_complete":transactions==0 || quality_gate,
		"same_call_parent_preparation_reused":quality_gate,"optimizer_invocations":optimizer_calls,
		"full_transaction_invocations":transactions,"gradient_steps":0,"new_worlds":0,
		"count_scope":"full gate counts include the one prepared parent H/head/DP; they are not additional calls; if a candidate errors before a gate report, extra head/DP work is unconfirmed"
	});
	let accepted = if report["accepted"] == true {
		"accepted=true"
	} else {
		"accepted=false"
	};
	let binding = encoding::framed_sha(
		BINDING_DOMAIN,
		&[
			PROFILE.as_bytes(),
			composed::OBJECTIVE_PROFILE.as_bytes(),
			planner::ORIGINAL_TRUNK_PROFILE.as_bytes(),
			image.model.sha().as_bytes(),
			image.fixed_identity.as_bytes(),
			request_binding.as_bytes(),
			evidence_sha.as_bytes(),
			row_binding.as_bytes(),
			numerical_certificate_sha.as_bytes(),
			compose_binding.as_bytes(),
			report["final_sha256"]
				.as_str()
				.context("final identity")?
				.as_bytes(),
			report["status"]
				.as_str()
				.context("strict status")?
				.as_bytes(),
			accepted.as_bytes(),
		],
	);
	report["strict_composition_binding_sha256"] = json!(binding);
	Ok(report)
}

#[cfg(test)]
#[path = "full_network_strict_tests.rs"]
mod tests;
