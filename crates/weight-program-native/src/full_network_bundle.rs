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

//! Two bound graph goals, one shared Q147 proposal and one atomic private result.
//! All goals and rows are derived here; no supplied targets or teacher are admitted.
use super::{
	clearance, composed, gate, hidden, planner, strict, FullCheckpoint, FullGate, FullImage, FAMILY,
};
use crate::json as encoding;
use anyhow::{ensure, Context, Result};
use hepta_bounded_qr_planner::wire;
use hepta_wisa_typed_qualification::rounding;
use serde_json::{json, Value};

#[path = "full_network_bundle_proposal.rs"]
mod proposal;
#[path = "full_network_bundle_rows.rs"]
mod rows;

pub const OPERATION: &str = "plan_strict_bundle_transact_neuron_charge244_q147";
pub const SCHEMA: &str = "hepta.weight.native-strict-two-graph-transaction.v1";
pub const PROFILE: &str = "original-trunk.fixed-B49.two-native-safe-bfs-goals.shared-Q147.v1";
pub const REGISTRY_PROFILE: &str =
	"native-source49.Q-WAIT-READ-REPAIR.weight48-bias1.original-trunk-fixed-B49.v1";
pub const BINDING_DOMAIN: &str = "hepta.weight.native-strict-two-graph-transaction-binding.v1";
pub const GRAPH_COUNT: usize = 2;

struct PreparedGraph {
	params: FullGate,
	parent: gate::PreparedParent,
	goal: Value,
	goal_bytes: Vec<u8>,
	goal_sha: String,
	compiled: Option<strict::rows::CompiledRows>,
}

fn prepare(image: &FullImage, params: FullGate) -> Result<PreparedGraph> {
	let mut parent = gate::prepare(image, image, &params)?;
	ensure!(
		parent
			.hidden
			.iter()
			.all(|row| row.iter().all(|x| x.is_finite() && x.abs() <= 1.)
				&& row[48].to_bits() == 1f64.to_bits()),
		"complete native bounded H49 and exact bias one required"
	);
	ensure!(
		parent
			.readout
			.terminal_score_words
			.iter()
			.flatten()
			.all(|&word| {
				let x = f64::from_bits(word);
				x.is_finite() && x.abs() <= 1.
			}),
		"complete original fixed terminal scores must lie in [-1,1]"
	);
	let goal = parent.compile_safe_improvement()?;
	let evidence = strict::goal_report(image, &params, &parent, &goal)?;
	let goal_bytes = serde_json::to_vec(&evidence)?;
	let goal_sha = encoding::sha(&goal_bytes);
	let compiled = if goal.target.is_some() {
		Some(strict::rows::compile(image, &parent, &goal, &goal_sha)?)
	} else {
		None
	};
	Ok(PreparedGraph {
		params,
		parent,
		goal: evidence,
		goal_bytes,
		goal_sha,
		compiled,
	})
}

fn registry(image: &FullImage) -> Result<Value> {
	let b_bytes: Vec<u8> = image.parameters[1].words()[147..]
		.iter()
		.flat_map(|word| word.to_le_bytes())
		.collect();
	Ok(json!({
		"schema":"hepta.weight.strict-bundle-coordinate-registry.v1","profile":REGISTRY_PROFILE,
		"original_checkpoint_sha256":image.model.sha(),
		"complete_original_nonhead_identity_sha256":image.model.fixed_identity()?,
		"fixed_noneditable_model_semantics_sha256":image.fixed_identity,
		"fixed_b49_words_sha256":encoding::sha(&b_bytes),
		"named_source_binding_sha256":encoding::sha(include_bytes!("../SOURCE_BINDING.json")),
		"named_source_binding_is_complete_execution_closure":false,
		"hidden_profile":hidden::PROFILE,"readout_products_per_head_row":49,"readout_additions_per_head_row":49,
		"readout_order":"source49: 49 separated products; columns 0..47 in eight lanes with five ordered additions per lane, seven fixed pairwise reductions, then product 48 and final positive-zero add",
		"coordinate_rows":[
			{"action":1,"role":"WAIT","range":[0,49]},
			{"action":2,"role":"READ","range":[49,98]},
			{"action":3,"role":"REPAIR","range":[98,147]}
		],
		"mapping":"each Q row is network.w2[row][0..48], followed by network.b2[row]",
		"changing_checkpoint_source_layout_or_routing_requires_new_binding":true,
		"role_names_alone_authorize_parameter_reuse":false,
		"semantic_feature_or_market_provenance_verified":false,
	}))
}

fn graph_record(index: usize, graph: &PreparedGraph) -> Result<Value> {
	Ok(json!({
		"graph":index,"gate_request_binding_sha256":encoding::sha(&serde_json::to_vec(&graph.params)?),
		"goal":graph.goal,"goal_evidence_sha256":graph.goal_sha,
		"compiled_halfspaces":graph.compiled.as_ref().map(|c|&c.report),
		"source_semantic_wire_location":"reconstruct in source-row order from the union semantic wire and complete graph row map",
	}))
}

pub fn binding(parts: &[&[u8]]) -> String {
	encoding::framed_sha(BINDING_DOMAIN, parts)
}

pub fn plan_transact(
	anchor: FullCheckpoint,
	objective_profile: String,
	planning_profile: String,
	goal_profile: String,
	params: Vec<FullGate>,
) -> Result<Value> {
	ensure!(objective_profile == composed::OBJECTIVE_PROFILE
		&& planning_profile == planner::ORIGINAL_TRUNK_PROFILE && goal_profile == PROFILE,
		"shared operation requires the exact additive objective, original trunk and two-graph goal profiles");
	ensure!(
		params.len() == GRAPH_COUNT,
		"exactly two ordered complete graph gates required"
	);
	for gate in &params {
		ensure!(gate.require_all_states_nondecreasing && encoding::f64_word(&gate.minimum_gain_word)? == 0.,
			"every shared graph requires its complete all-state floor and original strict-greater-than-zero gate");
	}
	let before = rounding::check_numeric_profile()?;
	let image = FullImage::admit(&anchor)?;
	let domain = strict::anchor_domain(&image)?;
	// Pre-admit both complete identities before any hidden calculation. Existing
	// prepare then performs its unchanged own admission: two extra bounded decodes,
	// not extra hidden/readout/DP calls or an externally supplied activation cache.
	for gate in &params {
		gate::admit_evidence(&image, &image, gate)?;
	}
	let request_sha = encoding::sha(&serde_json::to_vec(&params)?);
	let registry = registry(&image)?;
	let registry_sha = encoding::sha(&serde_json::to_vec(&registry)?);
	let mut prepared = Vec::with_capacity(GRAPH_COUNT);
	for gate in params {
		prepared.push(prepare(&image, gate)?);
	}
	let states: usize = prepared
		.iter()
		.map(|graph| graph.parent.graph().node_count())
		.sum();
	let graph_reports = prepared
		.iter()
		.enumerate()
		.map(|(i, g)| graph_record(i, g))
		.collect::<Result<Vec<_>>>()?;
	let goal_sequence: Vec<_> = prepared
		.iter()
		.map(|graph| graph.goal_sha.as_bytes())
		.collect();
	let goals_sha = encoding::framed_sha(
		"hepta.weight.strict-bundle-ordered-goals.v1",
		&goal_sequence,
	);
	let mut report = json!({
		"schema":SCHEMA,"operation":OPERATION,"family":FAMILY,"goal_profile":PROFILE,
		"per_graph_goal_profile":strict::PROFILE,"planning_profile":planner::ORIGINAL_TRUNK_PROFILE,
		"objective_profile":composed::OBJECTIVE_PROFILE,"numerical_profile":strict::NUMERICAL_PROFILE,
		"session_parent_sha256":image.model.sha(),"anchor_checkpoint_sha256":image.model.sha(),
		"fixed_noneditable_model_semantics_sha256":image.fixed_identity,
		"coordinate_registry":registry,"coordinate_registry_sha256":registry_sha,
		"gate_sequence_request_sha256":request_sha,"ordered_goal_evidence_sha256":goals_sha,
		"inspection":super::inspect(anchor.clone())?,
		"circuit":composed::circuit(&image),"domain":domain,"graphs":graph_reports,
		"semantic_union":Value::Null,"presolve":Value::Null,"generated_summary":Value::Null,
		"numerical_planning":Value::Null,"numerical_planning_sha256":Value::Null,
		"planning":Value::Null,"decision":Value::Null,
		"accepted":false,"status":"SOME_STRICT_GOAL_UNAVAILABLE_PARENT_RETAINED",
		"final_sha256":image.model.sha(),"final_checkpoint_hex":anchor.bytes_hex,
		"parent_retained_complete_bytes_verified":true,"transaction_rollback_verified":false,
		"original_parent_equals_norm_anchor":true,"one_shared_Q147_delta":true,
		"all_graphs_required_before_acceptance":true,"stored_candidate_halfspaces_mandatory":true,
		"scope":"two fixed ordered sufficient safe-path families, one original Q147 ball, one candidate and both complete stored-dyadic graph value gates; no independent-world generalization or production authority",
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
		"unknown_execution_state_is_rollback",
	] {
		report[key] = json!(false);
	}
	let mut optimizer_calls = 0usize;
	let mut row_binding = String::new();
	let mut certificate_sha = String::new();
	let mut summary_binding = String::new();
	let mut program_sha = String::new();
	let mut candidate_sha = String::new();
	let mut decision_sha = String::new();
	if prepared.iter().all(|graph| graph.compiled.is_some()) {
		if prepared.iter().all(|graph| {
			graph
				.compiled
				.as_ref()
				.is_some_and(|rows| rows.wire.is_some())
		}) {
			let sources = prepared
				.iter()
				.map(|graph| {
					Ok(rows::SourceRows {
						graph_sha256: &graph.params.graph_sha256,
						goal_sha256: &graph.goal_sha,
						state_ids: &graph.params.state_ids,
						compiled: graph.compiled.as_ref().context("compiled graph rows")?,
					})
				})
				.collect::<Result<Vec<_>>>()?;
			let merged = rows::merge(&sources, image.model.sha())?;
			row_binding = merged.binding;
			report["semantic_union"] = merged.report;
			report["status"] = json!("SEMANTIC_UNION_UNAVAILABLE_PARENT_RETAINED");
			if let Some(wire) = merged.wire {
				let semantic = wire::decode(&wire).map_err(anyhow::Error::msg)?;
				let presolve = rows::presolve(&semantic, &image)?;
				let excluded = presolve["fixed_semantic_family_in_original_ball_excluded"] == true;
				report["presolve"] = presolve;
				report["semantic_union"]["semantic_problem_wire_hex"] = json!(encoding::hex(&wire));
				report["status"] = json!("FIXED_SEMANTIC_BRANCH_EXCLUDED_PARENT_RETAINED");
				if !excluded {
					let numerical =
						clearance::prepare(&wire, image.model.sha(), &goals_sha, &row_binding)?;
					certificate_sha = numerical.certificate_sha256;
					report["numerical_planning"] = numerical.report;
					report["numerical_planning_sha256"] = json!(certificate_sha);
					report["status"] = json!("NUMERICAL_CLEARANCE_UNAVAILABLE_PARENT_RETAINED");
					if let Some(numerical_problem) = numerical.problem {
						let mut references = Vec::new();
						for (index, graph) in prepared.iter().enumerate() {
							references.push(strict::source(
								&format!("graph_{index}_compiled_wire"),
								graph.params.graph_wire_hex.len() / 2,
								&graph.params.graph_sha256,
							));
							references.push(strict::source(
								&format!("graph_{index}_feature_x85"),
								graph.params.feature_f64_le_hex.len() / 2,
								&graph.params.feature_sha256,
							));
							references.push(strict::source(
								&format!("graph_{index}_native_h49"),
								graph.parent.graph().node_count() * 49 * 8,
								graph.goal["native_hidden_f64_le_sha256"]
									.as_str()
									.context("native H identity")?,
							));
							references.push(strict::source(
								&format!("graph_{index}_native_goal"),
								graph.goal_bytes.len(),
								&graph.goal_sha,
							));
						}
						references.extend(numerical_problem.sources());
						let summary = planner::bind_generated_summary(&image, wire, references)?;
						summary_binding = summary.summary_binding_sha256.clone();
						report["generated_summary"] = serde_json::to_value(&summary)?;
						// The wire is retained once in the summary, not duplicated for
						// each graph. Every original source is reconstructible via maps.
						report["semantic_union"]["semantic_problem_wire_hex"] = Value::Null;
						report["semantic_union"]["semantic_problem_wire_location"] =
							json!("generated_summary.problem_wire_hex");
						optimizer_calls = 1;
						let proposed = proposal::propose(&image, &summary, numerical_problem)?;
						program_sha = proposed.report["program_sha256"]
							.as_str()
							.unwrap_or("")
							.into();
						candidate_sha = proposed.report["planned_candidate_sha256"]
							.as_str()
							.unwrap_or("")
							.into();
						report["status"] = proposed.report["status"].clone();
						report["planning"] = proposed.report;
						if let Some(pending) = proposed.pending {
							let goals: Vec<_> =
								prepared.iter().map(|graph| graph.goal.clone()).collect();
							let gates = prepared
								.into_iter()
								.map(|graph| (graph.params, graph.parent))
								.collect();
							let decision =
								proposal::verify_and_decide(&image, pending, gates, &goals)?;
							decision_sha = encoding::sha(&serde_json::to_vec(&decision)?);
							for key in [
								"accepted",
								"status",
								"final_sha256",
								"final_checkpoint_hex",
								"parent_retained_complete_bytes_verified",
							] {
								report[key] = decision[key].clone();
							}
							report["transaction_rollback_verified"] =
								decision["rollback_complete_source_bytes_verified"].clone();
							report["planning"]["full_value_gate_started"] = json!(true);
							report["planning"]["private_parameters_restored"] =
								decision["rollback_words_verified"].clone();
							report["decision"] = decision;
						}
					}
				}
			}
		} else {
			report["status"] = json!("SOME_GRAPH_ROWS_UNAVAILABLE_PARENT_RETAINED");
		}
	}
	let after = rounding::check_numeric_profile()?;
	ensure!(
		before.mxcsr_control == after.mxcsr_control,
		"shared native compilation numerical control drift"
	);
	report["numeric_profile"] = json!({"mxcsr_control":after.mxcsr_control,
		"separated_word":format!("{:016x}",after.separated_word),"fused_word":format!("{:016x}",after.fused_word),
		"underflow_word":format!("{:016x}",after.underflow_word),"tiny_add_word":format!("{:016x}",after.tiny_add_word)});
	let completed = report["decision"]["gate_calls_completed"]
		.as_u64()
		.unwrap_or(0);
	let complete_counts = report["decision"].is_null()
		|| report["decision"]["arithmetic_call_counts_complete"] == true;
	let candidate_head_rows: u64 = report["decision"]["gate_results"]
		.as_array()
		.into_iter()
		.flatten()
		.map(|item| {
			item["gate"]["candidate_actions"]
				.as_array()
				.map_or(0, |actions| actions.len() as u64)
		})
		.sum();
	report["work"] = json!({
		"graphs_prepared":GRAPH_COUNT,"bound_evidence_admissions":2*GRAPH_COUNT,
		"native_hidden_rows":states,"native_full_head_rows_at_least":states as u64+candidate_head_rows,
		"native_exact_policy_evaluations_at_least":GRAPH_COUNT as u64+completed,
		"optimizer_invocations":optimizer_calls,
		"ISA_executions_started":report["planning"]["ISA_executions_started"].as_u64().unwrap_or(0),
		"ISA_executions_completed":report["planning"]["ISA_executions_completed"].as_u64().unwrap_or(0),
		"candidate_materializations_started":report["planning"]["candidate_materializations_started"].as_u64().unwrap_or(0),
		"candidate_materializations_completed":report["planning"]["candidate_materializations_completed"].as_u64().unwrap_or(0),
		"gate_calls_completed":completed,"arithmetic_call_counts_complete":complete_counts,
		"per_graph_parameter_applications":0,"gradient_steps":0,"new_worlds":0,
		"incomplete_call_scope":"completed call counters are lower bounds after an errored gate; unreturned work is not zero",
	});
	let accepted = if report["accepted"] == true {
		"accepted=true"
	} else {
		"accepted=false"
	};
	let final_sha = report["final_sha256"]
		.as_str()
		.context("shared final identity")?;
	let status = report["status"].as_str().context("shared status")?;
	let joined = binding(&[
		PROFILE.as_bytes(),
		composed::OBJECTIVE_PROFILE.as_bytes(),
		planner::ORIGINAL_TRUNK_PROFILE.as_bytes(),
		image.model.sha().as_bytes(),
		image.fixed_identity.as_bytes(),
		registry_sha.as_bytes(),
		request_sha.as_bytes(),
		goals_sha.as_bytes(),
		row_binding.as_bytes(),
		certificate_sha.as_bytes(),
		summary_binding.as_bytes(),
		program_sha.as_bytes(),
		candidate_sha.as_bytes(),
		decision_sha.as_bytes(),
		final_sha.as_bytes(),
		status.as_bytes(),
		accepted.as_bytes(),
	]);
	report["decision_payload_sha256"] = if decision_sha.is_empty() {
		Value::Null
	} else {
		json!(decision_sha)
	};
	report["bundle_binding_sha256"] = json!(joined);
	Ok(report)
}

/// Immutable storage-word validation for the owner. This uses the existing ISA
/// arithmetic primitive, not an independent rounding implementation or an ISA
/// transaction. No parameter is written and no journal is created.
pub fn verify_q147_storage_add(original: &[u64], point: &[u64], stored: &[u64]) -> Result<()> {
	ensure!(
		original.len() == 147 && point.len() == 147 && stored.len() == 147,
		"complete Q147 storage-add vectors required"
	);
	let before = rounding::check_numeric_profile()?;
	for ((&q, &d), &candidate) in original.iter().zip(point).zip(stored) {
		let q = f64::from_bits(q);
		let d = f64::from_bits(d);
		ensure!(
			q.is_finite() && d.is_finite() && f64::from_bits(candidate).is_finite(),
			"finite Q147 storage-add words required"
		);
		let product = rounding::multiply(1., d)?;
		ensure!(
			rounding::add(q, product)?.to_bits() == candidate,
			"stored Q147 word differs from the bound proposal add"
		);
	}
	ensure!(
		before.mxcsr_control == rounding::check_numeric_profile()?.mxcsr_control,
		"owner storage-add numerical control drift"
	);
	Ok(())
}

#[cfg(test)]
#[path = "full_network_bundle_tests.rs"]
mod tests;
