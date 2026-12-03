// Copyright 2026 TrillionniumFoundation
// Licensed under the Apache License, Version 2.0.

//! One internally joined proposal and complete-state transaction.
//! The original anchor is also the session parent in this version. Named
//! constraint-source commitments do not prove their semantic derivation.

use super::{
	clearance::StrictNumericalProblem, gate, planner, FullCheckpoint, FullGate, FullImage, FAMILY,
};
use crate::{admission::MAX_CHECKPOINT_BYTES, json as encoding, request::Instruction};
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};

pub const OPERATION: &str = "plan_transact_neuron_charge244_q147";
pub const SCHEMA: &str = "hepta.weight.native-plan-transaction.v1";
pub const OBJECTIVE_PROFILE: &str =
	"hepta.renewal.six-tick.stored-f64-dyadic-additive-no-renormalization.v1";
pub const BINDING_DOMAIN: &str = "hepta.weight.native-plan-transaction-binding.v1";
pub const GRAPH_SOURCE_NAME: &str = "compiled_graph_wire";
pub const FEATURE_SOURCE_NAME: &str = "feature_x85";

fn required_source(
	summary: &planner::ConditionalQ147,
	name: &str,
	sha: &str,
	bytes: usize,
) -> Result<()> {
	let sources: Vec<_> = summary
		.sources
		.iter()
		.filter(|item| item.name == name)
		.collect();
	ensure!(
		sources.len() == 1 && sources[0].sha256 == sha && sources[0].bytes == bytes as u64,
		"composed planning source must bind the complete gate {name} bytes"
	);
	Ok(())
}

pub(super) fn circuit(image: &FullImage) -> Value {
	json!({
		"schema":"hepta.weight.admitted-neuron-circuit-map.v1",
		"complete_checkpoint_sha256":image.model.sha(),
		"fixed_noneditable_model_semantics_sha256":image.fixed_identity,
		"scope":"admitted fixed architecture and declared feature-profile roles; not causal circuit discovery",
		"input_dimensions":85,"hidden_dimensions":48,"hidden_activation":"qualified dot85/tanh profile",
		"declared_input_layout":[
			{"range":[0,43],"role":"public"},
			{"range":[43,76],"role":"mass"},
			{"range":[76,85],"role":"bank"}
		],
		"readout_roles":[
			{"row":0,"role":"WAIT continuation score","words":49},
			{"row":1,"role":"READ continuation score","words":49},
			{"row":2,"role":"REPAIR continuation score","words":49},
			{"row":3,"role":"sigmoid belief for paired binary submit scores","words":49}
		],
		"editable_views":["network.w1[0..48][3]","network.w2[0..4][0..48] and b2[0..4]"],
		"feature_producer_execution_authenticated":false,
		"physical_reset_or_financial_call_put_semantics_verified":false,
		"general_ndu_aggregator_verified":false
	})
}

/// Shared documented framing; the owner reconstructs every component from its
/// captured request and the independently checked nested reports.
pub fn binding(parts: &[&[u8]]) -> String {
	encoding::framed_sha(BINDING_DOMAIN, parts)
}

pub fn plan_transact(
	anchor: FullCheckpoint,
	objective_profile: String,
	planning_profile: String,
	summary: planner::ConditionalQ147,
	gate: FullGate,
) -> Result<Value> {
	plan_transact_internal(
		anchor,
		objective_profile,
		planning_profile,
		summary,
		gate,
		None,
		None,
	)
}

/// Only the graph-derived compiler can provide this non-deserializable token.
/// Unlike the legacy conditional planner, it requires every exact stored-delta
/// halfspace before dispatching the final candidate transaction.
pub(super) fn plan_transact_prepared(
	anchor: FullCheckpoint,
	objective_profile: String,
	summary: planner::ConditionalQ147,
	gate: FullGate,
	prepared: gate::PreparedParent,
	numerical: StrictNumericalProblem,
) -> Result<Value> {
	plan_transact_internal(
		anchor,
		objective_profile,
		planner::ORIGINAL_TRUNK_PROFILE.into(),
		summary,
		gate,
		Some(prepared),
		Some(numerical),
	)
}

fn plan_transact_internal(
	anchor: FullCheckpoint,
	objective_profile: String,
	planning_profile: String,
	summary: planner::ConditionalQ147,
	gate: FullGate,
	prepared: Option<gate::PreparedParent>,
	numerical: Option<StrictNumericalProblem>,
) -> Result<Value> {
	ensure!(
		prepared.is_some() == numerical.is_some(),
		"strict prepared parent and P+ token must travel together"
	);
	let require_exact_stored_halfspaces = prepared.is_some();
	ensure!(
		gate.require_all_states_nondecreasing,
		"composed transaction requires the complete all-state parent floor"
	);
	ensure!(
		objective_profile == OBJECTIVE_PROFILE,
		"unsupported composed objective profile"
	);
	ensure!(
		matches!(
			planning_profile.as_str(),
			planner::ZERO_CHARGE_PROFILE | planner::ORIGINAL_TRUNK_PROFILE
		),
		"unsupported composed planning profile"
	);
	let preserve_trunk = planning_profile == planner::ORIGINAL_TRUNK_PROFILE;
	let image = FullImage::admit(&anchor)?;
	// The same admission function is used by the actual gate. This preflight
	// performs no neural work or policy DP and rejects malformed evidence before QR.
	let admitted = gate::admit_evidence(&image, &image, &gate)?;
	let states = admitted.graph.node_count();
	drop(admitted);
	required_source(
		&summary,
		GRAPH_SOURCE_NAME,
		&gate.graph_sha256,
		gate.graph_wire_hex.len() / 2,
	)?;
	required_source(
		&summary,
		FEATURE_SOURCE_NAME,
		&gate.feature_sha256,
		gate.feature_f64_le_hex.len() / 2,
	)?;
	let summary_sha = summary.summary_binding_sha256.clone();
	let problem_sha = summary.problem_sha256.clone();
	let evidence = json!({
		"objective_profile":OBJECTIVE_PROFILE,"planning_profile":planning_profile,"graph_sha256":gate.graph_sha256,
		"feature_sha256":gate.feature_sha256,"state_order_sha256":gate.state_order_sha256,
		"feature_binding_sha256":gate.feature_binding_sha256,
		"minimum_gain_word":gate.minimum_gain_word,"require_all_states_nondecreasing":true,
		"states":states,"planning_problem_sha256":problem_sha,
		"planning_summary_binding_sha256":summary_sha,
		"recurrence":"terminal stored payoff; otherwise sum of each stored p times (successor value minus that edge fee)",
		"probability_renormalization_performed":false
	});
	let inspection = super::inspect(anchor.clone())?;
	let planning = match numerical {
		Some(numerical) => planner::plan_with_clearance(anchor.clone(), summary, numerical)?,
		None => planner::plan_with_profile(anchor.clone(), summary, &planning_profile)?,
	};
	ensure!(
		inspection["complete_source_sha256"] == image.model.sha()
			&& planning["anchor_checkpoint_sha256"] == image.model.sha()
			&& planning["requires_session_parent_sha256"] == image.model.sha()
			&& planning["fixed_noneditable_model_semantics_sha256"] == image.fixed_identity
			&& planning["representation_profile"] == planning_profile
			&& planning["summary_binding_sha256"] == summary_sha
			&& planning["problem_sha256"] == problem_sha,
		"internal inspection/planning identity join differs"
	);
	let numerical_ready = planning["proposal_ready"]
		.as_bool()
		.context("planning readiness missing")?;
	let exact_halfspaces = planning["stored_candidate_halfspaces"]
		["exact_stored_candidate_satisfies_supplied_halfspaces"]
		== true;
	let ready = numerical_ready && (!require_exact_stored_halfspaces || exact_halfspaces);
	let mut report = json!({
		"schema":SCHEMA,"family":FAMILY,"operation":OPERATION,
		"planning_profile":planning_profile,
		"status":"PLANNING_ABSTAINED_PARENT_RETAINED","accepted":false,
		"session_parent_sha256":image.model.sha(),"anchor_checkpoint_sha256":image.model.sha(),
		"parent_equals_original_anchor":true,
		"fixed_noneditable_model_semantics_sha256":image.fixed_identity,
		"inspection":inspection,"circuit":circuit(&image),"planning":planning,
		"transaction":Value::Null,"gate_identity":evidence,
		"program_sha256":Value::Null,"planned_candidate_sha256":Value::Null,
		"actual_candidate_sha256":Value::Null,"candidate_identity_join_verified":false,
		"final_checkpoint_hex":anchor.bytes_hex,"final_sha256":image.model.sha(),
		"parent_retained_complete_bytes_verified":true,"transaction_rollback_verified":false,
		"optimizer_invocations":1,"full_transaction_invocations":0,
		"caller_supplied_program_accepted":false,"all_state_floor_required":true,
		"source_modified":false,"durable_receipt":false,"live_pointer_changed":false,
		"production_eligible":false
	});
	for key in [
		"summary_semantic_derivation_verified",
		"semantic_law_verified",
		"market_objective_verified",
		"NDU_general_verified",
		"exact_nonconvex_global_optimality_verified",
		"feature_origin_verified_here",
		"arbitrary_mid_episode_policy_switching_authorized",
	] {
		report[key] = json!(false);
	}
	if require_exact_stored_halfspaces {
		report["strict_stored_halfspaces_required"] = json!(true);
		report["strict_stored_halfspaces_pass"] = json!(exact_halfspaces);
		report["strict_planning_refusal"] = if numerical_ready && !exact_halfspaces {
			json!("stored candidate fails one or more internally derived exact halfspaces")
		} else {
			Value::Null
		};
	}
	report["policy_composition_scope"] = json!("accepted complete episode policy; arbitrary stepwise mixing is not authorized; later chaining needs a current-parent all-state gate and CAS or a common-floor action certificate");
	report["scope"] = json!("one internally bound conditional Q147 proposal followed by the fixed supplied-graph full-network gate; original parent equals norm anchor; no production publication, external law proof, or general NDU claim");
	if ready {
		let program_value = report["planning"]["program"].clone();
		let program_sha = encoding::sha(&serde_json::to_vec(&program_value)?);
		ensure!(
			report["planning"]["program_sha256"] == program_sha,
			"generated program commitment mismatch"
		);
		let instructions: Vec<Instruction> = serde_json::from_value(program_value)?;
		ensure!(
			instructions.len() == if preserve_trunk { 1 } else { 5 },
			"profile-specific internal instruction count differs"
		);
		let planned_sha = report["planning"]["planned_candidate_sha256"]
			.as_str()
			.context("planned candidate identity missing")?
			.to_owned();
		let transaction = match prepared {
			Some(prepared) => {
				super::transact_prepared(anchor.clone(), anchor, instructions, gate, prepared)?
			}
			None => super::transact(anchor.clone(), anchor, instructions, gate)?,
		};
		ensure!(
			transaction["session_parent_sha256"] == image.model.sha()
				&& transaction["anchor_checkpoint_sha256"] == image.model.sha()
				&& transaction["fixed_noneditable_model_semantics_sha256"] == image.fixed_identity,
			"internal transaction parent or anchor identity differs"
		);
		let accepted = transaction["accepted"]
			.as_bool()
			.context("transaction decision missing")?;
		let actual_sha = &transaction["candidate_sha256"];
		let joined = !actual_sha.is_null();
		if joined {
			ensure!(
				*actual_sha == planned_sha,
				"planned and actually materialized candidate differ"
			);
		} else {
			ensure!(
				!accepted && transaction["gate"].is_null(),
				"missing candidate identity at quality acceptance"
			);
		}
		let final_raw = encoding::unhex(
			transaction["final_checkpoint_hex"]
				.as_str()
				.context("complete final bytes missing")?,
			MAX_CHECKPOINT_BYTES,
		)?;
		ensure!(
			transaction["final_sha256"] == encoding::sha(&final_raw),
			"composed final checkpoint identity differs"
		);
		if accepted {
			ensure!(
				joined
					&& transaction["gate"]["accepted"] == true
					&& transaction["gate"]["strict_root_gain"] == true
					&& transaction["gate"]["require_all_states_nondecreasing"] == true
					&& transaction["gate"]["all_states_nondecreasing"] == true,
				"composed acceptance lacks the enforced complete-state value gate"
			);
			if preserve_trunk {
				let final_checkpoint = FullCheckpoint {
					sha256: encoding::sha(&final_raw),
					bytes_hex: encoding::hex(&final_raw),
				};
				let final_image = FullImage::admit(&final_checkpoint)?;
				image.same_family(&final_image)?;
				ensure!(
					final_image.parameters[0] == image.parameters[0]
						&& final_image.parameters[1].words()[147..]
							== image.parameters[1].words()[147..]
						&& transaction["gate"]["candidate_hidden_reused_from_current_parent"]
							== true,
					"original-trunk composed acceptance altered protected trunk or B49 words"
				);
			}
		} else {
			ensure!(
				transaction["rollback_complete_source_bytes_verified"] == true
					&& transaction["rollback_words_verified"] == true
					&& final_raw == image.model.bytes(),
				"composed rejection did not restore original complete parent bytes"
			);
		}
		report["status"] = json!(if accepted {
			"ACCEPTED_ON_SUPPLIED_EVIDENCE"
		} else {
			"REJECTED_AND_RESTORED"
		});
		report["accepted"] = json!(accepted);
		report["program_sha256"] = json!(program_sha);
		report["planned_candidate_sha256"] = json!(planned_sha);
		report["actual_candidate_sha256"] = actual_sha.clone();
		report["candidate_identity_join_verified"] = json!(joined);
		report["final_checkpoint_hex"] = transaction["final_checkpoint_hex"].clone();
		report["final_sha256"] = transaction["final_sha256"].clone();
		report["parent_retained_complete_bytes_verified"] = json!(!accepted);
		report["transaction_rollback_verified"] = json!(!accepted);
		report["full_transaction_invocations"] = json!(1);
		report["transaction"] = transaction;
	}
	let fields = [
		OBJECTIVE_PROFILE,
		&planning_profile,
		image.model.sha(),
		&image.fixed_identity,
		&summary_sha,
		&problem_sha,
		report["gate_identity"]["graph_sha256"]
			.as_str()
			.context("graph identity")?,
		report["gate_identity"]["feature_sha256"]
			.as_str()
			.context("feature identity")?,
		report["gate_identity"]["state_order_sha256"]
			.as_str()
			.context("state identity")?,
		report["gate_identity"]["feature_binding_sha256"]
			.as_str()
			.context("feature binding")?,
		report["gate_identity"]["minimum_gain_word"]
			.as_str()
			.context("gain word")?,
		"require_all_states_nondecreasing=true",
		report["program_sha256"].as_str().unwrap_or(""),
		report["planned_candidate_sha256"].as_str().unwrap_or(""),
	];
	let parts: Vec<_> = fields.iter().map(|field| field.as_bytes()).collect();
	let joined_binding = binding(&parts);
	report["composition_binding_sha256"] = json!(joined_binding);
	Ok(report)
}

#[cfg(test)]
#[path = "full_network_composed_tests.rs"]
mod tests;
