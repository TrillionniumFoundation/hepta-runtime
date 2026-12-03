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

//! One existing owner admission and worker frame for one shared-candidate bundle.
//! The projections below reuse semantic checkers; they are not authority frames.
//! This owner verifies storage algebra and report/request consistency, not NN/DP
//! derivation, physical-law authenticity or full Runtime deployment.
use super::{composed, core_json, diagnostic_exact, digest, strict, Intent, MAX_REPORT};
use anyhow::{bail, ensure, Context, Result};
use hepta_weight_program_native::{
	admission::{Family, Model},
	exact,
	full_network::{
		bundle as native, composed as composed_native, planner, strict as strict_native, FullGate,
	},
	request,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
#[path = "weight_program_bundle_candidate.rs"]
mod candidate;
#[path = "weight_program_bundle_rows.rs"]
mod rows;
pub(super) const SCHEMA: &str = native::SCHEMA;
const ROW_BYTES: usize = 148 * 8;

fn text<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
	v[key]
		.as_str()
		.with_context(|| format!("bundle string missing: {key}"))
}
fn count(v: &Value) -> Result<usize> {
	usize::try_from(v.as_u64().context("bundle unsigned count")?).map_err(Into::into)
}
fn array<'a>(v: &'a Value, key: &str, n: usize) -> Result<&'a [Value]> {
	let a = v[key]
		.as_array()
		.with_context(|| format!("bundle array missing: {key}"))?;
	ensure!(a.len() == n, "bundle complete array extent differs: {key}");
	Ok(a)
}
fn scalar(v: &Value, scale: usize) -> Result<exact::Integer> {
	diagnostic_exact(v)?;
	let c = text(v, "coefficient_hex")?;
	let e = v["exponent"].as_i64().context("bundle exact exponent")?;
	ensure!(
		(-(scale as i64)..=16).contains(&e),
		"bundle exact scalar scale domain"
	);
	let mut x = exact::Integer::zero();
	for chunk in c.strip_prefix('-').unwrap_or(c).as_bytes().chunks(16) {
		x = x
			.checked_shl(chunk.len() * 4)?
			.checked_add(&exact::Integer::from_u64(u64::from_str_radix(
				std::str::from_utf8(chunk)?,
				16,
			)?))?;
	}
	x = x.checked_shl(usize::try_from(e + scale as i64)?)?;
	Ok(if c.starts_with('-') { x.negated() } else { x })
}
fn complete_bytes(r: &Value) -> Result<Vec<u8>> {
	let bytes = core_json::unhex(text(r, "final_checkpoint_hex")?, MAX_REPORT / 2)?;
	ensure!(
		!bytes.is_empty() && r["final_sha256"] == core_json::sha(&bytes),
		"bundle final byte identity differs"
	);
	Ok(bytes)
}
fn projection(r: &Value, index: usize) -> Value {
	let graph = &r["graphs"][index];
	json!({"session_parent_sha256":r["session_parent_sha256"],
		"fixed_noneditable_model_semantics_sha256":r["fixed_noneditable_model_semantics_sha256"],
		"inspection":r["inspection"],"domain":r["domain"],"goal":graph["goal"],
		"goal_evidence_sha256":graph["goal_evidence_sha256"],"compiled_halfspaces":graph["compiled_halfspaces"],
		"gate_request_binding_sha256":graph["gate_request_binding_sha256"],"composed":Value::Null})
}
fn flag(v: &Value, key: &str) -> Result<bool> {
	v[key]
		.as_bool()
		.with_context(|| format!("bundle boolean missing: {key}"))
}
fn optional_text<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
	if v[key].is_null() {
		Ok("")
	} else {
		text(v, key)
	}
}

fn check_registry(r: &Value, original: Option<&Model>) -> Result<()> {
	let registry = &r["coordinate_registry"];
	ensure!(r["coordinate_registry_sha256"]==core_json::sha(&serde_json::to_vec(registry)?)
		&&registry["schema"]=="hepta.weight.strict-bundle-coordinate-registry.v1"
		&&registry["profile"]==native::REGISTRY_PROFILE
		&&registry["original_checkpoint_sha256"]==r["session_parent_sha256"]
		&&registry["fixed_noneditable_model_semantics_sha256"]==r["fixed_noneditable_model_semantics_sha256"]
		&&registry["named_source_binding_sha256"]==core_json::sha(include_bytes!("../../crates/weight-program-native/SOURCE_BINDING.json"))
		&&registry["named_source_binding_is_complete_execution_closure"]==false
		&&registry["hidden_profile"]=="hepta.renewal.native-full-hidden-fixed-x85.v1"
		&&registry["mapping"]=="each Q row is network.w2[row][0..48], followed by network.b2[row]"
		&&registry["readout_order"]=="source49: 49 separated products; columns 0..47 in eight lanes with five ordered additions per lane, seven fixed pairwise reductions, then product 48 and final positive-zero add"
		&&registry["readout_products_per_head_row"]==49&&registry["readout_additions_per_head_row"]==49
		&&registry["coordinate_rows"]==json!([
			{"action":1,"role":"WAIT","range":[0,49]},
			{"action":2,"role":"READ","range":[49,98]},
			{"action":3,"role":"REPAIR","range":[98,147]}])
		&&registry["changing_checkpoint_source_layout_or_routing_requires_new_binding"]==true
		&&registry["role_names_alone_authorize_parameter_reuse"]==false
		&&registry["semantic_feature_or_market_provenance_verified"]==false,
		"bundle coordinate registry or source scope differs");
	digest(text(registry, "complete_original_nonhead_identity_sha256")?)?;
	digest(text(registry, "fixed_b49_words_sha256")?)?;
	if let Some(model) = original {
		let b: Vec<u8> = model.parameters()[0].words()[147..]
			.iter()
			.flat_map(|w| w.to_le_bytes())
			.collect();
		ensure!(
			registry["complete_original_nonhead_identity_sha256"] == model.fixed_identity()?
				&& registry["fixed_b49_words_sha256"] == core_json::sha(&b),
			"bundle registry detached from original storage"
		);
	}
	Ok(())
}

pub(super) fn checked(
	r: &Value,
	limits: &Value,
	_intent: &Intent,
) -> Result<(String, Value, Option<Vec<u8>>)> {
	ensure!(
		r["schema"] == SCHEMA
			&& r["operation"] == native::OPERATION
			&& r["family"] == "hepta_neuron_f64_charge_column_and_head"
			&& r["goal_profile"] == native::PROFILE
			&& r["per_graph_goal_profile"] == strict_native::PROFILE
			&& r["planning_profile"] == planner::ORIGINAL_TRUNK_PROFILE
			&& r["objective_profile"] == composed_native::OBJECTIVE_PROFILE
			&& r["numerical_profile"] == strict_native::NUMERICAL_PROFILE
			&& r["anchor_checkpoint_sha256"] == r["session_parent_sha256"]
			&& r["original_parent_equals_norm_anchor"] == true
			&& r["one_shared_Q147_delta"] == true
			&& r["all_graphs_required_before_acceptance"] == true
			&& r["stored_candidate_halfspaces_mandatory"] == true,
		"bundle schema, original anchor or required joint gates differ"
	);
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
		ensure!(r[key] == false, "bundle scope exceeded: {key}");
	}
	for key in [
		"session_parent_sha256",
		"fixed_noneditable_model_semantics_sha256",
		"gate_sequence_request_sha256",
	] {
		digest(text(r, key)?)?;
	}
	check_registry(r, None)?;
	strict::check_domain_and_circuit(r)?;
	ensure!(
		r["circuit"]["declared_input_layout"]
			== json!([
		{"range":[0,43],"role":"public"},{"range":[43,76],"role":"mass"},{"range":[76,85],"role":"bank"}])
			&& r["circuit"]["readout_roles"]
				== json!([
		{"row":0,"role":"WAIT continuation score","words":49},{"row":1,"role":"READ continuation score","words":49},
		{"row":2,"role":"REPAIR continuation score","words":49},{"row":3,"role":"sigmoid belief for paired binary submit scores","words":49}]),
		"bundle declared feature/readout role registry differs"
	);
	ensure!(
		r["numeric_profile"]
			== json!({"mxcsr_control":0x1f80,"separated_word":"0000000000000000",
		"fused_word":"bc90000000000000","underflow_word":"0008000000000000","tiny_add_word":"0000000000000002"}),
		"bundle numeric profile probe differs"
	);
	let mut states = 0usize;
	let mut goal_shas = Vec::new();
	for (index, g) in array(r, "graphs", 2)?.iter().enumerate() {
		ensure!(
			g["graph"] == index
				&& g["goal_evidence_sha256"] == core_json::sha(&serde_json::to_vec(&g["goal"])?),
			"bundle ordered goal identity differs"
		);
		digest(text(g, "gate_request_binding_sha256")?)?;
		let view = projection(r, index);
		let n = strict::check_goal(&view)?;
		strict::check_rows(&view, n)?;
		states += n;
		goal_shas.push(text(g, "goal_evidence_sha256")?.as_bytes());
	}
	ensure!(
		r["ordered_goal_evidence_sha256"]
			== core_json::framed_sha("hepta.weight.strict-bundle-ordered-goals.v1", &goal_shas),
		"bundle ordered goal sequence differs"
	);
	let union = rows::check(r)?;
	let numerical = if r["numerical_planning"].is_null() {
		ensure!(
			r["numerical_planning_sha256"].is_null(),
			"bundle omitted clearance payload"
		);
		None
	} else {
		let mut view = projection(r, 0);
		view["goal_evidence_sha256"] = r["ordered_goal_evidence_sha256"].clone();
		view["compiled_halfspaces"] = r["semantic_union"].clone();
		for key in [
			"numerical_profile",
			"numerical_planning",
			"numerical_planning_sha256",
			"generated_summary",
		] {
			view[key] = r[key].clone();
		}
		Some(strict::check_numerical_projection(&view)?)
	};
	candidate::check_stages(r, &union, numerical.as_ref())?;
	let decision = &r["decision"];
	let mut completed = 0usize;
	let mut candidate_heads = 0usize;
	if !decision.is_null() {
		let reports = decision["gate_results"]
			.as_array()
			.context("bundle complete gate prefix")?;
		ensure!(reports.len() <= 2, "bundle more than two gate results");
		for (index, item) in reports.iter().enumerate() {
			let evidence = &r["graphs"][index]["goal"];
			let n = count(&evidence["states"])?;
			ensure!(
				item["graph"] == index
					&& item["complete"] == true
					&& item["candidate_sha256"] == r["planning"]["planned_candidate_sha256"]
					&& item["gate_request_binding_sha256"]
						== r["graphs"][index]["gate_request_binding_sha256"],
				"bundle gate differs from the one shared candidate or ordered request"
			);
			let mut gate_evidence = evidence.clone();
			gate_evidence["minimum_gain_word"] = json!("0000000000000000");
			composed::checked_gate(
				&item["gate"],
				&gate_evidence,
				&r["session_parent_sha256"],
				&r["fixed_noneditable_model_semantics_sha256"],
			)?;
			candidate::check_gate_family(&item["gate"], evidence, n)?;
			completed += 1;
			candidate_heads += n;
		}
	}
	let complete = decision.is_null() || decision["arithmetic_call_counts_complete"] == true;
	let optimizer = usize::from(!r["planning"].is_null());
	let w = &r["work"];
	ensure!(
		w["graphs_prepared"] == 2
			&& w["bound_evidence_admissions"] == 4
			&& w["native_hidden_rows"] == states
			&& w["native_full_head_rows_at_least"] == states + candidate_heads
			&& w["native_exact_policy_evaluations_at_least"] == 2 + completed
			&& w["optimizer_invocations"] == optimizer
			&& w["gate_calls_completed"] == completed
			&& w["arithmetic_call_counts_complete"] == complete
			&& w["per_graph_parameter_applications"] == 0
			&& w["gradient_steps"] == 0
			&& w["new_worlds"] == 0,
		"bundle complete/partial work accounting differs"
	);
	for key in [
		"ISA_executions_started",
		"ISA_executions_completed",
		"candidate_materializations_started",
		"candidate_materializations_completed",
	] {
		ensure!(
			w[key] == r["planning"][key].as_u64().unwrap_or(0),
			"bundle proposal work differs: {key}"
		);
	}
	let bytes = complete_bytes(r)?;
	let accepted = flag(r, "accepted")?;
	let decision_sha = if decision.is_null() {
		String::new()
	} else {
		core_json::sha(&serde_json::to_vec(decision)?)
	};
	ensure!(
		r["decision_payload_sha256"]
			== if decision.is_null() {
				Value::Null
			} else {
				json!(decision_sha)
			},
		"bundle decision payload SHA differs"
	);
	let joined = native::binding(&[
		native::PROFILE.as_bytes(),
		composed_native::OBJECTIVE_PROFILE.as_bytes(),
		planner::ORIGINAL_TRUNK_PROFILE.as_bytes(),
		text(r, "session_parent_sha256")?.as_bytes(),
		text(r, "fixed_noneditable_model_semantics_sha256")?.as_bytes(),
		text(r, "coordinate_registry_sha256")?.as_bytes(),
		text(r, "gate_sequence_request_sha256")?.as_bytes(),
		text(r, "ordered_goal_evidence_sha256")?.as_bytes(),
		union.binding.as_bytes(),
		optional_text(r, "numerical_planning_sha256")?.as_bytes(),
		optional_text(&r["generated_summary"], "summary_binding_sha256")?.as_bytes(),
		optional_text(&r["planning"], "program_sha256")?.as_bytes(),
		optional_text(&r["planning"], "planned_candidate_sha256")?.as_bytes(),
		decision_sha.as_bytes(),
		text(r, "final_sha256")?.as_bytes(),
		text(r, "status")?.as_bytes(),
		if accepted {
			b"accepted=true"
		} else {
			b"accepted=false"
		},
	]);
	ensure!(
		r["bundle_binding_sha256"] == joined,
		"bundle stage binding differs"
	);
	Ok((
		text(r, "status")?.into(),
		json!({"worker_report_validated":true,"program_accepted":accepted,
		"bundle_binding_sha256":joined,"status":r["status"],"goal_profile":native::PROFILE,
		"objective_profile":composed_native::OBJECTIVE_PROFILE,"session_parent_sha256":r["session_parent_sha256"],
		"final_sha256":r["final_sha256"],"one_shared_Q147_delta":true,"all_graphs_required_before_acceptance":true,
		"transaction_rollback_verified":r["transaction_rollback_verified"],"work":w,
		"semantic_law_verified":false,"NDU_general_verified":false,"owner_recomputed_neural_or_DP":false,
		"owner_independently_recomputed_safe_advantages":false,"owner_storage_add_uses_existing_ISA_primitive":true,
		"post_read_guard_applied":true,"reported_limits":limits}),
		Some(bytes),
	))
}

pub(super) fn check_request(r: &Value, raw: &[u8], expected: &str) -> Result<()> {
	ensure!(
		core_json::sha(raw) == expected,
		"bundle original captured request SHA differs"
	);
	let request::Request::PlanStrictBundleTransactNeuronCharge244Q147 {
		anchor,
		objective_profile,
		planning_profile,
		goal_profile,
		gates,
	} = request::parse(raw)?
	else {
		bail!("bundle report detached from typed request");
	};
	ensure!(
		gates.len() == 2
			&& objective_profile == composed_native::OBJECTIVE_PROFILE
			&& planning_profile == planner::ORIGINAL_TRUNK_PROFILE
			&& goal_profile == native::PROFILE
			&& r["gate_sequence_request_sha256"] == core_json::sha(&serde_json::to_vec(&gates)?),
		"bundle captured profiles or gate order differ"
	);
	let original = core_json::unhex(
		&anchor.bytes_hex,
		hepta_weight_program_native::admission::MAX_CHECKPOINT_BYTES,
	)?;
	let model = Model::admit(
		Family::HeptaNeuronF64FrozenHidden,
		original.clone(),
		&anchor.sha256,
	)?;
	check_registry(r, Some(&model))?;
	for (index, gate) in gates.iter().enumerate() {
		let mut view = projection(r, index);
		view["accepted"] = json!(false);
		view["final_sha256"] = json!(anchor.sha256);
		view["final_checkpoint_hex"] = json!(anchor.bytes_hex);
		view["minimum_gain_word"] = json!(gate.minimum_gain_word);
		let request_view = json!({"operation":strict_native::OPERATION,"anchor":{"sha256":anchor.sha256,"bytes_hex":anchor.bytes_hex},
			"objective_profile":objective_profile,"planning_profile":planning_profile,"goal_profile":strict_native::PROFILE,"gate":gate});
		let bytes = serde_json::to_vec(&request_view)?;
		strict::check_request(&view, &bytes, &core_json::sha(&bytes))?;
		if let Some(members) = r["semantic_union"]["memberships"].as_array() {
			for m in members.iter().filter(|m| m["graph"] == index) {
				let state = count(&m["state"])?;
				ensure!(
					gate.state_ids
						.get(state)
						.is_some_and(|id| m["state_id"] == *id),
					"bundle member state ID differs from captured order"
				);
			}
		}
		if let Some(results) = r["decision"]["gate_results"].as_array() {
			if let Some(item) = results.get(index) {
				for negative in item["gate"]["negative_states"]
					.as_array()
					.context("bundle negative-state vector")?
				{
					let state = count(&negative["state_index"])?;
					ensure!(
						gate.state_ids
							.get(state)
							.is_some_and(|id| negative["state_id"] == *id),
						"bundle gate negative state detached from captured ID"
					);
				}
			}
		}
	}
	rows::check_summary(r, Some((&gates, &model)))?;
	candidate::check_storage(r, &model)?;
	if r["accepted"] == false {
		ensure!(
			complete_bytes(r)? == original,
			"bundle failed branch did not retain all original bytes"
		);
	}
	Ok(())
}

#[cfg(test)]
#[path = "weight_program_bundle_tests.rs"]
pub(super) mod tests;
