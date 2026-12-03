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

//! Pure owner semantic qualification; no auth, seccomp or durable storage.
// Generated qualification wrapper; no server/auth/seccomp/storage execution.
#![allow(dead_code)]
use anyhow::{ensure, Context, Result};
use hepta_weight_program_native::json as core_json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
#[path = "weight_program_bump_floor.rs"]
mod bump_floor;
#[path = "weight_program_bundle.rs"]
mod bundle;
#[path = "weight_program_composed.rs"]
mod composed;
#[path = "weight_program_gpi.rs"]
mod gpi;
#[path = "weight_program_strict.rs"]
mod strict;
#[path = "owner_bundle_qualification_worker.rs"]
mod weight_program_worker;
const MAX_REPORT: usize = hepta_weight_program_native::MAX_OUTPUT_BYTES;
const INTENT_SCHEMA: &str = "hepta.weight.native-program-intent.v1";
const ID_PREFIX: &str = "wpr1_";
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Pin {
	bytes: usize,
	sha256: String,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Intent {
	schema: String,
	receipt_id: String,
	owner_sha256: String,
	policy_sha256: String,
	request_id: String,
	source_path: String,
	request: Pin,
	implementation: Value,
	#[serde(default, skip_serializing_if = "is_false")]
	planner_only: bool,
}
fn is_false(value: &bool) -> bool {
	!*value
}
fn pin(bytes: &[u8]) -> Pin {
	Pin {
		bytes: bytes.len(),
		sha256: core_json::sha(bytes),
	}
}
fn digest(value: &str) -> Result<()> {
	ensure!(
		value.len() == 64
			&& value
				.bytes()
				.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
		"invalid lowercase SHA-256"
	);
	Ok(())
}
fn diagnostic_exact(value: &Value) -> Result<std::cmp::Ordering> {
	let object = value
		.as_object()
		.context("diagnostic exact scalar missing")?;
	let coefficient = value["coefficient_hex"]
		.as_str()
		.context("diagnostic exact coefficient missing")?;
	let exponent = value["exponent"]
		.as_i64()
		.context("diagnostic exact exponent missing")?;
	ensure!(
		object.len() == 2 && i32::try_from(exponent).is_ok(),
		"diagnostic exact scalar shape"
	);
	if coefficient == "0" {
		ensure!(exponent == 0, "diagnostic exact zero is not canonical");
		return Ok(std::cmp::Ordering::Equal);
	}
	let magnitude = coefficient.strip_prefix('-').unwrap_or(coefficient);
	ensure!(
		!magnitude.is_empty()
			&& magnitude.len() <= 2048
			&& !magnitude.starts_with('0')
			&& magnitude
				.bytes()
				.all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
			&& magnitude
				.as_bytes()
				.last()
				.is_some_and(|c| b"13579bdf".contains(c)),
		"diagnostic exact coefficient is not canonical"
	);
	Ok(if coefficient.starts_with('-') {
		std::cmp::Ordering::Less
	} else {
		std::cmp::Ordering::Greater
	})
}

fn diagnostic_budget(value: &Value) -> Result<bool> {
	ensure!(
		value["head_mode"] == "anchor_q147_half_norm"
			&& value["structure_mode"] == "anchor_charge_column_norm"
			&& value["head_budget_compared_without_sqrt"] == true
			&& value["structural_cost_is_separately_accounted"] == true,
		"diagnostic budget scope differs from the original anchor"
	);
	for field in [
		"head_anchor_squared_distance",
		"structure_anchor_squared_distance",
		"combined_anchor_squared_distance",
		"head_budget_squared",
		"structure_budget_squared",
	] {
		ensure!(
			diagnostic_exact(&value[field])? != std::cmp::Ordering::Less,
			"negative diagnostic budget scalar"
		);
	}
	let head = value["head_budget_pass"]
		.as_bool()
		.context("diagnostic head budget marker missing")?;
	let structure = value["structure_budget_pass"]
		.as_bool()
		.context("diagnostic structure budget marker missing")?;
	Ok(head && structure)
}

fn diagnostic_word(word: &Value) -> Result<()> {
	let text = word.as_str().context("diagnostic F64 word missing")?;
	ensure!(
		text.len() == 16
			&& text
				.bytes()
				.all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
			&& core_json::f64_word(text)?.is_finite(),
		"diagnostic F64 word is not finite canonical hex"
	);
	Ok(())
}

fn diagnostic_comparison(
	value: &Value,
	n: usize,
	root: usize,
) -> Result<(std::cmp::Ordering, usize)> {
	let order = match value["root_relation_to_baseline"].as_str() {
		Some("below") => std::cmp::Ordering::Less,
		Some("equal") => std::cmp::Ordering::Equal,
		Some("above") => std::cmp::Ordering::Greater,
		_ => anyhow::bail!("diagnostic root relation missing"),
	};
	ensure!(
		diagnostic_exact(&value["root_difference_from_baseline"])? == order,
		"diagnostic root sign mismatch"
	);
	let below = value["below_baseline_state_indices"]
		.as_array()
		.context("diagnostic below-floor indices missing")?;
	let mut previous = None;
	let mut root_below = false;
	for item in below {
		let i = item
			.as_u64()
			.context("diagnostic state index is not unsigned")?;
		ensure!(
			i < n as u64 && previous.is_none_or(|p| p < i),
			"diagnostic state indices not unique and ordered"
		);
		root_below |= i == root as u64;
		previous = Some(i);
	}
	let above = value["above_baseline_states"]
		.as_u64()
		.context("diagnostic above-floor count missing")?;
	let equal = value["equal_baseline_states"]
		.as_u64()
		.context("diagnostic equal-floor count missing")?;
	ensure!(
		above <= n as u64
			&& equal <= n as u64
			&& below.len() <= n
			&& above + equal + below.len() as u64 == n as u64
			&& root_below == (order == std::cmp::Ordering::Less)
			&& (order != std::cmp::Ordering::Equal || equal > 0)
			&& (order != std::cmp::Ordering::Greater || above > 0),
		"diagnostic comparison counts inconsistent"
	);
	let witness = &value["first_below_baseline_exact_witness"];
	if below.is_empty() {
		ensure!(
			witness.is_null(),
			"unexpected diagnostic below-floor witness"
		);
	} else {
		ensure!(
			witness["state_index"] == below[0],
			"diagnostic first witness index mismatch"
		);
		digest(
			witness["state_id"]
				.as_str()
				.context("diagnostic witness state identity missing")?,
		)?;
		diagnostic_exact(&witness["value"])?;
		diagnostic_exact(&witness["baseline_floor"])?;
		ensure!(
			diagnostic_exact(&witness["difference"])? == std::cmp::Ordering::Less,
			"diagnostic witness is not below floor"
		);
	}
	Ok((order, below.len()))
}

fn checked_diagnostic(r: &Value, limits: &Value) -> Result<(String, Value, Option<Vec<u8>>)> {
	ensure!(
		r["status"] == "CERTIFICATE_COMPUTED"
			&& r["same_complete_trunk_verified"] == true
			&& r["feature_binding_domain"] == "hepta.weight.native-fixed-b-q-family.x85.v1"
			&& r["does_not_exclude_belief_or_representation_edits"] == true
			&& r["source_parameter_writes"] == 0
			&& r.get("accepted").is_none()
			&& r.get("final_checkpoint_hex").is_none(),
		"diagnostic report exceeds its certificate-only contract"
	);
	for flag in [
		"shared_q147_realizability_proved",
		"feature_origin_authenticated_here",
		"graph_generation_or_law_proved_here",
		"independent_new_world_evidence",
		"source_modified",
		"automatic_rollback_executed",
		"durable_receipt",
		"live_pointer_changed",
		"production_eligible",
	] {
		ensure!(
			r[flag] == false,
			"diagnostic claims unsupported authority: {flag}"
		);
	}
	ensure!(r["q_family_scope"] == "all finite Q-only policies with fixed stored non-Q scores, legal masks and dynamics; the relaxation drops all shared-head, parameter and norm restrictions", "diagnostic Q-family scope changed");
	let profile = &r["numeric_profile"];
	let mxcsr = profile["mxcsr_control"]
		.as_u64()
		.context("diagnostic numeric profile missing")?;
	ensure!(
		mxcsr <= u32::MAX as u64 && mxcsr & 0xe040 == 0,
		"diagnostic numerical control profile differs"
	);
	for field in [
		"separated_word",
		"fused_word",
		"underflow_word",
		"tiny_add_word",
	] {
		diagnostic_word(&profile[field])?;
	}
	for field in [
		"baseline_checkpoint_sha256",
		"current_checkpoint_sha256",
		"original_anchor_checkpoint_sha256",
		"fixed_noneditable_model_semantics_sha256",
		"graph_sha256",
		"state_order_sha256",
		"feature_sha256",
		"feature_binding_sha256",
		"native_hidden_f64_le_sha256",
		"baseline_logit_score_trace_sha256",
		"current_logit_score_trace_sha256",
		"baseline_value_trace_sha256",
		"current_value_trace_sha256",
		"upper_value_trace_sha256",
	] {
		digest(
			r[field]
				.as_str()
				.with_context(|| format!("diagnostic binding missing: {field}"))?,
		)?;
	}
	ensure!(
		diagnostic_budget(&r["baseline_budget"])? && diagnostic_budget(&r["current_budget"])?,
		"diagnostic admitted model exceeds original budgets"
	);
	let n = r["states"]
		.as_u64()
		.context("diagnostic state count missing")?;
	ensure!(
		n > 0 && n <= hepta_weight_program_native::forward::MAX_STATES as u64,
		"diagnostic state extent"
	);
	let root = r["initial_state_index"]
		.as_u64()
		.context("diagnostic root missing")?;
	ensure!(root < n, "diagnostic root outside graph");
	let n = usize::try_from(n)?;
	let root = usize::try_from(root)?;
	for field in [
		"baseline_actions",
		"current_actions",
		"current_terminal_winners",
		"allowed_action_masks",
		"upper_values",
		"upper_witness_policy",
		"upper_optimal_tie_masks",
		"current_belief_logit_words",
		"current_terminal_score_words_order_0_4_5",
	] {
		ensure!(
			r[field].as_array().is_some_and(|v| v.len() == n),
			"diagnostic array extent: {field}"
		);
	}
	let mut action_evaluations = 0u64;
	for i in 0..n {
		let action = |field: &str| -> Result<u64> {
			let a = r[field][i]
				.as_u64()
				.context("diagnostic action is not unsigned")?;
			ensure!(a <= 5, "diagnostic action outside domain");
			Ok(a)
		};
		action("baseline_actions")?;
		let current = action("current_actions")?;
		let terminal = action("current_terminal_winners")?;
		let witness = action("upper_witness_policy")?;
		let mask = r["allowed_action_masks"][i]
			.as_u64()
			.context("diagnostic action mask missing")?;
		let ties = r["upper_optimal_tie_masks"][i]
			.as_u64()
			.context("diagnostic tie mask missing")?;
		ensure!(
			[0, 4, 5].contains(&terminal)
				&& mask <= 0x3f
				&& mask & 0x31 == 1 << terminal
				&& mask & (1 << current) != 0
				&& ties > 0 && ties & !mask == 0
				&& u64::from(ties.trailing_zeros()) == witness,
			"diagnostic relaxation or first-index witness inconsistent"
		);
		action_evaluations += u64::from(mask.count_ones());
		diagnostic_exact(&r["upper_values"][i])?;
		let scores = r["current_terminal_score_words_order_0_4_5"][i]
			.as_array()
			.context("diagnostic terminal scores missing")?;
		ensure!(scores.len() == 3, "diagnostic terminal-score extent");
		for word in scores
			.iter()
			.chain(std::iter::once(&r["current_belief_logit_words"][i]))
		{
			diagnostic_word(word)?;
		}
	}
	diagnostic_exact(&r["baseline_root_value"])?;
	diagnostic_exact(&r["current_root_value"])?;
	diagnostic_comparison(&r["current_vs_baseline"], n, root)?;
	let (root_order, below_count) = diagnostic_comparison(&r["upper_vs_baseline"], n, root)?;
	ensure!(
		r["q_only_root_floor_impossible"] == (root_order == std::cmp::Ordering::Less)
			&& r["q_only_strict_root_improvement_over_baseline_impossible"]
				== (root_order != std::cmp::Ordering::Greater)
			&& r["q_only_all_state_baseline_floor_impossible"] == (below_count != 0),
		"diagnostic root and all-state conclusions inconsistent"
	);
	let plans = r["component_plans"]
		.as_array()
		.context("diagnostic component plans missing")?;
	ensure!(
		plans.is_empty() || plans.len() == 2,
		"diagnostic component-plan extent"
	);
	let mut candidates = Vec::new();
	for (i, plan) in plans.iter().enumerate() {
		let (name, q, b) = if i == 0 {
			(
				"BASELINE_Q_CURRENT_B",
				&r["baseline_checkpoint_sha256"],
				&r["current_checkpoint_sha256"],
			)
		} else {
			(
				"CURRENT_Q_BASELINE_B",
				&r["current_checkpoint_sha256"],
				&r["baseline_checkpoint_sha256"],
			)
		};
		ensure!(
			plan["name"] == name
				&& plan["operation"] == "copy_exact_q147_and_b49_words"
				&& plan["q_source_sha256"] == *q
				&& plan["b_source_sha256"] == *b
				&& plan["complete_model_serialize_readmit_words_verified"] == true
				&& plan["all_nonhead_words_and_semantics_preserved"] == true
				&& plan["candidate_hidden_or_head_forwards"] == 0
				&& plan["candidate_policy_evaluations"] == 0
				&& plan["quality_verified"] == false
				&& plan["accepted"] == false
				&& plan["outcome"]
					== "proposal_only_requires_actual_native_transaction_quality_gate",
			"diagnostic component escaped proposal-only scope"
		);
		let center = plan["baseline_head_is_original_anchor"]
			.as_bool()
			.context("component anchor relation missing")?;
		let pass = diagnostic_budget(&plan["original_anchor_budget"])?;
		ensure!(
			plan["original_anchor_budget_pass"] == pass
				&& plan["orthogonal_zero_anchor_subset_theorem_applies"] == center
				&& (!center || pass),
			"diagnostic component budget claim inconsistent"
		);
		for field in [
			"head_q_anchor_squared_distance",
			"head_b_anchor_squared_distance",
		] {
			ensure!(
				diagnostic_exact(&plan[field])? != std::cmp::Ordering::Less,
				"negative component cost"
			);
		}
		digest(
			plan["candidate_head_f64_le_sha256"]
				.as_str()
				.context("component head identity missing")?,
		)?;
		let sha = plan["candidate_checkpoint_sha256"]
			.as_str()
			.context("component checkpoint identity missing")?;
		digest(sha)?;
		let encoded = plan["candidate_checkpoint_hex"]
			.as_str()
			.context("component checkpoint bytes missing")?;
		ensure!(!encoded.is_empty(), "empty component checkpoint");
		let bytes = core_json::unhex(encoded, MAX_REPORT / 2)?;
		ensure!(
			core_json::sha(&bytes) == sha,
			"component complete checkpoint digest mismatch"
		);
		candidates.push(json!({"name":name,"candidate_checkpoint_sha256":sha,"original_anchor_budget_pass":pass,"quality_verified":false,"accepted":false}));
	}
	let work = &r["work"];
	for (field, expected) in [
		("hidden_forward_rows", n as u64),
		("head_forward_rows", 2 * n as u64),
		("exact_policy_evaluations", 2),
		("exact_restricted_maximizations", 1),
		("restricted_bellman_action_evaluations", action_evaluations),
		("private_candidate_materializations", plans.len() as u64),
		("gradient_steps", 0),
		("optimizer_steps", 0),
		("new_worlds", 0),
	] {
		ensure!(
			work[field].as_u64() == Some(expected),
			"diagnostic work count mismatch: {field}"
		);
	}
	Ok((
		"COMPLETED_CERTIFICATE".into(),
		json!({
			"worker_report_validated":true,"program_accepted":false,"certificate_kind":"fixed_b_whole_q_family",
			"baseline_checkpoint_sha256":r["baseline_checkpoint_sha256"],"current_checkpoint_sha256":r["current_checkpoint_sha256"],
			"original_anchor_checkpoint_sha256":r["original_anchor_checkpoint_sha256"],
			"graph_sha256":r["graph_sha256"],"state_order_sha256":r["state_order_sha256"],
			"feature_binding_sha256":r["feature_binding_sha256"],"states":n,"initial_state_index":root,
			"baseline_root_value":r["baseline_root_value"],"current_root_value":r["current_root_value"],"upper_root_value":r["upper_values"][root],
			"root_relation_to_baseline":r["upper_vs_baseline"]["root_relation_to_baseline"],"upper_below_baseline_states":below_count,
			"q_only_root_floor_impossible":r["q_only_root_floor_impossible"],
			"q_only_strict_root_improvement_over_baseline_impossible":r["q_only_strict_root_improvement_over_baseline_impossible"],
			"q_only_all_state_baseline_floor_impossible":r["q_only_all_state_baseline_floor_impossible"],
			"shared_q147_realizability_proved":false,"does_not_exclude_belief_or_representation_edits":true,
			"feature_origin_authenticated_here":false,"graph_generation_or_law_proved_here":false,"independent_new_world_evidence":false,
			"automatic_rollback_executed":false,"component_plans":candidates,"work":work,
			"post_read_guard_applied":true,"reported_limits":limits
		}),
		None,
	))
}

// Retain the same captured bytes across the worker boundary. The new floor
// profile checks original parent/anchor/evidence bindings without another NN or
// DP call; other operation validators retain their established behavior.
fn checked_reply_for_request(
	reply: &Value,
	intent: &Intent,
	request: &[u8],
) -> Result<(String, Value, Option<Vec<u8>>)> {
	let (status, mut summary, final_bytes) = checked_reply(reply, intent)?;
	if reply["ok"] == true && reply["operation_report"]["schema"] == bump_floor::SCHEMA {
		ensure!(
			request.len() == intent.request.bytes,
			"captured floor request extent differs"
		);
		bump_floor::check_request(&reply["operation_report"], request, &intent.request.sha256)?;
		summary["captured_request_binding_verified"] = json!(true);
	}
	if reply["ok"] == true && reply["operation_report"]["schema"] == composed::SCHEMA {
		ensure!(
			request.len() == intent.request.bytes,
			"captured composed request extent differs"
		);
		composed::check_request(&reply["operation_report"], request, &intent.request.sha256)?;
		summary["captured_request_binding_verified"] = json!(true);
	}
	if reply["ok"] == true && reply["operation_report"]["schema"] == strict::SCHEMA {
		ensure!(
			request.len() == intent.request.bytes,
			"captured strict request extent differs"
		);
		strict::check_request(&reply["operation_report"], request, &intent.request.sha256)?;
		summary["captured_request_binding_verified"] = json!(true);
	}
	if reply["ok"] == true && reply["operation_report"]["schema"] == bundle::SCHEMA {
		ensure!(
			request.len() == intent.request.bytes,
			"captured shared bundle request extent differs"
		);
		bundle::check_request(&reply["operation_report"], request, &intent.request.sha256)?;
		summary["captured_request_binding_verified"] = json!(true);
	}
	Ok((status, summary, final_bytes))
}

fn checked_reply(reply: &Value, intent: &Intent) -> Result<(String, Value, Option<Vec<u8>>)> {
	let mut unsigned = reply.clone();
	let reply_digest = unsigned
		.as_object_mut()
		.context("worker reply is not an object")?
		.remove("complete_reply_payload_sha256")
		.context("worker omitted complete reply commitment")?;
	ensure!(
		reply_digest.as_str() == Some(core_json::sha(&serde_json::to_vec(&unsigned)?).as_str()),
		"worker complete reply digest mismatch"
	);
	ensure!(
		reply["schema"] == "hepta.weight.native-program-reply.v1"
			&& reply["correlation_id"].as_str() == Some(&intent.receipt_id)
			&& reply["request_sha256"].as_str() == Some(&intent.request.sha256)
			&& reply["core_source_binding_sha256"].as_str()
				== Some(weight_program_worker::core_binding_sha().as_str())
			&& reply["named_source_bindings"] == weight_program_worker::source_bindings(),
		"worker request or compiled source binding differs from this original intent"
	);
	ensure!(
		reply["authorization_verified_here"] == false
			&& reply["durable_receipt"] == false
			&& reply["publication_performed"] == false
			&& reply["production_eligible"] == false,
		"worker claims authority outside its private computation contract"
	);
	let ok = reply["ok"]
		.as_bool()
		.context("worker success marker missing")?;
	if !ok {
		let reason = reply["reason"]
			.as_str()
			.context("worker rejection has no reason")?;
		ensure!(
			matches!(reason, "kernel-rejected" | "unavailable" | "output-limit"),
			"unexpected internal frame failure"
		);
		if reason == "kernel-rejected" {
			ensure!(
				reply["post_read_guard_applied"] == true,
				"kernel rejection without guard"
			);
		}
		let status = if reason == "kernel-rejected" {
			"KERNEL_REJECTED"
		} else {
			"WORKER_UNAVAILABLE"
		};
		return Ok((
			status.into(),
			json!({"worker_report_validated":true,"worker_reason":reason,"message":reply["message"],
   "program_accepted":false,"in_memory_undo_claimed":false}),
			None,
		));
	}
	ensure!(
		reply["post_read_guard_applied"] == true,
		"native post-read guard not confirmed"
	);
	let limits = &reply["reported_limits"];
	for (field, maximum) in [
		("address_space_bytes", 768 * 1024 * 1024_u64),
		("cpu_seconds", 25),
		("file_size_bytes", MAX_REPORT as u64),
		("open_files", 64),
	] {
		ensure!(
			limits[field]
				.as_u64()
				.is_some_and(|x| x > 0 && x <= maximum),
			"worker resource limit missing or looser than contract"
		);
	}
	ensure!(
		limits["core_file_bytes"] == 0,
		"worker core-file limit is not zero"
	);
	checked_operation(&reply["operation_report"], limits, intent)
}

// Called only after the real worker frame is checked. Nested reports reuse
// these semantic checks without manufacturing a second authority/guard frame.
fn checked_operation(
	r: &Value,
	limits: &Value,
	intent: &Intent,
) -> Result<(String, Value, Option<Vec<u8>>)> {
	let schema = r["schema"]
		.as_str()
		.context("worker operation schema missing")?;
	ensure!(
		r["source_modified"] == false && r["production_eligible"] == false,
		"kernel escaped private source contract"
	);
	ensure!(
		!intent.planner_only || schema == "hepta.weight.native-plan.v1",
		"planner-only invocation returned a non-planning operation"
	);
	if schema == composed::SCHEMA {
		return composed::checked(r, limits, intent);
	}
	if schema == strict::SCHEMA {
		return strict::checked(r, limits, intent);
	}
	if schema == bundle::SCHEMA {
		return bundle::checked(r, limits, intent);
	}
	if schema == "hepta.weight.native-plan.v1" {
		use hepta_weight_program_native::full_network::planner::{
			ORIGINAL_TRUNK_PROFILE, ZERO_CHARGE_PROFILE,
		};
		let profile = r["representation_profile"]
			.as_str()
			.context("planning representation profile missing")?;
		ensure!(
			matches!(profile, ORIGINAL_TRUNK_PROFILE | ZERO_CHARGE_PROFILE)
				&& r["condition"] == profile,
			"planning representation profile differs"
		);
		let preserve_trunk = profile == ORIGINAL_TRUNK_PROFILE;
		ensure!(
			!intent.planner_only || profile == ZERO_CHARGE_PROFILE,
			"legacy planner-only route requires its original zero-charge profile"
		);
		ensure!(
			!intent.planner_only || r["numerical_planning"].is_null(),
			"legacy planner-only route cannot claim the private strict P+ profile"
		);
		ensure!(
			r["family"] == "hepta_neuron_f64_charge_column_and_head"
				&& r["program_accepted"] == false
				&& r["candidate_published"] == false
				&& r["policy_quality_verified"] == false
				&& r["physical_source_or_summary_derivation_verified"] == false
				&& r["exact_nonconvex_global_optimality_verified"] == false
				&& r["requires_full_network_transaction"] == true
				&& r["private_parameters_restored"] == true
				&& r["neural_forwards"] == 0
				&& r["gradient_steps"] == 0
				&& r["optimizer_invocations"] == 1,
			"planning report exceeds its conditional private proposal contract"
		);
		let ready = r["proposal_ready"]
			.as_bool()
			.context("planning readiness missing")?;
		digest(
			r["anchor_checkpoint_sha256"]
				.as_str()
				.context("planning anchor missing")?,
		)?;
		ensure!(
			r["requires_session_parent_sha256"] == r["anchor_checkpoint_sha256"],
			"planning parent is not the original anchor"
		);
		digest(
			r["summary_binding_sha256"]
				.as_str()
				.context("planning summary binding missing")?,
		)?;
		if ready {
			ensure!(
				r["status"] == "NUMERICAL_PROPOSAL"
					&& r["candidate_budget"]["head_budget_pass"] == true
					&& r["candidate_budget"]["structure_budget_pass"] == true
					&& r["solver"]["numerical_kkt_met"] == true
					&& r["program"]
						.as_array()
						.is_some_and(|v| v.len() == if preserve_trunk { 1 } else { 5 }),
				"ready planning report lacks bounded materialization or exact budgets"
			);
			digest(
				r["planned_candidate_sha256"]
					.as_str()
					.context("planned candidate missing")?,
			)?;
			ensure!(
				r["program_sha256"].as_str()
					== Some(core_json::sha(&serde_json::to_vec(&r["program"])?).as_str()),
				"complete planned program digest mismatch"
			);
			if preserve_trunk {
				let instruction = &r["program"][0];
				ensure!(
					r["original_trunk_and_b49_required_unchanged"] == true
						&& r["original_trunk_and_b49_storage_verified"] == true
						&& instruction["target"] == "readout"
						&& instruction["rect"] == json!([0, 3, 0, 49])
						&& instruction["operation"]["opcode"] == "add"
						&& instruction["operation"]["alpha_word"] == "3ff0000000000000"
						&& instruction["operation"]["delta_words"]
							.as_array()
							.is_some_and(|words| words.len() == 147),
					"original-trunk proposal writes outside Q147 or lacks storage protection"
				);
			}
		} else {
			ensure!(
				r["status"] == "ABSTAINED"
					&& r["program"].is_null()
					&& r["program_sha256"].is_null()
					&& r["planned_candidate_sha256"].is_null(),
				"abstained planner exposed an executable program"
			);
		}
		return Ok((
			if ready {
				"PLANNED_NUMERICAL_PROPOSAL"
			} else {
				"PLANNING_ABSTAINED"
			}
			.into(),
			json!({
				"worker_report_validated":true,"program_accepted":false,
				"planning_status":r["status"],"proposal_ready":ready,"family":r["family"],
				"representation_profile":profile,
				"original_trunk_and_b49_storage_verified":r["original_trunk_and_b49_storage_verified"],
				"requires_session_parent_sha256":r["requires_session_parent_sha256"],
				"anchor_checkpoint_sha256":r["anchor_checkpoint_sha256"],
				"planned_candidate_sha256":r["planned_candidate_sha256"],
				"program_sha256":r["program_sha256"],
				"summary_binding_sha256":r["summary_binding_sha256"],
				"named_sources_sha256":r["named_sources_sha256"],
				"problem_sha256":r["problem_sha256"],"rows":r["rows"],"dimensions":r["dimensions"],
				"candidate_budget":r["candidate_budget"],
				"negative_constraint_count":r["stored_candidate_halfspaces"]["negative_row_count"],
				"exact_stored_candidate_satisfies_supplied_halfspaces":
					r["stored_candidate_halfspaces"]["exact_stored_candidate_satisfies_supplied_halfspaces"],
				"requires_full_network_transaction":true,"policy_quality_verified":false,
				"candidate_published":false,"post_read_guard_applied":true,"reported_limits":limits
			}),
			None,
		));
	}
	if schema == bump_floor::SCHEMA {
		return bump_floor::checked(
			r,
			limits,
			&intent.request.sha256,
			&weight_program_worker::core_binding_sha(),
		);
	}
	if schema == "hepta.weight.native-gpi-safe-action-certificate.v1" {
		return gpi::checked(r, limits);
	}
	if schema == "hepta.weight.native-fixed-b-q-family-diagnostic.v1" {
		return checked_diagnostic(r, limits);
	}
	if schema == "hepta.weight.native-inspection.v1" {
		return Ok((
			"COMPLETED_INSPECTION".into(),
			json!({"worker_report_validated":true,"program_accepted":false,
   "family":r["family"],"complete_source_sha256":r["complete_source_sha256"],"parameters":r["parameters"],
   "fixed_nonhead_semantics_sha256":r["fixed_nonhead_semantics_sha256"],"trunk_sha256":r["trunk_sha256"],
   "fixed_noneditable_model_semantics_sha256":r["fixed_noneditable_model_semantics_sha256"],
   "complete_model_numeric_leaves":r["complete_model_numeric_leaves"],"protected_model_numeric_leaves":r["protected_model_numeric_leaves"]}),
			None,
		));
	}
	if schema == "hepta.weight.native-linear-family.v1" {
		return Ok((
			"COMPLETED_CERTIFICATE".into(),
			json!({"worker_report_validated":true,"program_accepted":false,
   "source_sha256":r["source_sha256"],"verdict":r["certificate"]["verdict"],"constraint_derivation_from_neural_semantics_verified":false}),
			None,
		));
	}
	ensure!(
		schema == "hepta.weight.native-transaction.v1",
		"unsupported worker operation schema"
	);
	let accepted = r["accepted"]
		.as_bool()
		.context("kernel acceptance missing")?;
	let raw = r["final_checkpoint_hex"]
		.as_str()
		.context("kernel final artifact missing")?;
	ensure!(
		!raw.is_empty() && raw.len() <= MAX_REPORT && raw.len().is_multiple_of(2),
		"kernel final artifact extent"
	);
	let bytes =
		core_json::unhex(raw, MAX_REPORT / 2).context("invalid kernel final artifact bytes")?;
	ensure!(
		r["final_sha256"].as_str() == Some(core_json::sha(&bytes).as_str()),
		"kernel final artifact digest mismatch"
	);
	let status =
		if accepted {
			ensure!(
				r["outcome"] == "accepted_on_supplied_evidence"
					&& r["gate"]["accepted"] == true
					&& r["candidate_sha256"] == r["final_sha256"],
				"accepted kernel artifact has inconsistent evidence"
			);
			if r["family"] == "scalenet_canonical_f32_center_heads3264" {
				ensure!(r["anchor_budget_pass"].is_null()
                && r["noneditable_complete_canonical_bytes_preserved"] == true
                && r["actual_stored_editable_words_verified"] == true
                && r["gate"]["kind"] == "external_bound_dev_metrics"
                && r["gate"]["actual_parent_binding_verified"] == true
                && r["gate"]["actual_candidate_binding_verified"] == true
                && r["gate"]["actual_layout_binding_verified"] == true
                && r["gate"]["strict_r10_gain"] == true
                && r["gate"]["mrr_nondecrease"] == true
                && r["gate"]["evaluation_recomputed_here"] == false
                && r["gate"]["evaluation_producer_authenticated_here"] == false
                && r["gate"]["evaluation_truth_verified_here"] == false
                && r["gate"]["rocm_forward_equivalence_verified_here"] == false
                && r["gate"]["full_network_forward_verified_here"] == false,
                "canonical state lacks complete edit protection or honest external-evidence scope");
			} else {
				ensure!(
					r["anchor_budget_pass"] == true,
					"accepted legacy artifact lacks anchor budget"
				);
			}
			if r["family"] == "hepta_neuron_f64_charge_column_and_head" {
				ensure!(
					r["head_budget_pass"] == true
						&& r["structure_budget_pass"] == true
						&& r["noneditable_complete_model_semantics_preserved"] == true
						&& r["gate"]["full_network_forward_verified_here"] == true
						&& r["gate"]["hidden_forward_verified_here"] == true
						&& r["gate"]["candidate_actions_from_native_candidate_model"] == true
						&& r["gate"]["hidden_origin_external"] == false
						&& r["gate"]["feature_origin_verified_here"] == false,
					"full-model kernel artifact lacks complete native or budget evidence"
				);
			}
			"ACCEPTED_ON_SUPPLIED_EVIDENCE"
		} else {
			ensure!(
				r["outcome"] == "rejected_and_restored"
					&& r["rollback_words_verified"] == true
					&& r["rollback_complete_source_bytes_verified"] == true
					&& r["session_parent_sha256"] == r["final_sha256"],
				"rejected kernel artifact lacks complete source restoration"
			);
			"REJECTED_AND_RESTORED"
		};
	ensure!(
		matches!(
			r["family"].as_str(),
			Some(
				"safetensors_f32"
					| "hepta_neuron_f64_frozen_hidden"
					| "hepta_neuron_f64_charge_column_and_head"
					| "scalenet_canonical_f32_center_heads3264"
			)
		),
		"unsupported final checkpoint family"
	);
	if r["family"] == "scalenet_canonical_f32_center_heads3264" {
		ensure!(
			r["complete_state_bytes"] == 4_190_448
				&& r["complete_tensor_count"] == 30
				&& r["complete_model_numeric_leaves"] == 1_047_612
				&& r["protected_model_numeric_leaves"] == 1_044_348
				&& r["editable_words"] == 3_264
				&& bytes.len() == 4_190_448
				&& r["external_evaluation_truth_requires_trusted_source_owner"] == true
				&& r["evaluation_recomputed_here"] == false
				&& r["evaluation_producer_authenticated_here"] == false
				&& r["evaluation_truth_verified_here"] == false
				&& r["rocm_forward_equivalence_verified_here"] == false
				&& r["original_pt_decode_verified_here"] == false
				&& r["original_pt_pickle_metadata_preservation_claimed"] == false
				&& r["neural_forwards"] == 0
				&& r["gradient_steps"] == 0
				&& r["optimizer_steps"] == 0,
			"canonical state report exceeds fixed geometry or external-evidence contract"
		);
		digest(
			r["layout_sha256"]
				.as_str()
				.context("canonical layout identity missing")?,
		)?;
		digest(
			r["fixed_noneditable_model_semantics_sha256"]
				.as_str()
				.context("protected state identity missing")?,
		)?;
	}
	Ok((
		status.into(),
		json!({"worker_report_validated":true,"program_accepted":accepted,"family":r["family"],
  "session_parent_sha256":r["session_parent_sha256"],"anchor_checkpoint_sha256":r["anchor_checkpoint_sha256"],
  "candidate_sha256":r["candidate_sha256"],"final_sha256":r["final_sha256"],
  "candidate_anchor_squared_distance":r["candidate_anchor_squared_distance"],"budget_scope":r["budget_scope"],
  "candidate_parent_squared_distance":r["candidate_parent_squared_distance"],"layout_sha256":r["layout_sha256"],
  "noneditable_complete_canonical_bytes_preserved":r["noneditable_complete_canonical_bytes_preserved"],
  "external_dev_receipt_sha256":r["gate"]["receipt_sha256"],
  "evaluation_recomputed_here":r["evaluation_recomputed_here"],
  "evaluation_producer_authenticated_here":r["evaluation_producer_authenticated_here"],
  "evaluation_truth_verified_here":r["evaluation_truth_verified_here"],
  "rocm_forward_equivalence_verified_here":r["rocm_forward_equivalence_verified_here"],
  "candidate_budget":r["candidate_budget"],"fixed_noneditable_model_semantics_sha256":r["fixed_noneditable_model_semantics_sha256"],
  "complete_model_numeric_leaves":r["complete_model_numeric_leaves"],"protected_model_numeric_leaves":r["protected_model_numeric_leaves"],
  "full_network_forward_verified_here":r["gate"]["full_network_forward_verified_here"],
  "feature_origin_verified_here":r["gate"]["feature_origin_verified_here"],"hidden_forwards":r["gate"]["hidden_forwards"],
  "root_gain":r["gate"]["root_gain"],"all_states_nondecreasing":r["gate"]["all_states_nondecreasing"],
  "negative_state_count":r["gate"]["negative_states"].as_array().map(Vec::len),
  "rollback_words_verified":r["rollback_words_verified"],
  "rollback_complete_source_bytes_verified":r["rollback_complete_source_bytes_verified"],
  "post_read_guard_applied":true,"reported_limits":limits}),
		Some(bytes),
	))
}
pub fn review(captured: &[u8], retained: &Value) -> Result<Value> {
	ensure!(
		!captured.is_empty() && captured.len() <= hepta_weight_program_native::MAX_INPUT_BYTES,
		"captured extent"
	);
	let intent = Intent {
		schema: INTENT_SCHEMA.into(),
		receipt_id: "semantic-qualification-only".into(),
		owner_sha256: core_json::sha(b"unexecuted-owner-fixture"),
		policy_sha256: core_json::sha(b"unexecuted-policy-fixture"),
		request_id: "retained-shared-reply".into(),
		source_path: "/private/captured-shared-request".into(),
		request: pin(captured),
		implementation: Value::Null,
		planner_only: false,
	};
	let limits = json!({"address_space_bytes":768*1024*1024u64,"cpu_seconds":25,
  "file_size_bytes":MAX_REPORT,"open_files":64,"core_file_bytes":0});
	let (status, summary, final_bytes) = bundle::checked(retained, &limits, &intent)?;
	bundle::check_request(retained, captured, &intent.request.sha256)?;
	let final_bytes = final_bytes.context("shared retained result has no complete final bytes")?;
	Ok(
		json!({"schema":"hepta.weight.shared-pure-owner-replay.v1","status":status,
  "captured_request_sha256":intent.request.sha256,"retained_report_sha256":core_json::sha(&serde_json::to_vec(retained)?),
  "final_checkpoint_sha256":core_json::sha(&final_bytes),"final_checkpoint_bytes":final_bytes.len(),
  "shipping_validator_summary_after_assumed_preconditions":summary,
  "limits_are_test_fixtures":true,"synthetic_worker_frame_manufactured":false,
  "authentication_or_seccomp_executed":false,"durable_owner_storage_executed":false,
  "full_runtime_build_claimed":false,"source_law_or_summary_derivation_proved":false,
  "new_nn_calls":0,"new_dp_calls":0,"new_qr_calls":0,
  "core_source_binding_sha256":weight_program_worker::core_binding_sha(),"named_sources":weight_program_worker::source_bindings()}),
	)
}

#[cfg(test)]
#[path = "owner_strict_qualification_floor_tests.rs"]
mod bump_floor_tests;
