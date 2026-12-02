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

//! Controller checks for a compiled, model-bound sufficient GPI certificate.
//! This layer validates extent, bindings and authority scope, not graph DP or
//! feature provenance. It retains a report without publishing a checkpoint.

use super::{core_json, diagnostic_budget, diagnostic_exact, diagnostic_word, digest};
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

fn count(value: &Value) -> Result<u64> {
	value.as_u64().context("GPI unsigned integer missing")
}

fn action(value: &Value) -> Result<u8> {
	let a = count(value)?;
	ensure!(a < 6, "GPI action outside domain");
	Ok(a as u8)
}

fn mask(value: &Value) -> Result<u8> {
	let m = count(value)?;
	ensure!(m > 0 && m < 64, "GPI action mask outside domain");
	Ok(m as u8)
}

fn numeric_profile(r: &Value) -> Result<()> {
	let profile = &r["numeric_profile"];
	let control = count(&profile["mxcsr_control"])?;
	ensure!(
		control <= u32::MAX as u64 && control & 0xe040 == 0,
		"GPI numerical control differs"
	);
	let mut words = vec![control.to_le_bytes()];
	for field in [
		"separated_word",
		"fused_word",
		"underflow_word",
		"tiny_add_word",
	] {
		diagnostic_word(&profile[field])?;
		let text = profile[field].as_str().context("GPI probe word")?;
		words.push(u64::from_str_radix(text, 16)?.to_le_bytes());
	}
	let parts: Vec<_> = words.iter().map(|w| w.as_slice()).collect();
	ensure!(
		r["numeric_profile_sha256"]
			== core_json::framed_sha("hepta.weight.native-gpi.numeric-profile.v1", &parts),
		"GPI numeric profile digest differs"
	);
	Ok(())
}

pub(super) fn checked(r: &Value, limits: &Value) -> Result<(String, Value, Option<Vec<u8>>)> {
	ensure!(
		r["status"] == "CERTIFICATE_COMPUTED"
			&& r["same_complete_trunk_verified"] == true
			&& r["fixed_original_anchor_B49_verified"] == true
			&& r["all_state_floor_abstract_policy_exists"] == true
			&& r["source_parameter_writes"] == 0
			&& r.get("final_checkpoint_hex").is_none(),
		"GPI certificate scope changed"
	);
	for flag in [
		"shared_q147_realizability_proved",
		"full_value_floor_family_no_go",
		"feature_origin_authenticated_here",
		"graph_generation_or_law_proved_here",
		"independent_new_world_evidence",
		"candidate_quality_verified",
		"accepted",
		"source_modified",
		"automatic_rollback_executed",
		"durable_receipt",
		"live_pointer_changed",
		"production_eligible",
	] {
		ensure!(r[flag] == false, "GPI claims unsupported authority: {flag}");
	}
	ensure!(r["teacher_value_tie_rule"] == "component_on_exact_value_tie_not_neural_score_tie"
		&& r["native_score_tie_rule"] == "first_legal_index"
		&& r["fixed_b_cover_scope"] == "all legal Q1..3 plus exactly the native first-index terminal winner; no additional STOP"
		&& r["safe_family_scope"] == "Q_g >= g is sufficient, not necessary, for all-state V >= g"
		&& r["alias_scope"] == "empty intersection excludes only this sufficient safe family under the common H and same legal mask; different-mask priority compatibility is not checked",
		"GPI sufficient-family and tie scope changed");
	ensure!(
		r["feature_binding_domain"] == "hepta.weight.native-gpi.x85-models.v1"
			&& r["feature_profile"] == "hepta.renewal.bound-supplied-x85.native-hidden.v1"
			&& r["head_profile"] == "hepta.renewal.sum49-separated.native-exp.first-index.v1",
		"GPI profile domain changed"
	);
	for field in [
		"baseline_checkpoint_sha256",
		"component_checkpoint_sha256",
		"original_anchor_checkpoint_sha256",
		"fixed_noneditable_model_semantics_sha256",
		"baseline_head_f64_le_sha256",
		"component_head_f64_le_sha256",
		"original_anchor_head_f64_le_sha256",
		"fixed_b49_f64_le_sha256",
		"graph_sha256",
		"feature_sha256",
		"state_order_sha256",
		"feature_binding_sha256",
		"numeric_profile_sha256",
		"native_hidden_f64_le_sha256",
		"baseline_logit_score_trace_sha256",
		"component_logit_score_trace_sha256",
	] {
		digest(
			r[field]
				.as_str()
				.with_context(|| format!("GPI binding missing: {field}"))?,
		)?;
	}
	numeric_profile(r)?;
	ensure!(
		diagnostic_budget(&r["baseline_budget"])? && diagnostic_budget(&r["component_budget"])?,
		"GPI input exceeds original anchor budget"
	);
	let n = count(&r["states"])?;
	ensure!(n > 0 && n <= 512, "GPI complete state extent");
	let root = count(&r["initial_state_index"])?;
	ensure!(root < n, "GPI root outside graph");
	let n = usize::try_from(n)?;
	let root = usize::try_from(root)?;
	for field in [
		"state_ids",
		"baseline_actions",
		"component_actions",
		"baseline_values",
		"component_values",
		"floor_values",
		"action_values",
		"safe_action_masks",
		"fixed_b_whole_q_action_cover",
		"safe_fixed_b_action_masks",
		"teacher_actions",
		"teacher_sources",
		"fixed_terminal_winners",
		"terminal_score_words_order_0_4_5",
		"belief_logit_words",
	] {
		ensure!(
			r[field].as_array().is_some_and(|a| a.len() == n),
			"GPI complete array extent: {field}"
		);
	}
	let mut ids = Vec::with_capacity(n);
	for i in 0..n {
		let id = r["state_ids"][i].as_str().context("GPI state identity")?;
		digest(id)?;
		ids.push(id);
	}
	ensure!(
		ids.iter().copied().collect::<BTreeSet<_>>().len() == n,
		"GPI duplicate state identity"
	);
	let id_parts: Vec<_> = ids.iter().map(|id| id.as_bytes()).collect();
	ensure!(
		r["state_order_sha256"]
			== core_json::framed_sha("hepta.weight.state-sequence.v1", &id_parts),
		"GPI ordered state digest differs"
	);
	let hidden = core_json::unhex(
		r["native_hidden_f64_le_hex"]
			.as_str()
			.context("GPI full native H missing")?,
		512 * 49 * 8,
	)?;
	ensure!(
		hidden.len() == n * 49 * 8 && r["native_hidden_f64_le_sha256"] == core_json::sha(&hidden),
		"GPI complete H identity differs"
	);
	for row in hidden.chunks_exact(49 * 8) {
		for (i, bytes) in row.as_chunks::<8>().0.iter().enumerate() {
			let value = f64::from_le_bytes(*bytes);
			ensure!(
				value.is_finite()
					&& value.abs() <= 1.
					&& (i != 48 || value.to_bits() == 1f64.to_bits()),
				"GPI hidden range or bias word"
			);
		}
	}
	let mut binding = Vec::new();
	for field in [
		"feature_profile",
		"head_profile",
		"baseline_checkpoint_sha256",
		"component_checkpoint_sha256",
		"original_anchor_checkpoint_sha256",
		"fixed_noneditable_model_semantics_sha256",
		"graph_sha256",
		"state_order_sha256",
		"feature_sha256",
		"numeric_profile_sha256",
	] {
		binding.push(r[field].as_str().context("GPI binding string")?.as_bytes());
	}
	let size = (n as u64).to_le_bytes();
	binding.push(&size);
	ensure!(
		r["feature_binding_sha256"]
			== core_json::framed_sha("hepta.weight.native-gpi.x85-models.v1", &binding),
		"GPI three-model evidence binding differs"
	);
	let mut groups: BTreeMap<Vec<u8>, Vec<usize>> = BTreeMap::new();
	let mut safe_count = 0u64;
	let mut singleton_count = 0usize;
	let mut baseline_teacher_count = 0usize;
	for i in 0..n {
		for field in ["baseline_values", "component_values", "floor_values"] {
			diagnostic_exact(&r[field][i])?;
		}
		let qg = r["action_values"][i]
			.as_array()
			.context("GPI six action values")?;
		ensure!(qg.len() == 6, "GPI six action-value columns required");
		let mut legal = 0u8;
		for (a, value) in qg.iter().enumerate() {
			if !value.is_null() {
				diagnostic_exact(value)?;
				legal |= 1 << a;
			}
		}
		let safe = mask(&r["safe_action_masks"][i])?;
		let cover = mask(&r["fixed_b_whole_q_action_cover"][i])?;
		let fixed_safe = mask(&r["safe_fixed_b_action_masks"][i])?;
		let terminal = action(&r["fixed_terminal_winners"][i])?;
		let baseline = action(&r["baseline_actions"][i])?;
		let component = action(&r["component_actions"][i])?;
		let teacher = action(&r["teacher_actions"][i])?;
		ensure!(
			[0, 4, 5].contains(&terminal)
				&& legal & (1 << terminal) != 0
				&& safe & !legal == 0
				&& cover == ((legal & 0x0e) | (1 << terminal))
				&& fixed_safe == (safe & cover)
				&& fixed_safe & (1 << teacher) != 0
				&& cover & (1 << baseline) != 0
				&& cover & (1 << component) != 0,
			"GPI legal, sufficient or fixed-B action cover differs"
		);
		let (expected_teacher, expected_floor) = match r["teacher_sources"][i].as_str() {
			Some("baseline") => {
				baseline_teacher_count += 1;
				(baseline, &r["baseline_values"][i])
			}
			Some("component") => (component, &r["component_values"][i]),
			_ => anyhow::bail!("GPI teacher source missing"),
		};
		ensure!(
			teacher == expected_teacher
				&& r["floor_values"][i] == *expected_floor
				&& (r["baseline_values"][i] != r["component_values"][i]
					|| r["teacher_sources"][i] == "component"),
			"GPI winning-policy witness or exact value tie differs"
		);
		let terminal_words = r["terminal_score_words_order_0_4_5"][i]
			.as_array()
			.context("GPI terminal words")?;
		ensure!(terminal_words.len() == 3, "GPI complete terminal-score row");
		let mut best: Option<(u8, f64)> = None;
		for (a, word) in [0u8, 4, 5].into_iter().zip(terminal_words) {
			diagnostic_word(word)?;
			let score = core_json::f64_word(word.as_str().context("GPI terminal word")?)?;
			if legal & (1 << a) != 0 && best.is_none_or(|(_, old)| score > old) {
				best = Some((a, score));
			}
		}
		ensure!(
			best.is_some_and(|(a, _)| a == terminal),
			"GPI fixed terminal first-index winner differs"
		);
		diagnostic_word(&r["belief_logit_words"][i])?;
		let mut key = hidden[i * 49 * 8..(i + 1) * 49 * 8].to_vec();
		key.push(legal);
		groups.entry(key).or_default().push(i);
		safe_count += u64::from(legal.count_ones());
		singleton_count += usize::from(fixed_safe.count_ones() == 1);
	}
	let mut expected_groups = Vec::new();
	let mut excluded = false;
	for (key, indices) in groups {
		if indices.len() < 2 {
			continue;
		}
		let mut intersection = 0x3f;
		for &i in &indices {
			intersection &= mask(&r["safe_fixed_b_action_masks"][i])?;
		}
		excluded |= intersection == 0;
		expected_groups.push(json!({"state_indices":indices,"hidden_f64_le_sha256":core_json::sha(&key[..49*8]),
			"legal_action_mask":key[49*8],"safe_fixed_b_intersection":intersection,"empty_intersection":intersection==0}));
	}
	ensure!(
		r["same_hidden_and_legal_mask_groups"] == json!(expected_groups)
			&& r["sufficient_safe_family_shared_score_excluded"] == excluded,
		"GPI same-H and same-mask intersection coverage differs"
	);
	let work = &r["work"];
	for (field, expected) in [
		("hidden_forward_rows", n as u64),
		("head_forward_rows", 2 * n as u64),
		("exact_policy_evaluations", 2),
		("policy_selected_action_rows", 2 * n as u64),
		("safe_action_rows", safe_count),
		("gradient_steps", 0),
		("optimizer_steps", 0),
		("new_worlds", 0),
		("candidate_materializations", 0),
	] {
		ensure!(
			count(&work[field])? == expected,
			"GPI work extent differs: {field}"
		);
	}
	ensure!(
		count(&work["policy_selected_edge_terms"])? <= 6 * n as u64
			&& count(&work["safe_edge_terms"])? <= 9 * n as u64,
		"GPI edge work outside admitted DAG domain"
	);
	Ok((
		"COMPLETED_CERTIFICATE".into(),
		json!({
			"worker_report_validated":true,"program_accepted":false,"certificate_kind":"fixed_b_gpi_sufficient_safe_actions",
			"baseline_checkpoint_sha256":r["baseline_checkpoint_sha256"],"component_checkpoint_sha256":r["component_checkpoint_sha256"],
			"original_anchor_checkpoint_sha256":r["original_anchor_checkpoint_sha256"],"fixed_b49_f64_le_sha256":r["fixed_b49_f64_le_sha256"],
			"graph_sha256":r["graph_sha256"],"state_order_sha256":r["state_order_sha256"],"feature_binding_sha256":r["feature_binding_sha256"],
			"native_hidden_f64_le_sha256":r["native_hidden_f64_le_sha256"],"states":n,"initial_state_index":root,
			"baseline_root_value":r["baseline_values"][root],"component_root_value":r["component_values"][root],"floor_root_value":r["floor_values"][root],
			"singleton_safe_fixed_b_states":singleton_count,"baseline_teacher_states":baseline_teacher_count,"component_teacher_states":n-baseline_teacher_count,
			"sufficient_safe_family_shared_score_excluded":excluded,"full_value_floor_family_no_go":false,
			"all_state_floor_abstract_policy_exists":true,"shared_q147_realizability_proved":false,"candidate_quality_verified":false,
			"requires_separate_shared_Q_proposal_and_actual_quality_gate":true,"automatic_rollback_executed":false,
			"feature_origin_authenticated_here":false,"graph_generation_or_law_proved_here":false,"independent_new_world_evidence":false,
			"safe_family_scope":r["safe_family_scope"],"alias_scope":r["alias_scope"],"work":work,
			"post_read_guard_applied":true,"reported_limits":limits
		}),
		None,
	))
}
