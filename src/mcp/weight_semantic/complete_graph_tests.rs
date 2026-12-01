// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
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
//! Public synthetic source controls; no private checkpoint, solve or model edit.

use super::*;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

fn fixture() -> GraphParams {
	let coordinates: Vec<f64> = (1..32)
		.map(|i| -1. + i as f64 / 16.)
		.chain([-1., 1.])
		.collect();
	let identity: Vec<Vec<f64>> = (0..33)
		.map(|i| (0..33).map(|j| if i == j { 1. } else { 0. }).collect())
		.collect();
	let model = json!({
		"schema": "joint-policy-v1", "family": "renewal", "fit": 11,
		"public_dimensions": 43, "head_dimensions": [85, 48, 4], "n_grid": 31,
		"coordinates": coordinates, "confusion": [[0.75, 0.25], [0.25, 0.75]],
		"network": {
			"w1": vec![vec![0.; 85]; 48], "b1": vec![0.; 48],
			"w2": vec![vec![0.; 48]; 4], "b2": vec![0.; 4]
		},
		"core": {
			"kind": "full_distribution_ctmc",
			"tables": [{"dt": 1., "drive": 0, "matrix": identity}],
			"generators": null, "raw": null, "physical": null,
			"optimizer_constraint": null
		},
		"nominal_raw": null, "parameter_count": 0,
		"target": super::super::TARGET, "bank_semantics": super::super::BANK
	});
	let public = json!({
		"schema": super::super::TASK, "id": "complete-public-synthetic",
		"deadline": 6, "target_tick": 6, "initial_budget": 3,
		"duration": vec![1.; 6], "drive": vec![0; 6],
		"reliability": vec![1.; 6], "read_price": vec![0.; 6],
		"read_delay": vec![1; 6], "latency_price": 0., "repair_price": 0.,
		"failure_probability": 0., "prior_distance": 0.375,
		"packets": vec!["unused"; 6], "packet_sha256": vec!["0".repeat(64); 6]
	});
	let checkpoint_json = serde_json::to_string(&model).unwrap();
	let public_json = serde_json::to_string(&public).unwrap();
	GraphParams {
		profile: GRAPH_PROFILE.into(),
		expected_checkpoint_sha256: sha(checkpoint_json.as_bytes()),
		expected_public_sha256: sha(public_json.as_bytes()),
		checkpoint_json,
		public_json,
	}
}

fn change(params: &mut GraphParams, model: bool, update: impl FnOnce(&mut Value)) {
	let text = if model {
		&mut params.checkpoint_json
	} else {
		&mut params.public_json
	};
	let mut value: Value = serde_json::from_str(text).unwrap();
	update(&mut value);
	*text = serde_json::to_string(&value).unwrap();
	if model {
		params.expected_checkpoint_sha256 = sha(text.as_bytes());
	} else {
		params.expected_public_sha256 = sha(text.as_bytes());
	}
}

fn generated(params: &GraphParams) -> CompleteGraph {
	let graph = generate(params).unwrap();
	println!(
		"COMPLETE_GRAPH_CONTROL {}",
		serde_json::to_string(&json!({
			"fit": graph.identity().fit,
			"content_sha256": graph.identity().content_sha256,
			"work": graph.work(),
			"real_checkpoint": false,
			"external_source_authenticated": false
		}))
		.unwrap()
	);
	graph
}

#[test]
fn full_graph_matches_independent_combinatorial_count() {
	// At tick t, choose k <= 3 successful reads and their binary observations:
	// sum_k C(t,k)*2^k. Zero failure and one-tick delay admit no repair states.
	let graph = generated(&fixture());
	let expected_by_tick = [1, 3, 9, 27, 65, 131, 233];
	for (tick, expected) in expected_by_tick.into_iter().enumerate() {
		assert_eq!(
			graph
				.nodes()
				.iter()
				.filter(|n| n.state.tick == tick)
				.count(),
			expected
		);
	}
	assert_eq!(graph.nodes().len(), 469);
	assert_eq!(graph.work().hidden_forwards, 469);
	assert_eq!(graph.work().head_forwards, 469);
	assert_eq!(graph.work().law_terminal_evaluations, 469);
	assert_eq!(graph.work().neural_gradients, 0);
	assert_eq!(graph.work().numerical_optimizer_calls, 0);
	assert!(graph.work().zero_probability_outcomes_omitted > 0);
	for (index, node) in graph.nodes().iter().enumerate() {
		assert_eq!(node.hidden.len(), 49);
		assert_eq!(node.hidden[48], 1.);
		assert_eq!(node.fixed_terminal_action, 0);
		assert_eq!(node.policy_action, 0);
		for action in 1..4 {
			assert_eq!(
				node.continuations
					.iter()
					.any(|c| c.action as usize == action),
				node.legal[action]
			);
		}
		for continuation in &node.continuations {
			assert!(
				(continuation
					.outcomes
					.iter()
					.map(|e| e.probability)
					.sum::<f64>() - 1.)
					.abs() < 2e-11
			);
			for edge in &continuation.outcomes {
				assert!(edge.target > index && edge.probability > 0. && edge.fee == 0.);
				assert_eq!(graph.nodes()[edge.target].state.tick, node.state.tick + 1);
			}
		}
	}
}

#[test]
fn state_key_preserves_every_feature_relevant_word() {
	let original = initial();
	let key = state_bits(&original);
	let mut variants = Vec::new();
	let mut state = original.clone();
	state.charges = -0.;
	variants.push(state);
	let mut state = original.clone();
	state.elapsed = -0.;
	variants.push(state);
	let mut state = original.clone();
	state.last_reliability = f64::from_bits(0.5_f64.to_bits() + 1);
	variants.push(state);
	let mut state = original.clone();
	state.last_symbol = -1;
	variants.push(state);
	let mut state = original.clone();
	state.pending = Some(super::super::Pending {
		source_tick: 0,
		due_tick: 2,
	});
	variants.push(state);
	let mut state = original.clone();
	state.history.push(super::super::Observation {
		source_tick: 0,
		observation_tick: 1,
		observation: 1,
		reliability: 0.75,
	});
	variants.push(state);
	for state in variants {
		assert_ne!(state_bits(&state), key);
	}
}

#[test]
fn fee_bit_differences_are_real_distinct_network_states() {
	let mut params = fixture();
	change(&mut params, true, |model| {
		let matrix = model["core"]["tables"][0]["matrix"].clone();
		model["core"]["tables"] = json!([
			{"dt": 0.5, "drive": 0, "matrix": matrix},
			{"dt": 0.25, "drive": 0, "matrix": matrix}
		]);
		model["network"]["w1"][0][3] = json!(1.);
		model["network"]["b1"][0] = json!(-0.265);
	});
	change(&mut params, false, |public| {
		public["duration"] = json!([0.5, 0.25, 0.25, 0.5, 0.25, 0.25]);
		public["read_delay"] = json!([1, 2, 1, 1, 1, 1]);
		public["reliability"] = json!([0.65, 0.85, 0.85, 0.85, 0.85, 0.85]);
		public["read_price"] = json!(vec![0.12; 6]);
		public["latency_price"] = json!(0.025);
		public["repair_price"] = json!(0.03);
		public["failure_probability"] = json!(0.08);
	});
	let graph = generated(&params);
	let matched: Vec<_> = graph
		.nodes()
		.iter()
		.filter(|node| {
			let s = &node.state;
			s.tick == 3
				&& s.budget == 1
				&& s.broken && s.pending.is_none()
				&& s.history.len() == 1
				&& s.history[0].source_tick == 0
				&& s.history[0].observation_tick == 1
				&& s.history[0].observation == 1
		})
		.collect();
	assert_eq!(matched.len(), 2);
	let words: HashSet<_> = matched.iter().map(|n| n.state.charges.to_bits()).collect();
	assert!(words.contains(&0.265_f64.to_bits()));
	assert!(words.contains(&0.26499999999999996_f64.to_bits()));
	assert_ne!(
		matched[0].hidden[0].to_bits(),
		matched[1].hidden[0].to_bits()
	);
	assert_ne!(matched[0].state_bits_sha256, matched[1].state_bits_sha256);
}

#[test]
fn belief_action_is_not_replaced_by_analytic_terminal_oracle() {
	let mut params = fixture();
	change(&mut params, true, |model| {
		model["network"]["b2"][3] = json!(1.);
	});
	let graph = generated(&params);
	let node = graph
		.nodes()
		.iter()
		.find(|node| {
			node.state.tick == 1
				&& node.state.history.len() == 1
				&& node.state.history[0].observation == 0
		})
		.unwrap();
	assert_eq!(node.fixed_terminal_action, 5);
	assert_eq!(node.policy_action, 5);
	assert_eq!(node.terminal_payoffs, [0., 0.5, -0.5]);
	assert!(node.network_scores[5] > node.network_scores[4]);
	// The selected terminal action has negative law utility on this state.
	assert!(node.terminal_payoffs[2] < node.terminal_payoffs[0]);
}

#[test]
fn deterministic_failure_and_delay_keep_legal_complete_support() {
	let mut params = fixture();
	change(&mut params, false, |public| {
		public["failure_probability"] = json!(1.);
		public["read_delay"] = json!(vec![2; 6]);
		public["read_price"] = json!(vec![0.125; 6]);
		public["latency_price"] = json!(0.25);
		public["repair_price"] = json!(0.5);
	});
	let graph = generated(&params);
	assert!(graph.nodes().iter().all(|n| n.state.history.is_empty()));
	assert!(graph.nodes().iter().any(|n| n.state.pending.is_some()));
	assert!(graph.nodes().iter().any(|n| n.state.broken && n.legal[3]));
	for node in graph.nodes() {
		for continuation in &node.continuations {
			assert_eq!(continuation.outcomes.len(), 1);
			let edge = &continuation.outcomes[0];
			assert_eq!(edge.probability, 1.);
			let expected = match continuation.action {
				1 => 0.25,
				2 => 0.375,
				3 => 0.75,
				_ => unreachable!(),
			};
			assert_eq!(edge.fee, expected);
		}
	}
}

#[test]
fn fixed_pairwise49_has_known_dyadic_word_and_zero_identity() {
	let mut products = [2.0_f64.powi(-54); 49];
	products[0] = 1.;
	// Five tiny additions in lane zero round away, the other 43 are combined.
	assert_eq!(
		sum_fixed(&products).to_bits(),
		(1. + 11. * 2.0_f64.powi(-52)).to_bits()
	);
	assert_ne!(
		sum_fixed(&products).to_bits(),
		products.iter().fold(0., |a, b| a + b).to_bits()
	);
	assert_eq!(sum_fixed(&[-0.; 49]).to_bits(), 0.0_f64.to_bits());
}

#[test]
fn fixed_pairwise85_has_known_dyadic_word_and_zero_identity() {
	let mut products = [2.0_f64.powi(-54); 85];
	products[0] = 1.;
	// Nine tiny additions in lane zero disappear. The five tail additions
	// round individually, after the eight-lane tree has produced seventeen ulps.
	assert_eq!(
		sum_fixed(&products).to_bits(),
		(1. + 17. * 2.0_f64.powi(-52)).to_bits()
	);
	assert_ne!(
		sum_fixed(&products).to_bits(),
		products.iter().fold(0., |a, b| a + b).to_bits()
	);
	assert_eq!(sum_fixed(&[-0.; 85]).to_bits(), 0.0_f64.to_bits());
}

#[test]
fn source_and_readout_identity_repeat_without_time_in_content_hash() {
	let params = fixture();
	let left = generated(&params);
	let right = generated(&params);
	assert_eq!(
		left.identity().content_sha256,
		right.identity().content_sha256
	);
	assert_eq!(
		left.identity().hidden_f64_le_sha256,
		right.identity().hidden_f64_le_sha256
	);
	assert_eq!(
		left.identity().scores_f64_le_sha256,
		right.identity().scores_f64_le_sha256
	);
	let mut changed = params;
	change(&mut changed, true, |model| {
		model["network"]["b2"][0] = json!(0.125)
	});
	let changed = generated(&changed);
	assert_eq!(
		left.identity().hidden_f64_le_sha256,
		changed.identity().hidden_f64_le_sha256
	);
	assert_ne!(
		left.identity().scores_f64_le_sha256,
		changed.identity().scores_f64_le_sha256
	);
	assert_ne!(
		left.identity().head_f64_le_sha256,
		changed.identity().head_f64_le_sha256
	);
	assert!(!left.identity().external_source_authenticated);
	assert!(
		!left
			.identity()
			.original_numpy_encoder_and_score_parity_verified
	);
	assert!(!left.identity().production_adoption_eligible);
}

#[test]
fn rejected_source_claims_and_budget_never_return_partial_graph() {
	let mut params = fixture();
	params.expected_checkpoint_sha256 = "0".repeat(64);
	assert!(generate(&params).is_err());
	let mut params = fixture();
	params.profile = "caller-defined-graph".into();
	assert!(generate(&params).is_err());
	let mut encoded = serde_json::to_value(fixture()).unwrap();
	encoded["hidden"] = json!([[1.]]);
	assert!(serde_json::from_value::<GraphParams>(encoded).is_err());
	let params = fixture();
	assert!(generate_until(&params, Instant::now()).is_err());
	assert!(
		generate_with_cap(&params, Instant::now() + Duration::from_secs(30), 1)
			.unwrap_err()
			.to_string()
			.contains("state cap")
	);
}

#[test]
fn malformed_law_and_source_bytes_fail_before_graph_generation() {
	let mut params = fixture();
	change(&mut params, true, |model| {
		model["core"]["tables"][0]["matrix"][0][0] = json!(-1.);
	});
	assert!(generate(&params).is_err());
	let mut params = fixture();
	change(&mut params, false, |public| {
		public["initial_budget"] = json!(4)
	});
	assert!(generate(&params).is_err());
	let mut params = fixture();
	params.checkpoint_json.push(' ');
	assert!(generate(&params).is_err());
}

#[test]
fn every_retained_state_is_reachable_via_positive_complete_edges() {
	let graph = generated(&fixture());
	let mut reachable = vec![false; graph.nodes().len()];
	reachable[0] = true;
	let mut keys = HashMap::new();
	for (index, node) in graph.nodes().iter().enumerate() {
		assert!(reachable[index]);
		assert!(keys.insert(node.state_bits_sha256.clone(), index).is_none());
		for action in &node.continuations {
			for edge in &action.outcomes {
				reachable[edge.target] = true;
			}
		}
	}
	assert!(reachable.into_iter().all(|value| value));
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn exp235_optin_real_readout_uses_qualified_tanh_and_trace_words() {
	use hepta_renewal_exp235_terminal::{trace, RawRow};
	let positive = hepta_numpy_tanh_compat::evaluate_finite(0.7).unwrap();
	let negative = hepta_numpy_tanh_compat::evaluate_finite(-0.7).unwrap();
	let mut old_work = Work::default();
	let mut new_work = Work::default();
	for belief_bias in [-701.0_f64, -1.0, 0.0, 1.0, 701.0] {
		let mut params = fixture();
		let raw = [0.125, -0.5, 0.25, belief_bias];
		change(&mut params, true, |model| {
			model["network"]["b2"] = json!(raw);
			model["network"]["b1"][0] = json!(0.7);
			model["network"]["b1"][1] = json!(-0.7);
			model["network"]["w2"][0][0] = json!(1.0);
		});
		let mut engine = Engine::new(
			serde_json::from_str(&params.checkpoint_json).unwrap(),
			serde_json::from_str(&params.public_json).unwrap(),
			Instant::now() + Duration::from_secs(30),
		)
		.unwrap();
		let (legacy_h, legacy_raw4, legacy_scores) = readout(
			&mut engine,
			&initial(),
			NumericProfile::LegacyV1,
			&mut old_work,
		)
		.unwrap();
		let (new_h, new_raw4, new_scores) = readout(
			&mut engine,
			&initial(),
			NumericProfile::FusedTanhExp235V2,
			&mut new_work,
		)
		.unwrap();
		assert_eq!(
			legacy_h[0].to_bits(),
			std::hint::black_box(0.7_f64).tanh().to_bits()
		);
		assert_eq!(
			legacy_h[1].to_bits(),
			std::hint::black_box(-0.7_f64).tanh().to_bits()
		);
		assert_eq!(new_h[0].to_bits(), positive.fused);
		assert_eq!(new_h[1].to_bits(), negative.fused);
		assert_eq!(new_h[48].to_bits(), 1.0_f64.to_bits());
		let mut expected_raw = raw;
		expected_raw[0] = f64::from_bits(positive.fused) + raw[0];
		assert_eq!(new_raw4.map(f64::to_bits), expected_raw.map(f64::to_bits));
		let mut old_raw = raw;
		old_raw[0] = legacy_h[0] + raw[0];
		assert_eq!(legacy_raw4.map(f64::to_bits), old_raw.map(f64::to_bits));
		let expected = trace(RawRow::from_words(expected_raw.map(f64::to_bits)).unwrap()).unwrap();
		assert_eq!(
			new_scores.map(f64::to_bits).as_slice(),
			&expected.words()[13..19]
		);
		let old_belief = super::super::sigmoid(belief_bias);
		assert_eq!(
			legacy_scores.map(f64::to_bits),
			[
				0.0,
				legacy_h[0] + raw[0],
				raw[1],
				raw[2],
				1.0 - 2.0 * old_belief,
				2.0 * old_belief - 1.0
			]
			.map(f64::to_bits)
		);
	}
	assert_eq!(old_work.compatible_tanh_calls_attempted, 0);
	assert_eq!(new_work.compatible_tanh_calls_attempted, 240);
	assert_eq!(new_work.compatible_tanh_calls_returned, 240);
	assert_eq!(new_work.compatible_tanh_fused_fma_returned, 3840);
	assert_eq!(new_work.compatible_tanh_unfused_mul_add_returned, 3840);
	println!(
		"EXP235_OPTIN_READOUT_CONTROL {}",
		json!({
			"public_synthetic_readouts":10,"private_checkpoint_calls":0,"graph_calls":0,"dp_calls":0,
			"all_six_words_consumed":true,"actual_raw4_returned_without_second_readout":true,"qualified_tanh_calls":240,
			"additional_public_tanh_reference_calls":2,"fused_fma_and_unfused_pairs_each":3840,
			"original_encoder_or_raw4_parity_qualified":false
		})
	);
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn exp235_optin_bad_mode_refuses_before_source_parse_or_encoder() {
	struct Restore(u32);
	impl Drop for Restore {
		fn drop(&mut self) {
			unsafe {
				std::arch::asm!("ldmxcsr [{0}]", in(reg) &self.0, options(nostack, preserves_flags));
			}
		}
	}
	let mut original = 0_u32;
	unsafe {
		std::arch::asm!("stmxcsr [{0}]", in(reg) &mut original, options(nostack, preserves_flags));
	}
	let restore = Restore(original);
	let invalid = original | (1 << 15);
	let params = GraphParams {
		profile: numeric_profile::FUSED_TANH_EXP235_GRAPH_PROFILE.into(),
		checkpoint_json: "not a checkpoint; must not be parsed".into(),
		expected_checkpoint_sha256: "0".repeat(64),
		public_json: "not a law".into(),
		expected_public_sha256: "0".repeat(64),
	};
	unsafe {
		std::arch::asm!("ldmxcsr [{0}]", in(reg) &invalid, options(nostack, preserves_flags));
	}
	let error = generate(&params).unwrap_err().to_string();
	drop(restore);
	assert!(error.contains("NumericalMode"), "{error}");
}
