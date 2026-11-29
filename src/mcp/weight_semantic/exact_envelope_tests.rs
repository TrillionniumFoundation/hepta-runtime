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
//! Exact scalar, closed-form and exhaustive-path controls on public models.

use super::super::complete_graph::{generate, GraphParams, GRAPH_PROFILE};
use super::*;
use num_bigint::BigInt;
use serde_json::{json, Value};

fn sha(bytes: &[u8]) -> String {
	hex(&Sha256::digest(bytes))
}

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
		"target": "sign(X_deadline6)>0, including early submit; learned belief is not privileged posterior", "bank_semantics": "no-new-observation predictive state probability at next boundary, two boundaries and deadline6; thresholds normalized(-.5,0,.5), strict>; actual scheduled future drives and durations"
	});
	let public = json!({
		"schema": "joint-current-at-due-fixed-deadline-v1", "id": "complete-public-synthetic",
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

fn work() -> Work {
	Work::new(Instant::now() + Duration::from_secs(30))
}

fn graph(params: &GraphParams) -> CompleteGraph {
	let graph = generate(params).unwrap();
	println!(
		"EXACT_GRAPH_SOURCE {}",
		serde_json::to_string(&json!({
			"content_sha256": graph.identity().content_sha256,
			"work": graph.work(), "real_checkpoint": false
		}))
		.unwrap()
	);
	graph
}

fn envelope(graph: &CompleteGraph) -> ExactEnvelope {
	let result = evaluate(graph).unwrap();
	println!(
		"EXACT_ENVELOPE_CONTROL {}",
		serde_json::to_string(&json!({
			"identity": result.identity(), "work": result.work(),
			"initial_upper": result.nodes()[0].upper_value,
			"initial_current": result.nodes()[0].current_policy_value,
			"initial_gap": result.initial_upper_minus_current(),
			"real_checkpoint": false
		}))
		.unwrap()
	);
	result
}

fn assert_word(value: &Dyadic, hex: &str, exponent: i32) {
	assert_eq!(value.coefficient_hex(), hex);
	assert_eq!(value.exponent2(), exponent);
}

#[test]
fn exact_binary64_extremes_and_nonfinite_refusal() {
	let mut work = work();
	assert_word(
		&Dyadic::from_f64(f64::from_bits(1), &mut work).unwrap(),
		"1",
		-1074,
	);
	assert_word(
		&Dyadic::from_f64(f64::MAX, &mut work).unwrap(),
		"1fffffffffffff",
		971,
	);
	assert_word(&Dyadic::from_f64(-0., &mut work).unwrap(), "0", 0);
	assert_word(&Dyadic::from_f64(1., &mut work).unwrap(), "1", 0);
	assert!(Dyadic::from_f64(f64::NAN, &mut work).is_err());
	assert!(Dyadic::from_f64(f64::INFINITY, &mut work).is_err());
}

#[test]
fn exact_decimal_sum_is_not_a_rounded_float_comparison() {
	let mut work = work();
	let a = Dyadic::from_f64(0.1, &mut work).unwrap();
	let b = Dyadic::from_f64(0.2, &mut work).unwrap();
	let c = Dyadic::from_f64(0.3, &mut work).unwrap();
	let residual = a.add(&b, &mut work).unwrap().sub(&c, &mut work).unwrap();
	assert_word(&residual, "1", -55);
	assert_eq!(
		residual.cmp(&Dyadic::zero(), &mut work).unwrap(),
		Ordering::Greater
	);
}

#[test]
fn positive_underflow_products_and_signed_cancellation_remain_exact() {
	let mut work = work();
	let tiny = Dyadic::from_f64(f64::from_bits(1), &mut work).unwrap();
	let squared = tiny.mul(&tiny, &mut work).unwrap();
	assert_word(&squared, "1", -2148);
	let negative = Dyadic::zero().sub(&tiny, &mut work).unwrap();
	assert_word(&negative, "-1", -1074);
	assert_word(&negative.add(&tiny, &mut work).unwrap(), "0", 0);
	assert_eq!(negative.cmp(&tiny, &mut work).unwrap(), Ordering::Less);
}

#[test]
fn arithmetic_size_and_deadline_refusals_prove_no_infeasibility() {
	let mut work = work();
	assert!(Dyadic::normalized(BigInt::from(1) << 8192_usize, 0, &mut work).is_err());
	let a = Dyadic::normalized(BigInt::from(1), 16384, &mut work).unwrap();
	let b = Dyadic::from_f64(2., &mut work).unwrap();
	assert!(a.mul(&b, &mut work).is_err());
	let mut expired = Work::new(Instant::now());
	assert!(Dyadic::from_f64(1., &mut expired).is_err());
	assert_eq!(expired.arithmetic_operations_attempted, 0);
}

#[test]
fn zero_utility_ties_have_complete_optimal_union_and_canonical_stop() {
	let graph = graph(&fixture());
	let result = envelope(&graph);
	assert_word(&result.nodes()[0].upper_value, "0", 0);
	assert_word(&result.nodes()[0].current_policy_value, "0", 0);
	assert_eq!(result.nodes()[0].optimal_action_mask, 0b111);
	assert_eq!(result.nodes()[0].canonical_optimal_action, 0);
	assert_eq!(
		result
			.canonical_positive_support()
			.iter()
			.filter(|v| **v)
			.count(),
		1
	);
	assert!(result.all_optimal_positive_union().iter().all(|v| *v));
	assert!(!result.unique_optimum_on_canonical_support());
	assert_eq!(result.work().decision_nodes_completed, 469);
	assert_eq!(result.work().head_forwards, 0);
	assert_eq!(result.work().hidden_forwards, 0);
}

#[test]
fn known_six_wait_fees_give_exact_three_quarters_policy_gap() {
	let mut params = fixture();
	change(&mut params, false, |public| {
		public["latency_price"] = json!(0.125);
		public["reliability"] = json!(vec![0.5; 6]);
	});
	change(&mut params, true, |model| {
		model["network"]["b2"][0] = json!(2.);
		model["network"]["b2"][3] = json!(1.);
	});
	let graph = graph(&params);
	let result = envelope(&graph);
	assert_word(&result.nodes()[0].upper_value, "0", 0);
	assert_word(&result.nodes()[0].current_policy_value, "-3", -2);
	assert_word(result.initial_upper_minus_current(), "3", -2);
	assert_eq!(result.nodes()[0].canonical_optimal_action, 5);
	assert_eq!(result.nodes()[0].current_policy_action, 1);
	assert!(result.unique_optimum_on_canonical_support());
}

#[test]
fn boolean_positive_support_survives_underflow_and_nonunit_exact_row_mass() {
	let tiny = f64::from_bits(1);
	assert_eq!(tiny * tiny, 0.);
	let mut params = fixture();
	change(&mut params, false, |public| {
		public["failure_probability"] = json!(tiny);
		public["reliability"] = json!(vec![0.5; 6]);
	});
	let graph = graph(&params);
	let result = envelope(&graph);
	let rare = graph
		.nodes()
		.iter()
		.position(|node| {
			node.state.tick == 5
				&& node.state.budget == 0
				&& node.state.broken
				&& node.state.history.is_empty()
		})
		.unwrap();
	assert!(result.all_optimal_positive_union()[rare]);
	assert_word(&result.nodes()[0].upper_value, "0", 0);
	let first_read = graph.nodes()[0]
		.continuations
		.iter()
		.find(|c| c.action == 2)
		.unwrap();
	let mut work = work();
	let exact_mass = first_read
		.outcomes
		.iter()
		.fold(Dyadic::zero(), |sum, edge| {
			sum.add(
				&Dyadic::from_f64(edge.probability, &mut work).unwrap(),
				&mut work,
			)
			.unwrap()
		});
	let one = Dyadic::from_f64(1., &mut work).unwrap();
	assert_word(&exact_mass.sub(&one, &mut work).unwrap(), "1", -1074);
}

#[test]
fn proof_binding_changes_with_source_head_even_when_value_ties() {
	let params = fixture();
	let first = envelope(&graph(&params));
	let mut changed = params;
	change(&mut changed, true, |model| {
		model["network"]["b2"][0] = json!(1.)
	});
	let second = envelope(&graph(&changed));
	assert_ne!(
		first.identity().graph_content_sha256,
		second.identity().graph_content_sha256
	);
	assert_ne!(
		first.identity().exact_proof_content_sha256,
		second.identity().exact_proof_content_sha256
	);
	assert!(!second.identity().external_source_authenticated);
	assert!(!second.identity().original_host_numeric_parity_verified);
	assert!(
		!second
			.identity()
			.optimum_over_bounded_neural_parameters_proved
	);
	assert!(!second.identity().production_adoption_eligible);
}

#[test]
fn expired_composite_deadline_returns_no_partial_certificate() {
	let graph = graph(&fixture());
	assert!(evaluate_until(&graph, Instant::now()).is_err());
}

fn enumerate_deterministic_paths(
	graph: &CompleteGraph,
	index: usize,
	paid: &Dyadic,
	values: &mut Vec<Dyadic>,
	work: &mut Work,
) {
	let node = &graph.nodes()[index];
	let terminal = match node.fixed_terminal_action {
		0 => 0,
		4 => 1,
		5 => 2,
		_ => unreachable!(),
	};
	let reward = Dyadic::from_f64(node.terminal_payoffs[terminal], work).unwrap();
	values.push(reward.sub(paid, work).unwrap());
	for continuation in &node.continuations {
		assert_eq!(continuation.outcomes.len(), 1);
		let edge = &continuation.outcomes[0];
		assert_eq!(edge.probability, 1.);
		let fee = Dyadic::from_f64(edge.fee, work).unwrap();
		let paid = paid.add(&fee, work).unwrap();
		enumerate_deterministic_paths(graph, edge.target, &paid, values, work);
	}
}

#[test]
fn exhaustive_deterministic_paths_and_closed_form_match_reverse_bellman() {
	let mut params = fixture();
	change(&mut params, true, |model| {
		let row: Vec<f64> = (0..33).map(|i| if i == 16 { 1. } else { 0. }).collect();
		model["core"]["tables"][0]["matrix"] = json!(vec![row; 33]);
		model["network"]["w1"][0][0] = json!(1.);
		model["network"]["b1"][0] = json!(-0.5);
		model["network"]["w2"][3][0] = json!(1.);
	});
	change(&mut params, false, |public| {
		public["failure_probability"] = json!(1.);
		public["latency_price"] = json!(0.125);
		public["read_price"] = json!(vec![0.125; 6]);
		public["repair_price"] = json!(0.5);
	});
	let graph = graph(&params);
	let result = envelope(&graph);
	let mut enumerated = Vec::new();
	let mut work = work();
	enumerate_deterministic_paths(&graph, 0, &Dyadic::zero(), &mut enumerated, &mut work);
	let mut maximum = enumerated[0].clone();
	for value in &enumerated {
		if value.cmp(&maximum, &mut work).unwrap() == Ordering::Greater {
			maximum = value.clone();
		}
	}
	assert!(enumerated.len() > graph.nodes().len());
	assert_eq!(maximum, result.nodes()[0].upper_value);
	assert_word(&maximum, "1", -1);
	assert_word(&result.nodes()[0].current_policy_value, "-1", 0);
	assert_word(result.initial_upper_minus_current(), "3", -1);
	assert_eq!(result.nodes()[0].canonical_optimal_action, 1);
	assert!(result.unique_optimum_on_canonical_support());
	println!(
		"EXACT_EXHAUSTIVE_REFERENCE {}",
		serde_json::to_string(&json!({
			"paths": enumerated.len(), "work": work, "real_checkpoint": false
		}))
		.unwrap()
	);
}
