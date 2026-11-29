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
//! Public model-derived controls plus independently known binary64 boundaries.
use super::*;
use crate::arithmetic::{
	carry48, displacement, first_represented, first_winner, from_key, key, radius, scalar,
};
use hepta_renewal_exact_envelope_research::{
	complete_graph::{generate, GraphParams, GRAPH_PROFILE},
	exact_envelope::{evaluate, ExactEnvelope},
};
use serde_json::{json, Value};
use std::cmp::Ordering;

fn work() -> Work {
	Work::new(Instant::now() + Duration::from_secs(60))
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
		"public_dimensions": 43, "head_dimensions": [85,48,4], "n_grid":31,
		"coordinates":coordinates, "confusion":[[0.75,0.25],[0.25,0.75]],
		"network":{"w1":vec![vec![0.;85];48],"b1":vec![0.;48],
			"w2":vec![vec![0.;48];4],"b2":vec![0.;4]},
		"core":{"kind":"full_distribution_ctmc",
			"tables":[{"dt":1.,"drive":0,"matrix":identity}],
			"generators":null,"raw":null,"physical":null,"optimizer_constraint":null},
		"nominal_raw":null,"parameter_count":0,
		"target":"sign(X_deadline6)>0, including early submit; learned belief is not privileged posterior",
		"bank_semantics":"no-new-observation predictive state probability at next boundary, two boundaries and deadline6; thresholds normalized(-.5,0,.5), strict>; actual scheduled future drives and durations"
	});
	let public = json!({
		"schema":"joint-current-at-due-fixed-deadline-v1","id":"bias-public-synthetic",
		"deadline":6,"target_tick":6,"initial_budget":3,
		"duration":vec![1.;6],"drive":vec![0;6],"reliability":vec![1.;6],
		"read_price":vec![0.;6],"read_delay":vec![1;6],
		"latency_price":0.,"repair_price":0.,"failure_probability":0.,"prior_distance":0.375,
		"packets":vec!["unused";6],"packet_sha256":vec!["0".repeat(64);6]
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
fn change(p: &mut GraphParams, model: bool, apply: impl FnOnce(&mut Value)) {
	let text = if model {
		&mut p.checkpoint_json
	} else {
		&mut p.public_json
	};
	let mut value: Value = serde_json::from_str(text).unwrap();
	apply(&mut value);
	*text = serde_json::to_string(&value).unwrap();
	if model {
		p.expected_checkpoint_sha256 = sha(text.as_bytes());
	} else {
		p.expected_public_sha256 = sha(text.as_bytes());
	}
}
fn generated(p: &GraphParams) -> (CompleteGraph, ExactEnvelope) {
	let graph = generate(p).unwrap();
	let envelope = evaluate(&graph).unwrap();
	println!(
		"NATIVE_BIAS_SOURCE {}",
		serde_json::to_string(&json!({
			"graph":graph.identity().content_sha256,"work":graph.work(),
			"exact_work":envelope.work(),"real_checkpoint":false
		}))
		.unwrap()
	);
	(graph, envelope)
}
fn observed(label: &str, plan: &Plan) {
	println!(
		"NATIVE_BIAS_PLAN {}",
		serde_json::to_string(&json!({
			"control":label,"plan":plan,"real_checkpoint":false
		}))
		.unwrap()
	);
}
fn spent(control: &str, work: &[&Work]) {
	println!(
		"NATIVE_BIAS_WORK {}",
		serde_json::to_string(&json!({
			"control":control,"work":work,"real_checkpoint":false
		}))
		.unwrap()
	);
}
fn span(low: f64, high: f64) -> Span {
	Span {
		low: key(low).unwrap(),
		high: key(high).unwrap(),
		center: key(0.).unwrap(),
		norm2: Dyadic::zero(),
	}
}

#[test]
fn exact_key_quantization_preserves_two_zero_words_and_adjacent_boundaries() {
	let mut w = work();
	let zero = Dyadic::from_f64(0., &mut w).unwrap();
	let tiny = Dyadic::from_f64(f64::from_bits(1), &mut w).unwrap();
	assert_eq!(
		first_represented(&zero, true, &mut w).unwrap(),
		Some(key(-0.).unwrap())
	);
	assert_eq!(
		first_represented(&zero, false, &mut w).unwrap(),
		Some(key(f64::from_bits(1)).unwrap())
	);
	let half = Dyadic::from_f64(0.5, &mut w).unwrap();
	let negative_half = Dyadic::zero()
		.sub(&tiny.mul(&half, &mut w).unwrap(), &mut w)
		.unwrap();
	assert_eq!(
		first_represented(&negative_half, true, &mut w).unwrap(),
		Some(key(-0.).unwrap())
	);
	let maximum = Dyadic::from_f64(f64::MAX, &mut w).unwrap();
	assert_eq!(first_represented(&maximum, false, &mut w).unwrap(), None);
	assert_eq!(from_key(key(-f64::MAX).unwrap()).unwrap(), -f64::MAX);
	assert!(key(f64::INFINITY).is_err());
	spent("exact_key_quantization", &[&w]);
}

#[test]
fn power_of_two_strict_weak_and_extreme_score_events() {
	let mut w = work();
	let bounds = span(-1., 1.);
	let weak = first_winner(0.75, 1., 1, 5, &bounds, &mut w)
		.unwrap()
		.unwrap();
	let strict = first_winner(0.75, 1., 2, 1, &bounds, &mut w)
		.unwrap()
		.unwrap();
	assert_eq!(
		from_key(weak).unwrap().to_bits(),
		(0.25 - 2_f64.powi(-54)).to_bits()
	);
	assert_eq!(
		from_key(strict).unwrap().to_bits(),
		(0.25 + 2_f64.powi(-53)).next_up().to_bits()
	);
	let tiny = f64::from_bits(1);
	let bounds = span(-tiny, tiny);
	assert_eq!(
		first_winner(0., 0., 1, 5, &bounds, &mut w).unwrap(),
		Some(key(-0.).unwrap())
	);
	assert_eq!(
		first_winner(0., -0., 2, 1, &bounds, &mut w).unwrap(),
		Some(key(tiny).unwrap())
	);
	assert_eq!(
		first_winner(0., f64::MAX, 2, 1, &span(0., f64::MAX), &mut w).unwrap(),
		None
	);
	assert!(first_winner(f64::MAX, 0., 1, 5, &span(-f64::MAX, f64::MAX), &mut w).is_err());
	spent("finite_extreme_events", &[&w]);
}

#[test]
fn fixed_carry_tree_and_old_logit_shortcut_are_distinct() {
	let mut w = work();
	let mut weights = vec![2_f64.powi(-54); 48];
	weights[0] = 1.;
	let hidden = vec![1.; 49];
	let carry = carry48(&weights, &hidden, &mut w).unwrap();
	assert_eq!(carry.to_bits(), (1. + 11. * 2_f64.powi(-52)).to_bits());
	let before = scalar(1., 2_f64.powi(-53), &mut w).unwrap();
	let after = scalar(1., 3. * 2_f64.powi(-53), &mut w).unwrap();
	assert_eq!(after.to_bits(), (1. + 2_f64.powi(-51)).to_bits());
	assert_eq!(
		(before + 2_f64.powi(-52)).to_bits(),
		(1. + 2_f64.powi(-52)).to_bits()
	);
	assert_ne!(after.to_bits(), (before + 2_f64.powi(-52)).to_bits());
	assert_eq!(scalar(-0., -0., &mut w).unwrap().to_bits(), 0_f64.to_bits());
	spent("fixed_carry_and_old_logit", &[&w]);
}

#[test]
fn maximal_full_q147_radius_and_signed_zero_keep_domain() {
	let mut q = vec![0.; 147];
	q[0] = 1.;
	q[48] = -0.25;
	q[97] = -0.5;
	q[146] = -0.5;
	let mut w = work();
	let s = radius(&q, 1, &mut w).unwrap();
	assert_eq!(from_key(s.low).unwrap(), -0.875);
	assert_eq!(from_key(s.high).unwrap(), 0.375);
	let four = Dyadic::from_f64(4., &mut w).unwrap();
	for k in [s.low - 1, s.high + 1] {
		assert_eq!(
			displacement(k, s.center, &mut w)
				.unwrap()
				.mul(&four, &mut w)
				.unwrap()
				.cmp(&s.norm2, &mut w)
				.unwrap(),
			Ordering::Greater
		);
	}
	q.fill(0.);
	q[48] = -0.;
	let s = radius(&q, 1, &mut w).unwrap();
	assert_eq!(
		(s.low, s.high, s.center),
		(key(-0.).unwrap(), key(0.).unwrap(), key(-0.).unwrap())
	);
	spent("maximal_original_radius", &[&w]);
}

#[test]
fn source_generated_simultaneous_read_events_choose_negative_zero_and_replay() {
	let mut p = fixture();
	change(&mut p, true, |m| {
		m["network"]["w2"][0][0] = json!(1.);
		m["network"]["b2"] = json!([-0.25, 0.25, -0.5, 0.]);
	});
	change(&mut p, false, |v| {
		v["read_price"] = json!(vec![1.; 6]);
		v["failure_probability"] = json!(1.);
	});
	let (graph, envelope) = generated(&p);
	let mut w = work();
	let program = derive(
		&[(&graph, &envelope)],
		p.checkpoint_json.as_bytes(),
		Action::Read,
		&[1.],
		&mut w,
	)
	.unwrap();
	let plan = sweep(&program, &mut w).unwrap();
	assert_eq!(plan.selected_bias().to_bits(), (-0_f64).to_bits());
	assert_eq!(plan.original_values[0].coefficient_hex(), "-1");
	assert_eq!(plan.original_values[0].exponent2(), 0);
	assert_eq!(plan.selected_values[0].coefficient_hex(), "0");
	assert_eq!(plan.event_groups, 1);
	assert!(plan.state_events > 1);
	assert_eq!(w.count("state_switches"), plan.state_events as u64);
	assert!(plan.protected_head_words_identical);
	assert_eq!(plan.candidate_head_words_changed, 1);
	assert!(!plan.production_adoption_eligible);
	let replay = verify(&program, &plan, &mut w).unwrap();
	assert_eq!(replay.plan().selected_bias().to_bits(), (-0_f64).to_bits());
	assert_eq!(w.count("verifications_completed"), 1);
	observed("simultaneous_fee_and_zero_word", &plan);
	let mut forged = plan.clone();
	forged.selected_bias_word = 0;
	assert!(verify(&program, &forged, &mut w).is_err());
	assert_eq!(w.count("verifications_completed"), 1);
	spent("simultaneous_source_and_forged_replay", &[&w]);
}

#[test]
fn original_zero_head_preserves_negative_zero_weight() {
	let mut p = fixture();
	change(&mut p, true, |m| m["network"]["b2"][0] = json!(-0.0));
	let (graph, envelope) = generated(&p);
	let mut w = work();
	let program = derive(
		&[(&graph, &envelope)],
		p.checkpoint_json.as_bytes(),
		Action::Wait,
		&[1.],
		&mut w,
	)
	.unwrap();
	let plan = sweep(&program, &mut w).unwrap();
	assert_eq!(plan.selected_bias().to_bits(), (-0_f64).to_bits());
	assert_eq!(plan.candidate_head_words_changed, 0);
	assert_eq!(plan.event_groups, 0);
	assert_eq!(plan.policy_cells, 1);
	observed("original_negative_zero_keep", &plan);
	spent("original_negative_zero_keep", &[&w]);
}

#[test]
fn exact_world_gate_includes_a_zero_weight_expensive_world() {
	let mut cheap = fixture();
	change(&mut cheap, true, |m| {
		m["network"]["w1"][0][7] = json!(1.);
		// Protected B saturates terminal scores at exactly +/-1 after one symbol.
		m["network"]["w2"][3][0] = json!(1000.);
		m["network"]["w2"][1][1] = json!(2.);
		m["network"]["b2"] = json!([-0.5, -0.25, -0.5, 0.]);
	});
	let mut expensive = cheap.clone();
	change(&mut expensive, false, |p| {
		p["read_price"] = json!(vec![1.; 6])
	});
	let (good, good_envelope) = generated(&cheap);
	let (bad, bad_envelope) = generated(&expensive);
	let mut first_work = work();
	let one = derive(
		&[(&good, &good_envelope)],
		cheap.checkpoint_json.as_bytes(),
		Action::Read,
		&[1.],
		&mut first_work,
	)
	.unwrap();
	assert!(from_key(one.span.high).unwrap() < 1.);
	for node in good.nodes() {
		if node.hidden[0] != 0. {
			assert!(node.network_scores[node.fixed_terminal_action as usize] == 1.);
		}
	}
	let improvement = sweep(&one, &mut first_work).unwrap();
	observed("cheap_world_exact_improvement", &improvement);
	assert_eq!(
		improvement.selected_bias().to_bits(),
		f64::from_bits(1).to_bits()
	);
	assert_eq!(improvement.optimal_objective.coefficient_hex(), "1");
	assert_eq!(improvement.optimal_objective.exponent2(), -1);
	let mut guarded_work = work();
	let guarded = derive(
		&[(&good, &good_envelope), (&bad, &bad_envelope)],
		cheap.checkpoint_json.as_bytes(),
		Action::Read,
		&[1., 0.],
		&mut guarded_work,
	)
	.unwrap();
	let keep = sweep(&guarded, &mut guarded_work).unwrap();
	assert_eq!(keep.selected_bias().to_bits(), (-0.25_f64).to_bits());
	assert_eq!(keep.optimal_objective.coefficient_hex(), "0");
	assert_eq!(keep.candidate_head_words_changed, 0);
	observed("zero_weight_world_blocks_harm", &keep);
	let mut wrong = cheap.checkpoint_json.clone();
	wrong.push(' ');
	let mut wrong_source = work();
	let mut wrong_envelope = work();
	assert!(derive(
		&[(&good, &good_envelope)],
		wrong.as_bytes(),
		Action::Read,
		&[1.],
		&mut wrong_source
	)
	.is_err());
	assert!(derive(
		&[(&good, &bad_envelope)],
		cheap.checkpoint_json.as_bytes(),
		Action::Read,
		&[1.],
		&mut wrong_envelope
	)
	.is_err());
	spent(
		"zero_weight_world_and_source_binding",
		&[&first_work, &guarded_work, &wrong_source, &wrong_envelope],
	);
}

#[test]
fn bounded_failures_retain_work_and_never_return_optimum_certificates() {
	let p = fixture();
	let (graph, envelope) = generated(&p);
	let mut interrupted = work();
	interrupted
		.lower_caps(Caps {
			scalar_scores: 1,
			..Caps::default()
		})
		.unwrap();
	assert!(derive(
		&[(&graph, &envelope)],
		p.checkpoint_json.as_bytes(),
		Action::Wait,
		&[1.],
		&mut interrupted
	)
	.is_err());
	assert_eq!(interrupted.count("scalar_scores"), 1);
	assert_eq!(interrupted.count("derive_completed"), 0);
	let mut partial = work();
	partial
		.lower_caps(Caps {
			dp_nodes: 1,
			..Caps::default()
		})
		.unwrap();
	let program = derive(
		&[(&graph, &envelope)],
		p.checkpoint_json.as_bytes(),
		Action::Wait,
		&[1.],
		&mut partial,
	)
	.unwrap();
	assert!(sweep(&program, &mut partial).is_err());
	assert_eq!(partial.count("dp_nodes"), 1);
	assert_eq!(partial.count("sweeps_completed"), 0);
	let mut reference_work = work();
	let reference = derive(
		&[(&graph, &envelope)],
		p.checkpoint_json.as_bytes(),
		Action::Wait,
		&[1.],
		&mut reference_work,
	)
	.unwrap();
	let complete = sweep(&reference, &mut reference_work).unwrap();
	// Freeze a cap that fits the old answer without its completed ledger but not the real answer.
	let mut cap = serde_json::to_vec(&complete).unwrap().len();
	for _ in 0..4 {
		let mut expected = complete.clone();
		expected.work.caps.certificate_bytes = cap;
		let mut json = serde_json::to_value(&expected).unwrap();
		json["work"]["counts"]
			.as_object_mut()
			.unwrap()
			.remove("sweeps_completed");
		cap = serde_json::to_vec(&json).unwrap().len();
	}
	let mut final_answer = complete.clone();
	final_answer.work.caps.certificate_bytes = cap;
	assert!(serde_json::to_vec(&final_answer).unwrap().len() > cap);
	let mut old_answer = serde_json::to_value(&final_answer).unwrap();
	old_answer["work"]["counts"]
		.as_object_mut()
		.unwrap()
		.remove("sweeps_completed");
	assert_eq!(serde_json::to_vec(&old_answer).unwrap().len(), cap);
	let mut small = work();
	small
		.lower_caps(Caps {
			certificate_bytes: cap,
			..Caps::default()
		})
		.unwrap();
	let program = derive(
		&[(&graph, &envelope)],
		p.checkpoint_json.as_bytes(),
		Action::Wait,
		&[1.],
		&mut small,
	)
	.unwrap();
	assert!(sweep(&program, &mut small)
		.unwrap_err()
		.to_string()
		.contains("final certificate"));
	assert_eq!(small.count("sweeps_completed"), 0);
	let mut expired = Work::new(Instant::now());
	assert!(derive(
		&[(&graph, &envelope)],
		p.checkpoint_json.as_bytes(),
		Action::Wait,
		&[1.],
		&mut expired
	)
	.is_err());
	assert_eq!(expired.count("derive_completed"), 0);
	spent(
		"bounded_failures",
		&[&interrupted, &partial, &small, &expired, &reference_work],
	);
	println!(
		"NATIVE_BIAS_FAILURE_WORK {}",
		serde_json::to_string(&json!({
			"interrupted":interrupted,"partial":partial,"small_certificate":small,"expired":expired,
			"reference_complete":reference_work
		}))
		.unwrap()
	);
}
