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
//! Public source graphs and independent arithmetic boundary controls.
use super::*;
use envelope::{
	complete_graph::{generate_until, GraphParams, GRAPH_PROFILE},
	exact_envelope::evaluate_until,
};
use num_bigint::BigInt;
use serde_json::{json, Value};
use std::cmp::Ordering;
use std::fs::OpenOptions;
use std::io::Write;

fn work() -> Work {
	Work::new(Instant::now() + Duration::from_secs(60))
}
fn bound(coefficient: i64, exponent: i32, work: &mut Work) -> RationalBound {
	RationalBound {
		numerator: Dyadic::normalized(BigInt::from(coefficient), exponent, work).unwrap(),
		denominator: DENOMINATOR,
	}
}

#[test]
fn non_dyadic_denominator_and_directed_neighbor_bracket() {
	let mut work = work();
	let value = bound(1, 0, &mut work);
	let lower = bounds::directed(&value, false, &mut work).unwrap();
	let upper = bounds::directed(&value, true, &mut work).unwrap();
	assert_eq!(upper.to_bits(), lower.to_bits() + 1);
	let d = Dyadic::from_f64(DENOMINATOR as f64, &mut work).unwrap();
	assert_eq!(
		Dyadic::from_f64(lower, &mut work)
			.unwrap()
			.mul(&d, &mut work)
			.unwrap()
			.cmp(value.numerator(), &mut work)
			.unwrap(),
		Ordering::Less
	);
	assert_eq!(
		Dyadic::from_f64(upper, &mut work)
			.unwrap()
			.mul(&d, &mut work)
			.unwrap()
			.cmp(value.numerator(), &mut work)
			.unwrap(),
		Ordering::Greater
	);
	assert_eq!(value.denominator(), 9_007_199_254_740_894);
	assert_eq!(value.numerator().coefficient_hex(), "1");
}

#[test]
fn directed_subnormal_zero_sign_and_exact_zero_match_fraction_contract() {
	let mut work = work();
	for sign in [-1, 1] {
		let value = bound(sign, -1074, &mut work);
		let lower = bounds::directed(&value, false, &mut work).unwrap();
		let upper = bounds::directed(&value, true, &mut work).unwrap();
		if sign < 0 {
			assert_eq!(lower.to_bits(), (-f64::from_bits(1)).to_bits());
			assert_eq!(upper.to_bits(), (-0_f64).to_bits());
		} else {
			assert_eq!(lower.to_bits(), 0);
			assert_eq!(upper.to_bits(), 1);
		}
	}
	for upper in [false, true] {
		assert_eq!(
			bounds::directed(&bound(0, 0, &mut work), upper, &mut work)
				.unwrap()
				.to_bits(),
			0
		);
	}
}

#[test]
fn nearest_conversion_overflow_and_one_sided_finite_extreme() {
	let mut work = work();
	let maximum = Dyadic::from_f64(f64::MAX, &mut work).unwrap();
	let d = Dyadic::from_f64(DENOMINATOR as f64, &mut work).unwrap();
	let quarter_ulp = Dyadic::normalized(BigInt::from(1), 969, &mut work).unwrap();
	let numerator = maximum
		.add(&quarter_ulp, &mut work)
		.unwrap()
		.mul(&d, &mut work)
		.unwrap();
	let positive = RationalBound {
		numerator,
		denominator: DENOMINATOR,
	};
	assert_eq!(
		bounds::directed(&positive, false, &mut work).unwrap(),
		f64::MAX
	);
	assert!(bounds::directed(&positive, true, &mut work).is_err());
	let negative = RationalBound {
		numerator: Dyadic::zero().sub(positive.numerator(), &mut work).unwrap(),
		denominator: DENOMINATOR,
	};
	assert_eq!(
		bounds::directed(&negative, true, &mut work).unwrap(),
		-f64::MAX
	);
	assert!(bounds::directed(&negative, false, &mut work).is_err());
	let half_ulp = Dyadic::normalized(BigInt::from(1), 970, &mut work).unwrap();
	let threshold = RationalBound {
		numerator: maximum
			.add(&half_ulp, &mut work)
			.unwrap()
			.mul(&d, &mut work)
			.unwrap(),
		denominator: DENOMINATOR,
	};
	assert!(bounds::directed(&threshold, false, &mut work).is_err());
}

#[test]
fn original_radius_is_exact_and_belief_words_are_excluded() {
	let mut work = work();
	let mut q = [0.; 147];
	q[0] = 3.;
	q[146] = -4.;
	let (squared, l1) = bounds::radii(&q, &mut work).unwrap();
	assert_eq!(squared.coefficient_hex(), "19");
	assert_eq!(squared.exponent2(), -2);
	assert_eq!(l1.coefficient_hex(), "7");
	assert_eq!(l1.exponent2(), -1);
	assert!(bounds::radii(&[0.; 196], &mut work).is_err());
}

#[test]
fn two_mutable_rows_and_higher_index_tie_margin_are_separate() {
	let mut work = work();
	let mut h = vec![0.; 49];
	h[0] = -0.5;
	h[48] = 1.;
	let row = bounds::coefficients(&h, 3, 2);
	assert_eq!(&row[98..147], h.as_slice());
	assert_eq!(row[49], 0.5);
	assert_eq!(row[97], -1.);
	assert!(row[..49].iter().all(|x| *x == 0.));
	let enclosure = bounds::enclosures(
		&[0.; 147],
		&h,
		[0., -0.25, 0.25],
		&Dyadic::zero(),
		&mut work,
	)
	.unwrap();
	let (strict, outer) = bounds::row_bounds(&enclosure, 3, 2, &mut work).unwrap();
	let (weak, _) = bounds::row_bounds(&enclosure, 2, 3, &mut work).unwrap();
	let expected = Dyadic::from_f64(1e-8, &mut work)
		.unwrap()
		.mul(
			&Dyadic::from_f64(DENOMINATOR as f64, &mut work).unwrap(),
			&mut work,
		)
		.unwrap();
	assert_eq!(
		strict.numerator().sub(weak.numerator(), &mut work).unwrap(),
		expected
	);
	assert_eq!(
		outer.numerator().cmp(&Dyadic::zero(), &mut work).unwrap(),
		Ordering::Less
	);
}

#[test]
fn uniform_error_denominator_and_finite_range_are_not_float_approximations() {
	let mut work = work();
	let mut h = vec![0.; 49];
	h[48] = 1.;
	let enclosure =
		bounds::enclosures(&[0.; 147], &h, [0., 0., 0.], &Dyadic::zero(), &mut work).unwrap();
	let (inner, outer) = bounds::row_bounds(&enclosure, 1, 5, &mut work).unwrap();
	assert_eq!(inner.numerator().coefficient_hex(), "31");
	assert_eq!(inner.numerator().exponent2(), -1020);
	assert_eq!(outer.numerator().coefficient_hex(), "-31");
	let mut huge = [0.; 147];
	huge[48] = f64::MAX;
	assert!(bounds::enclosures(&huge, &h, [0., 0., 0.], &Dyadic::zero(), &mut work).is_err());
	h[0] = f64::NAN;
	assert!(bounds::enclosures(&[0.; 147], &h, [0., 0., 0.], &Dyadic::zero(), &mut work).is_err());
}

#[test]
fn arithmetic_and_work_cap_refusals_retain_attempt_without_a_certificate() {
	let mut tiny = work();
	tiny.lower_caps(Caps {
		exact_operations: 0,
		..Caps::default()
	})
	.unwrap();
	assert!(Dyadic::from_f64(1., &mut tiny).is_err());
	assert_eq!(tiny.count("exact_operations_attempted"), 1);
	assert_eq!(tiny.count("derive_completed"), 0);
	let mut expired = Work::new(Instant::now());
	assert!(Dyadic::from_f64(1., &mut expired).is_err());
	assert_eq!(expired.count("exact_operations_attempted"), 1);
	let mut normal = work();
	assert!(Dyadic::normalized(BigInt::from(1) << 8192_usize, 0, &mut normal).is_err());
}

pub(super) fn fixture(latency: f64) -> GraphParams {
	let coordinates: Vec<f64> = (1..32)
		.map(|i| -1. + i as f64 / 16.)
		.chain([-1., 1.])
		.collect();
	let matrix: Vec<Vec<f64>> = (0..33)
		.map(|i| (0..33).map(|j| if i == j { 1. } else { 0. }).collect())
		.collect();
	let mut hidden_bias = vec![0.; 48];
	hidden_bias[0] = 0.5;
	let weights: Vec<Vec<f64>> = [0.02, 0.03, 0.04, 0.01]
		.into_iter()
		.map(|x| {
			let mut row = vec![0.; 48];
			row[0] = x;
			row
		})
		.collect();
	let model = json!({
		"schema":"joint-policy-v1", "family":"renewal", "fit":11,
		"public_dimensions":43, "head_dimensions":[85,48,4], "n_grid":31,
		"coordinates":coordinates, "confusion":[[0.75,0.25],[0.25,0.75]],
		"network":{"w1":vec![vec![0.;85];48],"b1":hidden_bias,"w2":weights,"b2":[0.25,-0.1,0.05,0.4]},
		"core":{"kind":"full_distribution_ctmc","tables":[{"dt":1.,"drive":0,"matrix":matrix}],
			"generators":null,"raw":null,"physical":null,"optimizer_constraint":null},
		"nominal_raw":null,"parameter_count":0,
		"target":"sign(X_deadline6)>0, including early submit; learned belief is not privileged posterior",
		"bank_semantics":"no-new-observation predictive state probability at next boundary, two boundaries and deadline6; thresholds normalized(-.5,0,.5), strict>; actual scheduled future drives and durations"
	});
	let public = json!({
		"schema":"joint-current-at-due-fixed-deadline-v1","id":format!("public-cell-{latency}"),
		"deadline":6,"target_tick":6,"initial_budget":3,
		"duration":vec![1.;6],"drive":vec![0;6],"reliability":vec![0.5;6],
		"read_price":vec![0.;6],"read_delay":vec![2;6],"latency_price":latency,
		"repair_price":0.,"failure_probability":1.,"prior_distance":0.375,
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

fn reference_case(graph: &CompleteGraph, exact: &ExactEnvelope) -> Value {
	let nodes = graph.nodes();
	let edges: Vec<_> = nodes
		.iter()
		.map(|node| {
			let mut row = vec![Vec::<Value>::new(); 3];
			for action in &node.continuations {
				row[action.action as usize - 1] = action
					.outcomes
					.iter()
					.map(|e| json!([e.probability, e.target, e.fee]))
					.collect();
			}
			row
		})
		.collect();
	json!({
		"graph":{"schema":"hepta-own-law-full-task-v1","public":{"deadline":6},
			"states":nodes.iter().map(|n| json!({"tick":n.state.tick})).collect::<Vec<_>>(),
			"order":(0..nodes.len()).collect::<Vec<_>>(),"initial":0,
			"masks":nodes.iter().map(|n| n.legal).collect::<Vec<_>>(),
			"terminal":nodes.iter().map(|n| [n.terminal_payoffs[0],0.,0.,0.,n.terminal_payoffs[1],n.terminal_payoffs[2]]).collect::<Vec<_>>(),
			"edges":edges},
		"hidden":nodes.iter().map(|n| &n.hidden).collect::<Vec<_>>(),
		"terminal_scores":nodes.iter().map(|n| [n.network_scores[0],n.network_scores[4],n.network_scores[5]]).collect::<Vec<_>>(),
		"desired":exact.nodes().iter().map(|n| n.canonical_optimal_action).collect::<Vec<_>>(),
		"graph_identity":graph.identity(),"envelope_identity":exact.identity(),
		"graph_work":graph.work(),"envelope_work":exact.work(),
	})
}

#[test]
fn opaque_two_world_source_to_cell_and_original_python_reference_fixture() {
	let started = Instant::now();
	let deadline = started + Duration::from_secs(60);
	let params = [fixture(0.125), fixture(0.)];
	let graphs: Vec<_> = params
		.iter()
		.map(|p| generate_until(p, deadline).unwrap())
		.collect();
	let exact: Vec<_> = graphs
		.iter()
		.map(|g| evaluate_until(g, deadline).unwrap())
		.collect();
	let pairs: Vec<_> = graphs.iter().zip(&exact).collect();
	let mut work = Work::new(deadline);
	let cell = derive(&pairs, params[0].checkpoint_json.as_bytes(), &mut work).unwrap();
	assert!(!cell.rows().is_empty());
	assert!(cell
		.rows()
		.iter()
		.any(|r| r.winner == 5 && r.strict_tie_margin_required));
	assert!(cell.rows().iter().any(|r| r.winner == 1));
	assert!(cell.supports()[0].len() < cell.supports()[1].len());
	assert_eq!(cell.parent_head_words_le().len(), 196);
	assert!(
		!cell.identity().solver_executed && !cell.identity().external_source_owner_authenticated
	);
	assert!(
		!cell.identity().production_adoption_eligible
			&& !cell.identity().final_stored_candidate_or_argmax_checked
	);
	let mut failure_work = Vec::new();
	for (name, bad_pairs, raw, caps) in [
		(
			"wrong-parent",
			pairs.clone(),
			b"{}".as_slice(),
			Caps::default(),
		),
		(
			"mismatched-envelope",
			vec![(&graphs[0], &exact[1])],
			params[0].checkpoint_json.as_bytes(),
			Caps::default(),
		),
		(
			"duplicate-world",
			vec![pairs[0], pairs[0]],
			params[0].checkpoint_json.as_bytes(),
			Caps::default(),
		),
		(
			"row-cap",
			pairs.clone(),
			params[0].checkpoint_json.as_bytes(),
			Caps {
				rows: 0,
				..Caps::default()
			},
		),
		(
			"stream-cap",
			pairs.clone(),
			params[0].checkpoint_json.as_bytes(),
			Caps {
				canonical_stream_bytes: 1,
				..Caps::default()
			},
		),
	] {
		let mut failed = Work::new(deadline);
		failed.lower_caps(caps).unwrap();
		assert!(derive(&bad_pairs, raw, &mut failed).is_err(), "{name}");
		assert_eq!(failed.count("derive_completed"), 0);
		failure_work.push(json!({"case":name,"work":failed}));
	}
	let reference = json!({
		"schema":"hepta-public-source-fixed-b-cell-reference-v1", "original_checkpoints":0,
		"model":serde_json::from_str::<Value>(&params[0].checkpoint_json).unwrap(),
		"worlds":graphs.iter().zip(&exact).map(|(g,e)| reference_case(g,e)).collect::<Vec<_>>(),
		"rows":cell.rows(),"matrix":(0..cell.rows().len()).map(|i| cell.dense_row(i).unwrap().to_vec()).collect::<Vec<_>>(),
		"supports":cell.supports(),"radius_squared":cell.radius_squared(),"radius_l1_upper":cell.radius_l1_upper(),
		"identity":cell.identity(),"work":work,"refusal_work":failure_work,
		"hidden_forwards":graphs.iter().map(|g| g.work().hidden_forwards).sum::<usize>(),
		"head_forwards":graphs.iter().map(|g| g.work().head_forwards).sum::<usize>(),
		"graph_contexts":graphs.len(),"exact_envelope_contexts":exact.len(),
		"cell_constructor_hidden_or_head_forwards":0,"neural_derivatives":0,"optimizer_calls":0,
		"wall_seconds_before_fixture_encoding":started.elapsed().as_secs_f64(),
	});
	let encoded = serde_json::to_vec_pretty(&reference).unwrap();
	assert!(encoded.len() <= 4 * 1024 * 1024);
	if let Ok(path) = std::env::var("CELL_REFERENCE_OUT") {
		let mut file = OpenOptions::new()
			.write(true)
			.create_new(true)
			.open(path)
			.unwrap();
		file.write_all(&encoded).unwrap();
		file.sync_all().unwrap();
	}
	println!("CELL_PUBLIC_WORK {}", serde_json::to_string(&json!({
		"fixture_bytes":encoded.len(),"fixture_sha256":sha(&encoded),
		"nodes":graphs.iter().map(|g| g.nodes().len()).collect::<Vec<_>>(),
		"rows":cell.rows().len(),"support_counts":cell.supports().iter().map(Vec::len).collect::<Vec<_>>(),
		"work":work,"hidden_forwards":reference["hidden_forwards"],"head_forwards":reference["head_forwards"],
		"original_checkpoints":0,"neural_derivatives":0,"optimizer_calls":0
	})).unwrap());
}
