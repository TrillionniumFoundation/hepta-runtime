// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Exact arithmetic and causal-cost counterexamples, independent of model quality.

use super::graph::{evaluate, fee_q32, terminal_value, S};
use super::*;
use std::time::Duration;

fn point(value: f64) -> Interval {
	Interval::point(Exact::from_f64(value).unwrap())
}
fn p(lo: f64, hi: f64) -> Interval {
	Interval::probability(lo, hi).unwrap()
}
fn end() -> Instant {
	Instant::now() + Duration::from_secs(10)
}

// Test-owned graphs exercise the mathematical primitive. The public production
// entry accepts checkpoints and schedules only and reconstructs its own graph.
fn node(tick: usize, old: usize, new: usize, endpoint: f64) -> Node {
	let mut state = initial();
	state.tick = tick;
	Node {
		state,
		edges: std::array::from_fn(|_| Vec::new()),
		before_scores: [0.; 6],
		after_scores: [0.; 6],
		before_action: old,
		after_action: new,
		endpoint,
		endpoint_band: Band::point(endpoint),
		positive_reward: Band::point(2. * endpoint - 1.),
		audit: None,
		permutation: None,
		permutation_audit: None,
	}
}
fn edge(from: &mut Node, action: usize, next: usize, fee: f64, mass: f64) {
	from.edges[action - 1].push(Edge {
		mass: Band::point(mass),
		next,
		fee,
	});
}

#[test]
fn individual_fee_rounding_is_ties_even_not_rounding_accumulated_charges() {
	let half = 2_f64.powi(-33);
	assert_eq!(fee_q32(half).unwrap(), 0);
	assert_eq!(fee_q32(3. * half).unwrap(), 2);
	assert_eq!(fee_q32(5. * half).unwrap(), 2);
	assert_eq!(fee_q32(half).unwrap() * 3, 0);
	assert_ne!(fee_q32(half).unwrap() * 3, fee_q32(3. * half).unwrap());
	assert_eq!(fee_q32(1.).unwrap(), S);
	assert_eq!(fee_q32(f64::from_bits(1)).unwrap(), 0);
	assert_eq!(fee_q32(-0.).unwrap(), 0);
	for fee in [-1., f64::INFINITY, f64::NAN, 1_f64.next_up()] {
		assert!(fee_q32(fee).is_err());
	}
}

#[test]
fn exact_binary64_canonical_arithmetic_retains_subnormal_and_sign() {
	let tiny = Exact::from_f64(f64::from_bits(1)).unwrap();
	assert_eq!(
		tiny.report(1),
		json!({"numerator_hex":"1","binary_exponent":-1074,"denominator_u64":1})
	);
	let a = Exact::from_f64(-0.375).unwrap();
	assert_eq!(
		a.report(1),
		json!({"numerator_hex":"-3","binary_exponent":-3,"denominator_u64":1})
	);
	assert!(a.add(&a.neg()).unwrap().is_zero());
	assert_eq!(
		tiny.mul(&Exact::integer(2)).unwrap(),
		tiny.add(&tiny).unwrap()
	);
	assert!(Exact::from_f64(f64::NAN).is_err());
	assert!(Exact::integer(-1) < Exact::integer(0));
	assert!(tiny > Exact::integer(0));
}

#[test]
fn simplex_extrema_are_exact_and_infeasible_probability_rows_refuse() {
	let row = vec![p(0.25, 0.75), p(0.25, 0.75)];
	let value = exact::expectation(&row, &[point(0.), point(1.)]).unwrap();
	assert_eq!(value, p(0.25, 0.75));
	let negative = exact::expectation(&row, &[point(-1.), point(1.)]).unwrap();
	assert_eq!(
		negative,
		Interval::checked(
			Exact::from_f64(-0.5).unwrap(),
			Exact::from_f64(0.5).unwrap()
		)
		.unwrap()
	);
	assert!(exact::expectation(&[point(0.25), point(0.25)], &[point(0.), point(1.)]).is_err());
	assert!(exact::expectation(&[point(0.75), point(0.75)], &[point(0.), point(1.)]).is_err());
}

#[test]
fn terminal_atoms_are_clipped_before_expectation() {
	let value = terminal_value(&point(0.5), 5, S / 2).unwrap();
	assert_eq!(value, point(-0.25));
	// clip(E[terminal]-.5) is -.5 and is provably a different objective.
	assert_ne!(value, point(-0.5));
	for action in [0, 4, 5] {
		assert_eq!(
			terminal_value(&p(0.125, 0.875), action, 2 * S).unwrap(),
			point(-1.)
		);
	}
	assert!(terminal_value(&point(0.5), 1, 0).is_err());
}

fn cost_only_counterexample() -> Vec<Node> {
	// At state1/C0 baseline CALL has value .5; candidate obtains perfect
	// information at cost .375 and has value .625. At state1/C.75 the
	// respective clipped values are -.0625 and -.125: the ordering reverses.
	// The root chooses STOP, so a root-policy-only traversal misses this case.
	let mut n = vec![
		node(0, 0, 0, 0.75),
		node(1, 5, 1, 0.75),
		node(2, 5, 5, 1.),
		node(2, 4, 4, 0.),
	];
	edge(&mut n[0], 1, 1, 0.75, 1.);
	edge(&mut n[1], 1, 2, 0.375, 0.75);
	edge(&mut n[1], 1, 3, 0.375, 0.25);
	n
}

#[test]
fn complete_cost_closure_refuses_when_all_zero_cost_states_are_nonnegative() {
	let r = evaluate(&cost_only_counterexample(), 100, end()).unwrap();
	assert!(!r.accepted);
	assert_eq!(r.report["zero_cost_states"]["all_nonnegative"], true);
	assert_eq!(r.report["all_augmented_states"]["strict_negative"], 1);
	assert_eq!(r.report["native_states"], 4);
	assert_eq!(r.report["augmented_states"], 9);
	assert_eq!(r.root, Interval::zero());
	let w = &r.report["first_counterexample_or_unresolved"];
	assert_eq!(w["native_state_index"], 1);
	assert_eq!(w["cumulative_cost_raw"], 3 * S / 4);
	assert_eq!(w["joint_delta"], point(-0.0625).report(1));
}

#[test]
fn positive_root_does_not_override_negative_causal_states() {
	let mut n = vec![node(0, 0, 5, 0.75), node(1, 4, 5, 0.25)];
	edge(&mut n[0], 1, 1, 0.25, 1.);
	let r = evaluate(&n, 100, end()).unwrap();
	assert_eq!(r.root, point(0.5));
	assert!(!r.accepted);
	assert!(
		r.report["all_augmented_states"]["strict_negative"]
			.as_u64()
			.unwrap() > 0
	);
}

#[test]
fn identical_policy_cancels_exactly_including_uncertain_probability_rows() {
	let mut n = cost_only_counterexample();
	for node in &mut n {
		node.after_action = node.before_action;
		node.endpoint_band = Band::checked(0.25, 0.75).unwrap();
	}
	n[1].edges[0][0].mass = Band::checked(0.25, 0.75).unwrap();
	n[1].edges[0][1].mass = Band::checked(0.25, 0.75).unwrap();
	let r = evaluate(&n, 100, end()).unwrap();
	assert!(r.accepted);
	assert_eq!(r.report["all_augmented_states"]["exact_zero"], 9);
}

#[test]
fn resource_deadline_and_out_of_domain_edge_refuse_without_partial_coverage() {
	let mut n = cost_only_counterexample();
	assert!(evaluate(&n, 4, end())
		.unwrap_err()
		.to_string()
		.contains("coverage"));
	assert!(evaluate(&n, 100, Instant::now() - Duration::from_secs(1)).is_err());
	n[0].edges[0][0].fee = 1_f64.next_up();
	assert!(evaluate(&n, 100, end()).is_err());
	n[0].edges[0][0].fee = 0.;
	n[0].edges[0][0].next = 0;
	assert!(evaluate(&n, 100, end()).is_err());
}
