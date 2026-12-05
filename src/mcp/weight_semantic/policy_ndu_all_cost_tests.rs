// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Independent synthetic path witnesses for the new all-cost proof domain.

use super::super::super::super::{initial, Band, Edge};
use super::*;
use std::time::Duration;

fn end() -> Instant {
	Instant::now() + Duration::from_secs(10)
}
fn point(value: f64) -> Interval {
	Interval::point(Exact::from_f64(value).unwrap())
}
fn node(tick: usize, old: usize, new: usize, p: f64) -> Node {
	let mut state = initial();
	state.tick = tick;
	Node {
		state,
		edges: std::array::from_fn(|_| Vec::new()),
		before_scores: [0.; 6],
		after_scores: [0.; 6],
		before_action: old,
		after_action: new,
		endpoint: p,
		endpoint_band: Band::point(p),
		positive_reward: Band::point(2. * p - 1.),
		audit: None,
		permutation: None,
		permutation_audit: None,
	}
}
fn edge(nodes: &mut [Node], from: usize, action: usize, next: usize, fee: f64, p: f64) {
	nodes[from].edges[action - 1].push(Edge {
		mass: Band::point(p),
		next,
		fee,
	});
}
fn reversal() -> Vec<Node> {
	// CALL has .5 at C0; observing the endpoint at fee .375 then choosing
	// its correct direction has .625. No edge introduces extra C=.75.
	let mut nodes = vec![node(0, 5, 1, 0.75), node(1, 5, 5, 1.), node(1, 4, 4, 0.)];
	edge(&mut nodes, 0, 1, 1, 0.375, 0.75);
	edge(&mut nodes, 0, 1, 2, 0.375, 0.25);
	nodes
}

#[test]
fn finite_cost_closure_can_pass_while_complete_all_cost_knots_refuse() {
	let nodes = reversal();
	let old = super::super::evaluate(&nodes, 100, end()).unwrap();
	assert!(old.accepted);
	assert_eq!(old.root, point(0.125));
	let all = evaluate(&nodes, 100, end()).unwrap();
	assert!(!all.accepted);
	assert_eq!(all.root, old.root);
	assert_eq!(all.report["zero_cost_states"]["all_nonnegative"], true);
	let witness = &all.report["first_counterexample_or_unresolved"];
	assert_eq!(witness["native_state_index"], 0);
	assert_eq!(witness["extra_cost_raw"], 13 * S / 8);
	assert_eq!(witness["joint_delta"], point(-0.28125).report(1));
	assert_eq!(witness["certified_negative"], true);
}

#[test]
fn suffixes_produce_exact_union_and_shifted_dependency_queries() {
	let nodes = reversal();
	let graph = convert(&nodes, end()).unwrap();
	let d = domain::construct(&nodes, &graph.edges, 100, end()).unwrap();
	assert_eq!(
		d.knots[0].iter().copied().collect::<Vec<_>>(),
		vec![0, 13 * S / 8, 2 * S]
	);
	assert_eq!(
		d.knots[1].iter().copied().collect::<Vec<_>>(),
		vec![0, 2 * S]
	);
	assert!(d.index.contains_key(&(1, 3 * S / 8)));
	assert!(d.index.contains_key(&(2, 3 * S / 8)));
	assert_eq!(d.terms, [3, 3]);
	assert_eq!(d.queries.len(), 9);
}

#[test]
fn stop_and_submission_have_different_hinge_thresholds() {
	let nodes = vec![node(0, 0, 5, 1.)];
	let graph = convert(&nodes, end()).unwrap();
	let d = domain::construct(&nodes, &graph.edges, 100, end()).unwrap();
	assert_eq!(
		d.knots[0].iter().copied().collect::<Vec<_>>(),
		vec![0, S, 2 * S]
	);
	let r = evaluate(&nodes, 100, end()).unwrap();
	assert!(r.accepted);
	assert_eq!(r.report["comparison_knots"], 3);
	assert_eq!(r.report["all_comparison_knots"]["strict_positive"], 2);
	assert_eq!(r.report["all_comparison_knots"]["exact_zero"], 1);
}

#[test]
fn identical_uncertain_policies_cancel_at_every_knot_and_dependency() {
	let mut nodes = reversal();
	for n in &mut nodes {
		n.before_action = n.after_action;
		n.endpoint_band = Band::checked(0.25, 0.75).unwrap();
	}
	nodes[0].edges[0][0].mass = Band::checked(0.25, 0.75).unwrap();
	nodes[0].edges[0][1].mass = Band::checked(0.25, 0.75).unwrap();
	let r = evaluate(&nodes, 100, end()).unwrap();
	assert!(r.accepted);
	assert_eq!(
		r.report["evaluation_query_diagnostics"]["exact_zero"],
		r.report["evaluation_queries"]
	);
	assert_eq!(
		r.report["all_comparison_knots"]["exact_zero"],
		r.report["comparison_knots"]
	);
}

#[test]
fn nested_suffix_fees_and_absorption_do_not_require_illegal_costs() {
	let mut nodes = vec![node(0, 1, 1, 0.5), node(1, 1, 1, 0.5), node(2, 5, 5, 1.)];
	edge(&mut nodes, 0, 1, 1, 1., 1.);
	edge(&mut nodes, 1, 1, 2, 0.5, 1.);
	let graph = convert(&nodes, end()).unwrap();
	let d = domain::construct(&nodes, &graph.edges, 100, end()).unwrap();
	assert_eq!(
		d.knots[0].iter().copied().collect::<Vec<_>>(),
		vec![0, S / 2, 2 * S]
	);
	assert_eq!(
		d.knots[1].iter().copied().collect::<Vec<_>>(),
		vec![0, 3 * S / 2, 2 * S]
	);
	assert!(d.queries.iter().all(|(_, c)| *c <= 2 * S));
	let r = evaluate(&nodes, 100, end()).unwrap();
	assert!(r.accepted);
	assert_eq!(r.report["cost_at_or_above_2S_merged"], true);
}

#[test]
fn every_native_state_is_covered_even_when_root_never_reaches_it() {
	let nodes = vec![node(0, 0, 0, 0.5), node(1, 5, 4, 0.75)];
	let r = evaluate(&nodes, 100, end()).unwrap();
	assert!(!r.accepted);
	assert_eq!(r.root, Interval::zero());
	assert_eq!(
		r.report["first_counterexample_or_unresolved"]["native_state_index"],
		1
	);
}

#[test]
fn complete_suffixes_are_checked_at_all_adjacent_interval_endpoints() {
	let nodes = reversal();
	let graph = convert(&nodes, end()).unwrap();
	let d = domain::construct(&nodes, &graph.edges, 100, end()).unwrap();
	// Independently evaluate its finite path distribution. The positive-part
	// expressions are affine on each constructed interval, including its midpoint.
	let exact_value = |c: u64| -> Exact {
		let old = terminal_value(&point(0.75), 5, c).unwrap().lo;
		let new = Exact::q32((S as i64 - c as i64 - 3 * S as i64 / 8).max(-(S as i64))).unwrap();
		new.sub(&old).unwrap()
	};
	let knots: Vec<_> = d.knots[0].iter().copied().collect();
	for pair in knots.windows(2) {
		let mid = (pair[0] + pair[1]) / 2;
		assert_eq!(
			exact_value(mid).mul(&Exact::integer(2)).unwrap(),
			exact_value(pair[0]).add(&exact_value(pair[1])).unwrap()
		);
	}
}

#[test]
fn deadline_and_budget_fail_before_partial_coverage_is_returned() {
	let nodes = reversal();
	assert!(evaluate(&nodes, 5, end()).is_err());
	assert!(evaluate(&nodes, 8, end()).is_err());
	assert!(evaluate(&nodes, 100, Instant::now() - Duration::from_secs(1)).is_err());
	let graph = convert(&nodes, end()).unwrap();
	let mut terms = std::collections::BTreeSet::new();
	let mut count = domain::MAX_TERMS;
	// Exercise the hard suffix gate without allocating a large adversarial graph.
	assert!(domain::construct(&nodes, &graph.edges, 6, end()).is_err());
	assert!(domain::term_insert(&mut terms, (S, 0), &mut count, end()).is_err());
}

#[test]
fn malformed_fee_probability_dag_and_missing_selected_branch_refuse() {
	let mut nodes = reversal();
	nodes[0].edges[0][0].fee = -0.1;
	assert!(evaluate(&nodes, 100, end()).is_err());
	let mut nodes = reversal();
	nodes[0].edges[0][0].next = 0;
	assert!(evaluate(&nodes, 100, end()).is_err());
	let mut nodes = reversal();
	nodes[0].edges[0].clear();
	assert!(evaluate(&nodes, 100, end()).is_err());
	let mut nodes = reversal();
	nodes[0].edges[0][0].mass = Band::point(0.9);
	assert!(evaluate(&nodes, 100, end()).is_err());
	let mut nodes = reversal();
	nodes[0].before_action = 6;
	assert!(evaluate(&nodes, 100, end()).is_err());
	let mut nodes = reversal();
	nodes[0].before_scores[0] = f64::NAN;
	assert!(evaluate(&nodes, 100, end()).is_err());
}
