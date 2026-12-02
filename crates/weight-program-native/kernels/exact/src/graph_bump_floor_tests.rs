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

//! Manufactured algebra, bit boundary and insufficient-family controls.
use super::*;
use crate::graph::{Edge, Node};
use std::cmp::Ordering;

fn terminal(tick: u8, put: f64, call: f64) -> Node {
	Node {
		tick,
		mask: 0x31,
		terminal_words: [0, 0, 0, 0, put.to_bits(), call.to_bits()],
		edges: std::array::from_fn(|_| Vec::new()),
	}
}
fn edge(p: f64, after: usize, fee: f64) -> Edge {
	Edge {
		probability_word: p.to_bits(),
		after,
		fee_word: fee.to_bits(),
	}
}
fn split_graph() -> Graph {
	let mut root = terminal(0, -0.125, 0.125);
	root.mask |= 6;
	root.edges[0] = vec![edge(1., 1, 0.)];
	root.edges[1] = vec![edge(1., 2, 0.)];
	Graph::new(
		vec![root, terminal(1, -0.5, 0.5), terminal(1, -0.75, 0.75)],
		vec![0, 1, 2],
		0,
	)
	.unwrap()
}

#[test]
fn positive_bump_recomputes_all_q_and_margins_with_one_baseline_dp() {
	let graph = split_graph();
	let result = graph
		.compile_bump_floor(&[1, 5, 5], &[0.125f64.to_bits(), 0, 0])
		.unwrap();
	assert_eq!(
		result.floor_values[0].canonical_parts().unwrap(),
		("5".into(), -3)
	);
	assert_eq!(result.safe_masks, vec![4, 32, 32]);
	assert_eq!(
		result.action_margins[0][2]
			.as_ref()
			.unwrap()
			.canonical_parts()
			.unwrap(),
		("1".into(), -3)
	);
	assert!(result.action_values[0][3].is_none());
	assert!(result.action_margins[1][1].is_none());
	assert_eq!(
		result.work,
		BumpFloorWork {
			policy_evaluations: 1,
			policy_selected_action_rows: 3,
			policy_selected_edge_terms: 1,
			exact_bump_additions: 3,
			safe_action_rows: 11,
			safe_edge_terms: 2
		}
	);
	let witness = graph.evaluate(&[2, 5, 5]).unwrap();
	for (actual, floor) in witness.iter().zip(&result.floor_values) {
		assert_ne!(actual.compare_gain(floor, 0).unwrap(), Ordering::Less);
	}
}

#[test]
fn signed_zero_bumps_share_exact_values_and_complete_tie_masks() {
	let graph = Graph::new(vec![terminal(0, -0., 0.)], vec![0], 0).unwrap();
	let positive = graph.compile_bump_floor(&[4], &[0]).unwrap();
	let negative = graph.compile_bump_floor(&[4], &[1u64 << 63]).unwrap();
	assert_eq!(positive.safe_masks, vec![0x31]);
	assert_eq!(positive.safe_masks, negative.safe_masks);
	assert_eq!(
		positive.floor_values[0].canonical_parts().unwrap(),
		("0".into(), 0)
	);
	assert_eq!(
		negative.floor_values[0].canonical_parts().unwrap(),
		("0".into(), 0)
	);
}

#[test]
fn minimum_subnormal_bump_and_edge_product_keep_original_exact_scale() {
	let mut root = terminal(0, 0., 0.);
	root.mask |= 2;
	root.edges[0] = vec![edge(f64::from_bits(1), 1, 0.), edge(1., 2, 0.)];
	let graph = Graph::new(
		vec![root, terminal(1, 0., 0.), terminal(1, 0., 0.)],
		vec![0, 1, 2],
		0,
	)
	.unwrap();
	let result = graph.compile_bump_floor(&[0, 0, 0], &[0, 1, 0]).unwrap();
	assert_eq!(
		result.floor_values[1].canonical_parts().unwrap(),
		("1".into(), -1074)
	);
	assert_eq!(
		result.action_values[0][1]
			.as_ref()
			.unwrap()
			.canonical_parts()
			.unwrap(),
		("1".into(), -2148)
	);
	assert_eq!(result.safe_masks[1], 0);
	let graph = Graph::new(
		vec![terminal(0, 0., 0.), terminal(6, 0., 0.)],
		vec![0, 1],
		0,
	)
	.unwrap();
	let result = graph.compile_bump_floor(&[0, 0], &[0, 1]).unwrap();
	assert_eq!(
		result.floor_values[1].canonical_parts().unwrap(),
		("1".into(), -1074)
	);
}

#[test]
fn incomplete_nonfinite_negative_and_over_bound_words_reject() {
	let graph = split_graph();
	for bad in [vec![], vec![0, 0], vec![0, 0, 0, 0]] {
		assert!(graph.compile_bump_floor(&[1, 5, 5], &bad).is_err());
	}
	for word in [
		f64::NAN.to_bits(),
		f64::INFINITY.to_bits(),
		f64::NEG_INFINITY.to_bits(),
		(-f64::from_bits(1)).to_bits(),
		4f64.to_bits() + 1,
	] {
		assert!(graph.compile_bump_floor(&[1, 5, 5], &[word, 0, 0]).is_err());
	}
	let maximum = graph
		.compile_bump_floor(&[1, 5, 5], &[4f64.to_bits(), 0, 0])
		.unwrap();
	assert_eq!(maximum.safe_masks[0], 0);
}

#[test]
fn empty_local_safe_mask_is_not_a_no_go_for_the_complete_value_floor() {
	let mut root = terminal(0, 0., 0.25);
	root.mask |= 2;
	root.edges[0] = vec![edge(1., 1, 0.125)];
	let graph = Graph::new(vec![root, terminal(1, 0., 1.)], vec![0, 1], 0).unwrap();
	let result = graph
		.compile_bump_floor(&[5, 0], &[0.125f64.to_bits(), 0])
		.unwrap();
	assert_eq!(result.safe_masks[0], 0);
	let outside_sufficient_family = graph.evaluate(&[1, 5]).unwrap();
	for (actual, floor) in outside_sufficient_family.iter().zip(&result.floor_values) {
		assert_eq!(actual.compare_gain(floor, 0).unwrap(), Ordering::Greater);
	}
}

#[test]
fn stored_probability_mass_is_not_renormalized_when_propagating_bumps() {
	let p = 1. + f64::from_bits((1023u64 - 40) << 52);
	let mut root = terminal(0, 0., 0.);
	root.mask |= 2;
	root.edges[0] = vec![edge(p, 1, 0.)];
	let graph = Graph::new(vec![root, terminal(1, 0., 1.)], vec![0, 1], 0).unwrap();
	let result = graph
		.compile_bump_floor(&[1, 5], &[0, 0.5f64.to_bits()])
		.unwrap();
	assert_eq!(
		result.baseline_values[0].canonical_parts().unwrap(),
		("10000000001".into(), -40)
	);
	assert_eq!(
		result.action_values[0][1]
			.as_ref()
			.unwrap()
			.canonical_parts()
			.unwrap(),
		("30000000003".into(), -41)
	);
	assert_eq!(
		result.action_margins[0][1]
			.as_ref()
			.unwrap()
			.canonical_parts()
			.unwrap(),
		("10000000001".into(), -41)
	);
}

#[test]
fn noncanonical_order_and_disconnected_states_are_not_removed() {
	let mut root = terminal(0, 0., 0.);
	root.mask |= 2;
	root.edges[0] = vec![edge(1., 2, 0.)];
	let graph = Graph::new(
		vec![root, terminal(6, 0.75, -0.75), terminal(1, -0.5, 0.5)],
		vec![0, 2, 1],
		0,
	)
	.unwrap();
	let result = graph
		.compile_bump_floor(&[1, 0, 5], &[0, 0.125f64.to_bits(), 0])
		.unwrap();
	assert_eq!(result.floor_values.len(), 3);
	assert_eq!(result.safe_masks[1], 16);
	assert_eq!(result.work.policy_selected_action_rows, 3);
}

#[test]
fn illegal_baseline_and_nonmonotone_graphs_are_not_admitted() {
	let graph = split_graph();
	for bad in [
		vec![0, 0],
		vec![0, 0, 0, 0],
		vec![3, 0, 0],
		vec![0, 1, 0],
		vec![255, 0, 0],
	] {
		assert!(graph.compile_bump_floor(&bad, &[0, 0, 0]).is_err());
	}
	let mut root = terminal(0, 0., 0.);
	root.mask |= 2;
	root.edges[0] = vec![edge(-1., 1, 0.)];
	assert!(Graph::new(vec![root, terminal(1, 0., 1.)], vec![0, 1], 0).is_err());
}
