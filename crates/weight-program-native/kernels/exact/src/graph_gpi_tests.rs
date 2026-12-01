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

//! Manufactured exact-policy, safe-union and scope controls.
use super::*;
use crate::graph::{Edge, Node};

fn terminal(tick: u8, put: f64, call: f64) -> Node {
	Node {
		tick,
		mask: 0x31,
		terminal_words: [0, 0, 0, 0, put.to_bits(), call.to_bits()],
		edges: std::array::from_fn(|_| Vec::new()),
	}
}
fn edge(probability: f64, after: usize, fee: f64) -> Edge {
	Edge {
		probability_word: probability.to_bits(),
		after,
		fee_word: fee.to_bits(),
	}
}
fn split_graph() -> Graph {
	let mut root = terminal(0, -0.125, 0.125);
	root.mask |= 0x06;
	root.edges[0] = vec![edge(1., 1, 0.)];
	root.edges[1] = vec![edge(1., 2, 0.)];
	Graph::new(
		vec![root, terminal(1, -0.5, 0.5), terminal(1, 0.75, -0.75)],
		vec![0, 1, 2],
		0,
	)
	.unwrap()
}
fn same_value(left: &ExactValue, right: &ExactValue) -> bool {
	left.compare_gain(right, 0).unwrap() == Ordering::Equal
}
#[test]
fn complementary_policy_floor_and_complete_safe_masks_are_exact() {
	let graph = split_graph();
	let result = graph.compile_gpi(&[1, 5, 0], &[2, 0, 4]).unwrap();
	assert_eq!(result.safe_masks, vec![4, 32, 16]);
	assert_eq!(result.teacher_actions, vec![2, 5, 4]);
	assert_eq!(
		result.teacher_sources,
		vec![
			GpiPolicySource::Component,
			GpiPolicySource::Baseline,
			GpiPolicySource::Component
		]
	);
	assert_eq!(
		result.floor_values[0].canonical_parts().unwrap(),
		("3".into(), -2)
	);
	assert_eq!(
		result.work,
		GpiWork {
			policy_evaluations: 2,
			policy_selected_action_rows: 6,
			policy_selected_edge_terms: 2,
			safe_action_rows: 11,
			safe_edge_terms: 2
		}
	);
	let teacher_values = graph.evaluate(&result.teacher_actions).unwrap();
	for (actual, floor) in teacher_values.iter().zip(&result.floor_values) {
		assert!(same_value(actual, floor));
	}
	assert!(result.action_values[0][3].is_none());
	assert!(result.action_values[1][1].is_none());
}
#[test]
fn numerical_value_ties_choose_component_and_preserve_all_safe_terminals() {
	let graph = Graph::new(vec![terminal(0, -0., 0.)], vec![0], 0).unwrap();
	let result = graph.compile_gpi(&[4], &[5]).unwrap();
	assert_eq!(result.teacher_actions, vec![5]);
	assert_eq!(result.teacher_sources, vec![GpiPolicySource::Component]);
	assert_eq!(result.safe_masks, vec![0x31]);
	assert_eq!(
		result.floor_values[0].canonical_parts().unwrap(),
		("0".into(), 0)
	);
	for action in [0, 4, 5] {
		assert!(same_value(
			result.action_values[0][action].as_ref().unwrap(),
			&result.floor_values[0]
		));
	}
}
#[test]
fn stored_mass_is_not_renormalized() {
	let probability = 1. + f64::from_bits((1023u64 - 40) << 52);
	let mut root = terminal(0, 0., 0.);
	root.mask |= 2;
	root.edges[0] = vec![edge(probability, 1, 0.)];
	let graph = Graph::new(vec![root, terminal(1, 0., 1.)], vec![0, 1], 0).unwrap();
	let result = graph.compile_gpi(&[1, 5], &[0, 5]).unwrap();
	assert_eq!(
		result.floor_values[0].canonical_parts().unwrap(),
		("10000000001".into(), -40)
	);
	assert_eq!(result.safe_masks[0], 2);
}
#[test]
fn zero_and_min_subnormal_edges_remain_exact() {
	let mut root = terminal(0, 0., 0.);
	root.mask |= 2;
	root.edges[0] = vec![
		edge(f64::from_bits(1), 1, 0.),
		edge(1., 2, 0.),
		edge(0., 1, 0.125),
	];
	let graph = Graph::new(
		vec![root, terminal(1, 0., 1.), terminal(1, 0., 0.)],
		vec![0, 1, 2],
		0,
	)
	.unwrap();
	let result = graph.compile_gpi(&[1, 5, 0], &[0, 5, 0]).unwrap();
	assert_eq!(
		result.floor_values[0].canonical_parts().unwrap(),
		("1".into(), -1074)
	);
	assert_eq!(result.safe_masks[0], 2);
	assert_eq!(result.work.safe_edge_terms, 3);
}
#[test]
fn unsafe_local_action_can_still_belong_to_a_better_complete_policy() {
	let mut root = terminal(0, 0., 0.25);
	root.mask |= 2;
	root.edges[0] = vec![edge(1., 1, 0.125)];
	let graph = Graph::new(vec![root, terminal(1, 0., 1.)], vec![0, 1], 0).unwrap();
	let result = graph.compile_gpi(&[5, 0], &[5, 0]).unwrap();
	assert_eq!(result.safe_masks[0] & 2, 0);
	let outside_sufficient_family = graph.evaluate(&[1, 5]).unwrap();
	for (value, floor) in outside_sufficient_family.iter().zip(&result.floor_values) {
		assert_eq!(value.compare_gain(floor, 0).unwrap(), Ordering::Greater);
	}
}
#[test]
fn all_nodes_and_noncanonical_node_order_are_retained() {
	let mut root = terminal(0, 0., 0.);
	root.mask |= 2;
	root.edges[0] = vec![edge(1., 2, 0.)];
	let graph = Graph::new(
		vec![root, terminal(6, 0.75, -0.75), terminal(1, -0.5, 0.5)],
		vec![0, 2, 1],
		0,
	)
	.unwrap();
	let result = graph.compile_gpi(&[1, 0, 5], &[0, 4, 0]).unwrap();
	assert_eq!(result.floor_values.len(), 3);
	assert_eq!(result.teacher_actions[1], 4);
	assert_eq!(result.safe_masks[1], 16);
	assert_eq!(result.work.policy_selected_action_rows, 6);
}
#[test]
fn either_incomplete_or_illegal_policy_is_rejected() {
	let graph = split_graph();
	for bad in [
		vec![0, 0],
		vec![0, 0, 0, 0],
		vec![3, 0, 0],
		vec![0, 1, 0],
		vec![255, 0, 0],
	] {
		assert!(graph.compile_gpi(&bad, &[2, 0, 4]).is_err());
		assert!(graph.compile_gpi(&[1, 5, 0], &bad).is_err());
	}
}
#[test]
fn negative_edge_coefficient_is_rejected_at_graph_admission() {
	let mut root = terminal(0, 0., 0.);
	root.mask |= 2;
	root.edges[0] = vec![edge(-1., 1, 0.)];
	assert!(Graph::new(vec![root, terminal(1, 0., 1.)], vec![0, 1], 0).is_err());
}
