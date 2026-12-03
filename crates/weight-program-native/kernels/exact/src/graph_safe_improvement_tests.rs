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

//! Exhaustive small-policy witnesses, safe freedom and exact reachability edges.
use super::*;
use crate::{Edge, Node};
use std::cmp::Ordering;

fn terminal(tick: u8, reward: f64) -> Node {
	Node {
		tick,
		mask: 0x31,
		terminal_words: [0, 0, 0, 0, 0, reward.to_bits()],
		edges: std::array::from_fn(|_| Vec::new()),
	}
}

fn graph(first_mass: f64, first_fee: f64) -> Graph {
	let mut root = terminal(0, 0.);
	root.mask = 0x37;
	root.edges[0] = vec![
		Edge {
			probability_word: first_mass.to_bits(),
			after: 1,
			fee_word: first_fee.to_bits(),
		},
		Edge {
			probability_word: (1. - first_mass).to_bits(),
			after: 2,
			fee_word: 0,
		},
	];
	root.edges[1] = vec![Edge {
		probability_word: 1f64.to_bits(),
		after: 2,
		fee_word: 0,
	}];
	let mut target = terminal(1, 0.5);
	target.mask = 0x33;
	target.edges[0] = vec![Edge {
		probability_word: 1f64.to_bits(),
		after: 3,
		fee_word: 0,
	}];
	let mut ordinary = terminal(1, 0.);
	ordinary.mask = 0x33;
	ordinary.edges[0] = vec![Edge {
		probability_word: 1f64.to_bits(),
		after: 3,
		fee_word: 0,
	}];
	Graph::new(
		vec![root, target, ordinary, terminal(2, 0.)],
		vec![0, 1, 2, 3],
		0,
	)
	.unwrap()
}

#[test]
fn strict_path_retains_ordinary_safe_freedom_and_bounds_every_member() {
	let graph = graph(0.5, 0.);
	let compiled = graph
		.compile_safe_improvement(&[0, 1, 0, 0], &[0, 5, 0, 0])
		.unwrap();
	assert_eq!(compiled.safe_masks, vec![0x07, 0x22, 0x03, 0x01]);
	assert_eq!(
		compiled.required_actions,
		vec![Some(1), Some(5), None, None]
	);
	assert_eq!(compiled.path.len(), 1);
	assert_eq!(compiled.path[0].edge_index, 0);
	assert_eq!(compiled.target.as_ref().unwrap().state, 1);
	assert_eq!(
		compiled
			.strict_root_gain_lower_bound
			.as_ref()
			.unwrap()
			.canonical_parts()
			.unwrap(),
		("1".into(), -2)
	);
	for ordinary in [0, 1] {
		let values = graph.evaluate(&[1, 5, ordinary, 0]).unwrap();
		for (value, keep) in values.iter().zip(&compiled.baseline_values) {
			assert_ne!(value.compare_gain(keep, 0).unwrap(), Ordering::Less);
		}
		let gain = values[0]
			.checked_difference(&compiled.baseline_values[0])
			.unwrap();
		assert_ne!(
			gain.compare_gain(compiled.strict_root_gain_lower_bound.as_ref().unwrap(), 0)
				.unwrap(),
			Ordering::Less
		);
	}
	assert_eq!(compiled.work.policy_evaluations, 1);
	assert_eq!(compiled.work.strict_bound_edge_products, 1);
}

#[test]
fn signed_zero_mass_does_not_make_an_unreachable_advantage_strict() {
	for mass in [0., -0.] {
		let compiled = graph(mass, 0.)
			.compile_safe_improvement(&[0, 1, 0, 0], &[0, 5, 0, 0])
			.unwrap();
		assert!(compiled.target.is_none());
		assert!(compiled.strict_root_gain_lower_bound.is_none());
		assert!(compiled.required_actions.iter().all(Option::is_none));
	}
}

#[test]
fn minimum_subnormal_mass_gives_a_positive_bound_below_binary64() {
	let compiled = graph(f64::from_bits(1), 0.)
		.compile_safe_improvement(&[0, 1, 0, 0], &[0, 5, 0, 0])
		.unwrap();
	assert_eq!(
		compiled
			.strict_root_gain_lower_bound
			.unwrap()
			.canonical_parts()
			.unwrap(),
		("1".into(), -1075)
	);
}

#[test]
fn negative_advantage_edges_are_not_used_to_reach_a_positive_target() {
	let compiled = graph(0.5, 0.125)
		.compile_safe_improvement(&[0, 1, 0, 0], &[0, 5, 0, 0])
		.unwrap();
	assert_eq!(compiled.safe_masks[0], 0x05);
	assert!(compiled.target.is_none());
}

#[test]
fn illegal_or_inconsistent_fixed_terminal_cover_is_rejected() {
	let graph = graph(0.5, 0.);
	for terminals in [vec![0, 5, 0], vec![0, 1, 0, 0], vec![5, 5, 0, 0]] {
		assert!(graph
			.compile_safe_improvement(&[0, 1, 0, 0], &terminals)
			.is_err());
	}
	// A larger graph terminal payoff alone cannot enter a fixed neural cover.
	let compiled = graph
		.compile_safe_improvement(&[0, 1, 0, 0], &[0, 0, 0, 0])
		.unwrap();
	assert!(compiled.target.is_none());
}
