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

//! Exact exhaustive and boundary controls for restricted Bellman certificates.
use super::*;

fn terminal(tick: u8, put: f64, call: f64) -> Node {
	Node {
		tick,
		mask: 0x31,
		terminal_words: [0, 0, 0, 0, put.to_bits(), call.to_bits()],
		edges: std::array::from_fn(|_| Vec::new()),
	}
}

#[test]
fn restricted_maximum_bounds_every_enumerated_policy_and_keeps_all_ties() {
	let mut root = terminal(0, -0.5, 0.25);
	root.mask = 0x37;
	root.edges[0] = vec![
		Edge {
			probability_word: 0.5f64.to_bits(),
			after: 1,
			fee_word: 0.125f64.to_bits(),
		},
		Edge {
			probability_word: 0.5f64.to_bits(),
			after: 2,
			fee_word: 0,
		},
	];
	root.edges[1] = vec![Edge {
		probability_word: 1f64.to_bits(),
		after: 1,
		fee_word: 0.1875f64.to_bits(),
	}];
	let graph = Graph::new(
		vec![root, terminal(1, -1., 0.75), terminal(1, 0.5, -0.5)],
		vec![0, 1, 2],
		0,
	)
	.unwrap();
	let maximum = graph.maximize(&[0x16, 0x21, 0x11]).unwrap();
	assert_eq!(
		maximum.values[0].canonical_parts().unwrap(),
		("9".into(), -4)
	);
	assert_eq!(maximum.actions, vec![1, 5, 4]);
	assert_eq!(maximum.optimal_masks[0], 0x06);
	let witness = graph.evaluate(&maximum.actions).unwrap();
	for (value, upper) in witness.iter().zip(&maximum.values) {
		assert_eq!(value.compare_gain(upper, 0).unwrap(), Ordering::Equal);
	}
	for root_action in [1, 2, 4] {
		for one in [0, 5] {
			for two in [0, 4] {
				let values = graph.evaluate(&[root_action, one, two]).unwrap();
				for (value, upper) in values.iter().zip(&maximum.values) {
					assert_ne!(upper.compare_gain(value, 0).unwrap(), Ordering::Less);
				}
			}
		}
	}
}

#[test]
fn losing_stop_is_not_inserted_and_empty_or_illegal_masks_are_rejected() {
	let graph = Graph::new(vec![terminal(0, -0.5, 0.5)], vec![0], 0).unwrap();
	let maximum = graph.maximize(&[0x10]).unwrap();
	assert_eq!(
		maximum.values[0].canonical_parts().unwrap(),
		("-1".into(), -1)
	);
	assert_eq!(maximum.actions, vec![4]);
	for masks in [vec![], vec![0], vec![2], vec![0x80], vec![0x31, 0x31]] {
		assert!(graph.maximize(&masks).is_err());
	}
}

#[test]
fn zero_and_minimum_subnormal_edges_preserve_exact_order() {
	let mut root = terminal(0, 0., 0.);
	root.mask |= 2;
	root.edges[0] = vec![
		Edge {
			probability_word: 1,
			after: 1,
			fee_word: 0,
		},
		Edge {
			probability_word: 1f64.to_bits(),
			after: 2,
			fee_word: 0,
		},
		Edge {
			probability_word: 0,
			after: 3,
			fee_word: 0.125f64.to_bits(),
		},
	];
	let graph = Graph::new(
		vec![
			root,
			terminal(1, 0., 1.),
			terminal(1, 0., 0.),
			terminal(1, -1., 0.),
		],
		vec![0, 1, 2, 3],
		0,
	)
	.unwrap();
	let maximum = graph.maximize(&[3, 0x20, 1, 0x10]).unwrap();
	assert_eq!(
		maximum.values[0].canonical_parts().unwrap(),
		("1".into(), -1074)
	);
	assert_eq!(maximum.actions[0], 1);
	assert_eq!(maximum.optimal_masks[0], 2);
}
