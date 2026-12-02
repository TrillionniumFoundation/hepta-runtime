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

use hepta_exact_core::{decode_word, Edge, Graph, Node};
use std::cmp::Ordering;

fn terminal(tick: u8, payoff: u64) -> Node {
	Node {
		tick,
		mask: 0b11_0001,
		terminal_words: [payoff, 0, 0, 0, 1f64.to_bits(), (-1f64).to_bits()],
		edges: std::array::from_fn(|_| Vec::new()),
	}
}

fn two_nodes(probability: u64, fee: u64, payoff: u64) -> Vec<Node> {
	let mut root = terminal(0, 0);
	root.mask |= 2;
	root.edges[0].push(Edge {
		probability_word: probability,
		after: 1,
		fee_word: fee,
	});
	vec![root, terminal(1, payoff)]
}

#[test]
fn raw_decoder_endpoints_and_signed_zero() {
	assert_eq!(decode_word(1).unwrap().mantissa(), 1);
	assert_eq!(decode_word(1).unwrap().exponent(), -1074);
	assert_eq!(decode_word(1f64.to_bits()).unwrap().mantissa(), 1 << 52);
	assert_eq!(decode_word(1f64.to_bits()).unwrap().exponent(), -52);
	assert!(!decode_word(1 << 63).unwrap().negative());
	assert!(decode_word((1 << 63) | 1).unwrap().negative());
	assert!(decode_word(f64::INFINITY.to_bits()).is_err());
	assert!(decode_word(f64::NAN.to_bits()).is_err());
}

#[test]
fn terminal_exact_value_and_margin_equality() {
	let graph = Graph::new(vec![terminal(0, 1)], vec![0], 0).unwrap();
	let tiny = graph.evaluate(&[0]).unwrap().remove(0);
	assert_eq!(tiny.canonical_parts().unwrap(), ("1".into(), -1074));
	let one = graph.evaluate(&[4]).unwrap().remove(0);
	let minus_one = graph.evaluate(&[5]).unwrap().remove(0);
	assert_eq!(
		one.compare_gain(&minus_one, 2f64.to_bits()).unwrap(),
		Ordering::Equal
	);
	assert_eq!(
		one.compare_gain(&minus_one, 0f64.to_bits()).unwrap(),
		Ordering::Greater
	);
	assert_eq!(
		minus_one.compare_gain(&one, 0f64.to_bits()).unwrap(),
		Ordering::Less
	);
	assert_eq!(
		one.compare_gain(&one, (-0f64).to_bits()).unwrap(),
		Ordering::Equal
	);
	assert!(one.compare_gain(&one, (-1f64).to_bits()).is_err());
	assert!(one.compare_gain(&one, f64::NAN.to_bits()).is_err());
	assert!(one.compare_gain(&one, 5f64.to_bits()).is_err());
}

#[test]
fn six_minimum_subnormal_probabilities_and_terminal() {
	let mut nodes: Vec<Node> = (0..=6)
		.map(|tick| terminal(tick, if tick == 6 { 1 } else { 0 }))
		.collect();
	nodes.extend((1..=6).map(|tick| terminal(tick, 0)));
	for (i, node) in nodes.iter_mut().take(6).enumerate() {
		node.mask |= 2;
		node.edges[0] = vec![
			Edge {
				probability_word: 1,
				after: i + 1,
				fee_word: 0,
			},
			Edge {
				probability_word: 1f64.to_bits(),
				after: 7 + i,
				fee_word: 0,
			},
		];
	}
	let mut order: Vec<usize> = (0..nodes.len()).collect();
	order.sort_by_key(|&index| nodes[index].tick);
	let graph = Graph::new(nodes, order, 0).unwrap();
	let mut policy = vec![0; 13];
	policy[..6].fill(1);
	let values = graph.evaluate(&policy).unwrap();
	assert_eq!(values[0].canonical_parts().unwrap(), ("1".into(), -7518));
}

#[test]
fn cancellation_retains_half_minimum_subnormal_fee() {
	let mut nodes = two_nodes(0.5f64.to_bits(), 1, 1f64.to_bits());
	nodes.push(terminal(1, (-1f64).to_bits()));
	nodes[0].edges[0].push(Edge {
		probability_word: 0.5f64.to_bits(),
		after: 2,
		fee_word: 0,
	});
	let values = Graph::new(nodes, vec![0, 1, 2], 0)
		.unwrap()
		.evaluate(&[1, 0, 0])
		.unwrap();
	assert_eq!(values[0].canonical_parts().unwrap(), ("-1".into(), -1075));
}

#[test]
fn exact_mass_rejects_rounded_a_and_accepts_small_superunit() {
	assert!(Graph::new(two_nodes(0x3ff0_0000_0001_5fd8, 0, 0), vec![0, 1], 0).is_err());
	assert!(Graph::new(two_nodes(0.5f64.to_bits(), 0, 0), vec![0, 1], 0).is_err());
	let graph = Graph::new(
		two_nodes(1f64.to_bits() + 1, 0, 1f64.to_bits()),
		vec![0, 1],
		0,
	)
	.unwrap();
	assert_eq!(
		graph.evaluate(&[1, 0]).unwrap()[0]
			.canonical_parts()
			.unwrap(),
		("10000000000001".into(), -52)
	);
}

#[test]
fn negative_and_nonfinite_inputs_fail_and_quarter_is_strict() {
	for bad in [
		(-1f64).to_bits(),
		(1 << 63) | 1,
		f64::INFINITY.to_bits(),
		f64::NAN.to_bits(),
	] {
		assert!(Graph::new(two_nodes(bad, 0, 0), vec![0, 1], 0).is_err());
		assert!(Graph::new(two_nodes(1f64.to_bits(), bad, 0), vec![0, 1], 0).is_err());
	}
	assert!(Graph::new(
		two_nodes(1f64.to_bits(), 0.25f64.to_bits(), 0),
		vec![0, 1],
		0
	)
	.is_err());
	assert!(Graph::new(
		two_nodes(1f64.to_bits(), 0.25f64.to_bits() - 1, 0),
		vec![0, 1],
		0
	)
	.is_ok());
	assert!(Graph::new(
		two_nodes(1f64.to_bits(), (-0f64).to_bits(), 0),
		vec![0, 1],
		0
	)
	.is_ok());
	assert!(Graph::new(vec![terminal(0, 1f64.to_bits() + 1)], vec![0], 0).is_err());
	assert!(Graph::new(vec![terminal(0, f64::NAN.to_bits())], vec![0], 0).is_err());
}

#[test]
fn graph_order_tick_masks_and_action_completeness_fail_closed() {
	let nodes = two_nodes(1f64.to_bits(), 0, 0);
	assert!(Graph::new(nodes.clone(), vec![1, 0], 0).is_err());
	assert!(Graph::new(nodes.clone(), vec![0, 0], 0).is_err());
	let mut skipped = nodes.clone();
	skipped[1].tick = 2;
	assert!(Graph::new(skipped, vec![0, 1], 0).is_err());
	let mut outside = nodes.clone();
	outside[0].edges[0][0].after = 2;
	assert!(Graph::new(outside, vec![0, 1], 0).is_err());
	let mut hidden = nodes.clone();
	hidden[0].mask &= !2;
	assert!(Graph::new(hidden, vec![0, 1], 0).is_err());
	let mut empty = nodes.clone();
	empty[0].edges[0].clear();
	assert!(Graph::new(empty, vec![0, 1], 0).is_err());
	let mut missing_terminal = nodes.clone();
	missing_terminal[0].mask &= !16;
	assert!(Graph::new(missing_terminal, vec![0, 1], 0).is_err());
	let mut end = nodes.clone();
	end[1].tick = 6;
	end[1].mask |= 2;
	assert!(Graph::new(end, vec![0, 1], 0).is_err());
	let graph = Graph::new(nodes, vec![0, 1], 0).unwrap();
	assert!(graph.evaluate(&[1]).is_err());
	assert!(graph.evaluate(&[1, 6]).is_err());
	assert!(graph.evaluate(&[2, 0]).is_err());
}
