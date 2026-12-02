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
use super::*;
use anyhow::bail;
use std::time::{Duration, Instant};

fn work() -> Work {
	Work::new(Instant::now() + Duration::from_secs(20))
}
fn ok() -> Result<()> {
	Ok(())
}
fn empty_edges() -> [Vec<OrderedEdge>; 3] {
	std::array::from_fn(|_| Vec::new())
}
fn edge(probability: f64, after: usize, fee: f64) -> OrderedEdge {
	OrderedEdge {
		probability,
		after,
		fee,
	}
}
fn emit(name: &str, work: &Work) {
	println!(
		"INCREMENTAL_DP_CONTROL {}",
		serde_json::json!({
			"name":name,"pass":true,"work":work,
			"original_graphs":0,"original_model_calls":0,"original_checkpoint_reads":0,
			"source_authority":false,"production_quality":false
		})
	);
}

#[test]
fn chain_add_remove_and_equal_word_stop() {
	let mut w = work();
	let mut graph = OrderedGraph {
		order: vec![0, 1, 2],
		initial: 0,
		legal: vec![2, 2, 49],
		terminal: vec![[0.; 6], [0.; 6], [1., 0., 0., 0., 3., 3.]],
		edges: vec![empty_edges(), empty_edges(), empty_edges()],
	};
	graph.edges[0][0].push(edge(1., 1, 0.));
	graph.edges[1][0].push(edge(1., 2, 0.));
	let mut engine =
		IncrementalEngine::new(graph, vec![2, 2, 1], vec![1., 1., 1.], &mut w, &mut ok).unwrap();
	let first = engine.apply(&[(2, 16)], &mut w, &mut ok).unwrap();
	assert_eq!((first.recomputed_nodes(), first.changed_words()), (3, 3));
	assert_eq!(engine.values().unwrap(), [3., 3., 3.]);
	let equal = engine.apply(&[(2, 32)], &mut w, &mut ok).unwrap();
	assert_eq!((equal.recomputed_nodes(), equal.changed_words()), (1, 0));
	assert_eq!(engine.initial_value().unwrap(), 3.);
	let remove = engine.apply(&[(2, 1)], &mut w, &mut ok).unwrap();
	assert_eq!((remove.recomputed_nodes(), remove.changed_words()), (3, 3));
	assert_eq!(engine.values().unwrap(), [1., 1., 1.]);
	assert!(!engine.last_attempt().unwrap().source_authenticated);
	emit("chain_add_remove_and_equal_word_stop", &w);
}

#[test]
fn simultaneous_diamond_nontrivial_order_and_ordered_fold() {
	let mut w = work();
	// Node IDs are deliberately unrelated to topological priority.
	let mut graph = OrderedGraph {
		order: vec![2, 0, 3, 1],
		initial: 2,
		legal: vec![3, 17, 3, 2],
		terminal: vec![
			[0.; 6],
			[1., 0., 0., 0., 4., 0.],
			[2., 0., 0., 0., 0., 0.],
			[0.; 6],
		],
		edges: vec![empty_edges(), empty_edges(), empty_edges(), empty_edges()],
	};
	graph.edges[2][0] = vec![edge(0.5, 0, 0.), edge(0.5, 3, 0.)];
	graph.edges[0][0] = vec![edge(0.25, 1, 0.), edge(0.75, 1, 0.)];
	graph.edges[3][0] = vec![edge(1., 1, 0.5)];
	let mut engine = IncrementalEngine::new(
		graph,
		vec![2, 1, 1, 2],
		vec![1., 1., 2., 0.5],
		&mut w,
		&mut ok,
	)
	.unwrap();
	// The root's old terminal-only mask must not exclude its dormant legal edges from indexing.
	let record = engine.apply(&[(2, 2), (1, 16)], &mut w, &mut ok).unwrap();
	assert_eq!((record.recomputed_nodes(), record.changed_words()), (4, 4));
	assert_eq!(engine.values().unwrap(), [4., 4., 3.75, 3.5]);
	let record = engine.apply(&[(1, 1)], &mut w, &mut ok).unwrap();
	assert_eq!(record.recomputed_nodes(), 4);
	assert_eq!(engine.initial_value().unwrap(), 0.75);
	// Separate subtraction/product/left-fold, not reassociation or fsum.
	let mut fold = OrderedGraph {
		order: vec![0, 1],
		initial: 0,
		legal: vec![2, 1],
		terminal: vec![[0.; 6], [0.; 6]],
		edges: vec![empty_edges(), empty_edges()],
	};
	fold.edges[0][0] = vec![edge(1., 1, -1e16), edge(1., 1, -1.), edge(1., 1, 1e16)];
	assert_eq!(
		action_value(&fold, 0, 1, &[0., 0.], &mut w, &mut ok)
			.unwrap()
			.to_bits(),
		0_f64.to_bits()
	);
	// Multiplication plus addition differs from an FMA on these exact words.
	let a = 1.0000000000000002_f64;
	let b = 0.9999999999999998_f64;
	fold.edges[0][0] = vec![edge(1., 1, 1.), edge(a, 1, -b)];
	assert_eq!(
		action_value(&fold, 0, 1, &[0., 0.], &mut w, &mut ok)
			.unwrap()
			.to_bits(),
		0_f64.to_bits()
	);
	assert_ne!(a.mul_add(b, -1.).to_bits(), 0_f64.to_bits());
	emit("simultaneous_diamond_nontrivial_order_and_ordered_fold", &w);
}

#[test]
fn signed_zero_ties_and_zero_probability_dependencies() {
	let mut w = work();
	let mut graph = OrderedGraph {
		order: vec![0, 1, 2],
		initial: 0,
		legal: vec![2, 2, 17],
		terminal: vec![[0.; 6], [0.; 6], [-0., 0., 0., 0., 0., 0.]],
		edges: vec![empty_edges(), empty_edges(), empty_edges()],
	};
	graph.edges[0][0] = vec![edge(1., 2, 0.)];
	graph.edges[1][0] = vec![edge(-0., 2, 0.)];
	let mut engine =
		IncrementalEngine::new(graph, vec![2, 2, 1], vec![0., 0., -0.], &mut w, &mut ok).unwrap();
	let record = engine.apply(&[(2, 16)], &mut w, &mut ok).unwrap();
	assert_eq!((record.recomputed_nodes(), record.changed_words()), (2, 1));
	assert_eq!(engine.values().unwrap()[2].to_bits(), 0_f64.to_bits());
	let record = engine.apply(&[(2, 17)], &mut w, &mut ok).unwrap();
	assert_eq!((record.recomputed_nodes(), record.changed_words()), (2, 1));
	assert_eq!(engine.values().unwrap()[2].to_bits(), (-0_f64).to_bits());
	emit("signed_zero_ties_and_zero_probability_dependencies", &w);
}

#[test]
fn invalid_inputs_then_partial_failure_poison() {
	let mut w = work();
	let graph = OrderedGraph {
		order: vec![0],
		initial: 0,
		legal: vec![17],
		terminal: vec![[0., 0., 0., 0., 1., 0.]],
		edges: vec![empty_edges()],
	};
	let mut bad = graph.clone();
	bad.order = vec![1];
	assert!(IncrementalEngine::new(bad, vec![1], vec![0.], &mut w, &mut ok).is_err());
	let mut bad = graph.clone();
	bad.edges[0][0].push(edge(-1., 0, 0.));
	assert!(IncrementalEngine::new(bad, vec![1], vec![0.], &mut w, &mut ok).is_err());
	let mut engine = IncrementalEngine::new(graph, vec![1], vec![0.], &mut w, &mut ok).unwrap();
	assert!(engine.apply(&[(0, 0)], &mut w, &mut ok).is_err());
	assert!(engine.usable());
	assert_eq!(engine.values().unwrap()[0].to_bits(), 0_f64.to_bits());
	assert!(engine.apply(&[(0, 1), (0, 16)], &mut w, &mut ok).is_err());
	assert!(engine.usable());
	// Validation calls 1..3, pop=4, action=5, final completion check=6.
	let mut calls = 0;
	let error = engine
		.apply(&[(0, 16)], &mut w, &mut || {
			calls += 1;
			if calls == 6 {
				bail!("injected after completed value change");
			}
			Ok(())
		})
		.unwrap_err();
	assert!(error.to_string().contains("injected"));
	assert_eq!(calls, 6);
	assert!(!engine.usable());
	let record = engine.last_attempt().unwrap();
	assert!(!record.complete && record.state_may_be_partial);
	assert_eq!((record.recomputed_nodes(), record.changed_words()), (1, 1));
	assert!(record.initial_word.is_none());
	assert!(engine.values().is_err());
	assert!(engine.apply(&[], &mut w, &mut ok).is_err());
	assert_eq!(w.count("incremental_apply_completed"), 0);
	emit("invalid_inputs_then_partial_failure_poison", &w);
}
