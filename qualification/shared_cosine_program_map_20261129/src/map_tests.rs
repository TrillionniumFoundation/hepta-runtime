// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
use super::*;
use hepta_shared_cosine_metric::metric::{Input, Matrix, scores_only};
use std::collections::{BTreeMap, BTreeSet};

#[test]
fn source_authentication_precedes_any_semantic_claim() {
	assert!(inspect(&[], &[]).is_err());
	assert!(inspect(&vec![0; 3_286_207], &[]).is_err());
	assert!(inspect(b"PK source-looking but unauthenticated", b"PK").is_err());
}

#[test]
fn objective_graph_is_closed_and_has_both_shared_paths() {
	let nodes = nodes();
	let list = nodes.as_array().expect("nodes");
	let names: BTreeSet<_> = list.iter().map(|n| n["id"].as_str().expect("id")).collect();
	assert_eq!(names.len(), list.len());
	let edges = edges();
	let mut adjacency: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
	for edge in edges.as_array().expect("edges") {
		let from = edge[0].as_str().expect("from");
		let to = edge[1].as_str().expect("to");
		assert!(names.contains(from) && names.contains(to));
		adjacency.entry(from).or_default().push(to);
	}
	fn visit<'a>(
		node: &'a str,
		adjacency: &BTreeMap<&'a str, Vec<&'a str>>,
		active: &mut BTreeSet<&'a str>,
		seen: &mut BTreeSet<&'a str>,
	) {
		assert!(!active.contains(node), "cycle");
		if seen.contains(node) {
			return;
		}
		active.insert(node);
		for next in adjacency.get(node).into_iter().flatten() {
			visit(next, adjacency, active, seen);
		}
		active.remove(node);
		seen.insert(node);
	}
	for name in &names {
		visit(name, &adjacency, &mut BTreeSet::new(), &mut BTreeSet::new());
	}
	for start in ["keys_projection", "text_projection"] {
		let mut reached = BTreeSet::new();
		visit(start, &adjacency, &mut BTreeSet::new(), &mut reached);
		assert!(reached.contains("scores") && reached.contains("local_objective"));
		assert!(adjacency["W"].contains(&start));
	}
	assert!(adjacency["W_parent"].contains(&"parent_probabilities"));
	assert!(adjacency["parent_probabilities"].contains(&"retention_kl"));
	assert!(adjacency["W_parent"].contains(&"weight_penalty"));
}

#[test]
fn source_identity_includes_actual_differential_and_selection() {
	let identities = source_identities();
	let hashes = identities.as_object().expect("identities");
	assert_eq!(hashes.len(), 8);
	for value in hashes.values() {
		let hash = value.as_str().expect("hash");
		assert_eq!(hash.len(), 64);
		assert!(hash.bytes().all(|b| b.is_ascii_hexdigit()));
	}
	assert_ne!(identities["compiler"], identities["selection"]);
	assert_ne!(identities["metric"], identities["differential"]);
}

#[test]
fn shared_factor_gauge_example_matches_executed_metric_kernel() {
	fn input(weights: Vec<f64>) -> Input {
		Input {
			weights: Matrix::new(2, 3, weights).expect("W"),
			keys: Matrix::new(2, 2, vec![1., 2., 2., -1.]).expect("K"),
			text: Matrix::new(3, 2, vec![1., 0., 0., 1., 1., 1.]).expect("T"),
			direction: Matrix::new(2, 3, vec![0.; 6]).expect("direction"),
			labels: vec![0, 2],
		}
	}
	let original = input(vec![1., 0., 1., 0., 2., 1.]);
	// A column permutation and a power-of-two global scale preserve this exact Gram matrix
	// up to the shared positive scale. This is a public analytical fixture, not a checkpoint.
	let permuted = input(vec![1., 1., 0., 1., 0., 2.]);
	let scaled = input(vec![2., 0., 2., 0., 4., 2.]);
	let (_, a) = scores_only(&original).expect("original");
	let (_, b) = scores_only(&permuted).expect("permuted");
	let (_, c) = scores_only(&scaled).expect("scaled");
	let expected = [
		48. / 52.0_f64.sqrt(),
		132. / 130.0_f64.sqrt(),
		180. / 234.0_f64.sqrt(),
		36. / 18.0_f64.sqrt(),
		-36. / 45.0_f64.sqrt(),
		0.,
	];
	for ((x, y), z) in a.values.iter().zip(&b.values).zip(&c.values) {
		assert!((x - y).abs() <= 1e-12 && (x - z).abs() <= 1e-12);
	}
	// Independently calculated from G=[[2,1],[1,5]], including both denominator paths.
	for (value, reference) in a.values.iter().zip(expected) {
		assert!(
			(value - reference).abs() <= 1e-12,
			"{value} versus {reference}"
		);
	}
}
