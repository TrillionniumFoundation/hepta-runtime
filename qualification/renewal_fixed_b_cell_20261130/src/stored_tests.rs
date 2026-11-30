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
//! Represented-word and real public source-graph feasibility controls.
use super::*;
use crate::envelope::{complete_graph::generate_until, exact_envelope::evaluate_until};
use crate::{bounds, derive, Caps};
use serde_json::json;
use std::fs::OpenOptions;
use std::io::Write;
use std::time::{Duration, Instant};

fn work() -> Work {
	Work::new(Instant::now() + Duration::from_secs(60))
}
fn bytes(head: &[f64]) -> Vec<u8> {
	head.iter().flat_map(|x| x.to_le_bytes()).collect()
}

#[test]
fn stored_delta_keeps_difference_lost_by_f64_subtraction() {
	let mut work = work();
	let old = Dyadic::from_f64(1., &mut work).unwrap();
	let new = Dyadic::from_f64(2_f64.powi(-54), &mut work).unwrap();
	let exact = new.sub(&old, &mut work).unwrap();
	let rounded = Dyadic::from_f64(2_f64.powi(-54) - 1., &mut work).unwrap();
	assert_ne!(exact, rounded);
	assert_eq!(exact.sub(&rounded, &mut work).unwrap(), new);
	assert_eq!(rounded, Dyadic::from_f64(-1., &mut work).unwrap());
}

#[test]
fn complete196_finiteness_shape_and_belief_zero_words_are_hard_gates() {
	let mut work = work();
	let parent = [0.; 196];
	let mut candidate = parent;
	assert!(decode(&bytes(&candidate), &parent, &mut work).is_ok());
	for raw in [bytes(&parent[..147]), [bytes(&parent), vec![0]].concat()] {
		assert!(decode(&raw, &parent, &mut work).is_err());
	}
	for index in [0, 146, 147, 195] {
		for value in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
			candidate = parent;
			candidate[index] = value;
			assert!(decode(&bytes(&candidate), &parent, &mut work).is_err());
		}
	}
	candidate = parent;
	candidate[148] = -0.;
	assert!(decode(&bytes(&candidate), &parent, &mut work).is_err());
	candidate = parent;
	candidate[0] = -0.;
	assert!(decode(&bytes(&candidate), &parent, &mut work).is_ok());
	assert_ne!(sha(&bytes(&candidate)), sha(&bytes(&parent)));
}

#[test]
fn represented_ball_accepts_exact_boundary_rejects_next_word() {
	let mut work = work();
	let mut parent = [0.; 196];
	parent[0] = 2.;
	let radius = bounds::radii(&parent[..147], &mut work).unwrap().0;
	assert_eq!(radius, Dyadic::from_f64(1., &mut work).unwrap());
	let mut candidate = parent;
	candidate[0] = 3.;
	let (_, squared) = difference_and_ball(&parent, &candidate, &radius, &mut work).unwrap();
	assert_eq!(squared, radius);
	candidate[0] = f64::from_bits(3_f64.to_bits() + 1);
	assert!(difference_and_ball(&parent, &candidate, &radius, &mut work).is_err());
}

#[test]
fn pairwise49_has_original_tree_separate_products_and_positive_zero_reduction() {
	let mut work = work();
	let mut row = [2_f64.powi(-54); 49];
	row[0] = 1.;
	let actual = pairwise_q49(&row, &[1.; 49], &mut work).unwrap();
	assert_eq!(actual.to_bits(), 1_f64.to_bits() + 11);
	assert_eq!(row.iter().fold(0., |sum, value| sum + value), 1.);
	assert_eq!(work.count("candidate_f64_products_completed"), 49);
	assert_eq!(work.count("candidate_f64_additions_completed"), 49);
	assert_eq!(
		pairwise_q49(&[-0.; 49], &[1.; 49], &mut work)
			.unwrap()
			.to_bits(),
		0
	);
	let mut row = [0.; 49];
	row[0] = 1. + 2_f64.powi(-27);
	row[1] = -1.;
	let mut hidden = [1.; 49];
	hidden[0] = 1. - 2_f64.powi(-27);
	assert_eq!(pairwise_q49(&row, &hidden, &mut work).unwrap(), 0.);
	assert_ne!(row[0].mul_add(hidden[0], -1.), 0.);
}

#[test]
fn observed_argmax_uses_legal_mask_first_index_and_fixed_terminal_scores() {
	assert_eq!(
		argmax(&[0., 1., 1., -1., -0.5, 0.5], &[true; 6]).unwrap(),
		1
	);
	assert_eq!(
		argmax(
			&[0., 1., 1., -1., -0.5, 0.5],
			&[true, false, true, true, true, true]
		)
		.unwrap(),
		2
	);
	assert_eq!(argmax(&[-0., 0., 0., 0., -0., 0.], &[true; 6]).unwrap(), 0);
	assert!(argmax(&[0.; 6], &[false; 6]).is_err());
	assert!(argmax(&[0., 0., 0., 0., f64::NAN, 0.], &[true; 6]).is_err());
}

#[test]
fn opaque_source_to_stored_candidate_checks_exact_rows_actual_actions_and_failure_prefix() {
	let deadline = Instant::now() + Duration::from_secs(60);
	let params = crate::cell_tests::fixture(0.125);
	let graph = generate_until(&params, deadline).unwrap();
	let exact = evaluate_until(&graph, deadline).unwrap();
	let mut derive_work = Work::new(deadline);
	let cell = derive(
		&[(&graph, &exact)],
		params.checkpoint_json.as_bytes(),
		&mut derive_work,
	)
	.unwrap();
	assert_eq!(cell.supports, vec![vec![0]]);
	assert_eq!(exact.nodes()[0].canonical_optimal_action, 5);
	let mut head: [f64; 196] = cell.parent_head.clone().try_into().unwrap();
	head[48] = 0.125;
	let raw = bytes(&head);
	let mut accepted_work = Work::new(deadline);
	let accepted = verify_stored(&cell, &raw, &mut accepted_work).unwrap();
	let identity = serde_json::to_value(accepted.identity()).unwrap();
	assert_eq!(identity["candidate_head196_f64_le_sha256"], sha(&raw));
	assert_eq!(identity["inner_rows_verified"], cell.rows.len());
	assert_eq!(identity["canonical_support_nodes_verified"], 1);
	assert_eq!(identity["model_write_authority_granted"], false);
	assert_eq!(identity["global_q147_optimum_proved"], false);
	assert_eq!(identity["external_source_owner_authenticated"], false);
	assert_eq!(identity["original_numpy_parity_authenticated"], false);
	assert_eq!(accepted_work.count("stored_verification_completed"), 1);
	assert_eq!(
		accepted_work.count("candidate_q_readout_contexts_completed"),
		1
	);
	assert_eq!(accepted_work.count("candidate_f64_products_completed"), 147);
	assert_eq!(
		accepted_work.count("candidate_f64_additions_completed"),
		147
	);
	let mut failures = Vec::new();
	let mut failed = Work::new(deadline);
	assert!(verify_stored(&cell, &bytes(&cell.parent_head), &mut failed).is_err());
	assert_eq!(failed.count("stored_verification_completed"), 0);
	assert_eq!(failed.count("candidate_q_readout_contexts_attempted"), 0);
	failures.push(json!({"case":"parent-fails-inner", "work":failed}));
	let mut failed = Work::new(deadline);
	let parent: [f64; 196] = cell.parent_head.clone().try_into().unwrap();
	assert!(observed_support(&cell, &parent, &mut failed).is_err());
	assert_eq!(failed.count("candidate_q_readout_contexts_completed"), 1);
	failures.push(json!({"case":"parent-action-mismatch-independent-component", "work":failed}));
	let mut failed = Work::new(deadline);
	failed
		.lower_caps(Caps {
			exact_operations: 0,
			..Caps::default()
		})
		.unwrap();
	assert!(verify_stored(&cell, &raw, &mut failed).is_err());
	assert_eq!(failed.count("exact_operations_attempted"), 1);
	assert_eq!(failed.count("stored_verification_completed"), 0);
	failures.push(json!({"case":"exact-work-cap", "work":failed}));
	let mut failed = Work::new(Instant::now());
	assert!(verify_stored(&cell, &raw, &mut failed).is_err());
	assert_eq!(failed.count("stored_verification_attempted"), 1);
	assert_eq!(failed.count("stored_verification_completed"), 0);
	failures.push(json!({"case":"expired-before-decode", "work":failed}));
	let mut failed = Work::new(deadline);
	let consumed = accepted_work.count("canonical_stream_bytes_attempted") as usize;
	failed
		.lower_caps(Caps {
			canonical_stream_bytes: consumed - 1,
			..Caps::default()
		})
		.unwrap();
	assert!(verify_stored(&cell, &raw, &mut failed).is_err());
	assert_eq!(failed.count("candidate_q_readout_contexts_completed"), 1);
	assert_eq!(failed.count("stored_verification_completed"), 0);
	failures.push(json!({"case":"final-evidence-cap-retains-completed-forward", "work":failed}));
	let record = json!({
		"schema":"hepta.public-stored-fixed-b-control.v1", "identity":identity,
		"evidence_sha256":accepted.evidence_sha256(), "cell_identity":cell.identity(),
		"graph_identity":graph.identity(), "envelope_identity":exact.identity(),
		"graph_work":graph.work(), "envelope_work":exact.work(),
		"derive_work":derive_work, "accepted_work":accepted_work, "failed_work":failures,
		"hidden_forwards":graph.work().hidden_forwards,"original_head_forwards":graph.work().head_forwards,
		"candidate_three_q_readout_contexts":3, "candidate_belief_forwards":0,
		"graph_contexts":1,"exact_envelope_contexts":1,"original_checkpoints":0,
		"neural_derivatives":0,"optimizer_calls":0,"model_file_writes":0,
	});
	let encoded = serde_json::to_vec_pretty(&record).unwrap();
	assert!(encoded.len() <= 64 * 1024);
	if let Ok(path) = std::env::var("STORED_CONTROL_OUT") {
		let mut file = OpenOptions::new()
			.write(true)
			.create_new(true)
			.open(path)
			.unwrap();
		file.write_all(&encoded).unwrap();
		file.sync_all().unwrap();
	}
	println!(
		"STORED_PUBLIC_CONTROL {}",
		serde_json::to_string(&json!({
			"bytes":encoded.len(),"sha256":sha(&encoded),"nodes":graph.nodes().len(),
			"rows":cell.rows.len(),"original_checkpoints":0,"hidden_forwards":graph.work().hidden_forwards,
			"original_head_forwards":graph.work().head_forwards,"candidate_three_q_readout_contexts":3,
			"all_feasibility_controls_passed":true,"quality_or_owner_adoption":false,
		}))
		.unwrap()
	);
}
