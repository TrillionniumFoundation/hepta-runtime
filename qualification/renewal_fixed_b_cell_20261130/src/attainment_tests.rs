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
//! Real manufactured source objects; malformed witnesses never enter public APIs.
use super::*;
use crate::envelope::{complete_graph::generate_until, exact_envelope::evaluate_until};
use crate::{derive, sha, verify_stored, Caps};
use serde_json::{json, Value};
use std::fs::OpenOptions;
use std::io::Write;
use std::time::{Duration, Instant};

#[test]
fn canonical_tie_cannot_be_relabelled_as_another_optimal_action() {
	let mask = (1 << 1) | (1 << 5);
	assert!(canonical(mask, 1).is_ok());
	assert!(canonical(mask, 5).is_err());
	assert!(canonical(0, 0).is_err());
	assert!(canonical(0x80, 7).is_err());
	assert!(canonical((1 << 0) | (1 << 1), 1).is_err());
}

#[test]
fn typed_same_source_attainment_and_incomplete_or_foreign_evidence_refusals() {
	let deadline = Instant::now() + Duration::from_secs(60);
	let params = crate::cell_tests::fixture(0.);
	let graph = generate_until(&params, deadline).unwrap();
	let exact = evaluate_until(&graph, deadline).unwrap();
	let mut derive_work = Work::new(deadline);
	let cell = derive(
		&[(&graph, &exact)],
		params.checkpoint_json.as_bytes(),
		&mut derive_work,
	)
	.unwrap();
	assert!(cell.supports[0].len() > 1);
	assert_eq!(exact.nodes()[0].canonical_optimal_action, 1);
	assert!(exact.nodes()[0].optimal_action_mask.count_ones() > 1);
	let mut stored_work = Work::new(deadline);
	let stored = verify_stored(&cell, &cell.parent_head_f64_le(), &mut stored_work).unwrap();
	let mut certificate_work = Work::new(deadline);
	let result = certify_initial_attainment(&cell, &stored, &mut certificate_work).unwrap();
	let identity = serde_json::to_value(result.identity()).unwrap();
	assert_eq!(identity["attains_bound_fixed_b_initial_upper"], true);
	assert_eq!(
		identity["attained_initial_value"],
		serde_json::to_value(&exact.nodes()[0].upper_value).unwrap()
	);
	assert_eq!(
		identity["parent_initial_value"],
		identity["attained_initial_value"]
	);
	assert_eq!(identity["canonical_support_nodes"], cell.supports[0].len());
	assert_eq!(
		identity["complete_positive_edges_checked"],
		graph.work().positive_edges
	);
	for flag in [
		"all_states_optimality_proved",
		"original_numpy_parity_authenticated",
		"external_source_owner_authenticated",
		"global_q147_minimum_edit_proved",
		"global_ndu_optimum_proved",
		"model_write_authority_granted",
		"production_adoption_eligible",
	] {
		assert_eq!(identity[flag], false);
	}
	for counter in [
		"exact_operations_attempted",
		"candidate_q_readout_contexts_attempted",
		"candidate_f64_products_attempted",
		"candidate_f64_additions_attempted",
	] {
		assert_eq!(certificate_work.count(counter), 0);
	}
	assert_eq!(certificate_work.count("initial_attainment_completed"), 1);
	let mut failures = Vec::new();

	// A real second opaque graph/cell has a different parent checkpoint identity.
	let mut foreign_params = crate::cell_tests::fixture(0.);
	let mut foreign_model: Value = serde_json::from_str(&foreign_params.checkpoint_json).unwrap();
	foreign_model["fit"] = json!(23);
	foreign_params.checkpoint_json = serde_json::to_string(&foreign_model).unwrap();
	foreign_params.expected_checkpoint_sha256 = sha(foreign_params.checkpoint_json.as_bytes());
	let foreign_graph = generate_until(&foreign_params, deadline).unwrap();
	let foreign_exact = evaluate_until(&foreign_graph, deadline).unwrap();
	let mut foreign_derive = Work::new(deadline);
	let foreign_cell = derive(
		&[(&foreign_graph, &foreign_exact)],
		foreign_params.checkpoint_json.as_bytes(),
		&mut foreign_derive,
	)
	.unwrap();
	let mut failed = Work::new(deadline);
	assert!(certify_initial_attainment(&foreign_cell, &stored, &mut failed).is_err());
	assert_eq!(failed.count("initial_attainment_completed"), 0);
	failures.push(json!({"case":"stored-evidence-from-another-real-parent", "work":failed}));

	// The complete source edges, not a caller's truncated witness, define reachability.
	let mut missing = cell.supports[0].clone();
	missing.pop();
	let mut failed = Work::new(deadline);
	assert!(audit_support(&graph, &exact, &missing, &mut failed).is_err());
	assert!(failed.count("attainment_canonical_support_edges_checked") > 0);
	failures.push(json!({"case":"positive-successor-omitted-from-support", "work":failed}));
	let mut duplicate = cell.supports[0].clone();
	duplicate.push(0);
	let mut failed = Work::new(deadline);
	assert!(audit_support(&graph, &exact, &duplicate, &mut failed).is_err());
	failures.push(json!({"case":"duplicate-or-extra-support-entry", "work":failed}));

	let mut failed = Work::new(Instant::now());
	assert!(certify_initial_attainment(&cell, &stored, &mut failed).is_err());
	assert_eq!(failed.count("initial_attainment_attempted"), 1);
	assert_eq!(failed.count("initial_attainment_completed"), 0);
	failures.push(json!({"case":"deadline-before-admission", "work":failed}));
	let mut failed = Work::new(deadline);
	let total = certificate_work.count("canonical_stream_bytes_attempted") as usize;
	failed
		.lower_caps(Caps {
			canonical_stream_bytes: total - 1,
			..Caps::default()
		})
		.unwrap();
	assert!(certify_initial_attainment(&cell, &stored, &mut failed).is_err());
	assert_eq!(
		failed.count("attainment_nodes_checked"),
		graph.nodes().len() as u64
	);
	assert_eq!(failed.count("initial_attainment_completed"), 0);
	failures
		.push(json!({"case":"final-receipt-byte-budget-no-partial-certificate", "work":failed}));

	let record = json!({
		"schema":"hepta.public-initial-attainment-controls.v1",
		"identity":identity, "evidence_sha256":result.evidence_sha256(),
		"certificate_work":certificate_work, "failures":failures,
		"source_fixture_graph_work":[graph.work(),foreign_graph.work()],
		"source_fixture_envelope_work":[exact.work(),foreign_exact.work()],
		"source_fixture_cell_work":[derive_work,foreign_derive], "stored_fixture_work":stored_work,
		"fixture_hidden_contexts":graph.work().hidden_forwards+foreign_graph.work().hidden_forwards,
		"fixture_original_head_contexts":graph.work().head_forwards+foreign_graph.work().head_forwards,
		"fixture_stored_q_readout_contexts":cell.supports[0].len(),
		"fixture_graphs":2,"fixture_envelope_DPs":2,
		"certificate_hidden_or_head_forwards":0,"certificate_value_DPs":0,
		"certificate_exact_arithmetic_operations":0,"optimizer_calls":0,
		"original_checkpoint_calls":0,"weight_writes":0,"production_adoption":false,
	});
	let raw = serde_json::to_vec_pretty(&record).unwrap();
	assert!(raw.len() <= 64 * 1024);
	if let Ok(path) = std::env::var("ATTAINMENT_CONTROL_OUT") {
		let mut file = OpenOptions::new()
			.create_new(true)
			.write(true)
			.open(path)
			.unwrap();
		file.write_all(&raw).unwrap();
		file.sync_all().unwrap();
	}
	println!(
		"ATTAINMENT_PUBLIC_CONTROL {}",
		serde_json::to_string(&json!({
			"bytes":raw.len(),"sha256":sha(&raw),"fixture_graphs":2,
			"fixture_hidden_contexts":graph.work().hidden_forwards+foreign_graph.work().hidden_forwards,
			"fixture_original_head_contexts":graph.work().head_forwards+foreign_graph.work().head_forwards,
			"fixture_stored_q_readout_contexts":cell.supports[0].len(),
			"certificate_forwards_or_value_DPs":0,"original_checkpoint_calls":0,
			"all_controls_passed":true,"production_adoption":false
		}))
		.unwrap()
	);
}
