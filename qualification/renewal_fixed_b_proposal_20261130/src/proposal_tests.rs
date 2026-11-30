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
//! Public full-source controls for optimizer-to-stored-candidate composition.
use super::*;
use cell::envelope::{
	complete_graph::{GRAPH_PROFILE, GraphParams, generate_until},
	exact_envelope::evaluate_until,
};
use serde_json::{Value, json};
use std::fs::OpenOptions;
use std::io::Write;

fn work() -> ProposalWork {
	ProposalWork::new(Instant::now() + Duration::from_secs(60))
}
fn raw(values: &[f64]) -> Vec<u8> {
	values.iter().flat_map(|x| x.to_le_bytes()).collect()
}
fn emit(name: &str, value: Value) {
	if let Ok(root) = std::env::var("PROPOSAL_CONTROL_ROOT") {
		let encoded = serde_json::to_vec_pretty(&value).unwrap();
		assert!(encoded.len() <= 64 * 1024);
		let path = std::path::Path::new(&root).join(name);
		let mut file = OpenOptions::new()
			.write(true)
			.create_new(true)
			.open(path)
			.unwrap();
		file.write_all(&encoded).unwrap();
		file.sync_all().unwrap();
		println!(
			"PROPOSAL_CONTROL {}",
			serde_json::to_string(&json!({
				"name":name,"bytes":encoded.len(),"sha256":sha(&encoded)
			}))
			.unwrap()
		);
	}
}

#[test]
fn finite_rhs_guard_and_preallocation_limits_are_fail_closed() {
	for value in [-1e100, -1., -0., 0., 1e-30, 1., 1e100] {
		let after = proposal::guarded_rhs(value).unwrap();
		assert!(after.is_finite() && after > value);
	}
	for value in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, f64::MAX] {
		assert!(proposal::guarded_rhs(value).is_err());
	}
	assert_eq!(proposal::dense_bytes(1, &Caps::default()).unwrap(), 149 * 8);
	assert!(proposal::dense_bytes(MAX_PROPOSAL_ROWS + 1, &Caps::default()).is_err());
	assert!(
		proposal::dense_bytes(
			1,
			&Caps {
				dense_input_bytes: 149 * 8 - 1,
				..Caps::default()
			}
		)
		.is_err()
	);
	assert_eq!(proposal::dense_bytes(0, &Caps::default()).unwrap(), 0);
	let mut attempt = work();
	assert!(
		attempt
			.lower_caps(Caps {
				rows: MAX_PROPOSAL_ROWS + 1,
				..Caps::default()
			})
			.is_err()
	);
}

#[test]
fn final_words_preserve_keep_signs_and_belief_and_refuse_nonfinite() {
	let mut parent = [0.; 196];
	parent[0] = -0.;
	parent[147] = -0.;
	parent[195] = 0.25;
	let before = raw(&parent);
	let mut attempt = work();
	let (keep, changed) = proposal::serialize(&before, &[-0.; 147], &mut attempt).unwrap();
	assert_eq!(keep, before);
	assert_eq!(changed, 0);
	assert_eq!(attempt.count("candidate_f64_additions_attempted"), 0);
	let mut point = [0.; 147];
	point[48] = 0.125;
	let (edited, changed) = proposal::serialize(&before, &point, &mut attempt).unwrap();
	assert_eq!(changed, 1);
	assert_eq!(&edited[147 * 8..], &before[147 * 8..]);
	assert_eq!(&edited[48 * 8..49 * 8], &0.125_f64.to_le_bytes());
	for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
		point[0] = bad;
		assert!(proposal::serialize(&before, &point, &mut work()).is_err());
	}
	parent[0] = f64::MAX;
	point[0] = f64::MAX;
	assert!(proposal::serialize(&raw(&parent), &point, &mut work()).is_err());
}

fn fixture(outside_ball: bool) -> GraphParams {
	let coordinates: Vec<f64> = (1..32)
		.map(|i| -1. + i as f64 / 16.)
		.chain([-1., 1.])
		.collect();
	let matrix: Vec<Vec<f64>> = (0..33)
		.map(|i| (0..33).map(|j| if i == j { 1. } else { 0. }).collect())
		.collect();
	let mut hidden_bias = vec![0.; 48];
	hidden_bias[0] = 0.5;
	let weights: Vec<Vec<f64>> = [0.02, 0.03, 0.04, 0.01]
		.into_iter()
		.map(|x| {
			let mut row = vec![0.; 48];
			row[0] = x;
			row
		})
		.collect();
	let biases = if outside_ball {
		[1., 0., 0., 0.]
	} else {
		[0.25, -0.1, 0.05, 0.4]
	};
	let model = json!({
		"schema":"joint-policy-v1","family":"renewal","fit":11,
		"public_dimensions":43,"head_dimensions":[85,48,4],"n_grid":31,
		"coordinates":coordinates,"confusion":[[0.75,0.25],[0.25,0.75]],
		"network":{"w1":vec![vec![0.;85];48],"b1":hidden_bias,"w2":weights,"b2":biases},
		"core":{"kind":"full_distribution_ctmc","tables":[{"dt":1.,"drive":0,"matrix":matrix}],
			"generators":null,"raw":null,"physical":null,"optimizer_constraint":null},
		"nominal_raw":null,"parameter_count":0,
		"target":"sign(X_deadline6)>0, including early submit; learned belief is not privileged posterior",
		"bank_semantics":"no-new-observation predictive state probability at next boundary, two boundaries and deadline6; thresholds normalized(-.5,0,.5), strict>; actual scheduled future drives and durations"
	});
	let public = json!({
		"schema":"joint-current-at-due-fixed-deadline-v1","id":"public-native-proposal",
		"deadline":6,"target_tick":6,"initial_budget":3,
		"duration":vec![1.;6],"drive":vec![0;6],"reliability":vec![0.5;6],
		"read_price":vec![0.;6],"read_delay":vec![2;6],"latency_price":0.125,
		"repair_price":0.,"failure_probability":1.,"prior_distance":0.375,
		"packets":vec!["unused";6],"packet_sha256":vec!["0".repeat(64);6]
	});
	let checkpoint_json = serde_json::to_string(&model).unwrap();
	let public_json = serde_json::to_string(&public).unwrap();
	GraphParams {
		profile: GRAPH_PROFILE.into(),
		expected_checkpoint_sha256: sha(checkpoint_json.as_bytes()),
		expected_public_sha256: sha(public_json.as_bytes()),
		checkpoint_json,
		public_json,
	}
}

#[test]
fn opaque_source_solver_and_exact_stored_gate_return_only_a_research_candidate() {
	let deadline = Instant::now() + Duration::from_secs(60);
	let params = fixture(false);
	let graph = generate_until(&params, deadline).unwrap();
	let envelope = evaluate_until(&graph, deadline).unwrap();
	let mut derivation = cell::Work::new(deadline);
	let derived = cell::derive(
		&[(&graph, &envelope)],
		params.checkpoint_json.as_bytes(),
		&mut derivation,
	)
	.unwrap();
	let mut accepted = ProposalWork::new(deadline);
	let candidate = generate(&derived, &mut accepted).unwrap();
	assert_eq!(accepted.count("numerical_solver_calls_attempted"), 1);
	assert_eq!(accepted.count("proposal_completed"), 1);
	assert!(candidate.identity.changed_q147_words > 0);
	assert!(
		candidate
			.identity
			.final_exact_and_observed_stored_gates_passed
	);
	assert!(!candidate.identity.global_q147_minimum_edit_proved);
	assert!(!candidate.identity.model_write_authority_granted);
	assert!(!candidate.identity.external_source_owner_authenticated);
	assert!(!candidate.identity.original_numpy_parity_authenticated);
	assert_eq!(
		&candidate.head196_f64_le()[147 * 8..],
		&derived.parent_head_f64_le()[147 * 8..]
	);
	assert_eq!(
		candidate.identity.candidate_head196_f64_le_sha256,
		sha(candidate.head196_f64_le())
	);
	assert_eq!(
		candidate.identity.stored_feasible_evidence_sha256,
		candidate.stored_evidence().evidence_sha256()
	);
	assert!(generate(&derived, &mut accepted).is_err());
	assert_eq!(accepted.count("numerical_solver_calls_attempted"), 1);
	let mut capped = ProposalWork::new(deadline);
	capped
		.lower_caps(Caps {
			rows: 0,
			..Caps::default()
		})
		.unwrap();
	assert!(generate(&derived, &mut capped).is_err());
	assert_eq!(capped.count("numerical_solver_calls_attempted"), 0);
	assert_eq!(capped.count("proposal_completed"), 0);
	let mut expired = ProposalWork::new(Instant::now());
	assert!(generate(&derived, &mut expired).is_err());
	assert_eq!(expired.count("numerical_solver_calls_attempted"), 0);
	emit(
		"ACCEPTED_PUBLIC.json",
		json!({
			"schema":"hepta.public-opaque-q147-proposal.v1","kind":"accepted-public-source",
			"identity":candidate.identity(), "stored":candidate.stored_evidence().identity(),
			"evidence_sha256":candidate.evidence_sha256(),"cell":derived.identity(),
			"graph_work":graph.work(),"envelope_work":envelope.work(),"derive_work":derivation,
			"proposal_work":accepted.as_json(),"cap_refusal":capped.as_json(),"expired":expired.as_json(),
			"original_checkpoints":0,"new_optimizer_calls":1,"new_hidden_forwards":graph.work().hidden_forwards,
			"new_original_head_forwards":graph.work().head_forwards,"quality_or_owner_qualification":false
		}),
	);
}

#[test]
fn numerical_success_outside_original_ball_is_not_a_feasibility_certificate() {
	let deadline = Instant::now() + Duration::from_secs(60);
	let params = fixture(true);
	let graph = generate_until(&params, deadline).unwrap();
	let envelope = evaluate_until(&graph, deadline).unwrap();
	let mut derivation = cell::Work::new(deadline);
	let derived = cell::derive(
		&[(&graph, &envelope)],
		params.checkpoint_json.as_bytes(),
		&mut derivation,
	)
	.unwrap();
	let mut rejected = ProposalWork::new(deadline);
	let error = generate(&derived, &mut rejected).err().unwrap().to_string();
	assert!(error.contains("ball"), "{error}");
	assert_eq!(rejected.count("numerical_solver_calls_returned"), 1);
	assert_eq!(rejected.count("proposal_completed"), 0);
	assert!(rejected.candidate_prefix().is_some());
	assert_eq!(
		rejected
			.exact
			.count("candidate_q_readout_contexts_attempted"),
		0
	);
	emit(
		"REJECTED_PUBLIC.json",
		json!({
			"schema":"hepta.public-opaque-q147-proposal.v1","kind":"numeric-success-exact-ball-refusal",
			"cell":derived.identity(),"graph_work":graph.work(),"envelope_work":envelope.work(),
			"derive_work":derivation,"proposal_work":rejected.as_json(),"error":error,
			"original_checkpoints":0,"new_optimizer_calls":1,"new_hidden_forwards":graph.work().hidden_forwards,
			"new_original_head_forwards":graph.work().head_forwards,"certificate_returned":false,
			"quality_or_owner_qualification":false
		}),
	);
}
