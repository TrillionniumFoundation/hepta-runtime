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
//! Manufactured source-derived replay, exact-byte bindings and refusal controls; no original checkpoints.
use super::*;
use flate2::{Compression, GzBuilder};
use hepta_renewal_exact_envelope_research::{
	complete_graph::{generate, GraphParams, GRAPH_PROFILE},
	exact_envelope::evaluate,
};
use hepta_renewal_single_bias_research::{derive, sweep, verify, Action, Work as PlanWork};
use serde_json::json;
use std::io::Write;

fn fixture() -> GraphParams {
	let coordinates: Vec<f64> = (1..32)
		.map(|i| -1. + i as f64 / 16.)
		.chain([-1., 1.])
		.collect();
	let identity: Vec<Vec<f64>> = (0..33)
		.map(|i| (0..33).map(|j| if i == j { 1. } else { 0. }).collect())
		.collect();
	let mut w2 = vec![vec![0.; 48]; 4];
	w2[0][0] = 1.;
	let model = json!({
		"schema":"joint-policy-v1","family":"renewal","fit":11,
		"public_dimensions":43,"head_dimensions":[85,48,4],"n_grid":31,
		"coordinates":coordinates,"confusion":[[0.75,0.25],[0.25,0.75]],
		"network":{"w1":vec![vec![0.;85];48],"b1":vec![0.;48],
			"w2":w2,"b2":[-0.25,0.25,-0.5,-0.0]},
		"core":{"kind":"full_distribution_ctmc",
			"tables":[{"dt":1.,"drive":0,"matrix":identity}],
			"generators":null,"raw":null,"physical":null,"optimizer_constraint":null},
		"nominal_raw":null,"parameter_count":0,
		"target":"sign(X_deadline6)>0, including early submit; learned belief is not privileged posterior",
		"bank_semantics":"no-new-observation predictive state probability at next boundary, two boundaries and deadline6; thresholds normalized(-.5,0,.5), strict>; actual scheduled future drives and durations"
	});
	let public = json!({
		"schema":"joint-current-at-due-fixed-deadline-v1","id":"handoff-public-synthetic",
		"deadline":6,"target_tick":6,"initial_budget":3,
		"duration":vec![1.;6],"drive":vec![0;6],"reliability":vec![1.;6],
		"read_price":vec![1.;6],"read_delay":vec![1;6],
		"latency_price":0.,"repair_price":0.,"failure_probability":1.,"prior_distance":0.375,
		"packets":vec!["unused";6],"packet_sha256":vec!["0".repeat(64);6]
	});
	let checkpoint_json = serde_json::to_string(&model).unwrap();
	let public_json = serde_json::to_string(&public).unwrap();
	GraphParams {
		profile: GRAPH_PROFILE.into(),
		expected_checkpoint_sha256: digest(checkpoint_json.as_bytes()),
		expected_public_sha256: digest(public_json.as_bytes()),
		checkpoint_json,
		public_json,
	}
}

fn gzip(raw: &[u8], mtime: u32) -> Vec<u8> {
	let mut out = GzBuilder::new()
		.mtime(mtime)
		.operating_system(255)
		.write(Vec::new(), Compression::new(6));
	out.write_all(raw).unwrap();
	out.finish().unwrap()
}

#[test]
fn actual_opaque_replay_materializes_negative_zero_and_refuses_other_source_layers() {
	let params = fixture();
	let graph = generate(&params).unwrap();
	let envelope = evaluate(&graph).unwrap();
	let mut prior = PlanWork::new(Instant::now() + Duration::from_secs(60));
	let program = derive(
		&[(&graph, &envelope)],
		params.checkpoint_json.as_bytes(),
		Action::Read,
		&[1.],
		&mut prior,
	)
	.unwrap();
	let plan = sweep(&program, &mut prior).unwrap();
	let replay = verify(&program, &plan, &mut prior).unwrap();
	assert_eq!(replay.plan().selected_bias().to_bits(), (-0_f64).to_bits());
	let mut work = Work::new(Instant::now() + Duration::from_secs(10));
	let original = params.checkpoint_json.as_bytes();
	let made = words::materialize(original, &replay, &mut work).unwrap();
	assert_eq!(&made.q147[97 * 8..98 * 8], &(-0_f64).to_le_bytes());
	assert_eq!(made.q147.len(), 1176);
	let model: Value = serde_json::from_slice(original).unwrap();
	let mut expected: Vec<u8> = Vec::new();
	for row in 0..3 {
		for v in model["network"]["w2"][row].as_array().unwrap() {
			expected.extend_from_slice(&v.as_f64().unwrap().to_le_bytes());
		}
		expected.extend_from_slice(&model["network"]["b2"][row].as_f64().unwrap().to_le_bytes());
	}
	assert_ne!(expected, made.q147);
	expected[97 * 8..98 * 8].copy_from_slice(&(-0_f64).to_le_bytes());
	assert_eq!(expected, made.q147);
	let mut changed_spelling = original.to_vec();
	changed_spelling.push(b' ');
	assert!(words::materialize(&changed_spelling, &replay, &mut work).is_err());
	let first = gzip(original, 0);
	let second = gzip(original, 1);
	assert_ne!(digest(&first), digest(&second));
	assert_eq!(
		words::decode(&first).unwrap(),
		words::decode(&second).unwrap()
	);
	for raw in [&first, &second] {
		let mut refused = Work::new(Instant::now() + Duration::from_secs(10));
		let error = match prepare_verified(raw, &replay, &mut refused) {
			Ok(_) => panic!("a manufactured replay must not authenticate an original gzip"),
			Err(error) => error,
		};
		assert!(error
			.to_string()
			.contains("only the five fixed original complete gzip"));
		assert_eq!(refused.attempted("complete_original_authentication"), 1);
		assert_eq!(refused.attempted("bounded_original_json_decode"), 0);
	}
	let mut expired = Work::new(Instant::now());
	assert!(words::materialize(original, &replay, &mut expired).is_err());
	assert_eq!(expired.attempted("opaque_plan_portable_encoding"), 0);
	println!(
		"TYPED_PLAN_HANDOFF_PROOF {}",
		json!({
			"manufactured_source":true,"actual_original_checkpoint_calls":0,
			"actual_source_graph_generations":1,"source_graph_work":graph.work(),
			"exact_envelope_work":envelope.work(),"prior_bias_work":prior,
			"actual_opaque_verify_called":true,"one_changed_bias_exact_negative_zero":true,
			"raw_json_byte_spelling_bound":true,"same_json_different_gzip_not_authorized":true,
			"private_materializer_only_positive":true,
			"public_original_positive_exercised":false,
			"full_candidate_gzip_from_verified_real_plan_exercised":false,
			"handoff_work":work,"handoff_elapsed_seconds":work.elapsed_seconds(),
			"runtime_owner_authenticated":false,"quality_verified":false,"promotion":false
		})
	);
}

#[test]
fn exact_word_decoder_preserves_subnormal_and_rejects_nonfinite_or_unsafe_numeric_json() {
	assert_eq!(
		words::word(&json!("0000000000000080")).unwrap(),
		(-0_f64).to_le_bytes()
	);
	assert_eq!(
		words::word(&json!("0100000000000000")).unwrap(),
		1_u64.to_le_bytes()
	);
	assert_eq!(
		words::word(&json!("ffffffffffffef7f")).unwrap(),
		f64::MAX.to_le_bytes()
	);
	for value in [
		json!("000000000000f07f"),
		json!("010000000000f07f"),
		json!("000000000000F07f"),
		json!(9223372036854775808_u64),
		json!("0"),
		json!("gg00000000000000"),
	] {
		assert!(words::word(&value).is_err());
	}
}
