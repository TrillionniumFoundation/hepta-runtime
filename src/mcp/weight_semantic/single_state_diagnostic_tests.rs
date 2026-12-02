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
//! Public one-state controls only. No actual source or graph construction.
use super::super::super::initial;
use super::super::{GraphParams, GRAPH_PROFILE};
use super::*;

fn fixture() -> GraphParams {
	let coordinates: Vec<f64> = (1..32)
		.map(|i| -1. + i as f64 / 16.)
		.chain([-1., 1.])
		.collect();
	let identity: Vec<Vec<f64>> = (0..33)
		.map(|i| (0..33).map(|j| if i == j { 1. } else { 0. }).collect())
		.collect();
	let model = json!({
		"schema": "joint-policy-v1", "family": "renewal", "fit": 11,
		"public_dimensions": 43, "head_dimensions": [85, 48, 4], "n_grid": 31,
		"coordinates": coordinates, "confusion": [[0.75, 0.25], [0.25, 0.75]],
		"network": {
			"w1": vec![vec![0.; 85]; 48], "b1": vec![0.; 48],
			"w2": vec![vec![0.; 48]; 4], "b2": vec![0.; 4]
		},
		"core": {
			"kind": "full_distribution_ctmc",
			"tables": [{"dt": 1., "drive": 0, "matrix": identity}],
			"generators": null, "raw": null, "physical": null,
			"optimizer_constraint": null
		},
		"nominal_raw": null, "parameter_count": 0,
		"target": super::super::super::TARGET, "bank_semantics": super::super::super::BANK
	});
	let public = json!({
		"schema": super::super::super::TASK, "id": "complete-public-synthetic",
		"deadline": 6, "target_tick": 6, "initial_budget": 3,
		"duration": vec![1.; 6], "drive": vec![0; 6],
		"reliability": vec![1.; 6], "read_price": vec![0.; 6],
		"read_delay": vec![1; 6], "latency_price": 0., "repair_price": 0.,
		"failure_probability": 0., "prior_distance": 0.375,
		"packets": vec!["unused"; 6], "packet_sha256": vec!["0".repeat(64); 6]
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
fn single_state_trace_uses_original_readout_and_counts_extra_pass() {
	let mut params = fixture();
	let mut model: Value = serde_json::from_str(&params.checkpoint_json).unwrap();
	model["network"]["w1"][0][42] = json!(2.);
	model["network"]["b1"][0] = json!(-0.25);
	model["network"]["w2"][0][0] = json!(0.5);
	model["network"]["b2"][0] = json!(0.125);
	params.checkpoint_json = serde_json::to_string(&model).unwrap();
	let mut engine = Engine::new(
		serde_json::from_str(&params.checkpoint_json).unwrap(),
		serde_json::from_str(&params.public_json).unwrap(),
		Instant::now() + Duration::from_secs(10),
	)
	.unwrap();
	let result = trace(&mut engine, &initial()).unwrap();
	assert_eq!(result.input_f64_le_hex.len(), 85);
	assert_eq!(result.input_f64_le_hex[42], hex(&0.375_f64.to_le_bytes()));
	assert_eq!(result.pre_tanh_f64_le_hex[0], hex(&0.5_f64.to_le_bytes()));
	assert_eq!(
		result.hidden_f64_le_hex[0],
		hex(&0.5_f64.tanh().to_le_bytes())
	);
	assert_eq!(result.hidden_f64_le_hex[48], hex(&1.0_f64.to_le_bytes()));
	assert_eq!(
		result.scores_f64_le_hex[1],
		hex(&(0.5 * 0.5_f64.tanh() + 0.125).to_le_bytes())
	);
	assert!(result.readout_hidden_equals_same_z_tanh);
	assert_eq!(result.mass_cache_states, 1);
	assert!(engine.values.is_empty() && engine.teacher_representatives.is_empty());
	println!(
		"ONE_STATE_PUBLIC_CONTROL {}",
		json!({
			"source_readout_hidden_rows": 1, "source_readout_head_rows": 1,
			"additional_feature_passes": 1, "additional_affine_rows": 1,
			"additional_same_z_host_tanh_words": 48, "total_hidden_equivalent_rows": 2,
			"graph_constructions": 0, "dynamic_programs": 0, "real_checkpoint_rows": 0
		})
	);
}

#[test]
fn fixed_source_gate_rejects_unbound_dump_and_extra_request_fields() {
	let request = Request {
		profile: PROFILE.into(),
		checkpoint_json: "{}".into(),
		public_json: "{}".into(),
		original_native_json: "{}".into(),
	};
	assert!(diagnose(&request, Instant::now() + Duration::from_secs(10))
		.unwrap_err()
		.to_string()
		.contains("before decoding"));
	assert!(diagnose(&request, Instant::now()).is_err());
	assert!(serde_json::from_value::<Request>(json!({
		"profile": PROFILE, "checkpoint_json": "{}", "public_json": "{}",
		"original_native_json": "{}", "state": "caller-selected"
	}))
	.is_err());
	assert!(words(&[f64::NAN]).is_err());
	assert!(words(&[f64::INFINITY]).is_err());
	assert_ne!(words(&[-0.]).unwrap(), words(&[0.]).unwrap());
}

#[test]
fn unique_full_state_binding_preserves_exact_original_words() {
	let state = initial();
	let key = sha(&state_bits(&state));
	let hidden = [vec![0.; 48], vec![1.]].concat();
	let node = json!({"state": state, "state_bits_sha256": key, "hidden": hidden});
	let mut nodes = vec![Value::Null; 437];
	nodes[7] = node.clone();
	let old = json!({"graph":{"nodes":nodes}});
	let (recovered, hidden) = selected_node(&old, &key).unwrap();
	assert_eq!(state_bits(&recovered), state_bits(&initial()));
	assert_eq!(hidden.len(), 49);
	let mut duplicate = old.clone();
	duplicate["graph"]["nodes"][8] = node;
	assert!(selected_node(&duplicate, &key).is_err());
	let mut changed = old;
	changed["graph"]["nodes"][7]["state"]["charges"] = json!(-0.);
	assert!(selected_node(&changed, &key).is_err());
}
