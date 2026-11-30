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
//! Fixed original Renewal sources only. This is an authenticator, not a plan or write grant.
use anyhow::{ensure, Context, Result};
use flate2::bufread::GzDecoder;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::Read;

pub(super) const ORIGINAL_PROTOCOL_BYTES: usize = 412_929;
pub(super) const ORIGINAL_PROTOCOL_SHA: &str =
	"adca7eed0c7dc63a5d884fc44f8e8431d7dae56eb44d0566d522eb8dae405d10";
const MODELS: [(u32, usize, &str); 5] = [
	(
		11,
		172_526,
		"fd4e8104066879320811d8276eb96ff524fcb224f80aab4dd20dacb4a9d628e9",
	),
	(
		23,
		172_558,
		"2037bf93f45bf19cd27f73201e57bedc41ddea08243728eaa466d8f7e3555693",
	),
	(
		37,
		172_564,
		"1f4a3be85213f3fc221187dcb16308d033d033cccf48c86da7fec703e7bfb774",
	),
	(
		53,
		172_562,
		"b412cd6743563caaa57d66399c46afdd7394bfd4fe4c964a84e221b3c23ffd24",
	),
	(
		71,
		172_492,
		"8420c224f35255dfba2e30dbbd59947fe3e64281473877d9d47869bef995df6f",
	),
];
const MAX_MODEL: usize = 1024 * 1024;
const MAX_GRAPH: usize = 16 * 1024 * 1024;

fn hash(bytes: &[u8]) -> String {
	Sha256::digest(bytes)
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect()
}

/// No Deserialize or public constructor. Source hashes are fixed by this implementation.
pub(super) struct Authenticated {
	checkpoint_gzip: Vec<u8>,
	checkpoint_json: String,
	public_json: String,
	binding: Value,
	tensors: Value,
	semantics: Value,
}

impl Authenticated {
	#[cfg(test)]
	pub(super) fn fixture() -> Self {
		let checkpoint_gzip = crate::mcp::weight_renewal_q147::tests::fixture_gzip();
		let checkpoint_json =
			String::from_utf8(gunzip(&checkpoint_gzip, MAX_MODEL).unwrap()).unwrap();
		let model: Value = serde_json::from_str(&checkpoint_json).unwrap();
		let public_json = serde_json::to_string(&json!({
			"schema":"joint-current-at-due-fixed-deadline-v1","id":"native-owned-public-fixture",
			"deadline":6,"target_tick":6,"initial_budget":3,
			"duration":vec![1.0;6],"drive":vec![0;6],"reliability":vec![1.0;6],
			"read_price":vec![1.0;6],"read_delay":vec![1;6],
			"latency_price":0.0,"repair_price":0.0,"failure_probability":1.0,
			"prior_distance":0.375,"packets":vec!["unused";6],"packet_sha256":vec!["0".repeat(64);6]
		}))
		.unwrap();
		let binding = json!({
			"protocol_sha256":hash(b"manufactured protocol only"),
			"fit":11,"checkpoint_gzip_sha256":hash(&checkpoint_gzip),
			"checkpoint_gzip_bytes":checkpoint_gzip.len(),
			"graph_gzip_sha256":hash(public_json.as_bytes()),
			"gen_list_index":0,"world_index":0,"manufactured_fixture":true
		});
		Self {
			checkpoint_gzip,
			checkpoint_json,
			public_json,
			binding,
			tensors: tensor_description(&model, 11).unwrap(),
			semantics: json!({"manufactured_fixture":true}),
		}
	}
	pub(super) fn original_gzip(&self) -> &[u8] {
		&self.checkpoint_gzip
	}
	pub(super) fn checkpoint_json(&self) -> &str {
		&self.checkpoint_json
	}
	pub(super) fn public_json(&self) -> &str {
		&self.public_json
	}
	pub(super) fn receipt(&self) -> Value {
		json!({
			"schema":"hepta.renewal.fixed-original-source.v1",
			"original":self.binding,
			"decoded_sources":{
				"checkpoint_json_sha256":hash(self.checkpoint_json.as_bytes()),
				"checkpoint_json_bytes":self.checkpoint_json.len(),
				"public_json_sha256":hash(self.public_json.as_bytes()),
				"public_json_bytes":self.public_json.len(),
				"public_encoding":"Rust serde_json float-roundtrip encoding of authenticated original graph.public",
				"original_python_public_encoding_byte_equality_verified":false
			},
			"tensors":self.tensors,
			"source_semantics":self.semantics,
			"graph_scope":"one fixed original GEN list index0, not the full32-world cohort",
			"caller_h_scores_actions_targets_or_upper_bounds_accepted":false,
			"source_only":true,
			"graph_generated":false,"hidden_forwards":0,"head_forwards":0,
			"exact_envelopes":0,"bias_sweeps":0,"gradient_calls":0,
			"native_numpy_numerical_parity_verified":false,
			"quality_verified":false,"weight_write_authority":false,
			"production_adoption":false
		})
	}
}

fn gunzip(raw: &[u8], cap: usize) -> Result<Vec<u8>> {
	let mut decoder = GzDecoder::new(raw);
	let mut decoded = Vec::new();
	decoder
		.by_ref()
		.take((cap + 1) as u64)
		.read_to_end(&mut decoded)?;
	ensure!(decoded.len() <= cap, "fixed original decoded byte cap");
	ensure!(
		decoder.get_ref().is_empty(),
		"only one complete original gzip member is allowed"
	);
	Ok(decoded)
}

fn words(values: &Value, count: usize, output: &mut Vec<u8>) -> Result<()> {
	let values = values.as_array().context("fixed original numeric vector")?;
	ensure!(values.len() == count, "fixed original vector width");
	for value in values {
		let value = value.as_f64().context("fixed original F64 word")?;
		ensure!(
			value.is_finite() && value.abs() <= 1e6,
			"fixed original finite parameter range"
		);
		output.extend_from_slice(&value.to_le_bytes());
	}
	Ok(())
}

fn tensor_description(model: &Value, fit: u32) -> Result<Value> {
	ensure!(
		model["schema"] == "joint-policy-v1"
			&& model["family"] == "renewal"
			&& model["fit"] == fit
			&& model["public_dimensions"] == 43
			&& model["head_dimensions"] == json!([85, 48, 4])
			&& model["n_grid"] == 31
			&& model["core"]["kind"] == "full_distribution_ctmc",
		"fixed original model profile differs"
	);
	let network = &model["network"];
	let w1 = network["w1"]
		.as_array()
		.context("original encoder matrix")?;
	let w2 = network["w2"]
		.as_array()
		.context("original readout matrix")?;
	let b2 = network["b2"].as_array().context("original readout bias")?;
	ensure!(
		w1.len() == 48 && w2.len() == 4 && b2.len() == 4,
		"original tensor rows"
	);
	let mut encoder = Vec::with_capacity((48 * 85 + 48) * 8);
	for row in w1 {
		words(row, 85, &mut encoder)?;
	}
	words(&network["b1"], 48, &mut encoder)?;
	let mut head = Vec::with_capacity(196 * 8);
	for (row, bias) in w2.iter().zip(b2) {
		words(row, 48, &mut head)?;
		words(&Value::Array(vec![bias.clone()]), 1, &mut head)?;
	}
	Ok(json!({
		"numeric_encoding":"exact represented F64 little-endian words; no binary64 JSON integer words",
		"encoder":{"w1_shape":[48,85],"b1_shape":[48],"payload_order":"row-major w1 then b1",
			"payload_sha256":hash(&encoder),"executed":false},
		"readout":{"w2_shape":[4,48],"b2_shape":[4],"logical_shape":[4,49],
			"payload_order":"each row's48 weights then its original bias",
			"head196_f64_le_sha256":hash(&head),
			"continuation_q147_f64_le_sha256":hash(&head[..147*8]),
			"belief49_f64_le_sha256":hash(&head[147*8..]),
			"continuation_rows":["wait","read","repair"],"belief_row":3,
			"hidden_bias_coordinate":48,"hidden_bias_value":1.0,
			"raw_parameter_words_returned":false,"executed":false},
		"other_model_fields":"authenticated by complete compressed original file identity; no mutation permitted"
	}))
}

fn selected_graph(protocol: &Value, fit: u32, model_sha: &str) -> Result<Value> {
	ensure!(
		protocol["fit_ids"] == json!([11, 23, 37, 53, 71]),
		"original five-parent protocol"
	);
	let spec = &protocol["fits"][fit.to_string()];
	ensure!(
		spec["model"]["sha256"] == model_sha,
		"original protocol model binding"
	);
	let graphs = spec["graphs"]
		.as_array()
		.context("original GEN graph list")?;
	ensure!(graphs.len() == 32, "original complete GEN list length");
	let first = &graphs[0];
	ensure!(
		first["world_index"].as_u64().is_some()
			&& first["graph"]["path"].as_str().is_some()
			&& first["graph"]["sha256"].as_str().is_some()
			&& first["state_order_sha256"].as_str().is_some(),
		"original first GEN graph binding"
	);
	Ok(first.clone())
}

pub(super) fn authenticate(
	protocol: &[u8],
	checkpoint_gz: &[u8],
	graph_gz: &[u8],
) -> Result<Authenticated> {
	ensure!(
		protocol.len() == ORIGINAL_PROTOCOL_BYTES && hash(protocol) == ORIGINAL_PROTOCOL_SHA,
		"complete fixed original protocol SHA differs"
	);
	let model_sha = hash(checkpoint_gz);
	let &(fit, compressed_bytes, _) = MODELS
		.iter()
		.find(|(_, size, sha)| *size == checkpoint_gz.len() && *sha == model_sha)
		.context("only five fixed original Renewal checkpoints are admitted")?;
	let protocol: Value = serde_json::from_slice(protocol)?;
	let selected = selected_graph(&protocol, fit, &model_sha)?;
	ensure!(
		(1..=128 * 1024).contains(&graph_gz.len()) && selected["graph"]["sha256"] == hash(graph_gz),
		"original GEN list index0 graph SHA differs"
	);
	// Only fully authenticated original compressed inputs reach decompression or JSON decoding.
	let model_raw = gunzip(checkpoint_gz, MAX_MODEL)?;
	let graph_raw = gunzip(graph_gz, MAX_GRAPH)?;
	let model: Value = serde_json::from_slice(&model_raw)?;
	let graph: Value = serde_json::from_slice(&graph_raw)?;
	ensure!(
		graph["state_order_sha256"] == selected["state_order_sha256"],
		"original graph state-order identity differs"
	);
	let public = graph.get("public").context("original source law")?;
	ensure!(
		public.is_object()
			&& public["schema"] == "joint-current-at-due-fixed-deadline-v1"
			&& public["deadline"] == 6
			&& public["target_tick"] == 6
			&& public["initial_budget"] == 3,
		"original public law profile differs"
	);
	let public_json = serde_json::to_string(public)?;
	ensure!(public_json.len() <= 16 * 1024, "fixed public law byte cap");
	let tensors = tensor_description(&model, fit)?;
	let semantics = json!({
		"target":model["target"],"bank_semantics":model["bank_semantics"],
		"law_kind":model["core"]["kind"],
		"fixed_belief_terminal_choice":"lowest-index argmax over original learned terminal scores0,4,5",
		"terminal_payoff":"original model law; distinct from the learned Belief choosing a terminal action",
		"teacher_q_or_analytic_endpoint_belief_used":false,
		"public_law_fields":public.as_object().context("law object")?.keys().collect::<Vec<_>>(),
		"law_numerics_validated_by_engine":false
	});
	let binding = json!({
		"protocol_sha256":ORIGINAL_PROTOCOL_SHA,"fit":fit,
		"checkpoint_gzip_sha256":model_sha,"checkpoint_gzip_bytes":compressed_bytes,
		"graph_gzip_sha256":hash(graph_gz),"graph_gzip_bytes":graph_gz.len(),
		"graph_decoded_bytes":graph_raw.len(),
		"gen_list_index":0,"world_index":selected["world_index"],
		"state_order_sha256":selected["state_order_sha256"],
		"source_pin_reference":"Runtime26a327 qualification/renewal_native_parity_20261129/INPUT_MEMBERS.json",
		"graph_cached_states_hidden_or_scores_used_for_native_authority":false
	});
	Ok(Authenticated {
		checkpoint_gzip: checkpoint_gz.to_vec(),
		checkpoint_json: String::from_utf8(model_raw)?,
		public_json,
		binding,
		tensors,
		semantics,
	})
}

#[cfg(test)]
#[path = "rea_model_session_renewal_capsule_tests.rs"]
mod tests;
