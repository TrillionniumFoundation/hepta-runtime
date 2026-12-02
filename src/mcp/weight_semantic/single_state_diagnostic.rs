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
//! Fixed fit11/GEN[0] first-mismatch localization. No graph or optimizer call.
use super::super::{Checkpoint, Public};
use super::{
	hex, public_features, readout, sha, state_bits, sum_fixed, Engine, NumericProfile, State, Work,
};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::time::{Duration, Instant};

pub const PROFILE: &str = "hepta.renewal.fixed-first-hidden-mismatch.v1";
pub const OLD_NATIVE_SHA: &str = "5748334fa0b66c8a4db79712ad030d72698a9019a784d04ae44d8247704630ea";
pub const STATE_SHA: &str = "1ce5f4e410815c00bfe020783cbc9deee015b4c5bebcd6784a71c34316747e49";
const OLD_GRAPH_SOURCE: &str = "09e62d89f217226702b384838d22f216dc06fd0719a0aed2dde00b6c8df7eb74";
const HEAD_SHA: &str = "0036c9bc8333f74387c598dac56559490d8bd7c7756cef293713827572f0a6ee";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
	pub profile: String,
	pub checkpoint_json: String,
	pub public_json: String,
	pub original_native_json: String,
}

#[derive(Serialize)]
struct Trace {
	input_f64_le_hex: Vec<String>,
	pre_tanh_f64_le_hex: Vec<String>,
	hidden_f64_le_hex: Vec<String>,
	scores_f64_le_hex: Vec<String>,
	same_z_host_tanh_f64_le_hex: Vec<String>,
	readout_hidden_equals_same_z_tanh: bool,
	mass_cache_states: usize,
}

fn words(values: &[f64]) -> Result<Vec<String>> {
	ensure!(
		values.iter().all(|v| v.is_finite()),
		"finite diagnostic words"
	);
	Ok(values.iter().map(|v| hex(&v.to_le_bytes())).collect())
}

fn selected_node(value: &Value, target: &str) -> Result<(State, Vec<f64>)> {
	let nodes = value["graph"]["nodes"]
		.as_array()
		.context("old native nodes")?;
	ensure!(nodes.len() == 437, "fixed old native state count");
	let matches: Vec<_> = nodes
		.iter()
		.filter(|node| node["state_bits_sha256"].as_str() == Some(target))
		.collect();
	ensure!(matches.len() == 1, "unique fixed mismatch state");
	let state: State = serde_json::from_value(matches[0]["state"].clone())?;
	ensure!(
		sha(&state_bits(&state)) == target,
		"complete state word identity"
	);
	let hidden: Vec<f64> = serde_json::from_value(matches[0]["hidden"].clone())?;
	ensure!(
		hidden.len() == 49 && hidden[48].to_bits() == 1.0_f64.to_bits(),
		"old hidden shape and bias word"
	);
	words(&hidden)?;
	Ok((state, hidden))
}

fn trace(engine: &mut Engine, state: &State) -> Result<Trace> {
	engine.check_deadline()?;
	// Exactly the original readout. Its implementation is not edited.
	let mut readout_work = Work::default();
	let (hidden, _raw4, scores) =
		readout(engine, state, NumericProfile::LegacyV1, &mut readout_work)?;
	engine.check_deadline()?;
	// A separately counted trace of the original feature/affine expression.
	// This extra pass is not reported as zero neural work.
	let mass = engine.mass(state)?;
	let mut input = public_features(&engine.public, state);
	input.extend(&mass);
	for horizon in [(state.tick + 1).min(6), (state.tick + 2).min(6), 6] {
		let future = engine.future(&mass, state.tick, horizon);
		for threshold in [-0.5, 0., 0.5] {
			input.push(engine.probability(&future, threshold));
		}
	}
	ensure!(input.len() == 85, "diagnostic input width");
	let network = &engine.model.network;
	let pre_tanh: Vec<f64> = network
		.w1
		.iter()
		.zip(&network.b1)
		.map(|(weights, bias)| {
			let products: [f64; 85] = std::array::from_fn(|i| weights[i] * input[i]);
			sum_fixed(&products) + bias
		})
		.collect();
	let same_z: Vec<f64> = pre_tanh.iter().map(|value| value.tanh()).collect();
	let consistent = hidden[..48]
		.iter()
		.zip(&same_z)
		.all(|(left, right)| left.to_bits() == right.to_bits());
	ensure!(
		engine.values.is_empty() && engine.teacher_representatives.is_empty(),
		"diagnostic must never call teacher Bellman work"
	);
	engine.check_deadline()?;
	Ok(Trace {
		input_f64_le_hex: words(&input)?,
		pre_tanh_f64_le_hex: words(&pre_tanh)?,
		hidden_f64_le_hex: words(&hidden)?,
		scores_f64_le_hex: words(&scores)?,
		same_z_host_tanh_f64_le_hex: words(&same_z)?,
		readout_hidden_equals_same_z_tanh: consistent,
		mass_cache_states: engine.mass_cache.len(),
	})
}

/// Complete fixed historical dump SHA authenticates the selected model/public
/// identities. Caller strings cannot choose another source, state or target.
pub fn diagnose(request: &Request, outer_end: Instant) -> Result<Value> {
	let start = Instant::now();
	let deadline = outer_end.min(start + Duration::from_secs(10));
	ensure!(
		start < deadline && request.profile == PROFILE,
		"diagnostic admission"
	);
	ensure!(
		request.checkpoint_json.len() <= 1024 * 1024
			&& request.public_json.len() <= 16 * 1024
			&& request.original_native_json.len() <= 4 * 1024 * 1024,
		"fixed diagnostic source caps"
	);
	ensure!(
		sha(request.original_native_json.as_bytes()) == OLD_NATIVE_SHA,
		"complete original native dump identity before decoding"
	);
	let old: Value = serde_json::from_str(&request.original_native_json)?;
	ensure!(
		old["schema"] == "hepta.renewal.private-native-graph-probe.v1"
			&& old["graph"]["identity"]["fit"] == 11
			&& old["graph"]["identity"]["source_sha256"] == OLD_GRAPH_SOURCE,
		"fixed original graph source profile"
	);
	let model_sha = sha(request.checkpoint_json.as_bytes());
	let public_sha = sha(request.public_json.as_bytes());
	ensure!(
		old["graph"]["identity"]["checkpoint_sha256"] == model_sha
			&& old["graph"]["identity"]["public_sha256"] == public_sha,
		"old complete dump binds actual model and public bytes"
	);
	let (state, old_hidden) = selected_node(&old, STATE_SHA)?;
	let model: Checkpoint = serde_json::from_str(&request.checkpoint_json)?;
	let public: Public = serde_json::from_str(&request.public_json)?;
	ensure!(model.fit == 11, "fixed parent");
	let head: Vec<u8> = model
		.network
		.w2
		.iter()
		.zip(&model.network.b2)
		.flat_map(|(row, bias)| row.iter().chain(std::iter::once(bias)))
		.flat_map(|value| value.to_le_bytes())
		.collect();
	ensure!(
		sha(&head) == HEAD_SHA && old["graph"]["identity"]["head_f64_le_sha256"] == HEAD_SHA,
		"original 196-word complete head"
	);
	let mut engine = Engine::new(model, public, deadline)?;
	let trace = trace(&mut engine, &state)?;
	let old_words = words(&old_hidden)?;
	let repeated = trace.hidden_f64_le_hex == old_words;
	let result = json!({
		"schema": PROFILE,
		"parent_fit": 11, "original_gen_list_index": 0, "original_world_index": 62,
		"state_bits_sha256": STATE_SHA,
		"old_native_sha256": OLD_NATIVE_SHA,
		"checkpoint_sha256": model_sha, "public_sha256": public_sha,
		"head_f64_le_sha256": HEAD_SHA,
		"trace": trace, "old_hidden_f64_le_hex": old_words,
		"new_native_hidden_equals_original_native_dump": repeated,
		"work": {
			"source_readout_hidden_rows": 1, "source_readout_head_rows": 1,
			"additional_feature_passes": 1, "additional_affine_rows": 1,
			"additional_same_z_host_tanh_words": 48,
			"total_hidden_equivalent_rows": 2,
			"graph_constructions": 0, "dynamic_programs": 0,
			"neural_gradients": 0, "optimizers": 0, "weight_writes": 0
		},
		"elapsed_before_encoding_seconds": start.elapsed().as_secs_f64(),
		"source_scope": "fixed old dump, model/public byte binding; new diagnostic ELF",
		"old_five_parent_strict_parity_still_failed": true,
		"checkpoint_cause_proven": false,
		"external_owner_authenticated": false,
		"production_adoption_eligible": false
	});
	ensure!(
		serde_json::to_vec(&result)?.len() <= 64 * 1024,
		"diagnostic result cap"
	);
	engine.check_deadline()?;
	Ok(result)
}

#[cfg(test)]
#[path = "single_state_diagnostic_tests.rs"]
mod tests;
