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
//! One fixed original gzip and GEN-list ordinal. No caller H, score, target or matrix.
use crate::{hash, proposal};
use anyhow::{ensure, Context, Result};
use flate2::bufread::GzDecoder;
use serde::Deserialize;
use serde_json::{json, Value};
use std::io::Read;

pub const MODE: &str = "original-fit53-gen-ordinal0-world48";
pub const CONTROL_MODE: &str = "public-same-pid-exec-control";
pub const PROTOCOL_SHA: &str = "adca7eed0c7dc63a5d884fc44f8e8431d7dae56eb44d0566d522eb8dae405d10";
pub const MODEL_SHA: &str = "b412cd6743563caaa57d66399c46afdd7394bfd4fe4c964a84e221b3c23ffd24";
const MODEL_JSON_SHA: &str = "56f1440b6ac62ed8c35edbeabfff7503e8aab4c5d739f9dc1487f6845890e437";
const GRAPH_SHA: &str = "34a32e555b406c9125bd274a969af280a4039744b86a177687c078bb909665a4";
const GRAPH_JSON_SHA: &str = "c06f9b946bf102156a42d79c6e3f76d42d87a4606e1f12bd5ecc62b0b98c6eb8";
const STATE_SHA: &str = "40db89decaa076a79606477143aab60e179e508c77b2435d4fe5b92692d7d408";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
	pub schema: String,
	pub mode: String,
	pub preexec_pid: u32,
	pub original_protocol_utf8: String,
	pub checkpoint_gzip_hex: String,
	pub graph_gzip_hex: String,
	pub preexec_receipt_sha256: String,
}

pub struct OriginalSource {
	parent: Vec<u8>,
	params: proposal::cell::envelope::complete_graph::GraphParams,
	identity: Value,
}
impl OriginalSource {
	pub fn parent(&self) -> &[u8] {
		&self.parent
	}
	pub fn params(&self) -> &proposal::cell::envelope::complete_graph::GraphParams {
		&self.params
	}
	pub fn identity(&self) -> &Value {
		&self.identity
	}
}

fn decode_hex(value: &str, size: usize) -> Result<Vec<u8>> {
	ensure!(
		value.len() == size * 2
			&& value
				.bytes()
				.all(|x| x.is_ascii_digit() || (b'a'..=b'f').contains(&x)),
		"exact lowercase input hex extent"
	);
	value
		.as_bytes()
		.chunks_exact(2)
		.map(|pair| {
			let text = std::str::from_utf8(pair)?;
			Ok(u8::from_str_radix(text, 16)?)
		})
		.collect()
}

fn gunzip(raw: &[u8], size: usize, expected: &str) -> Result<Vec<u8>> {
	let mut decoder = GzDecoder::new(raw);
	let mut decoded = Vec::new();
	decoder
		.by_ref()
		.take((size + 1) as u64)
		.read_to_end(&mut decoded)?;
	ensure!(
		decoded.len() == size && decoder.get_ref().is_empty() && hash(&decoded) == expected,
		"fixed decoded size/hash and single complete CRC-checked gzip member"
	);
	Ok(decoded)
}

pub fn admit(request: &Request) -> Result<OriginalSource> {
	ensure!(request.mode == MODE, "one declared original study only");
	ensure!(
		request.original_protocol_utf8.len() == 412_929
			&& hash(request.original_protocol_utf8.as_bytes()) == PROTOCOL_SHA,
		"original protocol whole bytes"
	);
	let parent = decode_hex(&request.checkpoint_gzip_hex, 172_562)?;
	let graph_raw = decode_hex(&request.graph_gzip_hex, 11_560)?;
	ensure!(
		hash(&parent) == MODEL_SHA && hash(&graph_raw) == GRAPH_SHA,
		"two original whole-file commitments"
	);
	let protocol: Value = serde_json::from_str(&request.original_protocol_utf8)?;
	let fit = &protocol["fits"]["53"];
	let item = &fit["graphs"][0];
	ensure!(
		fit["model"]["sha256"] == MODEL_SHA
			&& fit["model"]["bytes"] == 172_562
			&& item["world_index"] == 48
			&& item["row_start"] == 21_836
			&& item["row_end"] == 22_142
			&& item["state_order_sha256"] == STATE_SHA
			&& item["graph"]["sha256"] == GRAPH_SHA
			&& item["graph"]["bytes"] == 11_560,
		"fixed GEN ordinal0 declaration"
	);
	let decoded = gunzip(&parent, 641_543, MODEL_JSON_SHA)?;
	let original_graph = gunzip(&graph_raw, 266_481, GRAPH_JSON_SHA)?;
	let graph: Value = serde_json::from_slice(&original_graph)?;
	ensure!(
		graph["state_order_sha256"] == STATE_SHA
			&& graph["states"].as_array().context("original states")?.len() == 306,
		"original graph declaration"
	);
	let public = graph.get("public").context("source-owned public law")?;
	ensure!(public.is_object(), "original public law object");
	let public_json = serde_json::to_string(public)?;
	let public_sha = hash(public_json.as_bytes());
	let params = proposal::cell::envelope::complete_graph::GraphParams {
		profile: proposal::cell::envelope::complete_graph::GRAPH_PROFILE.into(),
		checkpoint_json: String::from_utf8(decoded)?,
		expected_checkpoint_sha256: MODEL_JSON_SHA.into(),
		public_json,
		expected_public_sha256: public_sha.clone(),
	};
	Ok(OriginalSource {
		parent,
		params,
		identity: json!({
			"schema":"hepta.renewal.fixed-original-native-study-source.v1", "fit":53,
			"gen_ordinal":0,"world_index":48,"original_declared_states":306,
			"original_protocol_sha256":PROTOCOL_SHA,"model_gzip_sha256":MODEL_SHA,
			"model_json_sha256":MODEL_JSON_SHA,"original_graph_gzip_sha256":GRAPH_SHA,
			"original_graph_json_sha256":GRAPH_JSON_SHA,"original_state_order_sha256":STATE_SHA,
			"derived_public_json_sha256":public_sha,
			"original_graph_used_only_for_authenticated_public_law":true,
			"caller_hidden_scores_targets_or_constraints_accepted":false,
			"original_numpy_parity_authenticated":false,"production_source_owner_authenticated":false,
			"write_authority_granted":false,"promotion":false
		}),
	})
}
