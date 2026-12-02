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
//! Public manufactured byte/schema controls; no original checkpoint or forward.
use super::*;
use flate2::{write::GzEncoder, Compression};
use std::io::Write;

fn compressed(raw: &[u8]) -> Vec<u8> {
	let mut output = GzEncoder::new(Vec::new(), Compression::default());
	output.write_all(raw).unwrap();
	output.finish().unwrap()
}

#[test]
fn bounded_single_gzip_checks_crc_trailing_members_and_expansion() {
	let raw = b"{\"public\":{\"fixture\":true}}";
	let encoded = compressed(raw);
	assert_eq!(gunzip(&encoded, raw.len()).unwrap(), raw);
	assert!(gunzip(&encoded, raw.len() - 1).is_err());
	let mut trailing = encoded.clone();
	trailing.push(0);
	assert!(gunzip(&trailing, 1024).is_err());
	let mut concatenated = encoded.clone();
	concatenated.extend(&encoded);
	assert!(gunzip(&concatenated, 1024).is_err());
	let mut corrupt = encoded;
	let end = corrupt.len();
	corrupt[end - 8] ^= 1;
	assert!(gunzip(&corrupt, 1024).is_err());
	assert!(gunzip(b"not-gzip", 1024).is_err());
}

fn manufactured_model() -> Value {
	let mut w2 = vec![vec![0.0; 48]; 4];
	w2[1][3] = 1.25;
	json!({
		"schema":"joint-policy-v1","family":"renewal","fit":11,
		"public_dimensions":43,"head_dimensions":[85,48,4],"n_grid":31,
		"core":{"kind":"full_distribution_ctmc"},
		"network":{"w1":vec![vec![0.0;85];48],"b1":vec![0.0;48],
			"w2":w2,"b2":[0.0,0.0,-0.0,0.25]}
	})
}

#[test]
fn complete196_word_order_and_protected_belief_are_byte_exact() {
	let model = manufactured_model();
	let description = tensor_description(&model, 11).unwrap();
	let mut expected = vec![0u8; 196 * 8];
	expected[52 * 8..53 * 8].copy_from_slice(&1.25f64.to_le_bytes());
	expected[146 * 8..147 * 8].copy_from_slice(&(-0.0f64).to_le_bytes());
	expected[195 * 8..196 * 8].copy_from_slice(&0.25f64.to_le_bytes());
	assert_eq!(
		description["readout"]["head196_f64_le_sha256"],
		hash(&expected)
	);
	assert_eq!(
		description["readout"]["continuation_q147_f64_le_sha256"],
		hash(&expected[..147 * 8])
	);
	assert_eq!(
		description["readout"]["belief49_f64_le_sha256"],
		hash(&expected[147 * 8..])
	);
	assert_eq!(description["readout"]["logical_shape"], json!([4, 49]));
	for (path, value) in [
		("family", json!("other")),
		("fit", json!(23)),
		("head_dimensions", json!([85, 49, 4])),
	] {
		let mut bad = model.clone();
		bad[path] = value;
		assert!(tensor_description(&bad, 11).is_err());
	}
	let mut bad = model.clone();
	bad["network"]["w2"][0][0] = json!(1e7);
	assert!(tensor_description(&bad, 11).is_err());
	let mut bad = model;
	bad["network"]["b1"] = json!([0.0]);
	assert!(tensor_description(&bad, 11).is_err());
}

#[test]
fn original_list_selector_never_replaces_a_nonzero_first_world() {
	let first = json!({"world_index":7,"graph":{"path":"graphs/fit_11/world_7.json.gz",
		"sha256":"a".repeat(64)},"state_order_sha256":"b".repeat(64)});
	let mut graphs = vec![first.clone(); 32];
	graphs[1]["world_index"] = json!(0);
	let mut protocol = json!({"fit_ids":[11,23,37,53,71],
		"fits":{"11":{"model":{"sha256":MODELS[0].2},"graphs":graphs}}});
	assert_eq!(selected_graph(&protocol, 11, MODELS[0].2).unwrap(), first);
	assert!(selected_graph(&protocol, 11, &"f".repeat(64)).is_err());
	protocol["fit_ids"] = json!([23, 11, 37, 53, 71]);
	assert!(selected_graph(&protocol, 11, MODELS[0].2).is_err());
}

#[test]
fn authentication_does_not_add_manufactured_sources_to_the_allowlist() {
	let zero_protocol = vec![0u8; ORIGINAL_PROTOCOL_BYTES];
	assert!(authenticate(&zero_protocol, &vec![0u8; MODELS[0].1], b"graph").is_err());
	assert!(authenticate(b"{}", b"model", b"graph").is_err());
	assert_eq!(MODELS.len(), 5);
	assert!(MODELS
		.iter()
		.all(|(_, n, sha)| *n > 170_000 && sha.len() == 64));
}
