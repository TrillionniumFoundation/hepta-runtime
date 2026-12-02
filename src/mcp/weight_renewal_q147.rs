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
//! Fixed Renewal Q147 research bytes. This module grants no owner, compiler or adoption authority.
use anyhow::{ensure, Context, Result};
use flate2::{bufread::GzDecoder, Compression, GzBuilder};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};

#[path = "weight_renewal_q147_norm.rs"]
mod norm;

pub(in crate::mcp) const MAX_COMPRESSED: usize = 256 * 1024;
const MAX_JSON: usize = 1024 * 1024;
pub(in crate::mcp) const Q_BYTES: usize = 147 * 8;
const PINS: [(u32, usize, &str); 5] = [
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

fn hash(raw: &[u8]) -> String {
	Sha256::digest(raw)
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect()
}

pub(in crate::mcp) fn implementation() -> String {
	let mut digest = Sha256::new();
	for raw in [
		include_bytes!("weight_renewal_q147.rs").as_slice(),
		include_bytes!("weight_renewal_q147_norm.rs").as_slice(),
	] {
		digest.update((raw.len() as u64).to_le_bytes());
		digest.update(raw);
	}
	digest
		.finalize()
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect()
}

fn gunzip(raw: &[u8]) -> Result<Vec<u8>> {
	ensure!(
		(1..=MAX_COMPRESSED).contains(&raw.len()),
		"fixed compressed model cap"
	);
	let mut decoder = GzDecoder::new(raw);
	let mut decoded = Vec::new();
	decoder
		.by_ref()
		.take((MAX_JSON + 1) as u64)
		.read_to_end(&mut decoded)?;
	ensure!(decoded.len() <= MAX_JSON, "fixed decoded model cap");
	ensure!(
		decoder.get_ref().is_empty(),
		"one complete gzip member, CRC and no trailing bytes"
	);
	Ok(decoded)
}

fn compress(raw: &[u8]) -> Result<Vec<u8>> {
	ensure!(raw.len() <= MAX_JSON, "fixed candidate JSON cap");
	let mut encoder = GzBuilder::new()
		.mtime(0)
		.operating_system(255)
		.write(Vec::new(), Compression::new(6));
	encoder.write_all(raw)?;
	let encoded = encoder.finish()?;
	ensure!(encoded.len() <= MAX_COMPRESSED, "fixed candidate gzip cap");
	Ok(encoded)
}

fn vector(value: &Value, width: usize) -> Result<Vec<f64>> {
	let values = value.as_array().context("fixed parameter array")?;
	ensure!(values.len() == width, "fixed parameter width");
	values
		.iter()
		.map(|value| {
			let number = value.as_f64().context("fixed represented F64 parameter")?;
			ensure!(
				number.is_finite() && number.abs() <= 1e6,
				"finite bounded model parameter"
			);
			Ok(number)
		})
		.collect()
}

fn head(model: &Value, fit: u32) -> Result<Vec<f64>> {
	ensure!(
		model["schema"] == "joint-policy-v1"
			&& model["family"] == "renewal"
			&& model["fit"] == fit
			&& model["public_dimensions"] == 43
			&& model["head_dimensions"] == json!([85, 48, 4])
			&& model["n_grid"] == 31
			&& model["core"]["kind"] == "full_distribution_ctmc",
		"fixed original model profile"
	);
	let network = &model["network"];
	let w1 = network["w1"].as_array().context("fixed encoder rows")?;
	let w2 = network["w2"].as_array().context("fixed head rows")?;
	ensure!(w1.len() == 48 && w2.len() == 4, "fixed tensor row counts");
	for row in w1 {
		let _ = vector(row, 85)?;
	}
	let _ = vector(&network["b1"], 48)?;
	let biases = vector(&network["b2"], 4)?;
	let mut result = Vec::with_capacity(196);
	for (row, bias) in w2.iter().zip(biases) {
		result.extend(vector(row, 48)?);
		result.push(bias);
	}
	Ok(result)
}

fn bytes(values: &[f64]) -> Vec<u8> {
	values
		.iter()
		.flat_map(|value| value.to_le_bytes())
		.collect()
}

fn candidate_words(raw: &[u8]) -> Result<Vec<f64>> {
	ensure!(
		raw.len() == Q_BYTES,
		"exact 147 little-endian F64 words required"
	);
	raw.chunks_exact(8)
		.map(|word| {
			let value = f64::from_le_bytes(word.try_into()?);
			ensure!(
				value.is_finite() && value.abs() <= 1e6,
				"finite bounded Q147 proposal"
			);
			Ok(value)
		})
		.collect()
}

fn set_editable(model: &mut Value, values: Option<&[f64]>) -> Result<()> {
	let network = model.get_mut("network").context("original network")?;
	let w2 = network
		.get_mut("w2")
		.and_then(Value::as_array_mut)
		.context("original w2")?;
	ensure!(w2.len() == 4, "fixed four readout rows");
	for (row, slot) in w2.iter_mut().take(3).enumerate() {
		*slot = if let Some(values) = values {
			json!(&values[row * 49..row * 49 + 48])
		} else {
			Value::Null
		};
	}
	let b2 = network
		.get_mut("b2")
		.and_then(Value::as_array_mut)
		.context("original b2")?;
	ensure!(b2.len() == 4, "fixed four readout biases");
	for (row, slot) in b2.iter_mut().take(3).enumerate() {
		*slot = values.map_or(Value::Null, |values| json!(values[row * 49 + 48]));
	}
	Ok(())
}

fn protected_projection(model: &Value) -> Result<Vec<u8>> {
	let mut protected = model.clone();
	set_editable(&mut protected, None)?;
	// Canonical represented JSON, including signed zeros, authenticates every field
	// except exactly the three edited rows and biases. B49 is also checked as bytes.
	Ok(serde_json::to_vec(&protected)?)
}

/// Complete original authentication is private state, not a deserializable caller claim.
pub(in crate::mcp) struct Original {
	gzip: Vec<u8>,
	model: Value,
	fit: u32,
	fixed_original: bool,
}

pub(in crate::mcp) fn authenticate_original(raw: &[u8]) -> Result<Original> {
	let sha = hash(raw);
	let pinned = PINS
		.iter()
		.find(|(_, size, expected)| *size == raw.len() && *expected == sha)
		.map(|(fit, _, _)| (*fit, true));
	#[cfg(test)]
	let pinned = pinned.or_else(|| (raw == tests::fixture_gzip()).then_some((11, false)));
	let (fit, fixed_original) =
		pinned.context("only the five fixed original complete gzip files are admitted")?;
	let model: Value = serde_json::from_slice(&gunzip(raw)?)?;
	let _ = head(&model, fit)?;
	Ok(Original {
		gzip: raw.to_vec(),
		model,
		fit,
		fixed_original,
	})
}

/// A retained research candidate is never a compiled Plan, quality certificate or grant.
pub(in crate::mcp) struct ResearchProposal {
	original_gzip: Vec<u8>,
	candidate_gzip: Vec<u8>,
	receipt: Value,
}

impl ResearchProposal {
	pub(in crate::mcp) fn parent(&self) -> &[u8] {
		&self.original_gzip
	}
	pub(in crate::mcp) fn candidate(&self) -> &[u8] {
		&self.candidate_gzip
	}
	pub(in crate::mcp) fn binding(&self) -> &Value {
		&self.receipt
	}
}

fn relation(original: &Original, candidate_gzip: &[u8]) -> Result<Value> {
	let candidate: Value = serde_json::from_slice(&gunzip(candidate_gzip)?)?;
	let before = head(&original.model, original.fit)?;
	let after = head(&candidate, original.fit)?;
	let parent_head = bytes(&before);
	let candidate_head = bytes(&after);
	ensure!(
		parent_head[Q_BYTES..] == candidate_head[Q_BYTES..],
		"protected B49 words changed"
	);
	let protected = protected_projection(&original.model)?;
	ensure!(
		protected == protected_projection(&candidate)?,
		"field outside Q147 changed"
	);
	let radius = norm::check(
		before[..147]
			.iter()
			.copied()
			.zip(after[..147].iter().copied()),
	)?;
	ensure!(
		radius.within_budget,
		"represented F64 Q147 exceeds original half-radius"
	);
	let changed_words = parent_head[..Q_BYTES]
		.chunks_exact(8)
		.zip(candidate_head[..Q_BYTES].chunks_exact(8))
		.filter(|(left, right)| left != right)
		.count();
	Ok(json!({
		"schema":"hepta.renewal.q147.research-byte-transform.v1",
		"fit":original.fit,"parent_gzip_sha256":hash(&original.gzip),"parent_gzip_bytes":original.gzip.len(),
		"candidate_gzip_sha256":hash(candidate_gzip),"candidate_gzip_bytes":candidate_gzip.len(),
		"parent_head196_f64_le_sha256":hash(&parent_head),"candidate_head196_f64_le_sha256":hash(&candidate_head),
		"original_q147_f64_le_sha256":hash(&parent_head[..Q_BYTES]),
		"candidate_q147_f64_le_sha256":hash(&candidate_head[..Q_BYTES]),
		"protected_b49_f64_le_sha256":hash(&parent_head[Q_BYTES..]),
		"protected_model_json_projection_sha256":hash(&protected),"protected_model_json_projection_bytes":protected.len(),
		"exact_radius":radius,"changed_q147_words":changed_words,
		"fixed_original_checkpoint_authenticated":original.fixed_original,
		"candidate_generation":"retained_unverified_research_words_only",
		"nonhead_and_b49_preserved":true,"gzip_encoding_preserved":changed_words == 0 && original.gzip == candidate_gzip,
		"source_hash":implementation(),"source_hash_scope":"two byte/radius modules, not full Runtime ELF/dependencies",
		"compiler_execution_authenticated":false,"native_verified_plan_consumed":false,
		"quality_verified":false,"numeric_parity_verified":false,"write_authority_granted":false,"promotion":false,
		"forward_calls":0,"gradient_calls":0,"optimizer_calls":0
	}))
}

pub(in crate::mcp) fn prepare_research(
	original: Original,
	q147: &[u8],
) -> Result<ResearchProposal> {
	let values = candidate_words(q147)?;
	let before = head(&original.model, original.fit)?;
	let radius = norm::check(before[..147].iter().copied().zip(values.iter().copied()))?;
	ensure!(
		radius.within_budget,
		"represented F64 Q147 exceeds original half-radius"
	);
	let candidate_gzip = if bytes(&before[..147]) == q147 {
		original.gzip.clone()
	} else {
		let mut candidate = original.model.clone();
		set_editable(&mut candidate, Some(&values))?;
		compress(&serde_json::to_vec(&candidate)?)?
	};
	let receipt = relation(&original, &candidate_gzip)?;
	ensure!(
		receipt["candidate_q147_f64_le_sha256"] == hash(q147),
		"stored candidate Q147 word readback differs"
	);
	Ok(ResearchProposal {
		original_gzip: original.gzip,
		candidate_gzip,
		receipt,
	})
}

/// Cold inverse consumes the saved full original bytes, actual candidate and original intent.
/// It never reopens a training source/session or interprets a caller's proof as authority.
pub(in crate::mcp) fn verify_inverse(
	parent: &[u8],
	candidate: &[u8],
	expected: &Value,
) -> Result<Vec<u8>> {
	let original = authenticate_original(parent)?;
	ensure!(
		relation(&original, candidate)? == *expected,
		"candidate/original relation differs from sealed intent"
	);
	Ok(original.gzip)
}

/// A corrupted candidate cannot make an authenticated, pre-reserved original unsafe to restore.
/// This proves only original bytes; it deliberately does not report candidate validation success.
pub(in crate::mcp) fn verify_reserved_original(parent: &[u8], expected: &Value) -> Result<Vec<u8>> {
	let original = authenticate_original(parent)?;
	let original_head = bytes(&head(&original.model, original.fit)?);
	let protected = protected_projection(&original.model)?;
	ensure!(
		expected["schema"] == "hepta.renewal.q147.research-byte-transform.v1"
			&& expected["fit"] == original.fit
			&& expected["source_hash"] == implementation()
			&& expected["parent_gzip_sha256"] == hash(parent)
			&& expected["parent_gzip_bytes"] == parent.len()
			&& expected["parent_head196_f64_le_sha256"] == hash(&original_head)
			&& expected["original_q147_f64_le_sha256"] == hash(&original_head[..Q_BYTES])
			&& expected["protected_b49_f64_le_sha256"] == hash(&original_head[Q_BYTES..])
			&& expected["protected_model_json_projection_sha256"] == hash(&protected)
			&& expected["protected_model_json_projection_bytes"] == protected.len()
			&& expected["fixed_original_checkpoint_authenticated"] == original.fixed_original,
		"reserved original differs from original complete source and protected fields"
	);
	Ok(original.gzip)
}

#[cfg(test)]
#[path = "weight_renewal_q147_tests.rs"]
pub(in crate::mcp) mod tests;
