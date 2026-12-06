// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Original-byte JSON F64 boundary for the fixed 85/48/4 renewal network.
//!
//! Complete original and candidate JSON bytes are retained by the artifact
//! owner. Only the READ row and its bias may differ numerically. This module
//! proves representation protection, not a value improvement or authorization.

use anyhow::{bail, Result};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

pub(crate) const MAX_CHECKPOINT_BYTES: usize = 2 * 1024 * 1024;
const NETWORK_PARAMETERS: usize = 48 * 85 + 48 + 4 * 48 + 4;
const READ_START: usize = 48 * 85 + 48 + 48;
const READ_BIAS: usize = NETWORK_PARAMETERS - 3;

#[derive(Debug, Serialize)]
pub(crate) struct Comparison {
	pub schema: &'static str,
	pub original_sha256: String,
	pub candidate_sha256: String,
	pub original_bytes: usize,
	pub candidate_bytes: usize,
	#[serde(rename = "original_READ_f64_le_hex")]
	pub original_read_f64_le_hex: String,
	#[serde(rename = "candidate_READ_f64_le_hex")]
	pub candidate_read_f64_le_hex: String,
	#[serde(skip_serializing)]
	pub original_read_words: [u64; 49],
	#[cfg(test)]
	#[serde(skip_serializing)]
	pub candidate_read_words: [u64; 49],
	#[serde(rename = "changed_READ_word_coordinates")]
	pub changed_read_word_coordinates: Vec<usize>,
	pub protected_network_words: usize,
	pub protected_json_structure_verified: bool,
	pub all_network_parameters_finite_and_bounded: bool,
	#[serde(rename = "unchanged_non_READ_file_bytes_claimed")]
	pub unchanged_non_read_file_bytes_claimed: bool,
	pub edit_norm_or_behavior_evaluated: bool,
	pub admitted: bool,
	pub production_eligible: bool,
}

pub(crate) fn digest(raw: &[u8]) -> String {
	Sha256::digest(raw)
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect()
}

fn digest_shape(value: &str) -> bool {
	value.len() == 64
		&& value
			.bytes()
			.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn vector(value: &Value, count: usize) -> Result<&[Value]> {
	let values = value
		.as_array()
		.ok_or_else(|| anyhow::anyhow!("JSON F64 network array required"))?;
	if values.len() != count {
		bail!("JSON F64 fixed network dimension mismatch");
	}
	Ok(values)
}

fn network_words(value: &Value) -> Result<Vec<u64>> {
	let network = value
		.get("network")
		.and_then(Value::as_object)
		.ok_or_else(|| anyhow::anyhow!("JSON F64 network object required"))?;
	if network.len() != 4
		|| !["w1", "b1", "w2", "b2"]
			.iter()
			.all(|key| network.contains_key(*key))
	{
		bail!("JSON F64 network requires exactly w1, b1, w2 and b2");
	}
	let mut values = Vec::with_capacity(NETWORK_PARAMETERS);
	for row in vector(&network["w1"], 48)? {
		values.extend(vector(row, 85)?);
	}
	values.extend(vector(&network["b1"], 48)?);
	for row in vector(&network["w2"], 4)? {
		values.extend(vector(row, 48)?);
	}
	values.extend(vector(&network["b2"], 4)?);
	values
		.into_iter()
		.map(|value: &Value| {
			let number = value
				.as_f64()
				.ok_or_else(|| anyhow::anyhow!("JSON F64 network scalar required"))?;
			if !number.is_finite() || number.abs() > 1_000_000. {
				bail!("JSON F64 network parameter outside finite bounded domain");
			}
			Ok(number.to_bits())
		})
		.collect()
}

fn protected_equal(a: &Value, b: &Value, depth: usize, remaining: &mut usize) -> Result<bool> {
	if depth > 64 || *remaining == 0 {
		bail!("JSON F64 protected structure comparison exceeds its work domain");
	}
	*remaining -= 1;
	Ok(match (a, b) {
		(Value::Null, Value::Null) => true,
		(Value::Bool(a), Value::Bool(b)) => a == b,
		(Value::String(a), Value::String(b)) => a == b,
		(Value::Number(a), Value::Number(b)) => {
			if a.is_f64() != b.is_f64() {
				false
			} else if a.is_f64() {
				let a = a
					.as_f64()
					.ok_or_else(|| anyhow::anyhow!("JSON F64 protected number invalid"))?;
				let b = b
					.as_f64()
					.ok_or_else(|| anyhow::anyhow!("JSON F64 protected number invalid"))?;
				a.is_finite() && b.is_finite() && a.to_bits() == b.to_bits()
			} else {
				a == b
			}
		}
		(Value::Array(a), Value::Array(b)) => {
			if a.len() != b.len() {
				false
			} else {
				let mut same = true;
				for (a, b) in a.iter().zip(b) {
					same &= protected_equal(a, b, depth + 1, remaining)?;
				}
				same
			}
		}
		(Value::Object(a), Value::Object(b)) => {
			if a.len() != b.len() {
				false
			} else {
				let mut same = true;
				for (key, value) in a {
					if let Some(other) = b.get(key) {
						same &= protected_equal(value, other, depth + 1, remaining)?;
					} else {
						same = false;
					}
				}
				same
			}
		}
		_ => false,
	})
}

fn words_hex(words: &[u64]) -> String {
	words
		.iter()
		.flat_map(|word| word.to_le_bytes())
		.map(|b| format!("{b:02x}"))
		.collect()
}

/// Compare complete pinned JSON inputs, permitting only the 49 READ F64 words.
/// The original byte string, not a reserialization of it, is the inverse data.
pub(crate) fn compare(
	original: &[u8],
	candidate: &[u8],
	expected_original: &str,
	expected_candidate: &str,
) -> Result<Comparison> {
	if [original, candidate]
		.iter()
		.any(|raw| raw.is_empty() || raw.len() > MAX_CHECKPOINT_BYTES)
		|| !digest_shape(expected_original)
		|| !digest_shape(expected_candidate)
	{
		bail!("JSON F64 checkpoint byte or digest domain refused");
	}
	if digest(original) != expected_original || digest(candidate) != expected_candidate {
		bail!("JSON F64 complete checkpoint digest mismatch");
	}
	let mut before = super::rea_evidence::parse_unique_json(original)
		.map_err(|_| anyhow::anyhow!("invalid or duplicate-key original JSON F64 checkpoint"))?;
	let mut after = super::rea_evidence::parse_unique_json(candidate)
		.map_err(|_| anyhow::anyhow!("invalid or duplicate-key candidate JSON F64 checkpoint"))?;
	let old_words = network_words(&before)?;
	let new_words = network_words(&after)?;
	for (index, (old, new)) in old_words.iter().zip(&new_words).enumerate() {
		if !(READ_START..READ_START + 48).contains(&index) && index != READ_BIAS && old != new {
			bail!("JSON F64 candidate changes a protected non-READ network word");
		}
	}
	// Network values already have their stronger binary64 comparison. Preserve
	// every other JSON field recursively, including signed-zero F64 metadata.
	before
		.as_object_mut()
		.ok_or_else(|| anyhow::anyhow!("JSON F64 root object required"))?
		.insert("network".into(), Value::Null);
	after
		.as_object_mut()
		.ok_or_else(|| anyhow::anyhow!("JSON F64 root object required"))?
		.insert("network".into(), Value::Null);
	if !protected_equal(&before, &after, 0, &mut 65536)? {
		bail!("JSON F64 candidate changes protected checkpoint structure or metadata");
	}
	let original_read_words = std::array::from_fn(|index| {
		old_words[if index == 48 {
			READ_BIAS
		} else {
			READ_START + index
		}]
	});
	let candidate_read_words: [u64; 49] = std::array::from_fn(|index| {
		new_words[if index == 48 {
			READ_BIAS
		} else {
			READ_START + index
		}]
	});
	let changed = original_read_words
		.iter()
		.zip(&candidate_read_words)
		.enumerate()
		.filter_map(|(index, (old, new))| (old != new).then_some(index))
		.collect();
	Ok(Comparison {
		schema: "hepta.weight-json-f64.read49-representation-protection.v1",
		original_sha256: expected_original.into(),
		candidate_sha256: expected_candidate.into(),
		original_bytes: original.len(),
		candidate_bytes: candidate.len(),
		original_read_f64_le_hex: words_hex(&original_read_words),
		candidate_read_f64_le_hex: words_hex(&candidate_read_words),
		original_read_words,
		#[cfg(test)]
		candidate_read_words,
		changed_read_word_coordinates: changed,
		protected_network_words: NETWORK_PARAMETERS - 49,
		protected_json_structure_verified: true,
		all_network_parameters_finite_and_bounded: true,
		unchanged_non_read_file_bytes_claimed: false,
		edit_norm_or_behavior_evaluated: false,
		admitted: false,
		production_eligible: false,
	})
}

#[cfg(test)]
#[path = "weight_json_f64_tests.rs"]
mod weight_json_f64_tests;
