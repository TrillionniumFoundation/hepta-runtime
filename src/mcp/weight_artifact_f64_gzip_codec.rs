// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Bounded gzip/F64 projection for the typed research artifact owner.
//! Gzip bytes are never regenerated. Non-Q JSON values must retain their
//! exact raw spelling, a deliberately stricter rule than semantic equality.
use anyhow::{anyhow, bail, Context, Result};
use num_bigint::{BigInt, BigUint};
use serde::{Deserialize, Serialize};
use serde_json::{value::RawValue, Value};
use std::collections::BTreeMap;
use std::io::{Cursor, Read};

pub(super) const MAX_GZIP_BYTES: usize = 192 * 1024;
pub(super) const MAX_EXPANDED_BYTES: usize = 8 * 1024 * 1024;
pub(super) const HEAD_WORDS: usize = 196;
pub(super) const Q_WORDS: usize = 147;
pub(super) const HEAD_BYTES: usize = HEAD_WORDS * 8;
pub(super) const HEADER_BYTES: usize = 384;
const MAG: u64 = 0x7fff_ffff_ffff_ffff;
const WEIGHT_CAP: u64 = 0x5f30_0000_0000_0000;

#[derive(Clone)]
pub(super) struct Model {
	pub head: Vec<u64>,
	pub non_q: Vec<u8>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SquaredBudget {
	pub numerator_hex: String,
	pub denominator_hex: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct ExactStep {
	pub sum_grid_squared_hex: String,
	pub grid_squared_denominator_power_of_two: u32,
	pub checked_parameters: usize,
	pub budget: SquaredBudget,
	pub within_budget: bool,
	pub original_parent_radius4_recomputed: bool,
}

fn integer(text: &str) -> Result<BigUint> {
	if text.is_empty()
		|| text.len() > 2048
		|| text
			.bytes()
			.any(|c| !c.is_ascii_digit() && !(b'a'..=b'f').contains(&c))
	{
		bail!("bounded canonical unsigned hexadecimal integer required");
	}
	let value = BigUint::parse_bytes(text.as_bytes(), 16).context("hexadecimal integer")?;
	if value.to_str_radix(16) != text {
		bail!("noncanonical hexadecimal integer");
	}
	Ok(value)
}

fn grid(word: u64) -> Result<BigInt> {
	let exponent = (word >> 52) & 2047;
	let fraction = word & ((1_u64 << 52) - 1);
	if exponent == 2047 {
		bail!("finite F64 word required");
	}
	let magnitude = if exponent == 0 {
		BigUint::from(fraction)
	} else {
		BigUint::from((1_u64 << 52) | fraction) << ((exponent - 1) as usize)
	};
	let value = BigInt::from(magnitude);
	Ok(if word >> 63 == 0 { value } else { -value })
}

fn number_word(raw: &RawValue) -> Result<u64> {
	let text = raw.get();
	if text.len() > 400 {
		bail!("bounded F64 numeric token required");
	}
	let parsed: Value = serde_json::from_str(text).context("numeric parameter token")?;
	if !parsed.is_number() {
		bail!("parameter is not a JSON number");
	}
	let value: f64 = text.parse().context("binary64 parameter parsing")?;
	if !value.is_finite() {
		bail!("nonfinite F64 parameter");
	}
	let is_integer = !text.contains(['.', 'e', 'E']);
	let mut word = value.to_bits();
	if is_integer {
		let whole = BigInt::parse_bytes(text.as_bytes(), 10).context("exact integer token")?;
		if whole.magnitude().bits() > 1024 {
			bail!("integer parameter exceeds the original codec domain");
		}
		// Python's original integer -0 is +0 when projected to binary64.
		if whole == BigInt::from(0_u8) {
			word = 0;
		}
		if grid(word)? != whole << 1074_usize {
			bail!("integer parameter is not represented exactly in F64");
		}
	}
	Ok(word)
}

pub(super) fn parse_model(raw: &[u8]) -> Result<Model> {
	if raw.is_empty() || raw.len() > MAX_GZIP_BYTES {
		bail!("typed gzip checkpoint exceeds the 192 KiB transport bound");
	}
	let mut decoder = flate2::bufread::GzDecoder::new(Cursor::new(raw));
	let mut decoded = Vec::new();
	(&mut decoder)
		.take((MAX_EXPANDED_BYTES + 1) as u64)
		.read_to_end(&mut decoded)?;
	if decoded.len() > MAX_EXPANDED_BYTES {
		bail!("expanded checkpoint exceeds 8 MiB");
	}
	if decoder.into_inner().position() != raw.len() as u64 {
		bail!("exactly one complete gzip member without trailing bytes required");
	}
	// Retain the existing recursive duplicate-key/nonfinite rejection.
	let semantic = crate::mcp::rea_evidence::parse_unique_json(&decoded)?;
	if semantic["schema"] != "joint-policy-v1"
		|| semantic["public_dimensions"] != 43
		|| semantic["head_dimensions"] != serde_json::json!([85, 48, 4])
	{
		bail!("original joint-policy-v1 schema and public/head dimensions required");
	}
	let mut top: BTreeMap<String, Box<RawValue>> = serde_json::from_slice(&decoded)?;
	let network = top.remove("network").context("network object")?;
	let mut net: BTreeMap<String, Box<RawValue>> = serde_json::from_str(network.get())?;
	if net.keys().map(String::as_str).collect::<Vec<_>>() != ["b1", "b2", "w1", "w2"] {
		bail!("exact original four-tensor network required");
	}
	let sem = semantic["network"].as_object().context("network object")?;
	let w1 = sem["w1"].as_array().context("W1 rows")?;
	let b1 = sem["b1"].as_array().context("b1 axis")?;
	if w1.len() != 48
		|| b1.len() != 48
		|| b1.iter().any(|v| !v.is_number())
		|| w1.iter().any(|v| {
			v.as_array()
				.is_none_or(|row| row.len() != 85 || row.iter().any(|n| !n.is_number()))
		}) {
		bail!("original 48 by85 upstream dimensions required");
	}
	let w2 = net.remove("w2").context("w2")?;
	let b2 = net.remove("b2").context("b2")?;
	let rows: Vec<Vec<Box<RawValue>>> = serde_json::from_str(w2.get())?;
	let biases: Vec<Box<RawValue>> = serde_json::from_str(b2.get())?;
	if rows.len() != 4 || biases.len() != 4 || rows.iter().any(|row| row.len() != 48) {
		bail!("complete four by49 head required");
	}
	let mut head = Vec::with_capacity(HEAD_WORDS);
	for (row, bias) in rows.iter().zip(&biases) {
		for raw in row.iter().chain(std::iter::once(bias)) {
			head.push(number_word(raw)?);
		}
	}
	if head[..Q_WORDS].iter().any(|w| (w & MAG) > WEIGHT_CAP) {
		bail!("Q147 exceeds qualified literal F64 bound");
	}
	let mut protected = BTreeMap::<String, String>::new();
	for (key, raw) in top {
		protected.insert(format!("top:{key}"), raw.get().to_owned());
	}
	for (key, raw) in net {
		protected.insert(format!("network:{key}"), raw.get().to_owned());
	}
	for (i, raw) in rows[3].iter().enumerate() {
		protected.insert(format!("belief:weight:{i:02}"), raw.get().to_owned());
	}
	protected.insert("belief:bias".into(), biases[3].get().to_owned());
	Ok(Model {
		head,
		non_q: serde_json::to_vec(&protected)?,
	})
}

pub(super) fn word_bytes(words: &[u64]) -> Vec<u8> {
	words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

pub(super) fn decode_hex(text: &str, max_bytes: usize) -> Result<Vec<u8>> {
	if text.is_empty()
		|| max_bytes == 0
		|| max_bytes > MAX_GZIP_BYTES
		|| !text.len().is_multiple_of(2)
		|| text.len() / 2 > max_bytes
	{
		bail!("typed F64 hex requires a nonempty, field-bounded whole-byte extent");
	}
	text.as_bytes()
		.as_chunks::<2>()
		.0
		.iter()
		.map(|pair| {
			let digit = |byte| match byte {
				b'0'..=b'9' => Ok(byte - b'0'),
				b'a'..=b'f' => Ok(byte - b'a' + 10),
				_ => bail!("typed F64 hex requires lowercase hexadecimal"),
			};
			Ok(digit(pair[0])? * 16 + digit(pair[1])?)
		})
		.collect()
}

pub(super) fn changed_q(source: &Model, target: &Model) -> Result<Vec<(usize, u64, u64)>> {
	if source.head.len() != HEAD_WORDS
		|| target.head.len() != HEAD_WORDS
		|| source.non_q != target.non_q
		|| source.head[Q_WORDS..] != target.head[Q_WORDS..]
	{
		bail!("whole non-Q JSON values or literal Belief49 words changed");
	}
	let edits: Vec<_> = source.head[..Q_WORDS]
		.iter()
		.zip(&target.head[..Q_WORDS])
		.enumerate()
		.filter(|(_, (a, b))| a != b)
		.map(|(i, (&a, &b))| (i, a, b))
		.collect();
	if edits.is_empty() || edits.len() > Q_WORDS {
		bail!("nonempty Q147-only edit required");
	}
	Ok(edits)
}

pub(super) fn exact_step(
	source: &Model,
	target: &Model,
	budget: &SquaredBudget,
) -> Result<ExactStep> {
	let numerator = integer(&budget.numerator_hex)?;
	let denominator = integer(&budget.denominator_hex)?;
	if denominator == BigUint::from(0_u8) {
		bail!("positive exact denominator required");
	}
	let mut sum = BigUint::from(0_u8);
	for (&a, &b) in source.head[..Q_WORDS].iter().zip(&target.head[..Q_WORDS]) {
		let difference = grid(b)? - grid(a)?;
		let magnitude = difference.magnitude();
		sum += magnitude * magnitude;
	}
	if sum.bits() > 4224 {
		bail!("exact F64 accumulator exceeds its proven envelope");
	}
	let within = &sum * denominator <= numerator << 2148_usize;
	Ok(ExactStep {
		sum_grid_squared_hex: sum.to_str_radix(16),
		grid_squared_denominator_power_of_two: 2148,
		checked_parameters: Q_WORDS,
		budget: budget.clone(),
		within_budget: within,
		original_parent_radius4_recomputed: false,
	})
}

pub(super) struct Bindings<'a> {
	pub owner: &'a str,
	pub source_gzip: &'a str,
	pub target_gzip: &'a str,
	pub source_head: &'a str,
	pub target_head: &'a str,
	pub problem: &'a str,
	pub request: &'a str,
	pub protocol: &'a str,
	pub original_r3: &'a str,
}

pub(super) fn patch_request(
	edits: &[(usize, u64, u64)],
	generation: u64,
	direction: u64,
	ids: Bindings<'_>,
) -> Result<(Vec<u8>, Vec<u8>)> {
	if edits.is_empty() || edits.len() > Q_WORDS || generation == u64::MAX || direction > 1 {
		bail!("typed F64 patch extent, generation or direction");
	}
	let mut header = vec![0_u8; HEADER_BYTES];
	for (offset, word) in [
		(0, u64::from_le_bytes(*b"HQ64PT01")),
		(8, 1),
		(16, edits.len() as u64),
		(24, 32),
		(32, 8),
		(40, HEAD_BYTES as u64),
		(48, 0),
		(56, Q_WORDS as u64),
		(256, generation),
		(264, generation + 1),
		(272, direction),
		(280, 1),
	] {
		header[offset..offset + 8].copy_from_slice(&word.to_le_bytes());
	}
	for (offset, text) in [
		(64, ids.owner),
		(96, ids.source_gzip),
		(128, ids.target_gzip),
		(160, ids.source_head),
		(192, ids.target_head),
		(224, ids.problem),
		(288, ids.request),
		(320, ids.protocol),
		(352, ids.original_r3),
	] {
		if !crate::mcp::weight_config::valid_sha256(text) {
			bail!("exact header commitment");
		}
		let bytes = decode_hex(text, 32)?;
		header[offset..offset + 32].copy_from_slice(&bytes);
	}
	let mut request = header.clone();
	let mut last = None;
	for &(i, before, after) in edits {
		if i >= Q_WORDS || last.is_some_and(|previous| previous >= i) {
			return Err(anyhow!("ordered unique Q-only records"));
		}
		last = Some(i);
		for word in [i as u64, (i * 8) as u64, before, after] {
			request.extend_from_slice(&word.to_le_bytes());
		}
	}
	Ok((request, header))
}
