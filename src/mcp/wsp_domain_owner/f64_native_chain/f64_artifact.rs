// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Full retained fit53 gzip, canonical JSON and source-proved 196-word identity.
//! No model inference, F32 conversion, parameter search or production pointer.
use anyhow::{bail, Context, Result};
use flate2::read::MultiGzDecoder;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::io::Read;

pub(crate) const HEAD_BYTES: usize = 1568;
pub(crate) const CONTAINER_CAP: usize = 4 * 1024 * 1024;
pub(crate) const JSON_CAP: usize = 16 * 1024 * 1024;
pub(crate) const BIASES: [usize; 3] = [48, 97, 146];

pub(crate) fn sha(raw: &[u8]) -> String {
	Sha256::digest(raw)
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect()
}
pub(crate) fn digest(s: &str) -> Result<()> {
	if s.len() != 64
		|| s.bytes().all(|c| c == b'0')
		|| !s
			.bytes()
			.all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
	{
		bail!("nonzero canonical SHA-256 required");
	}
	Ok(())
}
pub(crate) fn decimal(s: &str) -> Result<u64> {
	let n: u64 = s.parse().context("full u64 decimal required")?;
	if n.to_string() != s {
		bail!("canonical full u64 decimal required");
	}
	Ok(n)
}
pub(crate) fn hex(raw: &[u8]) -> String {
	raw.iter().map(|b| format!("{b:02x}")).collect()
}
pub(crate) fn unhex(s: &str, extent: usize) -> Result<Vec<u8>> {
	if extent > JSON_CAP || s.len() != extent * 2 {
		bail!("exact hex extent required");
	}
	let nibble = |c: u8| -> Result<u8> {
		match c {
			b'0'..=b'9' => Ok(c - b'0'),
			b'a'..=b'f' => Ok(c - b'a' + 10),
			_ => bail!("lowercase byte hex required"),
		}
	};
	s.as_bytes()
		.chunks_exact(2)
		.map(|p| Ok(nibble(p[0])? * 16 + nibble(p[1])?))
		.collect()
}
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Pin {
	pub bytes: u64,
	pub sha256: String,
}
impl Pin {
	pub(crate) fn of(raw: &[u8]) -> Self {
		Self {
			bytes: raw.len() as u64,
			sha256: sha(raw),
		}
	}
	pub(crate) fn check(&self, raw: &[u8], cap: usize) -> Result<()> {
		digest(&self.sha256)?;
		if raw.len() > cap || self.bytes != raw.len() as u64 || self.sha256 != sha(raw) {
			bail!("complete immutable byte identity differs");
		}
		Ok(())
	}
}
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Triplet {
	pub artifact: Pin,
	pub canonical: Pin,
	pub payload: Pin,
}

fn parse(raw: &[u8]) -> Result<Value> {
	if raw.is_empty() || raw.len() > JSON_CAP {
		bail!("bounded complete JSON required");
	}
	crate::mcp::rea_evidence::parse_unique_json(raw)
}
fn number(v: &Value) -> Result<f64> {
	let n = v.as_f64().context("finite model number required")?;
	if !n.is_finite() {
		bail!("nonfinite model number");
	}
	Ok(n)
}
fn same(a: &Value, b: &Value) -> Result<bool> {
	Ok(match (a, b) {
		(Value::Number(x), Value::Number(y)) => {
			if x.is_f64() && y.is_f64() {
				number(a)?.to_bits() == number(b)?.to_bits()
			} else {
				x.is_f64() == y.is_f64() && x.to_string() == y.to_string()
			}
		}
		(Value::Array(a), Value::Array(b)) => {
			if a.len() != b.len() {
				false
			} else {
				let mut yes = true;
				for (a, b) in a.iter().zip(b) {
					yes &= same(a, b)?;
				}
				yes
			}
		}
		(Value::Object(a), Value::Object(b)) => {
			if a.len() != b.len() {
				false
			} else {
				let mut yes = true;
				for (key, value) in a {
					yes &= match b.get(key) {
						Some(other) => same(value, other)?,
						None => false,
					};
				}
				yes
			}
		}
		_ => a == b,
	})
}
fn head(model: &Value) -> Result<Vec<u8>> {
	if model["schema"] != "joint-policy-v1"
		|| model["family"] != "renewal"
		|| model["head_dimensions"] != serde_json::json!([85, 48, 4])
		|| model["public_dimensions"] != 43
	{
		bail!("frozen fit53 layout differs");
	}
	let net = model["network"]
		.as_object()
		.context("network object required")?;
	if net.len() != 4
		|| ["w1", "b1", "w2", "b2"]
			.iter()
			.any(|k| !net.contains_key(*k))
	{
		bail!("four-field frozen network required");
	}
	for (name, rows, cols) in [("w1", 48, 85), ("w2", 4, 48)] {
		let a = net[name].as_array().context("matrix required")?;
		if a.len() != rows {
			bail!("matrix rows differ");
		}
		for row in a {
			let r = row.as_array().context("matrix row required")?;
			if r.len() != cols {
				bail!("matrix columns differ");
			}
			for v in r {
				number(v)?;
			}
		}
	}
	for (name, n) in [("b1", 48), ("b2", 4)] {
		let a = net[name].as_array().context("bias required")?;
		if a.len() != n {
			bail!("bias extent differs");
		}
		for v in a {
			number(v)?;
		}
	}
	let mut out = Vec::with_capacity(HEAD_BYTES);
	for i in 0..4 {
		for j in 0..48 {
			out.extend(number(&net["w2"][i][j])?.to_le_bytes());
		}
		out.extend(number(&net["b2"][i])?.to_le_bytes());
	}
	Ok(out)
}
pub(crate) struct Snapshot {
	pub raw: Vec<u8>,
	pub canonical: Vec<u8>,
	pub payload: Vec<u8>,
	pub pins: Triplet,
	model: Value,
}
impl Snapshot {
	pub(crate) fn from_bytes(raw: Vec<u8>, canonical: Vec<u8>, pins: &Triplet) -> Result<Self> {
		pins.artifact.check(&raw, CONTAINER_CAP)?;
		pins.canonical.check(&canonical, JSON_CAP)?;
		let mut expanded = Vec::new();
		MultiGzDecoder::new(raw.as_slice())
			.take((JSON_CAP + 1) as u64)
			.read_to_end(&mut expanded)?;
		if expanded.len() > JSON_CAP {
			bail!("checkpoint decompression cap");
		}
		let model = parse(&expanded)?;
		if !same(&model, &parse(&canonical)?)? {
			bail!("whole canonical/gzip model differs");
		}
		let payload = head(&model)?;
		pins.payload.check(&payload, HEAD_BYTES)?;
		Ok(Self {
			raw,
			canonical,
			payload,
			pins: pins.clone(),
			model,
		})
	}
}
pub(crate) struct Pair {
	pub parent: Snapshot,
	pub candidate: Snapshot,
	pub forward: Vec<u8>,
	pub inverse: Vec<u8>,
	pub changed: Vec<usize>,
}
impl Pair {
	pub(crate) fn new(parent: Snapshot, candidate: Snapshot, support: &[usize]) -> Result<Self> {
		if support.is_empty()
			|| support.windows(2).any(|w| w[0] >= w[1])
			|| support.iter().any(|i| !BIASES.contains(i))
		{
			bail!("named continuation-bias support required");
		}
		let mut outside = candidate.model.clone();
		outside["network"]["b2"] = parent.model["network"]["b2"].clone();
		if !same(&parent.model, &outside)? {
			bail!("candidate changes outside continuation biases");
		}
		let mut changed = Vec::new();
		let mut forward = Vec::new();
		let mut inverse = Vec::new();
		for i in 0..196 {
			let a = &parent.payload[i * 8..i * 8 + 8];
			let b = &candidate.payload[i * 8..i * 8 + 8];
			if a != b {
				if !support.contains(&i) {
					bail!("protected F64 word changed");
				}
				changed.push(i);
				forward.extend((i as u64).to_le_bytes());
				forward.extend(a);
				forward.extend(b);
				inverse.extend((i as u64).to_le_bytes());
				inverse.extend(b);
				inverse.extend(a);
			}
		}
		if changed.is_empty() {
			bail!("empty edit is outside this frozen transaction");
		}
		Ok(Self {
			parent,
			candidate,
			forward,
			inverse,
			changed,
		})
	}
	/// Separate named weight+bias profile. The legacy bias-only constructor above
	/// is unchanged. No other head, trunk, Belief or metadata field may differ.
	pub(crate) fn new_two_coordinate(parent: Snapshot, candidate: Snapshot) -> Result<Self> {
		let mut outside = candidate.model.clone();
		outside["network"]["w2"][2][15] = parent.model["network"]["w2"][2][15].clone();
		outside["network"]["b2"][2] = parent.model["network"]["b2"][2].clone();
		if !same(&parent.model, &outside)? {
			bail!("two-coordinate candidate changes complete-model protected content");
		}
		let support = [113usize, 146usize];
		let mut changed = Vec::new();
		let mut forward = Vec::new();
		let mut inverse = Vec::new();
		for i in 0..196 {
			let a = &parent.payload[i * 8..i * 8 + 8];
			let b = &candidate.payload[i * 8..i * 8 + 8];
			if a != b {
				if !support.contains(&i) {
					bail!("two-coordinate protected head word changed");
				}
				changed.push(i);
				forward.extend((i as u64).to_le_bytes());
				forward.extend(a);
				forward.extend(b);
				inverse.extend((i as u64).to_le_bytes());
				inverse.extend(b);
				inverse.extend(a);
			}
		}
		if changed != support {
			bail!("exact two changed physical words required");
		}
		Ok(Self {
			parent,
			candidate,
			forward,
			inverse,
			changed,
		})
	}
	pub(crate) fn restored(&self, output: &[u8], fresh: &Snapshot) -> Result<()> {
		if output != self.parent.payload
			|| fresh.raw != self.parent.raw
			|| fresh.canonical != self.parent.canonical
			|| fresh.payload != self.parent.payload
			|| fresh.pins != self.parent.pins
		{
			bail!("full196/canonical/original-gzip restoration differs");
		}
		Ok(())
	}
}
#[cfg(test)]
#[path = "f64_artifact_tests.rs"]
mod tests;
