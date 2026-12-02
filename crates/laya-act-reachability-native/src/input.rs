// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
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

//! Complete-byte admission for one reviewed ACT architecture and retained inputs.
//! Source witnesses bind semantics; they are not dynamically executed Python.
use crate::math::{shift, Word};
use anyhow::{bail, ensure, Context, Result};
use hepta_weight_program_native::json;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

pub const RESIDENT_SOURCE: &str =
	"5d4c0dc65fd5b765f4f01e949220854a352ef5cb2e984e5551d2470ec4f34cdb";
pub const ORIGINAL_SOURCE: &str =
	"64bfa801f4d98c795f64d76fedea70c377b5b9225a26d73c426893e5338be29d";
const MAX_FILE: usize = 2 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pinned {
	pub sha256: String,
	pub bytes_hex: String,
}

impl Pinned {
	pub(crate) fn decode(&self, max: usize) -> Result<Vec<u8>> {
		let bytes = json::unhex(&self.bytes_hex, max)?;
		json::bind(&bytes, &self.sha256)?;
		Ok(bytes)
	}
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
	pub schema: String,
	pub head: Pinned,
	pub adapter: Pinned,
	pub parent_adapter: Pinned,
	pub resident_source: Pinned,
	pub original_model_source: Pinned,
	pub features: Vec<Pinned>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Descriptor {
	dtype: String,
	shape: Vec<usize>,
	data_offsets: [usize; 2],
}

#[derive(Clone)]
pub struct Tensor {
	pub dtype: String,
	pub shape: Vec<usize>,
	pub data: Vec<u8>,
}

impl Tensor {
	pub fn words(&self) -> Result<Vec<Word>> {
		match self.dtype.as_str() {
			"F16" => self
				.data
				.chunks_exact(2)
				.map(|b| Word::f16(u16::from_le_bytes([b[0], b[1]])))
				.collect(),
			"F32" => self
				.data
				.chunks_exact(4)
				.map(|b| Word::f32(u32::from_le_bytes([b[0], b[1], b[2], b[3]])))
				.collect(),
			_ => bail!("numeric tensor required"),
		}
	}
}

pub fn safetensors(bytes: &[u8]) -> Result<BTreeMap<String, Tensor>> {
	ensure!(
		bytes.len() >= 10 && bytes.len() <= MAX_FILE,
		"bounded complete safetensors required"
	);
	let header_len = usize::try_from(u64::from_le_bytes(bytes[..8].try_into()?))?;
	ensure!(
		(2..=65536).contains(&header_len),
		"bounded safetensors header required"
	);
	let data_start = header_len
		.checked_add(8)
		.context("header extent overflow")?;
	ensure!(data_start <= bytes.len(), "truncated safetensors header");
	let header = json::parse(&bytes[8..data_start])?;
	let object = header.as_object().context("safetensors object required")?;
	ensure!(
		!object.is_empty() && object.len() <= 17,
		"bounded tensor count required"
	);
	let mut tensors = BTreeMap::new();
	let mut extents = Vec::new();
	for (name, value) in object {
		if name == "__metadata__" {
			ensure!(
				value
					.as_object()
					.is_some_and(|m| m.values().all(|v| v.is_string())),
				"metadata must be string-valued"
			);
			continue;
		}
		ensure!(
			!name.is_empty() && name.len() <= 128,
			"bounded nonempty tensor name required"
		);
		let d: Descriptor = serde_json::from_value(value.clone())?;
		ensure!(
			(1..=4).contains(&d.shape.len()),
			"bounded positive tensor rank required"
		);
		let mut count = 1usize;
		for dimension in &d.shape {
			ensure!(*dimension > 0, "empty tensor is outside this profile");
			count = count
				.checked_mul(*dimension)
				.context("tensor shape overflow")?;
		}
		ensure!(count <= 262144, "tensor element limit");
		let width = match d.dtype.as_str() {
			"F16" => 2,
			"F32" => 4,
			"BOOL" => 1,
			_ => bail!("unsupported tensor dtype"),
		};
		let [start, end] = d.data_offsets;
		ensure!(
			end >= start && end <= bytes.len() - data_start,
			"invalid tensor extent"
		);
		ensure!(
			end - start == count * width,
			"tensor extent does not match shape"
		);
		let tensor = Tensor {
			dtype: d.dtype,
			shape: d.shape,
			data: bytes[data_start + start..data_start + end].to_vec(),
		};
		if tensor.dtype == "BOOL" {
			ensure!(
				tensor.data.iter().all(|&b| b <= 1),
				"noncanonical BOOL tensor"
			);
		} else {
			tensor.words()?;
		}
		extents.push((start, end));
		tensors.insert(name.clone(), tensor);
	}
	extents.sort_unstable();
	let mut cursor = 0;
	for (start, end) in extents {
		ensure!(start == cursor, "tensor gap or overlap");
		cursor = end;
	}
	ensure!(
		cursor == bytes.len() - data_start,
		"unaccounted tensor bytes"
	);
	Ok(tensors)
}

fn tensor<'a>(
	table: &'a BTreeMap<String, Tensor>,
	name: &str,
	dtype: &str,
	shape: &[usize],
) -> Result<&'a Tensor> {
	let value = table
		.get(name)
		.with_context(|| format!("missing tensor {name}"))?;
	ensure!(
		value.dtype == dtype && value.shape == shape,
		"wrong dtype/shape for {name}"
	);
	Ok(value)
}

fn scorer_layout(table: &BTreeMap<String, Tensor>) -> Result<()> {
	for (name, shape) in [
		("model.scorer.1.A", [2, 768]),
		("model.scorer.1.B", [4, 2]),
		("model.scorer.3.A", [1, 768]),
		("model.scorer.3.B", [1, 1]),
	] {
		tensor(table, name, "F32", &shape)?;
	}
	Ok(())
}

pub struct Admitted {
	pub w1: Vec<Word>,
	pub b1: Vec<Word>,
	pub w2: Vec<Word>,
	pub b2: Vec<Word>,
	pub a: Vec<Word>,
	pub b: Vec<Word>,
	pub inputs: Vec<Vec<Word>>,
	pub input_power: usize,
	pub identities: serde_json::Value,
}

pub fn admit(bytes: &[u8]) -> Result<Admitted> {
	let request: Request = serde_json::from_value(json::parse(bytes)?)?;
	ensure!(
		request.schema == "hepta.laya.act.exact-real-request.v1",
		"unsupported request profile"
	);
	ensure!(
		request.features.len() == 42,
		"exactly 42 retained rows required"
	);
	let mut unique = BTreeSet::new();
	ensure!(
		request.features.iter().all(|p| unique.insert(&p.sha256)),
		"duplicate retained feature file"
	);
	for (source, expected) in [
		(&request.resident_source, RESIDENT_SOURCE),
		(&request.original_model_source, ORIGINAL_SOURCE),
	] {
		ensure!(source.sha256 == expected, "unreviewed source semantics");
		let raw = source.decode(128 * 1024)?;
		std::str::from_utf8(&raw).context("source witness must be UTF-8")?;
	}
	let head = safetensors(&request.head.decode(MAX_FILE)?)?;
	ensure!(head.len() == 5, "complete five-tensor ACT slice required");
	tensor(&head, "temperature", "F32", &[3])?;
	let w1 = tensor(&head, "act_head.0.weight", "F16", &[256, 772])?.words()?;
	let b1 = tensor(&head, "act_head.0.bias", "F16", &[256])?.words()?;
	let w2 = tensor(&head, "act_head.2.weight", "F16", &[2, 256])?.words()?;
	let b2 = tensor(&head, "act_head.2.bias", "F16", &[2])?.words()?;
	let adapter = safetensors(&request.adapter.decode(MAX_FILE)?)?;
	ensure!(adapter.len() == 6, "complete six-tensor adapter required");
	scorer_layout(&adapter)?;
	let a = tensor(&adapter, "model.act_head.2.A", "F32", &[1, 64])?.words()?;
	let b = tensor(&adapter, "model.act_head.2.B", "F32", &[2, 1])?.words()?;
	let parent = safetensors(&request.parent_adapter.decode(MAX_FILE)?)?;
	ensure!(parent.len() == 4, "scorer-only four-tensor parent required");
	scorer_layout(&parent)?;
	let mut inputs = Vec::new();
	let mut input_power = 0;
	for feature in &request.features {
		let table = safetensors(&feature.decode(MAX_FILE)?)?;
		ensure!(
			table.len() == 6,
			"complete six-tensor retained feature required"
		);
		for (name, shape) in [
			("g", vec![1, 7, 768]),
			("m", vec![1, 7, 768]),
			("original_act", vec![1, 2]),
			("original_price", vec![1, 7]),
		] {
			tensor(&table, name, "F32", &shape)?;
		}
		let mask = tensor(&table, "marker_mask", "BOOL", &[1, 7])?;
		ensure!(
			mask.data.iter().all(|&b| b == 1),
			"only actual k=7 all-valid masks are admitted"
		);
		let input = tensor(&table, "act_input", "F32", &[1, 772])?;
		ensure!(
			input.data[771 * 4..772 * 4] == 0x3ce0_e0e1u32.to_le_bytes(),
			"fixed F32 k/255 must encode actual k=7"
		);
		let words = input.words()?;
		for (index, word) in words.iter().enumerate() {
			if (768..771).contains(&index) {
				let n = word.large_fixed(149)?;
				ensure!(
					n >= hepta_exact_core::integer::Integer::zero()
						&& n <= hepta_exact_core::integer::Integer::from_u64(1).checked_shl(149)?,
					"retained confidence lies outside [0,1]"
				);
			} else {
				input_power = input_power.max(word.denominator_power());
			}
		}
		inputs.push(words);
	}
	ensure!(
		input_power <= 64,
		"retained dyadics exceed checked-i128 arithmetic profile"
	);
	let bound = shift(8192, input_power)?;
	for row in &inputs {
		for (index, word) in row.iter().enumerate() {
			if !(768..771).contains(&index) {
				ensure!(
					word.fixed(input_power)?.unsigned_abs() <= bound as u128,
					"retained coordinate magnitude exceeds arithmetic profile"
				);
			}
		}
	}
	let identities = serde_json::json!({
		"head_sha256":request.head.sha256, "adapter_sha256":request.adapter.sha256,
		"parent_adapter_sha256":request.parent_adapter.sha256,
		"resident_source_sha256":request.resident_source.sha256,
		"original_model_source_sha256":request.original_model_source.sha256,
		"ordered_feature_sha256":request.features.iter().map(|p| &p.sha256).collect::<Vec<_>>()
	});
	Ok(Admitted {
		w1,
		b1,
		w2,
		b2,
		a,
		b,
		inputs,
		input_power,
		identities,
	})
}
