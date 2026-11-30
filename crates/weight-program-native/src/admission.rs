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

//! Complete small-checkpoint admission keeps F32 safetensors and F64 JSON families distinct.
use crate::json::{self, bind, framed_sha, sha};
use anyhow::{ensure, Context, Result};
use hepta_wisa_typed_qualification::{Parameter, Storage, MAX_ELEMENTS, MAX_PARAMETERS};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
pub const MAX_CHECKPOINT_BYTES: usize = 2 * 1024 * 1024;
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Family {
	SafetensorsF32,
	HeptaNeuronF64FrozenHidden,
}
#[derive(Clone)]
struct Extent {
	start: usize,
	len: usize,
}
#[derive(Clone)]
pub struct Model {
	family: Family,
	bytes: Vec<u8>,
	sha: String,
	parameters: Vec<Parameter>,
	extents: Vec<Extent>,
	header_end: usize,
	document: Option<Value>,
	trunk_sha: Option<String>,
}
fn f64_value(v: &Value) -> Result<f64> {
	let x = v.as_f64().context("numeric F64 required")?;
	ensure!(x.is_finite(), "finite F64 required");
	Ok(x)
}
fn matrix(v: &Value, rows: usize, cols: usize) -> Result<Vec<f64>> {
	let a = v.as_array().context("matrix array required")?;
	ensure!(a.len() == rows, "matrix rows");
	let mut out = Vec::with_capacity(rows * cols);
	for row in a {
		let row = row.as_array().context("matrix row")?;
		ensure!(row.len() == cols, "matrix columns");
		for x in row {
			out.push(f64_value(x)?);
		}
	}
	Ok(out)
}
fn vector(v: &Value, count: usize) -> Result<Vec<f64>> {
	let a = v.as_array().context("vector array required")?;
	ensure!(a.len() == count, "vector length");
	a.iter().map(f64_value).collect()
}
fn numeric_identity(document: &Value, omit_head: bool) -> Result<(usize, String)> {
	let rows = json::numeric_leaves(document)?;
	let selected: Vec<_> = rows
		.iter()
		.filter(|(p, _)| {
			!omit_head || !(p.starts_with("/network/w2/") || p.starts_with("/network/b2/"))
		})
		.collect();
	let mut bytes = Vec::new();
	for (p, w) in &selected {
		bytes.extend((p.len() as u64).to_le_bytes());
		bytes.extend(p.as_bytes());
		bytes.extend(w.to_le_bytes());
	}
	Ok((
		selected.len(),
		framed_sha("hepta.weight.numeric-json-leaves.v1", &[&bytes]),
	))
}
impl Model {
	pub fn admit(family: Family, bytes: Vec<u8>, expected: &str) -> Result<Self> {
		ensure!(
			!bytes.is_empty() && bytes.len() <= MAX_CHECKPOINT_BYTES,
			"bounded checkpoint bytes"
		);
		let digest = bind(&bytes, expected)?;
		match family {
			Family::SafetensorsF32 => Self::safetensors(bytes, digest),
			Family::HeptaNeuronF64FrozenHidden => Self::neuron(bytes, digest),
		}
	}
	fn safetensors(bytes: Vec<u8>, digest: String) -> Result<Self> {
		ensure!(bytes.len() >= 8, "safetensors header length missing");
		let header_len = usize::try_from(u64::from_le_bytes(bytes[..8].try_into()?))?;
		ensure!(
			header_len > 0 && header_len <= 1024 * 1024,
			"bounded safetensors header"
		);
		let end = 8usize.checked_add(header_len).context("header overflow")?;
		let header = bytes.get(8..end).context("truncated header")?;
		ensure!(
			header.first() == Some(&b'{'),
			"safetensors JSON must begin with object"
		);
		let doc = json::parse(header)?;
		let map = doc.as_object().context("safetensors directory")?;
		let mut parameters = Vec::new();
		let mut extents = Vec::new();
		let mut total = 0usize;
		for (name, entry) in map {
			if name == "__metadata__" {
				let m = entry.as_object().context("metadata object")?;
				ensure!(
					m.values().all(Value::is_string),
					"metadata strings required"
				);
				continue;
			}
			ensure!(parameters.len() < MAX_PARAMETERS, "parameter count");
			let e = entry.as_object().context("tensor descriptor")?;
			ensure!(
				e.len() == 3
					&& e.contains_key("dtype")
					&& e.contains_key("shape")
					&& e.contains_key("data_offsets"),
				"exact tensor descriptor fields"
			);
			ensure!(
				e["dtype"] == "F32",
				"only F32 safetensors family is admitted"
			);
			let shape = e["shape"].as_array().context("tensor shape")?;
			ensure!(shape.len() == 2, "independent rank-two tensors required");
			let rows = usize::try_from(shape[0].as_u64().context("shape row integer")?)?;
			let cols = usize::try_from(shape[1].as_u64().context("shape col integer")?)?;
			let count = rows.checked_mul(cols).context("shape overflow")?;
			total = total
				.checked_add(count)
				.context("parameter count overflow")?;
			ensure!(total <= MAX_ELEMENTS, "typed ISA word bound");
			let offsets = e["data_offsets"].as_array().context("offset array")?;
			ensure!(offsets.len() == 2, "offset pair");
			let left = usize::try_from(offsets[0].as_u64().context("offset integer")?)?;
			let right = usize::try_from(offsets[1].as_u64().context("offset integer")?)?;
			let len = count.checked_mul(4).context("tensor extent overflow")?;
			ensure!(
				right.checked_sub(left) == Some(len),
				"shape storage extent mismatch"
			);
			let start = end.checked_add(left).context("tensor start overflow")?;
			let stop = start.checked_add(len).context("tensor end overflow")?;
			let raw = bytes
				.get(start..stop)
				.context("tensor extent exceeds complete source")?;
			let words = raw
				.as_chunks::<4>()
				.0
				.iter()
				.map(|a| u64::from(u32::from_le_bytes(*a)))
				.collect();
			parameters.push(Parameter::new(
				name.clone(),
				Storage::F32,
				rows,
				cols,
				words,
			)?);
			extents.push(Extent { start, len });
		}
		ensure!(!parameters.is_empty(), "nonempty parameter directory");
		let mut ranges: Vec<_> = extents.iter().map(|e| (e.start, e.len)).collect();
		ranges.sort_unstable();
		let mut cursor = end;
		for (start, len) in ranges {
			ensure!(start == cursor, "overlap or unaccounted data bytes");
			cursor = cursor.checked_add(len).context("extent overflow")?;
		}
		ensure!(cursor == bytes.len(), "trailing unaccounted data bytes");
		Ok(Self {
			family: Family::SafetensorsF32,
			bytes,
			sha: digest,
			parameters,
			extents,
			header_end: end,
			document: None,
			trunk_sha: None,
		})
	}
	fn neuron(bytes: Vec<u8>, digest: String) -> Result<Self> {
		let document = json::parse(&bytes)?;
		ensure!(
			document["schema"] == "joint-policy-v1"
				&& document["family"] == "renewal"
				&& document["n_grid"] == 31
				&& document["public_dimensions"] == 43
				&& document["head_dimensions"] == json!([85, 48, 4])
				&& document["parameter_count"] == 4332
				&& document["fit"]
					.as_u64()
					.is_some_and(|x| x <= u64::from(u32::MAX)),
			"qualified HeptaNeuron renewal schema, family and dimensions required"
		);
		let network = document
			.get("network")
			.and_then(Value::as_object)
			.context("HeptaNeuron network object")?;
		ensure!(
			network.len() == 4,
			"qualified network fields are exactly w1/b1/w2/b2"
		);
		let w1 = matrix(network.get("w1").context("w1")?, 48, 85)?;
		let b1 = vector(network.get("b1").context("b1")?, 48)?;
		let w2 = matrix(network.get("w2").context("w2")?, 4, 48)?;
		let b2 = vector(network.get("b2").context("b2")?, 4)?;
		let mut trunk = Vec::with_capacity((4080 + 48) * 8);
		for x in w1.iter().chain(&b1) {
			trunk.extend(x.to_le_bytes());
		}
		let trunk_sha = framed_sha("hepta.neuron.fixed-trunk.48x85.48.f64-le.v1", &[&trunk]);
		let mut head = Vec::with_capacity(196);
		for row in 0..4 {
			head.extend(w2[row * 48..(row + 1) * 48].iter().map(|x| x.to_bits()));
			head.push(b2[row].to_bits());
		}
		let parameters = vec![Parameter::new(
			"readout".to_owned(),
			Storage::F64,
			4,
			49,
			head,
		)?];
		numeric_identity(&document, false)?;
		Ok(Self {
			family: Family::HeptaNeuronF64FrozenHidden,
			bytes,
			sha: digest,
			parameters,
			extents: Vec::new(),
			header_end: 0,
			document: Some(document),
			trunk_sha: Some(trunk_sha),
		})
	}
	pub fn family(&self) -> Family {
		self.family
	}
	pub fn bytes(&self) -> &[u8] {
		&self.bytes
	}
	pub fn sha(&self) -> &str {
		&self.sha
	}
	pub fn parameters(&self) -> &[Parameter] {
		&self.parameters
	}
	pub fn trunk_sha(&self) -> Option<&str> {
		self.trunk_sha.as_deref()
	}
	pub fn same_fixed_family(&self, other: &Self) -> Result<()> {
		ensure!(self.family == other.family, "checkpoint family mismatch");
		ensure!(
			self.parameters.len() == other.parameters.len(),
			"parameter directory mismatch"
		);
		for (a, b) in self.parameters.iter().zip(&other.parameters) {
			ensure!(
				a.name() == b.name() && a.storage() == b.storage() && a.shape() == b.shape(),
				"parameter directory mismatch"
			);
		}
		match self.family {
			Family::SafetensorsF32 => ensure!(
				self.header_end == other.header_end
					&& self.bytes[..self.header_end] == other.bytes[..other.header_end],
				"F32 fixed header mismatch"
			),
			Family::HeptaNeuronF64FrozenHidden => {
				ensure!(
					self.trunk_sha == other.trunk_sha,
					"anchor and parent must share an unchanged trunk"
				);
				let a = self.document.as_ref().context("source JSON")?;
				let b = other.document.as_ref().context("other JSON")?;
				ensure!(
					numeric_identity(a, true)? == numeric_identity(b, true)?,
					"non-head numerical JSON words changed"
				);
				let mut a = a.clone();
				let mut b = b.clone();
				a["network"]["w2"] = Value::Null;
				a["network"]["b2"] = Value::Null;
				b["network"]["w2"] = Value::Null;
				b["network"]["b2"] = Value::Null;
				ensure!(a == b, "non-head JSON semantics changed");
			}
		}
		Ok(())
	}
	pub fn encode_candidate(&self, parameters: &[Parameter]) -> Result<Self> {
		ensure!(
			parameters.len() == self.parameters.len(),
			"complete candidate directory"
		);
		for (a, b) in self.parameters.iter().zip(parameters) {
			ensure!(
				a.name() == b.name() && a.shape() == b.shape() && a.storage() == b.storage(),
				"candidate type/shape/name mismatch"
			);
		}
		let bytes = match self.family {
			Family::SafetensorsF32 => {
				let mut bytes = self.bytes.clone();
				for (p, e) in parameters.iter().zip(&self.extents) {
					ensure!(p.words().len() * 4 == e.len, "candidate data size");
					for (i, w) in p.words().iter().enumerate() {
						bytes[e.start + 4 * i..e.start + 4 * i + 4]
							.copy_from_slice(&u32::try_from(*w)?.to_le_bytes());
					}
				}
				bytes
			}
			Family::HeptaNeuronF64FrozenHidden => {
				let p = parameters.first().context("readout")?;
				let mut doc = self.document.clone().context("source JSON")?;
				let mut rows = Vec::new();
				let mut biases = Vec::new();
				for row in p.words().chunks_exact(49) {
					rows.push(
						row[..48]
							.iter()
							.map(|w| f64::from_bits(*w))
							.collect::<Vec<_>>(),
					);
					biases.push(f64::from_bits(row[48]));
				}
				doc["network"]["w2"] = json!(rows);
				doc["network"]["b2"] = json!(biases);
				serde_json::to_vec(&doc)?
			}
		};
		let result = Self::admit(self.family, bytes.clone(), &sha(&bytes))?;
		self.same_fixed_family(&result)?;
		ensure!(
			result.parameters == parameters,
			"serialize and readmission changed parameter words"
		);
		Ok(result)
	}
	/// Stable fixed-family identity includes every non-head JSON semantic value.
	pub fn fixed_identity(&self) -> Result<String> {
		match self.family {
			Family::SafetensorsF32 => Ok(framed_sha(
				"hepta.weight.safetensors-f32.fixed-header.v1",
				&[&self.bytes[..self.header_end]],
			)),
			Family::HeptaNeuronF64FrozenHidden => {
				let mut document = self.document.clone().context("source JSON")?;
				document["network"]["w2"] = Value::Null;
				document["network"]["b2"] = Value::Null;
				let bytes = serde_json::to_vec(&document)?;
				let (_, numerical) = numeric_identity(&document, false)?;
				Ok(framed_sha(
					"hepta.neuron.fixed-nonhead-json-and-words.v1",
					&[&bytes, numerical.as_bytes()],
				))
			}
		}
	}
	pub fn inspect(&self) -> Result<Value> {
		let parameters=self.parameters.iter().map(|p|{
   let raw:Vec<u8>=p.words().iter().flat_map(|w|match p.storage(){Storage::F32=>(*w as u32).to_le_bytes().to_vec(),Storage::F64=>w.to_le_bytes().to_vec()}).collect();
   json!({"name":p.name(),"dtype":p.storage().name(),"shape":p.shape(),"words":p.words().len(),"words_le_sha256":sha(&raw)})
  }).collect::<Vec<_>>();
		let numeric = self
			.document
			.as_ref()
			.map(|d| numeric_identity(d, false))
			.transpose()?;
		Ok(
			json!({"family":self.family,"complete_source_sha256":self.sha,"source_bytes":self.bytes.len(),"parameters":parameters,
   "trunk_sha256":self.trunk_sha,"fixed_nonhead_semantics_sha256":self.fixed_identity()?,"json_numeric_leaves":numeric.as_ref().map(|x|x.0),"json_numeric_leaves_framed_sha256":numeric.map(|x|x.1),
   "hidden_forward_verified_here":false,"source_path_opened":false}),
		)
	}
}
