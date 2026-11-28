// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Closed, fixed-shape AVText profile and bounded binary packet reader.

use std::collections::BTreeMap;

use crate::digest::{hex, sha256};

pub type Result<T> = std::result::Result<T, String>;
pub const ROWS: usize = 72;
pub const TICKS: usize = 12;
pub const WIDTH: usize = 96;
pub const GROUPS: usize = 16;
pub const ATOMS: usize = 4;
pub const LAYERS: usize = 6;
pub const WORDS: usize = 813_139;
pub const PACKET_CAP: usize = 3_400_000;
pub const PARENT_PT_SHA: &str = "cdf99ad47ae80967a97b861f8d539a073fdeadfb1a9768951e45f5b70f9ef8d4";
pub const REFERENCE_SOURCE_SHA: &str =
	"d5a046e04c1cbbcde539250c49c1a5ab83e7d4a325cd18e0c2448c98330d7c0e";
pub const TOKEN_SHA: &str = "21571f8119c7b86f61a5d737a76da4fb18c6a9fc011dcb2be477fbf85cc5668e";
pub const PARENT_WORD_SHA: &str =
	"b59040ed5105b9c3e74c8d16a8ca1e1f1d0fd645ed15cb912ac5a25cc2205eab";

#[derive(Clone)]
pub struct Tensor {
	pub shape: Vec<usize>,
	pub values: Vec<f32>,
}

#[derive(Clone)]
pub struct Model {
	pub tensors: BTreeMap<String, Tensor>,
}

pub struct Packet {
	pub model: Model,
	pub tokens: Vec<usize>,
}

pub fn expected_shapes() -> BTreeMap<String, Vec<usize>> {
	let mut shapes = BTreeMap::new();
	for (name, shape) in [
		("position", vec![12, 96]),
		("type_code", vec![2, 96]),
		("word.weight", vec![60, 96]),
		("sound.weight", vec![96, 64]),
		("sound.bias", vec![96]),
		("face.weight", vec![96, 784]),
		("face.bias", vec![96]),
		("out.0.weight", vec![96]),
		("out.0.bias", vec![96]),
		("out.1.weight", vec![256, 96]),
		("law.grid", vec![4]),
		("law.reset", vec![4]),
		("law.kernel", vec![4097, 4, 5]),
		("law.pmid", vec![4, 2]),
		("law.pd", vec![4, 2]),
		("law.center", vec![2]),
		("law.slope", vec![2]),
		("law.du", vec![2]),
		("law.kappa", vec![]),
	] {
		shapes.insert(name.to_string(), shape);
	}
	for layer in 0..LAYERS {
		for norm in ["n1", "n2"] {
			for kind in ["weight", "bias"] {
				shapes.insert(format!("{norm}.{layer}.{kind}"), vec![96]);
			}
		}
		for (suffix, shape) in [
			("0.weight", vec![384, 96]),
			("0.bias", vec![384]),
			("2.weight", vec![96, 384]),
			("2.bias", vec![96]),
		] {
			shapes.insert(format!("ff.{layer}.{suffix}"), shape);
		}
		for (suffix, shape) in [
			("drive.weight", vec![16, 96]),
			("drive.bias", vec![16]),
			("recurrent.weight", vec![16, 16]),
			("value.weight", vec![96, 96]),
			("value.bias", vec![96]),
			("output.weight", vec![96, 96]),
			("output.bias", vec![96]),
			("read.weight", vec![96, 80]),
			("feedback", vec![16, 2]),
		] {
			shapes.insert(format!("mixer.{layer}.{suffix}"), shape);
		}
		if layer > 0 {
			shapes.insert(format!("mixer.{layer}.wire.weight"), vec![16, 16]);
		}
	}
	shapes
}

impl Model {
	pub fn tensor(&self, name: &str) -> Result<&[f32]> {
		self.tensors
			.get(name)
			.map(|t| t.values.as_slice())
			.ok_or_else(|| format!("missing fixed tensor {name}"))
	}

	pub fn validate(&self) -> Result<()> {
		let shapes = expected_shapes();
		if self.tensors.len() != 126 || self.tensors.len() != shapes.len() {
			return Err("fixed tensor count".to_string());
		}
		let mut total = 0;
		for (name, shape) in shapes {
			let tensor = self
				.tensors
				.get(&name)
				.ok_or_else(|| format!("missing tensor {name}"))?;
			let count: usize = shape.iter().product();
			if tensor.shape != shape
				|| tensor.values.len() != count
				|| tensor.values.iter().any(|v| !v.is_finite())
			{
				return Err(format!("fixed tensor schema or finite words: {name}"));
			}
			total += count;
		}
		if total != WORDS {
			return Err("fixed total words".to_string());
		}
		let kappa = self.tensor("law.kappa")?[0];
		if !(0.0..1.0).contains(&kappa) {
			return Err("fixed log1p safe kappa domain".to_string());
		}
		Ok(())
	}

	pub fn actual_word_digest(&self) -> String {
		let mut raw = b"hepta.actual-tensor-words.v1\0".to_vec();
		for (name, tensor) in &self.tensors {
			let shape = tensor
				.shape
				.iter()
				.map(usize::to_string)
				.collect::<Vec<_>>()
				.join(",");
			// Names come from a closed ASCII schema, so no JSON escaping is needed.
			let header = format!("{{\"dtype\":\"<f4\",\"name\":\"{name}\",\"shape\":[{shape}]}}");
			raw.extend_from_slice(&(header.len() as u64).to_le_bytes());
			raw.extend_from_slice(header.as_bytes());
			raw.extend_from_slice(&((tensor.values.len() * 4) as u64).to_le_bytes());
			for value in &tensor.values {
				raw.extend_from_slice(&value.to_le_bytes());
			}
		}
		hex(&sha256(&raw))
	}
}

struct Cursor<'a> {
	raw: &'a [u8],
	position: usize,
}

impl<'a> Cursor<'a> {
	fn take(&mut self, size: usize) -> Result<&'a [u8]> {
		let end = self
			.position
			.checked_add(size)
			.ok_or("packet offset overflow")?;
		let part = self.raw.get(self.position..end).ok_or("truncated packet")?;
		self.position = end;
		Ok(part)
	}
	fn u16(&mut self) -> Result<u16> {
		let b = self.take(2)?;
		Ok(u16::from_le_bytes([b[0], b[1]]))
	}
	fn u32(&mut self) -> Result<u32> {
		let b = self.take(4)?;
		Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
	}
}

pub fn decode(raw: &[u8]) -> Result<Packet> {
	if raw.len() > PACKET_CAP {
		return Err("packet exceeds cap".to_string());
	}
	let mut cursor = Cursor { raw, position: 0 };
	if cursor.take(8)? != b"AVTEXTP1" {
		return Err("packet magic".to_string());
	}
	for expected in [1, ROWS as u32, TICKS as u32, 126, WORDS as u32] {
		if cursor.u32()? != expected {
			return Err("packet fixed dimensions".to_string());
		}
	}
	if hex(cursor.take(32)?) != PARENT_PT_SHA || hex(cursor.take(32)?) != REFERENCE_SOURCE_SHA {
		return Err("bound parent or reference identity".to_string());
	}
	let mut tensors = BTreeMap::new();
	for (expected_name, expected_shape) in expected_shapes() {
		let name_size = cursor.u16()? as usize;
		if name_size != expected_name.len() || cursor.take(name_size)? != expected_name.as_bytes() {
			return Err("tensor name/order differs from closed profile".to_string());
		}
		if cursor.take(1)?[0] as usize != expected_shape.len() {
			return Err("tensor rank".to_string());
		}
		for &dimension in &expected_shape {
			if cursor.u32()? as usize != dimension {
				return Err("tensor dimension".to_string());
			}
		}
		let count: usize = expected_shape.iter().product();
		if cursor.u32()? as usize != count {
			return Err("tensor word count".to_string());
		}
		let body = cursor.take(count * 4)?;
		let values = body
			.chunks_exact(4)
			.map(|b| f32::from_le_bytes([b[0], b[1], b[2], b[3]]))
			.collect();
		tensors.insert(
			expected_name,
			Tensor {
				shape: expected_shape,
				values,
			},
		);
	}
	let mut tokens = Vec::with_capacity(ROWS * TICKS);
	let mut token_raw = Vec::with_capacity(ROWS * TICKS * 8);
	for _ in 0..ROWS * TICKS {
		let value = cursor.u16()? as usize;
		if value >= 60 {
			return Err("token vocabulary range".to_string());
		}
		tokens.push(value);
		token_raw.extend_from_slice(&(value as i64).to_le_bytes());
	}
	if cursor.position != raw.len() || hex(&sha256(&token_raw)) != TOKEN_SHA {
		return Err("extra packet bytes or fixed cohort identity".to_string());
	}
	let model = Model { tensors };
	model.validate()?;
	if model.actual_word_digest() != PARENT_WORD_SHA {
		return Err("actual126 parent tensor words do not match fixed checkpoint".to_string());
	}
	Ok(Packet { model, tokens })
}

#[cfg(test)]
#[path = "profile_tests.rs"]
mod profile_tests;
