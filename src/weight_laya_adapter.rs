// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! A deliberately narrow Laya adapter layout, parsed from immutable bytes.
//! The general REA model parser remains descriptor-based; this profile admits
//! only the four known scorer factors and the optional paired ACT factors.

use crate::mcp::weight_basis_support::unique_header;
use serde::Deserialize;
use std::{collections::BTreeMap, io, ops::Range};

fn reject(message: &str) -> io::Error {
	io::Error::other(message)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Tensor {
	dtype: String,
	shape: Vec<usize>,
	data_offsets: [usize; 2],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
	#[serde(rename = "__metadata__", default)]
	_metadata: Option<BTreeMap<String, String>>,
	#[serde(rename = "model.scorer.1.A")]
	first_a: Tensor,
	#[serde(rename = "model.scorer.1.B")]
	first_b: Tensor,
	#[serde(rename = "model.scorer.3.A")]
	shared_a: Tensor,
	#[serde(rename = "model.scorer.3.B")]
	shared_b: Tensor,
	#[serde(rename = "model.act_head.2.A", default)]
	act_a: Option<Tensor>,
	#[serde(rename = "model.act_head.2.B", default)]
	act_b: Option<Tensor>,
}

pub(super) struct Adapter {
	pub a: Vec<f32>,
	pub b: f32,
	pub a_range: Range<usize>,
}

fn tensor_range(
	t: &Tensor,
	shape: &[usize],
	data_start: usize,
	total: usize,
) -> io::Result<Range<usize>> {
	if t.dtype != "F32" || t.shape != shape {
		return Err(reject("unsupported Laya tensor dtype or shape"));
	}
	let size = shape.iter().product::<usize>() * 4;
	let [start, end] = t.data_offsets;
	if start > end || end > total - data_start || end - start != size {
		return Err(reject("Laya tensor extent differs from its shape"));
	}
	Ok(data_start + start..data_start + end)
}

fn floats(bytes: &[u8]) -> io::Result<Vec<f32>> {
	let mut values = Vec::with_capacity(bytes.len() / 4);
	for chunk in bytes.chunks_exact(4) {
		let value = f32::from_le_bytes(chunk.try_into().map_err(|_| reject("truncated F32"))?);
		if !value.is_finite() {
			return Err(reject("Laya factor contains nonfinite F32"));
		}
		values.push(value);
	}
	Ok(values)
}

pub(super) fn parse(bytes: &[u8]) -> io::Result<Adapter> {
	if !(9..=1024 * 1024).contains(&bytes.len()) {
		return Err(reject("Laya adapter byte bound"));
	}
	let header_len =
		u64::from_le_bytes(bytes[..8].try_into().map_err(|_| reject("header length"))?);
	let header_len = usize::try_from(header_len).map_err(|_| reject("header length overflow"))?;
	if header_len == 0 || header_len > 16384 || header_len > bytes.len() - 8 {
		return Err(reject("Laya header bound"));
	}
	let data_start = 8 + header_len;
	let value = unique_header(&bytes[8..data_start]).map_err(|e| reject(&e.to_string()))?;
	let h: Header = serde_json::from_value(value).map_err(io::Error::other)?;
	let a_range = tensor_range(&h.shared_a, &[1, 768], data_start, bytes.len())?;
	let b_range = tensor_range(&h.shared_b, &[1, 1], data_start, bytes.len())?;
	let mut ranges = vec![
		tensor_range(&h.first_a, &[2, 768], data_start, bytes.len())?,
		tensor_range(&h.first_b, &[4, 2], data_start, bytes.len())?,
		a_range.clone(),
		b_range.clone(),
	];
	match (&h.act_a, &h.act_b) {
		(Some(a), Some(b)) => {
			ranges.push(tensor_range(a, &[1, 64], data_start, bytes.len())?);
			ranges.push(tensor_range(b, &[2, 1], data_start, bytes.len())?);
		}
		(None, None) => {}
		_ => return Err(reject("ACT factors must be present as a complete pair")),
	}
	ranges.sort_by_key(|r| r.start);
	let mut cursor = data_start;
	for range in ranges {
		if range.start != cursor {
			return Err(reject("Laya tensor gap or overlap"));
		}
		floats(&bytes[range.clone()])?;
		cursor = range.end;
	}
	if cursor != bytes.len() {
		return Err(reject("unindexed Laya payload"));
	}
	let b = floats(&bytes[b_range])?[0];
	if b == 0.0 {
		return Err(reject("shared scalar B is zero"));
	}
	Ok(Adapter {
		a: floats(&bytes[a_range.clone()])?,
		b,
		a_range,
	})
}
