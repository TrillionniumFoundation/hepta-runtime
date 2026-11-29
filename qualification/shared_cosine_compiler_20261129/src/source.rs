// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Fixed source reader: complete original SHA precedes every ZIP/NPY interpretation.

use flate2::read::DeflateDecoder;
use hepta_shared_cosine_metric::metric::{Input, Matrix, Result};
use hepta_shared_cosine_source_adapter::{original_head, sha256};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::io::Read;

const BASIS: &[(u32, &str)] = &[
	(
		137,
		"af7f96eaf1e3de6cb997678fea34be8d05e77ac2d0f4fc6074d9daeb6c93cfd2",
	),
	(
		311,
		"d2e905d67b336ba3091825076d91986db9e50bc2f84b0bf491f7d3c69d05ba5b",
	),
	(
		557,
		"18ea07d54ef3788ef4ca7b393c087cba7447a84e69061a28e496a9ec0b19e772",
	),
];
const NAMES: &[&str] = &[
	"text.npy",
	"W0.npy",
	"train.npy",
	"train_y.npy",
	"train_ids.npy",
	"dev.npy",
	"dev_y.npy",
	"dev_ids.npy",
];

pub struct Data {
	pub seed: u32,
	pub parent_bytes: Vec<u8>,
	pub train: Input,
	pub dev_keys: Matrix,
	pub dev_labels: Vec<usize>,
	pub source_binding: Value,
}

fn u16_at(bytes: &[u8], at: usize) -> Result<usize> {
	let word = bytes.get(at..at + 2).ok_or("bounded ZIP u16 extent")?;
	Ok(u16::from_le_bytes(word.try_into().map_err(|_| "ZIP u16")?) as usize)
}
fn u32_at(bytes: &[u8], at: usize) -> Result<usize> {
	let word = bytes.get(at..at + 4).ok_or("bounded ZIP u32 extent")?;
	Ok(u32::from_le_bytes(word.try_into().map_err(|_| "ZIP u32")?) as usize)
}

/// The caller has already authenticated one of three complete immutable basis archives.
/// Only its eight fixed members and bounded classic central-directory extents are admitted.
fn compressed_member<'a>(source: &'a [u8], wanted: &str) -> Result<(&'a [u8], usize)> {
	if source.len() < 22 || source.len() > 4 * 1024 * 1024 {
		return Err("fixed basis ZIP extent differs".into());
	}
	let mut end_record = None;
	for at in (source.len().saturating_sub(65_557)..=source.len() - 22).rev() {
		if source.get(at..at + 4) == Some(b"PK\x05\x06")
			&& at + 22 + u16_at(source, at + 20)? == source.len()
		{
			end_record = Some(at);
			break;
		}
	}
	let end = end_record.ok_or("fixed basis ZIP end record absent")?;
	let start = u32_at(source, end + 16)?;
	let extent = u32_at(source, end + 12)?;
	if u16_at(source, end + 4)? != 0
		|| u16_at(source, end + 6)? != 0
		|| u16_at(source, end + 8)? != 8
		|| u16_at(source, end + 10)? != 8
		|| start.checked_add(extent) != Some(end)
	{
		return Err("fixed basis central-directory contract differs".into());
	}
	let mut position = start;
	let mut found = None;
	let mut names = BTreeSet::new();
	let mut ranges = Vec::new();
	for _ in 0..8 {
		if source.get(position..position + 4) != Some(b"PK\x01\x02") {
			return Err("fixed basis central entry differs".into());
		}
		let name_length = u16_at(source, position + 28)?;
		let extra = u16_at(source, position + 30)?;
		let comment = u16_at(source, position + 32)?;
		let compressed = u32_at(source, position + 20)?;
		let decoded = u32_at(source, position + 24)?;
		let local = u32_at(source, position + 42)?;
		let name_start = position + 46;
		let name_bytes = source
			.get(name_start..name_start + name_length)
			.ok_or("fixed basis name extent")?;
		let name = std::str::from_utf8(name_bytes).map_err(|e| e.to_string())?;
		if !NAMES.contains(&name)
			|| !names.insert(name.to_owned())
			|| u16_at(source, position + 10)? != 8
			|| u16_at(source, position + 34)? != 0
			|| compressed > source.len()
			|| decoded > 2 * 1024 * 1024
			|| source.get(local..local + 4) != Some(b"PK\x03\x04")
			|| u16_at(source, local + 8)? != 8
			|| u16_at(source, local + 26)? != name_length
		{
			return Err("fixed basis member metadata differs".into());
		}
		let local_name = local + 30;
		if source.get(local_name..local_name + name_length) != Some(name_bytes) {
			return Err("local and central basis names differ".into());
		}
		let data = local_name + name_length + u16_at(source, local + 28)?;
		let data_end = data
			.checked_add(compressed)
			.ok_or("basis member overflow")?;
		if data_end > start {
			return Err("fixed compressed basis member exceeds its data region".into());
		}
		ranges.push((local, data_end));
		if name == wanted {
			found = Some((
				source
					.get(data..data_end)
					.ok_or("basis compressed extent")?,
				decoded,
			));
		}
		position = name_start + name_length + extra + comment;
		if position > end {
			return Err("basis directory exceeded its declared end".into());
		}
	}
	ranges.sort_unstable();
	if position != end || ranges.windows(2).any(|w| w[0].1 > w[1].0) {
		return Err("fixed basis directory overlap or extent differs".into());
	}
	found.ok_or("required original basis member absent".into())
}

fn payload(source: &[u8], name: &str, dtype: &str, shape: &str, bytes: usize) -> Result<Vec<u8>> {
	let (compressed, declared) = compressed_member(source, name)?;
	if declared != 128 + bytes {
		return Err("fixed NPY decoded extent differs".into());
	}
	let mut decoder = DeflateDecoder::new(compressed).take(declared as u64 + 1);
	let mut decoded = Vec::with_capacity(declared);
	decoder
		.read_to_end(&mut decoded)
		.map_err(|e| e.to_string())?;
	let prefix = format!("{{'descr': '{dtype}', 'fortran_order': False, 'shape': {shape}, }}");
	if prefix.len() > 117 {
		return Err("fixed NPY header shape exceeded".into());
	}
	let header = format!("{prefix}{}\n", " ".repeat(117 - prefix.len()));
	if decoded.len() != declared
		|| decoded.get(..10) != Some(b"\x93NUMPY\x01\x00v\x00")
		|| decoded.get(10..128) != Some(header.as_bytes())
	{
		return Err("fixed original NPY dtype, order or shape differs".into());
	}
	Ok(decoded[128..].to_vec())
}

fn matrix(bytes: &[u8], rows: usize, cols: usize) -> Result<Matrix> {
	if bytes.len() != rows * cols * 4 {
		return Err("fixed F32 matrix extent differs".into());
	}
	let values = bytes
		.chunks_exact(4)
		.map(|b| {
			Ok(f64::from(f32::from_le_bytes(
				b.try_into().map_err(|_| "F32 extent")?,
			)))
		})
		.collect::<Result<Vec<_>>>()?;
	Matrix::new(rows, cols, values)
}
fn labels(bytes: &[u8], count: usize) -> Result<Vec<usize>> {
	if bytes.len() != count * 8 {
		return Err("fixed I64 label extent differs".into());
	}
	bytes
		.chunks_exact(8)
		.map(|b| {
			let value = i64::from_le_bytes(b.try_into().map_err(|_| "I64 extent")?);
			if !(0..72).contains(&value) {
				return Err("fixed label domain differs".into());
			}
			Ok(value as usize)
		})
		.collect()
}

pub fn load(checkpoint: &[u8], basis: &[u8]) -> Result<Data> {
	if basis.len() > 4 * 1024 * 1024 {
		return Err("fixed basis cap exceeded".into());
	}
	let (seed, parent_bytes) = original_head(checkpoint)?;
	let expected = BASIS
		.iter()
		.find(|(s, _)| *s == seed)
		.ok_or("fixed basis profile absent")?
		.1;
	let basis_sha = sha256(basis);
	if basis_sha != expected {
		return Err("complete original train/dev source differs".into());
	}
	let weight = payload(basis, "W0.npy", "<f4", "(96, 256)", 96 * 256 * 4)?;
	if weight != parent_bytes {
		return Err("cached W differs from original checkpoint storage".into());
	}
	let text = payload(basis, "text.npy", "<f4", "(72, 96)", 72 * 96 * 4)?;
	let train = payload(basis, "train.npy", "<f4", "(4984, 96)", 4984 * 96 * 4)?;
	let train_y = payload(basis, "train_y.npy", "<i8", "(4984,)", 4984 * 8)?;
	let dev = payload(basis, "dev.npy", "<f4", "(1147, 96)", 1147 * 96 * 4)?;
	let dev_y = payload(basis, "dev_y.npy", "<i8", "(1147,)", 1147 * 8)?;
	let binding = json!({
		"seed":seed,"checkpoint_sha256":sha256(checkpoint),"basis_sha256":basis_sha,
		"arrays":{"W0":sha256(&weight),"text":sha256(&text),"train":sha256(&train),
			"train_y":sha256(&train_y),"dev":sha256(&dev),"dev_y":sha256(&dev_y)},
		"parent_head_from_original_storage":true,"pickle_executed":false,"held_loaded":false
	});
	Ok(Data {
		seed,
		parent_bytes,
		train: Input {
			weights: matrix(&weight, 96, 256)?,
			keys: matrix(&train, 4984, 96)?,
			text: matrix(&text, 72, 96)?,
			labels: labels(&train_y, 4984)?,
			direction: Matrix::new(96, 256, vec![0.0; 96 * 256])?,
		},
		dev_keys: matrix(&dev, 1147, 96)?,
		dev_labels: labels(&dev_y, 1147)?,
		source_binding: binding,
	})
}
