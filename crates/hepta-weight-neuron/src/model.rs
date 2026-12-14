// Copyright 2026 Muvon Un Limited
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

//! Bound, replay or build the fixed native offline neuron analysis.
use anyhow::{ensure, Context, Result};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs::File, io::Read, path::Path};
pub const D: usize = 768;
pub const SOURCE: usize = 9988;
pub const OFFSET: usize = 472;
pub const A_START: usize = 6912;
pub type Array = [f64; D];
pub type Logits = [f64; 7];
pub const HEADER:&[u8]=br#"{"model.act_head.2.A":{"dtype":"F32","shape":[1,64],"data_offsets":[0,256]},"model.act_head.2.B":{"dtype":"F32","shape":[2,1],"data_offsets":[256,264]},"model.scorer.1.A":{"dtype":"F32","shape":[2,768],"data_offsets":[264,6408]},"model.scorer.1.B":{"dtype":"F32","shape":[4,2],"data_offsets":[6408,6440]},"model.scorer.3.A":{"dtype":"F32","shape":[1,768],"data_offsets":[6440,9512]},"model.scorer.3.B":{"dtype":"F32","shape":[1,1],"data_offsets":[9512,9516]}}     "#;
pub fn digest(b: &[u8]) -> String {
	Sha256::digest(b)
		.iter()
		.map(|x| format!("{x:02x}"))
		.collect()
}
pub fn floats(b: &[u8]) -> Result<Vec<f32>> {
	ensure!(b.len().is_multiple_of(4), "F32 extent");
	b.chunks_exact(4)
		.map(|x| {
			let v = f32::from_le_bytes(x.try_into()?);
			ensure!(v.is_finite(), "finite F32");
			Ok(v)
		})
		.collect()
}
fn half(word: u16) -> f32 {
	let sign = ((word as u32) & 0x8000) << 16;
	let exponent = (word >> 10) & 31;
	let mantissa = (word & 1023) as u32;
	let bits = if exponent == 0 {
		if mantissa == 0 {
			sign
		} else {
			let shift = mantissa.leading_zeros() - 21;
			let m = (mantissa << shift) & 1023;
			sign | ((113 - shift) << 23) | (m << 13)
		}
	} else if exponent == 31 {
		sign | 0x7f800000 | (mantissa << 13)
	} else {
		sign | ((exponent as u32 + 112) << 23) | (mantissa << 13)
	};
	f32::from_bits(bits)
}
fn words(bytes: &[u8], kind: &str) -> Result<Vec<f32>> {
	let out = match kind {
		"F16" => bytes
			.chunks_exact(2)
			.map(|x| half(u16::from_le_bytes([x[0], x[1]])))
			.collect(),
		"F32" => floats(bytes)?,
		_ => anyhow::bail!("unsupported scorer dtype"),
	};
	ensure!(out.iter().all(|x| x.is_finite()), "finite source");
	Ok(out)
}
pub struct Scorer {
	pub w1: Vec<f32>,
	pub b1: Vec<f32>,
	pub w3: Array,
	pub b3: f64,
	pub sha: String,
	pub parts: Value,
}
impl Scorer {
	pub fn capture(path: &Path, expected: &str) -> Result<Self> {
		Self::capture_file(&mut File::open(path)?, expected)
	}
	pub fn capture_file(file: &mut File, expected: &str) -> Result<Self> {
		let size = file.metadata()?.len();
		ensure!(size <= 2 * 1024 * 1024 * 1024, "base size");
		let mut first = [0; 8];
		file.read_exact(&mut first)?;
		let n = u64::from_le_bytes(first) as usize;
		ensure!(
			(2..=1024 * 1024).contains(&n) && n + 8 < size as usize,
			"safetensors header"
		);
		let mut header = vec![0; n];
		file.read_exact(&mut header)?;
		let meta: Value = serde_json::from_slice(&header)?;
		let wanted = [
			("scorer.1.weight", vec![D, D]),
			("scorer.1.bias", vec![D]),
			("scorer.3.weight", vec![1, D]),
			("scorer.3.bias", vec![1]),
		];
		let mut spans = Vec::new();
		for (name, shape) in wanted {
			let q = &meta[name];
			let actual: Vec<usize> = serde_json::from_value(q["shape"].clone())?;
			ensure!(shape == actual, "source shape {name}");
			let dtype = q["dtype"].as_str().context("dtype")?.to_string();
			let width = if dtype == "F16" {
				2
			} else if dtype == "F32" {
				4
			} else {
				anyhow::bail!("dtype")
			};
			let lo = usize::try_from(q["data_offsets"][0].as_u64().context("offset")?)
				.context("tensor start width")?
				.checked_add(n + 8)
				.context("tensor start overflow")?;
			let hi = usize::try_from(q["data_offsets"][1].as_u64().context("extent")?)
				.context("tensor end width")?
				.checked_add(n + 8)
				.context("tensor end overflow")?;
			ensure!(
				lo <= hi
					&& hi <= size as usize
					&& hi - lo == shape.iter().product::<usize>() * width,
				"tensor extent"
			);
			spans.push((name.to_string(), dtype, lo, hi, vec![0u8; hi - lo]));
		}
		let mut hash = Sha256::new();
		hash.update(first);
		hash.update(&header);
		let mut pos = n + 8;
		let mut block = vec![0u8; 1024 * 1024];
		while pos < size as usize {
			let len = block.len().min(size as usize - pos);
			file.read_exact(&mut block[..len])?;
			hash.update(&block[..len]);
			for (_, _, a, b, data) in &mut spans {
				let l = pos.max(*a);
				let r = (pos + len).min(*b);
				if l < r {
					data[l - *a..r - *a].copy_from_slice(&block[l - pos..r - pos])
				}
			}
			pos += len;
		}
		ensure!(file.read(&mut [0u8; 1])? == 0, "base grew while captured");
		let sha = hash
			.finalize()
			.iter()
			.map(|x| format!("{x:02x}"))
			.collect::<String>();
		ensure!(sha == expected, "base complete hash mismatch");
		let parts=serde_json::json!(spans.iter().map(|(name,kind,a,b,raw)|serde_json::json!({"name":name,"dtype":kind,"offset":a,"end":b,"sha256":digest(raw)})).collect::<Vec<_>>());
		let mut values = BTreeMap::new();
		for (name, kind, _, _, data) in spans {
			values.insert(name, words(&data, &kind)?);
		}
		let w1 = values
			.remove("scorer.1.weight")
			.context("scorer first weight")?;
		let b1 = values
			.remove("scorer.1.bias")
			.context("scorer first bias")?;
		let w = values
			.remove("scorer.3.weight")
			.context("scorer final weight")?;
		let b = values
			.remove("scorer.3.bias")
			.context("scorer final bias")?;
		Ok(Self {
			w1,
			b1,
			w3: std::array::from_fn(|j| f64::from(w[j])),
			b3: f64::from(b[0]),
			sha,
			parts,
		})
	}
	pub fn hidden(&self, image: &[u8], input: &[f32]) -> Result<Vec<f32>> {
		ensure!(input.len().is_multiple_of(D), "input width");
		let a = floats(&image[OFFSET + 264..OFFSET + 6408])?;
		let b = floats(&image[OFFSET + 6408..A_START])?;
		let mut out = vec![0.; input.len()];
		for (x, hidden) in input.chunks_exact(D).zip(out.chunks_exact_mut(D)) {
			let inner = [dot32(&a[..D], x), dot32(&a[D..], x)];
			for j in 0..D {
				let mut v = dot32(&self.w1[j * D..(j + 1) * D], x) + self.b1[j];
				if j < 4 {
					v += inner[0] * b[2 * j] + inner[1] * b[2 * j + 1]
				}
				hidden[j] = gelu(v);
			}
		}
		ensure!(out.iter().all(|x| x.is_finite()), "hidden overflow");
		Ok(out)
	}
	pub fn forward(&self, image: &[u8], hidden: &[f32]) -> Result<Vec<Logits>> {
		let (a, b) = factor(image)?;
		ensure!(hidden.len().is_multiple_of(7 * D), "hidden layout");
		let w = self.w3.map(|x| x as f32);
		let row = a.map(|x| x as f32);
		let scalar = b as f32;
		let mut values = Vec::with_capacity(hidden.len() / (7 * D));
		for sample in hidden.chunks_exact(7 * D) {
			let z = std::array::from_fn(|j| {
				let h = &sample[j * D..(j + 1) * D];
				f64::from(dot32(&w, h) + self.b3 as f32 + dot32(&row, h) * scalar)
			});
			ensure!(
				z.iter().all(|x| x.is_finite() && x.abs() < 4096.),
				"logit extent"
			);
			values.push(z)
		}
		Ok(values)
	}
}
// Eight independent F32 reduction lanes. The specified summation order is
// portable and is verified separately against the framework's vector kernels.
pub fn dot32(a: &[f32], b: &[f32]) -> f32 {
	assert_eq!(a.len(), b.len());
	let mut sums = [0f32; 8];
	for (x, y) in a.chunks_exact(8).zip(b.chunks_exact(8)) {
		for j in 0..8 {
			sums[j] += x[j] * y[j]
		}
	}
	let mut sum =
		((sums[0] + sums[1]) + (sums[2] + sums[3])) + ((sums[4] + sums[5]) + (sums[6] + sums[7]));
	let tail = a.len() / 8 * 8;
	for j in tail..a.len() {
		sum += a[j] * b[j]
	}
	sum
}
#[link(name = "m")]
unsafe extern "C" {
	fn erff(x: f32) -> f32;
}
fn gelu(x: f32) -> f32 {
	// SAFETY: libm erff is a total C function on finite f32 values.
	let e = unsafe { erff(x * std::f32::consts::FRAC_1_SQRT_2) };
	(0.5 * x) * (1. + e)
}
pub fn validate_image(image: &[u8], expected: &str) -> Result<()> {
	ensure!(
		image.len() == SOURCE && image[..8] == 464u64.to_le_bytes() && &image[8..OFFSET] == HEADER,
		"adapter shape"
	);
	floats(&image[OFFSET..])?;
	ensure!(digest(image) == expected, "adapter identity");
	Ok(())
}
pub fn factor(image: &[u8]) -> Result<(Array, f64)> {
	let w = floats(&image[A_START..])?;
	let b = f64::from(w[D]);
	ensure!(b.abs() > 1.0e-12, "singular readout factor");
	Ok((std::array::from_fn(|j| f64::from(w[j])), b))
}
unsafe extern "C" {
	fn w17_exchange(image: *mut u8, bytes: u64, tape: *const u8, size: u64, inverse: i64) -> u64;
}
#[derive(Clone)]
pub struct Candidate {
	pub tape: Vec<u8>,
	pub sha: String,
	pub norm: f64,
	pub smoothing: f64,
	pub radius: f64,
	pub ridge: f64,
}
impl Candidate {
	pub fn new(
		source: &[u8],
		step: &Array,
		radius: f64,
		smoothing: f64,
		ridge: f64,
	) -> Result<Self> {
		let (a, b) = factor(source)?;
		let mut image = source.to_vec();
		let mut tape = Vec::new();
		for j in 0..D {
			let x = (a[j] + step[j] / b) as f32;
			ensure!(x.is_finite(), "candidate finite");
			let p = A_START + j * 4;
			let v = x.to_le_bytes();
			if v != source[p..p + 4] {
				tape.extend_from_slice(&(((p - OFFSET) / 4) as u32).to_le_bytes());
				tape.extend_from_slice(&source[p..p + 4]);
				tape.extend_from_slice(&v);
				image[p..p + 4].copy_from_slice(&v)
			}
		}
		let (x, _) = factor(&image)?;
		let norm = x
			.iter()
			.zip(a)
			.map(|(x, y)| (b * (x - y)).powi(2))
			.sum::<f64>()
			.sqrt();
		ensure!(norm <= radius, "actual norm outside radius");
		Ok(Self {
			tape,
			sha: digest(&image),
			norm,
			smoothing,
			radius,
			ridge,
		})
	}
	pub fn preview<A>(
		&self,
		source: &[u8],
		evaluate: impl FnOnce(&[u8]) -> Result<A>,
	) -> Result<A> {
		let mut image = source.to_vec();
		if self.tape.is_empty() {
			ensure!(digest(source) == self.sha, "identity plan");
			return evaluate(source);
		}
		// SAFETY: Rust owns both buffers for the complete synchronous call.
		ensure!(
			unsafe {
				w17_exchange(
					image[OFFSET..].as_mut_ptr(),
					(image.len() - OFFSET) as u64,
					self.tape.as_ptr(),
					self.tape.len() as u64,
					0,
				)
			} == 0,
			"HIA edit refusal"
		);
		let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
			ensure!(digest(&image) == self.sha, "post edit identity");
			evaluate(&image)
		}));
		ensure!(
			unsafe {
				w17_exchange(
					image[OFFSET..].as_mut_ptr(),
					(image.len() - OFFSET) as u64,
					self.tape.as_ptr(),
					self.tape.len() as u64,
					1,
				)
			} == 0 && image == source,
			"HIA reverse failure"
		);
		result.map_err(|_| anyhow::anyhow!("evaluation unwound, restored"))?
	}
	pub fn summary(&self) -> Value {
		serde_json::json!({"sha256":self.sha,"effective_norm":self.norm,"changed":self.tape.len()/12,"smoothing":self.smoothing,"radius":self.radius,"ridge":self.ridge})
	}
}
