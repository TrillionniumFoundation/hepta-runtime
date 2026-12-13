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

//! Closed, offline generation of F32 readout edits from frozen hidden states.

#[cfg(not(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu")))]
compile_error!("requires Linux x86_64 GNU");

use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
	io::{self, Read},
	panic::{catch_unwind, AssertUnwindSafe},
};
mod fit;
#[cfg(test)]
#[path = "main_tests.rs"]
mod main_tests;
#[path = "../../wsp17/src/scores.rs"]
mod scores;

const D: usize = 768;
const N: usize = 935;
const SOURCE: usize = 9988;
const OFFSET: usize = 472;
const A_START: usize = OFFSET + 6440;
const B_END: usize = 224;
const C_END: usize = 453;
const BYTES: usize = 8 + SOURCE + 4 * (D + 1) + 16 * N + N * 7 * D * 4;
type Logits = [f64; 7];
type Array = [f64; D];
const HEADER:&[u8]=br#"{"model.act_head.2.A":{"dtype":"F32","shape":[1,64],"data_offsets":[0,256]},"model.act_head.2.B":{"dtype":"F32","shape":[2,1],"data_offsets":[256,264]},"model.scorer.1.A":{"dtype":"F32","shape":[2,768],"data_offsets":[264,6408]},"model.scorer.1.B":{"dtype":"F32","shape":[4,2],"data_offsets":[6408,6440]},"model.scorer.3.A":{"dtype":"F32","shape":[1,768],"data_offsets":[6440,9512]},"model.scorer.3.B":{"dtype":"F32","shape":[1,1],"data_offsets":[9512,9516]}}     "#;

struct Row {
	day: i64,
	y: i64,
	z_base: Logits,
}

struct Sample<'a> {
	day: i64,
	y: i64,
	h: &'a [f32],
}

struct Reader {
	w: Array,
	bias: f64,
}
fn digest(b: &[u8]) -> String {
	Sha256::digest(b)
		.iter()
		.map(|x| format!("{x:02x}"))
		.collect()
}

fn floats(b: &[u8]) -> Result<Vec<f32>> {
	ensure!(b.len().is_multiple_of(4), "float layout");
	b.chunks_exact(4)
		.map(|x| {
			let f = f32::from_le_bytes(x.try_into()?);
			ensure!(f.is_finite(), "nonfinite word");
			Ok(f)
		})
		.collect()
}

fn factor(image: &[u8]) -> Result<(Array, f64)> {
	let words = floats(&image[A_START..])?;
	let row = std::array::from_fn(|i| f64::from(words[i]));
	let b = f64::from(words[D]);
	ensure!(b.abs() >= 1e-12, "singular output factor");
	Ok((row, b))
}

impl Reader {
	// Reconstruct both linear branches from the actual stored F32 words.
	// Every dot product is accumulated left to right in F64.
	fn forward(&self, image: &[u8], rows: &[Sample]) -> Result<Vec<Logits>> {
		let (a, b) = factor(image)?;
		let mut output = Vec::with_capacity(rows.len());
		for sample in rows {
			ensure!(sample.h.len() == 7 * D, "hidden shape");
			let mut z = [0.; 7];
			for (k, h) in sample.h.chunks_exact(D).enumerate() {
				let mut base = 0.0;
				let mut delta = 0.0;
				for (j, v) in h.iter().enumerate() {
					base += self.w[j] * f64::from(*v);
					delta += a[j] * f64::from(*v);
				}
				z[k] = base + self.bias + b * delta;
				ensure!(z[k].abs() <= 4096., "logit outside range");
			}
			output.push(z);
		}
		Ok(output)
	}
}

unsafe extern "C" {
	fn w17_exchange(image: *mut u8, bytes: u64, tape: *const u8, size: u64, inverse: i64) -> u64;
	fn w17_choose(data: *const u8, bytes: u64) -> u64;
}

fn exchange(image: &mut [u8], tape: &[u8], undo: bool) -> u64 {
	// SAFETY: disjoint borrowed byte slices remain live through each call.
	unsafe {
		w17_exchange(
			image.as_mut_ptr(),
			image.len() as u64,
			tape.as_ptr(),
			tape.len() as u64,
			i64::from(undo),
		)
	}
}

fn choose(loss: &[i64]) -> Result<usize> {
	let bytes = loss
		.iter()
		.flat_map(|s| s.to_le_bytes())
		.collect::<Vec<_>>();
	// SAFETY: immutable backing storage outlives the machine call.
	let h = unsafe { w17_choose(bytes.as_ptr(), bytes.len() as u64) };
	let expected = loss
		.iter()
		.enumerate()
		.min_by_key(|(_, x)| *x)
		.context("no plans")?
		.0;
	ensure!(h == expected as u64, "HIA ranking");
	Ok(expected)
}

struct Candidate {
	tape: Vec<u8>,
	digest: String,
	alpha: f64,
	radius: f64,
	lambda: f64,
	actual: f64,
}

impl Candidate {
	fn new(source: &[u8], step: &Array, radius: f64, alpha: f64, lambda: f64) -> Result<Self> {
		let (before, b) = factor(source)?;
		let mut image = source.to_vec();
		let mut tape = Vec::new();
		for j in 0..D {
			let word = (before[j] + step[j] / b) as f32;
			ensure!(word.is_finite(), "invalid F32");
			let pos = A_START + 4 * j;
			let old = &source[pos..pos + 4];
			let replacement = word.to_le_bytes();
			if replacement != old {
				tape.extend_from_slice(&(((pos - OFFSET) / 4) as u32).to_le_bytes());
				tape.extend_from_slice(old);
				tape.extend_from_slice(&replacement);
				image[pos..pos + 4].copy_from_slice(&replacement);
			}
		}
		let (after, _) = factor(&image)?;
		let actual = fit::norm(&std::array::from_fn(|j| b * (after[j] - before[j])));
		ensure!(actual <= radius, "stored effective norm exceeds radius");
		Ok(Self {
			tape,
			digest: digest(&image),
			alpha,
			radius,
			lambda,
			actual,
		})
	}

	fn preview<T>(&self, src: &[u8], read: impl FnOnce(&[u8]) -> Result<T>) -> Result<T> {
		if self.tape.is_empty() {
			ensure!(digest(src) == self.digest, "identity mismatch");
			return read(src);
		}
		let mut image = src.to_vec();
		ensure!(
			exchange(&mut image[OFFSET..], &self.tape, false) == 0,
			"edit rejected"
		);
		let result = catch_unwind(AssertUnwindSafe(|| {
			ensure!(digest(&image) == self.digest, "edited image mismatch");
			read(&image)
		}));
		ensure!(
			exchange(&mut image[OFFSET..], &self.tape, true) == 0 && image == src,
			"inverse failed"
		);
		result
			.map_err(|_| anyhow::anyhow!("evaluation unwind, source restored"))?
			.context("evaluation failed, source restored")
	}
}

struct Metrics {
	n: usize,
	nll: f64,
	brier: f64,
	daily: f64,
	hits: usize,
}
impl Metrics {
	fn summary(&self) -> Value {
		json!({"known":self.n,"nll":self.nll,"brier":self.brier,"day_nll":self.daily,"hits":self.hits})
	}
}

fn metrics(rows: &[Sample], z: &[Logits]) -> Result<Metrics> {
	ensure!(rows.len() == z.len(), "pairing");
	let mut n = 0usize;
	let mut hits = 0usize;
	let (mut nll, mut brier, mut daily, mut days) = (0., 0., 0., 0.);
	let mut index = 0;
	for batch in rows.chunk_by(|x, y| x.day == y.day) {
		let mut total = 0.;
		let mut size = 0.;
		for (sample, logits) in batch.iter().zip(&z[index..]) {
			if sample.y < 0 {
				continue;
			}
			let y = sample.y as usize;
			let top = logits.iter().copied().fold(f64::NEG_INFINITY, f64::max);
			let sum = logits.iter().map(|v| (v - top).exp()).sum::<f64>();
			let loss = sum.ln() + top - logits[y];
			let p = logits.map(|v| (v - top).exp() / sum);
			brier += 1. + p.iter().map(|v| v * v).sum::<f64>() - 2. * p[y];
			hits += usize::from(logits.iter().position(|v| *v == top) == Some(y));
			total += loss;
			size += 1.;
			nll += loss;
			n += 1;
		}
		ensure!(size > 0., "day lacks labels");
		daily += total / size;
		days += 1.;
		index += batch.len();
	}
	ensure!(n > 0, "no observations");
	Ok(Metrics {
		n,
		nll: nll / n as f64,
		brier: brier / n as f64,
		daily: daily / days,
		hits,
	})
}

fn fit_and_choose(
	src: &[u8],
	head: &Reader,
	b: &[Sample],
	c: &[Sample],
) -> Result<(Candidate, fit::Fit, Value)> {
	let train = head.forward(src, b)?;
	let model = fit::Fit::from_training(b, &train)?;
	let mut candidates = vec![Candidate::new(src, &[0.; D], 0., 0., 0.)?];
	for smoothing in [0.5, 2., 8.] {
		for radius in [0.00258, 0.0258, 0.129, 0.4128, 2.] {
			let (step, lambda) = model.propose(smoothing, radius)?;
			candidates.push(Candidate::new(src, &step, radius, smoothing, lambda)?);
		}
	}
	let mut losses = Vec::new();
	let mut summaries = Vec::new();
	for cand in &candidates {
		let quality = cand.preview(src, |bytes| metrics(c, &head.forward(bytes, c)?))?;
		let q = (quality.daily * 1e9).round() as i64;
		losses.push(q);
		summaries.push(json!({"sha256":cand.digest,"alpha":cand.alpha,"radius":cand.radius,"lambda":cand.lambda,
            "effective_norm":cand.actual,"changed":cand.tape.len()/12,"day_nll_ticks":q,"c":quality.summary()}));
	}
	let pick = choose(&losses)?;
	let manifest = json!({"choices":summaries,"index":pick,"fit_counts":model.counts});
	Ok((candidates.remove(pick), model, manifest))
}

fn evaluate(rows: &[Sample], before: &[Logits], after: &[Logits], prior: Logits) -> Result<Value> {
	let pairs: Vec<Row> = rows
		.iter()
		.zip(before)
		.map(|(r, z)| Row {
			day: r.day,
			y: r.y,
			z_base: *z,
		})
		.collect();
	let check = scores::assess(&pairs, after)?;
	let histogram = vec![prior; rows.len()];
	let constant: Vec<Row> = rows
		.iter()
		.map(|r| Row {
			day: r.day,
			y: r.y,
			z_base: prior,
		})
		.collect();
	let second = scores::assess(&constant, after)?;
	Ok(
		json!({"baseline":metrics(rows,before)?.summary(),"candidate":metrics(rows,after)?.summary(),
        "histogram":metrics(rows,&histogram)?.summary(),"vs_source":check.flags,"vs_histogram":second.flags,
        "primary_minimum":[check.worst.0,check.worst.1],"full_sums":check.details["windows"][0]["sums"],
        "offline_accept":check.flags==0&&second.flags==0}),
	)
}

fn run(buf: &[u8], diagnostic: bool) -> Result<Value> {
	ensure!(
		buf.len() == BYTES && &buf[..8] == b"W17GEN01",
		"packet shape"
	);
	let source = &buf[8..8 + SOURCE];
	ensure!(
		source[..8] == 464_u64.to_le_bytes() && &source[8..OFFSET] == HEADER,
		"adapter ABI"
	);
	floats(&source[OFFSET..])?;
	let start = 8 + SOURCE;
	let offset = start + 4 * (D + 1);
	let weight = floats(&buf[start..offset])?;
	let head = Reader {
		w: std::array::from_fn(|j| weight[j] as f64),
		bias: weight[D] as f64,
	};
	let mut tags = Vec::new();
	for item in buf[offset..offset + 16 * N].chunks_exact(8) {
		tags.push(i64::from_le_bytes(item.try_into()?));
	}
	ensure!(
		tags[0] >= 0
			&& tags[..N].windows(2).all(|a| a[1] >= a[0])
			&& tags[N..].iter().all(|y| (-1..=6).contains(y)),
		"panel metadata"
	);
	let h = floats(&buf[offset + 16 * N..])?;
	let rows = h
		.chunks_exact(D * 7)
		.enumerate()
		.map(|(j, a)| Sample {
			day: tags[j],
			y: tags[N + j],
			h: a,
		})
		.collect::<Vec<_>>();
	let b = &rows[..B_END];
	let c = &rows[B_END..C_END];
	let (locked, fit, choice) = fit_and_choose(source, &head, b, c)?;
	// No held-out activations or labels enter the fit or ranking.
	let f = &rows[C_END..];
	let before = head.forward(source, f)?;
	let (after, words) = locked.preview(source, |edited| {
		Ok((
			head.forward(edited, f)?,
			floats(&edited[A_START..SOURCE - 4])?,
		))
	})?;
	let prior = fit.histogram(0.5);
	let later = f.partition_point(|x| x.day <= rows[C_END - 1].day);
	let full = evaluate(f, &before, &after, prior)?;
	let strict = evaluate(&f[later..], &before[later..], &after[later..], prior)?;
	let mut out = json!({"version":"wsp17.generate.v1","packet":digest(buf),"source":digest(source),"selection":choice,
        "selected":locked.digest,"changed":locked.tape.len()/12,"restored":digest(source),
        "f":full,"later":strict,"later_start":later,"deployment_authorized":false,"live_writes":0});
	if diagnostic {
		out["private_oracle"] = json!({"row":words,"before":before,"after":after});
	}
	Ok(out)
}

fn main() -> Result<()> {
	let args = std::env::args().skip(1).collect::<Vec<_>>();
	ensure!(
		args.is_empty() || args == ["--private-oracle"],
		"unknown option"
	);
	let mut buf = Vec::new();
	io::stdin()
		.lock()
		.take(BYTES as u64 + 1)
		.read_to_end(&mut buf)?;
	println!("{}", serde_json::to_string(&run(&buf, !args.is_empty())?)?);
	Ok(())
}
