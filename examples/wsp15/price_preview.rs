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
//! Isolated, host-supplied fixture. Generate four direct PRICE row edits,
//! reconstruct their seven logits and greedily exercise up to two rights.
//! Every stress run measures a fresh shadow. No order or promotion API.
use anyhow::{ensure, Result};
use hepta_runtime::mcp::weight_program::{
	digest, episode, preview, Backend, Id, Panel, Policy, Scenario,
};
use std::cell::Cell;
use std::io::{Cursor, Read};

#[link(name = "wsp15_swap_price")]
unsafe extern "C" {
	fn swap_price(
		base: *const u8,
		n: u64,
		target: *const u8,
		l: u64,
		shadow: *mut u8,
		m: u64,
		budget: i64,
	) -> u64;
}

const ROW: usize = 1610;
const START: usize = 472;
const SCALE: f64 = 4294967296.;
const D: usize = 768;
const N: usize = 2379;
type Reader = Cursor<Vec<u8>>;
fn take<const L: usize>(rd: &mut Reader) -> Result<[u8; L]> {
	let mut buf = [0; L];
	rd.read_exact(&mut buf)?;
	Ok(buf)
}
fn number(rd: &mut Reader) -> Result<f64> {
	Ok(f64::from_le_bytes(take(rd)?))
}
fn vals(bytes: &[u8]) -> Result<Vec<f64>> {
	ensure!(bytes.len().is_multiple_of(4), "alignment");
	bytes
		.chunks_exact(4)
		.map(|b| {
			let x = f32::from_le_bytes(b.try_into()?);
			ensure!(x.is_finite(), "invalid feature");
			Ok(f64::from(x))
		})
		.collect()
}
fn vector<const L: usize>(rd: &mut Reader) -> Result<[f64; L]> {
	let mut v = [0.; L];
	for x in &mut v {
		*x = number(rd)?;
		ensure!(x.is_finite(), "nonfinite input");
	}
	Ok(v)
}
struct Row {
	scores: [f64; 7],
	h: Vec<f64>,
	cost: f64,
}
struct Slot {
	row: Option<Row>,
	pay: [f64; 6],
}
struct Host {
	hdr: [u8; START],
	w: Vec<f64>,
	levels: [f64; 7],
	beta: [f64; 7],
	alpha: f64,
	v: [f64; 12],
	slots: Vec<Slot>,
	cut: usize,
	dev: Id,
	hold: Id,
	writes: Cell<usize>,
}
impl Host {
	fn advantages(&self, row: &Row, k: usize, n: usize, delta: &[f64], v8: bool) -> Result<i64> {
		let mut z = row.scores;
		for (a, f) in z.iter_mut().zip(row.h.chunks_exact(D)) {
			*a += f.iter().zip(delta).map(|(x, v)| x * v).sum::<f64>();
		}
		let mx = z.into_iter().fold(f64::NEG_INFINITY, f64::max);
		let mut p = z.map(|x| (x - mx).exp());
		let s = p.iter().sum::<f64>();
		ensure!(s.is_finite() && s > 0., "price normalization");
		for (j, value) in p.iter_mut().enumerate() {
			*value /= s;
			if v8 {
				*value = self.beta[j] + self.alpha * *value;
			}
		}
		let mut top = self.v[3 * k + n] * (15. / 16.);
		let mut action = 0;
		for dir in [1i64, -1] {
			let q = p
				.iter()
				.zip(self.levels)
				.map(|(a, x)| {
					a * ((dir as f64) * x - row.cost - 0.1 + self.v[3 * k + n - 1] * (15. / 16.))
						.clamp(-4., 4.)
				})
				.sum::<f64>();
			if q > top {
				top = q;
				action = dir;
			}
		}
		Ok(action)
	}
}
impl Backend for Host {
	fn replace(&self, old: &[u8], new: &[u8], shadow: &mut [u8], budget: usize) -> Result<()> {
		ensure!(
			old.len() == N * 4 && old.len() == new.len() && old.len() == shadow.len(),
			"image shape"
		);
		let src = [&self.hdr[..], old].concat();
		let mut dst = [&self.hdr[..], shadow].concat();
		// SAFETY: wrapper verifies sizes; the destination is a separate allocation.
		let code = unsafe {
			swap_price(
				src.as_ptr(),
				src.len() as u64,
				new.as_ptr(),
				new.len() as u64,
				dst.as_mut_ptr(),
				dst.len() as u64,
				budget as i64,
			)
		};
		ensure!(code == 0 && dst[..START] == self.hdr, "kernel rejection");
		shadow.copy_from_slice(&dst[START..]);
		self.writes.set(self.writes.get() + 1);
		Ok(())
	}
	fn measure(&self, payload: &[u8], data: Id) -> Result<Panel> {
		let w = vals(payload)?;
		let delta = (ROW..ROW + D)
			.map(|j| (w[j] - self.w[j]) * self.w[N - 1])
			.collect::<Vec<_>>();
		ensure!(data == self.dev || data == self.hold, "unknown data");
		let samples = if data == self.dev {
			&self.slots[..self.cut]
		} else {
			&self.slots[self.cut..]
		};
		let mut panel: Panel = std::array::from_fn(|_| Scenario {
			lower: i64::MAX,
			unknown: 0,
			retention_ok: true,
		});
		for v8 in [false, true] {
			let mut value = [0i64; 12];
			let mut missing = [0u32; 12];
			let mut calls = 0;
			let mut puts = 0;
			for group in samples.chunks_exact(4) {
				let mut rights = 2;
				let mut flows = [[Some(0); 4]; 12];
				for (k, slot) in group.iter().enumerate() {
					if rights == 0 {
						break;
					}
					let Some(row) = slot.row.as_ref() else {
						continue;
					};
					let side = self.advantages(row, k, rights, &delta, v8)?;
					if side == 0 {
						continue;
					}
					if side == 1 {
						calls += 1;
					} else {
						puts += 1;
					}
					rights -= 1;
					for (i, items) in flows.iter_mut().enumerate() {
						let j = (i / 4) * 2;
						let amount = slot.pay[j] * side as f64
							- slot.pay[j + 1] - [0., 0.1, 0.25, 0.5][i % 4];
						items[k] = if amount.is_finite() {
							ensure!(amount.abs() < 1.0e6, "cash range");
							Some((amount * SCALE).round_ties_even() as i64)
						} else {
							missing[i] += 1;
							None
						};
					}
				}
				for (i, items) in flows.into_iter().enumerate() {
					value[i] += episode(items)?[0];
				}
			}
			let offset = usize::from(v8) * 12;
			for (i, item) in panel[offset..offset + 12].iter_mut().enumerate() {
				item.lower = value[i].div_euclid((samples.len() / 4) as i64);
				item.unknown = missing[i];
				println!(
					"cell {} {} {} {}",
					if data == self.dev { "dev" } else { "later" },
					offset + i,
					item.lower,
					item.unknown
				);
			}
			println!(
				"{} {} {calls} {puts} {} {} {}",
				if data == self.dev { "dev" } else { "later" },
				if v8 { "v8" } else { "raw" },
				missing[5],
				value[5] as f64 / (SCALE * (samples.len() / 4) as f64),
				missing.iter().sum::<u32>()
			);
		}
		Ok(panel)
	}
}
fn main() -> Result<()> {
	let mut raw = Vec::new();
	std::io::stdin().take(20_000_000).read_to_end(&mut raw)?;
	ensure!(raw.len() < 20_000_000, "packet");
	let mut rd = Cursor::new(raw);
	ensure!(take::<8>(&mut rd)? == *b"WSP15RAW", "version");
	let hdr = take::<START>(&mut rd)?;
	let body = take::<{ N * 4 }>(&mut rd)?;
	let pinned = digest(&[&hdr[..], &body[..]].concat());
	let pin = pinned
		.iter()
		.map(|v| format!("{v:02x}"))
		.collect::<String>();
	ensure!(
		pin == "94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0",
		"checkpoint"
	);
	let w = vals(&body)?;
	let direction = vector::<D>(&mut rd)?;
	let norm = direction.iter().map(|x| x * x).sum::<f64>().sqrt();
	ensure!(norm > 0. && norm.is_finite(), "empty contrast");
	let levels = vector(&mut rd)?;
	let beta = vector(&mut rd)?;
	let alpha = number(&mut rd)?;
	let v = vector(&mut rd)?;
	ensure!(
		alpha.is_finite()
			&& (0.0..=1.0).contains(&alpha)
			&& (beta.iter().sum::<f64>() + alpha - 1.).abs() < 1e-8,
		"calibration"
	);
	let mut slots = Vec::new();
	let mut cut = 0;
	let mut split = 0;
	let start = rd.position() as usize;
	let mut end = 0;
	let mut next = 0;
	let mut prior = 0;
	for i in 0..456 {
		let pos = rd.position() as usize;
		let stamp = i64::from_le_bytes(take(&mut rd)?);
		ensure!(
			stamp > prior && (i % 4 == 0 || stamp == prior + 900000),
			"clock"
		);
		prior = stamp;
		if stamp / 86400000 < 20788 {
			cut = i + 1;
			end = stamp;
		} else if split == 0 {
			split = pos;
			next = stamp;
		}
		let mut pay = [0.; 6];
		for x in &mut pay {
			*x = number(&mut rd)?;
		}
		let row = match take::<1>(&mut rd)?[0] {
			0 => None,
			1 => {
				let cost = number(&mut rd)?;
				ensure!(cost.is_finite(), "fee");
				let scores = vector(&mut rd)?;
				let mut h = vec![0; 7 * D * 4];
				rd.read_exact(&mut h)?;
				Some(Row {
					scores,
					h: vals(&h)?,
					cost,
				})
			}
			_ => anyhow::bail!("mask"),
		};
		slots.push(Slot { row, pay });
	}
	ensure!(
		rd.position() == rd.get_ref().len() as u64 && cut > 0 && cut < 456 && cut % 4 == 0,
		"split"
	);
	let dev = digest(&rd.get_ref()[start..split]);
	let hold = digest(&rd.get_ref()[split..]);
	let mut proposed = vec![];
	for radius in [0.00258, 0.0258, 0.129, 0.4128] {
		let mut candidate = body;
		for (j, x) in direction.iter().enumerate() {
			let a = ROW + j;
			let new = (w[a] + x * radius / (norm * w[N - 1])) as f32;
			candidate[a * 4..a * 4 + 4].copy_from_slice(&new.to_le_bytes());
		}
		proposed.push(candidate);
	}
	let host = Host {
		hdr,
		w,
		levels,
		beta,
		alpha,
		v,
		slots,
		cut,
		dev,
		hold,
		writes: Cell::new(0),
	};
	let policy = Policy {
		source: digest(&body),
		development: dev,
		holdout: hold,
		development_end_ms: end + 300000,
		holdout_start_ms: next,
		max_writes: D,
		max_l2: 60.,
		protected: (0..ROW).chain([N - 1]).collect(),
	};
	let refs = proposed.iter().map(|v| v.as_slice()).collect::<Vec<_>>();
	let result = preview(&host, &policy, &body, &refs)?;
	ensure!(digest(&body) == policy.source, "changed parent");
	println!(
		"receipt {:?} swaps {} original_ok true",
		result,
		host.writes.get()
	);
	Ok(())
}
