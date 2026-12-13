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

//! Three paired scores, adversarial missing-label completion and delete-day stress.

use super::{Logits, Row};
use anyhow::{ensure, Result};
use serde_json::{json, Value};

type Totals = [i64; 11];
type Values = [i64; 3];
const SCALE: f64 = 1e6;

pub(super) struct Review {
	pub flags: u64,
	pub worst: (i64, i64),
	pub details: Value,
}

unsafe extern "C" {
	fn w17_group(input: *const u8, len: u64, out: *mut u8, n: u64) -> u64;
	fn w17_review(input: *const u8, len: u64) -> u64;
}

fn append(buffer: &mut Vec<u8>, row: &[i64]) {
	for v in row {
		buffer.extend_from_slice(&v.to_le_bytes());
	}
}

fn summary(raw: &[u8]) -> Result<Totals> {
	let mut buf = [0; 88];
	// SAFETY: input and fresh output do not alias, all lengths are in bytes.
	ensure!(
		unsafe { w17_group(raw.as_ptr(), raw.len() as u64, buf.as_mut_ptr(), 88) } == 0,
		"HIA group"
	);
	let mut s = [0; 11];
	for (x, y) in s.iter_mut().zip(buf.chunks_exact(8)) {
		*x = i64::from_le_bytes(y.try_into()?);
	}
	Ok(s)
}

struct ModelScores {
	// Coordinates used with observed labels use a mean over observed rows.
	observed: [Values; 7],
	// For sensitivity to missing labels, center over the full day's rows.
	complete: [Values; 7],
}

fn quantize(x: f64) -> i64 {
	(x * SCALE).round() as i64
}

fn per_row(z: &Logits, observed: &Logits, complete: &Logits) -> ModelScores {
	let largest = z.iter().copied().fold(f64::NEG_INFINITY, f64::max);
	let normalizer = z.iter().map(|u| (u - largest).exp()).sum::<f64>().ln();
	let lp = z.map(|u| u - largest - normalizer);
	let p = lp.map(f64::exp);
	let ss = p.iter().map(|v| v * v).sum::<f64>();
	let values = |m: &Logits| {
		std::array::from_fn(|j| {
			[
				quantize(z[j] - m[j]),
				quantize(lp[j]),
				quantize(2.0 * p[j] - 1.0 - ss),
			]
		})
	};
	ModelScores {
		observed: values(observed),
		complete: values(complete),
	}
}

fn day(rows: &[Row], new: &[Logits]) -> Result<Totals> {
	let known = rows.iter().filter(|r| r.y >= 0).count();
	ensure!(
		rows.len() <= 2048 && known > 0,
		"unsupported day size or all unknown day"
	);
	let mean = |old: bool, observed: bool| -> Logits {
		let n = if observed { known } else { rows.len() };
		std::array::from_fn(|j| {
			rows.iter()
				.zip(new)
				.filter(|(r, _)| !observed || r.y >= 0)
				.map(|(r, c)| if old { r.z_base[j] } else { c[j] })
				.sum::<f64>()
				/ n as f64
		})
	};
	let (m0, m1, u0, u1) = (
		mean(true, true),
		mean(false, true),
		mean(true, false),
		mean(false, false),
	);
	let mut packed = Vec::with_capacity(rows.len() * 512);
	let mut expected = [0_i64; 11];
	expected[0] = rows.len() as i64;
	expected[1] = known as i64;
	for (r, z) in rows.iter().zip(new) {
		let a = per_row(&r.z_base, &m0, &u0);
		let b = per_row(z, &m1, &u1);
		append(&mut packed, &[r.y]);
		for k in 0..7 {
			append(&mut packed, &a.observed[k]);
			append(&mut packed, &b.observed[k]);
			let change: Values = std::array::from_fn(|j| b.complete[k][j] - a.complete[k][j]);
			append(&mut packed, &change);
		}
		// An unknown y has seven possible values. Its minimizing class may
		// differ by metric. No labels or day weights are imputed.
		for j in 0..3 {
			let delta = |i: usize| b.complete[i][j] - a.complete[i][j];
			if r.y < 0 {
				expected[8 + j] += (0..7).map(delta).fold(i64::MAX, i64::min);
			} else {
				let k = r.y as usize;
				expected[2 + j] += a.observed[k][j];
				expected[5 + j] += b.observed[k][j];
				expected[8 + j] += delta(k);
			}
		}
	}
	let actual = summary(&packed)?;
	ensure!(actual == expected, "HIA daily readback");
	Ok(actual)
}

fn expected_flags(t: &Totals) -> u64 {
	let mut mask = 0;
	for j in 0..3 {
		let guard = if j == 0 { 2 } else { 1 };
		if t[5 + j] - t[2 + j] <= guard * t[1] {
			mask |= 1 << j;
		}
		if t[8 + j] <= guard * t[0] {
			mask |= 1 << (j + 3);
		}
	}
	mask
}

pub(super) fn assess(rows: &[Row], new: &[Logits]) -> Result<Review> {
	let mut d = Vec::new();
	let mut start = 0;
	let mut total = [0_i64; 11];
	for group in rows.chunk_by(|a, b| a.day == b.day) {
		let s = day(group, &new[start..start + group.len()])?;
		start += group.len();
		total = std::array::from_fn(|i| total[i] + s[i]);
		d.push((group[0].day, s));
	}
	ensure!(d.len() >= 2, "need at least two observed days");
	let mut windows = Vec::with_capacity((d.len() + 1) * 88);
	let mut flags = 0;
	let mut worst = (total[8], total[0]);
	let mut values = Vec::new();
	for (key, omit) in std::iter::once((None, [0; 11])).chain(d.iter().map(|(k, v)| (Some(*k), *v)))
	{
		let t: Totals = std::array::from_fn(|i| total[i] - omit[i]);
		append(&mut windows, &t);
		let mask = expected_flags(&t);
		flags |= mask;
		if t[8] * worst.1 < worst.0 * t[0] {
			worst = (t[8], t[0]);
		}
		values.push(json!({"omitted_day":key,"sums":t,"mask":mask}));
	}
	// SAFETY: borrowed bytes remain live and immutable through the native call.
	let verdict = unsafe { w17_review(windows.as_ptr(), windows.len() as u64) };
	ensure!(flags == verdict, "HIA evaluation disagrees");
	Ok(Review {
		flags,
		worst,
		details: json!({"days":d,"windows":values}),
	})
}
