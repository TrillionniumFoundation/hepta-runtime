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

//! Offline screening for cash and recursive-utility daily totals.

#[cfg(not(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu")))]
compile_error!("requires Linux x86_64 GNU");

use anyhow::{ensure, Result};
use serde::Deserialize;
use serde_json::{json, value::RawValue, Value};
use sha2::{Digest, Sha256};
use std::{
	collections::BTreeSet,
	io::{self, Read},
};

#[cfg(test)]
#[path = "main_tests.rs"]
mod main_tests;

const SCALE: i64 = 1_000_000_000;
const LIMIT: i64 = 1 << 44;
const MAX_BYTES: u64 = 1 << 21;
type Lane = [i64; 16];
type Table = [Lane; 12];
type Fees = [[[Box<RawValue>; 16]; 3]; 2];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Daily {
	#[serde(rename = "0")]
	zero: Fees,
	#[serde(rename = "0.5")]
	high: Fees,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
	id: String,
	quote_gaps: usize,
	daily: Daily,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Panel {
	version: String,
	search_expectation: bool,
	paths: Vec<Policy>,
}

// Read a valid JSON number lexeme without passing through binary64. Work on
// significant digits only, and round down even for small negative fractions.
fn ticks(raw: &RawValue) -> Result<i64> {
	let text = raw.get();
	ensure!(text.len() <= 80, "number too long");
	let neg = text.starts_with('-');
	let s = text.strip_prefix('-').unwrap_or(text);
	let (mantissa, exp) = if let Some((m, e)) = s.split_once(['e', 'E']) {
		(m, e.parse::<i32>()?)
	} else {
		(s, 0)
	};
	ensure!((-10000..=10000).contains(&exp), "exponent");
	let (whole, dec) = mantissa.split_once('.').unwrap_or((mantissa, ""));
	let combined = format!("{whole}{dec}");
	ensure!(
		!whole.is_empty() && combined.bytes().all(|b| b.is_ascii_digit()),
		"number required"
	);
	let digits = combined.trim_start_matches('0');
	if digits.is_empty() {
		return Ok(0);
	}
	let places = digits.len() as i32 + exp + 9 - dec.len() as i32;
	if places <= 0 {
		return Ok(-i64::from(neg));
	}
	ensure!(places <= 14, "tick bound");
	let n = places as usize;
	let (head, tail) = digits.split_at(n.min(digits.len()));
	let x = head.parse::<i64>()? * 10_i64.pow((n - head.len()) as u32);
	let q = if neg {
		-x - i64::from(tail.bytes().any(|b| b != b'0'))
	} else {
		x
	};
	ensure!(q.abs() <= LIMIT, "tick bound");
	Ok(q)
}

fn parse(p: &Panel) -> Result<Vec<Table>> {
	ensure!(
		p.version == "wsp17.ndu.v1" && (1..=128).contains(&p.paths.len()),
		"panel"
	);
	let mut ids = BTreeSet::new();
	let mut tables = Vec::new();
	for a in &p.paths {
		ensure!(a.quote_gaps == 0, "incomplete quotes");
		ensure!(
			(1..=96).contains(&a.id.len())
				&& a.id
					.bytes()
					.all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
				&& ids.insert(&a.id),
			"invalid policy id"
		);
		let mut values = [[0_i64; 16]; 12];
		for (j, row) in [&a.daily.zero, &a.daily.high]
			.into_iter()
			.flatten()
			.flatten()
			.enumerate()
		{
			for (q, raw) in values[j].iter_mut().zip(row) {
				*q = ticks(raw)?;
			}
		}
		tables.push(values);
	}
	Ok(tables)
}

unsafe extern "C" {
	fn w17_ndu(data: *const u8, n: u64, out: *mut u8, m: u64) -> u64;
	fn w17_mix(data: *const u8, n: u64, out: *mut u8, m: u64) -> u64;
}
type Kernel = unsafe extern "C" fn(*const u8, u64, *mut u8, u64) -> u64;

fn native(f: Kernel, words: &[i64], n: usize) -> Result<Vec<i64>> {
	let input = words
		.iter()
		.flat_map(|x| x.to_le_bytes())
		.collect::<Vec<_>>();
	let mut output = vec![0_u8; n * 8];
	// SAFETY: disjoint borrowed slices are live for the synchronous call.
	let status = unsafe {
		f(
			input.as_ptr(),
			input.len() as u64,
			output.as_mut_ptr(),
			output.len() as u64,
		)
	};
	ensure!(status == 0, "HIA rejected malformed input");
	output
		.chunks_exact(8)
		.map(|a| Ok(i64::from_le_bytes(a.try_into()?)))
		.collect()
}

// Every subset of size 0, 1 or 2 is checked independently of the HIA top-two pass.
fn exhaust(row: &Lane) -> (i64, i64) {
	let sum = row.iter().sum::<i64>();
	let mut low = sum;
	for (j, x) in row.iter().enumerate() {
		low = low.min(sum - x);
		for y in &row[..j] {
			low = low.min(sum - x - y);
		}
	}
	(sum, low)
}

struct Summary {
	worst: Vec<[i64; 2]>,
	fees: Vec<[[i64; 2]; 2]>,
	pick: Option<usize>,
}

fn screen(tables: &[Table]) -> Result<Summary> {
	let n = tables.len();
	ensure!((1..=128).contains(&n), "arm count");
	let out = native(w17_ndu, tables.as_flattened().as_flattened(), 51 * n + 3)?;
	let mut winner = (-1_i64, 0_i64, 0_i64);
	let mut worst = Vec::new();
	let mut fees = Vec::new();
	for (i, t) in tables.iter().enumerate() {
		let words = &out[i * 51..(i + 1) * 51];
		let mut by_fee = [[i64::MAX; 2]; 2];
		for (j, row) in t.iter().enumerate() {
			let (sum, low) = exhaust(row);
			let o = &words[j * 4..j * 4 + 4];
			ensure!(o[0] == sum && o[1] == low, "HIA stress mismatch");
			let (a, b) = (o[2], o[3]);
			ensure!(
				(-1..=15).contains(&a) && (-1..=15).contains(&b) && (b < 0 || a != b),
				"invalid omitted days"
			);
			let value = |k| if k < 0 { 0 } else { row[k as usize] };
			ensure!(sum - value(a) - value(b) == low, "invalid minimum witness");
			let v = &mut by_fee[j / 6][(j / 3) % 2];
			*v = (*v).min(low);
		}
		let cash = by_fee[0][0].min(by_fee[1][0]);
		let ndu = by_fee[0][1].min(by_fee[1][1]);
		let ok = cash.min(ndu) > 0;
		ensure!(
			words[48..] == [cash, ndu, i64::from(ok)],
			"HIA decision mismatch"
		);
		if ok && (ndu, cash) > (winner.1, winner.2) {
			winner = (i as i64, ndu, cash);
		}
		fees.push(by_fee);
		worst.push([cash, ndu]);
	}
	ensure!(
		out[n * 51..] == [winner.0, winner.1, winner.2],
		"HIA ranking mismatch"
	);
	Ok(Summary {
		worst,
		fees,
		pick: usize::try_from(winner.0).ok(),
	})
}

// Specialized optional search over *expected* daily totals. These are separate
// from the realizable, per-policy acceptance decisions above.
fn expectation(tables: &[Table]) -> Result<Value> {
	ensure!(
		tables.len() == 4
			&& tables[0].iter().flatten().all(|&z| z == 0)
			&& tables[2].iter().flatten().all(|&z| z >= 0),
		"expected idle first and nonnegative third policy"
	);
	let days = (0..16)
		.filter(|&j| tables.iter().flatten().any(|d| d[j] != 0))
		.collect::<Vec<_>>();
	ensure!(days.len() == 3, "expected three active days");
	let mut planes = Vec::new();
	for ((r1, r2), r3) in tables[1].iter().zip(&tables[2]).zip(&tables[3]) {
		for &d in &days {
			planes.push([r1[d], r2[d], r3[d]]);
		}
	}
	let out = native(w17_mix, planes.as_flattened(), 5)?;
	let mut max = i64::MIN;
	let mut point = [0, 0, 0];
	let mut count = 0;
	for a in 0_i64..=256 {
		for b in 0..=256 - a {
			let c = 256 - a - b;
			let mut floor = i64::MAX;
			for [x, y, z] in &planes {
				floor = floor.min(a * x + b * y + c * z);
			}
			if floor > max {
				max = floor;
				point = [a, b, c];
				count = 1;
			} else if floor == max {
				count += 1;
			}
		}
	}
	ensure!(
		out == [max, point[0], point[1], count, i64::from(max > 0)],
		"mixture search mismatch"
	);
	if max <= 0 {
		return Ok(json!({"positive_expectation":false}));
	}
	let mut mixture = [[0_i64; 16]; 12];
	for (t, weight) in tables[1..].iter().zip(point) {
		for (dest, q) in mixture.as_flattened_mut().iter_mut().zip(t.as_flattened()) {
			*dest += weight * q;
		}
	}
	let replay = screen(&[mixture])?;
	let [cash, ndu] = replay.worst[0];
	ensure!(
		replay.pick == Some(0) && cash.min(ndu) == max,
		"selected expectation failed exact replay"
	);
	Ok(
		json!({"positive_expectation":true,"weights":[0,point[0],point[1],point[2]],"denominator":256,
         "ties_on_face":count,"grid_points":33153,"worst_numerators":[cash,ndu],
         "numerator_scale":SCALE*256,"eligible_for_path_selection":false}),
	)
}

fn run(raw: &[u8]) -> Result<Value> {
	let p: Panel = serde_json::from_slice(raw)?;
	let t = parse(&p)?;
	let stats = screen(&t)?;
	let reports = p
		.paths
		.iter()
		.enumerate()
		.map(|(i, a)| {
			let [x, y] = stats.worst[i];
			json!({"id":a.id,"by_fee":stats.fees[i],"worst":[x,y],"admit_offline":x.min(y)>0})
		})
		.collect::<Vec<_>>();
	let grid = if p.search_expectation {
		expectation(&t)?
	} else {
		Value::Null
	};
	let sha = Sha256::digest(raw)
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect::<String>();
	Ok(
		json!({"version":"wsp17.ndu.receipt.v1","input_sha256":sha,"scale":SCALE,"metric_order":["cash","ndu"],
        "fee_order":["0","0.5"],"checks_per_path":1644,"reports":reports,
        "offline_pick":stats.pick.map(|k|&p.paths[k].id),"expectation_only":grid,
        "live_writes":0,"deployment_authorized":false}),
	)
}

fn main() -> Result<()> {
	let mut raw = Vec::new();
	io::stdin()
		.lock()
		.take(MAX_BYTES + 1)
		.read_to_end(&mut raw)?;
	ensure!(raw.len() as u64 <= MAX_BYTES, "panel size");
	println!("{}", serde_json::to_string(&run(&raw)?)?);
	Ok(())
}
