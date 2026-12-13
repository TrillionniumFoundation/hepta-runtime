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

//! Read-only HeptaRuntime example. HIA x86_64 kernels own the exact BA sums,
//! projection, coordinate localization, compare-and-swap and inverse writes.
//! No paths, model registration, publication, order execution or network calls.
#[cfg(runtime_host)]
use hepta_runtime::mcp::weight_program::digest;
#[cfg(offline_oracle)]
use std::io::Write;
use std::io::{self, Read};
#[cfg(not(runtime_host))]
fn digest(bytes: &[u8]) -> [u8; 32] {
	use sha2::{Digest, Sha256};
	Sha256::digest(bytes).into()
}
fn hash(bytes: &[u8]) -> String {
	digest(bytes).iter().map(|v| format!("{v:02x}")).collect()
}
const COUNT: usize = 114;
const STRIDE: usize = 9988;
const HEADER: usize = 472;
const WORDS: usize = 2379;
const DIM: usize = 3968;
const SHAPES: [(usize, usize, usize, usize); 3] =
	[(2, 64, 1, 0), (4, 768, 2, 66), (1, 768, 1, 1610)];
const POOL: &str = "d517757b61a54e5f14d6ab4c5db306dfc18fb933a611381f09558231fbee2bd1";
const HEADER_SHA: &str = "2ea59a5afa3e755e3eb4f05ab2dc4c8bac8b1ecaf371e110ed0343c95295a0d4";
const LATEST: &str = "94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0";
type Status<T> = Result<T, &'static str>;
type Kernel = unsafe extern "C" fn(*const u8, u64, *mut u8, u64) -> u64;
macro_rules! binary {
	($lib:literal,$f:ident) => {
		#[link(name=$lib)]
		unsafe extern "C" {
			fn $f(input: *const u8, n: u64, out: *mut u8, m: u64) -> u64;
		}
	};
}
binary!("wsp15_accum", accum);
binary!("wsp15_project", project);
binary!("wsp15_locate", locate);
#[link(name = "wsp15_selector")]
unsafe extern "C" {
	fn selector(data: *const u8, bytes: u64) -> u64;
}
#[link(name = "wsp15_swap")]
unsafe extern "C" {
	fn swap(
		base: *const u8,
		n: u64,
		target: *const u8,
		l: u64,
		shadow: *mut u8,
		m: u64,
		budget: i64,
	) -> u64;
}
fn execute(f: Kernel, x: &[u8], bytes: usize) -> Status<Vec<u8>> {
	let mut out = vec![0; bytes];
	// SAFETY: two disjoint owned buffers. Compiled HIA wrapper checks byte lengths.
	let code = unsafe { f(x.as_ptr(), x.len() as u64, out.as_mut_ptr(), bytes as u64) };
	if code == 0 {
		Ok(out)
	} else {
		Err("native kernel rejected")
	}
}
fn replace(old: &[u8], target: &[u8], shadow: &mut [u8], budget: i64) -> Status<()> {
	// SAFETY: the mutable slice is exclusive and the two other slices are immutable.
	let code = unsafe {
		swap(
			old.as_ptr(),
			old.len() as u64,
			target.as_ptr(),
			target.len() as u64,
			shadow.as_mut_ptr(),
			shadow.len() as u64,
			budget,
		)
	};
	if code == 0 {
		Ok(())
	} else {
		Err("compare-and-swap rejected")
	}
}
fn i64_at(x: &[u8], index: usize) -> Status<i64> {
	let p = index.checked_mul(8).ok_or("integer offset")?;
	let data = x
		.get(p..)
		.and_then(|part| part.first_chunk::<8>())
		.ok_or("integer length")?;
	Ok(i64::from_le_bytes(*data))
}
fn push(v: &mut Vec<u8>, z: i64) {
	v.extend(z.to_le_bytes())
}
fn sum_operators(bodies: &[u8]) -> Status<Vec<i128>> {
	let mut sums = vec![0i128; DIM];
	for chunk in bodies.chunks(64 * WORDS * 4) {
		let result = execute(accum, chunk, DIM * 16)?;
		for (i, v) in sums.iter_mut().enumerate() {
			*v += (i64_at(&result, 2 * i)? as i128) + ((i64_at(&result, 2 * i + 1)? as i128) << 52);
		}
	}
	Ok(sums)
}
fn mean(sums: &[i128], n: usize) -> Vec<f64> {
	sums.iter()
		.map(|&v| (v as f64) * 2f64.powi(-110) / (n as f64))
		.collect()
}
// Cyclic Jacobi for the tiny symmetric left Gram matrix. Deterministic ordering
// and sign canonicalization. Validate off-diagonal convergence after 32 sweeps.
fn basis(x: &[f64], m: usize, d: usize, r: usize) -> Status<(Vec<f64>, f64)> {
	let mut g = [[0.; 4]; 4];
	let mut u = [[0.; 4]; 4];
	for i in 0..m {
		u[i][i] = 1.;
		for j in 0..m {
			g[i][j] = (0..d).map(|k| x[i * d + k] * x[j * d + k]).sum::<f64>();
		}
	}
	let trace = (0..m).map(|i| g[i][i]).sum::<f64>();
	if !trace.is_finite() || trace <= 0. {
		return Err("zero or nonfinite matrix");
	}
	for _ in 0..32 {
		let mut touched = false;
		for p in 0..m {
			for q in p + 1..m {
				let b = g[p][q];
				if b.abs() <= trace * 1e-16 {
					continue;
				}
				touched = true;
				let tau = (g[q][q] - g[p][p]) / (2. * b);
				let t = tau.signum() / (tau.abs() + tau.hypot(1.));
				let c = 1. / (1. + t * t).sqrt();
				let s = t * c;
				g[p][p] -= t * b;
				g[q][q] += t * b;
				g[p][q] = 0.;
				g[q][p] = 0.;
				for i in 0..m {
					if i != p && i != q {
						let (a, b) = (g[i][p], g[i][q]);
						g[i][p] = c * a - s * b;
						g[p][i] = g[i][p];
						g[i][q] = s * a + c * b;
						g[q][i] = g[i][q];
					}
					let (a, b) = (u[i][p], u[i][q]);
					u[i][p] = c * a - s * b;
					u[i][q] = s * a + c * b;
				}
			}
		}
		if !touched {
			break;
		}
	}
	if (0..m).any(|i| (0..i).any(|j| g[i][j].abs() > trace * 1e-14)) {
		return Err("eigen residual");
	}
	let mut cols = (0..m).collect::<Vec<_>>();
	cols.sort_by(|&i, &j| g[j][j].total_cmp(&g[i][i]));
	let tail = cols[r..].iter().map(|&i| g[i][i].max(0.)).sum::<f64>();
	let mut result = vec![0.; m * r];
	for (k, &j) in cols[..r].iter().enumerate() {
		let pivot = (0..m)
			.max_by(|&a, &b| u[a][j].abs().total_cmp(&u[b][j].abs()))
			.ok_or("empty basis")?;
		let sign = u[pivot][j].signum();
		for i in 0..m {
			result[i * r + k] = sign * u[i][j]
		}
	}
	Ok((result, (tail / trace).sqrt()))
}
fn project_and_locate(sums: &[i128], n: usize, last: &[u8]) -> Status<(Vec<u8>, String)> {
	let x = mean(sums, n);
	let source = mean(&sum_operators(last)?, 1);
	let mut packet = Vec::new();
	let mut offset = 0;
	let mut rows = Vec::new();
	let mut limits = Vec::new();
	for (m, d, r, _) in SHAPES {
		let a = &x[offset..offset + m * d];
		let (left, bound) = basis(a, m, d, r)?;
		limits.push(bound);
		let peak = a.iter().fold(0f64, |v, t| v.max(t.abs()));
		let p = 28 - peak.log2().floor() as i32;
		if !(31..=68).contains(&p) {
			return Err("projection scale");
		}
		push(&mut packet, p as i64);
		for v in left {
			push(&mut packet, (v * 2f64.powi(29)).round_ties_even() as i64)
		}
		let mut delta = Vec::new();
		for (j, v) in a.iter().enumerate() {
			push(&mut packet, (v * 2f64.powi(p)).round_ties_even() as i64);
			push(&mut delta, (v * 2f64.powi(60)).round_ties_even() as i64);
			push(
				&mut delta,
				(source[offset + j] * 2f64.powi(60)).round_ties_even() as i64,
			);
		}
		let loc = execute(locate, &delta, 16)?;
		let idx = i64_at(&loc, 0)? as usize;
		let peak = i64_at(&loc, 1)? as f64 * 2f64.powi(-60);
		rows.push(format!(
			r#"{{"row":{},"col":{},"max_gap":{peak:e},"tail_rel":{bound:e}}}"#,
			idx / d,
			idx % d
		));
		offset += m * d;
	}
	let next = execute(project, &packet, WORDS * 4)?;
	let represented = mean(&sum_operators(&next)?, 1);
	offset = 0;
	for ((m, d, _, _), bound) in SHAPES.into_iter().zip(limits) {
		let range = offset..offset + m * d;
		let err = range
			.clone()
			.map(|k| (x[k] - represented[k]).powi(2))
			.sum::<f64>();
		let total = range.map(|k| x[k] * x[k]).sum::<f64>();
		let rel = (err / total).sqrt();
		if !rel.is_finite() || rel > bound + 1e-6 {
			return Err("represented projection residual");
		}
		offset += m * d;
	}
	Ok((next, rows.join(",")))
}
fn gauge(bodies: &[u8]) -> Vec<u8> {
	let mut result = Vec::new();
	for (model, y) in bodies.chunks_exact(WORDS * 4).enumerate() {
		let old = y
			.chunks_exact(4)
			.map(|v| f32::from_le_bytes([v[0], v[1], v[2], v[3]]))
			.collect::<Vec<_>>();
		let mut next = old.clone();
		for (m, d, r, k) in SHAPES {
			for t in 0..r {
				let dst = (t + model) % r;
				let s = [-2f32, 0.5, 1., -1.][(model + t) % 4];
				for j in 0..d {
					next[k + dst * d + j] = old[k + t * d + j] * s
				}
				for j in 0..m {
					next[k + r * d + j * r + dst] = old[k + r * d + j * r + t] / s
				}
			}
		}
		result.extend(next.iter().flat_map(|f| f.to_le_bytes()));
	}
	result
}
fn transaction(
	base: &[u8],
	body: &[u8],
	budget: i64,
	evaluate: impl FnOnce(&[u8]) -> Status<bool>,
) -> Status<bool> {
	let mut shadow = base.to_owned();
	replace(base, body, &mut shadow, budget)?;
	let expected = [&base[..HEADER], body].concat();
	if shadow != expected {
		return Err("forward mismatch: private image discarded");
	}
	let verdict = evaluate(&shadow);
	replace(&expected, &base[HEADER..], &mut shadow, budget)?;
	if shadow != base {
		return Err("inverse mismatch: private image discarded");
	}
	verdict
}
/// Re-evaluate a fixed, previously observed historical comparison. The historical
/// NLL change covers the early panel only. Both readouts keep the same actions
/// in all 12 stress settings. No independent prospective evidence is available.
fn historical_preview(sha: &str) -> Status<bool> {
	if sha != "1acfc07d19fb2626a62b1d5a2390de9b6ec47a02e002eb50e07fb5aabd5975d1" {
		return Err("historical candidate binding");
	}
	let nll_gain = (2.3115319006250785_f64 - 2.312530312067882_f64) * 4294967296.;
	let mut receipts = Vec::new();
	for i in 0..24 {
		for x in [i, nll_gain.floor() as i64, 0, 0, 0] {
			push(&mut receipts, x);
		}
	}
	// SAFETY: bounded read-only packet, the HIA wrapper validates the full length.
	match unsafe { selector(receipts.as_ptr(), receipts.len() as u64) } {
		0 => Ok(false),
		1 => Ok(true),
		_ => Err("inconsistent comparison"),
	}
}
fn main() -> Status<()> {
	let mut pool = Vec::new();
	io::stdin()
		.take((COUNT * STRIDE + 1) as u64)
		.read_to_end(&mut pool)
		.map_err(|_| "input")?;
	if pool.len() != COUNT * STRIDE || hash(&pool) != POOL {
		return Err("pool binding");
	}
	let base = &pool[(COUNT - 1) * STRIDE..];
	if hash(base) != LATEST || hash(&base[..HEADER]) != HEADER_SHA {
		return Err("source binding");
	}
	let mut bodies = Vec::new();
	for file in pool.chunks_exact(STRIDE) {
		if file[..HEADER] != base[..HEADER] {
			return Err("layout");
		}
		bodies.extend_from_slice(&file[HEADER..]);
	}
	let sums = sum_operators(&bodies)?;
	let (candidate, coordinates) = project_and_locate(&sums, COUNT, &base[HEADER..])?;
	let transformed = gauge(&bodies);
	let altered = sum_operators(&transformed)?;
	if sums != altered || candidate != project_and_locate(&altered, COUNT, &base[HEADER..])?.0 {
		return Err("gauge");
	}
	let reversed = bodies
		.chunks_exact(WORDS * 4)
		.rev()
		.flatten()
		.copied()
		.collect::<Vec<_>>();
	if sums != sum_operators(&reversed)? {
		return Err("order");
	}
	let changed = base[HEADER..]
		.chunks_exact(4)
		.zip(candidate.chunks_exact(4))
		.filter(|(x, y)| x != y)
		.count();
	if changed == 0 {
		return Err("identity");
	}
	let budget = changed as i64;
	let mut copy = base.to_vec();
	if replace(base, &candidate, &mut copy, budget - 1).is_ok() || copy != base {
		return Err("budget enforcement");
	}
	if transaction(base, &candidate, budget, |_| Err("missing evidence")) != Err("missing evidence")
	{
		return Err("error rollback");
	}
	if transaction(base, &candidate, budget, |_| Ok(false))? {
		return Err("rejection rollback");
	}
	let mut candidate_sha = String::new();
	let decision = transaction(base, &candidate, budget, |image| {
		candidate_sha = hash(image);
		#[cfg(offline_oracle)]
		io::stdout().write_all(image).map_err(|_| "test pipe")?;
		historical_preview(&candidate_sha)
	})?;
	if decision {
		return Err("unexpected approval");
	}
	let sum_bytes = sums
		.iter()
		.flat_map(|v| v.to_le_bytes())
		.collect::<Vec<_>>();
	eprintln!(
		r#"{{"pool_sha256":"{POOL}","base_sha256":"{LATEST}","candidate_sha256":"{candidate_sha}","sum_sha256":"{}","changed":{changed},"heads":[{coordinates}],"gauge":true,"reversal":true,"budget_rejection":true,"evaluator_error_restored":true,"rejection_restored":true,"historical_selection":0,"approved":false}}"#,
		hash(&sum_bytes)
	);
	Ok(())
}
