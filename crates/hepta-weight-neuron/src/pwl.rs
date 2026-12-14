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

//! Exact finite construction in real arithmetic, evaluated with F64 coefficients.
//! Every operation exports an ordinary one-input hinge network.
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};

pub const K: f64 = 4.;
pub const G: f64 = 15. / 16.;
pub const CELLS: usize = 5;
pub const T: usize = 4;
pub const CREDIT_LIMIT: f64 = K * (1. + G);

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Objective {
	#[default]
	PreclippedCashInstant,
	RawCashBeforeOuterClip,
	BoundedInstant,
}
impl Objective {
	pub fn instant(self, cash: f64) -> Result<f64> {
		ensure!(cash.is_finite(), "finite realized cash");
		match self {
			Self::PreclippedCashInstant => Ok(cash.clamp(-K, K)),
			Self::RawCashBeforeOuterClip => Ok(cash),
			Self::BoundedInstant => {
				ensure!(
					(-K..=K).contains(&cash),
					"instant outside declared native bounds"
				);
				Ok(cash)
			}
		}
	}
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Pwl {
	pub knots: Vec<f64>,
	pub lines: Vec<[f64; 2]>,
}
fn middle(lo: f64, hi: f64) -> f64 {
	if lo == f64::NEG_INFINITY {
		if hi == f64::INFINITY {
			0.
		} else {
			hi - 1.
		}
	} else if hi == f64::INFINITY {
		lo + 1.
	} else {
		0.5 * lo + 0.5 * hi
	}
}
fn unique(mut points: Vec<f64>) -> Vec<f64> {
	points.sort_by(f64::total_cmp);
	points.dedup_by(|x, y| *x == *y);
	points
}
impl Pwl {
	pub fn clip(shift: f64) -> Self {
		Self {
			knots: vec![-K - shift, K - shift],
			lines: vec![[0., -K], [1., shift], [0., K]],
		}
	}
	pub fn line(&self, x: f64) -> [f64; 2] {
		self.lines[self.knots.partition_point(|k| *k <= x)]
	}
	pub fn eval(&self, x: f64) -> f64 {
		let [m, b] = self.line(x);
		m * x + b
	}
	pub fn neural(&self, x: f64) -> f64 {
		let x = x.clamp(-CREDIT_LIMIT, CREDIT_LIMIT) as f32;
		let mut y = self.lines[0][1] as f32 + (self.lines[0][0] as f32) * x;
		for (k, ls) in self.knots.iter().zip(self.lines.windows(2)) {
			y += ((ls[1][0] - ls[0][0]) as f32) * (x - (*k as f32)).max(0.);
		}
		f64::from(y)
	}
	pub fn rounding_bound(&self) -> f64 {
		let cv = |x: f64| f64::from(x as f32);
		let r = CREDIT_LIMIT;
		let mut e = (cv(self.lines[0][1]) - self.lines[0][1]).abs()
			+ r * (cv(self.lines[0][0]) - self.lines[0][0]).abs();
		for (k, ls) in self.knots.iter().zip(self.lines.windows(2)) {
			let w = ls[1][0] - ls[0][0];
			e += (cv(w) - w).abs() * (r + k.abs()) + cv(w).abs() * (cv(*k) - k).abs();
		}
		e
	}
	pub fn hinge(&self) -> serde_json::Value {
		serde_json::json!({"bias":self.lines[0][1],"slope":self.lines[0][0],"knots":self.knots,
   "weights":self.lines.windows(2).map(|x|x[1][0]-x[0][0]).collect::<Vec<_>>()})
	}
	fn compress(knots: Vec<f64>, lines: Vec<[f64; 2]>) -> Self {
		let mut k = Vec::new();
		let mut l = vec![lines[0]];
		for (x, y) in knots.into_iter().zip(lines.into_iter().skip(1)) {
			if y != l[l.len() - 1] {
				k.push(x);
				l.push(y)
			}
		}
		Self { knots: k, lines: l }
	}
	pub fn weighted(parts: &[(f64, &Self)]) -> Self {
		let knots = unique(
			parts
				.iter()
				.filter(|(w, _)| *w != 0.)
				.flat_map(|(_, f)| f.knots.iter().copied())
				.collect(),
		);
		let mut edges = vec![f64::NEG_INFINITY];
		edges.extend(&knots);
		edges.push(f64::INFINITY);
		let lines = edges
			.windows(2)
			.map(|edge| {
				let x = middle(edge[0], edge[1]);
				let mut q = [0.; 2];
				for (w, f) in parts {
					let a = f.line(x);
					q[0] += w * a[0];
					q[1] += w * a[1];
				}
				q
			})
			.collect();
		Self::compress(knots, lines)
	}
	pub fn maximum(functions: &[Self]) -> Self {
		let knots = unique(
			functions
				.iter()
				.flat_map(|f| f.knots.iter().copied())
				.collect(),
		);
		let mut edges = vec![f64::NEG_INFINITY];
		edges.extend(&knots);
		edges.push(f64::INFINITY);
		let mut roots = knots;
		for edge in edges.windows(2) {
			let x = middle(edge[0], edge[1]);
			let lines = functions.iter().map(|f| f.line(x)).collect::<Vec<_>>();
			for (i, [a, b]) in lines.iter().copied().enumerate() {
				for [c, d] in lines.iter().copied().take(i) {
					if a != c {
						let v = (d - b) / (a - c);
						if edge[0] < v && v < edge[1] {
							roots.push(v)
						}
					}
				}
			}
		}
		let roots = unique(roots);
		let mut edges = vec![f64::NEG_INFINITY];
		edges.extend(&roots);
		edges.push(f64::INFINITY);
		let lines = edges
			.windows(2)
			.map(|e| {
				let x = middle(e[0], e[1]);
				let mut best = 0;
				for j in 1..functions.len() {
					if functions[j].eval(x) > functions[best].eval(x) {
						best = j
					}
				}
				functions[best].line(x)
			})
			.collect();
		Self::compress(roots, lines)
	}
	pub fn check(&self) -> Result<()> {
		ensure!(
			self.lines.len() == self.knots.len() + 1 && self.knots.windows(2).all(|x| x[0] < x[1]),
			"PWL shape"
		);
		ensure!(
			self.knots
				.iter()
				.chain(self.lines.iter().flatten())
				.all(|x| x.is_finite()),
			"PWL finite"
		);
		for (k, pair) in self.knots.iter().zip(self.lines.windows(2)) {
			ensure!(
				((pair[0][0] - pair[1][0]) * k + pair[0][1] - pair[1][1]).abs() < 1.0e-8,
				"PWL continuity"
			);
		}
		Ok(())
	}
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Atom {
	pub p: f64,
	pub numerator: u64,
	pub denominator: u64,
	pub gross: f64,
	pub cost: f64,
	pub gap: bool,
	pub next: usize,
}
pub type Law = Vec<Vec<Vec<Atom>>>;
#[derive(Clone, Debug)]
pub struct Compiled {
	pub objective: Objective,
	pub fee: f64,
	pub initial_counts: [u64; CELLS],
	pub first: Vec<Vec<[f64; 3]>>,
	pub continuation: Vec<Vec<Vec<[Pwl; 3]>>>,
	pub values: Vec<Vec<f64>>,
	pub laws: Law,
}
impl Compiled {
	pub fn compile(law: Law, fee: f64) -> Result<Self> {
		Self::compile_contract(law, fee, Objective::RawCashBeforeOuterClip)
	}
	pub fn compile_contract(law: Law, fee: f64, objective: Objective) -> Result<Self> {
		ensure!(
			law.len() == T && law.iter().all(|v| v.len() == CELLS),
			"finite law shape"
		);
		for level in &law {
			for row in level {
				ensure!(
					!row.is_empty()
						&& row.iter().all(|z| z.p >= 0.
							&& z.p.is_finite() && z.gross.is_finite()
							&& z.cost.is_finite() && z.cost >= 0.
							&& z.next < CELLS),
					"invalid atom"
				);
				ensure!(
					(row.iter().map(|z| z.p).sum::<f64>() - 1.).abs() < 1.0e-12,
					"law mass"
				);
				for z in row {
					if !z.gap {
						objective.instant(z.gross - z.cost - fee)?;
						objective.instant(-z.gross - z.cost - fee)?;
					}
				}
			}
		}
		let terminal = Pwl::clip(0.);
		let mut maxw = vec![vec![vec![terminal.clone(); CELLS]; T + 1]; T];
		let mut cq = vec![vec![vec![std::array::from_fn(|_| terminal.clone()); CELLS]; T]; T];
		for s in (0..T).rev() {
			for t in ((s + 1)..T).rev() {
				for c in 0..CELLS {
					let row = &law[t][c];
					let mut probs = [0.; CELLS];
					for z in row {
						probs[z.next] += z.p
					}
					let w = Pwl::weighted(
						&(0..CELLS)
							.map(|d| (probs[d], &maxw[s][t + 1][d]))
							.collect::<Vec<_>>(),
					);
					let mut values = vec![w];
					for side in [1., -1.] {
						let f = row
							.iter()
							.map(|z| {
								let paid = if z.gap {
									-K
								} else {
									(side * z.gross - z.cost - fee).clamp(-K, K)
								};
								Pwl::clip(G.powi((t - s) as i32) * paid)
							})
							.collect::<Vec<_>>();
						values.push(Pwl::weighted(
							&row.iter()
								.zip(f.iter())
								.map(|(z, f)| (z.p, f))
								.collect::<Vec<_>>(),
						));
					}
					maxw[s][t][c] = if c == 4 {
						values[0].clone()
					} else {
						Pwl::maximum(&values)
					};
					cq[s][t][c] = std::array::from_fn(|j| values[j].clone());
					maxw[s][t][c].check()?;
					for f in &cq[s][t][c] {
						f.check()?;
					}
				}
			}
		}
		let mut first = vec![vec![[0.; 3]; CELLS]; T];
		let mut v = vec![vec![0.; CELLS]; T + 1];
		for t in (0..T).rev() {
			for c in 0..CELLS {
				let row = &law[t][c];
				let mut q = [0.; 3];
				for z in row {
					q[0] += G * z.p * v[t + 1][z.next];
					for (j, side) in [1., -1.].into_iter().enumerate() {
						q[j + 1] += z.p
							* if z.gap {
								-K
							} else {
								maxw[t][t + 1][z.next]
									.eval(objective.instant(side * z.gross - z.cost - fee)?)
							};
					}
				}
				first[t][c] = q;
				v[t][c] = if c == 4 {
					q[0]
				} else {
					q.into_iter().fold(f64::NEG_INFINITY, f64::max)
				};
			}
		}
		Ok(Self {
			objective,
			fee,
			initial_counts: [1, 0, 0, 0, 0],
			first,
			continuation: cq,
			values: v,
			laws: law,
		})
	}
	pub fn action(&self, t: usize, c: usize, first: Option<(usize, f64)>, zero_prefix: bool) -> i8 {
		if c == 4 {
			return 0;
		}
		let q = if let Some((s, a)) = first {
			self.continuation[s][t][c]
				.clone()
				.map(|f| f.neural(if zero_prefix { 0. } else { a }))
		} else {
			self.first[t][c].map(|v| f64::from(v as f32))
		};
		let mut best = 0;
		for k in 1..3 {
			if q[k] > q[best] + 1.0e-12 {
				best = k
			}
		}
		[0, 1, -1][best]
	}
	pub fn export(&self) -> serde_json::Value {
		let mut rows = Vec::new();
		for s in 0..T {
			for t in s + 1..T {
				for c in 0..CELLS {
					rows.push(serde_json::json!({"s":s,"t":t,"cell":c,"q":self.continuation[s][t][c].iter().map(Pwl::hinge).collect::<Vec<_>>()}));
				}
			}
		}
		serde_json::json!({"objective":self.objective,"K":K,"gamma":G,"fee":self.fee,"first":self.first,"values":self.values,"continuation":rows})
	}
	pub fn model_json(&self) -> serde_json::Value {
		let mut levels = Vec::new();
		for level in &self.laws {
			let mut out = serde_json::Map::new();
			for (c, row) in level.iter().enumerate() {
				out.insert(c.to_string(),serde_json::Value::Array(row.iter().map(|z|serde_json::json!({"p":format!("{}/{}",z.numerator,z.denominator),"gross":z.gross,"cost":z.cost,"gap":z.gap,"next":z.next})).collect()));
			}
			levels.push(serde_json::Value::Object(out));
		}
		let n = self.initial_counts.iter().sum::<u64>();
		let initial = self
			.initial_counts
			.iter()
			.enumerate()
			.filter(|(_, v)| **v > 0)
			.map(|(c, p)| (c.to_string(), serde_json::Value::String(format!("{p}/{n}"))))
			.collect::<serde_json::Map<_, _>>();
		serde_json::json!({"objective":self.objective,"K":"4","gamma":"15/16","fee":self.fee.to_string(),"levels":levels,"initial":initial,"unavailable":[4],"estimator":{"prior":"same origin availability","pseudo_count":8,"unseen_missing_cell":"slot-global transition only, forced wait"}})
	}
}
