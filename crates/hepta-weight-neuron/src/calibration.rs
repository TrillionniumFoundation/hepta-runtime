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

//! Mean-contrast ridge fit. Solve the seven-dimensional dual by Cholesky.

use super::{Array, Logits, Sample, D};
use anyhow::{ensure, Result};

type Gram = [Logits; 7];

pub struct Fit {
	pub counts: [usize; 7],
	design: [Array; 7],
	gram: Gram,
	center: Logits,
}

fn centered(mut z: Logits) -> Logits {
	let mean = z.iter().sum::<f64>() / 7.0;
	for v in &mut z {
		*v -= mean;
	}
	z
}

pub fn norm(x: &Array) -> f64 {
	x.iter().map(|v| v * v).sum::<f64>().sqrt()
}

fn dot(a: &Array, b: &Array) -> f64 {
	a.iter().zip(b).map(|(x, y)| x * y).sum()
}

fn solve(g: &Gram, d: Logits, ridge: f64) -> Result<Logits> {
	let mut l = [[0.0; 7]; 7];
	let mut t = [0.; 7];
	for i in 0..7 {
		for j in 0..=i {
			let v = g[i][j]
				- l[i][..j]
					.iter()
					.zip(&l[j][..j])
					.map(|(a, b)| a * b)
					.sum::<f64>();
			l[i][j] = if i == j {
				ensure!(v + ridge > 0., "invalid positive pivot");
				(v + ridge).sqrt()
			} else {
				v / l[j][j]
			};
		}
		t[i] = (d[i]
			- l[i][..i]
				.iter()
				.zip(&t[..i])
				.map(|(a, b)| a * b)
				.sum::<f64>())
			/ l[i][i];
	}
	for i in (0..7).rev() {
		t[i] = (t[i] - (i + 1..7).map(|j| l[j][i] * t[j]).sum::<f64>()) / l[i][i];
	}
	ensure!(t.iter().all(|x| x.is_finite()), "solution");
	Ok(t)
}

impl Fit {
	pub fn projected_gradient(&self, alpha: f64, radius: f64, steps: usize) -> Result<Array> {
		ensure!(
			steps > 0 && steps <= 8192 && radius > 0.,
			"bounded projected gradient run"
		);
		let target = self.histogram(alpha);
		let desired: Logits = std::array::from_fn(|k| target[k] - self.center[k]);
		let lipschitz = (0..7).map(|k| self.gram[k][k]).sum::<f64>().max(1e-12);
		let mut step = [0.; D];
		for _ in 0..steps {
			let residual: Logits =
				std::array::from_fn(|k| dot(&self.design[k], &step) - desired[k]);
			for (j, value) in step.iter_mut().enumerate() {
				*value -= (0..7).map(|k| self.design[k][j] * residual[k]).sum::<f64>() / lipschitz;
			}
			let scale = (radius * 0.99999 / norm(&step).max(1e-30)).min(1.);
			for value in &mut step {
				*value *= scale;
			}
		}
		ensure!(step.iter().all(|x| x.is_finite()), "gradient overflow");
		Ok(step)
	}
	pub fn from_training(rows: &[Sample], logits: &[Logits]) -> Result<Self> {
		let mut counts = [0usize; 7];
		let mut design = [[0.0; D]; 7];
		let mut m = [0.0; 7];
		for (row, z) in rows.iter().zip(logits) {
			if row.y < 0 {
				continue;
			}
			counts[row.y as usize] += 1;
			for (k, block) in row.h.chunks_exact(D).enumerate() {
				m[k] += z[k];
				for (cell, h) in design[k].iter_mut().zip(block) {
					*cell += f64::from(*h);
				}
			}
		}
		let n = counts.iter().sum::<usize>() as f64;
		ensure!(n > 0.0, "no observed training labels");
		let avg: Array = std::array::from_fn(|j| design.iter().map(|x| x[j]).sum::<f64>() / 7.0);
		for item in &mut design {
			for (v, a) in item.iter_mut().zip(avg.iter()) {
				*v = (*v - a) / n;
			}
		}
		let gram = std::array::from_fn(|j| std::array::from_fn(|k| dot(&design[j], &design[k])));
		Ok(Self {
			counts,
			design,
			gram,
			center: centered(m.map(|x| x / n)),
		})
	}

	pub fn histogram(&self, alpha: f64) -> Logits {
		centered(self.counts.map(|n| (n as f64 + alpha).ln()))
	}

	pub fn propose(&self, alpha: f64, radius: f64) -> Result<(Array, f64)> {
		let target = self.histogram(alpha);
		let residual = std::array::from_fn(|k| target[k] - self.center[k]);
		let candidate = |rho: f64| -> Result<Array> {
			let dual = solve(&self.gram, residual, rho)?;
			Ok(std::array::from_fn(|j| {
				self.design.iter().zip(dual).map(|(m, v)| m[j] * v).sum()
			}))
		};
		let trace = (0..7).map(|k| self.gram[k][k]).sum::<f64>();
		let mut low = (trace * 1e-10).max(1e-12);
		let first = candidate(low)?;
		// Leave room for the conversion of the A factor back to F32.
		let budget = radius * 0.99999;
		if norm(&first) <= budget {
			return Ok((first, low));
		}
		let mut hi = low.max(1.);
		for _ in 0..64 {
			if norm(&candidate(hi)?) <= budget {
				break;
			}
			hi *= 2.;
		}
		for _ in 0..60 {
			let mid = (low + hi) / 2.;
			if norm(&candidate(mid)?) <= budget {
				hi = mid
			} else {
				low = mid
			}
		}
		let step = candidate(hi)?;
		ensure!(norm(&step) <= budget, "ridge budget");
		Ok((step, hi))
	}
}
