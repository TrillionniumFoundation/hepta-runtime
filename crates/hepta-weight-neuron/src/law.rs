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
use crate::{
	model::Logits,
	panel::Panel,
	pwl::{Atom, Law, CELLS, T},
};
use anyhow::{ensure, Result};
use serde_json::json;
pub const MARKERS: [f64; 7] = [-13., -6., -2., 0., 2., 6., 13.];
pub fn probabilities(z: Logits) -> Logits {
	let m = z.into_iter().fold(f64::NEG_INFINITY, f64::max);
	let w = z.map(|x| (x - m).exp());
	let s = w.iter().sum::<f64>();
	w.map(|x| x / s)
}
fn median(mut x: Vec<f64>) -> f64 {
	x.sort_by(f64::total_cmp);
	let n = x.len();
	if n.is_multiple_of(2) {
		0.5 * (x[n / 2 - 1] + x[n / 2])
	} else {
		x[n / 2]
	}
}
pub struct Partition {
	pub cells: Vec<usize>,
	pub threshold: f64,
	pub spread: f64,
	pub kind: String,
	pub objective: crate::pwl::Objective,
}
impl Partition {
	pub fn from_scores(panel: &Panel, z: &[Logits], kind: &str) -> Result<Self> {
		ensure!(z.len() == panel.meta.records.len(), "partition rows");
		let b = panel
			.meta
			.records
			.iter()
			.enumerate()
			.filter(|(_, r)| panel.meta.hours[r.slot / 4].phase == "B")
			.map(|(i, _)| i)
			.collect::<Vec<_>>();
		ensure!(!b.is_empty(), "partition B population");
		let s = median(b.iter().map(|j| panel.spread(*j)).collect());
		let direction = z
			.iter()
			.enumerate()
			.map(|(i, z)| {
				if kind == "drift" {
					panel.drift(i)
				} else {
					probabilities(*z)
						.iter()
						.zip(MARKERS)
						.map(|(p, m)| p * m)
						.sum()
				}
			})
			.collect::<Vec<f64>>();
		let threshold = if kind == "drift" {
			0.
		} else {
			median(b.iter().map(|j| direction[*j]).collect())
		};
		let mut cells = vec![4; panel.by_slot.len()];
		for (j, r) in panel.meta.records.iter().enumerate() {
			cells[r.slot] = if kind == "unconditional" {
				0
			} else {
				2 * usize::from(direction[j] > threshold) + usize::from(panel.spread(j) > s)
			}
		}
		Ok(Self {
			cells,
			threshold,
			spread: s,
			kind: kind.into(),
			objective: crate::pwl::Objective::default(),
		})
	}
	pub fn summary(&self) -> serde_json::Value {
		json!({"kind":self.kind,"objective":self.objective,"direction_threshold_B":self.threshold,"spread_threshold_B":self.spread,"missing_cell":4,"fit_split":"B"})
	}
	pub fn initial_counts(&self, panel: &Panel) -> [u64; CELLS] {
		let mut counts = [0; CELLS];
		for (h, hour) in panel.meta.hours.iter().enumerate() {
			if hour.phase == "B" {
				counts[self.cells[4 * h]] += 1
			}
		}
		counts
	}
	pub fn law(&self, panel: &Panel) -> Result<Law> {
		let mut out = vec![vec![Vec::new(); CELLS]; T];
		let hours = panel
			.meta
			.hours
			.iter()
			.enumerate()
			.filter(|(_, h)| h.phase == "B")
			.map(|(i, _)| i)
			.collect::<Vec<_>>();
		ensure!((1..=128).contains(&hours.len()), "B finite-law hour budget");
		for (t, level) in out.iter_mut().enumerate() {
			for (c, row) in level.iter_mut().enumerate() {
				// Input absence prohibits a decision. It is a different conditioning event
				// from a missing settlement after a valid decision and cannot be pooled into
				// the actionable-cell payoff prior. Observed quote gaps remain in the pool.
				let mut pool = hours
					.iter()
					.copied()
					.filter(|h| (self.cells[4 * *h + t] < 4) == (c < 4))
					.collect::<Vec<_>>();
				// An unseen missing-input cell is forced to wait. Its explicit fallback
				// borrows only the slot transition law; its payoff fields are never acted on.
				if c == 4 && pool.is_empty() {
					pool = hours.clone();
				}
				ensure!(!pool.is_empty(), "no available B origin at this slot");
				let n = pool.len() as u64;
				let local = pool.iter().filter(|h| self.cells[4 * *h + t] == c).count() as u64;
				let denominator = (local + 8) * n;
				for &h in &pool {
					let slot = 4 * h + t;
					let p = panel.record(slot).map(|r| r.pay[1]);
					let valid = p.is_some_and(|p| p[0].is_some());
					let (gross, cost) = if let Some([Some(g), Some(c)]) = p {
						(g, c)
					} else {
						(0., 0.)
					};
					let numerator = 8 + if self.cells[slot] == c { n } else { 0 };
					row.push(Atom {
						p: numerator as f64 / denominator as f64,
						numerator,
						denominator,
						gross,
						cost,
						gap: !valid,
						next: if t + 1 < T { self.cells[slot + 1] } else { 0 },
					});
				}
			}
		}
		Ok(out)
	}
}
