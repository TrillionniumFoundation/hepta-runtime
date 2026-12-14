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
	law::{probabilities, Partition, MARKERS},
	model::Logits,
	panel::Panel,
	pwl::{Compiled, G, K, T},
};
use anyhow::{ensure, Context, Result};
use serde::Serialize;
use serde_json::{json, Value};

pub enum Policy<'a> {
	Compiled(&'a Compiled, bool),
	V8(&'a [Logits]),
	Greedy(&'a Compiled),
	Fixed(i8),
}
#[derive(Clone, Default, Serialize)]
pub struct Day {
	pub day: usize,
	pub cash_observed: f64,
	pub utility_low: f64,
	pub utility_high: f64,
	pub calls: usize,
	pub puts: usize,
	pub gaps: usize,
	pub model_initial: f64,
	pub compiler_gap: f64,
	pub law_residual: f64,
	pub ledger_paths: usize,
	pub q32_checked_paths: usize,
	pub q32_max_error: f64,
}
pub fn q32_utility(instants: [f64; T]) -> Result<f64> {
	const SCALE: i128 = 1i128 << 32;
	let mut value = 0i128;
	for instant in instants.into_iter().rev() {
		ensure!(
			(-K..=K).contains(&instant),
			"Q32 instant outside native bounds"
		);
		let product = value * (15i128 << 28);
		let magnitude = product.abs();
		let mut rounded = magnitude / SCALE;
		let rest = magnitude % SCALE;
		if rest > SCALE / 2 || (rest == SCALE / 2 && rounded % 2 == 1) {
			rounded += 1
		}
		let discounted = if product < 0 { -rounded } else { rounded };
		value = ((instant * SCALE as f64).round_ties_even() as i128 + discounted)
			.clamp(-4 * SCALE, 4 * SCALE);
	}
	Ok(value as f64 / SCALE as f64)
}
#[derive(Clone, Serialize)]
pub struct Scenario {
	pub lag_ms: usize,
	pub fee: f64,
	pub days: Vec<Day>,
	pub action_sha256: String,
	pub settlement_sha256: String,
}
impl Scenario {
	pub fn gaps(&self) -> usize {
		self.days.iter().map(|d| d.gaps).sum()
	}
	pub fn worst(&self, utility: bool) -> f64 {
		let x = self
			.days
			.iter()
			.map(|d| {
				if utility {
					d.utility_low
				} else {
					d.cash_observed
				}
			})
			.collect::<Vec<_>>();
		let mut positives = x.iter().map(|v| v.max(0.)).collect::<Vec<_>>();
		positives.sort_by(|a, b| b.total_cmp(a));
		x.iter().sum::<f64>() - positives.iter().take(2).sum::<f64>()
	}
	pub fn summary(&self) -> Value {
		json!({"lag_ms":self.lag_ms,"fee":self.fee,"gaps":self.gaps(),"cash_observed":self.days.iter().map(|d|d.cash_observed).sum::<f64>(),"cash_known":self.gaps()==0,"utility_low":self.days.iter().map(|d|d.utility_low).sum::<f64>(),"utility_high":self.days.iter().map(|d|d.utility_high).sum::<f64>(),"delete_two_cash":if self.gaps()==0{Some(self.worst(false))}else{None},"delete_two_utility_low":self.worst(true),"calls":self.days.iter().map(|d|d.calls).sum::<usize>(),"puts":self.days.iter().map(|d|d.puts).sum::<usize>(),"actions_sha256":self.action_sha256,"settlements_sha256":self.settlement_sha256,"daily":self.days})
	}
}
pub struct Replay {
	pub scenarios: Vec<Scenario>,
	pub phase: String,
}
pub fn counterfactual(panel: &Panel, part: &Partition, m: &Compiled, phase: &str) -> Result<Value> {
	use std::collections::BTreeMap;
	let mut groups: BTreeMap<(usize, usize, usize, i8), [f64; 7]> = BTreeMap::new();
	for (h, hour) in panel.meta.hours.iter().enumerate() {
		if !panel.selected(h, phase) {
			continue;
		}
		for t in 0..T {
			let slot = 4 * h + t;
			let Some(record) = panel.record(slot) else {
				continue;
			};
			let c = part.cells[slot];
			for (action, index) in [(1i8, 1usize), (-1, 2)] {
				let root = G.powi(t as i32);
				let predicted = root * m.first[t][c][index];
				let known = matches!(record.pay[1], [Some(_), Some(_)]);
				let (lo, hi) = if let [Some(g), Some(cost)] = record.pay[1] {
					let instant = part.objective.instant(f64::from(action) * g - cost - 0.1)?;
					let value = if t + 1 == T {
						instant.clamp(-K, K)
					} else {
						let next = part.cells[slot + 1];
						let q = m.continuation[t][t + 1][next]
							.clone()
							.map(|p| p.eval(instant));
						if next == 4 {
							q[0]
						} else {
							q.into_iter().fold(f64::NEG_INFINITY, f64::max)
						}
					};
					(root * value, root * value)
				} else {
					(-root * K, root * K)
				};
				let row = groups.entry((hour.day, t, c, action)).or_default();
				row[0] += 1.;
				row[1] += f64::from(known);
				row[2] += predicted - hi;
				row[3] += predicted - lo;
				if known {
					row[4] += predicted - lo;
					row[5] += predicted;
					row[6] += lo;
				}
			}
		}
	}
	Ok(
		json!({"phase":phase,"scope":"retrospective first-action Q residual, nominal 250ms/0.1bp, passive-price/no-market-impact assumption; no policy selection from these residuals","unknown_outcome":"interval [-4,4] at first gap; never imputed cash","on_policy_zero_does_not_validate_other_actions":true,"daily_state_action":groups.into_iter().map(|((day,t,cell,action),v)|json!({"day":day,"t":t,"cell":cell,"action":action,"n":v[0]as usize,"known":v[1]as usize,"residual_low_sum":v[2],"residual_high_sum":v[3],"known_residual_sum":v[4],"known_predicted_sum":v[5],"known_observed_target_sum":v[6]})).collect::<Vec<_>>()}),
	)
}
impl Replay {
	pub fn summary(&self) -> Value {
		json!({"phase":self.phase,"all_quotes":self.scenarios.iter().all(|s|s.gaps()==0),"strict":self.strict(),"worst_cash":self.worst_cash(),"worst_utility":self.worst_utility(),"scenarios":self.scenarios.iter().map(Scenario::summary).collect::<Vec<_>>()})
	}
	pub fn worst_cash(&self) -> Option<f64> {
		if self.scenarios.iter().any(|s| s.gaps() > 0) {
			None
		} else {
			Some(
				self.scenarios
					.iter()
					.map(|s| s.worst(false))
					.fold(f64::INFINITY, f64::min),
			)
		}
	}
	pub fn worst_utility(&self) -> f64 {
		self.scenarios
			.iter()
			.map(|s| s.worst(true))
			.fold(f64::INFINITY, f64::min)
	}
	pub fn strict(&self) -> bool {
		self.worst_cash().is_some_and(|c| c > 1e-10) && self.worst_utility() > 1e-10
	}
}
fn argmax(q: [f64; 3]) -> usize {
	let mut j = 0;
	for k in 1..3 {
		if q[k] > q[j] {
			j = k
		}
	}
	j
}
fn legacy(z: Logits, spread: f64, t: usize, rights: usize) -> i8 {
	const B: [f64; 7] = [
		0.014353127778658879,
		0.15211857960919384,
		0.22548745152495278,
		0.25316896161095026,
		0.14768071338654457,
		0.1212334209066301,
		0.04620669842602081,
	];
	const ALPHA: f64 = 0.0397510467570488;
	const V: [[f64; 3]; 4] = [
		[0., 0.013350944279869194, 0.014747962023200866],
		[0., 0.00991943882109121, 0.010485844488565524],
		[0., 0.005577979462883188, 0.005577979462883188],
		[0., 0., 0.],
	];
	let p = probabilities(z);
	let mut q = [0.; 3];
	for (a, side) in [1., -1.].into_iter().enumerate() {
		for k in 0..7 {
			q[a + 1] += (B[k] + ALPHA * p[k])
				* ((side * MARKERS[k] - spread - 0.1 + G * V[t][rights - 1]).clamp(-K, K)
					- G * V[t][rights]);
		}
	}
	[0, 1, -1][argmax(q)]
}
fn q_at(m: &Compiled, t: usize, c: usize, first: Option<(usize, f64)>) -> [f64; 3] {
	if let Some((s, a)) = first {
		m.continuation[s][t][c].clone().map(|p| p.eval(a))
	} else {
		m.first[t][c]
	}
}
pub fn replay(panel: &Panel, part: &Partition, policy: Policy<'_>, phase: &str) -> Result<Replay> {
	let dates = panel.days(phase);
	ensure!(!dates.is_empty() && dates.len() <= 366, "replay day budget");
	let model = match policy {
		Policy::Compiled(m, _) | Policy::Greedy(m) => Some(m),
		_ => None,
	};
	let mut scenarios = Vec::new();
	for (lag, lag_ms) in [1, 250, 1000].into_iter().enumerate() {
		for fee in [0., 0.1, 0.25, 0.5] {
			let mut days = dates
				.iter()
				.map(|d| Day {
					day: *d,
					..Default::default()
				})
				.collect::<Vec<_>>();
			let mut action_bytes = Vec::new();
			let mut settlement_bytes = Vec::new();
			for (h, hour) in panel.meta.hours.iter().enumerate() {
				if !panel.selected(h, phase) {
					continue;
				}
				let day = &mut days[dates
					.binary_search(&hour.day)
					.map_err(|_| anyhow::anyhow!("replay date missing"))?];
				let mut first: Option<(usize, f64)> = None;
				let mut finished = false;
				let mut low = 0.;
				let mut high = 0.;
				let mut cash = 0.;
				let mut gap = false;
				let mut instants = [0.; T];
				let mut vs = Vec::new();
				let mut qs = Vec::new();
				for (t, instant_cell) in instants.iter_mut().enumerate() {
					let slot = 4 * h + t;
					let c = part.cells[slot];
					let rec = panel.record(slot);
					if finished {
						action_bytes.extend_from_slice(&(slot as u32).to_le_bytes());
						action_bytes.push(0);
						continue;
					}
					let q = model.map(|m| q_at(m, t, c, first));
					let root = G.powi(first.map_or(t, |a| a.0) as i32);
					if let Some(q) = q {
						vs.push(
							root * if c == 4 {
								q[0]
							} else {
								q.into_iter().fold(f64::NEG_INFINITY, f64::max)
							},
						)
					}
					let action = if c == 4 {
						0
					} else {
						match policy {
							Policy::Compiled(m, z) => m.action(t, c, first, z),
							Policy::V8(z) => legacy(
								z[panel.by_slot[slot].context("observed slot")?],
								panel.spread(panel.by_slot[slot].context("observed slot")?),
								t,
								if first.is_some() { 1 } else { 2 },
							),
							Policy::Greedy(m) => {
								let row = &m.laws[t][c];
								let mut q = [0.; 3];
								for z in row {
									for (j, side) in [1., -1.].into_iter().enumerate() {
										q[j + 1] += z.p
											* if z.gap {
												-K
											} else {
												(side * z.gross - z.cost - 0.1).clamp(-K, K)
											}
									}
								}
								[0, 1, -1][argmax(q)]
							}
							Policy::Fixed(a) => a,
						}
					};
					let index = if action == 0 {
						0
					} else if action == 1 {
						1
					} else {
						2
					};
					if let Some(q) = q {
						qs.push(root * q[index])
					}
					action_bytes.extend_from_slice(&(slot as u32).to_le_bytes());
					action_bytes.push(action as u8);
					if action == 0 {
						continue;
					}
					if action == 1 {
						day.calls += 1
					} else {
						day.puts += 1
					}
					let r = rec.context("action observation")?;
					if let Some((s, _)) = first {
						let previous = panel.record(4 * h + s).context("first observation")?;
						ensure!(
							r.anchor - previous.anchor >= 311_000,
							"unsettled first credit"
						);
					}
					settlement_bytes.extend_from_slice(&(slot as u32).to_le_bytes());
					settlement_bytes.push(action as u8);
					if let [Some(gross), Some(cost)] = r.pay[lag] {
						let b = f64::from(action) * gross - cost - fee;
						let instant = part.objective.instant(b)?;
						*instant_cell = instant;
						cash += b;
						settlement_bytes.extend_from_slice(&b.to_le_bytes());
						if let Some((s, a)) = first {
							let g = G.powi((t - s) as i32);
							low = G.powi(s as i32) * (a + g * b.clamp(-K, K)).clamp(-K, K);
							high = low;
							finished = true
						} else {
							first = Some((t, instant));
							low = G.powi(t as i32) * b.clamp(-K, K);
							high = low
						}
					} else {
						day.gaps += 1;
						gap = true;
						settlement_bytes.extend_from_slice(&[255; 8]);
						if let Some((s, a)) = first {
							let g = G.powi((t - s) as i32);
							low = G.powi(s as i32) * (a - g * K).clamp(-K, K);
							high = G.powi(s as i32) * (a + g * K).clamp(-K, K)
						} else {
							low = -G.powi(t as i32) * K;
							high = -low
						}
						finished = true;
					}
				}
				day.cash_observed += cash;
				day.utility_low += low;
				day.utility_high += high;
				if !gap && part.objective != crate::pwl::Objective::RawCashBeforeOuterClip {
					let error = (q32_utility(instants)? - low).abs();
					ensure!(
						error <= 2e-9,
						"Q32 settlement error exceeds four-slot bound"
					);
					day.q32_checked_paths += 1;
					day.q32_max_error = day.q32_max_error.max(error);
				}
				if !gap && model.is_some() {
					ensure!(
						vs.len() == qs.len() && !vs.is_empty(),
						"value ledger length"
					);
					let compiler = vs.iter().zip(&qs).map(|(v, q)| v - q).sum::<f64>();
					let mut residual = 0.;
					for j in 0..qs.len() {
						residual += qs[j] - if j + 1 < vs.len() { vs[j + 1] } else { low }
					}
					ensure!(
						(vs[0] - low - compiler - residual).abs() < 1e-9,
						"Bellman residual telescope"
					);
					ensure!(compiler >= -1e-8, "chosen Q exceeds finite optimum");
					day.model_initial += vs[0];
					day.compiler_gap += compiler;
					day.law_residual += residual;
					day.ledger_paths += 1;
				}
			}
			scenarios.push(Scenario {
				lag_ms,
				fee,
				days,
				action_sha256: crate::model::digest(&action_bytes),
				settlement_sha256: crate::model::digest(&settlement_bytes),
			});
		}
	}
	Ok(Replay {
		scenarios,
		phase: phase.into(),
	})
}

unsafe extern "C" {
	fn w17_ndu(data: *const u8, n: u64, out: *mut u8, m: u64) -> u64;
	fn w17_choose(scores: *const u8, n: u64) -> u32;
}
pub fn choose(values: &[f64]) -> Result<usize> {
	ensure!(
		!values.is_empty() && values.len() <= 64 && values.iter().all(|v| v.is_finite()),
		"choice values"
	);
	let maximum = values.iter().copied().fold(f64::NEG_INFINITY, f64::max);
	let ticks = values
		.iter()
		.map(|v| ((maximum - v) * 1e9).floor() as i64)
		.collect::<Vec<_>>();
	ensure!(
		ticks.iter().all(|v| (0..=(1 << 50)).contains(v)),
		"choice fixed point range"
	);
	let bytes = ticks
		.iter()
		.flat_map(|x| x.to_le_bytes())
		.collect::<Vec<_>>();
	// SAFETY: one immutable owned byte slice remains live through the call.
	let j = unsafe { w17_choose(bytes.as_ptr(), bytes.len() as u64) } as usize;
	let expected = ticks
		.iter()
		.enumerate()
		.min_by_key(|(_, v)| **v)
		.context("choice population")?
		.0;
	ensure!(
		j == expected,
		"HIA choice differs from stable integer oracle"
	);
	Ok(j)
}
pub fn screen(replays: &[&Replay]) -> Result<Value> {
	ensure!((1..=128).contains(&replays.len()), "HIA arm budget");
	let mut words = Vec::new();
	for r in replays {
		ensure!(
			r.scenarios.iter().all(|s| s.gaps() == 0),
			"HIA requires complete quotes"
		);
		for fee in [0., 0.5] {
			for utility in [false, true] {
				for lag in [1, 250, 1000] {
					let s = r
						.scenarios
						.iter()
						.find(|s| s.fee == fee && s.lag_ms == lag)
						.context("HIA fee/lag scenario")?;
					let active = s
						.days
						.iter()
						.filter(|d| {
							d.cash_observed != 0. || d.utility_low != 0. || d.utility_high != 0.
						})
						.collect::<Vec<_>>();
					ensure!(active.len() <= 16, "HIA nonzero day budget");
					for j in 0..16 {
						let v = if j < active.len() {
							let d = active[j];
							if utility {
								d.utility_low
							} else {
								d.cash_observed
							}
						} else {
							0.
						};
						let q = (v * 1e9).floor();
						ensure!(
							q.is_finite() && q.abs() < ((1u64 << 44) as f64),
							"daily tick range"
						);
						words.push(q as i64)
					}
				}
			}
		}
	}
	let bytes = words
		.iter()
		.flat_map(|x| x.to_le_bytes())
		.collect::<Vec<_>>();
	let mut out = vec![0u8; (51 * replays.len() + 3) * 8];
	// SAFETY: input and output are distinct owned allocations, with validated exact lengths.
	ensure!(
		unsafe {
			w17_ndu(
				bytes.as_ptr(),
				bytes.len() as u64,
				out.as_mut_ptr(),
				out.len() as u64,
			)
		} == 0,
		"HIA trajectory screen"
	);
	let actual = out
		.chunks_exact(8)
		.map(|x| i64::from_le_bytes([x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7]]))
		.collect::<Vec<_>>();
	let mut result = Vec::new();
	let mut winner = (-1, 0, 0);
	for (i, table) in words.chunks_exact(12 * 16).enumerate() {
		let mut worst = [i64::MAX; 2];
		for (j, row) in table.chunks_exact(16).enumerate() {
			let sum = row.iter().sum::<i64>();
			let mut low = sum;
			for (a, x) in row.iter().enumerate() {
				low = low.min(sum - x);
				for y in &row[..a] {
					low = low.min(sum - x - y)
				}
			}
			let z = &actual[51 * i + 4 * j..51 * i + 4 * j + 4];
			ensure!(z[..2] == [sum, low], "HIA deletion exact oracle");
			ensure!(
				(-1..16).contains(&z[2]) && (-1..16).contains(&z[3]) && (z[3] < 0 || z[2] != z[3]),
				"HIA deletion witness"
			);
			let v = |k: i64| if k < 0 { 0 } else { row[k as usize] };
			ensure!(sum - v(z[2]) - v(z[3]) == low, "HIA omission witness value");
			worst[(j / 3) % 2] = worst[(j / 3) % 2].min(low);
		}
		let ok = worst[0].min(worst[1]) > 0;
		ensure!(
			actual[51 * i + 48..51 * i + 51] == [worst[0], worst[1], i64::from(ok)],
			"HIA acceptance flag"
		);
		if ok && (worst[1], worst[0]) > (winner.1, winner.2) {
			winner = (i as i64, worst[1], worst[0])
		}
		result.push(
			json!({"cash_lower_ticks":worst[0],"ndu_lower_ticks":worst[1],"endpoint_accepted":ok}),
		);
	}
	ensure!(
		actual[51 * replays.len()..] == [winner.0, winner.1, winner.2],
		"HIA accepted arm ranking"
	);
	Ok(
		json!({"scale":1000000000,"rounding":"floor each daily aggregate","fee_endpoints":[0.,0.5],"lags_ms":[1,250,1000],"days_padded":16,"winner_complete_index":winner.0,"arms":result,"receipt_sha256":crate::model::digest(&out)}),
	)
}
