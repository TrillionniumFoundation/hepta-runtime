// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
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

//! Test the frozen Runtime screen with measured aggregates and synthetic counterexamples.
//! The mock Backend maps a one-word marker to cached panels. It is not a model editor.
use anyhow::{Result, ensure};
use hepta_runtime::wp::{self, LIMIT, Panel, Scenario};
use std::cell::Cell;

type Pair = [Panel; 2];
const SOURCE: [u8; 4] = 0.0f32.to_le_bytes();
const TRIAL: [u8; 4] = 0.5f32.to_le_bytes();
const DEV: [u8; 32] = [1; 32];
const HOLD: [u8; 32] = [2; 32];
const KEYS: [&str; 10] = ["T", "N", "D", "Y", "W", "X", "Z", "B", "C", "F"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
	RejectedDevelopment,
	RejectedHoldout,
	Pass,
}

struct Fixture<'a> {
	dev: &'a Pair,
	held: &'a Pair,
	measures: Cell<usize>,
	writes: Cell<usize>,
	reversals: Cell<usize>,
}
impl wp::Backend for Fixture<'_> {
	fn replace(&self, old: &[u8], new: &[u8], shadow: &mut [u8], budget: usize) -> Result<()> {
		ensure!(shadow == old && budget == 1, "marker");
		let ctr = if old == SOURCE && new == TRIAL {
			&self.writes
		} else if old == TRIAL && new == SOURCE {
			&self.reversals
		} else {
			anyhow::bail!("transition")
		};
		ctr.set(ctr.get() + 1);
		shadow.copy_from_slice(new);
		Ok(())
	}
	fn measure(&self, bytes: &[u8], data: wp::Id) -> Result<Panel> {
		let pair = if data == DEV {
			self.dev
		} else if data == HOLD {
			self.held
		} else {
			anyhow::bail!("unknown panel")
		};
		let index = if bytes == SOURCE {
			0
		} else if bytes == TRIAL {
			1
		} else {
			anyhow::bail!("unknown payload")
		};
		self.measures.set(self.measures.get() + 1);
		Ok(pair[index].clone())
	}
}

fn run(dev: &Pair, held: &Pair) -> Verdict {
	let backend = Fixture {
		dev,
		held,
		measures: Cell::new(0),
		writes: Cell::new(0),
		reversals: Cell::new(0),
	};
	let p = wp::Policy {
		source: wp::digest(&SOURCE),
		development: DEV,
		holdout: HOLD,
		development_end_ms: 0,
		holdout_start_ms: 1,
		max_writes: 1,
		max_l2: 0.5,
		protected: Vec::new(),
	};
	let answer = wp::preview(&backend, &p, &SOURCE, &[&TRIAL]).unwrap();
	let count = if answer.is_some() { 2 } else { 1 };
	assert_eq!(backend.writes.get(), count);
	assert_eq!(backend.reversals.get(), count);
	assert_eq!(backend.measures.get(), 2 * count);
	match answer {
		None => Verdict::RejectedDevelopment,
		Some(result) => {
			assert_eq!(result.restored, p.source);
			assert_eq!(result.writes, 1);
			assert!(result.development_gain > 0);
			if result.passes_offline {
				Verdict::Pass
			} else {
				Verdict::RejectedHoldout
			}
		}
	}
}
fn panel(lower: i64) -> Panel {
	std::array::from_fn(|_| Scenario {
		lower,
		unknown: 0,
		retention_ok: true,
	})
}
fn positive() -> Pair {
	[panel(1), panel(2)]
}

fn both_stages(pair: &Pair, pass: bool) {
	let expected = if pass {
		Verdict::Pass
	} else {
		Verdict::RejectedDevelopment
	};
	assert_eq!(run(pair, &positive()), expected);
	let expected = if pass {
		Verdict::Pass
	} else {
		Verdict::RejectedHoldout
	};
	assert_eq!(run(&positive(), pair), expected);
}

#[test]
fn one_row_at_a_time() {
	let mut trials = 0;
	for index in 0..24 {
		for variant in 0..8 {
			let mut pair = positive();
			let mut should_pass = false;
			match variant {
				0 => pair[0][index].unknown = 1,
				1 => pair[1][index].unknown = 1,
				2 => pair[1][index].retention_ok = false,
				3 => {
					pair[0][index].lower = -1;
					pair[1][index].lower = 0;
				}
				4 => pair[1][index].lower = 1,
				5 => {
					pair[0][index].lower = LIMIT;
					pair[1][index].lower = LIMIT;
				}
				6 => {
					pair[0][index].retention_ok = false;
					should_pass = true;
				}
				7 => {
					pair[0][index].lower = 0;
					pair[1][index].lower = 1;
					should_pass = true;
				}
				_ => unreachable!(),
			}
			both_stages(&pair, should_pass);
			trials += 2;
		}
	}
	assert_eq!(trials, 384);
	println!("ROW_TESTS {trials}");
}

struct Case {
	key: &'static str,
	lower: [i64; 24],
	unknown: [u32; 24],
	trial: [i64; 12],
	ceiling: [i64; 12],
}

#[test]
fn historical_panels() {
	let cases: [Case; 10] = include!("cases.inc");
	for (test, key) in cases.into_iter().zip(KEYS) {
		assert_eq!(key, test.key);
		let source: Panel = std::array::from_fn(|i| Scenario {
			lower: test.lower[i],
			unknown: test.unknown[i],
			retention_ok: true,
		});
		let masked = source.iter().any(|s| s.unknown != 0);
		assert_eq!(masked, key != "X");
		// A genuinely shared hindsight action tape makes both readouts agree.
		// The ceiling and LIMIT alternatives are deliberately optimistic bounds.
		for values in [test.trial, test.ceiling, [LIMIT; 12]] {
			let trial: Panel = std::array::from_fn(|i| Scenario {
				lower: values[i % 12],
				unknown: 0,
				retention_ok: true,
			});
			assert!(
				trial
					.iter()
					.zip(&source)
					.all(|(t, s)| t.lower > 0 && t.lower > s.lower)
			);
			both_stages(&[source.clone(), trial], !masked);
		}
		println!(
			"HISTORICAL {key} {}",
			if masked { "blocked" } else { "passed" }
		);
	}
}
