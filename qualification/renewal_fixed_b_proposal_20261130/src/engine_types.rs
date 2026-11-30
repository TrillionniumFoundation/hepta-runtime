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
//! Unchanged active-solver constants, ledger and finite arithmetic from PR201.
//! Only its private module wiring is supplied by this adapter crate.
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub const MAX_ROWS: usize = 200_000;
pub const MAX_DIMENSION: usize = 147;
pub const FEASIBILITY_TOL: f64 = 1e-10;
pub const GAP_TOL: f64 = 1e-9;
pub const RANK_RATIO: f64 = 1e-10;

/// Counters and finite-only traces survive every explicit solver refusal.
#[derive(Debug, Default)]
pub struct Work {
	pub counts: BTreeMap<&'static str, u64>,
	pub trace: Vec<Value>,
	pub last_event: Option<Value>,
	pub refusal: Option<String>,
}
impl Work {
	pub(crate) fn charge(&mut self, key: &'static str, amount: usize) {
		*self.counts.entry(key).or_default() += amount as u64;
	}
	pub(crate) fn count(&self, key: &str) -> u64 {
		self.counts.get(key).copied().unwrap_or_default()
	}
	pub fn as_json(&self) -> Value {
		json!({"counts": self.counts, "trace": self.trace,
			"last_event": self.last_event, "refusal": self.refusal})
	}
}

#[derive(Clone, Copy)]
pub(crate) struct Limits {
	pub scans: usize,
	pub pivots: usize,
	pub svds: usize,
	pub active: usize,
	pub exact_support: usize,
	pub rational_bits: u64,
	pub svd_iterations: usize,
}
impl Default for Limits {
	fn default() -> Self {
		Self {
			scans: 512,
			pivots: 2048,
			svds: 2048,
			active: 147,
			exact_support: 16,
			rational_bits: 4096,
			svd_iterations: 4096,
		}
	}
}

pub(crate) fn dot(left: &[f64], right: &[f64]) -> f64 {
	left.iter().zip(right).map(|(a, b)| a * b).sum()
}
pub(crate) fn norm(values: &[f64]) -> f64 {
	dot(values, values).sqrt()
}
