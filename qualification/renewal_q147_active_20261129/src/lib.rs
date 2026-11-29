// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Bounded numerical projection for frozen Renewal Q147 halfspaces.
//! A successful numerical result requires an independent serialized policy gate.

mod dependency;
mod solver;
#[cfg(test)]
#[path = "solver_tests.rs"]
mod solver_tests;

use serde_json::{Value, json};
use std::collections::BTreeMap;

pub use solver::{Solution, solve};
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
