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
//! Source-derived exact optimization of one original Q147 bias; research only.
use super::envelope::{complete_graph::CompleteGraph, exact_envelope::ExactEnvelope};
use anyhow::{ensure, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

#[path = "arithmetic.rs"]
mod arithmetic;
// This exact source binds its parent's concrete Work ledger. The bias and
// envelope ledgers have different caps and cannot share a Dyadic Rust type.
// Only this deliberate template instantiation is permitted; arithmetic is unchanged.
#[allow(clippy::duplicate_mod)]
#[path = "../../../src/mcp/weight_semantic/fixed_dyadic.rs"]
mod dyadic;
#[path = "source.rs"]
mod source;
#[path = "sweep.rs"]
mod sweep;
pub use dyadic::Dyadic;
pub use source::derive;
pub use sweep::{sweep, verify};

const MAX_BITS: u64 = 8192;
pub const PROFILE: &str = "hepta.renewal.original-single-bias.v1";

#[derive(Clone, Copy, Debug)]
#[repr(u8)]
pub enum Action {
	Wait = 1,
	Read = 2,
	Repair = 3,
}

#[derive(Clone, Debug, Serialize)]
pub struct Caps {
	pub exact_operations: u64,
	pub dp_nodes: u64,
	pub scalar_scores: u64,
	pub certificate_bytes: usize,
}

impl Default for Caps {
	fn default() -> Self {
		Self {
			exact_operations: 10_000_000,
			dp_nodes: 2_000_000,
			scalar_scores: 1_000_000,
			certificate_bytes: 65_536,
		}
	}
}

#[derive(Clone, Debug, Serialize)]
pub struct Work {
	counts: BTreeMap<&'static str, u64>,
	operations_by_kind: BTreeMap<&'static str, u64>,
	maximum_integer_bits: u64,
	caps: Caps,
	#[serde(skip)]
	deadline: Instant,
}

impl Work {
	pub fn new(deadline: Instant) -> Self {
		Self {
			counts: BTreeMap::new(),
			operations_by_kind: BTreeMap::new(),
			maximum_integer_bits: 0,
			caps: Caps::default(),
			deadline: deadline.min(Instant::now() + Duration::from_secs(60)),
		}
	}
	/// Limits may only shrink; no deadline or already spent work is reset.
	pub fn lower_caps(&mut self, caps: Caps) -> Result<()> {
		ensure!(
			caps.exact_operations <= self.caps.exact_operations
				&& caps.dp_nodes <= self.caps.dp_nodes
				&& caps.scalar_scores <= self.caps.scalar_scores
				&& caps.certificate_bytes <= self.caps.certificate_bytes,
			"caps may only decrease"
		);
		self.caps = caps;
		Ok(())
	}
	pub fn count(&self, name: &str) -> u64 {
		self.counts.get(name).copied().unwrap_or(0)
	}
	fn check(&self) -> Result<()> {
		ensure!(
			Instant::now() < self.deadline,
			"single-bias shared deadline"
		);
		Ok(())
	}
	fn add(&mut self, name: &'static str, n: u64) -> Result<()> {
		self.check()?;
		let next = self
			.count(name)
			.checked_add(n)
			.ok_or_else(|| anyhow::anyhow!("work counter overflow"))?;
		let cap = match name {
			"exact_operations" => self.caps.exact_operations,
			"dp_nodes" => self.caps.dp_nodes,
			"scalar_scores" => self.caps.scalar_scores,
			_ => u64::MAX,
		};
		ensure!(
			next <= cap,
			"single-bias {name} cap; no optimum certificate"
		);
		self.counts.insert(name, next);
		Ok(())
	}
	fn operation(&mut self, kind: &'static str) -> Result<()> {
		self.add("exact_operations", 1)?;
		*self.operations_by_kind.entry(kind).or_default() += 1;
		Ok(())
	}
}

fn sha(bytes: &[u8]) -> String {
	Sha256::digest(bytes)
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect()
}

fn method_sha() -> String {
	let mut hasher = Sha256::new();
	for bytes in [
		include_bytes!("kernel.rs").as_slice(),
		include_bytes!("arithmetic.rs").as_slice(),
		include_bytes!("source.rs").as_slice(),
		include_bytes!("sweep.rs").as_slice(),
		include_bytes!("../../../src/mcp/weight_semantic/fixed_dyadic.rs").as_slice(),
	] {
		hasher.update((bytes.len() as u64).to_le_bytes());
		hasher.update(bytes);
	}
	hasher
		.finalize()
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect()
}

struct World<'a> {
	graph: &'a CompleteGraph,
	envelope: &'a ExactEnvelope,
	carries: Vec<f64>,
	rivals: Vec<u8>,
	weight: Dyadic,
}

#[derive(Debug, Clone, Serialize)]
struct Span {
	low: u64,
	high: u64,
	center: u64,
	norm2: Dyadic,
}

/// Constructible only by deriving the head/circuit from the opaque source graphs.
pub struct Program<'a> {
	worlds: Vec<World<'a>>,
	action: u8,
	span: Span,
	checkpoint_sha256: String,
	head_sha256: String,
	program_sha256: String,
	original_head_words: Vec<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Plan {
	profile: &'static str,
	status: &'static str,
	program_sha256: String,
	method_sha256: String,
	source_hash_scope: [&'static str; 5],
	checkpoint_sha256: String,
	original_head_sha256: String,
	candidate_head_sha256: String,
	coordinate: String,
	selected_bias_word: u64,
	original_bias_word: u64,
	low_bias_word: u64,
	high_bias_word: u64,
	selected_cell_words: [u64; 2],
	event_schedule_sha256: String,
	event_groups: usize,
	state_events: usize,
	policy_cells: usize,
	original_values: Vec<Dyadic>,
	selected_values: Vec<Dyadic>,
	original_objective: Dyadic,
	optimal_objective: Dyadic,
	original_q_norm2: Dyadic,
	four_displacement2: Dyadic,
	protected_head_words_identical: bool,
	candidate_head_words_changed: usize,
	external_parameter_writes: usize,
	all_world_non_degradation: bool,
	complete_coordinate_domain_covered: bool,
	external_source_authenticated: bool,
	original_numpy_parity_authenticated: bool,
	floating_environment_authenticated: bool,
	stored_full_checkpoint_verified: bool,
	global_q147_optimum_claimed: bool,
	model_write_authority_granted: bool,
	production_adoption_eligible: bool,
	work: Work,
}

impl Plan {
	pub fn selected_bias(&self) -> f64 {
		f64::from_bits(self.selected_bias_word)
	}
	pub fn work(&self) -> &Work {
		&self.work
	}
}

/// A replay result is still research evidence, never an edit/adoption grant.
pub struct VerifiedPlan(Plan);
impl VerifiedPlan {
	pub fn plan(&self) -> &Plan {
		&self.0
	}
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
