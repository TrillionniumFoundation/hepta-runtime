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
//! Same-source fixed-B Q147 policy cells. No caller matrix, solver or edit authority.
use anyhow::{ensure, Context, Result};
use envelope::{complete_graph::CompleteGraph, exact_envelope::ExactEnvelope};
pub use hepta_renewal_exact_envelope_research as envelope;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

mod bounds;
mod source;
mod stored;
pub use source::derive;
pub use stored::{
	certify_initial_attainment, verify_stored, InitialAttainmentEvidence,
	InitialAttainmentIdentity, StoredFeasibleEvidence, StoredIdentity,
};
// The unchanged template binds this module's separate, bounded Work ledger.
#[path = "../../../src/mcp/weight_semantic/fixed_dyadic.rs"]
mod dyadic;
pub use dyadic::Dyadic;

pub const PROFILE: &str = "hepta.renewal.source-fixed-b-cell.v1";
pub const DENOMINATOR: u64 = (1_u64 << 53) - 98;
const MAX_BITS: u64 = 8192;

#[derive(Clone, Debug, Serialize)]
pub struct Caps {
	pub exact_operations: u64,
	pub rows: usize,
	pub retained_numerator_bytes: usize,
	pub canonical_stream_bytes: usize,
}
impl Default for Caps {
	fn default() -> Self {
		Self {
			exact_operations: 50_000_000,
			rows: 100_000,
			retained_numerator_bytes: 16 * 1024 * 1024,
			canonical_stream_bytes: 32 * 1024 * 1024,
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
	pub fn lower_caps(&mut self, caps: Caps) -> Result<()> {
		ensure!(
			caps.exact_operations <= self.caps.exact_operations
				&& caps.rows <= self.caps.rows
				&& caps.retained_numerator_bytes <= self.caps.retained_numerator_bytes
				&& caps.canonical_stream_bytes <= self.caps.canonical_stream_bytes,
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
			"shared policy-cell deadline"
		);
		Ok(())
	}
	fn add(&mut self, name: &'static str, amount: u64) -> Result<()> {
		let next = self
			.count(name)
			.checked_add(amount)
			.context("work overflow")?;
		self.counts.insert(name, next);
		let limit = match name {
			"exact_operations_attempted" => self.caps.exact_operations,
			"rows_attempted" => self.caps.rows as u64,
			"retained_numerator_bytes_upper" => self.caps.retained_numerator_bytes as u64,
			"canonical_stream_bytes_attempted" => self.caps.canonical_stream_bytes as u64,
			_ => u64::MAX,
		};
		ensure!(
			next <= limit,
			"policy-cell {name} cap; no infeasibility claim"
		);
		self.check()
	}
	fn operation(&mut self, kind: &'static str) -> Result<()> {
		*self.operations_by_kind.entry(kind).or_default() += 1;
		self.add("exact_operations_attempted", 1)
	}
}

fn hex(bytes: &[u8]) -> String {
	bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn sha(bytes: &[u8]) -> String {
	hex(&Sha256::digest(bytes))
}
fn method_sha() -> String {
	let mut digest = Sha256::new();
	for raw in [
		include_bytes!("lib.rs").as_slice(),
		include_bytes!("bounds.rs").as_slice(),
		include_bytes!("source.rs").as_slice(),
		include_bytes!("../../../src/mcp/weight_semantic/fixed_dyadic.rs").as_slice(),
	] {
		digest.update((raw.len() as u64).to_le_bytes());
		digest.update(raw);
	}
	hex(&digest.finalize())
}

/// This quotient is generally not dyadic: D contains the odd factor 4503599627370447.
#[derive(Clone, Debug, Serialize)]
pub struct RationalBound {
	numerator: Dyadic,
	denominator: u64,
}
impl RationalBound {
	pub fn numerator(&self) -> &Dyadic {
		&self.numerator
	}
	pub fn denominator(&self) -> u64 {
		self.denominator
	}
}

#[derive(Clone, Debug, Serialize)]
pub struct Row {
	world: usize,
	node: usize,
	winner: u8,
	rival: u8,
	strict_tie_margin_required: bool,
	inner: RationalBound,
	outer: RationalBound,
	inner_upper_f64_le_hex: String,
	outer_lower_f64_le_hex: String,
}
impl Row {
	pub fn location(&self) -> (usize, usize, u8, u8) {
		(self.world, self.node, self.winner, self.rival)
	}
	/// Read the already derived finite upper bound; no caller RHS is accepted.
	pub fn inner_upper_f64(&self) -> Result<f64> {
		ensure!(
			self.inner_upper_f64_le_hex.len() == 16,
			"fixed RHS word encoding"
		);
		let mut bytes = [0_u8; 8];
		for (index, byte) in bytes.iter_mut().enumerate() {
			*byte = u8::from_str_radix(&self.inner_upper_f64_le_hex[index * 2..index * 2 + 2], 16)?;
		}
		let value = f64::from_le_bytes(bytes);
		ensure!(value.is_finite(), "finite internally derived RHS");
		Ok(value)
	}
	pub fn inner(&self) -> &RationalBound {
		&self.inner
	}
	pub fn outer(&self) -> &RationalBound {
		&self.outer
	}
}

#[derive(Clone, Debug, Serialize)]
pub struct Identity {
	profile: &'static str,
	checkpoint_json_sha256: String,
	head196_f64_le_sha256: String,
	method_source_sha256: String,
	program_sha256: String,
	canonical_stream_bytes: usize,
	worlds: usize,
	rows: usize,
	conditional_rn_gradual_error_enclosures: bool,
	graph_and_envelope_bindings_verified: bool,
	caller_h_scores_policy_matrix_or_proof_accepted: bool,
	external_source_owner_authenticated: bool,
	original_numpy_parity_authenticated: bool,
	floating_environment_attested: bool,
	solver_executed: bool,
	final_stored_candidate_or_argmax_checked: bool,
	full_checkpoint_materialized: bool,
	global_q147_optimum_proved: bool,
	model_write_authority_granted: bool,
	production_adoption_eligible: bool,
}

impl Identity {
	pub fn program_sha256(&self) -> &str {
		&self.program_sha256
	}
	pub fn checkpoint_json_sha256(&self) -> &str {
		&self.checkpoint_json_sha256
	}
	pub fn head196_f64_le_sha256(&self) -> &str {
		&self.head196_f64_le_sha256
	}
}

struct World<'a> {
	graph: &'a CompleteGraph,
	envelope: &'a ExactEnvelope,
}

/// Only derive can construct a cell, from opaque source graph/envelope pairs.
pub struct FixedBCell<'a> {
	worlds: Vec<World<'a>>,
	rows: Vec<Row>,
	supports: Vec<Vec<usize>>,
	parent_head: Vec<f64>,
	radius_squared: Dyadic,
	radius_l1_upper: Dyadic,
	identity: Identity,
}
impl FixedBCell<'_> {
	pub fn identity(&self) -> &Identity {
		&self.identity
	}
	pub fn rows(&self) -> &[Row] {
		&self.rows
	}
	pub fn supports(&self) -> &[Vec<usize>] {
		&self.supports
	}
	pub fn radius_squared(&self) -> &Dyadic {
		&self.radius_squared
	}
	pub fn radius_l1_upper(&self) -> &Dyadic {
		&self.radius_l1_upper
	}
	pub fn parent_head_f64_le(&self) -> Vec<u8> {
		self.parent_head
			.iter()
			.flat_map(|x| x.to_le_bytes())
			.collect()
	}
	pub fn parent_head_words_le(&self) -> Vec<String> {
		self.parent_head
			.iter()
			.map(|x| hex(&x.to_le_bytes()))
			.collect()
	}
	pub fn dense_row(&self, index: usize) -> Result<[f64; 147]> {
		let row = self.rows.get(index).context("policy-cell row index")?;
		let node = &self.worlds[row.world].graph.nodes()[row.node];
		Ok(bounds::coefficients(&node.hidden, row.winner, row.rival))
	}
	pub fn unique_optimum_on_each_canonical_support(&self) -> Vec<bool> {
		self.worlds
			.iter()
			.map(|w| w.envelope.unique_optimum_on_canonical_support())
			.collect()
	}
}

#[cfg(test)]
#[path = "cell_tests.rs"]
mod cell_tests;
