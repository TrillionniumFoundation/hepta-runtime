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
//! One numerical Q147 proposal from an opaque same-source policy cell.
//! Approximate optimization never grants an exact certificate or write authority.
use anyhow::{Context, Result, ensure};
pub use hepta_renewal_fixed_b_cell_research as cell;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

#[path = "../../renewal_q147_active_20261129/src/dependency.rs"]
mod dependency;
mod engine_types;
#[path = "../../renewal_q147_active_20261129/src/solver.rs"]
mod solver;
pub(crate) use engine_types::{
	FEASIBILITY_TOL, GAP_TOL, Limits, MAX_DIMENSION, MAX_ROWS, RANK_RATIO, Work, dot, norm,
};
mod proposal;
pub use proposal::generate;

pub const PROFILE: &str = "hepta.renewal.opaque-fixed-b-q147-proposal.v1";
pub const MAX_PROPOSAL_ROWS: usize = 16_384;
pub const MAX_INPUT_BYTES: usize = 24 * 1024 * 1024;
const MAX_RECEIPT_BYTES: usize = 64 * 1024;

/// Lowerable limits. Matrix limits are checked before dense allocation.
#[derive(Clone, Debug, Serialize)]
pub struct Caps {
	pub rows: usize,
	pub dense_input_bytes: usize,
	pub receipt_bytes: usize,
}
impl Default for Caps {
	fn default() -> Self {
		Self {
			rows: MAX_PROPOSAL_ROWS,
			dense_input_bytes: MAX_INPUT_BYTES,
			receipt_bytes: MAX_RECEIPT_BYTES,
		}
	}
}

/// The caller retains this ledger on every error, including exact-gate failures.
pub struct ProposalWork {
	counts: BTreeMap<&'static str, u64>,
	caps: Caps,
	deadline: Instant,
	optimizer: Work,
	exact: cell::Work,
	candidate_prefix: Option<Vec<u8>>,
	refusal: Option<String>,
}
impl ProposalWork {
	pub fn new(deadline: Instant) -> Self {
		let deadline = deadline.min(Instant::now() + Duration::from_secs(60));
		Self {
			counts: BTreeMap::new(),
			caps: Caps::default(),
			deadline,
			optimizer: Work::default(),
			exact: cell::Work::new(deadline),
			candidate_prefix: None,
			refusal: None,
		}
	}
	pub fn lower_caps(&mut self, caps: Caps) -> Result<()> {
		ensure!(
			caps.rows <= self.caps.rows
				&& caps.dense_input_bytes <= self.caps.dense_input_bytes
				&& caps.receipt_bytes <= self.caps.receipt_bytes,
			"proposal caps may only decrease"
		);
		ensure!(
			self.counts.is_empty(),
			"lower caps before proposal admission"
		);
		self.caps = caps;
		Ok(())
	}
	pub fn count(&self, name: &str) -> u64 {
		self.counts.get(name).copied().unwrap_or(0)
	}
	pub fn as_json(&self) -> Value {
		json!({
			"counts":self.counts, "caps":self.caps, "optimizer":self.optimizer.as_json(),
			"exact_stored_gate":self.exact, "refusal":self.refusal,
			"candidate_prefix_sha256":self.candidate_prefix.as_ref().map(|raw| sha(raw)),
			"candidate_prefix_is_not_a_certificate":true
		})
	}
	/// Failed serialized candidates are evidence only; this is not an accepted plan.
	pub fn candidate_prefix(&self) -> Option<&[u8]> {
		self.candidate_prefix.as_deref()
	}
	fn charge(&mut self, name: &'static str, amount: u64) -> Result<()> {
		let next = self
			.count(name)
			.checked_add(amount)
			.context("work overflow")?;
		self.counts.insert(name, next);
		ensure!(Instant::now() < self.deadline, "shared proposal deadline");
		Ok(())
	}
}

#[derive(Debug, Serialize)]
pub struct Identity {
	profile: &'static str,
	cell_program_sha256: String,
	checkpoint_json_sha256: String,
	parent_head196_f64_le_sha256: String,
	candidate_head196_f64_le_sha256: String,
	proposal_algorithm_source_sha256: String,
	numerical_matrix_sha256: String,
	original_directed_inner_rhs_sha256: String,
	guarded_numerical_rhs_sha256: String,
	stored_feasible_evidence_sha256: String,
	rows: usize,
	solver_calls: u64,
	changed_q147_words: usize,
	numerical_solver_reported_success: bool,
	empty_system_keep_without_solver: bool,
	final_exact_and_observed_stored_gates_passed: bool,
	numerical_kkt_is_not_an_exact_certificate: bool,
	rhs_guard_is_only_a_numerical_proposal_heuristic: bool,
	floating_environment_attested: bool,
	original_numpy_parity_authenticated: bool,
	external_source_owner_authenticated: bool,
	complete_executable_closure_authenticated: bool,
	full_checkpoint_materialized: bool,
	global_q147_minimum_edit_proved: bool,
	global_ndu_optimum_proved: bool,
	model_write_authority_granted: bool,
	production_adoption_eligible: bool,
}

/// Only generate can construct this. It cannot be deserialized or used as a Plan.
pub struct GeneratedCandidate {
	head196_f64_le: Vec<u8>,
	stored: cell::StoredFeasibleEvidence,
	identity: Identity,
	evidence_sha256: String,
}
impl GeneratedCandidate {
	pub fn head196_f64_le(&self) -> &[u8] {
		&self.head196_f64_le
	}
	pub fn stored_evidence(&self) -> &cell::StoredFeasibleEvidence {
		&self.stored
	}
	pub fn identity(&self) -> &Identity {
		&self.identity
	}
	pub fn evidence_sha256(&self) -> &str {
		&self.evidence_sha256
	}
}

fn hex(raw: &[u8]) -> String {
	raw.iter().map(|x| format!("{x:02x}")).collect()
}
fn sha(raw: &[u8]) -> String {
	hex(&Sha256::digest(raw))
}
fn word_sha(words: &[f64]) -> String {
	let mut digest = Sha256::new();
	for value in words {
		digest.update(value.to_le_bytes());
	}
	hex(&digest.finalize())
}
fn source_sha() -> String {
	let mut digest = Sha256::new();
	digest.update(b"hepta.fixed-b-proposal.algorithm-not-executable.v1\0");
	for raw in [
		include_bytes!("lib.rs").as_slice(),
		include_bytes!("proposal.rs").as_slice(),
		include_bytes!("engine_types.rs").as_slice(),
		include_bytes!("../../renewal_q147_active_20261129/src/solver.rs").as_slice(),
		include_bytes!("../../renewal_q147_active_20261129/src/dependency.rs").as_slice(),
		include_bytes!("../Cargo.toml").as_slice(),
	] {
		digest.update((raw.len() as u64).to_le_bytes());
		digest.update(raw);
	}
	hex(&digest.finalize())
}

#[cfg(test)]
#[path = "proposal_tests.rs"]
mod tests;
