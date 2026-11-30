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
//! An isolated typed bridge; the existing Runtime accepts neither this type nor its receipt.
use anyhow::{ensure, Result};
use hepta_renewal_single_bias_research::VerifiedPlan;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

#[path = "../../../../src/mcp/weight_renewal_q147.rs"]
mod byte_core;
mod words;

fn digest(raw: &[u8]) -> String {
	Sha256::digest(raw)
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect()
}

/// Observations survive a failed call. Limits are cooperative and never a cleanup guarantee.
#[derive(Serialize)]
pub struct Work {
	attempted_phases: BTreeMap<&'static str, u64>,
	#[serde(skip)]
	started: Instant,
	#[serde(skip)]
	deadline: Instant,
}

impl Work {
	pub fn new(deadline: Instant) -> Self {
		let started = Instant::now();
		Self {
			attempted_phases: BTreeMap::new(),
			started,
			deadline: deadline.min(started + Duration::from_secs(10)),
		}
	}
	pub fn elapsed_seconds(&self) -> f64 {
		self.started.elapsed().as_secs_f64()
	}
	pub fn attempted(&self, phase: &str) -> u64 {
		self.attempted_phases.get(phase).copied().unwrap_or(0)
	}
	fn phase(&mut self, name: &'static str) -> Result<()> {
		ensure!(Instant::now() < self.deadline, "plan-byte handoff deadline");
		let sum: u64 = self.attempted_phases.values().sum();
		ensure!(
			sum < 32,
			"plan-byte handoff phase cap; no partial candidate"
		);
		*self.attempted_phases.entry(name).or_default() += 1;
		Ok(())
	}
}

/// Opaque bytes prove a limited relation, not original-session ownership, quality or adoption.
pub struct UnownedVerifiedCandidate {
	bytes: byte_core::ResearchProposal,
	q147: Vec<u8>,
	receipt: Value,
}

impl UnownedVerifiedCandidate {
	pub fn original_gzip(&self) -> &[u8] {
		self.bytes.parent()
	}
	pub fn candidate_gzip(&self) -> &[u8] {
		self.bytes.candidate()
	}
	pub fn candidate_q147_f64_le(&self) -> &[u8] {
		&self.q147
	}
	pub fn receipt(&self) -> &Value {
		&self.receipt
	}
	/// The same byte core independently checks actual supplied candidate bytes.
	pub fn verify_candidate(&self, actual: &[u8], work: &mut Work) -> Result<Vec<u8>> {
		work.phase("candidate_and_original_relation_verification")?;
		byte_core::verify_inverse(self.bytes.parent(), actual, self.bytes.binding())
	}
	/// Original-byte verification remains distinct from candidate verification.
	pub fn verify_reserved_original(&self, actual: &[u8], work: &mut Work) -> Result<Vec<u8>> {
		work.phase("reserved_original_verification")?;
		byte_core::verify_reserved_original(actual, self.bytes.binding())
	}
}

/// This is the sole public constructor. No caller JSON, H, score, carry, owner or grant is accepted.
/// VerifiedPlan is the upstream opaque successful replay result, not a serializable authority token.
pub fn prepare_verified(
	original_gzip: &[u8],
	verified: &VerifiedPlan,
	work: &mut Work,
) -> Result<UnownedVerifiedCandidate> {
	work.phase("complete_original_authentication")?;
	ensure!(
		!original_gzip.is_empty() && original_gzip.len() <= byte_core::MAX_COMPRESSED,
		"fixed complete compressed original cap"
	);
	let original = byte_core::authenticate_original(original_gzip)?;
	work.phase("bounded_original_json_decode")?;
	let decoded = words::decode(original_gzip)?;
	let words = words::materialize(&decoded, verified, work)?;
	work.phase("represented_candidate_transform_and_readback")?;
	let bytes = byte_core::prepare_research(original, &words.q147)?;
	ensure!(
		bytes.binding()["parent_head196_f64_le_sha256"] == words.original_head_sha256
			&& bytes.binding()["candidate_head196_f64_le_sha256"] == words.candidate_head_sha256
			&& bytes.binding()["candidate_q147_f64_le_sha256"] == digest(&words.q147),
		"typed replay and actual serialized candidate differ"
	);
	work.phase("bounded_candidate_json_decode")?;
	let candidate_json = words::decode(bytes.candidate())?;
	work.phase("final_receipt_binding")?;
	let receipt = json!({
		"schema":"hepta.renewal.verified-plan-byte-relation.v1",
		"original_gzip_sha256":digest(original_gzip),
		"original_checkpoint_json_sha256":digest(&decoded),
		"candidate_gzip_sha256":digest(bytes.candidate()),
		"candidate_checkpoint_json_sha256":digest(&candidate_json),
		"original_head196_f64_le_sha256":words.original_head_sha256,
		"candidate_head196_f64_le_sha256":words.candidate_head_sha256,
		"candidate_q147_f64_le_sha256":digest(&words.q147),
		"coordinate":words.certificate["coordinate"],
		"original_bias_f64_le_hex":words.certificate["original_bias_f64_le_hex"],
		"selected_bias_f64_le_hex":words.certificate["selected_bias_f64_le_hex"],
		"program_sha256":words.certificate["program_sha256"],
		"method_sha256":words.certificate["method_sha256"],
		"portable_plan_sha256":words.portable_sha256,
		"internal_plan_sha256":words.internal_sha256,
		"original_source_authenticated":bytes.binding()["fixed_original_checkpoint_authenticated"],
		"opaque_mathematical_replay_consumed":true,
		"caller_json_proof_accepted":false,
		"candidate_bytes_reread":true,
		"byte_transform":bytes.binding(),
		"program_digest_scope":"upstream source-derived graph/envelope/cohort/objective commitment; no independently authenticated external law/cohort descriptor",
		"numerical_profile":"upstream original conditional single-bias profile; no FMA-graph or cross-host qualification is inferred",
		"runtime_owned_source_to_plan_executed":false,
		"runtime_owner_authority_authenticated":false,
		"compiler_execution_authenticated":false,
		"numeric_parity_verified":false,
		"quality_verified":false,
		"weight_write_authority":false,
		"production_adoption_eligible":false,
		"new_graph_enumerations":0,"new_model_forwards":0,"new_plan_sweeps":0,
		"current_handoff_work":work,
		"adapter_source_sha256":digest(include_bytes!("mod.rs")),
		"materializer_source_sha256":digest(include_bytes!("words.rs")),
		"source_hash_scope":"adapter and materializer; byte-core and upstream plan identities separate; not full compiler or ELF closure"
	});
	ensure!(
		serde_json::to_vec(&receipt)?.len() <= 65_536,
		"final handoff receipt cap"
	);
	Ok(UnownedVerifiedCandidate {
		bytes,
		q147: words.q147,
		receipt,
	})
}

#[cfg(test)]
#[path = "handoff_tests.rs"]
mod handoff_tests;
