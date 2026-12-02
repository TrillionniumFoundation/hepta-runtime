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
//! Conditional exact numerical evidence for a shared-alpha 49-product score.
use anyhow::{ensure, Context, Result};
use num_bigint::BigInt;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

#[path = "../../../src/mcp/weight_semantic/fixed_dyadic.rs"]
mod dyadic;
pub use dyadic::Dyadic;
mod enclosure;
pub use enclosure::{ConditionalIntersection, IntervalEvidence};
mod incremental;
mod joint;
pub use incremental::{
	IncrementalAttempt, IncrementalEngine, OrderedEdge, OrderedGraph, INCREMENTAL_PROFILE,
};
pub use joint::{build_event_plan, EventCell, EventChange, EventLimits, EventPlan, EVENT_PROFILE};
pub use joint::{AlphaDomain, CandidateWindow, StateEnvelopes, COMMON_ALPHA_PROFILE};

pub const PROFILE: &str = "hepta.renewal.affine-ray49-rn-gradual.v1";
const MAX_BITS: u64 = 8192;
const MAX_OPERATIONS: u64 = 1_000_000;
const MAX_EVIDENCE_BYTES: usize = 16 * 1024;

/// Caller retains this ledger even when a numerical operation returns Err.
#[derive(Debug, Serialize)]
pub struct Work {
	counts: BTreeMap<&'static str, u64>,
	operations_by_kind: BTreeMap<&'static str, u64>,
	maximum_integer_bits: u64,
	operation_limit: u64,
	#[serde(skip)]
	deadline: Instant,
}
impl Work {
	pub fn new(deadline: Instant) -> Self {
		Self {
			counts: BTreeMap::new(),
			operations_by_kind: BTreeMap::new(),
			maximum_integer_bits: 0,
			operation_limit: MAX_OPERATIONS,
			deadline: deadline.min(Instant::now() + Duration::from_secs(30)),
		}
	}
	pub fn lower_operation_limit(&mut self, limit: u64) -> Result<()> {
		ensure!(limit <= self.operation_limit, "budget may only decrease");
		self.operation_limit = limit;
		self.check()
	}
	pub fn count(&self, name: &str) -> u64 {
		self.counts.get(name).copied().unwrap_or(0)
	}
	fn check(&self) -> Result<()> {
		ensure!(
			Instant::now() < self.deadline,
			"cooperative numerical deadline"
		);
		ensure!(
			self.count("exact_operations_attempted") <= self.operation_limit,
			"exact-operation budget; no pruning evidence"
		);
		Ok(())
	}
	fn add(&mut self, name: &'static str) -> Result<()> {
		let count = self.count(name).checked_add(1).context("work overflow")?;
		self.counts.insert(name, count);
		self.check()
	}
	fn operation(&mut self, kind: &'static str) -> Result<()> {
		let count = self.operations_by_kind.entry(kind).or_default();
		*count = count.checked_add(1).context("operation ledger overflow")?;
		self.add("exact_operations_attempted")
	}
}

fn hex(bytes: &[u8]) -> String {
	bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn word_hex(value: f64) -> String {
	hex(&value.to_le_bytes())
}
fn pow2(exponent: i32, work: &mut Work) -> Result<Dyadic> {
	Dyadic::normalized(BigInt::from(1), exponent, work)
}
fn absolute(value: &Dyadic, work: &mut Work) -> Result<Dyadic> {
	if value.cmp(&Dyadic::zero(), work)?.is_lt() {
		Dyadic::zero().sub(value, work)
	} else {
		Ok(value.clone())
	}
}
fn bounded_encoding<T: Serialize>(value: &T, work: &mut Work) -> Result<Vec<u8>> {
	work.add("evidence_encodings_attempted")?;
	let raw = serde_json::to_vec(value)?;
	ensure!(
		raw.len() <= MAX_EVIDENCE_BYTES,
		"numerical evidence byte cap"
	);
	work.check()?;
	Ok(raw)
}
fn algorithm_sha() -> String {
	let mut digest = Sha256::new();
	for bytes in [
		include_bytes!("lib.rs").as_slice(),
		include_bytes!("enclosure.rs").as_slice(),
		include_bytes!("joint.rs").as_slice(),
		include_bytes!("../../../src/mcp/weight_semantic/fixed_dyadic.rs").as_slice(),
	] {
		digest.update((bytes.len() as u64).to_le_bytes());
		digest.update(bytes);
	}
	hex(&digest.finalize())
}

/// Opaque arithmetic result. Its input hash does not authenticate a model or owner.
#[derive(Debug, Serialize)]
pub struct Envelope {
	profile: &'static str,
	input_f64_le_sha256: String,
	algorithm_source_sha256: String,
	hash_scope: &'static str,
	numerical_premises_authenticated: bool,
	model_source_authenticated: bool,
	intercept: Dyadic,
	slope: Dyadic,
	absolute_product_bound: Dyadic,
	hidden_l1: Dyadic,
	error: Dyadic,
	all_intermediates_bound: Dyadic,
}
impl Envelope {
	pub fn canonical_evidence(&self, work: &mut Work) -> Result<Vec<u8>> {
		bounded_encoding(self, work)
	}
	pub fn input_sha256(&self) -> &str {
		&self.input_f64_le_sha256
	}
}

/// q_i(alpha) must be one RN-even rounding of the exact affine interpolation.
/// Products are separate; the fixed 8-lane reduction has depth10 and49 additions.
pub fn build(
	hidden: &[f64; 49],
	parent: &[f64; 49],
	endpoint: &[f64; 49],
	work: &mut Work,
) -> Result<Envelope> {
	work.add("builds_attempted")?;
	ensure!(
		hidden[48].to_bits() == 1_f64.to_bits()
			&& hidden.iter().all(|x| x.is_finite() && x.abs() <= 1.),
		"bounded H49 with exact final bias1"
	);
	let mut digest = Sha256::new();
	digest.update(PROFILE.as_bytes());
	for words in [hidden, parent, endpoint] {
		for value in words {
			digest.update(value.to_le_bytes());
		}
	}
	let mut a = Dyadic::zero();
	let mut b = Dyadic::zero();
	let mut magnitude = Dyadic::zero();
	let mut h_l1 = Dyadic::zero();
	for ((h, p), q) in hidden.iter().zip(parent).zip(endpoint) {
		let h = Dyadic::from_f64(*h, work)?;
		let p = Dyadic::from_f64(*p, work)?;
		let q = Dyadic::from_f64(*q, work)?;
		a = a.add(&h.mul(&p, work)?, work)?;
		b = b.add(&h.mul(&q.sub(&p, work)?, work)?, work)?;
		let h_abs = absolute(&h, work)?;
		let p_abs = absolute(&p, work)?;
		let q_abs = absolute(&q, work)?;
		let max_endpoint = if p_abs.cmp(&q_abs, work)?.is_lt() {
			q_abs
		} else {
			p_abs
		};
		magnitude = magnitude.add(&h_abs.mul(&max_endpoint, work)?, work)?;
		h_l1 = h_l1.add(&h_abs, work)?;
	}
	let one = pow2(0, work)?;
	let u = pow2(-53, work)?;
	let eta_half = pow2(-1075, work)?;
	let one_plus_u = one.add(&u, work)?;
	let mut tree = one.clone();
	for _ in 0..10 {
		tree = tree.mul(&one_plus_u, work)?;
	}
	let ninety_eight = Dyadic::from_f64(98., work)?;
	let relative = u
		.add(&u, work)?
		.add(&tree.sub(&one, work)?.mul(&one_plus_u, work)?, work)?;
	let absolute = h_l1
		.add(&ninety_eight.mul(&tree, work)?, work)?
		.mul(&eta_half, work)?;
	let error = relative.mul(&magnitude, work)?.add(&absolute, work)?;
	let intermediates = tree.mul(
		&one_plus_u
			.mul(&magnitude, work)?
			.add(&ninety_eight.mul(&eta_half, work)?, work)?,
		work,
	)?;
	ensure!(
		!intermediates
			.cmp(&Dyadic::from_f64(f64::MAX, work)?, work)?
			.is_gt(),
		"overflow premise unresolved; do not prune"
	);
	let result = Envelope {
		profile: PROFILE,
		input_f64_le_sha256: hex(&digest.finalize()),
		algorithm_source_sha256: algorithm_sha(),
		hash_scope: "four algorithm source bodies; not Cargo/toolchain/ELF",
		numerical_premises_authenticated: false,
		model_source_authenticated: false,
		intercept: a,
		slope: b,
		absolute_product_bound: magnitude,
		hidden_l1: h_l1,
		error,
		all_intermediates_bound: intermediates,
	};
	bounded_encoding(&result, work)?;
	work.add("builds_completed")?;
	Ok(result)
}

#[cfg(test)]
#[path = "lib_tests.rs"]
mod lib_tests;
