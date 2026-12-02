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
//! Fixed original source to a certified research candidate. No owner or write grant.
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

pub use hepta_renewal_fixed_b_proposal_research as proposal;
mod mcp;
pub use mcp::{PreparedCertifiedCandidate, Source, authenticate, compile};

pub use proposal::cell::envelope::core::numeric_profile::NumericProfile;
pub const METHOD: &str = "renewal-gen0-fixed-b147-certified-candidate-v1";
pub const FUSED_TANH_EXP235_METHOD: &str =
	"renewal-gen0-fixed-b147-fused-tanh-exp235-certified-candidate-v2";

pub fn method(profile: NumericProfile) -> &'static str {
	match profile {
		NumericProfile::LegacyV1 => METHOD,
		NumericProfile::FusedTanhExp235V2 => FUSED_TANH_EXP235_METHOD,
	}
}
pub fn profile_for_method(method: &str) -> Result<NumericProfile> {
	match method {
		METHOD => Ok(NumericProfile::LegacyV1),
		FUSED_TANH_EXP235_METHOD => Ok(NumericProfile::FusedTanhExp235V2),
		_ => anyhow::bail!("unsupported fixed-B method"),
	}
}
pub fn numeric_math_source_sha256() -> String {
	proposal::cell::envelope::core::numeric_profile::math_source_sha256()
}
pub const MAX_RECEIPT_BYTES: usize = 64 * 1024;

/// Retain this ledger on every refusal. Missing inner work is explicitly unknown.
pub struct Work {
	deadline: Instant,
	profile: NumericProfile,
	attempted: bool,
	completed: bool,
	receipt_cap: usize,
	counts: BTreeMap<&'static str, u64>,
	phases: BTreeMap<&'static str, Value>,
	error_sha256: Option<String>,
}
impl Work {
	pub fn new(deadline: Instant) -> Self {
		Self::with_profile(deadline, NumericProfile::LegacyV1)
	}
	pub fn with_profile(deadline: Instant, profile: NumericProfile) -> Self {
		Self {
			profile,
			deadline: deadline.min(Instant::now() + Duration::from_secs(60)),
			attempted: false,
			completed: false,
			receipt_cap: MAX_RECEIPT_BYTES,
			counts: BTreeMap::new(),
			phases: BTreeMap::new(),
			error_sha256: None,
		}
	}
	pub fn lower_receipt_cap(&mut self, bytes: usize) -> Result<()> {
		ensure!(
			!self.attempted && bytes <= self.receipt_cap,
			"lower before admission"
		);
		self.receipt_cap = bytes;
		Ok(())
	}
	pub fn count(&self, key: &str) -> u64 {
		self.counts.get(key).copied().unwrap_or(0)
	}
	pub fn report(&self) -> Value {
		json!({"method":method(self.profile),"attempted":self.attempted,"completed":self.completed,
			"counts":self.counts,"phases":self.phases,"error_sha256":self.error_sha256,
			"receipt_cap":self.receipt_cap,"hard_preemption":false,
			"unreturned_inner_work_must_not_be_interpreted_as_zero":true,
			"external_wall_and_cpu_accounting_required":true})
	}
	fn charge(&mut self, name: &'static str) -> Result<()> {
		let next = self.count(name).checked_add(1).context("work overflow")?;
		self.counts.insert(name, next);
		ensure!(
			Instant::now() < self.deadline,
			"shared source bridge deadline"
		);
		Ok(())
	}
}
fn sha(bytes: &[u8]) -> String {
	Sha256::digest(bytes)
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect()
}
fn source_sha() -> String {
	let mut digest = Sha256::new();
	digest.update(b"hepta.fixed-b-source-bridge.algorithm-not-executable.v1\0");
	for raw in [
		include_bytes!("lib.rs").as_slice(),
		include_bytes!("mcp/mod.rs").as_slice(),
		include_bytes!("mcp/compiler.rs").as_slice(),
		include_bytes!("../Cargo.toml").as_slice(),
		include_bytes!("../../../src/mcp/rea_model_session_renewal_capsule.rs").as_slice(),
		include_bytes!("../../../src/mcp/weight_renewal_q147.rs").as_slice(),
		include_bytes!("../../../src/mcp/weight_renewal_q147_norm.rs").as_slice(),
	] {
		digest.update((raw.len() as u64).to_le_bytes());
		digest.update(raw);
	}
	digest
		.finalize()
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect()
}
