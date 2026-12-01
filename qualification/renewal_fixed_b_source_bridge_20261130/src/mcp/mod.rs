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
//! Reuse the original authenticator and canonical Q147 byte/radius relation.
use crate::{NumericProfile, Work, method, sha};
use anyhow::{Result, ensure};
use serde_json::Value;

#[path = "../../../../src/mcp/rea_model_session_renewal_capsule.rs"]
#[rustfmt::skip]
mod capsule;
#[path = "../../../../src/mcp/weight_renewal_q147.rs"]
#[rustfmt::skip]
mod weight_renewal_q147;
mod compiler;

/// No Deserialize, caller hashes, matrix, hidden states, upper bounds or proof input.
pub struct Source {
	inner: capsule::Authenticated,
	receipt: Value,
	receipt_sha256: String,
}
impl Source {
	fn new(inner: capsule::Authenticated) -> Result<Self> {
		let receipt = inner.receipt();
		let receipt_sha256 = sha(&serde_json::to_vec(&receipt)?);
		Ok(Self {
			inner,
			receipt,
			receipt_sha256,
		})
	}
	pub fn receipt(&self) -> &Value {
		&self.receipt
	}
	pub fn receipt_sha256(&self) -> &str {
		&self.receipt_sha256
	}
}

/// Admission is bounded source authentication only; no native graph is computed.
pub fn authenticate(protocol: &[u8], model_gzip: &[u8], graph_gzip: &[u8]) -> Result<Source> {
	Source::new(capsule::authenticate(protocol, model_gzip, graph_gzip)?)
}

/// This is distinct from the existing single-bias VerifiedPlan and from a write grant.
pub struct PreparedCertifiedCandidate {
	profile: NumericProfile,
	inner: weight_renewal_q147::ResearchProposal,
	head196_f64_le: Vec<u8>,
	evidence: Value,
	evidence_sha256: String,
}
impl PreparedCertifiedCandidate {
	pub fn profile(&self) -> NumericProfile {
		self.profile
	}
	pub fn parent(&self) -> &[u8] {
		self.inner.parent()
	}
	pub fn candidate(&self) -> &[u8] {
		self.inner.candidate()
	}
	pub fn head196_f64_le(&self) -> &[u8] {
		&self.head196_f64_le
	}
	pub fn byte_relation(&self) -> &Value {
		self.inner.binding()
	}
	pub fn evidence(&self) -> &Value {
		&self.evidence
	}
	pub fn evidence_sha256(&self) -> &str {
		&self.evidence_sha256
	}

	/// Caller receipt bytes are compared with the internal result; they construct no authority.
	pub fn verify_materialization(&self, candidate: &[u8], evidence: &Value) -> Result<()> {
		ensure!(
			*evidence == self.evidence
				&& sha(&serde_json::to_vec(evidence)?) == self.evidence_sha256
				&& evidence["method"] == method(self.profile)
				&& evidence["graph"]["profile"] == self.profile.graph_profile()
				&& evidence["conditional_initial_attainment_certificate_consumed"] == true,
			"exact internally generated evidence required"
		);
		ensure!(
			candidate == self.candidate(),
			"same canonical candidate bytes"
		);
		let restored =
			weight_renewal_q147::verify_inverse(self.parent(), candidate, self.inner.binding())?;
		ensure!(restored == self.parent(), "whole original inverse equality");
		Ok(())
	}

	/// Restoration is separate from optional candidate/certificate validation and deadline.
	/// The transaction still needs its own current owner and policy authorization.
	pub fn reserved_original(&self) -> Result<Vec<u8>> {
		weight_renewal_q147::verify_reserved_original(self.parent(), self.inner.binding())
	}
}

/// The ledger is single-use even after a partial failure. Source authentication grants no owner.
pub fn compile(source: &Source, work: &mut Work) -> Result<PreparedCertifiedCandidate> {
	ensure!(
		!work.attempted,
		"one source bridge attempt; unknown cannot retry"
	);
	work.attempted = true;
	let result = compiler::run(source, work);
	if let Err(error) = &result {
		work.error_sha256 = Some(sha(error.to_string().as_bytes()));
	}
	result
}

#[cfg(test)]
#[path = "../bridge_tests.rs"]
mod bridge_tests;
