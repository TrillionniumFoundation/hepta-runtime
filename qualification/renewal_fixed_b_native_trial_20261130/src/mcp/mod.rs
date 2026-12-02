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
//! Same admitted byte/radius kernel; generated feasibility never becomes a Plan or grant.
use crate::{hash, proposal, source::OriginalSource};
use anyhow::{ensure, Result};
use serde_json::{json, Value};

#[path = "../../../../src/mcp/weight_renewal_q147.rs"]
#[rustfmt::skip]
mod byte_core;

pub struct Prepared {
	inner: byte_core::ResearchProposal,
	evidence: Value,
}
impl Prepared {
	pub fn candidate(&self) -> &[u8] {
		self.inner.candidate()
	}
	pub fn intent(&self) -> &Value {
		self.inner.binding()
	}
	pub fn evidence(&self) -> &Value {
		&self.evidence
	}
}

pub fn prepare(
	source: &OriginalSource,
	generated: &proposal::GeneratedCandidate,
) -> Result<Prepared> {
	let generated_identity = serde_json::to_value(generated.identity())?;
	let head = generated.head196_f64_le();
	ensure!(
		head.len() == 196 * 8
			&& generated_identity["checkpoint_json_sha256"]
				== source.params().expected_checkpoint_sha256
			&& generated_identity["candidate_head196_f64_le_sha256"] == hash(head)
			&& generated_identity["final_exact_and_observed_stored_gates_passed"] == true,
		"opaque same-checkpoint generated candidate binding"
	);
	let original = byte_core::authenticate_original(source.parent())?;
	let inner = byte_core::prepare_research(original, &head[..byte_core::Q_BYTES])?;
	ensure!(
		inner.parent() == source.parent()
			&& inner.binding()["candidate_head196_f64_le_sha256"] == hash(head)
			&& inner.binding()["parent_head196_f64_le_sha256"]
				== generated_identity["parent_head196_f64_le_sha256"],
		"canonical whole-gzip materialization matches exact final head and parent"
	);
	let evidence = json!({
		"schema":"hepta.renewal.fixed-b-generated-byte-composition.v1",
		"source":source.identity(),"generated_candidate":generated_identity,
		"generated_evidence_sha256":generated.evidence_sha256(),
		"stored_evidence":generated.stored_evidence().identity(),
		"byte_relation":inner.binding(),
		"materialized_same_opaque_candidate":true,
		"native_verified_plan_consumed":false,"production_owner_authenticated":false,
		"old_numpy_profile_parity_verified":false,"quality_verified":false,
		"global_q147_optimum_proved":false,"global_ndu_optimum_proved":false,
		"write_authority_granted":false,"promotion":false
	});
	Ok(Prepared { inner, evidence })
}

/// Backup authentication survives candidate damage and never opens a source path.
pub fn inverse(parent: &[u8], current: Option<&[u8]>, intent: Option<&Value>) -> Result<Value> {
	let _ = byte_core::authenticate_original(parent)?;
	ensure!(
		hash(parent) == crate::source::MODEL_SHA,
		"this study's complete original backup"
	);
	let mut candidate_validated = None;
	let mut candidate_error = None;
	if let Some(expected) = intent {
		let inverse = current.map(|body| byte_core::verify_inverse(parent, body, expected));
		match inverse {
			Some(Ok(restored)) => {
				ensure!(restored == parent, "inverse exact original bytes");
				candidate_validated = Some(true);
			}
			other => {
				candidate_error = other.and_then(Result::err).map(|error| error.to_string());
				ensure!(
					byte_core::verify_reserved_original(parent, expected)? == parent,
					"reserved original authentication after candidate refusal"
				);
				candidate_validated = Some(false);
			}
		}
	}
	Ok(
		json!({"parent_gzip_sha256":hash(parent),"parent_gzip_bytes":parent.len(),
		"candidate_relation_verified":candidate_validated,"candidate_validation_error":candidate_error,
		"source_file_read_for_inverse":false,"new_capacity_required_for_inverse_rename":false,
		"restarted_process_recovery_qualified":false,"write_authority_granted":false}),
	)
}
