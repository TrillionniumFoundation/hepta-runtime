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
//! Fixed four-storage intent. Caller claims never become compiler, quality or write authority.
use super::*;
use crate::mcp::{
	rea_model::session::weight::scalenet_trial::OwnedResearchProposal, weight_scalenet_pt as core,
};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TrialIntent {
	pub schema: String,
	pub authority: Value,
	pub original_source: Value,
	pub byte_transform: Value,
}

impl TrialIntent {
	pub fn sha(&self) -> Result<String> {
		Ok(digest(&serde_json::to_vec(self)?))
	}
	pub fn id(&self) -> Result<String> {
		Ok(digest(&serde_json::to_vec(
			&json!({"schema":"hepta.scalenet.pt.trial-id.v1","intent_sha256":self.sha()?}),
		)?))
	}
	pub fn validate(&self, authority: &Authority) -> Result<()> {
		ensure!(
			self.authority == *authority.binding(),
			"ScaleNet research trial unavailable or not authorized"
		);
		let source = &self.original_source;
		let transform = &self.byte_transform;
		let source_schema = source["schema"] == "hepta.scalenet.pt.retained-proposal-source.v1";
		#[cfg(test)]
		let source_schema = source_schema || source["schema"] == "hepta.scalenet.manufactured-source.v1";
		ensure!(
			self.schema == "hepta.scalenet.pt.research-trial-intent.v1"
				&& source_schema
				&& transform["schema"] == "hepta.scalenet.fixed-pt-byte-preparation.v1"
				&& transform["profile"] == "hepta.scalenet.four-storage.research.v1"
				&& transform["runtime_byte_verifier_sha256"] == core::implementation()
				&& source["parent_pt_sha256"] == transform["parent_sha256"]
				&& source["proposal_sha256"] == transform["proposal_sha256"]
				&& transform["zip_members"] == 36
				&& transform["mapped_tensors"] == 30
				&& transform["edited_tensor_count"] == 4
				&& transform["proposal_f32_words"] == 3264
				&& transform["all_other_bytes_identical"] == true
				&& transform["all_member_crc_reread"] == true
				&& transform["pickle_and_metadata_bytes_unchanged"] == true
				&& transform["proposal_provenance"]
					== "external_closed_form_research_claim_not_authenticated"
				&& serde_json::to_vec(self)?.len() <= 64 * 1024,
			"fixed original ScaleNet layout, byte transform or intent differs"
		);
		let original = source["actual_original_source_authenticated"] == true
			&& transform["original_source_hash_and_fixed_layout_authenticated"] == true
			&& transform["public_fixture_only"] == false;
		#[cfg(test)]
		let original = original
			|| (source["schema"] == "hepta.scalenet.manufactured-source.v1"
				&& source["actual_original_source_authenticated"] == false
				&& transform["original_source_hash_and_fixed_layout_authenticated"] == false
				&& transform["public_fixture_only"] == true);
		ensure!(original, "fixed original source identity required");
		for field in [
			"native_cca_or_ndu_optimizer_executed",
			"pickle_executed",
			"complete_torch_state_load_performed_by_core",
			"root_owner_or_effect_fence_admitted",
			"candidate_published",
			"mandatory_inverse_executed_by_core",
			"mutation_authority_granted",
			"quality_measured",
			"promotion",
			"root_generic_1024_limit_changed",
		] {
			ensure!(
				transform[field] == false,
				"byte receipt cannot promote an execution or permission claim"
			);
		}
		ensure!(
			transform["model_forwards"] == 0 && transform["gradient_calls"] == 0,
			"byte-only proposal"
		);
		for field in [
			"parent_sha256",
			"candidate_sha256",
			"proposal_sha256",
			"pickle_sha256",
			"implementation_sha256",
			"runtime_byte_verifier_sha256",
		] {
			ensure!(
				transform[field]
					.as_str()
					.is_some_and(crate::mcp::weight_config::valid_sha256),
				"complete transform identity required"
			);
		}
		let _ = self.bytes(false)?;
		let _ = self.bytes(true)?;
		Ok(())
	}
	pub fn target(&self, inverse: bool) -> Result<&str> {
		self.byte_transform[if inverse {
			"parent_sha256"
		} else {
			"candidate_sha256"
		}]
		.as_str()
		.context("complete PT SHA")
	}
	pub fn bytes(&self, _inverse: bool) -> Result<usize> {
		let bytes = usize::try_from(
			self.byte_transform["parent_bytes"]
				.as_u64()
				.context("complete PT extent")?,
		)?;
		ensure!((1..=core::MAX_PT).contains(&bytes), "fixed PT byte cap");
		Ok(bytes)
	}
	pub fn artifact_id(&self, inverse: bool) -> Result<String> {
		Ok(format!(
			"wr1_{}",
			digest(&serde_json::to_vec(&json!({
			"schema":"hepta.scalenet.pt.artifact-id.v1","intent_sha256":self.sha()?,"inverse":inverse}))?)
		))
	}
	pub fn function(&self, inverse: bool) -> Result<Value> {
		Ok(json!({"schema":"hepta.scalenet.pt.research-function.v1",
			"checkpoint_pt_sha256":self.target(inverse)?,"original_source":self.original_source,
			"pickle_sha256":self.byte_transform["pickle_sha256"],"model_forward_executed":false,
			"compiler_execution_authenticated":false,"native_verified_plan_consumed":false,
			"quality_verified":false,"numeric_parity_verified":false,"live_route_activated":false,"promotion":false}))
	}
}

pub(super) struct Prepared {
	pub intent: TrialIntent,
	pub parent: Vec<u8>,
	pub candidate: Vec<u8>,
	pub seconds: f64,
}

pub(super) fn prepare(proposal: OwnedResearchProposal, authority: &Authority) -> Result<Prepared> {
	let start = std::time::Instant::now();
	let bytes = proposal.bytes();
	let intent = TrialIntent {
		schema: "hepta.scalenet.pt.research-trial-intent.v1".into(),
		authority: authority.binding().clone(),
		original_source: proposal.source().clone(),
		byte_transform: bytes.binding().clone(),
	};
	intent.validate(authority)?;
	ensure!(
		core::verify_inverse(bytes.parent(), bytes.candidate(), &intent.byte_transform)?
			== bytes.parent(),
		"preflight complete PT inverse differs"
	);
	Ok(Prepared {
		intent,
		parent: bytes.parent().to_vec(),
		candidate: bytes.candidate().to_vec(),
		seconds: start.elapsed().as_secs_f64(),
	})
}
pub(super) fn original(intent: &TrialIntent, backup: &[u8]) -> Result<Vec<u8>> {
	core::original(backup, &intent.byte_transform)
}
pub(super) fn relation(intent: &TrialIntent, backup: &[u8], candidate: &[u8]) -> Result<()> {
	let _ = core::verify_inverse(backup, candidate, &intent.byte_transform)?;
	Ok(())
}
