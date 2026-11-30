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
//! Immutable research intent. It cannot be consumed as a native compiled Plan or adoption grant.
use super::*;
use crate::mcp::{
	rea_model::session::weight::renewal_trial::OwnedResearchProposal, weight_renewal_q147 as core,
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
			&json!({"schema":"hepta.renewal.q147.trial-id.v1",
			"intent_sha256":self.sha()?}),
		)?))
	}
	pub fn validate(&self, authority: &Authority) -> Result<()> {
		ensure!(
			self.authority == *authority.binding(),
			"Renewal research trial unavailable or not authorized"
		);
		let transform = &self.byte_transform;
		let source = &self.original_source;
		let source_schema = source["schema"] == "hepta.renewal.q147.retained-proposal-source.v1"
			|| source["schema"] == "hepta.renewal.gen0-native-bias-source.v1"
			|| source["schema"] == super::fixed_b::SOURCE_SCHEMA;
		#[cfg(test)]
		let source_schema = source_schema || source["schema"] == "hepta.renewal.manufactured-source.v1";
		ensure!(
			self.schema == "hepta.renewal.q147.research-trial-intent.v1"
				&& source_schema
				&& transform["schema"] == "hepta.renewal.q147.research-byte-transform.v1"
				&& transform["source_hash"] == core::implementation()
				&& source["checkpoint_gzip_sha256"] == transform["parent_gzip_sha256"]
				&& source["candidate_q147_f64_le_sha256"]
					== transform["candidate_q147_f64_le_sha256"]
				&& transform["candidate_generation"] == "retained_unverified_research_words_only"
				&& transform["nonhead_and_b49_preserved"] == true
				&& transform["exact_radius"]["within_budget"] == true
				&& transform["exact_radius"]["elements_checked"] == 147
				&& transform["exact_radius"]["relative_radius"] == "1/2"
				&& serde_json::to_vec(self)?.len() <= 32 * 1024,
			"fixed research intent/source/radius differs"
		);
		for field in [
			"compiler_execution_authenticated",
			"native_verified_plan_consumed",
			"quality_verified",
			"numeric_parity_verified",
			"write_authority_granted",
			"promotion",
		] {
			ensure!(
				transform[field] == false,
				"research proposal cannot promote a scientific or permission claim"
			);
		}
		for field in [
			"parent_gzip_sha256",
			"candidate_gzip_sha256",
			"parent_head196_f64_le_sha256",
			"candidate_head196_f64_le_sha256",
			"candidate_q147_f64_le_sha256",
			"protected_b49_f64_le_sha256",
			"protected_model_json_projection_sha256",
		] {
			ensure!(
				transform[field]
					.as_str()
					.is_some_and(crate::mcp::weight_config::valid_sha256),
				"complete transform identity required"
			);
		}
		if self.native_plan_consumed() {
			let plan = &source["native_plan"];
			ensure!(
				plan["method"] == crate::mcp::weight_renewal_bias_compile::METHOD
					&& plan["coordinate"] == "network.b2[1]"
					&& plan["cohort_worlds"] == 1
					&& plan["gen_list_index"] == 0
					&& plan["native_owned_execution"] == true
					&& plan["opaque_verified_plan_consumed"] == true
					&& plan["caller_certificate_accepted"] == false
					&& plan["original_numpy_parity_verified"] == false
					&& plan["independent_quality_verified"] == false
					&& plan["candidate_head196_f64_le_sha256"]
						== transform["candidate_head196_f64_le_sha256"]
					&& plan["candidate_gzip_sha256"] == transform["candidate_gzip_sha256"]
					&& plan["owner_sha256"] == self.authority["owner_sha256"]
					&& plan["policy_sha256"] == self.authority["policy_sha256"]
					&& plan["portable_plan_sha256"]
						.as_str()
						.is_some_and(crate::mcp::weight_config::valid_sha256)
					&& plan["original_checkpoint_json_sha256"]
						.as_str()
						.is_some_and(crate::mcp::weight_config::valid_sha256),
				"native source and opaque plan binding differs"
			);
		}
		if self.certified_fixed_b_consumed() {
			super::fixed_b::validate_binding(self)?;
		}
		let _ = self.bytes(false)?;
		let _ = self.bytes(true)?;
		Ok(())
	}
	pub fn native_plan_consumed(&self) -> bool {
		self.original_source["schema"] == "hepta.renewal.gen0-native-bias-source.v1"
	}
	pub fn certified_fixed_b_consumed(&self) -> bool {
		self.original_source["schema"] == super::fixed_b::SOURCE_SCHEMA
	}
	pub fn target(&self, inverse: bool) -> Result<&str> {
		self.byte_transform[if inverse {
			"parent_gzip_sha256"
		} else {
			"candidate_gzip_sha256"
		}]
		.as_str()
		.context("complete gzip SHA")
	}
	pub fn bytes(&self, inverse: bool) -> Result<usize> {
		let value = usize::try_from(
			self.byte_transform[if inverse {
				"parent_gzip_bytes"
			} else {
				"candidate_gzip_bytes"
			}]
			.as_u64()
			.context("complete gzip byte extent")?,
		)?;
		ensure!(
			(1..=core::MAX_COMPRESSED).contains(&value),
			"fixed gzip byte cap"
		);
		Ok(value)
	}
	pub fn artifact_id(&self, inverse: bool) -> Result<String> {
		Ok(format!(
			"wr1_{}",
			digest(&serde_json::to_vec(&json!({
			"schema":"hepta.renewal.q147.artifact-id.v1","intent_sha256":self.sha()?,"inverse":inverse}))?)
		))
	}
	pub fn function(&self, inverse: bool) -> Result<Value> {
		Ok(json!({"schema":"hepta.renewal.q147.research-function.v1",
			"checkpoint_gzip_sha256":self.target(inverse)?,
			"head196_f64_le_sha256":self.byte_transform[if inverse {"parent_head196_f64_le_sha256"} else {"candidate_head196_f64_le_sha256"}],
			"protected_b49_f64_le_sha256":self.byte_transform["protected_b49_f64_le_sha256"],
			"protected_model_json_projection_sha256":self.byte_transform["protected_model_json_projection_sha256"],
			"original_source":self.original_source,
			"model_forward_executed":false,"numeric_parity_verified":false,"quality_verified":false,
			"live_route_activated":false,"promotion":false}))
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
		schema: "hepta.renewal.q147.research-trial-intent.v1".into(),
		authority: authority.binding().clone(),
		original_source: proposal.source().clone(),
		byte_transform: bytes.binding().clone(),
	};
	intent.validate(authority)?;
	let restored = core::verify_inverse(bytes.parent(), bytes.candidate(), &intent.byte_transform)?;
	ensure!(
		restored == bytes.parent(),
		"preflight original inverse is not byte-exact"
	);
	Ok(Prepared {
		intent,
		parent: bytes.parent().to_vec(),
		candidate: bytes.candidate().to_vec(),
		seconds: start.elapsed().as_secs_f64(),
	})
}

pub(super) fn prepare_native(
	candidate: crate::mcp::weight_renewal_bias_compile::OwnedVerifiedBiasCandidate,
	authority: &Authority,
) -> Result<Prepared> {
	let start = std::time::Instant::now();
	ensure!(
		candidate.source().owner_matches(authority.binding()),
		"native source owner differs"
	);
	let bridge = candidate.bytes();
	let bytes = core::prepare_research(
		core::authenticate_original(bridge.original_gzip())?,
		bridge.candidate_q147_f64_le(),
	)?;
	ensure!(
		bytes.candidate() == bridge.candidate_gzip()
			&& bytes.binding()["candidate_q147_f64_le_sha256"]
				== bridge.receipt()["candidate_q147_f64_le_sha256"],
		"native Plan bridge and compensation byte core disagree"
	);
	let source = json!({
		"schema":"hepta.renewal.gen0-native-bias-source.v1",
		"original":candidate.source().receipt()["original"],
		"checkpoint_gzip_sha256":bytes.binding()["parent_gzip_sha256"],
		"candidate_q147_f64_le_sha256":bytes.binding()["candidate_q147_f64_le_sha256"],
		"native_plan":{
			"method":crate::mcp::weight_renewal_bias_compile::METHOD,
			"coordinate":"network.b2[1]","cohort_worlds":1,"gen_list_index":0,
			"owner_sha256":authority.binding()["owner_sha256"],
			"policy_sha256":authority.binding()["policy_sha256"],
			"native_owned_execution":true,"opaque_verified_plan_consumed":true,
			"portable_plan_sha256":digest(candidate.portable_plan()),
			"program_sha256":bridge.receipt()["program_sha256"],
			"method_sha256":bridge.receipt()["method_sha256"],
			"original_checkpoint_json_sha256":bridge.receipt()["original_checkpoint_json_sha256"],
			"candidate_gzip_sha256":bytes.binding()["candidate_gzip_sha256"],
			"candidate_head196_f64_le_sha256":bytes.binding()["candidate_head196_f64_le_sha256"],
			"selected_bias_f64_le_hex":bridge.receipt()["selected_bias_f64_le_hex"],
			"caller_certificate_accepted":false,"original_numpy_parity_verified":false,
			"independent_quality_verified":false,"global_q147_optimum":false,
			"native_execution_record_sha256":digest(&serde_json::to_vec(candidate.report())?)
		}
	});
	let intent = TrialIntent {
		schema: "hepta.renewal.q147.research-trial-intent.v1".into(),
		authority: authority.binding().clone(),
		original_source: source,
		byte_transform: bytes.binding().clone(),
	};
	intent.validate(authority)?;
	ensure!(
		core::verify_inverse(bytes.parent(), bytes.candidate(), &intent.byte_transform)?
			== bytes.parent(),
		"native preflight inverse differs"
	);
	Ok(Prepared {
		intent,
		parent: bytes.parent().to_vec(),
		candidate: bytes.candidate().to_vec(),
		seconds: start.elapsed().as_secs_f64(),
	})
}

pub(super) fn original(intent: &TrialIntent, backup: &[u8]) -> Result<Vec<u8>> {
	core::verify_reserved_original(backup, &intent.byte_transform)
}

pub(super) fn relation(intent: &TrialIntent, backup: &[u8], candidate: &[u8]) -> Result<()> {
	let _ = core::verify_inverse(backup, candidate, &intent.byte_transform)?;
	Ok(())
}

