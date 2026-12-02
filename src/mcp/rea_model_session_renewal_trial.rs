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
//! Owned unverified Q147 proposals. An explicit research trial never grants plan/adoption authority.
use crate::mcp::{
	runtime::effect_owner_fence::AdmissionPermit, weight_artifact::cohort,
	weight_renewal_q147 as core,
};
use anyhow::{ensure, Context, Result};
use rmcp::schemars;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::AsyncReadExt;

const MEMBERS: [&str; 4] = [
	"original_protocol_json",
	"checkpoint_gz",
	"selected_graph_gz",
	"candidate_q147",
];

#[derive(Clone, Copy, Debug, Deserialize, Serialize, schemars::JsonSchema)]
pub enum Profile {
	#[serde(rename = "renewal_q147_unverified_research_trial_v1")]
	RenewalQ147UnverifiedResearchTrialV1,
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Input {
	pub session_id: String,
	pub capsule_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum Operation {
	#[serde(rename = "renewal_q147_research_prepare")]
	Prepare { source: Input },
	#[serde(rename = "renewal_q147_research_roundtrip")]
	Roundtrip {
		source: Input,
		expected_journal_id: String,
		expected_intent_sha256: String,
	},
	#[serde(rename = "renewal_q147_research_recover")]
	Recover {
		journal_id: String,
		expected_intent_sha256: String,
	},
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Params {
	pub profile: Profile,
	pub operation: Operation,
}

/// Current transport owner; construction is not available through request deserialization.
pub(in crate::mcp) struct Authority {
	owner: String,
	credential_bound: bool,
	binding: Value,
}

/// This capability authenticates retained input bytes, never their scientific quality or origin.
pub(in crate::mcp) struct OwnedResearchProposal {
	proposal: core::ResearchProposal,
	source: Value,
}

impl OwnedResearchProposal {
	pub(in crate::mcp) fn bytes(&self) -> &core::ResearchProposal {
		&self.proposal
	}
	pub(in crate::mcp) fn source(&self) -> &Value {
		&self.source
	}
	#[cfg(test)]
	pub(in crate::mcp) fn fixture() -> Self {
		let proposal = core::tests::fixture_proposal();
		Self {
			source: json!({"schema":"hepta.renewal.manufactured-source.v1",
			"checkpoint_gzip_sha256":proposal.binding()["parent_gzip_sha256"],
			"candidate_q147_f64_le_sha256":proposal.binding()["candidate_q147_f64_le_sha256"],
			"actual_original_source_authenticated":false}),
			proposal,
		}
	}
}

impl Authority {
	pub(in crate::mcp) fn current(owner: &str, credential_bound: bool) -> Result<Self> {
		let scope = super::super::Scope::current(owner)?;
		Ok(Self {
			owner: owner.into(),
			credential_bound,
			binding: json!({
			"schema":"hepta.renewal.q147.research-owner.v1","owner_sha256":scope.owner_sha256,
			"policy_sha256":scope.policy_sha256,"credential_bound":credential_bound,
			"state":scope.state,"roots":scope.roots}),
		})
	}
	#[cfg(test)]
	pub(in crate::mcp) fn fixture_identity(owner: &str) -> Result<Self> {
		Self::current(owner, false)
	}
	#[cfg(test)]
	pub(in crate::mcp) async fn fixture_forget_source(&self, input: &Input) -> Result<()> {
		self.revalidate_source(input).await?;
		let scope = super::super::Scope::current(&self.owner)?;
		let (directory, _) = super::super::load(&scope, &input.session_id).await?;
		tokio::fs::remove_dir_all(directory).await?;
		Ok(())
	}
	pub(in crate::mcp) fn binding(&self) -> &Value {
		&self.binding
	}
	pub(in crate::mcp) fn revalidate(&self) -> Result<()> {
		ensure!(
			Self::current(&self.owner, self.credential_bound)?.binding == self.binding,
			"Renewal research trial unavailable or not authorized"
		);
		Ok(())
	}
	pub(in crate::mcp) async fn revalidate_source(&self, input: &Input) -> Result<()> {
		self.revalidate()?;
		let scope = super::super::Scope::current(&self.owner)?;
		let (_, saved) = super::super::load(&scope, &input.session_id).await?;
		ensure!(
			saved.source_sha256 == input.capsule_sha256
				&& saved.owner_sha256 == self.binding["owner_sha256"]
				&& saved.policy_sha256 == self.binding["policy_sha256"],
			"original retained source no longer authorizes a new research trial"
		);
		Ok(())
	}
	pub(in crate::mcp) async fn native_source(
		&self,
		input: &Input,
	) -> Result<super::renewal_source::Source> {
		self.revalidate_source(input).await?;
		let source = super::renewal_source::admit_for_plan(input, &self.owner).await?;
		ensure!(
			source.owner_matches(self.binding()),
			"native source owner differs"
		);
		self.revalidate_source(input).await?;
		Ok(source)
	}

	pub(in crate::mcp) async fn proposal(&self, input: &Input) -> Result<OwnedResearchProposal> {
		ensure!(
			crate::mcp::weight_config::valid_sha256(&input.capsule_sha256),
			"complete capsule SHA required"
		);
		self.revalidate_source(input).await?;
		let scope = super::super::Scope::current(&self.owner)?;
		let (directory, saved) = super::super::load(&scope, &input.session_id).await?;
		ensure!(
			(8..=1024 * 1024).contains(&saved.byte_length)
				&& saved.tensor_count == 4
				&& saved.metadata_count == 0
				&& saved.summary["format"] == "safetensors",
			"fixed four-member research capsule required"
		);
		let mut extents = Vec::new();
		for name in MEMBERS {
			let row = super::super::index::tensor(&directory, &saved, name).await?;
			extents.push(extent(name, &row, saved.byte_length as usize)?);
		}
		let mut file = super::super::snapshot_file(&directory, &saved).await?;
		#[cfg(unix)]
		let before = file.metadata().await?;
		let mut raw = vec![0; saved.byte_length as usize];
		file.read_exact(&mut raw).await?;
		#[cfg(unix)]
		crate::mcp::rea_files::ensure_unchanged(&before, &file.metadata().await?)?;
		ensure!(
			super::super::hash(&raw) == input.capsule_sha256,
			"retained proposal capsule changed"
		);
		check_directory(&raw, &extents)?;
		let part = |i: usize| &raw[extents[i].0..extents[i].0 + extents[i].1];
		let original = super::renewal_source::authenticate_trial_source(part(0), part(1), part(2))?;
		let proposal = core::prepare_research(core::authenticate_original(part(1))?, part(3))?;
		ensure!(
			original["original"]["checkpoint_gzip_sha256"]
				== proposal.binding()["parent_gzip_sha256"]
				&& original["tensors"]["readout"]["head196_f64_le_sha256"]
					== proposal.binding()["parent_head196_f64_le_sha256"],
			"independent source and proposal head binding differs"
		);
		let source = json!({
			"schema":"hepta.renewal.q147.retained-proposal-source.v1",
			"original":original["original"],"parent_head196_f64_le_sha256":proposal.binding()["parent_head196_f64_le_sha256"],
			"checkpoint_gzip_sha256":proposal.binding()["parent_gzip_sha256"],
			"candidate_q147_f64_le_sha256":super::super::hash(part(3)),
			"actual_original_source_authenticated":true,"candidate_origin_authenticated":false,
			"selection_semantics_verified":false,"caller_proof_or_h_scores_accepted":false,
			"source_inspection_is_not_plan_authority":true
		});
		self.revalidate_source(input).await?;
		Ok(OwnedResearchProposal { proposal, source })
	}
}

fn extent(name: &str, row: &Value, total: usize) -> Result<(usize, usize)> {
	let offset = usize::try_from(row["file_offset"].as_u64().context("source offset")?)?;
	let length = usize::try_from(row["byte_length"].as_u64().context("source byte extent")?)?;
	let proposal = name == "candidate_q147";
	let size_ok = match name {
		"original_protocol_json" => length == 412_929,
		"checkpoint_gz" => (170_000..=180_000).contains(&length),
		"selected_graph_gz" => (1..=128 * 1024).contains(&length),
		"candidate_q147" => length == core::Q_BYTES,
		_ => false,
	};
	ensure!(
		size_ok
			&& row["name"] == name
			&& row["storage_length_verified"] == true
			&& row["dtype"] == (if proposal { "F64" } else { "U8" })
			&& row["shape"]
				== (if proposal {
					json!(["3", "49"])
				} else {
					json!([length.to_string()])
				}) && offset.checked_add(length).is_some_and(|end| end <= total),
		"fixed Q147 capsule dtype/shape/extent"
	);
	Ok((offset, length))
}

fn check_directory(raw: &[u8], extents: &[(usize, usize)]) -> Result<()> {
	ensure!(
		raw.len() >= 8 && extents.len() == 4,
		"fixed research capsule header"
	);
	let header = usize::try_from(u64::from_le_bytes(raw[..8].try_into()?))?;
	ensure!(
		(1..=16 * 1024).contains(&header),
		"fixed capsule header cap"
	);
	let start = 8usize.checked_add(header).context("header overflow")?;
	let parsed =
		crate::mcp::rea_evidence::parse_unique_json(raw.get(8..start).context("header extent")?)?;
	let entries = parsed.as_object().context("capsule directory")?;
	ensure!(
		entries.len() == 4 && MEMBERS.iter().all(|name| entries.contains_key(*name)),
		"exact four tensors, no metadata"
	);
	let mut ordered = extents.to_vec();
	ordered.sort_unstable();
	let mut cursor = start;
	for (offset, length) in ordered {
		ensure!(offset == cursor, "capsule overlap, gap or alias");
		cursor = cursor.checked_add(length).context("extent overflow")?;
	}
	ensure!(cursor == raw.len(), "capsule unindexed/trailing bytes");
	Ok(())
}

pub(super) async fn run(
	params: Params,
	owner: &str,
	credential_bound: bool,
	admission: AdmissionPermit,
) -> Result<String> {
	serde_json::to_writer(&mut super::BoundedRequest(0), &params)?;
	let authority = Authority::current(owner, credential_bound)?;
	let result = cohort::renewal_q147::run(params.operation, authority, admission).await?;
	let text = serde_json::to_string(&result)?;
	let wire = rmcp::model::CallToolResult::success(vec![rmcp::model::ContentBlock::text(&text)]);
	ensure!(
		serde_json::to_vec(&wire)?.len() <= 60 * 1024,
		"fixed research receipt cap"
	);
	Ok(text)
}

#[cfg(all(test, target_os = "linux"))]
#[path = "rea_model_session_renewal_trial_tests.rs"]
mod tests;
