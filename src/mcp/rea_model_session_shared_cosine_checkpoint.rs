// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Closed complete-checkpoint trial from a server-completed proposal; no caller edit bytes.
use crate::mcp::{runtime::effect_owner_fence::AdmissionPermit, weight_artifact::cohort};
use anyhow::{ensure, Result};
use rmcp::schemars;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Clone, Copy, Debug, Deserialize, Serialize, schemars::JsonSchema)]
pub enum Profile {
	#[serde(rename = "shared_cosine_cremad96x256_checkpoint_roundtrip_v1")]
	SharedCosineCremad96x256CheckpointRoundtripV1,
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Input {
	pub session_id: String,
	pub capsule_sha256: String,
	pub compiler_attempt_id: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum Operation {
	#[serde(rename = "shared_cosine_checkpoint_prepare")]
	Prepare { source: Input },
	#[serde(rename = "shared_cosine_checkpoint_roundtrip")]
	Roundtrip {
		source: Input,
		expected_journal_id: String,
		expected_plan_sha256: String,
	},
	#[serde(rename = "shared_cosine_checkpoint_recover")]
	Recover {
		journal_id: String,
		expected_plan_sha256: String,
	},
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Params {
	pub profile: Profile,
	pub operation: Operation,
}

/// Current server-resolved identity. No deserialization or public construction.
pub(in crate::mcp) struct Authority {
	owner: String,
	credential_bound: bool,
	binding: Value,
}

impl Authority {
	fn current(owner: &str, credential_bound: bool) -> Result<Self> {
		let scope = super::super::Scope::current(owner)?;
		Ok(Self {
			owner: owner.into(),
			credential_bound,
			binding: json!({
				"schema":"hepta.shared-checkpoint.owner.v1",
				"owner_sha256":scope.owner_sha256,"policy_sha256":scope.policy_sha256,
				"credential_bound":credential_bound,"state":scope.state,"roots":scope.roots
			}),
		})
	}
	#[cfg(test)]
	pub(in crate::mcp) fn fixture_identity(owner: &str) -> Result<Self> {
		// Test-only private-owner continuity. This is not authenticated MCP transport evidence.
		Self::current(owner, false)
	}
	pub(in crate::mcp) fn binding(&self) -> &Value {
		&self.binding
	}
	pub(in crate::mcp) fn revalidate(&self) -> Result<()> {
		let current = Self::current(&self.owner, self.credential_bound)?;
		ensure!(
			current.binding == self.binding,
			"checkpoint trial unavailable or not authorized"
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
			"original source session no longer authorizes a new publication"
		);
		Ok(())
	}
	pub(in crate::mcp) async fn proposal(
		&self,
		input: &Input,
	) -> Result<super::shared_cosine_compile::CompletedProposal> {
		self.revalidate()?;
		ensure!(
			crate::mcp::weight_config::valid_sha256(&input.capsule_sha256)
				&& crate::mcp::weight_config::valid_sha256(&input.compiler_attempt_id),
			"exact source and completed compiler attempt required"
		);
		let result = super::shared_cosine_compile::checkpoint_proposal(
			input.session_id.clone(),
			input.capsule_sha256.clone(),
			&input.compiler_attempt_id,
			&self.owner,
			self.credential_bound,
		)
		.await?;
		self.revalidate_source(input).await?;
		Ok(result)
	}
}

pub(super) async fn run(
	params: Params,
	owner: &str,
	credential_bound: bool,
	admission: AdmissionPermit,
) -> Result<String> {
	serde_json::to_writer(&mut super::BoundedRequest(0), &params)?;
	let authority = Authority::current(owner, credential_bound)?;
	let value =
		cohort::shared_cosine_checkpoint::run(params.operation, authority, admission).await?;
	let encoded = serde_json::to_string(&value)?;
	let wire =
		rmcp::model::CallToolResult::success(vec![rmcp::model::ContentBlock::text(&encoded)]);
	ensure!(
		serde_json::to_vec(&wire)?.len() <= 60 * 1024,
		"checkpoint trial response exceeds fixed wire cap"
	);
	Ok(encoded)
}
