// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Independent closed AVText source-derived authority under an existing REA session.
//! This does not expand the generic tensor editor or grant arbitrary multi-tensor writes.

use anyhow::{ensure, Context, Result};
use rmcp::schemars;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

use crate::mcp::{
	runtime::effect_owner_fence::AdmissionPermit, weight_artifact::cohort, weight_config,
};

#[derive(Clone, Copy, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FixedProfile {
	AvtextLookupTextFlowFold19008V1,
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Input {
	/// Exactly 864 little-endian u16 tokens from the fixed qualified 72-by-12 text cohort.
	pub token_u16_hex: String,
	/// Exact L2 bound for the fixed derived program. This never permits a different delta.
	pub maximum_update_l2_norm: f64,
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Operation {
	/// Derive the sole fixed flow-fold program from all original tensor words, with zero forwards.
	#[serde(rename = "avtext_derived_compile")]
	Compile { request: Box<Input> },
	/// Return the exact plan commitment without a journal or model artifact publication.
	#[serde(rename = "avtext_derived_prepare")]
	Prepare { request: Box<Input> },
	/// Three nonreplayable full text phases; publish a candidate, verify, then restore the full function.
	#[serde(rename = "avtext_derived_roundtrip")]
	Roundtrip {
		request: Box<Input>,
		expected_journal_id: String,
	},
	/// Restore only the original plan's retained words, graph, route and reset contract.
	#[serde(rename = "avtext_derived_recover")]
	Recover {
		journal_id: String,
		expected_plan_sha256: String,
	},
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Params {
	pub session_id: String,
	pub parent_sha256: String,
	pub profile: FixedProfile,
	pub operation: Operation,
}

#[derive(Clone, Serialize)]
pub(in crate::mcp) struct Authority {
	schema: &'static str,
	session_id: String,
	owner_sha256: String,
	policy_sha256: String,
	credential_bound: bool,
	parent_sha256: String,
	source_path: String,
	fixed_profile: FixedProfile,
	#[serde(skip)]
	lease: Arc<super::Lease>,
}

impl Authority {
	pub(in crate::mcp) async fn revalidate(&self) -> Result<()> {
		let scope = super::super::Scope::current(&self.lease.owner)?;
		let (_, saved) = super::super::load(&scope, &self.session_id).await?;
		ensure!(
			saved.owner_sha256 == self.owner_sha256
				&& saved.policy_sha256 == self.policy_sha256
				&& saved.source_sha256 == self.parent_sha256
				&& saved.source_path == self.source_path
				&& saved.tensor_count == 126
				&& (8..=3_400_000).contains(&saved.byte_length),
			"fixed AVText session authority was revoked or changed"
		);
		Ok(())
	}
	pub(in crate::mcp) fn parent_sha256(&self) -> &str {
		&self.parent_sha256
	}
	pub(in crate::mcp) fn source_path(&self) -> &str {
		&self.source_path
	}
	pub(in crate::mcp) fn binding(&self) -> Result<Value> {
		Ok(serde_json::to_value(self)?)
	}
	pub(in crate::mcp) fn authorize(&self, input: &Input) -> Result<()> {
		ensure!(
			input.token_u16_hex.len() == 3456
				&& input
					.token_u16_hex
					.bytes()
					.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
				&& input.maximum_update_l2_norm.is_finite()
				&& input.maximum_update_l2_norm >= 0.0,
			"fixed AVText token extent or derived norm budget differs"
		);
		Ok(())
	}
}

async fn admit(params: &Params, owner: &str, credential_bound: bool) -> Result<Authority> {
	ensure!(
		weight_config::valid_sha256(&params.parent_sha256),
		"complete AVText parent digest required"
	);
	let scope = super::super::Scope::current(owner)?;
	let (directory, saved) = super::super::load(&scope, &params.session_id).await?;
	ensure!(
		saved.source_sha256 == params.parent_sha256
			&& saved.tensor_count == 126
			&& (8..=3_400_000).contains(&saved.byte_length),
		"fixed 126-tensor source authority differs"
	);
	for layer in 0..6 {
		for (suffix, shape, bytes) in [
			("read.weight", vec!["96", "80"], 30_720),
			("output.bias", vec!["96"], 384),
		] {
			let name = format!("mixer.{layer}.{suffix}");
			let row = super::super::index::tensor(&directory, &saved, &name).await?;
			ensure!(
				row["name"] == name
					&& row["dtype"] == "F32"
					&& row["shape"] == json!(shape)
					&& row["byte_length"].as_u64() == Some(bytes)
					&& row["storage_length_verified"] == true,
				"derived AVText tensor differs from authenticated REA index"
			);
		}
	}
	Ok(Authority {
		schema: "hepta.rea.avtext-derived-authority.v1",
		session_id: params.session_id.clone(),
		owner_sha256: saved.owner_sha256,
		policy_sha256: saved.policy_sha256,
		credential_bound,
		parent_sha256: saved.source_sha256,
		source_path: saved.source_path,
		fixed_profile: params.profile,
		lease: Arc::new(super::Lease {
			owner: owner.into(),
		}),
	})
}

pub(super) async fn run(
	params: Params,
	owner: &str,
	credential_bound: bool,
	admission: AdmissionPermit,
) -> Result<String> {
	serde_json::to_writer(&mut super::BoundedRequest(0), &params)?;
	let authority = tokio::time::timeout(
		Duration::from_secs(60),
		admit(&params, owner, credential_bound),
	)
	.await
	.context("fixed AVText session admission deadline")??;
	let authority_sha = super::super::hash(&serde_json::to_vec(&authority)?);
	let result = match params.operation {
		Operation::Compile { request } | Operation::Prepare { request } => {
			let _admission = admission;
			cohort::avtext_derived::prepare(*request, authority).await?
		}
		Operation::Roundtrip {
			request,
			expected_journal_id,
		} => {
			ensure!(
				weight_config::valid_sha256(&expected_journal_id),
				"original AVText plan journal required"
			);
			cohort::avtext_derived::roundtrip(*request, expected_journal_id, authority, admission)
				.await?
		}
		Operation::Recover {
			journal_id,
			expected_plan_sha256,
		} => {
			ensure!(
				weight_config::valid_sha256(&journal_id)
					&& weight_config::valid_sha256(&expected_plan_sha256),
				"original AVText journal and complete plan required"
			);
			cohort::avtext_derived::recover(journal_id, expected_plan_sha256, authority, admission)
				.await?
		}
	};
	let text = serde_json::to_string(
		&json!({"schema":"hepta.rea.session-avtext-derived.v1", "session_id":params.session_id,
		"session_authority_sha256":authority_sha,"fixed_scope":"avtext_lookup_text_flow_fold19008_v1","result":result,
		"production_eligible":false,"accepted_for_activation":false,"generic_edit_cap_unchanged":1024,
		"global_ndu_optimality_verified":false,"new_prediction_capability_verified":false,
		"automatic_retry":false,"background_crash_recovery":false}),
	)?;
	let wire = rmcp::model::CallToolResult::success(vec![rmcp::model::ContentBlock::text(&text)]);
	ensure!(
		serde_json::to_vec(&wire)?.len() <= 60 * 1024,
		"bounded AVText receipt exceeded wire cap"
	);
	Ok(text)
}
