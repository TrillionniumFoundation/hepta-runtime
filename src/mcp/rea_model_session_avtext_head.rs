// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Independent closed AVText projection-head authority under an existing REA session.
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
	#[serde(rename = "avtext_projection_head24576_v1")]
	AvtextProjectionHead24576V1,
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Input {
	/// Confined immutable data packet only; never a parameter or executable path.
	pub packet_path: String,
	/// Complete fixed packet, including source, original cohort and golden score identities.
	pub packet_sha256: String,
	/// Exact L2 bound for the single original selected head; never a different candidate.
	pub maximum_update_l2_norm: f64,
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Operation {
	/// Bind the sole original selected head and fixed cached inputs, with zero forwards.
	#[serde(rename = "avtext_head_compile")]
	Compile { request: Box<Input> },
	/// Return the exact plan commitment without a journal or model artifact publication.
	#[serde(rename = "avtext_head_prepare")]
	Prepare { request: Box<Input> },
	/// Three nonreplayable fixed cached-score phases; publish a candidate, verify, then restore the full function.
	#[serde(rename = "avtext_head_roundtrip")]
	Roundtrip {
		request: Box<Input>,
		expected_journal_id: String,
	},
	/// Restore only the original plan's complete parent bytes and cached-function contract.
	#[serde(rename = "avtext_head_recover")]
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
				&& saved.byte_length == 3_262_764,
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
			!input.packet_path.is_empty()
				&& input.packet_path.len() <= 4096
				&& !input.packet_path.contains('\0')
				&& std::path::Path::new(&input.packet_path).is_absolute()
				&& !std::path::Path::new(&input.packet_path)
					.components()
					.any(|part| matches!(part, std::path::Component::ParentDir))
				&& weight_config::valid_sha256(&input.packet_sha256)
				&& input.maximum_update_l2_norm.is_finite()
				&& input.maximum_update_l2_norm >= 0.0,
			"fixed head input path, complete packet identity or exact radius differs"
		);
		Ok(())
	}
}

async fn admit(params: &Params, owner: &str, credential_bound: bool) -> Result<Authority> {
	ensure!(
		params.parent_sha256 == "255031c5ddab84733967a3dc595c6075dbfce0e4b1f912e50e03b311c466b94b",
		"complete AVText parent digest required"
	);
	let scope = super::super::Scope::current(owner)?;
	let (directory, saved) = super::super::load(&scope, &params.session_id).await?;
	ensure!(
		saved.source_sha256 == params.parent_sha256
			&& saved.tensor_count == 126
			&& saved.byte_length == 3_262_764,
		"fixed 126-tensor source authority differs"
	);
	let row = super::super::index::tensor(&directory, &saved, "out.1.weight").await?;
	ensure!(
		row["name"] == "out.1.weight"
			&& row["dtype"] == "F32"
			&& row["shape"] == json!(["256", "96"])
			&& row["byte_length"].as_u64() == Some(98_304)
			&& row["storage_length_verified"] == true,
		"projection head differs from the authenticated REA tensor index"
	);
	Ok(Authority {
		schema: "hepta.rea.avtext-head-authority.v1",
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
			cohort::avtext_head::prepare(*request, authority).await?
		}
		Operation::Roundtrip {
			request,
			expected_journal_id,
		} => {
			ensure!(
				weight_config::valid_sha256(&expected_journal_id),
				"original AVText plan journal required"
			);
			cohort::avtext_head::roundtrip(*request, expected_journal_id, authority, admission)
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
			cohort::avtext_head::recover(journal_id, expected_plan_sha256, authority, admission)
				.await?
		}
	};
	let text = serde_json::to_string(
		&json!({"schema":"hepta.rea.session-avtext-head.v1", "session_id":params.session_id,
		"session_authority_sha256":authority_sha,"fixed_scope":"avtext_projection_head24576_v1","result":result,
		"production_eligible":false,"accepted_for_activation":false,"generic_edit_cap_unchanged":1024,
		"global_ndu_optimality_verified":false,"new_encoder_evaluation_verified":false,"new_blind_holdout":false,
		"automatic_retry":false,"background_crash_recovery":false}),
	)?;
	let wire = rmcp::model::CallToolResult::success(vec![rmcp::model::ContentBlock::text(&text)]);
	ensure!(
		serde_json::to_vec(&wire)?.len() <= 60 * 1024,
		"bounded AVText receipt exceeded wire cap"
	);
	Ok(text)
}
