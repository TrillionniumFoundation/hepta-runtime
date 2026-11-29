// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Prepare-only admission of a fixed research capsule from an owned retained REA snapshot.
//! The receipt is metadata, never a weight-write, compiler-execution or model-adoption capability.

use anyhow::{ensure, Context, Result};
use rmcp::schemars;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::io::AsyncReadExt;

use super::super::hash;
#[cfg(unix)]
use crate::mcp::rea_files;
use crate::mcp::{runtime::effect_owner_fence::AdmissionPermit, weight_config};

#[path = "rea_model_session_shared_cosine_capsule.rs"]
pub(super) mod capsule;
pub(in crate::mcp) use capsule::{authenticate_checkpoint, function};

const MAX_CAPSULE_BYTES: u64 = 9 * 1024 * 1024;
const MEMBERS: [&str; 4] = ["parent_pt", "basis_npz", "candidate", "selection_json"];

#[derive(Clone, Copy, Debug, Deserialize, Serialize, schemars::JsonSchema)]
pub enum FixedProfile {
	#[serde(rename = "shared_cosine_cremad96x256_capsule_v1")]
	SharedCosineCremad96x256CapsuleV1,
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum Operation {
	/// Authenticate a retained fixed capsule only; no model execution, mutation or adoption.
	#[serde(rename = "shared_cosine_prepare")]
	Prepare {},
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Params {
	/// Existing four-tensor safetensors capsule session under the current owner and policy.
	pub session_id: String,
	/// Full retained capsule digest, not the raw contained PyTorch checkpoint digest.
	pub capsule_sha256: String,
	pub profile: FixedProfile,
	pub operation: Operation,
}

#[derive(Clone)]
struct Extent {
	offset: usize,
	length: usize,
}

fn member_extent(name: &str, row: &Value, snapshot_bytes: usize) -> Result<Extent> {
	let offset = usize::try_from(
		row["file_offset"]
			.as_u64()
			.context("capsule offset missing")?,
	)?;
	let length = usize::try_from(
		row["byte_length"]
			.as_u64()
			.context("capsule length missing")?,
	)?;
	let (dtype, shape, accepted) = match name {
		"parent_pt" => ("U8", json!([length.to_string()]), length == 3_286_207),
		"basis_npz" => (
			"U8",
			json!([length.to_string()]),
			(1..=4 * 1024 * 1024).contains(&length),
		),
		"candidate" => ("F32", json!(["96", "256"]), length == capsule::WEIGHT_BYTES),
		"selection_json" => (
			"U8",
			json!([length.to_string()]),
			(1..=64 * 1024).contains(&length),
		),
		_ => anyhow::bail!("unknown fixed capsule member"),
	};
	ensure!(
		accepted
			&& row["name"] == name
			&& row["dtype"] == dtype
			&& row["shape"] == shape
			&& row["storage_length_verified"] == true
			&& offset
				.checked_add(length)
				.is_some_and(|end| end <= snapshot_bytes),
		"fixed capsule actual tensor dtype, shape or extent differs"
	);
	Ok(Extent { offset, length })
}

fn check_extents(bytes: &[u8], extents: &[Extent]) -> Result<()> {
	ensure!(
		extents.len() == 4 && bytes.len() >= 8,
		"fixed capsule directory differs"
	);
	let header = usize::try_from(u64::from_le_bytes(bytes[..8].try_into()?))?;
	ensure!(
		(1..=16 * 1024).contains(&header),
		"fixed capsule header exceeds its closed cap"
	);
	let start = header.checked_add(8).context("capsule header overflow")?;
	let directory = crate::mcp::rea_evidence::parse_unique_json(
		bytes
			.get(8..start)
			.context("capsule header extent differs")?,
	)?;
	let entries = directory
		.as_object()
		.context("fixed capsule header must be an object")?;
	ensure!(
		entries.len() == 4 && MEMBERS.iter().all(|name| entries.contains_key(*name)),
		"fixed capsule allows only its four named tensors and no metadata"
	);
	let mut ordered = extents.to_vec();
	ordered.sort_by_key(|extent| extent.offset);
	let mut expected = start;
	for extent in ordered {
		ensure!(
			extent.offset == expected,
			"capsule tensor overlap, gap or header alias"
		);
		expected = expected
			.checked_add(extent.length)
			.context("capsule extent overflow")?;
	}
	ensure!(
		expected == bytes.len(),
		"capsule contains unindexed or missing payload bytes"
	);
	Ok(())
}

fn implementation() -> String {
	let source = [
		include_bytes!("rea_model_session_shared_cosine.rs").as_slice(),
		include_bytes!("rea_model_session_shared_cosine_capsule.rs").as_slice(),
		include_bytes!("weight_norm_shared_cosine.rs").as_slice(),
		include_bytes!("weight_norm.rs").as_slice(),
		include_bytes!("rea_model_session.rs").as_slice(),
		include_bytes!("rea_model_session_store.rs").as_slice(),
	];
	hash(
		&source
			.iter()
			.flat_map(|part| hash(part).into_bytes())
			.collect::<Vec<_>>(),
	)
}

async fn prepare(params: &Params, owner: &str, credential_bound: bool) -> Result<Value> {
	ensure!(
		weight_config::valid_sha256(&params.capsule_sha256),
		"full capsule SHA-256 required"
	);
	let scope = super::super::Scope::current(owner)?;
	let (directory, saved) = super::super::load(&scope, &params.session_id).await?;
	ensure!(
		saved.source_sha256 == params.capsule_sha256
			&& (8..=MAX_CAPSULE_BYTES).contains(&saved.byte_length)
			&& saved.tensor_count == 4
			&& saved.metadata_count == 0
			&& saved.summary["format"] == "safetensors",
		"owned session is not the fixed four-tensor safetensors research capsule"
	);
	let length = usize::try_from(saved.byte_length)?;
	let mut extents = Vec::with_capacity(4);
	for name in MEMBERS {
		let row = super::super::index::tensor(&directory, &saved, name).await?;
		extents.push(member_extent(name, &row, length)?);
	}
	let mut snapshot = super::super::snapshot_file(&directory, &saved).await?;
	#[cfg(unix)]
	let before = snapshot.metadata().await?;
	let mut bytes = vec![0; length];
	snapshot.read_exact(&mut bytes).await?;
	#[cfg(unix)]
	rea_files::ensure_unchanged(&before, &snapshot.metadata().await?)?;
	ensure!(
		hash(&bytes) == saved.source_sha256,
		"retained complete capsule digest differs"
	);
	check_extents(&bytes, &extents)?;
	let part = |index: usize| -> Result<&[u8]> {
		let extent = &extents[index];
		bytes
			.get(extent.offset..extent.offset + extent.length)
			.context("fixed capsule member exceeds retained bytes")
	};
	let proposal = capsule::verify(capsule::Parts {
		parent_pt: part(0)?,
		basis_npz: part(1)?,
		candidate: part(2)?,
		selection_json: part(3)?,
	})?;
	// No source pathname is reopened. Revalidation uses the same retained ID under current policy.
	let current = super::super::Scope::current(owner)?;
	let (_, again) = super::super::load(&current, &params.session_id).await?;
	ensure!(
		again.owner_sha256 == saved.owner_sha256
			&& again.policy_sha256 == saved.policy_sha256
			&& again.source_sha256 == saved.source_sha256
			&& again.byte_length == saved.byte_length,
		"capsule owner, policy or immutable snapshot binding changed"
	);
	let binding = json!({
		"schema":"hepta.rea.shared-cosine-source-binding.v1",
		"session_id":params.session_id,
		"owner_sha256":saved.owner_sha256,
		"policy_sha256":saved.policy_sha256,
		"credential_bound":credential_bound,
		"capsule_sha256":saved.source_sha256,
		"profile":params.profile,
		"implementation_sha256":implementation(),
		"implementation_hash_scope":"six_profile_source_fragments_not_complete_runtime_or_executable",
		"proposal":proposal
	});
	let binding_sha = hash(&serde_json::to_vec(&binding)?);
	Ok(json!({
		"schema":"hepta.rea.shared-cosine-prepare.v1",
		"admission_binding_sha256":binding_sha,
		"binding":binding,
		"admission_only":true,
		"timeout_semantics":"cooperative_async_deadline_with_fixed_synchronous_input_bounds",
		"source":"retained_server_owned_snapshot",
		"original_source_opened":false,
		"selection_semantics_verified":false,
		"compiler_execution_authenticated":false,
		"quality_gate_verified":false,
		"weight_write_authority":false,
		"model_artifact_published":false,
		"journal_published":false,
		"model_forwards":0,
		"gradient_evaluations":0,
		"optimizer_updates":0,
		"generic_edit_cap_unchanged":1024,
		"request_cap_bytes_unchanged":1024*1024,
		"accepted_for_activation":false,
		"production_eligible":false,
		"promotion":false
	}))
}

pub(super) async fn run(
	params: Params,
	owner: &str,
	credential_bound: bool,
	admission: AdmissionPermit,
) -> Result<String> {
	serde_json::to_writer(&mut super::BoundedRequest(0), &params)?;
	let _admission = admission;
	let Operation::Prepare {} = &params.operation;
	let report = tokio::time::timeout(
		Duration::from_secs(60),
		prepare(&params, owner, credential_bound),
	)
	.await
	.context(
		"fixed shared-cosine source admission exceeded sixty seconds; no model effect requested",
	)??;
	let text = serde_json::to_string(&report)?;
	let wire = rmcp::model::CallToolResult::success(vec![rmcp::model::ContentBlock::text(&text)]);
	ensure!(
		serde_json::to_vec(&wire)?.len() <= 60 * 1024,
		"shared-cosine admission receipt exceeds wire cap"
	);
	Ok(text)
}

#[cfg(all(test, target_os = "linux"))]
#[path = "rea_model_session_shared_cosine_tests.rs"]
mod tests;
