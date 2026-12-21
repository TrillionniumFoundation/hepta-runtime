// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Additive, read-only complete-member projection for an existing cohort artifact.
//! The original EvaluationSubject and its v1 entry point stay unchanged.
//! No transaction, journal update, model execution or production admission occurs.

use super::*;

/// Read a retained artifact from the installed owner; no caller-selected path.
#[derive(Clone, Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SubjectParams {
	pub artifact_id: String,
}

/// Bounded MCP projection through the same complete readback path.
pub async fn complete_subject_json(params: SubjectParams) -> Result<String> {
	let subject = complete_subject(&params.artifact_id).await?;
	let result = serde_json::to_string(&subject)?;
	if result.len() > crate::utils::truncation::MAX_RESULT_BYTES {
		bail!("complete cohort subject exceeds the MCP result limit");
	}
	Ok(result)
}

#[derive(Clone, Debug, Serialize)]
pub struct CompleteElement {
	pub index: u64,
	pub file_offset: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct CompleteMember {
	pub tensor_name: String,
	pub dtype: String,
	/// Match the native reader's exact decimal dimension encoding.
	pub shape_decimal: Vec<String>,
	pub tensor_file_offset: u64,
	pub tensor_byte_length: u64,
	pub source_size_bytes: u64,
	pub maximum_update_l2_norm: f64,
	pub requested_indices: Vec<u64>,
	pub verified_elements: Vec<CompleteElement>,
}

/// This schema nests, rather than replaces, the original v1 subject. The
/// accompanying source/build receipt identifies this new evaluation code;
/// the subject's original five model/request identities are never rewritten.
#[derive(Clone, Debug, Serialize)]
pub struct CompleteEvaluationSubject {
	pub schema: &'static str,
	pub subject: EvaluationSubject,
	pub members: Vec<CompleteMember>,
	/// Commits to all complete request edits and saved changes, including words.
	pub complete_member_manifest_sha256: String,
	/// Reconstructed by the existing streaming transform with output=None.
	pub reconstructed_source_sha256: String,
	pub behavior_evaluated: bool,
	pub scope_admitted: bool,
	pub production_eligible: bool,
}

pub(super) fn validate_member_sets(saved: &CohortManifest) -> Result<()> {
	let requested: BTreeSet<_> = saved
		.request
		.members
		.iter()
		.map(|member| member.tensor_name.as_str())
		.collect();
	let patched: BTreeSet<_> = saved
		.patches
		.iter()
		.map(|patch| patch.tensor_name.as_str())
		.collect();
	let edits: usize = saved
		.request
		.members
		.iter()
		.map(|member| member.edits.len())
		.sum();
	if !(1..=MAX_MEMBERS).contains(&requested.len())
		|| requested.len() != saved.request.members.len()
		|| patched.len() != saved.patches.len()
		|| requested != patched
		|| !(1..=MAX_EDITS).contains(&edits)
		|| saved.member_budgets.len() != saved.request.members.len()
	{
		bail!("complete evaluation requires the exact unique owner member set");
	}
	Ok(())
}

async fn project_members(
	saved: &CohortManifest,
	file: &mut tokio::fs::File,
) -> Result<Vec<CompleteMember>> {
	validate_member_sets(saved)?;
	let mut members = Vec::with_capacity(saved.request.members.len());
	for member in &saved.request.members {
		let patch = saved
			.patches
			.iter()
			.find(|patch| patch.tensor_name == member.tensor_name)
			.ok_or_else(|| anyhow!("complete evaluation is missing an owner patch"))?;
		let report =
			super::super::super::rea_model::inspect_tensor_descriptor(file, &member.tensor_name)
				.await?;
		// prepare validates the request and retained header/extent only. It
		// never opens request.path or edits a file. The streaming inverse below
		// checks actual target words and the original full source commitment.
		let expected = weight_tensor::prepare(
			&PatchTensorParams {
				path: saved.request.path.clone(),
				expected_sha256: saved.request.expected_sha256.clone(),
				tensor_name: member.tensor_name.clone(),
				edits: member.edits.clone(),
			},
			&report,
		)?;
		if &expected != patch {
			bail!("complete evaluation request edits differ from saved descriptor or changes");
		}
		let shape_decimal: Vec<String> =
			serde_json::from_value(report["result"]["tensor"]["shape"].clone())
				.context("complete evaluation requires the native exact tensor shape")?;
		members.push(CompleteMember {
			tensor_name: member.tensor_name.clone(),
			dtype: patch.dtype.clone(),
			shape_decimal,
			tensor_file_offset: patch.tensor_file_offset,
			tensor_byte_length: patch.tensor_byte_length,
			source_size_bytes: patch.source_size_bytes,
			maximum_update_l2_norm: member.maximum_update_l2_norm,
			requested_indices: expected.changes.iter().map(|change| change.index).collect(),
			verified_elements: expected
				.changes
				.iter()
				.map(|change| CompleteElement {
					index: change.index,
					file_offset: change.file_offset,
				})
				.collect(),
		});
	}
	members.sort_by(|left, right| left.tensor_name.cmp(&right.tensor_name));
	Ok(members)
}

pub(super) async fn complete_with_state(
	id: &str,
	state: &Path,
) -> Result<CompleteEvaluationSubject> {
	// Preserve and execute the original bounded readback-qualified v1 path.
	let subject = evaluation_subject_with_state(id, state).await?;
	let root = state.join("weight-artifacts-v1");
	let saved = read_cohort(&root, id).await?;
	if subject.artifact_id != saved.artifact_id
		|| subject.request_id != saved.request.request_id
		|| subject.source_sha256 != saved.request.expected_sha256
		|| subject.target_sha256 != saved.target_sha256
		|| subject.source_size_bytes != saved.source_size_bytes
		|| serde_json::to_value(&subject.identity)?
			!= serde_json::to_value(&saved.request.identity)?
		|| subject.restoration_of != saved.parent_artifact_id
		|| subject.restored_source_sha256 != saved.restored_source_sha256
	{
		bail!("complete evaluation owner changed between verified readbacks");
	}
	let (mut file, before, pinned_sha) = open_pinned(id, state).await?;
	if pinned_sha != subject.target_sha256 || before.len() != subject.source_size_bytes {
		bail!("complete evaluation retained target differs from its subject");
	}
	let members = project_members(&saved, &mut file).await?;
	let complete_member_manifest_sha256 = digest(&serde_json::to_vec(&json!({
		"schema":"hepta.weight.complete-member-manifest.v1",
		"request_members":&saved.request.members,
		"saved_patches":&saved.patches
	}))?);
	let mut inverse = combined_changes(&saved.patches)?;
	for change in &mut inverse {
		std::mem::swap(&mut change.expected_hex, &mut change.replacement_hex);
	}
	// The original streaming verifier consumes no output file. This creates
	// neither a candidate nor a restored artifact and dispatches no transaction.
	let (retained_sha, reconstructed_source_sha256, changed_bytes) =
		transform_changes(&mut file, None, &inverse, before.len()).await?;
	unchanged(&before, &file.metadata().await?)?;
	if retained_sha != subject.target_sha256
		|| reconstructed_source_sha256 != subject.source_sha256
		|| changed_bytes != saved.changed_bytes
	{
		bail!("complete evaluation inverse does not match the original source commitment");
	}
	Ok(CompleteEvaluationSubject {
		schema: "hepta.weight.cohort-complete-evaluation-subject.v1",
		subject,
		members,
		complete_member_manifest_sha256,
		reconstructed_source_sha256,
		behavior_evaluated: false,
		scope_admitted: false,
		production_eligible: false,
	})
}

/// Explicit opt-in read-only interface. Existing v1 callers keep their wire
/// schema; configured owner state remains the sole public state source.
pub async fn complete_subject(id: &str) -> Result<CompleteEvaluationSubject> {
	let state = &super::super::super::runtime::runtime_config()?.state_dir;
	complete_with_state(id, state).await
}

#[cfg(all(test, target_os = "linux"))]
#[path = "weight_artifact_evaluation_tests.rs"]
mod tests;
