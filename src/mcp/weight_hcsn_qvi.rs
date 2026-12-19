// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Closed HCSNQ001 format admission inside the original cohort owner.
//!
//! The byte-exact upstream codec remains the authority for all 1526 bytes.
//! This module has no store, loader, publication, model activation or forward
//! evaluation. It admits only the 90 native readout words of one fixed family.

use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::super::weight_tensor::{self, ByteChange};
use super::{Identity, Member, PatchParams, TensorPatch, TrainingContract};

// Exact upstream vendoring: do not format or prune its unselected forward API.
#[allow(dead_code)]
#[rustfmt::skip]
#[path = "weight_hcsn_qvi_codec.rs"]
mod codec;
#[path = "weight_norm_f64.rs"]
mod norm;

pub(super) const MODEL_BYTES: usize = 1526;
pub(super) const PROTECTED_BYTES: usize = 806;
pub(super) const MODEL_NAME: &str = "model.hcsnq";
pub(super) const TENSOR_NAME: &str = "hcsn_qvi.parameters";
const CODEC_SHA: &str = "dd67a32894130ac8ea3eac4e6252ba662015fcd0bce209b972b763ed056fed28";
const MAP_PROFILE: &str = "hepta.hcsn-qvi.native-map.v2.HCSNQ001.166xf64le.header198.protected0-75.weight76+10*f+o.bias156+o.readout76-165";
const ARITHMETIC_PROFILE: &str =
	"hepta.hcsn-qvi.readout.v1.HCSNQ001.8x10.feature-major.f64.bias-first.separate-products";

fn sha(bytes: &[u8]) -> String {
	super::super::hex(&Sha256::digest(bytes))
}

/// Derived only from complete decoded source/candidate bytes, never supplied
/// as a replacement for the original codec or full source compare.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Descriptor {
	schema: String,
	codec_sha256: String,
	state_schema_sha256: String,
	tensor_map_sha256: String,
	decoder_arithmetic_sha256: String,
	objective_sha256: String,
	protected_prefix_sha256: String,
	anchor_sha256: String,
	candidate_sha256: String,
	model_bytes: usize,
	protected_bytes: usize,
	editable_parameter_indices: [usize; 2],
}

pub(super) struct Prepared {
	pub patch: TensorPatch,
	pub member_budget: Value,
	pub global_budget: Value,
	pub descriptor: Descriptor,
}

fn validate_identity(identity: &Identity) -> Result<()> {
	if identity.code_sha256 != CODEC_SHA
		|| identity.tensor_map_sha256 != sha(MAP_PROFILE.as_bytes())
		|| identity.objective_sha256 != sha(codec::OBJECTIVE_PROFILE.as_bytes())
		|| sha(include_bytes!("weight_hcsn_qvi_codec.rs")) != CODEC_SHA
	{
		bail!("HCSNQ001 requires its exact unchanged native codec, map and ten-logit objective");
	}
	Ok(())
}

pub(super) fn validate_request(params: &PatchParams) -> Result<()> {
	validate_identity(&params.identity)?;
	if !matches!(params.training, TrainingContract::InferenceOnly)
		|| params.members.len() != 1
		|| params.members[0].tensor_name != TENSOR_NAME
		|| !(1..=90).contains(&params.members[0].edits.len())
	{
		bail!("HCSNQ001 admits one inference-only native 90-word readout slice");
	}
	let mut indices = std::collections::BTreeSet::new();
	for edit in &params.members[0].edits {
		if !(76..166).contains(&edit.index) || !indices.insert(edit.index) {
			bail!("HCSNQ001 edit is protected, repeated or outside native parameter indices");
		}
		for bytes in [&edit.expected_hex, &edit.replacement_hex] {
			let value = f64::from_le_bytes(word(bytes)?);
			if !value.is_finite() {
				bail!("HCSNQ001 readout edits require finite native F64 words");
			}
		}
	}
	Ok(())
}

fn word(text: &str) -> Result<[u8; 8]> {
	weight_tensor::unhex_f64(text)?
		.try_into()
		.map_err(|_| anyhow!("HCSNQ001 requires complete eight-byte words"))
}

fn decode_exact(bytes: &[u8]) -> Result<codec::Model> {
	let model = codec::Model::decode(bytes)?;
	if model.encode() != bytes {
		bail!("HCSNQ001 codec does not roundtrip the entire native checkpoint");
	}
	Ok(model)
}

fn descriptor(source: &[u8], candidate: &[u8]) -> Descriptor {
	Descriptor {
		schema: "hepta.weight.hcsn-qvi-native-layout.v2".into(),
		codec_sha256: CODEC_SHA.into(),
		state_schema_sha256: sha(codec::SCHEMA_PROFILE.as_bytes()),
		tensor_map_sha256: sha(MAP_PROFILE.as_bytes()),
		decoder_arithmetic_sha256: sha(ARITHMETIC_PROFILE.as_bytes()),
		objective_sha256: sha(codec::OBJECTIVE_PROFILE.as_bytes()),
		protected_prefix_sha256: sha(&source[..PROTECTED_BYTES]),
		anchor_sha256: sha(source),
		candidate_sha256: sha(candidate),
		model_bytes: MODEL_BYTES,
		protected_bytes: PROTECTED_BYTES,
		editable_parameter_indices: [76, 165],
	}
}

fn changes(source: &[u8], member: &Member) -> Result<Vec<ByteChange>> {
	let mut edits = member.edits.clone();
	edits.sort_by_key(|edit| edit.index);
	let mut result = Vec::with_capacity(edits.len());
	for edit in edits {
		let offset = 198 + 8 * edit.index as usize;
		if source.get(offset..offset + 8) != Some(word(&edit.expected_hex)?.as_slice()) {
			bail!(
				"HCSNQ001 exact expected word differs at native parameter {}",
				edit.index
			);
		}
		result.push(ByteChange {
			index: edit.index,
			file_offset: offset as u64,
			expected_hex: edit.expected_hex,
			replacement_hex: edit.replacement_hex,
		});
	}
	Ok(result)
}

pub(super) fn prepare(source: &[u8], params: &PatchParams) -> Result<Prepared> {
	validate_request(params)?;
	if source.len() != MODEL_BYTES || sha(source) != params.expected_sha256 {
		bail!("HCSNQ001 complete frozen source identity differs");
	}
	let before = decode_exact(source)?;
	let changes = changes(source, &params.members[0])?;
	let mut candidate = source.to_vec();
	for change in &changes {
		let at = change.file_offset as usize;
		candidate[at..at + 8].copy_from_slice(&word(&change.replacement_hex)?);
	}
	if candidate[..PROTECTED_BYTES] != source[..PROTECTED_BYTES] {
		bail!("HCSNQ001 protected header or trunk changed");
	}
	let after = decode_exact(&candidate)?;
	// Check every represented native parameter against the complete frozen
	// checkpoint. Protected/unedited zero differences are included explicitly.
	let pairs: Vec<_> = before
		.parameters()
		.iter()
		.copied()
		.zip(after.parameters().iter().copied())
		.collect();
	let member_budget = norm::check_pairs(
		pairs.iter().copied(),
		params.members[0].maximum_update_l2_norm,
	)?;
	let global_budget = norm::check_pairs(pairs, params.maximum_update_l2_norm)?;
	if !member_budget.within_budget || !global_budget.within_budget {
		bail!("HCSNQ001 exceeds its exact F64 budget against the full pinned anchor");
	}
	Ok(Prepared {
		patch: TensorPatch {
			tensor_name: TENSOR_NAME.into(),
			dtype: "F64".into(),
			tensor_file_offset: 198,
			tensor_byte_length: 166 * 8,
			source_size_bytes: MODEL_BYTES as u64,
			changes,
		},
		member_budget: serde_json::to_value(member_budget)?,
		global_budget: serde_json::to_value(global_budget)?,
		descriptor: descriptor(source, &candidate),
	})
}

pub(super) fn verify_retained(
	candidate: &[u8],
	params: &PatchParams,
	expected: &Descriptor,
	patches: &[TensorPatch],
	member_budgets: &[Value],
	global_budget: &Value,
) -> Result<()> {
	validate_request(params)?;
	if candidate.len() != MODEL_BYTES {
		bail!("retained HCSNQ001 checkpoint has a different complete extent");
	}
	let mut source = candidate.to_vec();
	for edit in &params.members[0].edits {
		let at = 198 + 8 * edit.index as usize;
		if candidate[at..at + 8] != word(&edit.replacement_hex)? {
			bail!("retained HCSNQ001 candidate word differs from its original request");
		}
		source[at..at + 8].copy_from_slice(&word(&edit.expected_hex)?);
	}
	let prepared = prepare(&source, params)?;
	if prepared.descriptor != *expected
		|| patches != [prepared.patch]
		|| member_budgets != [prepared.member_budget]
		|| global_budget != &prepared.global_budget
		|| sha(candidate) != expected.candidate_sha256
	{
		bail!("retained HCSNQ001 manifest differs from exact inverse reconstruction");
	}
	Ok(())
}

#[cfg(test)]
pub(super) fn test_parameters(source: &[u8], path: &std::path::Path) -> PatchParams {
	let before: [u8; 8] = source[198 + 8 * 156..198 + 8 * 157].try_into().unwrap();
	let value = f64::from_le_bytes(before);
	let after = if value == 0.0 { 1.0_f64 } else { 0.0_f64 };
	PatchParams {
		request_id: "01".repeat(32),
		path: path.to_string_lossy().into_owned(),
		expected_sha256: sha(source),
		identity: Identity {
			code_sha256: CODEC_SHA.into(),
			tensor_map_sha256: sha(MAP_PROFILE.as_bytes()),
			data_manifest_sha256: "04".repeat(32),
			objective_sha256: sha(codec::OBJECTIVE_PROFILE.as_bytes()),
			dependency_manifest_sha256: "06".repeat(32),
		},
		members: vec![Member {
			tensor_name: TENSOR_NAME.into(),
			edits: vec![weight_tensor::ExactElementEdit {
				index: 156,
				expected_hex: super::super::hex(&before),
				replacement_hex: super::super::hex(&after.to_le_bytes()),
			}],
			maximum_update_l2_norm: f64::MAX,
		}],
		maximum_update_l2_norm: f64::MAX,
		training: TrainingContract::InferenceOnly,
	}
}

#[cfg(test)]
#[path = "weight_hcsn_qvi_tests.rs"]
mod tests;
