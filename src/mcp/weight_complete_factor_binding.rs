// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Complete immutable checkpoint bytes and explicit factor pairing to WLN1.
//!
//! This pure adapter closes a data-input gap only. It reuses the original
//! complete-directory parser and exact element-edit preparer. It has no file,
//! provider, owner, lease, intent, publication or native-execution operation.
//! A caller's PatchParams and semantic description are data, not proof that an
//! original owner admitted them. Original flat budgets, rank/L0/protection,
//! quality and complete rollback requirements remain separate and mandatory.
//!
//! Only one explicitly paired A/B group is covered. Every declared cohort edit
//! must belong to that pair; unrelated members cannot be silently omitted from
//! an effective-norm input. Unedited factor words are read from the complete
//! source, never padded with zero. Raw-product semantics are explicit and do
//! not prove that tensor names represent a model's actual scaled LoRA operator.
//! The derived candidate hash is not an observation of a published artifact.

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

use crate::mcp::weight_artifact::cohort::{PatchParams, TrainingContract};
use crate::mcp::weight_effective_lora_wire::{
	AbsoluteSquaredCap, Dimensions, EndpointF32Le, PreparedRequest,
};
use crate::mcp::{weight_config, weight_norm, weight_tensor};

const MAX_SOURCE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_MEMBERS: usize = 32;
const MAX_EDITS: usize = 1024;
const MAX_REQUEST_BYTES: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FactorLayout {
	#[serde(rename = "row_major_a_r_d_b_m_r")]
	RowMajor,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProductScaling {
	ExactRealUnscaledProduct,
}

/// A closed, explicit declaration. Its digest binds the caller's statement;
/// it does not prove the external semantic source, checkpoint lineage or owner.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PairingDescription {
	pub a_tensor: String,
	pub b_tensor: String,
	pub output_rows: u32,
	pub input_columns: u32,
	pub nominal_endpoint_rank: u32,
	pub layout: FactorLayout,
	pub scaling: ProductScaling,
	pub declared_semantics_sha256: String,
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BindingScope {
	InputBytesOnly,
}

#[derive(Clone, Debug, Serialize)]
pub struct FactorEndpointBinding {
	role: &'static str,
	tensor_name: String,
	dtype: &'static str,
	order: &'static str,
	shape: [u32; 2],
	file_offset: usize,
	bytes: usize,
	sha256: String,
}

impl FactorEndpointBinding {
	pub fn tensor_name(&self) -> &str {
		&self.tensor_name
	}

	pub fn shape(&self) -> [u32; 2] {
		self.shape
	}

	pub fn file_offset(&self) -> usize {
		self.file_offset
	}

	pub fn byte_length(&self) -> usize {
		self.bytes
	}

	pub fn sha256(&self) -> &str {
		&self.sha256
	}
}

/// Complete byte identities and explicit declarations, with no admission bit.
#[derive(Clone, Debug, Serialize)]
pub struct InputBindingReceipt {
	schema: &'static str,
	scope: BindingScope,
	source_bytes: usize,
	source_sha256: String,
	header_bytes: usize,
	header_sha256: String,
	derived_candidate_sha256: String,
	caller_request_data_sha256: String,
	pairing_description_sha256: String,
	declared_semantics_sha256: String,
	declared_edit_words: usize,
	unedited_frame_bytes: usize,
	factors: [FactorEndpointBinding; 4],
	wln1_input_sha256: String,
}

impl InputBindingReceipt {
	pub fn scope(&self) -> BindingScope {
		self.scope
	}

	pub fn source_sha256(&self) -> &str {
		&self.source_sha256
	}

	pub fn derived_candidate_sha256(&self) -> &str {
		&self.derived_candidate_sha256
	}

	pub fn declared_edit_words(&self) -> usize {
		self.declared_edit_words
	}

	pub fn unedited_frame_bytes(&self) -> usize {
		self.unedited_frame_bytes
	}

	pub fn factors(&self) -> &[FactorEndpointBinding; 4] {
		&self.factors
	}
}

/// An optional complete-byte comparison result, not an observed file or owner.
#[derive(Clone, Debug, Serialize)]
pub struct CompleteCandidateBytesMatch {
	scope: BindingScope,
	bytes_compared: usize,
	source_sha256: String,
	derived_candidate_sha256: String,
}

impl CompleteCandidateBytesMatch {
	pub fn scope(&self) -> BindingScope {
		self.scope
	}

	pub fn bytes_compared(&self) -> usize {
		self.bytes_compared
	}
}

#[derive(Clone)]
struct BoundWordChange {
	offset: usize,
	replacement: [u8; 4],
}

#[derive(Clone, Copy)]
struct Span {
	start: usize,
	end: usize,
}

impl Span {
	fn contains_word(self, offset: usize) -> bool {
		offset >= self.start && offset + 4 <= self.end
	}
}

/// Borrows the complete source without retaining or logging another whole copy.
/// There is deliberately no apply/write/publish method or Deserialize path.
pub struct BoundFactorInput<'a> {
	source: &'a [u8],
	changes: Vec<BoundWordChange>,
	prepared: PreparedRequest,
	receipt: InputBindingReceipt,
}

impl BoundFactorInput<'_> {
	pub fn prepared_request(&self) -> &PreparedRequest {
		&self.prepared
	}

	pub fn receipt(&self) -> &InputBindingReceipt {
		&self.receipt
	}

	/// If complete candidate bytes are supplied later, compare every untouched
	/// byte and every exact replacement directly. A matching SHA alone is not
	/// used as a substitute for this full frame comparison.
	pub fn compare_complete_candidate(
		&self,
		candidate: &[u8],
	) -> Result<CompleteCandidateBytesMatch> {
		if candidate.len() != self.source.len() {
			bail!("complete candidate extent differs from the original checkpoint");
		}
		let mut cursor = 0;
		for change in &self.changes {
			if candidate[cursor..change.offset] != self.source[cursor..change.offset] {
				bail!("candidate changed an unedited checkpoint byte");
			}
			let end = change.offset + 4;
			if candidate[change.offset..end] != change.replacement {
				bail!("candidate replacement differs from the original exact edit");
			}
			cursor = end;
		}
		if candidate[cursor..] != self.source[cursor..] {
			bail!("candidate changed the unedited checkpoint tail");
		}
		Ok(CompleteCandidateBytesMatch {
			scope: BindingScope::InputBytesOnly,
			bytes_compared: candidate.len(),
			source_sha256: self.receipt.source_sha256.clone(),
			derived_candidate_sha256: self.receipt.derived_candidate_sha256.clone(),
		})
	}
}

/// Deterministic, pure byte binding for one fully covered factor pair.
///
/// The entire source must match the original request's whole-file SHA. Every
/// member must be either the explicitly named A or B tensor, with no duplicate
/// member or element. Existing 32-member / 1024-edit and finite-radius syntax
/// checks are retained; flat/effective budget feasibility is not computed here.
/// The explicit cap is passed unchanged to the already separate WLN1 API.
pub fn bind_complete_factor_input<'a>(
	source: &'a [u8],
	original_request: &PatchParams,
	pairing: &PairingDescription,
	explicit_cap: AbsoluteSquaredCap,
) -> Result<BoundFactorInput<'a>> {
	let source_size = u64::try_from(source.len())?;
	if source_size < 8 || source_size > MAX_SOURCE_BYTES {
		bail!("complete checkpoint bytes must retain the original 2 GiB source cap");
	}
	let dimensions = validate_pairing(pairing)?;
	let request_bytes = validate_request_data(original_request, pairing)?;
	let source_sha256 = sha256_hex(source);
	if source_sha256 != original_request.expected_sha256 {
		bail!("complete checkpoint SHA differs from the original exact source commitment");
	}
	let directory = super::parser::inspect_complete_tensor_pair(
		source,
		[&pairing.a_tensor, &pairing.b_tensor],
	)?;
	let a_span = factor_span(
		&directory.first,
		&pairing.a_tensor,
		[
			dimensions.nominal_endpoint_rank(),
			dimensions.input_columns(),
		],
		dimensions.a_bytes(),
		directory.header_bytes,
		source.len(),
	)?;
	let b_span = factor_span(
		&directory.second,
		&pairing.b_tensor,
		[dimensions.output_rows(), dimensions.nominal_endpoint_rank()],
		dimensions.b_bytes(),
		directory.header_bytes,
		source.len(),
	)?;
	if a_span.start < b_span.end && b_span.start < a_span.end {
		bail!("complete A and B tensor ranges overlap");
	}
	let mut changes = Vec::new();
	for member in &original_request.members {
		let descriptor = if member.tensor_name == pairing.a_tensor {
			&directory.first
		} else {
			&directory.second
		};
		// These format facts come from the same complete-byte parser. No file
		// version, filesystem admission or original-owner receipt is invented.
		let format_facts = json!({
			"format":"safetensors",
			"source":{"size_bytes":directory.source_bytes,"header_bytes":directory.header_bytes},
			"result":{"tensor":descriptor},
		});
		let patch = weight_tensor::prepare(
			&weight_tensor::PatchTensorParams {
				path: original_request.path.clone(),
				expected_sha256: original_request.expected_sha256.clone(),
				tensor_name: member.tensor_name.clone(),
				edits: member.edits.clone(),
			},
			&format_facts,
		)?;
		for change in patch.changes {
			let offset = usize::try_from(change.file_offset)?;
			let end = offset
				.checked_add(4)
				.context("complete factor word offset overflow")?;
			let before = weight_tensor::unhex(&change.expected_hex)?;
			let after = weight_tensor::unhex(&change.replacement_hex)?;
			if before.len() != 4
				|| after.len() != 4
				|| source.get(offset..end) != Some(before.as_slice())
			{
				bail!("original expected F32 word differs from the actual complete source bytes");
			}
			let selected_span = if member.tensor_name == pairing.a_tensor {
				a_span
			} else {
				b_span
			};
			if !selected_span.contains_word(offset) {
				bail!("original edit crosses the explicitly selected factor tensor");
			}
			changes.push(BoundWordChange {
				offset,
				replacement: after
					.try_into()
					.map_err(|_| anyhow!("F32 replacement width"))?,
			});
		}
	}
	changes.sort_by_key(|change| change.offset);
	let mut previous_end = usize::try_from(directory.header_bytes)?;
	for change in &changes {
		if change.offset < previous_end {
			bail!("duplicate or overlapping absolute checkpoint edit ranges");
		}
		previous_end = change.offset + 4;
	}
	let a0 = &source[a_span.start..a_span.end];
	let b0 = &source[b_span.start..b_span.end];
	let mut a1 = a0.to_vec();
	let mut b1 = b0.to_vec();
	for change in &changes {
		let (span, destination) = if a_span.contains_word(change.offset) {
			(a_span, &mut a1)
		} else if b_span.contains_word(change.offset) {
			(b_span, &mut b1)
		} else {
			bail!("original edit is outside both complete paired factors");
		};
		let relative = change.offset - span.start;
		destination[relative..relative + 4].copy_from_slice(&change.replacement);
	}
	let prepared = PreparedRequest::new(
		EndpointF32Le::new(dimensions, a0, b0)?,
		EndpointF32Le::new(dimensions, &a1, &b1)?,
		explicit_cap,
	)?;
	let a_shape = [
		dimensions.nominal_endpoint_rank(),
		dimensions.input_columns(),
	];
	let b_shape = [dimensions.output_rows(), dimensions.nominal_endpoint_rank()];
	let receipt = InputBindingReceipt {
		schema: "hepta.weight.complete-factor-input.v1",
		scope: BindingScope::InputBytesOnly,
		source_bytes: source.len(),
		source_sha256,
		header_bytes: usize::try_from(directory.header_bytes)?,
		header_sha256: directory.header_sha256,
		derived_candidate_sha256: candidate_sha256(source, &changes),
		caller_request_data_sha256: sha256_hex(&request_bytes),
		pairing_description_sha256: sha256_hex(&serde_json::to_vec(pairing)?),
		declared_semantics_sha256: pairing.declared_semantics_sha256.clone(),
		declared_edit_words: changes.len(),
		unedited_frame_bytes: source.len() - 4 * changes.len(),
		factors: [
			factor_binding("A0", &pairing.a_tensor, a_shape, a_span, a0),
			factor_binding("B0", &pairing.b_tensor, b_shape, b_span, b0),
			factor_binding("A1", &pairing.a_tensor, a_shape, a_span, &a1),
			factor_binding("B1", &pairing.b_tensor, b_shape, b_span, &b1),
		],
		wln1_input_sha256: super::digest_hex(prepared.wire_sha256()),
	};
	Ok(BoundFactorInput {
		source,
		changes,
		prepared,
		receipt,
	})
}

fn validate_pairing(pairing: &PairingDescription) -> Result<Dimensions> {
	if pairing.a_tensor.is_empty()
		|| pairing.a_tensor.len() > 4096
		|| pairing.b_tensor.is_empty()
		|| pairing.b_tensor.len() > 4096
		|| pairing.a_tensor == pairing.b_tensor
		|| !weight_config::valid_sha256(&pairing.declared_semantics_sha256)
	{
		bail!("complete factor pairing requires distinct names and a semantic commitment");
	}
	Dimensions::new(
		pairing.output_rows,
		pairing.input_columns,
		pairing.nominal_endpoint_rank,
	)
}

fn validate_request_data(request: &PatchParams, pairing: &PairingDescription) -> Result<Vec<u8>> {
	// The original serialized request cap already excludes a longer path.
	// Bound individual text before serialization or cloning attacker-sized data.
	if request.path.len() > MAX_REQUEST_BYTES {
		bail!("declared source path exceeds the original bounded request extent");
	}
	let identity = &request.identity;
	for digest in [
		&request.request_id,
		&request.expected_sha256,
		&identity.code_sha256,
		&identity.tensor_map_sha256,
		&identity.data_manifest_sha256,
		&identity.objective_sha256,
		&identity.dependency_manifest_sha256,
	] {
		if !weight_config::valid_sha256(digest) {
			bail!("original request/source/identity commitment has invalid syntax");
		}
	}
	if let TrainingContract::StatelessFresh {
		trainer_code_sha256,
		training_protocol_sha256,
		..
	} = &request.training
	{
		if !weight_config::valid_sha256(trainer_code_sha256)
			|| !weight_config::valid_sha256(training_protocol_sha256)
		{
			bail!("original stateless training commitments have invalid syntax");
		}
	}
	if request.members.is_empty() || request.members.len() > MAX_MEMBERS {
		bail!("original cohort still requires 1..=32 members");
	}
	weight_norm::validate_radius(request.maximum_update_l2_norm)?;
	let mut names = BTreeSet::new();
	let mut total = 0_usize;
	for member in &request.members {
		if (member.tensor_name != pairing.a_tensor && member.tensor_name != pairing.b_tensor)
			|| !names.insert(member.tensor_name.clone())
		{
			bail!("all original members must be distinct and covered by this explicit factor pair");
		}
		if member.edits.is_empty() || member.edits.len() > MAX_EDITS {
			bail!("original cohort member retains its 1..=1024 edit bound");
		}
		total = total
			.checked_add(member.edits.len())
			.context("original edit count overflow")?;
		if total > MAX_EDITS {
			bail!("original cohort total still cannot exceed 1024 edits");
		}
		if member
			.edits
			.iter()
			.any(|edit| edit.expected_hex.len() != 8 || edit.replacement_hex.len() != 8)
		{
			bail!("paired complete F32 edits require exactly four bytes per original word");
		}
		weight_norm::validate_radius(member.maximum_update_l2_norm)?;
	}
	let bytes = serde_json::to_vec(request)?;
	if bytes.len() > MAX_REQUEST_BYTES {
		bail!("original request exceeds the unchanged bounded manifest half-budget");
	}
	Ok(bytes)
}

fn factor_span(
	descriptor: &Value,
	name: &str,
	shape: [u32; 2],
	expected_bytes: usize,
	header_bytes: u64,
	source_bytes: usize,
) -> Result<Span> {
	// Original parser shapes are decimal strings, not guessed JSON numbers.
	if descriptor["name"] != name
		|| descriptor["dtype"] != "F32"
		|| descriptor["storage_length_verified"] != true
		|| descriptor["shape"] != json!([shape[0].to_string(), shape[1].to_string()])
	{
		bail!("explicit factor name/F32 dtype/row-major shape differs from complete source");
	}
	let start = usize::try_from(
		descriptor["file_offset"]
			.as_u64()
			.context("factor offset")?,
	)?;
	let length = usize::try_from(
		descriptor["byte_length"]
			.as_u64()
			.context("factor extent")?,
	)?;
	let end = start.checked_add(length).context("factor range overflow")?;
	if length != expected_bytes || start < usize::try_from(header_bytes)? || end > source_bytes {
		bail!("complete factor range is inconsistent with the original parsed checkpoint");
	}
	Ok(Span { start, end })
}

fn factor_binding(
	role: &'static str,
	name: &str,
	shape: [u32; 2],
	span: Span,
	bytes: &[u8],
) -> FactorEndpointBinding {
	FactorEndpointBinding {
		role,
		tensor_name: name.into(),
		dtype: "F32",
		order: "row-major-little-endian",
		shape,
		file_offset: span.start,
		bytes: bytes.len(),
		sha256: sha256_hex(bytes),
	}
}

fn sha256_hex(bytes: &[u8]) -> String {
	super::digest_hex(&Sha256::digest(bytes))
}

fn candidate_sha256(source: &[u8], changes: &[BoundWordChange]) -> String {
	let mut digest = Sha256::new();
	let mut cursor = 0;
	for change in changes {
		digest.update(&source[cursor..change.offset]);
		digest.update(change.replacement);
		cursor = change.offset + 4;
	}
	digest.update(&source[cursor..]);
	super::digest_hex(&digest.finalize())
}

#[cfg(test)]
#[path = "weight_complete_factor_binding_tests.rs"]
mod tests;
