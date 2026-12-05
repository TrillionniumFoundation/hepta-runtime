// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Immutable byte custody for the fixed cached F32 readout profile.
//! Hash-consistent features are not a full-model provenance proof.

use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

use super::{deadline, semantic, sha, PacketRequest, ReferenceRequest};
use crate::mcp::{rea_evidence::parse_unique_json, rea_files, weight_config, weight_forward};

const MAX_MANIFEST: usize = 128 * 1024;
const MAX_FILES: usize = 128;
const MAX_FILE: usize = 3 * 1024 * 1024;
const MAX_TOTAL: usize = 16 * 1024 * 1024;
const A_BYTES: usize = semantic::WIDTH * 4;
const PAYLOAD_BYTES: usize = 9252;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Pin {
	pub bytes: usize,
	pub sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Reference {
	pub path: String,
	pub bytes: usize,
	pub sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
	schema: String,
	file_count: usize,
	total_bytes: usize,
	files: BTreeMap<String, Pin>,
	all_output_bytes_are_retained_or_exact_concatenation_and_label_selection: bool,
	model_evaluations: usize,
	new_floating_point_arithmetic: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Geometry {
	rows: usize,
	options: usize,
	width: usize,
	pair_constraints: usize,
	first_layer_words: usize,
	act_words: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Candidate {
	artifact: Reference,
	candidate_a: Reference,
	a_absolute_offset: usize,
	a_bytes: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
	hidden_source: Reference,
	index: usize,
	price_input_id: String,
	target_class: u8,
	training_row_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Arm {
	complete_sha256: String,
	original_arm: String,
	unique_candidate: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
	schema: String,
	profile: String,
	geometry: Geometry,
	inputs: BTreeMap<String, Reference>,
	parent_artifact: Reference,
	candidates: BTreeMap<String, Candidate>,
	rows: Vec<Row>,
	original_arms: Vec<Arm>,
	activation_authority: bool,
	independent_holdout: bool,
	scientific_execution_released: bool,
	new_gradients: usize,
	new_head_evaluations: usize,
	new_labels: usize,
	new_model_forwards: usize,
	new_norm_evaluations: usize,
	new_optimizer_steps: usize,
}

struct CapturedFile {
	path: PathBuf,
	file: tokio::fs::File,
	metadata: std::fs::Metadata,
	bytes: Vec<u8>,
}

impl CapturedFile {
	async fn capture(path: PathBuf, roots: &[PathBuf], pin: &Pin, max: usize) -> Result<Self> {
		ensure!(
			pin.bytes <= max && weight_config::valid_sha256(&pin.sha256),
			"invalid cached packet byte pin"
		);
		let (mut file, metadata) = rea_files::open_confined(&path, roots).await?;
		ensure!(
			metadata.len() == pin.bytes as u64,
			"cached packet file length differs"
		);
		let (digest, bytes) =
			weight_forward::capture(&mut file, metadata.len(), 0, pin.bytes).await?;
		ensure!(
			digest == pin.sha256,
			"cached packet full file SHA256 differs"
		);
		rea_files::ensure_unchanged(&metadata, &file.metadata().await?)?;
		Ok(Self {
			path,
			file,
			metadata,
			bytes,
		})
	}

	async fn recheck(&mut self, roots: &[PathBuf]) -> Result<()> {
		let (_current, metadata) = rea_files::open_confined(&self.path, roots).await?;
		rea_files::ensure_unchanged(&self.metadata, &metadata)?;
		rea_files::ensure_unchanged(&self.metadata, &self.file.metadata().await?)?;
		let (digest, bytes) =
			weight_forward::capture(&mut self.file, self.metadata.len(), 0, self.bytes.len())
				.await?;
		ensure!(
			digest == sha(&self.bytes) && bytes == self.bytes,
			"cached packet retained descriptor bytes changed"
		);
		rea_files::ensure_unchanged(&self.metadata, &self.file.metadata().await?)?;
		Ok(())
	}
}

fn relative(name: &str) -> Result<&Path> {
	let path = Path::new(name);
	ensure!(
		!name.is_empty()
			&& name.len() <= 512
			&& !name.contains('\\')
			&& path
				.components()
				.all(|part| matches!(part, Component::Normal(_))),
		"cached packet requires bounded ordinary relative paths"
	);
	Ok(path)
}

fn words(bytes: &[u8], count: usize) -> Result<Vec<u32>> {
	ensure!(bytes.len() == count * 4, "cached packet F32 extent differs");
	let mut result = Vec::with_capacity(count);
	for chunk in bytes.chunks_exact(4) {
		let bits = u32::from_le_bytes(chunk.try_into()?);
		ensure!(
			bits & 0x7f80_0000 != 0x7f80_0000,
			"cached packet contains nonfinite F32"
		);
		result.push(bits);
	}
	Ok(result)
}

/// Complete four-tensor adapter admission, including every frozen parameter.
pub(crate) fn adapter(bytes: &[u8]) -> Result<(usize, Vec<u32>, u32)> {
	ensure!(
		(8..=65536).contains(&bytes.len()),
		"cached head adapter is not bounded"
	);
	let header = usize::try_from(u64::from_le_bytes(bytes[..8].try_into()?))?;
	ensure!(
		header <= 16 * 1024 && 8 + header + PAYLOAD_BYTES == bytes.len(),
		"cached head complete adapter extent differs"
	);
	let value = parse_unique_json(&bytes[8..8 + header])?;
	let map = value
		.as_object()
		.context("cached adapter header must be an object")?;
	ensure!(
		map.len() == 4,
		"cached adapter must contain exactly four tensors"
	);
	for (name, shape, start, end) in [
		("model.scorer.1.A", json!([2, 768]), 0, 6144),
		("model.scorer.1.B", json!([4, 2]), 6144, 6176),
		("model.scorer.3.A", json!([1, 768]), 6176, 9248),
		("model.scorer.3.B", json!([1, 1]), 9248, 9252),
	] {
		ensure!(
			map.get(name) == Some(&json!({"dtype":"F32","shape":shape,"data_offsets":[start,end]})),
			"cached adapter tensor directory differs"
		);
	}
	let all = words(&bytes[8 + header..], PAYLOAD_BYTES / 4)?;
	let offset = 8 + header + 6176;
	Ok((offset, all[1544..2312].to_vec(), all[2312]))
}

pub(crate) fn only_a_changed(
	before: &[u8],
	after: &[u8],
) -> Result<(usize, Vec<u32>, Vec<u32>, u32)> {
	let (offset, a, b) = adapter(before)?;
	let (other_offset, candidate, fixed_b) = adapter(after)?;
	ensure!(
		offset == other_offset
			&& b == fixed_b
			&& before.len() == after.len()
			&& before[..offset] == after[..offset]
			&& before[offset + A_BYTES..] == after[offset + A_BYTES..],
		"cached readout permits only scorer.3.A parameter bytes to change"
	);
	ensure!(
		a.iter().zip(&candidate).any(|(left, right)| left != right),
		"cached readout refuses no-op candidate"
	);
	Ok((offset, a, candidate, b))
}

#[derive(Clone)]
pub(super) struct Inputs {
	pub hidden: Vec<u32>,
	pub targets: Vec<u8>,
	pub base_weight: Vec<u32>,
	pub base_bias: u32,
	pub parent_a: Vec<u32>,
	pub fixed_b: u32,
	pub parent_merged_head: Vec<u32>,
	pub frozen_merged_first_layer: Vec<u32>,
	pub frozen_merged_act: Vec<u32>,
}

impl Inputs {
	pub(super) fn evaluate(
		&self,
		actual_candidate: &[u8],
		until: Instant,
	) -> Result<semantic::Report> {
		let (_, candidate_a, fixed_b) = adapter(actual_candidate)?;
		ensure!(
			fixed_b == self.fixed_b,
			"observed candidate changes fixed B"
		);
		semantic::evaluate(
			&semantic::Packet {
				hidden: &self.hidden,
				targets: &self.targets,
				base_weight: &self.base_weight,
				base_bias: self.base_bias,
				parent_a: &self.parent_a,
				candidate_a: &candidate_a,
				fixed_b: self.fixed_b,
				parent_merged_head: &self.parent_merged_head,
				frozen_merged_first_layer: &self.frozen_merged_first_layer,
				frozen_merged_act: &self.frozen_merged_act,
			},
			until,
		)
	}
}

pub(super) struct Admitted {
	manifest: CapturedFile,
	files: BTreeMap<String, CapturedFile>,
	pub inputs: Inputs,
	pub source_path: String,
	pub parent_bytes: Vec<u8>,
	pub candidate_bytes: Vec<u8>,
	pub provenance: Value,
}

impl Admitted {
	pub(super) async fn capture(
		request: &PacketRequest,
		roots: &[PathBuf],
		until: Instant,
	) -> Result<Self> {
		ensure!(
			!request.candidate_name.is_empty() && request.candidate_name.len() <= 64,
			"invalid cached candidate name"
		);
		Self::capture_selected(
			&request.manifest_path,
			&request.expected_manifest_sha256,
			Some(&request.candidate_name),
			roots,
			until,
		)
		.await
	}

	pub(super) async fn capture_reference(
		request: &ReferenceRequest,
		roots: &[PathBuf],
		until: Instant,
	) -> Result<Self> {
		Self::capture_selected(
			&request.manifest_path,
			&request.expected_manifest_sha256,
			None,
			roots,
			until,
		)
		.await
	}

	async fn capture_selected(
		manifest_name: &str,
		expected_manifest_sha256: &str,
		requested_candidate: Option<&str>,
		roots: &[PathBuf],
		until: Instant,
	) -> Result<Self> {
		deadline(until)?;
		ensure!(
			Path::new(manifest_name).is_absolute()
				&& manifest_name.len() <= 4096
				&& weight_config::valid_sha256(expected_manifest_sha256),
			"invalid cached packet manifest request"
		);
		let manifest_path = PathBuf::from(manifest_name);
		let (_probe, meta) = rea_files::open_confined(&manifest_path, roots).await?;
		ensure!(
			meta.len() <= MAX_MANIFEST as u64,
			"cached packet manifest exceeds limit"
		);
		let manifest = CapturedFile::capture(
			manifest_path.clone(),
			roots,
			&Pin {
				bytes: meta.len() as usize,
				sha256: expected_manifest_sha256.to_owned(),
			},
			MAX_MANIFEST,
		)
		.await?;
		let declaration: Manifest = serde_json::from_value(parse_unique_json(&manifest.bytes)?)?;
		ensure!(
			declaration.schema == "hepta.laya.cached-readout-private-packet-manifest.v1"
				&& (1..=MAX_FILES).contains(&declaration.files.len())
				&& declaration.file_count == declaration.files.len(),
			"cached packet manifest schema or inventory differs"
		);
		let total = declaration.files.values().try_fold(0usize, |sum, pin| {
			sum.checked_add(pin.bytes)
				.context("packet byte count overflow")
		})?;
		ensure!(
			total == declaration.total_bytes && total <= MAX_TOTAL,
			"cached packet aggregate byte limit exceeded"
		);
		ensure!(
			declaration.all_output_bytes_are_retained_or_exact_concatenation_and_label_selection
				&& declaration.model_evaluations == 0
				&& !declaration.new_floating_point_arithmetic,
			"cached packet byte-preparation declaration differs"
		);
		let root = manifest_path
			.parent()
			.context("cached packet has no directory")?;
		let mut files = BTreeMap::new();
		for (name, pin) in &declaration.files {
			deadline(until)?;
			files.insert(
				name.clone(),
				CapturedFile::capture(root.join(relative(name)?), roots, pin, MAX_FILE).await?,
			);
		}
		let doc_bytes = &files
			.get("PACKET.json")
			.context("cached packet document is missing")?
			.bytes;
		ensure!(
			doc_bytes.len() <= 65536,
			"cached packet document exceeds limit"
		);
		let doc: Document = serde_json::from_value(parse_unique_json(doc_bytes)?)?;
		ensure!(
			doc.schema == "hepta.laya.cached-readout-private-packet.v1"
				&& doc.profile == semantic::PROFILE,
			"cached readout packet profile differs"
		);
		let g = &doc.geometry;
		ensure!(
			(
				g.rows,
				g.options,
				g.width,
				g.pair_constraints,
				g.first_layer_words,
				g.act_words
			) == (
				semantic::ROWS,
				semantic::OPTIONS,
				semantic::WIDTH,
				semantic::PAIRS,
				semantic::FIRST_LAYER_WORDS,
				semantic::ACT_WORDS
			),
			"cached readout geometry differs"
		);
		ensure!(
			!doc.activation_authority
				&& !doc.independent_holdout
				&& !doc.scientific_execution_released
				&& [
					doc.new_gradients,
					doc.new_head_evaluations,
					doc.new_labels,
					doc.new_model_forwards,
					doc.new_norm_evaluations,
					doc.new_optimizer_steps
				]
				.iter()
				.all(|value| *value == 0),
			"cached packet source-only scope declaration differs"
		);
		let bytes_for = |reference: &Reference| -> Result<&[u8]> {
			relative(&reference.path)?;
			let pin = declaration
				.files
				.get(&reference.path)
				.context("packet reference outside bound manifest")?;
			ensure!(
				pin.bytes == reference.bytes && pin.sha256 == reference.sha256,
				"packet reference and manifest disagree"
			);
			Ok(&files
				.get(&reference.path)
				.context("captured packet file missing")?
				.bytes)
		};
		let input = |name: &str, count: usize| -> Result<Vec<u32>> {
			words(
				bytes_for(
					doc.inputs
						.get(name)
						.context("required cached input is missing")?,
				)?,
				count,
			)
		};
		ensure!(
			doc.inputs.len() == 9 && (1..=16).contains(&doc.candidates.len()),
			"cached packet input or candidate inventory differs"
		);
		// Reference-only planning authenticates the complete existing packet. The
		// deterministic custody selector never supplies candidate numbers to the planner.
		let candidate_name = requested_candidate
			.or_else(|| doc.candidates.keys().next().map(String::as_str))
			.context("cached packet has no candidate custody member")?;
		ensure!(
			!candidate_name.is_empty() && candidate_name.len() <= 64,
			"invalid cached candidate custody name"
		);
		let candidate = doc
			.candidates
			.get(candidate_name)
			.context("named cached candidate is absent")?;
		let parent_bytes = bytes_for(&doc.parent_artifact)?.to_vec();
		let candidate_bytes = bytes_for(&candidate.artifact)?.to_vec();
		let (offset, parent_a, candidate_a, fixed_b) =
			only_a_changed(&parent_bytes, &candidate_bytes)?;
		ensure!(
			candidate.a_absolute_offset == offset
				&& candidate.a_bytes == A_BYTES
				&& words(bytes_for(&candidate.candidate_a)?, semantic::WIDTH)? == candidate_a,
			"candidate derived A bytes differ from its complete container"
		);
		ensure!(
			input("parent_a", semantic::WIDTH)? == parent_a && input("fixed_b", 1)? == [fixed_b],
			"parent A/B packet does not match complete parent adapter"
		);
		let targets = bytes_for(
			doc.inputs
				.get("targets")
				.context("cached targets missing")?,
		)?
		.to_vec();
		ensure!(
			targets.len() == semantic::ROWS
				&& targets.iter().all(|value| *value < semantic::OPTIONS as u8),
			"cached target shape differs"
		);
		let hidden = input("hidden", semantic::HEADS * semantic::WIDTH)?;
		ensure!(
			doc.rows.len() == semantic::ROWS,
			"cached row provenance count differs"
		);
		let mut row_ids = BTreeSet::new();
		for (index, row) in doc.rows.iter().enumerate() {
			ensure!(
				row.index == index
					&& row.target_class == targets[index]
					&& weight_config::valid_sha256(&row.training_row_id)
					&& weight_config::valid_sha256(&row.price_input_id)
					&& row_ids.insert(row.training_row_id.clone()),
				"cached row identity or target mapping differs"
			);
			let row_words = words(
				bytes_for(&row.hidden_source)?,
				semantic::OPTIONS * semantic::WIDTH,
			)?;
			let start = index * semantic::OPTIONS * semantic::WIDTH;
			ensure!(
				hidden[start..start + row_words.len()] == row_words,
				"cached hidden concatenation differs from bound rows"
			);
		}
		ensure!(
			(1..=32).contains(&doc.original_arms.len()),
			"cached arm aliases exceed bound"
		);
		let mut aliases = BTreeSet::new();
		for arm in &doc.original_arms {
			ensure!(
				!arm.original_arm.is_empty()
					&& arm.original_arm.len() <= 64
					&& aliases.insert(&arm.original_arm),
				"invalid cached arm alias"
			);
			let named = doc
				.candidates
				.get(&arm.unique_candidate)
				.context("arm names an unknown candidate")?;
			ensure!(
				arm.complete_sha256 == named.artifact.sha256,
				"cached arm full artifact identity differs"
			);
		}
		let inputs = Inputs {
			hidden,
			targets,
			base_weight: input("base_weight", semantic::WIDTH)?,
			base_bias: input("base_bias", 1)?[0],
			parent_a,
			fixed_b,
			parent_merged_head: input("parent_merged_head", semantic::WIDTH)?,
			frozen_merged_first_layer: input(
				"frozen_merged_first_layer",
				semantic::FIRST_LAYER_WORDS,
			)?,
			frozen_merged_act: input("frozen_merged_act", semantic::ACT_WORDS)?,
		};
		let source_path = root
			.join(relative(&doc.parent_artifact.path)?)
			.to_str()
			.context("cached source path is not UTF-8")?
			.to_owned();
		let provenance = json!({"manifest_sha256":expected_manifest_sha256,"packet_sha256":sha(doc_bytes),
            "files_verified":files.len(),"bytes_verified":total,"candidate_name":candidate_name,
            "complete_parent_sha256":sha(&parent_bytes),"complete_candidate_sha256":sha(&candidate_bytes),
            "row_and_target_byte_mapping_verified":true,"complete_model_feature_generation_proven":false,
            "independent_holdout_verified":false,"actual_torch_hip_operator_reproduced":false});
		deadline(until)?;
		Ok(Self {
			manifest,
			files,
			inputs,
			source_path,
			parent_bytes,
			candidate_bytes,
			provenance,
		})
	}

	pub(super) async fn recheck(&mut self, roots: &[PathBuf], until: Instant) -> Result<()> {
		deadline(until)?;
		self.manifest.recheck(roots).await?;
		for file in self.files.values_mut() {
			deadline(until)?;
			file.recheck(roots).await?;
		}
		deadline(until)
	}
}
