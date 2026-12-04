// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Owner-only descriptor snapshot for the declared 76-byte Reset scalar fixture.
//! The wire caller supplies identities, never either parameter word or a path.

use anyhow::{ensure, Result};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncSeekExt};

use super::{hex, open_manifest_model, read_manifest_metadata, unchanged, Manifest};
use crate::mcp::weight_reset::verifier::check_deadline;
use sha2::{Digest, Sha256};

pub(crate) const BASELINE_SHA: &str =
	"19f70a6ed8602783aa620b32aa52a8b284e39cb6580d35c455869c0d9afaa74b";
const HEADER: &[u8; 64] = br#"{"reset_r":{"data_offsets":[0,4],"dtype":"F32","shape":[1]}}    "#;
const LENGTH: usize = 76;
const OFFSET: usize = 72;

#[cfg(target_os = "linux")]
#[path = "weight_artifact_reset_roundtrip.rs"]
pub(crate) mod roundtrip;

pub(crate) fn fixed_baseline() -> [u8; LENGTH] {
	let mut bytes = [0_u8; LENGTH];
	bytes[..8].copy_from_slice(&64_u64.to_le_bytes());
	bytes[8..OFFSET].copy_from_slice(HEADER);
	bytes[OFFSET..].copy_from_slice(&[0, 0, 0, 0x3f]);
	bytes
}

struct Pinned {
	file: tokio::fs::File,
	before: std::fs::Metadata,
	bytes: [u8; LENGTH],
}

impl Pinned {
	async fn read(
		mut file: tokio::fs::File,
		before: std::fs::Metadata,
		end: Instant,
	) -> Result<Self> {
		check_deadline(end)?;
		ensure!(
			before.len() == LENGTH as u64,
			"Reset fixture must have exactly 76 bytes"
		);
		#[cfg(unix)]
		{
			use std::os::unix::fs::MetadataExt;
			ensure!(before.nlink() == 1, "Reset fixture must be singly linked");
		}
		let mut bytes = [0_u8; LENGTH];
		file.read_exact(&mut bytes).await?;
		unchanged(&before, &file.metadata().await?)?;
		check_deadline(end)?;
		Ok(Self {
			file,
			before,
			bytes,
		})
	}

	async fn recheck(&mut self, reopened: std::fs::Metadata, end: Instant) -> Result<()> {
		check_deadline(end)?;
		unchanged(&self.before, &reopened)?;
		unchanged(&self.before, &self.file.metadata().await?)?;
		self.file.seek(std::io::SeekFrom::Start(0)).await?;
		let mut bytes = [0_u8; LENGTH];
		self.file.read_exact(&mut bytes).await?;
		ensure!(
			bytes == self.bytes,
			"Reset owner bytes changed during proof"
		);
		unchanged(&self.before, &self.file.metadata().await?)?;
		check_deadline(end)
	}
}

/// An in-process capability: only this artifact-owner child can construct it.
pub(crate) struct Snapshot {
	root: PathBuf,
	roots: Vec<PathBuf>,
	manifest: Manifest,
	candidate: Pinned,
	baseline: Pinned,
}

impl Snapshot {
	pub(crate) fn candidate_hex(&self) -> String {
		hex(&self.candidate.bytes[OFFSET..])
	}

	pub(crate) fn baseline_hex(&self) -> String {
		hex(&self.baseline.bytes[OFFSET..])
	}

	pub(crate) fn receipt(&self) -> Result<Value> {
		Ok(json!({
			"artifact_id": self.manifest.artifact_id,
			"candidate_sha256": self.manifest.target_sha256,
			"baseline_sha256": self.manifest.source_sha256,
			"canonical_manifest_sha256": hex(&Sha256::digest(serde_json::to_vec(&self.manifest)?)),
			"byte_length": LENGTH, "tensor": "reset_r", "dtype": "F32", "shape": [1],
			"candidate_f32_le_hex": self.candidate_hex(),
			"baseline_f32_le_hex": self.baseline_hex(),
			"candidate_and_original_source_read_from_owner_descriptors": true,
			"inverse_patch_matches_complete_original_bytes_and_sha256": true,
			"final_descriptor_bytes_metadata_and_path_identity_rechecked": true,
			"manifest_hash_is_canonical_json_not_raw_file_hash": true,
			"same_uid_privileged_tampering_or_future_mutation_excluded": false,
			"source_semantics_authenticated": false,
		}))
	}

	pub(crate) async fn recheck(&mut self, end: Instant) -> Result<()> {
		check_deadline(end)?;
		super::verify_private_directory(&self.root).await?;
		let current = read_manifest_metadata(&self.root, &self.manifest.artifact_id).await?;
		ensure!(
			serde_json::to_value(&current)? == serde_json::to_value(&self.manifest)?,
			"Reset owner manifest changed during proof"
		);
		let (_candidate, candidate_meta) =
			open_manifest_model(&self.root, &self.manifest.artifact_id, &current).await?;
		self.candidate.recheck(candidate_meta, end).await?;
		let (_source, source_meta) = crate::mcp::rea_files::open_confined(
			Path::new(&self.manifest.source_path),
			&self.roots,
		)
		.await?;
		self.baseline.recheck(source_meta, end).await?;
		check_deadline(end)
	}
}

pub(crate) async fn snapshot(
	id: &str,
	expected_candidate: &str,
	expected_baseline: &str,
	roots: &[PathBuf],
	state: &Path,
	end: Instant,
) -> Result<Snapshot> {
	check_deadline(end)?;
	ensure!(
		cfg!(target_os = "linux"),
		"Reset artifact proof is qualified only on Linux"
	);
	ensure!(
		state.is_absolute() && (1..=64).contains(&roots.len()),
		"configured Reset owner roots required"
	);
	ensure!(
		expected_baseline == BASELINE_SHA,
		"Reset original baseline commitment changed"
	);
	super::check_id(id)?;
	let root = state.join("weight-artifacts-v1");
	super::verify_private_directory(&root).await?;
	let manifest = read_manifest_metadata(&root, id).await?;
	ensure!(
		manifest.kind == "patch"
			&& manifest.parent_artifact_id.is_none()
			&& manifest.source_sha256 == expected_baseline
			&& manifest.target_sha256 == expected_candidate
			&& manifest.source_path.len() <= 4096
			&& manifest.patch.tensor_name == "reset_r"
			&& manifest.patch.dtype == "F32"
			&& manifest.patch.source_size_bytes == LENGTH as u64
			&& manifest.patch.tensor_file_offset == OFFSET as u64
			&& manifest.patch.tensor_byte_length == 4
			&& manifest.patch.changes.len() == 1,
		"Reset artifact must be the original one-scalar fixed-fixture patch"
	);
	let edit = &manifest.patch.changes[0];
	ensure!(
		edit.index == 0 && edit.file_offset == OFFSET as u64 && edit.expected_hex == "0000003f",
		"Reset owner inverse patch changed"
	);
	let (file, before) = open_manifest_model(&root, id, &manifest).await?;
	let candidate = Pinned::read(file, before, end).await?;
	let baseline_bytes = fixed_baseline();
	ensure!(
		candidate.bytes[..OFFSET] == baseline_bytes[..OFFSET],
		"Reset fixture header changed"
	);
	ensure!(
		hex(&Sha256::digest(candidate.bytes)) == expected_candidate,
		"Reset candidate bytes differ from owner commitment"
	);
	ensure!(
		super::weight_tensor::unhex(&edit.replacement_hex)? == candidate.bytes[OFFSET..],
		"Reset candidate word differs from owner patch"
	);
	let (file, before) =
		crate::mcp::rea_files::open_confined(Path::new(&manifest.source_path), roots).await?;
	let baseline = Pinned::read(file, before, end).await?;
	ensure!(
		baseline.bytes == baseline_bytes
			&& hex(&Sha256::digest(baseline.bytes)) == expected_baseline,
		"Reset original source bytes changed"
	);
	let mut inverse = candidate.bytes;
	inverse[OFFSET..].copy_from_slice(&super::weight_tensor::unhex(&edit.expected_hex)?);
	ensure!(
		inverse == baseline.bytes && hex(&Sha256::digest(inverse)) == manifest.source_sha256,
		"Reset inverse patch did not reconstruct complete original source"
	);
	ensure!(
		manifest.changed_bytes
			== candidate
				.bytes
				.iter()
				.zip(baseline.bytes)
				.filter(|(a, b)| **a != *b)
				.count() as u64,
		"Reset manifest changed-byte count differs"
	);
	check_deadline(end)?;
	Ok(Snapshot {
		root,
		roots: roots.to_vec(),
		manifest,
		candidate,
		baseline,
	})
}

#[cfg(all(test, target_os = "linux"))]
#[path = "weight_artifact_reset_tests.rs"]
mod tests;
