// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Closed F32 cached-head adapter for the existing immutable artifact owner.
//! Durable snapshots contain the full bounded parent/candidate bytes, so inverse
//! recovery does not require the feature cache or a repeated caller request.

use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Instant;

use super::{id_for, open_manifest_model, read_manifest_metadata, receipt, Manifest};
use crate::mcp::{
	rea_files, rea_model, weight_cached_readout, weight_config, weight_forward, weight_tensor,
};
use weight_cached_readout::{deadline, packet::only_a_changed, sha};
use weight_tensor::{ByteChange, ExactElementEdit, PatchTensorParams, TensorPatch};

#[path = "weight_artifact_cached_reservation.rs"]
mod reservation;

const TENSOR: &str = "model.scorer.3.A";

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
	schema: String,
	params: PatchTensorParams,
	manifest: Manifest,
	parent_hex: String,
	candidate_hex: String,
}

fn decode(text: &str) -> Result<Vec<u8>> {
	ensure!(
		text.len() <= 131072 && text.len().is_multiple_of(2),
		"cached owner snapshot byte extent exceeds limit"
	);
	text.as_bytes()
		.chunks_exact(2)
		.map(|pair| {
			let digit = |byte| -> Result<u8> {
				match byte {
					b'0'..=b'9' => Ok(byte - b'0'),
					b'a'..=b'f' => Ok(byte - b'a' + 10),
					_ => anyhow::bail!("cached owner snapshot requires lowercase hex"),
				}
			};
			Ok(digit(pair[0])? * 16 + digit(pair[1])?)
		})
		.collect()
}

fn construct(path: &str, parent: &[u8], candidate: &[u8]) -> Result<Snapshot> {
	ensure!(
		path.len() <= 4096 && weight_config::absolute_normal_path(path),
		"cached owner source path is invalid"
	);
	let (offset, before, after, _) = only_a_changed(parent, candidate)?;
	let edits = before
		.iter()
		.zip(&after)
		.enumerate()
		.filter(|(_, (a, b))| a != b)
		.map(|(index, (a, b))| ExactElementEdit {
			index: index as u64,
			expected_hex: super::hex(&a.to_le_bytes()),
			replacement_hex: super::hex(&b.to_le_bytes()),
		})
		.collect::<Vec<_>>();
	let params = PatchTensorParams {
		path: path.into(),
		expected_sha256: sha(parent),
		tensor_name: TENSOR.into(),
		edits,
	};
	let changes = params
		.edits
		.iter()
		.map(|edit| ByteChange {
			index: edit.index,
			file_offset: offset as u64 + edit.index * 4,
			expected_hex: edit.expected_hex.clone(),
			replacement_hex: edit.replacement_hex.clone(),
		})
		.collect();
	let patch = TensorPatch {
		tensor_name: TENSOR.into(),
		dtype: "F32".into(),
		tensor_file_offset: offset as u64,
		tensor_byte_length: 3072,
		source_size_bytes: parent.len() as u64,
		changes,
	};
	let mut manifest = Manifest {
		schema: "hepta.weight.native-artifact.v1".into(),
		artifact_id: String::new(),
		kind: "patch".into(),
		source_path: path.into(),
		source_sha256: sha(parent),
		target_sha256: sha(candidate),
		patch,
		parent_artifact_id: None,
		changed_bytes: parent.iter().zip(candidate).filter(|(a, b)| a != b).count() as u64,
		no_op: false,
	};
	manifest.artifact_id = id_for(&manifest)?;
	Ok(Snapshot {
		schema: "hepta.laya.cached-readout-artifact-snapshot.v1".into(),
		params,
		manifest,
		parent_hex: super::hex(parent),
		candidate_hex: super::hex(candidate),
	})
}

pub(crate) struct Expected {
	snapshot: Snapshot,
	parent: Vec<u8>,
	candidate: Vec<u8>,
	source: Option<(tokio::fs::File, std::fs::Metadata)>,
}

pub(crate) struct Bound {
	root: PathBuf,
	manifest: Manifest,
	file: tokio::fs::File,
	metadata: std::fs::Metadata,
	bytes: Vec<u8>,
}

async fn authenticate(
	file: &mut tokio::fs::File,
	expected: &[u8],
	expected_sha: &str,
) -> Result<()> {
	let before = file.metadata().await?;
	ensure!(
		before.len() == expected.len() as u64,
		"cached artifact complete length differs"
	);
	let (digest, bytes) = weight_forward::capture(file, before.len(), 0, expected.len()).await?;
	ensure!(
		digest == expected_sha && bytes == expected,
		"cached artifact complete bytes differ"
	);
	only_a_or_valid(&bytes)?;
	rea_files::ensure_unchanged(&before, &file.metadata().await?)?;
	Ok(())
}

fn only_a_or_valid(bytes: &[u8]) -> Result<()> {
	weight_cached_readout::packet::adapter(bytes)?;
	Ok(())
}

impl Bound {
	pub(crate) fn bytes(&self) -> &[u8] {
		&self.bytes
	}

	pub(crate) fn receipt(&self) -> Value {
		let mut result = receipt(&self.root, &self.manifest, true);
		if let Some(object) = result.as_object_mut() {
			object.remove("reused");
		}
		result["observed_from_owner_descriptor"] = json!(true);
		result
	}

	pub(crate) async fn recheck(&mut self, until: Instant) -> Result<()> {
		deadline(until)?;
		super::verify_private_directory(&self.root).await?;
		let manifest = read_manifest_metadata(&self.root, &self.manifest.artifact_id).await?;
		ensure!(
			serde_json::to_value(&manifest)? == serde_json::to_value(&self.manifest)?,
			"cached artifact manifest changed"
		);
		let (_file, metadata) =
			open_manifest_model(&self.root, &manifest.artifact_id, &manifest).await?;
		rea_files::ensure_unchanged(&self.metadata, &metadata)?;
		rea_files::ensure_unchanged(&self.metadata, &self.file.metadata().await?)?;
		authenticate(&mut self.file, &self.bytes, &manifest.target_sha256).await?;
		deadline(until)
	}
}

impl Expected {
	pub(crate) async fn new(
		path: &str,
		parent: &[u8],
		candidate: &[u8],
		roots: &[PathBuf],
		until: Instant,
	) -> Result<Self> {
		deadline(until)?;
		let snapshot = construct(path, parent, candidate)?;
		let (mut source, metadata) = rea_files::open_confined(Path::new(path), roots).await?;
		authenticate(&mut source, parent, &snapshot.manifest.source_sha256).await?;
		let report = rea_model::inspect_tensor_descriptor(&mut source, TENSOR).await?;
		let native_patch = weight_tensor::prepare(&snapshot.params, &report)?;
		ensure!(
			native_patch == snapshot.manifest.patch,
			"cached fixed-layout patch differs from native tensor admission"
		);
		let (before, after, changed) = super::transform(&mut source, None, &native_patch).await?;
		ensure!(
			before == snapshot.manifest.source_sha256
				&& after == snapshot.manifest.target_sha256
				&& changed == snapshot.manifest.changed_bytes,
			"cached candidate identity differs from native transform"
		);
		rea_files::ensure_unchanged(&metadata, &source.metadata().await?)?;
		deadline(until)?;
		Ok(Self {
			snapshot,
			parent: parent.to_vec(),
			candidate: candidate.to_vec(),
			source: Some((source, metadata)),
		})
	}

	pub(crate) fn from_snapshot(value: Value) -> Result<Self> {
		let snapshot: Snapshot = serde_json::from_value(value)?;
		let parent = decode(&snapshot.parent_hex)?;
		let candidate = decode(&snapshot.candidate_hex)?;
		let expected = construct(&snapshot.params.path, &parent, &candidate)?;
		ensure!(
			serde_json::to_value(&snapshot)? == serde_json::to_value(&expected)?,
			"durable cached artifact snapshot differs from its complete byte-derived identity"
		);
		Ok(Self {
			snapshot,
			parent,
			candidate,
			source: None,
		})
	}

	pub(crate) fn snapshot(&self) -> Result<Value> {
		Ok(serde_json::to_value(&self.snapshot)?)
	}
	pub(crate) fn artifact_id(&self) -> &str {
		&self.snapshot.manifest.artifact_id
	}
	pub(crate) fn candidate_sha256(&self) -> &str {
		&self.snapshot.manifest.target_sha256
	}
	pub(crate) fn changed_words(&self) -> usize {
		self.snapshot.params.edits.len()
	}
	pub(crate) fn source_path(&self) -> &str {
		&self.snapshot.params.path
	}

	pub(crate) async fn source_recheck(&mut self, roots: &[PathBuf], until: Instant) -> Result<()> {
		deadline(until)?;
		let (source, metadata) = self
			.source
			.as_mut()
			.context("crash recovery does not claim original live source inode continuity")?;
		let (_current, current) =
			rea_files::open_confined(Path::new(&self.snapshot.params.path), roots).await?;
		rea_files::ensure_unchanged(metadata, &current)?;
		rea_files::ensure_unchanged(metadata, &source.metadata().await?)?;
		authenticate(source, &self.parent, &self.snapshot.manifest.source_sha256).await?;
		deadline(until)
	}

	async fn open(
		&self,
		state: &Path,
		manifest: Manifest,
		bytes: &[u8],
		until: Instant,
	) -> Result<Option<Bound>> {
		deadline(until)?;
		let root = state.join("weight-artifacts-v1");
		match tokio::fs::symlink_metadata(root.join(&manifest.artifact_id)).await {
			Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
			Err(error) => return Err(error.into()),
			Ok(_) => {}
		}
		super::verify_private_directory(&root).await?;
		let actual = read_manifest_metadata(&root, &manifest.artifact_id).await?;
		ensure!(
			serde_json::to_value(&actual)? == serde_json::to_value(&manifest)?,
			"cached artifact differs from exact durable expectation"
		);
		let (mut file, metadata) =
			open_manifest_model(&root, &manifest.artifact_id, &manifest).await?;
		authenticate(&mut file, bytes, &manifest.target_sha256).await?;
		deadline(until)?;
		Ok(Some(Bound {
			root,
			manifest,
			file,
			metadata,
			bytes: bytes.to_vec(),
		}))
	}

	pub(crate) async fn candidate(&self, state: &Path, until: Instant) -> Result<Option<Bound>> {
		self.open(
			state,
			self.snapshot.manifest.clone(),
			&self.candidate,
			until,
		)
		.await
	}

	pub(crate) async fn publish(
		&mut self,
		state: &Path,
		intent_hash: &str,
		until: Instant,
	) -> Result<()> {
		reservation::PreparedPair::admit(self, state, intent_hash, until)
			.await?
			.publish(until)
			.await
	}

	fn inverse(&self, state: &Path) -> Result<Manifest> {
		let mut inverse = self.snapshot.manifest.clone();
		inverse.kind = "restore".into();
		inverse.source_path = state
			.join("weight-artifacts-v1")
			.join(self.artifact_id())
			.join("model.safetensors")
			.to_string_lossy()
			.into_owned();
		std::mem::swap(&mut inverse.source_sha256, &mut inverse.target_sha256);
		inverse.parent_artifact_id = Some(self.artifact_id().into());
		for change in &mut inverse.patch.changes {
			std::mem::swap(&mut change.expected_hex, &mut change.replacement_hex);
		}
		inverse.artifact_id = id_for(&inverse)?;
		Ok(inverse)
	}

	pub(crate) async fn restored(&self, state: &Path, until: Instant) -> Result<Option<Bound>> {
		self.open(state, self.inverse(state)?, &self.parent, until)
			.await
	}

	pub(crate) async fn restore(
		&self,
		state: &Path,
		intent_hash: &str,
		until: Instant,
	) -> Result<Bound> {
		reservation::restore_reserved(self, state, intent_hash, until).await
	}
}
