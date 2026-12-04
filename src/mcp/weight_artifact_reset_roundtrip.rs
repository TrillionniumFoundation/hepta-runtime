// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Fixed scalar expectations derived by the existing artifact owner, before any
//! publication, so recovery does not depend on receiving the publication reply.

use anyhow::{ensure, Result};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::Instant;

use super::super::{hex, id_for, open_manifest_model, read_manifest_metadata, receipt, Manifest};
use super::{fixed_baseline, Pinned, BASELINE_SHA, LENGTH, OFFSET};
use crate::mcp::weight_tensor::{ByteChange, PatchTensorParams, TensorPatch};

pub(crate) struct Expected {
	params: PatchTensorParams,
	manifest: Manifest,
	bytes: [u8; LENGTH],
}

pub(crate) struct Bound {
	root: PathBuf,
	manifest: Manifest,
	pinned: Pinned,
}

impl Bound {
	pub(crate) fn receipt(&self) -> Value {
		let mut value = receipt(&self.root, &self.manifest, true);
		if let Some(object) = value.as_object_mut() {
			object.remove("reused");
		}
		value["observed_from_owner_descriptor"] = serde_json::json!(true);
		value
	}

	pub(crate) async fn recheck(&mut self, end: Instant) -> Result<()> {
		super::super::verify_private_directory(&self.root).await?;
		let current = read_manifest_metadata(&self.root, &self.manifest.artifact_id).await?;
		ensure!(
			serde_json::to_value(&current)? == serde_json::to_value(&self.manifest)?,
			"Reset roundtrip owner manifest changed"
		);
		let (_file, meta) = open_manifest_model(&self.root, &current.artifact_id, &current).await?;
		self.pinned.recheck(meta, end).await
	}
}

async fn open_expected(
	root: PathBuf,
	expected: Manifest,
	bytes: [u8; LENGTH],
	end: Instant,
) -> Result<Option<Bound>> {
	let path = root.join(&expected.artifact_id);
	match tokio::fs::symlink_metadata(&path).await {
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
		Err(error) => return Err(error.into()),
		Ok(_) => {}
	}
	super::super::verify_private_directory(&root).await?;
	let manifest = read_manifest_metadata(&root, &expected.artifact_id).await?;
	ensure!(
		serde_json::to_value(&manifest)? == serde_json::to_value(&expected)?,
		"Reset roundtrip artifact differs from the owner-derived exact intent"
	);
	let (file, meta) = open_manifest_model(&root, &manifest.artifact_id, &manifest).await?;
	let pinned = Pinned::read(file, meta, end).await?;
	ensure!(
		pinned.bytes == bytes && hex(&Sha256::digest(pinned.bytes)) == manifest.target_sha256,
		"Reset roundtrip actual bytes differ from the exact owner expectation"
	);
	Ok(Some(Bound {
		root,
		manifest,
		pinned,
	}))
}

impl Expected {
	pub(crate) fn new(params: &PatchTensorParams) -> Result<Self> {
		ensure!(
			params.path.len() <= 4096
				&& Path::new(&params.path).is_absolute()
				&& params.expected_sha256 == BASELINE_SHA
				&& params.tensor_name == "reset_r"
				&& params.edits.len() == 1,
			"Reset roundtrip requires the fixed original one-scalar patch"
		);
		let edit = &params.edits[0];
		ensure!(
			edit.index == 0 && edit.expected_hex == "0000003f" && edit.replacement_hex.len() == 8,
			"Reset roundtrip requires exactly one bounded index-zero F32 edit"
		);
		let word: [u8; 4] = crate::mcp::weight_tensor::unhex(&edit.replacement_hex)?
			.try_into()
			.map_err(|_| anyhow::anyhow!("Reset replacement must contain exactly four bytes"))?;
		let value = f32::from_le_bytes(word);
		ensure!(
			value.is_finite() && (0.25..=3.0).contains(&value),
			"Reset replacement lies outside the admitted compact scalar domain"
		);
		let original = fixed_baseline();
		let mut bytes = original;
		bytes[OFFSET..].copy_from_slice(&word);
		let mut manifest = Manifest {
			schema: "hepta.weight.native-artifact.v1".into(),
			artifact_id: String::new(),
			kind: "patch".into(),
			source_path: params.path.clone(),
			source_sha256: BASELINE_SHA.into(),
			target_sha256: hex(&Sha256::digest(bytes)),
			patch: TensorPatch {
				tensor_name: "reset_r".into(),
				dtype: "F32".into(),
				tensor_file_offset: OFFSET as u64,
				tensor_byte_length: 4,
				source_size_bytes: LENGTH as u64,
				changes: vec![ByteChange {
					index: 0,
					file_offset: OFFSET as u64,
					expected_hex: edit.expected_hex.clone(),
					replacement_hex: edit.replacement_hex.clone(),
				}],
			},
			parent_artifact_id: None,
			changed_bytes: bytes
				.iter()
				.zip(original)
				.filter(|(a, b)| **a != *b)
				.count() as u64,
			no_op: bytes == original,
		};
		manifest.artifact_id = id_for(&manifest)?;
		Ok(Self {
			params: params.clone(),
			manifest,
			bytes,
		})
	}

	pub(crate) fn artifact_id(&self) -> &str {
		&self.manifest.artifact_id
	}
	pub(crate) fn candidate_sha256(&self) -> &str {
		&self.manifest.target_sha256
	}

	pub(crate) async fn candidate(&self, state: &Path, end: Instant) -> Result<Option<Bound>> {
		open_expected(
			state.join("weight-artifacts-v1"),
			self.manifest.clone(),
			self.bytes,
			end,
		)
		.await
	}

	pub(crate) async fn publish(&self, roots: &[PathBuf], state: &Path) -> Result<Value> {
		let value =
			super::super::apply_with_roots(self.params.clone(), roots, state, None, None).await?;
		ensure!(
			value["artifact_id"] == self.manifest.artifact_id
				&& value["sha256"] == self.manifest.target_sha256,
			"Reset publication differs from the owner-derived prepublication identity"
		);
		Ok(value)
	}

	fn inverse(&self, state: &Path) -> Result<Manifest> {
		let mut inverse = self.manifest.clone();
		inverse.kind = "restore".into();
		inverse.source_path = state
			.join("weight-artifacts-v1")
			.join(self.artifact_id())
			.join("model.safetensors")
			.to_string_lossy()
			.into_owned();
		std::mem::swap(&mut inverse.source_sha256, &mut inverse.target_sha256);
		inverse.parent_artifact_id = Some(self.artifact_id().into());
		for edit in &mut inverse.patch.changes {
			std::mem::swap(&mut edit.expected_hex, &mut edit.replacement_hex);
		}
		inverse.artifact_id = id_for(&inverse)?;
		Ok(inverse)
	}

	pub(crate) async fn restored(&self, state: &Path, end: Instant) -> Result<Option<Bound>> {
		open_expected(
			state.join("weight-artifacts-v1"),
			self.inverse(state)?,
			fixed_baseline(),
			end,
		)
		.await
	}

	pub(crate) async fn restore(&self, state: &Path, end: Instant) -> Result<Bound> {
		let value = super::super::restore_with_state(self.artifact_id(), state).await?;
		ensure!(
			value["artifact_id"] == self.inverse(state)?.artifact_id
				&& value["sha256"] == BASELINE_SHA,
			"Reset inverse receipt does not match the original full-byte commitment"
		);
		self.restored(state, end)
			.await?
			.ok_or_else(|| anyhow::anyhow!("Reset inverse publication is absent"))
	}
}
