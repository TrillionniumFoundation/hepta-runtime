// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Policy expectations are derived by the existing artifact owner before its
//! atomic publication, using its exact plan, transform and manifest identity.

use anyhow::{ensure, Context, Result};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::time::Instant;

use super::{id_for, open_manifest_model, read_manifest_metadata, receipt, Manifest};
use crate::mcp::{rea_files, rea_model, weight_policy, weight_tensor};
use weight_tensor::PatchTensorParams;

pub(crate) struct Expected {
	params: PatchTensorParams,
	manifest: Manifest,
	original_json: String,
	before: Vec<f64>,
	after: Vec<f64>,
	source: tokio::fs::File,
	source_metadata: std::fs::Metadata,
}

pub(crate) struct Bound {
	root: PathBuf,
	manifest: Manifest,
	file: tokio::fs::File,
	metadata: std::fs::Metadata,
	original_json: String,
	words: Vec<f64>,
}

fn deadline(end: Instant) -> Result<()> {
	ensure!(
		Instant::now() < end,
		"reference owner cooperative deadline exceeded"
	);
	Ok(())
}

impl Bound {
	pub(crate) fn receipt(&self) -> Value {
		let mut value = receipt(&self.root, &self.manifest, true);
		if let Some(map) = value.as_object_mut() {
			map.remove("reused");
		}
		value["observed_from_owner_descriptor"] = serde_json::json!(true);
		value
	}

	pub(crate) async fn recheck(&mut self, end: Instant) -> Result<()> {
		deadline(end)?;
		super::verify_private_directory(&self.root).await?;
		let current = read_manifest_metadata(&self.root, &self.manifest.artifact_id).await?;
		ensure!(
			serde_json::to_value(&current)? == serde_json::to_value(&self.manifest)?,
			"reference owner manifest changed"
		);
		let (_file, meta) = open_manifest_model(&self.root, &current.artifact_id, &current).await?;
		rea_files::ensure_unchanged(&self.metadata, &meta)?;
		rea_files::ensure_unchanged(&self.metadata, &self.file.metadata().await?)?;
		weight_policy::authenticate(
			&mut self.file,
			&current.target_sha256,
			&self.original_json,
			&self.words,
		)
		.await?;
		rea_files::ensure_unchanged(&self.metadata, &self.file.metadata().await?)?;
		deadline(end)
	}
}

impl Expected {
	pub(crate) async fn new(
		params: PatchTensorParams,
		original_json: String,
		before: Vec<f64>,
		after: Vec<f64>,
		roots: &[PathBuf],
		end: Instant,
	) -> Result<Self> {
		deadline(end)?;
		ensure!(
			Path::new(&params.path).is_absolute() && params.path.len() <= 4096,
			"reference owner requires a bounded absolute source path"
		);
		let (mut source, source_metadata) =
			rea_files::open_confined(Path::new(&params.path), roots).await?;
		weight_policy::authenticate(
			&mut source,
			&params.expected_sha256,
			&original_json,
			&before,
		)
		.await?;
		let report = rea_model::inspect_tensor_descriptor(&mut source, &params.tensor_name).await?;
		let patch = weight_tensor::prepare_fixed_network(&params, &report)?;
		let (source_sha256, target_sha256, changed_bytes) =
			super::transform(&mut source, None, &patch).await?;
		rea_files::ensure_unchanged(&source_metadata, &source.metadata().await?)?;
		ensure!(
			source_sha256 == params.expected_sha256,
			"reference source changed before intent"
		);
		let mut manifest = Manifest {
			schema: "hepta.weight.native-artifact.v1".into(),
			artifact_id: String::new(),
			kind: "fixed_network_patch".into(),
			source_path: params.path.clone(),
			no_op: source_sha256 == target_sha256,
			source_sha256,
			target_sha256,
			patch,
			parent_artifact_id: None,
			changed_bytes,
		};
		manifest.artifact_id = id_for(&manifest)?;
		deadline(end)?;
		Ok(Self {
			params,
			manifest,
			original_json,
			before,
			after,
			source,
			source_metadata,
		})
	}

	pub(crate) fn artifact_id(&self) -> &str {
		&self.manifest.artifact_id
	}
	pub(crate) fn candidate_sha256(&self) -> &str {
		&self.manifest.target_sha256
	}

	pub(crate) async fn source_recheck(&mut self, roots: &[PathBuf], end: Instant) -> Result<()> {
		deadline(end)?;
		let (_file, meta) = rea_files::open_confined(Path::new(&self.params.path), roots).await?;
		rea_files::ensure_unchanged(&self.source_metadata, &meta)?;
		rea_files::ensure_unchanged(&self.source_metadata, &self.source.metadata().await?)?;
		weight_policy::authenticate(
			&mut self.source,
			&self.manifest.source_sha256,
			&self.original_json,
			&self.before,
		)
		.await?;
		deadline(end)
	}

	async fn open(
		&self,
		state: &Path,
		manifest: Manifest,
		words: &[f64],
		end: Instant,
	) -> Result<Option<Bound>> {
		deadline(end)?;
		let root = state.join("weight-artifacts-v1");
		match tokio::fs::symlink_metadata(root.join(&manifest.artifact_id)).await {
			Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
			Err(error) => return Err(error.into()),
			Ok(_) => {}
		}
		super::verify_private_directory(&root).await?;
		let current = read_manifest_metadata(&root, &manifest.artifact_id).await?;
		ensure!(
			serde_json::to_value(&current)? == serde_json::to_value(&manifest)?,
			"reference owner artifact differs from exact prepublication intent"
		);
		let (mut file, metadata) =
			open_manifest_model(&root, &manifest.artifact_id, &manifest).await?;
		weight_policy::authenticate(
			&mut file,
			&manifest.target_sha256,
			&self.original_json,
			words,
		)
		.await?;
		rea_files::ensure_unchanged(&metadata, &file.metadata().await?)?;
		deadline(end)?;
		Ok(Some(Bound {
			root,
			manifest,
			file,
			metadata,
			original_json: self.original_json.clone(),
			words: words.to_vec(),
		}))
	}

	pub(crate) async fn candidate(&self, state: &Path, end: Instant) -> Result<Option<Bound>> {
		self.open(state, self.manifest.clone(), &self.after, end)
			.await
	}

	pub(crate) async fn publish(&self, roots: &[PathBuf], state: &Path) -> Result<()> {
		let value = super::apply_with_scope(
			self.params.clone(),
			roots,
			state,
			None,
			None,
			super::PatchScope::FixedNetwork4324,
		)
		.await?;
		ensure!(
			value["artifact_id"] == self.manifest.artifact_id
				&& value["sha256"] == self.manifest.target_sha256,
			"reference publication does not match owner expectation"
		);
		Ok(())
	}

	fn inverse(&self, state: &Path) -> Result<Manifest> {
		let mut inverse = self.manifest.clone();
		inverse.kind = "fixed_network_restore".into();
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
		self.open(state, self.inverse(state)?, &self.before, end)
			.await
	}

	pub(crate) async fn restore(&self, state: &Path, end: Instant) -> Result<Bound> {
		let value = super::restore_with_state(self.artifact_id(), state).await?;
		ensure!(
			value["artifact_id"] == self.inverse(state)?.artifact_id
				&& value["sha256"] == self.manifest.source_sha256,
			"reference inverse does not match complete original commitment"
		);
		self.restored(state, end)
			.await?
			.context("reference inverse publication absent")
	}
}
