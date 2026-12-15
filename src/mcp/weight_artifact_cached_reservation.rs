// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Closed two-slot reservation beneath the canonical immutable artifact owner.
//! A full fsynced parent reservation precedes candidate visibility. Promotion
//! consumes no new slot or bytes and never requires a damaged candidate to be
//! readable. A reservation is not a receipt of an observed inverse operation.

use anyhow::{ensure, Context, Result};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::time::Instant;
use tokio::io::AsyncWriteExt;

use super::super as artifact;
use super::{authenticate, Bound, Expected, Manifest};
use crate::mcp::{rea_evidence, rea_files, weight_cached_readout, weight_config};
use weight_cached_readout::{deadline, sha};

fn reservation_names(
	expected: &Expected,
	state: &Path,
	intent_hash: &str,
) -> Result<(String, String)> {
	ensure!(
		weight_config::valid_sha256(intent_hash),
		"cached reservation requires the complete intent digest"
	);
	let inverse = expected.inverse(state)?;
	let key = sha(format!(
		"hepta.cached-readout.pair-reservation.v1\n{intent_hash}\n{}\n{}\n",
		expected.artifact_id(),
		inverse.artifact_id
	)
	.as_bytes());
	Ok((
		format!(".pending-cached-readout-{key}-parent"),
		format!(".pending-cached-readout-{key}-candidate"),
	))
}

async fn root_recheck(root: &Path, lock: &File) -> Result<()> {
	use std::os::unix::fs::MetadataExt;
	artifact::verify_private_directory(root).await?;
	let current = tokio::fs::symlink_metadata(root).await?;
	let pinned = lock.metadata()?;
	ensure!(
		current.dev() == pinned.dev() && current.ino() == pinned.ino(),
		"cached paired store path was rebound"
	);
	Ok(())
}

async fn exists(path: &Path) -> Result<bool> {
	match tokio::fs::symlink_metadata(path).await {
		Ok(_) => Ok(true),
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
		Err(error) => Err(error.into()),
	}
}

/// Validate the exact canonical manifest and all parent bytes while they are
/// still a reservation. The deterministic private name binds both artifact IDs
/// and the original intent digest, without a third unaccounted store member.
async fn validate_reservation(
	root: &Path,
	name: &str,
	expected: &Expected,
	inverse: &Manifest,
	until: Instant,
) -> Result<()> {
	deadline(until)?;
	let path = root.join(name);
	artifact::verify_private_directory(&path).await?;
	let mut directory = tokio::fs::read_dir(&path).await?;
	let mut names = Vec::new();
	while let Some(member) = directory.next_entry().await? {
		ensure!(names.len() < 2, "cached reservation contains extra members");
		names.push(member.file_name());
	}
	names.sort();
	ensure!(
		names
			== [
				std::ffi::OsString::from("manifest.json"),
				std::ffi::OsString::from("model.safetensors")
			],
		"cached parent reservation is incomplete"
	);
	let bytes = rea_files::read_private_bounded(
		&path.join("manifest.json"),
		&[root.into()],
		artifact::MAX_MANIFEST_BYTES,
	)
	.await?;
	let value: Manifest = serde_json::from_value(rea_evidence::parse_unique_json(&bytes)?)?;
	ensure!(
		serde_json::to_value(&value)? == serde_json::to_value(inverse)?,
		"cached parent reservation differs from the exact intent-derived inverse"
	);
	let (mut file, before) = artifact::open_manifest_model(root, name, inverse).await?;
	authenticate(&mut file, &expected.parent, &inverse.target_sha256).await?;
	rea_files::ensure_unchanged(&before, &file.metadata().await?)?;
	deadline(until)
}

async fn stage_parent(
	root: &Path,
	name: &str,
	expected: &Expected,
	inverse: &Manifest,
	until: Instant,
) -> Result<()> {
	deadline(until)?;
	let stage = root.join(name);
	ensure!(
		!exists(&stage).await?,
		"cached parent reservation already exists"
	);
	artifact::private_directory(&stage).await?;
	let mut output = artifact::create_private(&stage.join("model.safetensors")).await?;
	output.write_all(&expected.parent).await?;
	output.sync_all().await?;
	drop(output);
	let encoded = serde_json::to_vec(inverse)?;
	ensure!(
		encoded.len() as u64 <= artifact::MAX_MANIFEST_BYTES,
		"cached inverse manifest exceeds native budget"
	);
	let mut manifest = artifact::create_private(&stage.join("manifest.json")).await?;
	manifest.write_all(&encoded).await?;
	manifest.sync_all().await?;
	drop(manifest);
	tokio::fs::File::open(&stage).await?.sync_all().await?;
	tokio::fs::File::open(root).await?.sync_all().await?;
	validate_reservation(root, name, expected, inverse, until).await
}

/// Cannot be constructed by RPC. All fields originate in a closed complete
/// F32 adapter checked by the native tensor admission and transform.
pub(super) struct PreparedPair<'a> {
	root: PathBuf,
	lock: File,
	expected: &'a mut Expected,
	candidate_stage: String,
	candidate_exists: bool,
}

impl<'a> PreparedPair<'a> {
	pub(super) async fn admit(
		expected: &'a mut Expected,
		state: &Path,
		intent_hash: &str,
		until: Instant,
	) -> Result<Self> {
		deadline(until)?;
		let root = artifact::store_root(state).await?;
		let lock = artifact::lock_store(&root).await?;
		root_recheck(&root, &lock).await?;
		let (parent_stage, candidate_stage) = reservation_names(expected, state, intent_hash)?;
		let candidate_exists = expected.candidate(state, until).await?.is_some();
		let inverse = expected.inverse(state)?;
		let inverse_exists = expected.restored(state, until).await?.is_some();
		let reserved = exists(&root.join(&parent_stage)).await?;
		if reserved {
			validate_reservation(&root, &parent_stage, expected, &inverse, until).await?;
		}
		// Existing leftovers consume their original slots. No partial stage is
		// silently overwritten or cleaned; that evidence remains for recovery.
		ensure!(
			!exists(&root.join(&candidate_stage)).await?,
			"cached candidate stage already exists; use the original intent reconciliation"
		);
		let need_candidate = usize::from(!candidate_exists);
		let need_parent = usize::from(!inverse_exists && !reserved);
		let incoming_slots = need_candidate + need_parent;
		let incoming = (need_candidate as u64)
			* (expected.candidate.len() as u64 + artifact::MAX_MANIFEST_BYTES)
			+ (need_parent as u64) * (expected.parent.len() as u64 + artifact::MAX_MANIFEST_BYTES);
		artifact::quota_slots(&root, incoming, incoming_slots).await?;
		if need_parent != 0 {
			stage_parent(&root, &parent_stage, expected, &inverse, until).await?;
		}
		root_recheck(&root, &lock).await?;
		crate::mcp::weight_guard_journal::linux::failpoint("cached_after_reservation").await?;
		if need_candidate != 0 {
			deadline(until)?;
			let stage = root.join(&candidate_stage);
			artifact::private_directory(&stage).await?;
			let mut output = artifact::create_private(&stage.join("model.safetensors")).await?;
			let (source, metadata) = expected.source.as_mut().context(
				"new cached candidate publication requires its retained original source",
			)?;
			let (before, after, changed) =
				artifact::transform(source, Some(&mut output), &expected.snapshot.manifest.patch)
					.await?;
			rea_files::ensure_unchanged(metadata, &source.metadata().await?)?;
			ensure!(
				before == expected.snapshot.manifest.source_sha256
					&& after == expected.snapshot.manifest.target_sha256
					&& changed == expected.snapshot.manifest.changed_bytes,
				"cached native candidate transform differs from the paired expectation"
			);
			output.sync_all().await?;
			drop(output);
			let encoded = serde_json::to_vec(&expected.snapshot.manifest)?;
			ensure!(
				encoded.len() as u64 <= artifact::MAX_MANIFEST_BYTES,
				"cached candidate manifest exceeds native budget"
			);
			let mut manifest = artifact::create_private(&stage.join("manifest.json")).await?;
			manifest.write_all(&encoded).await?;
			manifest.sync_all().await?;
			drop(manifest);
			tokio::fs::File::open(&stage).await?.sync_all().await?;
			let (mut file, _) =
				artifact::open_manifest_model(&root, &candidate_stage, &expected.snapshot.manifest)
					.await?;
			authenticate(&mut file, &expected.candidate, expected.candidate_sha256()).await?;
		}
		// Both allocations and complete bytes exist before candidate rename.
		// Keep the same store flock through that transition.
		root_recheck(&root, &lock).await?;
		Ok(Self {
			root,
			lock,
			expected,
			candidate_stage,
			candidate_exists,
		})
	}

	pub(super) async fn publish(self, until: Instant) -> Result<()> {
		deadline(until)?;
		root_recheck(&self.root, &self.lock).await?;
		if !self.candidate_exists {
			artifact::rename_exclusive(
				&self.root.join(&self.candidate_stage),
				&self.root.join(self.expected.artifact_id()),
			)
			.await?;
		}
		tokio::fs::File::open(&self.root).await?.sync_all().await?;
		root_recheck(&self.root, &self.lock).await?;
		let state = self
			.root
			.parent()
			.context("cached artifact store has no state parent")?;
		let mut observed = self
			.expected
			.candidate(state, until)
			.await?
			.context("cached paired candidate publication is absent")?;
		observed.recheck(until).await?;
		Ok(())
	}
}

/// Promote only the complete reservation derived from this immutable intent.
/// No new file or directory is created here; quota cannot suppress compensation.
pub(super) async fn restore_reserved(
	expected: &Expected,
	state: &Path,
	intent_hash: &str,
	until: Instant,
) -> Result<Bound> {
	deadline(until)?;
	let root = state.join("weight-artifacts-v1");
	artifact::verify_private_directory(&root).await?;
	let lock = artifact::lock_store(&root).await?;
	root_recheck(&root, &lock).await?;
	if let Some(mut bound) = expected.restored(state, until).await? {
		bound.recheck(until).await?;
		return Ok(bound);
	}
	let (name, _) = reservation_names(expected, state, intent_hash)?;
	let inverse = expected.inverse(state)?;
	validate_reservation(&root, &name, expected, &inverse, until).await?;
	root_recheck(&root, &lock).await?;
	artifact::rename_exclusive(&root.join(&name), &root.join(&inverse.artifact_id)).await?;
	tokio::fs::File::open(&root).await?.sync_all().await?;
	root_recheck(&root, &lock).await?;
	let mut bound = expected
		.restored(state, until)
		.await?
		.context("cached inverse reservation promotion is absent")?;
	bound.recheck(until).await?;
	Ok(bound)
}
