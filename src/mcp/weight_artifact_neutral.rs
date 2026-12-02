// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Native canonical-neutral construction with a distinct immutable file owner.

use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use tokio::io::AsyncWriteExt;

use super::{
	create_private, hex, lock_store, private_directory, rename_exclusive, unchanged,
	verify_private_directory, STAGE_SEQUENCE,
};
use crate::mcp::{
	rea_evidence::parse_unique_json,
	rea_files, weight_confidence_gauge,
	weight_confidence_gauge_owned::CreateParams,
	weight_config, weight_policy,
	weight_semantic::core::{confidence_gauge as gauge, policy},
};

pub(in crate::mcp) const PROFILE: &str = "hepta.confidence-gauge.canonical-neutral-owner.v1";
const SCHEMA: &str = "hepta.weight.confidence-gauge-neutral.v1";
const LAYOUT: &str = "immutable-base4324-appended-belief49.v1";
const STORE: &str = "weight-neutral-artifacts-v1";
const MAX_MODEL: u64 = 3 * 1024 * 1024;
const MAX_MANIFEST: u64 = 64 * 1024;
const MAX_ENTRIES: usize = 128;
const MAX_STORE: u64 = 512 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Manifest {
	schema: String,
	artifact_id: String,
	creator_profile: String,
	creator_implementation_sha256: String,
	base_path: String,
	base_sha256: String,
	checkpoint_sha256: String,
	neutral_sha256: String,
	byte_length: u64,
	layout_version: String,
	control_arithmetic_profile: String,
	original_words: usize,
	neutral_words: usize,
}

/// Only this owner can construct the private source authority. It is never a
/// serializable tool parameter, and grants exactly one verified artifact root.
pub(in crate::mcp) struct PinnedNeutral {
	manifest: Manifest,
	directory: PathBuf,
	model: PathBuf,
}

impl PinnedNeutral {
	pub(in crate::mcp) fn id(&self) -> &str {
		&self.manifest.artifact_id
	}
	pub(in crate::mcp) fn path(&self) -> &Path {
		&self.model
	}
	pub(in crate::mcp) fn directory(&self) -> &Path {
		&self.directory
	}
	pub(in crate::mcp) fn sha256(&self) -> &str {
		&self.manifest.neutral_sha256
	}
	pub(in crate::mcp) fn require_source(
		&self,
		params: &weight_confidence_gauge::Params,
	) -> Result<()> {
		ensure!(
			params.base_path == self.manifest.base_path
				&& params.expected_base_sha256 == self.manifest.base_sha256
				&& params.expected_checkpoint_sha256 == self.manifest.checkpoint_sha256
				&& Path::new(&params.path) == self.model
				&& params.expected_sha256 == self.manifest.neutral_sha256,
			"owned confidence-gauge source capability differs from request"
		);
		Ok(())
	}
	pub(in crate::mcp) fn require_opened(&self, metadata: &std::fs::Metadata) -> Result<()> {
		private_inode(metadata)?;
		ensure!(
			metadata.len() == self.manifest.byte_length,
			"owned neutral source length changed"
		);
		Ok(())
	}
}

fn sha(bytes: &[u8]) -> String {
	hex(&Sha256::digest(bytes))
}

pub(in crate::mcp) fn implementation_sha256() -> String {
	let mut hash = Sha256::new();
	hash.update(b"hepta.confidence-gauge-neutral-owner-source.v1\0");
	hash.update(weight_confidence_gauge::implementation_sha256().as_bytes());
	for bytes in [
		include_bytes!("weight_artifact_neutral.rs").as_slice(),
		include_bytes!("weight_confidence_gauge_owned.rs").as_slice(),
		include_bytes!("rea_evidence.rs").as_slice(),
		include_bytes!("runtime/effect_owner_fence.rs").as_slice(),
	] {
		hash.update((bytes.len() as u64).to_le_bytes());
		hash.update(bytes);
	}
	hex(&hash.finalize())
}

fn valid_id(id: &str) -> bool {
	id.strip_prefix("wgn1_")
		.is_some_and(weight_config::valid_sha256)
}

fn id_for(manifest: &Manifest) -> Result<String> {
	let mut value = serde_json::to_value(manifest)?;
	value
		.as_object_mut()
		.context("neutral manifest must be an object")?
		.remove("artifact_id");
	let mut hash = Sha256::new();
	hash.update(b"hepta.canonical-neutral-manifest-id.v1\0");
	hash.update(serde_json::to_vec(&value)?);
	Ok(format!("wgn1_{}", hex(&hash.finalize())))
}

fn canonical(
	checkpoint: &str,
	checkpoint_sha: &str,
	base_sha: &str,
) -> Result<(Vec<f64>, Vec<u8>)> {
	ensure!(
		checkpoint.len() <= 1024 * 1024
			&& weight_config::valid_sha256(checkpoint_sha)
			&& weight_config::valid_sha256(base_sha)
			&& sha(checkpoint.as_bytes()) == checkpoint_sha,
		"neutral checkpoint identity or byte budget differs"
	);
	let original = parse_unique_json(checkpoint.as_bytes())?;
	let program = policy::admit_confidence_gauge(original.clone(), original)?;
	let bytes = weight_confidence_gauge::container(checkpoint, base_sha, &program.before)?;
	Ok((program.before, bytes))
}

fn prepare(params: &CreateParams) -> Result<(Vec<f64>, Vec<u8>)> {
	ensure!(
		cfg!(target_os = "linux"),
		"native neutral publication requires Linux"
	);
	ensure!(
		serde_json::to_vec(params)?.len() <= MAX_MODEL as usize
			&& params.profile == PROFILE
			&& params.expected_implementation_sha256 == implementation_sha256(),
		"neutral creator profile, identity or request budget differs"
	);
	ensure!(
		params.base_path.len() <= 4096 && Path::new(&params.base_path).is_absolute(),
		"neutral creator requires an absolute bounded workspace source"
	);
	canonical(
		&params.checkpoint_json,
		&params.expected_checkpoint_sha256,
		&params.expected_base_sha256,
	)
}

fn private_inode(metadata: &std::fs::Metadata) -> Result<()> {
	ensure!(metadata.is_file(), "neutral member must be a regular file");
	#[cfg(unix)]
	{
		use std::os::unix::fs::MetadataExt;
		ensure!(
			metadata.nlink() == 1
				&& metadata.uid() == unsafe { libc::geteuid() }
				&& metadata.mode() & 0o777 == 0o600,
			"neutral member must be private, owned and singly linked"
		);
	}
	#[cfg(not(unix))]
	bail!("neutral ownership requires Unix");
	Ok(())
}

async fn store_root(state: &Path) -> Result<PathBuf> {
	ensure!(state.is_absolute(), "neutral state root must be absolute");
	tokio::fs::create_dir_all(state).await?;
	let metadata = tokio::fs::symlink_metadata(state).await?;
	ensure!(
		metadata.is_dir() && !metadata.file_type().is_symlink(),
		"neutral state root must not be a symlink"
	);
	let root = state.join(STORE);
	private_directory(&root).await?;
	tokio::fs::File::open(state).await?.sync_all().await?;
	Ok(root)
}

async fn members(directory: &Path, complete: bool) -> Result<u64> {
	verify_private_directory(directory).await?;
	let mut entries = tokio::fs::read_dir(directory).await?;
	let mut names = Vec::new();
	let mut bytes = 0_u64;
	while let Some(entry) = entries.next_entry().await? {
		let name = entry
			.file_name()
			.into_string()
			.map_err(|_| anyhow::anyhow!("neutral member name"))?;
		let limit = match name.as_str() {
			"model.safetensors" => MAX_MODEL,
			"manifest.json" => MAX_MANIFEST,
			_ => bail!("unexpected neutral artifact member"),
		};
		let metadata = tokio::fs::symlink_metadata(entry.path()).await?;
		private_inode(&metadata)?;
		ensure!(
			!metadata.file_type().is_symlink() && metadata.len() <= limit,
			"neutral member type or byte budget differs"
		);
		bytes = bytes
			.checked_add(metadata.len())
			.context("neutral quota overflow")?;
		names.push(name);
		ensure!(names.len() <= 2, "neutral artifact member budget");
	}
	if complete {
		names.sort();
		ensure!(
			names == ["manifest.json", "model.safetensors"],
			"neutral artifact is incomplete"
		);
	}
	Ok(bytes)
}

async fn quota(root: &Path, incoming: u64) -> Result<()> {
	let mut entries = tokio::fs::read_dir(root).await?;
	let mut count = 0_usize;
	let mut bytes = 0_u64;
	while let Some(entry) = entries.next_entry().await? {
		let name = entry
			.file_name()
			.into_string()
			.map_err(|_| anyhow::anyhow!("neutral entry name"))?;
		ensure!(
			valid_id(&name) || name.starts_with(".pending-neutral-"),
			"unexpected neutral store entry"
		);
		count += 1;
		ensure!(
			count < MAX_ENTRIES,
			"neutral artifact count budget exhausted"
		);
		bytes = bytes
			.checked_add(members(&entry.path(), valid_id(&name)).await?)
			.context("neutral store quota overflow")?;
	}
	ensure!(
		bytes
			.checked_add(incoming)
			.is_some_and(|size| size <= MAX_STORE),
		"neutral artifact store exceeds its 512 MiB budget"
	);
	Ok(())
}

async fn read_checked(
	root: &Path,
	id: &str,
	base_path: &str,
	base_sha: &str,
	checkpoint: &str,
	checkpoint_sha: &str,
) -> Result<PinnedNeutral> {
	ensure!(valid_id(id), "invalid canonical-neutral artifact identity");
	verify_private_directory(root).await?;
	let directory = root.join(id);
	members(&directory, true).await?;
	let bytes = rea_files::read_private_bounded(
		&directory.join("manifest.json"),
		std::slice::from_ref(&directory),
		MAX_MANIFEST,
	)
	.await?;
	let manifest: Manifest = serde_json::from_value(parse_unique_json(&bytes)?)?;
	ensure!(
		manifest.schema == SCHEMA
			&& manifest.artifact_id == id
			&& manifest.creator_profile == PROFILE
			&& manifest.creator_implementation_sha256 == implementation_sha256()
			&& manifest.base_path == base_path
			&& manifest.base_sha256 == base_sha
			&& manifest.checkpoint_sha256 == checkpoint_sha
			&& manifest.layout_version == LAYOUT
			&& manifest.control_arithmetic_profile == gauge::ARITHMETIC
			&& manifest.original_words == policy::NETWORK_WORDS
			&& manifest.neutral_words == gauge::WORDS
			&& manifest.byte_length <= MAX_MODEL
			&& weight_config::valid_sha256(&manifest.neutral_sha256)
			&& id_for(&manifest)? == id
			&& bytes == serde_json::to_vec(&manifest)?,
		"canonical-neutral manifest identity differs"
	);
	let (_, expected) = canonical(checkpoint, checkpoint_sha, base_sha)?;
	ensure!(
		expected.len() as u64 == manifest.byte_length && sha(&expected) == manifest.neutral_sha256,
		"neutral manifest does not describe the canonical original checkpoint"
	);
	let model = directory.join("model.safetensors");
	let actual =
		rea_files::read_private_bounded(&model, std::slice::from_ref(&directory), MAX_MODEL)
			.await?;
	ensure!(
		actual == expected && sha(&actual) == manifest.neutral_sha256,
		"native neutral complete canonical bytes differ"
	);
	Ok(PinnedNeutral {
		manifest,
		directory,
		model,
	})
}

pub(in crate::mcp) async fn pin(
	id: &str,
	state: &Path,
	base_path: &str,
	base_sha: &str,
	checkpoint: &str,
	checkpoint_sha: &str,
) -> Result<PinnedNeutral> {
	read_checked(
		&state.join(STORE),
		id,
		base_path,
		base_sha,
		checkpoint,
		checkpoint_sha,
	)
	.await
}

fn receipt(capability: &PinnedNeutral, reused: bool) -> Value {
	let m = &capability.manifest;
	json!({
		"schema":"hepta.weight.confidence-gauge-neutral-receipt.v1",
		"profile":PROFILE,"implementation_sha256":m.creator_implementation_sha256,
		"neutral_artifact_id":m.artifact_id,"neutral_path":capability.model,
		"neutral_sha256":m.neutral_sha256,"byte_length":m.byte_length,
		"base_sha256":m.base_sha256,"checkpoint_sha256":m.checkpoint_sha256,
		"original_words":m.original_words,"neutral_words":m.neutral_words,
		"mutable_tail_words":49,"reused":reused,"native_construction":true,
		"source_modified":false,"behavior_evaluated":false,"model_forward_calls":0,
		"production_eligible":false,"active_model_pointer_changed":false,
		"production_activation_supported":false,"process_crash_compensation_claimed":false
	})
}

pub(in crate::mcp) async fn create_with_roots(
	params: CreateParams,
	roots: &[PathBuf],
	state: &Path,
) -> Result<Value> {
	let (values, bytes) = prepare(&params)?;
	ensure!(
		!Path::new(&params.base_path).starts_with(state),
		"neutral original must be a workspace source outside private state"
	);
	let (mut source, before) =
		rea_files::open_confined(Path::new(&params.base_path), roots).await?;
	#[cfg(unix)]
	{
		use std::os::unix::fs::MetadataExt;
		ensure!(
			before.nlink() == 1,
			"neutral original source must be singly linked"
		);
	}
	weight_policy::authenticate(
		&mut source,
		&params.expected_base_sha256,
		&params.checkpoint_json,
		&values[..policy::NETWORK_WORDS],
	)
	.await?;
	unchanged(&before, &source.metadata().await?)?;
	let mut manifest = Manifest {
		schema: SCHEMA.into(),
		artifact_id: String::new(),
		creator_profile: PROFILE.into(),
		creator_implementation_sha256: implementation_sha256(),
		base_path: params.base_path.clone(),
		base_sha256: params.expected_base_sha256.clone(),
		checkpoint_sha256: params.expected_checkpoint_sha256.clone(),
		neutral_sha256: sha(&bytes),
		byte_length: bytes.len() as u64,
		layout_version: LAYOUT.into(),
		control_arithmetic_profile: gauge::ARITHMETIC.into(),
		original_words: policy::NETWORK_WORDS,
		neutral_words: gauge::WORDS,
	};
	manifest.artifact_id = id_for(&manifest)?;
	let encoded = serde_json::to_vec(&manifest)?;
	ensure!(
		encoded.len() as u64 <= MAX_MANIFEST,
		"neutral manifest byte budget"
	);
	let root = store_root(state).await?;
	let _lock = lock_store(&root).await?;
	let destination = root.join(&manifest.artifact_id);
	match tokio::fs::symlink_metadata(&destination).await {
		Ok(_) => {
			let cap = read_checked(
				&root,
				&manifest.artifact_id,
				&params.base_path,
				&params.expected_base_sha256,
				&params.checkpoint_json,
				&params.expected_checkpoint_sha256,
			)
			.await?;
			weight_policy::authenticate(
				&mut source,
				&params.expected_base_sha256,
				&params.checkpoint_json,
				&values[..policy::NETWORK_WORDS],
			)
			.await?;
			unchanged(&before, &source.metadata().await?)?;
			tokio::fs::File::open(&root).await?.sync_all().await?;
			return Ok(receipt(&cap, true));
		}
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
		Err(error) => return Err(error.into()),
	}
	quota(&root, bytes.len() as u64 + encoded.len() as u64).await?;
	let nanos = std::time::SystemTime::now()
		.duration_since(std::time::UNIX_EPOCH)?
		.as_nanos();
	let sequence = STAGE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
	let stage = root.join(format!(
		".pending-neutral-{}-{nanos}-{sequence}",
		std::process::id()
	));
	let mut builder = tokio::fs::DirBuilder::new();
	#[cfg(unix)]
	builder.mode(0o700);
	builder.create(&stage).await?;
	verify_private_directory(&stage).await?;
	let result = async {
		let mut output = create_private(&stage.join("model.safetensors")).await?;
		output.write_all(&bytes).await?;
		output.sync_all().await?;
		drop(output);
		let mut manifest_file = create_private(&stage.join("manifest.json")).await?;
		manifest_file.write_all(&encoded).await?;
		manifest_file.sync_all().await?;
		drop(manifest_file);
		tokio::fs::File::open(&stage).await?.sync_all().await?;
		#[cfg(all(test, target_os = "linux"))]
		tests::before_publication(&root).await;
		weight_policy::authenticate(
			&mut source,
			&params.expected_base_sha256,
			&params.checkpoint_json,
			&values[..policy::NETWORK_WORDS],
		)
		.await?;
		unchanged(&before, &source.metadata().await?)?;
		rename_exclusive(&stage, &destination).await?;
		tokio::fs::File::open(&root).await?.sync_all().await?;
		let cap = read_checked(
			&root,
			&manifest.artifact_id,
			&params.base_path,
			&params.expected_base_sha256,
			&params.checkpoint_json,
			&params.expected_checkpoint_sha256,
		)
		.await?;
		Ok::<_, anyhow::Error>(receipt(&cap, false))
	}
	.await;
	// A published final directory survives any readback error. Only this known,
	// still-unpublished stage can be removed by the ordinary failure path.
	match tokio::fs::symlink_metadata(&stage).await {
		Ok(_) => {
			verify_private_directory(&stage).await?;
			tokio::fs::remove_dir_all(&stage)
				.await
				.context("neutral own-stage cleanup failed")?;
			tokio::fs::File::open(&root).await?.sync_all().await?;
		}
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
		Err(error) => return Err(error.into()),
	}
	result
}

#[cfg(all(test, target_os = "linux"))]
#[path = "weight_artifact_neutral_tests.rs"]
mod tests;
