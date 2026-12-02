// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Immutable compiled control programs over an unchanged authenticated model.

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
	rea_files, weight_config, weight_forward, weight_policy,
	weight_semantic::core::{policy, terminal_permutation},
	weight_terminal_permutation::{self as controller, CreateParams},
};

pub(in crate::mcp) const PROFILE: &str = "hepta.terminal-permutation.program-owner.v1";
const SCHEMA: &str = "hepta.weight.structural-program.v1";
const STORE: &str = "weight-program-artifacts-v1";
const LAYOUT: &str = "unchanged-original85-48-4-container.v1";
const MAX_MODEL: u64 = 3 * 1024 * 1024;
const MAX_MANIFEST: u64 = 64 * 1024;
const MAX_ENTRIES: usize = 128;
const MAX_STORE: u64 = 512 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum ProgramKind {
	BaselineDecoderV1,
	NormalizedTerminalPermutationV1,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Manifest {
	schema: String,
	artifact_id: String,
	creator_profile: String,
	creator_implementation_sha256: String,
	program_kind: ProgramKind,
	semantic_profile: String,
	operator_implementation_sha256: String,
	base_path: String,
	base_sha256: String,
	checkpoint_sha256: String,
	model_sha256: String,
	byte_length: u64,
	layout_version: String,
	network_words: usize,
	changed_network_words: usize,
	network_payload_sha256: String,
	target_contract_sha256: String,
	control_arithmetic_profile: String,
	restoration_artifact_id: Option<String>,
}

/// A complete original-container observation; callers cannot forge its fields.
pub(in crate::mcp) struct Source {
	params: CreateParams,
	words: Vec<f64>,
	bytes: Vec<u8>,
}

impl Source {
	pub(in crate::mcp) fn words(&self) -> &[f64] {
		&self.words
	}
	pub(in crate::mcp) fn checkpoint(&self) -> &str {
		&self.params.checkpoint_json
	}
	pub(in crate::mcp) fn bytes(&self) -> &[u8] {
		&self.bytes
	}
}

/// Private files are usable only after the program owner has authenticated both.
pub(in crate::mcp) struct PinnedPair {
	baseline: Manifest,
	candidate: Manifest,
	root: PathBuf,
}

impl PinnedPair {
	pub(in crate::mcp) fn candidate_id(&self) -> &str {
		&self.candidate.artifact_id
	}
	pub(in crate::mcp) fn baseline_id(&self) -> &str {
		&self.baseline.artifact_id
	}
	pub(in crate::mcp) fn candidate_receipt(&self) -> Value {
		artifact_receipt(&self.candidate, &self.root)
	}
	pub(in crate::mcp) fn restoration_receipt(&self) -> Value {
		artifact_receipt(&self.baseline, &self.root)
	}
}

fn sha(bytes: &[u8]) -> String {
	hex(&Sha256::digest(bytes))
}

pub(in crate::mcp) fn implementation_sha256() -> String {
	let mut hash = Sha256::new();
	hash.update(b"hepta.structural-program-owner-source.v1\0");
	hash.update(controller::implementation_sha256().as_bytes());
	hash.update(include_bytes!("weight_artifact_program.rs"));
	hex(&hash.finalize())
}

fn valid_id(id: &str) -> bool {
	id.strip_prefix("wsp1_")
		.is_some_and(weight_config::valid_sha256)
}

fn id_for(manifest: &Manifest) -> Result<String> {
	let mut value = serde_json::to_value(manifest)?;
	value
		.as_object_mut()
		.context("program manifest object")?
		.remove("artifact_id");
	let mut hash = Sha256::new();
	hash.update(b"hepta.compiled-structural-program-manifest.v1\0");
	hash.update(serde_json::to_vec(&value)?);
	Ok(format!("wsp1_{}", hex(&hash.finalize())))
}

fn validate_source_request(params: &CreateParams) -> Result<Vec<f64>> {
	ensure!(
		cfg!(target_os = "linux")
			&& serde_json::to_vec(params)?.len() <= MAX_MODEL as usize
			&& params.profile == PROFILE
			&& params.expected_implementation_sha256 == implementation_sha256(),
		"structural creator platform, profile, identity or request budget differs"
	);
	ensure!(
		params.base_path.len() <= 4096
			&& Path::new(&params.base_path).is_absolute()
			&& !Path::new(&params.base_path)
				.components()
				.any(|part| matches!(part, std::path::Component::ParentDir)),
		"structural source must be an absolute bounded workspace path without parent components"
	);
	ensure!(
		params.checkpoint_json.len() <= 1024 * 1024
			&& weight_config::valid_sha256(&params.expected_base_sha256)
			&& weight_config::valid_sha256(&params.expected_checkpoint_sha256)
			&& sha(params.checkpoint_json.as_bytes()) == params.expected_checkpoint_sha256,
		"structural checkpoint identity or byte budget differs"
	);
	let program =
		policy::admit_terminal_permutation(parse_unique_json(params.checkpoint_json.as_bytes())?)?;
	ensure!(
		program.before.len() == policy::NETWORK_WORDS,
		"structural network geometry"
	);
	Ok(program.before)
}

pub(in crate::mcp) async fn capture_source(
	params: &CreateParams,
	roots: &[PathBuf],
	state: &Path,
) -> Result<Source> {
	let words = validate_source_request(params)?;
	let path = Path::new(&params.base_path);
	ensure!(
		!path.starts_with(state),
		"structural original must be a workspace source"
	);
	let resolved = tokio::fs::canonicalize(path).await?;
	match tokio::fs::canonicalize(state).await {
		Ok(private) => ensure!(
			!resolved.starts_with(private),
			"structural source resolves inside private state"
		),
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
		Err(error) => return Err(error.into()),
	}
	let (mut file, before) = rea_files::open_confined(path, roots).await?;
	ensure!(
		before.len() <= MAX_MODEL,
		"structural source exceeds full-container budget"
	);
	#[cfg(unix)]
	{
		use std::os::unix::fs::MetadataExt;
		ensure!(
			before.nlink() == 1,
			"structural source must be singly linked"
		);
	}
	weight_policy::authenticate(
		&mut file,
		&params.expected_base_sha256,
		&params.checkpoint_json,
		&words,
	)
	.await?;
	let (digest, bytes) =
		weight_forward::capture(&mut file, before.len(), 0, before.len() as usize).await?;
	ensure!(
		digest == params.expected_base_sha256 && bytes.len() as u64 <= MAX_MODEL,
		"structural full-container capture differs"
	);
	unchanged(&before, &file.metadata().await?)?;
	Ok(Source {
		params: params.clone(),
		words,
		bytes,
	})
}

pub(in crate::mcp) async fn verify_source(
	source: &Source,
	roots: &[PathBuf],
	state: &Path,
) -> Result<()> {
	let current = capture_source(&source.params, roots, state).await?;
	ensure!(
		current.bytes == source.bytes,
		"original structural model bytes changed"
	);
	Ok(())
}

fn manifests(source: &Source) -> Result<(Manifest, Manifest)> {
	let payload: Vec<u8> = source
		.words
		.iter()
		.flat_map(|value| value.to_le_bytes())
		.collect();
	let mut baseline = Manifest {
		schema: SCHEMA.into(),
		artifact_id: String::new(),
		creator_profile: PROFILE.into(),
		creator_implementation_sha256: implementation_sha256(),
		program_kind: ProgramKind::BaselineDecoderV1,
		semantic_profile: "hepta.joint-renewal.original-decoder.v1".into(),
		operator_implementation_sha256: controller::implementation_sha256(),
		base_path: source.params.base_path.clone(),
		base_sha256: source.params.expected_base_sha256.clone(),
		checkpoint_sha256: source.params.expected_checkpoint_sha256.clone(),
		model_sha256: sha(&source.bytes),
		byte_length: source.bytes.len() as u64,
		layout_version: LAYOUT.into(),
		network_words: policy::NETWORK_WORDS,
		changed_network_words: 0,
		network_payload_sha256: sha(&payload),
		target_contract_sha256: sha(include_bytes!("weight_semantic/target_contract.json")),
		control_arithmetic_profile: "hepta.joint-renewal.original-f64-decoder.v1".into(),
		restoration_artifact_id: None,
	};
	ensure!(
		baseline.model_sha256 == baseline.base_sha256,
		"structural copy differs from original"
	);
	baseline.artifact_id = id_for(&baseline)?;
	let mut candidate = baseline.clone();
	candidate.artifact_id.clear();
	candidate.program_kind = ProgramKind::NormalizedTerminalPermutationV1;
	candidate.semantic_profile = terminal_permutation::PROFILE.into();
	candidate.control_arithmetic_profile = terminal_permutation::ARITHMETIC.into();
	candidate.restoration_artifact_id = Some(baseline.artifact_id.clone());
	candidate.artifact_id = id_for(&candidate)?;
	Ok((baseline, candidate))
}

fn private_inode(metadata: &std::fs::Metadata) -> Result<()> {
	ensure!(
		metadata.is_file(),
		"structural member must be a regular file"
	);
	#[cfg(unix)]
	{
		use std::os::unix::fs::MetadataExt;
		ensure!(
			metadata.nlink() == 1
				&& metadata.uid() == unsafe { libc::geteuid() }
				&& metadata.mode() & 0o777 == 0o600,
			"structural member must be private, owned and singly linked"
		);
	}
	#[cfg(not(unix))]
	bail!("structural ownership requires Unix");
	Ok(())
}

async fn store_root(state: &Path) -> Result<PathBuf> {
	ensure!(
		state.is_absolute(),
		"structural state root must be absolute"
	);
	let mut builder = tokio::fs::DirBuilder::new();
	builder.recursive(true);
	#[cfg(unix)]
	builder.mode(0o700);
	builder.create(state).await?;
	verify_private_directory(state).await?;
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
			.map_err(|_| anyhow::anyhow!("structural member name"))?;
		let limit = match name.as_str() {
			"model.safetensors" => MAX_MODEL,
			"manifest.json" => MAX_MANIFEST,
			_ => bail!("unexpected structural artifact member"),
		};
		let metadata = tokio::fs::symlink_metadata(entry.path()).await?;
		private_inode(&metadata)?;
		ensure!(
			!metadata.file_type().is_symlink() && metadata.len() <= limit,
			"structural member type or size"
		);
		bytes = bytes
			.checked_add(metadata.len())
			.context("structural quota overflow")?;
		names.push(name);
		ensure!(names.len() <= 2, "structural member count");
	}
	if complete {
		names.sort();
		ensure!(
			names == ["manifest.json", "model.safetensors"],
			"structural artifact incomplete"
		);
	}
	Ok(bytes)
}

async fn quota(root: &Path, incoming_entries: usize, incoming_bytes: u64) -> Result<()> {
	let mut entries = tokio::fs::read_dir(root).await?;
	let mut count = 0_usize;
	let mut bytes = 0_u64;
	while let Some(entry) = entries.next_entry().await? {
		let name = entry
			.file_name()
			.into_string()
			.map_err(|_| anyhow::anyhow!("structural entry name"))?;
		ensure!(
			valid_id(&name) || name.starts_with(".pending-program-"),
			"unexpected structural store entry"
		);
		count += 1;
		ensure!(count <= MAX_ENTRIES, "structural existing entry budget");
		bytes = bytes
			.checked_add(members(&entry.path(), valid_id(&name)).await?)
			.context("structural store overflow")?;
	}
	ensure!(
		count
			.checked_add(incoming_entries)
			.is_some_and(|n| n <= MAX_ENTRIES),
		"structural pair exceeds entry budget"
	);
	ensure!(
		bytes
			.checked_add(incoming_bytes)
			.is_some_and(|n| n <= MAX_STORE),
		"structural store exceeds 512 MiB"
	);
	Ok(())
}

async fn read_checked(root: &Path, expected: &Manifest, source: &Source) -> Result<()> {
	ensure!(
		valid_id(&expected.artifact_id),
		"invalid structural artifact identity"
	);
	verify_private_directory(root).await?;
	let directory = root.join(&expected.artifact_id);
	members(&directory, true).await?;
	let raw = rea_files::read_private_bounded(
		&directory.join("manifest.json"),
		std::slice::from_ref(&directory),
		MAX_MANIFEST,
	)
	.await?;
	let manifest: Manifest = serde_json::from_value(parse_unique_json(&raw)?)?;
	ensure!(
		manifest == *expected
			&& id_for(&manifest)? == manifest.artifact_id
			&& raw == serde_json::to_vec(expected)?,
		"structural manifest identity or canonical fields differ"
	);
	let bytes = rea_files::read_private_bounded(
		&directory.join("model.safetensors"),
		std::slice::from_ref(&directory),
		MAX_MODEL,
	)
	.await?;
	ensure!(
		bytes == source.bytes && sha(&bytes) == expected.model_sha256,
		"structural complete model copy differs"
	);
	Ok(())
}

pub(in crate::mcp) async fn pin_pair(
	id: &str,
	state: &Path,
	source: &Source,
) -> Result<PinnedPair> {
	let (baseline, candidate) = manifests(source)?;
	ensure!(
		id == candidate.artifact_id && valid_id(id),
		"candidate is not the bound compiled terminal program"
	);
	let root = state.join(STORE);
	read_checked(&root, &baseline, source).await?;
	read_checked(&root, &candidate, source).await?;
	Ok(PinnedPair {
		baseline,
		candidate,
		root,
	})
}

fn artifact_receipt(manifest: &Manifest, root: &Path) -> Value {
	json!({
		"artifact_id":manifest.artifact_id,"artifact_path":root.join(&manifest.artifact_id).join("model.safetensors"),
		"manifest_path":root.join(&manifest.artifact_id).join("manifest.json"),
		"program_kind":manifest.program_kind,"semantic_profile":manifest.semantic_profile,
		"model_sha256":manifest.model_sha256,"model_bytes":manifest.byte_length,
		"checkpoint_sha256":manifest.checkpoint_sha256,"restoration_artifact_id":manifest.restoration_artifact_id,
		"changed_network_words":0,"tensor_patch_used":false,"behavior_evaluated":false,
		"active_model_pointer_changed":false,"production_activation_supported":false
	})
}

async fn exists(root: &Path, manifest: &Manifest) -> Result<bool> {
	match tokio::fs::symlink_metadata(root.join(&manifest.artifact_id)).await {
		Ok(_) => Ok(true),
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
		Err(error) => Err(error.into()),
	}
}

async fn publish(
	root: &Path,
	manifest: &Manifest,
	source: &Source,
	roots: &[PathBuf],
	state: &Path,
) -> Result<()> {
	if exists(root, manifest).await? {
		return read_checked(root, manifest, source).await;
	}
	let encoded = serde_json::to_vec(manifest)?;
	ensure!(
		encoded.len() as u64 <= MAX_MANIFEST,
		"structural manifest bound"
	);
	let sequence = STAGE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
	let nanos = std::time::SystemTime::now()
		.duration_since(std::time::UNIX_EPOCH)?
		.as_nanos();
	let stage = root.join(format!(
		".pending-program-{}-{nanos}-{sequence}",
		std::process::id()
	));
	private_directory(&stage).await?;
	let result = async {
		let mut model = create_private(&stage.join("model.safetensors")).await?;
		model.write_all(&source.bytes).await?;
		model.sync_all().await?;
		drop(model);
		let mut metadata = create_private(&stage.join("manifest.json")).await?;
		metadata.write_all(&encoded).await?;
		metadata.sync_all().await?;
		drop(metadata);
		tokio::fs::File::open(&stage).await?.sync_all().await?;
		#[cfg(all(test, target_os = "linux"))]
		tests::before_publication(root).await;
		verify_source(source, roots, state).await?;
		rename_exclusive(&stage, &root.join(&manifest.artifact_id)).await?;
		tokio::fs::File::open(root).await?.sync_all().await?;
		read_checked(root, manifest, source).await
	}
	.await;
	match tokio::fs::symlink_metadata(&stage).await {
		Ok(_) => {
			verify_private_directory(&stage).await?;
			tokio::fs::remove_dir_all(&stage)
				.await
				.context("structural own-stage cleanup failed")?;
			tokio::fs::File::open(root).await?.sync_all().await?;
		}
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
		Err(error) => return Err(error.into()),
	}
	result
}

pub(in crate::mcp) async fn create_with_roots(
	params: CreateParams,
	roots: &[PathBuf],
	state: &Path,
) -> Result<Value> {
	let source = capture_source(&params, roots, state).await?;
	let (baseline, candidate) = manifests(&source)?;
	let root = store_root(state).await?;
	let _lock = lock_store(&root).await?;
	let baseline_reused = exists(&root, &baseline).await?;
	let candidate_reused = exists(&root, &candidate).await?;
	if baseline_reused {
		read_checked(&root, &baseline, &source).await?;
	}
	if candidate_reused {
		read_checked(&root, &candidate, &source).await?;
	}
	let mut incoming = 0_u64;
	let mut entries = 0;
	for (manifest, reused) in [(&baseline, baseline_reused), (&candidate, candidate_reused)] {
		if !reused {
			let encoded = serde_json::to_vec(manifest)?;
			ensure!(
				encoded.len() as u64 <= MAX_MANIFEST,
				"structural manifest budget"
			);
			incoming = incoming
				.checked_add(source.bytes.len() as u64 + encoded.len() as u64)
				.context("pair quota overflow")?;
			entries += 1;
		}
	}
	quota(&root, entries, incoming).await?;
	publish(&root, &baseline, &source, roots, state)
		.await
		.with_context(|| {
			format!(
				"baseline program publication failed; deterministic artifact {}",
				baseline.artifact_id
			)
		})?;
	publish(&root, &candidate, &source, roots, state)
		.await
		.with_context(|| {
			format!(
				"candidate program publication failed; verified baseline {} retained; candidate {}",
				baseline.artifact_id, candidate.artifact_id
			)
		})?;
	verify_source(&source, roots, state).await?;
	let pair = pin_pair(&candidate.artifact_id, state, &source).await?;
	tokio::fs::File::open(&root).await?.sync_all().await?;
	let pair_digest = sha(format!(
		"hepta.structural-program-pair.v1\0{}\0{}",
		pair.baseline_id(),
		pair.candidate_id()
	)
	.as_bytes());
	Ok(json!({
		"schema":"hepta.weight.structural-program-create-receipt.v1",
		"profile":PROFILE,"implementation_sha256":implementation_sha256(),
		"candidate_program_artifact_id":pair.candidate_id(),"baseline_program_artifact_id":pair.baseline_id(),
		"pair_digest":pair_digest,"candidate":pair.candidate_receipt(),"restoration":pair.restoration_receipt(),
		"base_sha256":params.expected_base_sha256,"checkpoint_sha256":params.expected_checkpoint_sha256,
		"baseline_reused":baseline_reused,"candidate_reused":candidate_reused,
		"native_construction":true,"original_model_bytes_preserved":true,"program_restoration_artifact_verified":true,
		"changed_network_words":0,"model_forward_calls":0,"tensor_patch_used":false,
		"behavior_evaluated":false,"active_model_pointer_changed":false,
		"production_activation_supported":false,"process_crash_compensation_claimed":false
	}))
}

#[cfg(all(test, target_os = "linux"))]
#[path = "weight_artifact_program_tests.rs"]
mod tests;
