// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Immutable whole-JSON artifacts for the fixed renewal network's READ row.
//!
//! The reverse material is the complete original byte string. Publication is
//! isolated and does not authorize a model, change a live pointer, or establish
//! an NDU improvement. The existing safetensors store retains its own contract.

use anyhow::{anyhow, bail, Context, Result};
use rmcp::schemars;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::super::{fs, rea_evidence, rea_files, runtime, weight_json_f64};

const ROOT_NAME: &str = "weight-json-f64-artifacts-v1";
const PROFILE: &str = "hepta.weight-json-f64.immutable-original-byte-inverse.v1";
const MAX_MANIFEST_BYTES: u64 = 256 * 1024;
const MAX_STORE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_ARTIFACTS: usize = 128;

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PatchParams {
	/// Complete original JSON, confined to administrator-configured roots.
	pub original_path: String,
	/// Complete independently prepared candidate JSON; it is not rewritten.
	pub candidate_path: String,
	pub expected_original_sha256: String,
	pub expected_candidate_sha256: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
	schema: String,
	artifact_id: String,
	kind: String,
	original_path: String,
	candidate_path: String,
	original_sha256: String,
	candidate_sha256: String,
	original_bytes: usize,
	candidate_bytes: usize,
	parent_artifact_id: Option<String>,
	comparison: Value,
	named_source_sha256: BTreeMap<String, String>,
	source_fingerprint_is_complete_execution_closure: bool,
	production_eligible: bool,
}

fn source_fingerprint() -> BTreeMap<String, String> {
	[
		(
			"publisher",
			include_bytes!("weight_artifact_json_f64.rs").as_slice(),
		),
		(
			"representation",
			include_bytes!("weight_json_f64.rs").as_slice(),
		),
		(
			"artifact_helpers",
			include_bytes!("weight_artifact.rs").as_slice(),
		),
		("confined_files", include_bytes!("rea_files.rs").as_slice()),
		("unique_json", include_bytes!("rea_evidence.rs").as_slice()),
	]
	.into_iter()
	.map(|(name, raw)| (name.into(), weight_json_f64::digest(raw)))
	.collect()
}

pub(super) fn valid_id(id: &str) -> bool {
	id.strip_prefix("wjf1_")
		.is_some_and(super::super::weight_config::valid_sha256)
}

fn id_for(manifest: &Manifest) -> Result<String> {
	let mut value = serde_json::to_value(manifest)?;
	value
		.as_object_mut()
		.ok_or_else(|| anyhow!("JSON F64 manifest must be an object"))?
		.remove("artifact_id");
	Ok(format!(
		"wjf1_{}",
		weight_json_f64::digest(&serde_json::to_vec(&value)?)
	))
}

pub(crate) fn validate_params(params: &PatchParams) -> Result<()> {
	if [&params.original_path, &params.candidate_path]
		.iter()
		.any(|path| path.is_empty() || path.len() > 4096 || !Path::new(path).is_absolute())
		|| !super::super::weight_config::valid_sha256(&params.expected_original_sha256)
		|| !super::super::weight_config::valid_sha256(&params.expected_candidate_sha256)
	{
		bail!("JSON F64 artifact requires bounded absolute paths and complete hashes");
	}
	Ok(())
}

async fn store_root(state: &Path) -> Result<PathBuf> {
	if !cfg!(target_os = "linux") || !state.is_absolute() {
		bail!("JSON F64 artifact publication requires Linux and an absolute state root");
	}
	tokio::fs::create_dir_all(state).await?;
	let root = state.join(ROOT_NAME);
	super::private_directory(&root).await?;
	tokio::fs::File::open(state).await?.sync_all().await?;
	Ok(root)
}

struct Loaded {
	file: tokio::fs::File,
	metadata: std::fs::Metadata,
	raw: Vec<u8>,
}

async fn load(path: &Path, roots: &[PathBuf]) -> Result<Loaded> {
	let (mut file, metadata) = rea_files::open_confined(path, roots).await?;
	let max = weight_json_f64::MAX_CHECKPOINT_BYTES as u64;
	if metadata.len() == 0 || metadata.len() > max {
		bail!("JSON F64 input exceeds its nonempty 2 MiB domain");
	}
	let mut raw = Vec::with_capacity(metadata.len() as usize);
	(&mut file).take(max + 1).read_to_end(&mut raw).await?;
	if raw.len() as u64 != metadata.len() {
		bail!("JSON F64 input changed length while reading");
	}
	super::unchanged(&metadata, &file.metadata().await?)?;
	Ok(Loaded {
		file,
		metadata,
		raw,
	})
}

async fn recheck(input: &Loaded, path: &Path, roots: &[PathBuf]) -> Result<()> {
	super::unchanged(&input.metadata, &input.file.metadata().await?)?;
	let (_, metadata) = rea_files::open_confined(path, roots).await?;
	super::unchanged(&input.metadata, &metadata)
}

fn private_file(metadata: &std::fs::Metadata) -> Result<()> {
	#[cfg(unix)]
	{
		use std::os::unix::fs::MetadataExt;
		if metadata.is_file()
			&& metadata.nlink() == 1
			&& metadata.mode() & 0o777 == 0o600
			&& metadata.uid() == unsafe { libc::geteuid() }
		{
			return Ok(());
		}
	}
	#[cfg(not(unix))]
	let _ = metadata;
	bail!("JSON F64 retained file must be owned, private and singly linked")
}

async fn members(directory: &Path, complete: bool) -> Result<u64> {
	super::verify_private_directory(directory).await?;
	let mut entries = tokio::fs::read_dir(directory).await?;
	let mut found = BTreeSet::new();
	let mut bytes = 0u64;
	while let Some(entry) = entries.next_entry().await? {
		let name = entry
			.file_name()
			.into_string()
			.map_err(|_| anyhow!("invalid JSON F64 artifact member name"))?;
		if !matches!(
			name.as_str(),
			"original.json" | "model.json" | "manifest.json"
		) || !found.insert(name.clone())
		{
			bail!("unexpected JSON F64 artifact member");
		}
		let metadata = tokio::fs::symlink_metadata(entry.path()).await?;
		private_file(&metadata)?;
		let limit = if name == "manifest.json" {
			MAX_MANIFEST_BYTES
		} else {
			weight_json_f64::MAX_CHECKPOINT_BYTES as u64
		};
		if metadata.len() > limit {
			bail!("JSON F64 retained member exceeds its byte domain");
		}
		bytes = bytes
			.checked_add(metadata.len())
			.ok_or_else(|| anyhow!("JSON F64 quota overflow"))?;
	}
	if complete && found.len() != 3 {
		bail!("JSON F64 artifact is incomplete");
	}
	Ok(bytes)
}

fn inverse_path(root: &Path, id: &str, member: &str) -> Result<String> {
	root.join(id)
		.join(member)
		.to_str()
		.map(str::to_owned)
		.ok_or_else(|| anyhow!("JSON F64 inverse path must have exact UTF-8 representation"))
}

fn inverse_manifest(
	root: &Path,
	saved: &Manifest,
	original: &[u8],
	candidate: &[u8],
) -> Result<Manifest> {
	ensure_patch_parent(saved)?;
	let params = PatchParams {
		original_path: inverse_path(root, &saved.artifact_id, "model.json")?,
		candidate_path: inverse_path(root, &saved.artifact_id, "original.json")?,
		expected_original_sha256: saved.candidate_sha256.clone(),
		expected_candidate_sha256: saved.original_sha256.clone(),
	};
	// This validates both future inverse paths before the original publication.
	plan_manifest(
		&params,
		candidate,
		original,
		Some(saved.artifact_id.clone()),
	)
}

fn ensure_patch_parent(manifest: &Manifest) -> Result<()> {
	if manifest.kind != "patch" || manifest.parent_artifact_id.is_some() {
		bail!("JSON F64 inverse reservation requires an original patch");
	}
	Ok(())
}

#[cfg(test)]
thread_local! {
	static TEST_QUOTA_LIMITS: std::cell::Cell<Option<(usize,u64)>> = const { std::cell::Cell::new(None) };
}

/// Account the prospective whole store, including every not-yet-published
/// inverse. A restore consumes its existing reservation and never bypasses the
/// same caps. Unknown pending directories cannot silently consume that reserve.
async fn quota(
	root: &Path,
	incoming: Option<(&Manifest, &[u8], &[u8])>,
) -> Result<(usize, u64, usize, u64)> {
	let mut entries = tokio::fs::read_dir(root).await?;
	let mut paths = BTreeMap::new();
	while let Some(entry) = entries.next_entry().await? {
		let name = entry
			.file_name()
			.into_string()
			.map_err(|_| anyhow!("invalid JSON F64 store entry"))?;
		if !valid_id(&name) {
			bail!("unknown or pending JSON F64 store entry prevents quota proof");
		}
		if paths.insert(name, entry.path()).is_some() || paths.len() > MAX_ARTIFACTS {
			bail!("JSON F64 artifact count budget exhausted");
		}
	}
	let incoming_id = incoming.map(|(manifest, _, _)| manifest.artifact_id.as_str());
	if incoming_id.is_some_and(|id| paths.contains_key(id)) {
		bail!("JSON F64 quota proposal already exists");
	}
	let present: BTreeSet<_> = paths
		.keys()
		.map(String::as_str)
		.chain(incoming_id)
		.collect();
	let mut slots = present.len();
	let mut bytes = 0u64;
	let mut physical_bytes = 0u64;
	let mut reserved_ids = BTreeSet::new();
	let mut all = Vec::with_capacity(paths.len() + usize::from(incoming.is_some()));
	for (id, path) in &paths {
		let (manifest, original, candidate) = read_artifact(root, id).await?;
		let actual = members(path, true).await?;
		let inverse = if manifest.kind == "patch" {
			Some(inverse_manifest(root, &manifest, &original, &candidate)?)
		} else {
			None
		};
		all.push((manifest, inverse, actual));
	}
	if let Some((manifest, original, candidate)) = incoming {
		let encoded = serde_json::to_vec(manifest)?;
		if encoded.len() as u64 > MAX_MANIFEST_BYTES {
			bail!("JSON F64 proposed manifest exceeds its domain");
		}
		let inverse = if manifest.kind == "patch" {
			Some(inverse_manifest(root, manifest, original, candidate)?)
		} else {
			None
		};
		let copied: Manifest = serde_json::from_slice(&encoded)?;
		all.push((
			copied,
			inverse,
			(original.len() + candidate.len() + encoded.len()) as u64,
		));
	}
	for (manifest, inverse, actual) in &all {
		physical_bytes = physical_bytes
			.checked_add(*actual)
			.ok_or_else(|| anyhow!("JSON F64 quota overflow"))?;
		bytes = bytes
			.checked_add(*actual)
			.ok_or_else(|| anyhow!("JSON F64 quota overflow"))?;
		if manifest.kind == "restore" {
			let parent = manifest
				.parent_artifact_id
				.as_deref()
				.ok_or_else(|| anyhow!("JSON F64 restore parent missing"))?;
			let expected = all
				.iter()
				.find(|(saved, _, _)| saved.artifact_id == parent)
				.and_then(|(_, inverse, _)| inverse.as_ref())
				.ok_or_else(|| anyhow!("JSON F64 restore has no reserved parent"))?;
			if serde_json::to_value(manifest)? != serde_json::to_value(expected)? {
				bail!("JSON F64 inverse does not consume its exact parent's reservation");
			}
		}
		if let Some(inverse) = inverse {
			let encoded = serde_json::to_vec(inverse)?;
			if encoded.len() as u64 > MAX_MANIFEST_BYTES {
				bail!("JSON F64 inverse manifest exceeds its domain");
			}
			if !present.contains(inverse.artifact_id.as_str()) {
				if !reserved_ids.insert(inverse.artifact_id.clone()) {
					bail!("JSON F64 inverse reservation identity collision");
				}
				slots = slots
					.checked_add(1)
					.ok_or_else(|| anyhow!("JSON F64 quota overflow"))?;
				let inverse_bytes =
					(inverse.original_bytes + inverse.candidate_bytes + encoded.len()) as u64;
				bytes = bytes
					.checked_add(inverse_bytes)
					.ok_or_else(|| anyhow!("JSON F64 quota overflow"))?;
			}
		}
	}
	let (maximum_slots, maximum_bytes) = (MAX_ARTIFACTS, MAX_STORE_BYTES);
	#[cfg(test)]
	let (maximum_slots, maximum_bytes) = TEST_QUOTA_LIMITS
		.with(|slot| slot.get())
		.map(|(count, bytes)| (count.min(maximum_slots), bytes.min(maximum_bytes)))
		.unwrap_or((maximum_slots, maximum_bytes));
	if slots > maximum_slots || bytes > maximum_bytes {
		bail!("JSON F64 artifact plus exact inverse reservations exceed private store quotas");
	}
	Ok((present.len(), physical_bytes, slots, bytes))
}

async fn private_bytes(root: &Path, path: &Path, limit: u64) -> Result<Vec<u8>> {
	rea_files::read_private_bounded(path, &[root.to_owned()], limit).await
}

async fn read_artifact(root: &Path, id: &str) -> Result<(Manifest, Vec<u8>, Vec<u8>)> {
	if !valid_id(id) {
		bail!("invalid JSON F64 artifact identity");
	}
	super::verify_private_directory(root).await?;
	let directory = root.join(id);
	members(&directory, true).await?;
	let raw = private_bytes(root, &directory.join("manifest.json"), MAX_MANIFEST_BYTES).await?;
	let value = rea_evidence::parse_unique_json(&raw)
		.map_err(|_| anyhow!("invalid JSON F64 retained manifest"))?;
	let manifest: Manifest = serde_json::from_value(value)
		.map_err(|_| anyhow!("invalid JSON F64 retained manifest fields"))?;
	if manifest.schema != PROFILE
		|| manifest.artifact_id != id
		|| id_for(&manifest)? != id
		|| manifest.named_source_sha256 != source_fingerprint()
		|| manifest.source_fingerprint_is_complete_execution_closure
		|| manifest.production_eligible
		|| !matches!(
			(
				manifest.kind.as_str(),
				manifest.parent_artifact_id.as_deref()
			),
			("patch", None) | ("restore", Some(_))
		) || manifest
		.parent_artifact_id
		.as_deref()
		.is_some_and(|parent| !valid_id(parent))
	{
		bail!("JSON F64 retained manifest binding mismatch");
	}
	validate_params(&PatchParams {
		original_path: manifest.original_path.clone(),
		candidate_path: manifest.candidate_path.clone(),
		expected_original_sha256: manifest.original_sha256.clone(),
		expected_candidate_sha256: manifest.candidate_sha256.clone(),
	})?;
	let limit = weight_json_f64::MAX_CHECKPOINT_BYTES as u64;
	let original = private_bytes(root, &directory.join("original.json"), limit).await?;
	let candidate = private_bytes(root, &directory.join("model.json"), limit).await?;
	let comparison = weight_json_f64::compare(
		&original,
		&candidate,
		&manifest.original_sha256,
		&manifest.candidate_sha256,
	)?;
	if original.len() != manifest.original_bytes
		|| candidate.len() != manifest.candidate_bytes
		|| serde_json::to_value(comparison)? != manifest.comparison
	{
		bail!("JSON F64 retained bytes or representation proof differ from manifest");
	}
	Ok((manifest, original, candidate))
}

fn receipt(root: &Path, manifest: &Manifest, reused: bool) -> Value {
	json!({"schema":"hepta.weight-json-f64.artifact-receipt.v1", "artifact_id":manifest.artifact_id,
		"kind":manifest.kind, "artifact_path":root.join(&manifest.artifact_id).join("model.json"),
		"manifest_path":root.join(&manifest.artifact_id).join("manifest.json"),
		"retained_inverse_path":root.join(&manifest.artifact_id).join("original.json"),
		"source_sha256":manifest.original_sha256, "sha256":manifest.candidate_sha256,
		"byte_length":manifest.candidate_bytes, "parent_artifact_id":manifest.parent_artifact_id,
		"original_bytes_retained":true, "representation_protection":manifest.comparison,
		"reused":reused, "source_modified":false, "live_pointer_changed":false,
		"behavior_evaluated":false, "admitted":false, "production_eligible":false})
}

fn cache_files(directory: &Path, original: &[u8], candidate: &[u8], manifest: &[u8]) -> Result<()> {
	for (name, raw) in [
		("original.json", original),
		("model.json", candidate),
		("manifest.json", manifest),
	] {
		let text = std::str::from_utf8(raw).context("JSON F64 artifact UTF-8 validation failed")?;
		fs::delta::note_create(&fs::PathSource::Local(directory.join(name)), text);
	}
	Ok(())
}

pub(crate) async fn apply_with_roots(
	params: PatchParams,
	roots: &[PathBuf],
	state: &Path,
) -> Result<Value> {
	publish(params, roots, state, None).await
}

fn plan_manifest(
	params: &PatchParams,
	original: &[u8],
	candidate: &[u8],
	parent: Option<String>,
) -> Result<Manifest> {
	validate_params(params)?;
	let comparison = weight_json_f64::compare(
		original,
		candidate,
		&params.expected_original_sha256,
		&params.expected_candidate_sha256,
	)?;
	let mut manifest = Manifest {
		schema: PROFILE.into(),
		artifact_id: String::new(),
		kind: if parent.is_some() { "restore" } else { "patch" }.into(),
		original_path: params.original_path.clone(),
		candidate_path: params.candidate_path.clone(),
		original_sha256: params.expected_original_sha256.clone(),
		candidate_sha256: params.expected_candidate_sha256.clone(),
		original_bytes: original.len(),
		candidate_bytes: candidate.len(),
		parent_artifact_id: parent,
		comparison: serde_json::to_value(comparison)?,
		named_source_sha256: source_fingerprint(),
		source_fingerprint_is_complete_execution_closure: false,
		production_eligible: false,
	};
	manifest.artifact_id = id_for(&manifest)?;
	Ok(manifest)
}

pub(crate) fn planned_id(
	params: &PatchParams,
	original: &[u8],
	candidate: &[u8],
) -> Result<String> {
	Ok(plan_manifest(params, original, candidate, None)?.artifact_id)
}

pub(crate) async fn published(id: &str, state: &Path) -> Result<bool> {
	if !valid_id(id) {
		bail!("invalid JSON F64 planned artifact identity");
	}
	let root = state.join(ROOT_NAME);
	match tokio::fs::symlink_metadata(root.join(id)).await {
		Ok(_) => {
			read_artifact(&root, id).await?;
			Ok(true)
		}
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
		Err(error) => Err(error.into()),
	}
}

async fn publish(
	params: PatchParams,
	roots: &[PathBuf],
	state: &Path,
	parent: Option<String>,
) -> Result<Value> {
	validate_params(&params)?;
	let original = load(Path::new(&params.original_path), roots).await?;
	let candidate = load(Path::new(&params.candidate_path), roots).await?;
	let manifest = plan_manifest(&params, &original.raw, &candidate.raw, parent)?;
	let encoded = serde_json::to_vec(&manifest)?;
	if encoded.len() as u64 > MAX_MANIFEST_BYTES {
		bail!("JSON F64 manifest exceeds its byte domain");
	}
	let root = store_root(state).await?;
	let _lock = super::lock_store(&root).await?;
	let destination = root.join(&manifest.artifact_id);
	if tokio::fs::try_exists(&destination).await? {
		let (saved, saved_original, saved_candidate) =
			read_artifact(&root, &manifest.artifact_id).await?;
		if serde_json::to_value(&saved)? != serde_json::to_value(&manifest)?
			|| saved_original != original.raw
			|| saved_candidate != candidate.raw
		{
			bail!("JSON F64 retained artifact conflicts with the complete request");
		}
		recheck(&original, Path::new(&params.original_path), roots).await?;
		recheck(&candidate, Path::new(&params.candidate_path), roots).await?;
		quota(&root, None).await?;
		tokio::fs::File::open(&root).await?.sync_all().await?;
		cache_files(&destination, &original.raw, &candidate.raw, &encoded)?;
		return Ok(receipt(&root, &saved, true));
	}
	quota(&root, Some((&manifest, &original.raw, &candidate.raw))).await?;
	let sequence = super::STAGE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
	let stage = root.join(format!(
		".pending-{}-{}-{sequence}",
		std::process::id(),
		SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
	));
	let mut builder = tokio::fs::DirBuilder::new();
	#[cfg(unix)]
	builder.mode(0o700);
	// Exclusive creation establishes this publisher's sole staging ownership.
	builder.create(&stage).await?;
	super::verify_private_directory(&stage).await?;
	let result = async {
		for (name, bytes) in [
			("original.json", original.raw.as_slice()),
			("model.json", candidate.raw.as_slice()),
			("manifest.json", encoded.as_slice()),
		] {
			let mut file = super::create_private(&stage.join(name)).await?;
			file.write_all(bytes).await?;
			file.sync_all().await?;
		}
		recheck(&original, Path::new(&params.original_path), roots).await?;
		recheck(&candidate, Path::new(&params.candidate_path), roots).await?;
		tokio::fs::File::open(&stage).await?.sync_all().await?;
		super::rename_exclusive(&stage, &destination).await?;
		tokio::fs::File::open(&root).await?.sync_all().await?;
		let (saved, saved_original, saved_candidate) =
			read_artifact(&root, &manifest.artifact_id).await?;
		if saved_original != original.raw || saved_candidate != candidate.raw {
			bail!("JSON F64 published complete bytes failed readback");
		}
		cache_files(&destination, &original.raw, &candidate.raw, &encoded)?;
		Ok::<_, anyhow::Error>(receipt(&root, &saved, false))
	}
	.await;
	if tokio::fs::try_exists(&stage).await? {
		tokio::fs::remove_dir_all(&stage)
			.await
			.context("cleanup failed JSON F64 artifact staging")?;
	}
	result
}

pub(super) async fn open_pinned(
	id: &str,
	state: &Path,
) -> Result<(tokio::fs::File, std::fs::Metadata, String)> {
	let root = state.join(ROOT_NAME);
	let (manifest, _, _) = read_artifact(&root, id).await?;
	let (file, metadata) =
		rea_files::open_confined(&root.join(id).join("model.json"), &[root]).await?;
	private_file(&metadata)?;
	if metadata.len() != manifest.candidate_bytes as u64 {
		bail!("JSON F64 model length changed before open");
	}
	// As with the existing pinned-artifact API, its consumer must hash this FD
	// and check its unchanged metadata rather than trusting an earlier read.
	Ok((file, metadata, manifest.candidate_sha256))
}

pub(super) async fn restore_with_state(id: &str, state: &Path) -> Result<Value> {
	let root = state.join(ROOT_NAME);
	let (saved, original, _) = read_artifact(&root, id).await?;
	if saved.kind != "patch" {
		bail!("JSON F64 restore expects an original patch artifact");
	}
	let params = PatchParams {
		original_path: inverse_path(&root, id, "model.json")?,
		candidate_path: inverse_path(&root, id, "original.json")?,
		expected_original_sha256: saved.candidate_sha256,
		expected_candidate_sha256: saved.original_sha256.clone(),
	};
	let result = publish(params, std::slice::from_ref(&root), state, Some(id.into())).await?;
	let restored_id = result
		.get("artifact_id")
		.and_then(Value::as_str)
		.ok_or_else(|| anyhow!("JSON F64 inverse identity missing"))?;
	let (restored, _, actual) = read_artifact(&root, restored_id).await?;
	if restored.candidate_sha256 != saved.original_sha256 || actual != original {
		bail!("JSON F64 inverse failed complete original-byte equality");
	}
	Ok(result)
}

/// Publish an immutable proposal under the configured controller roots.
/// A separate guard must establish numerical and behavioral acceptance.
pub async fn patch(params: PatchParams) -> Result<String> {
	let config = runtime::runtime_config()?;
	let result = tokio::time::timeout(
		Duration::from_secs(300),
		apply_with_roots(
			params,
			&config.controller_workspace_roots,
			&config.state_dir,
		),
	)
	.await
	.context("JSON F64 publication deadline exceeded; reconcile the identical request")??;
	Ok(serde_json::to_string(&result)?)
}

#[cfg(all(test, target_os = "linux"))]
#[path = "weight_artifact_json_f64_tests.rs"]
mod weight_artifact_json_f64_tests;
