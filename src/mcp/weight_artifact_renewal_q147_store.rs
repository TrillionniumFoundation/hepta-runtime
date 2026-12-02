// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//! Variable-size fixed-model gzip artifacts in the existing quota and exclusive publication owner.
use super::*;
use crate::mcp::weight_renewal_q147::MAX_COMPRESSED;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
	schema: String,
	artifact_id: String,
	journal_id: String,
	intent_sha256: String,
	target_sha256: String,
	inverse: bool,
	function: Value,
	intent: model::TrialIntent,
}

fn manifest(intent: &model::TrialIntent, inverse: bool) -> Result<Manifest> {
	let value = Manifest {
		schema: "hepta.weight.renewal-q147-research.v1".into(),
		artifact_id: intent.artifact_id(inverse)?,
		journal_id: intent.id()?,
		intent_sha256: intent.sha()?,
		target_sha256: intent.target(inverse)?.into(),
		inverse,
		function: intent.function(inverse)?,
		intent: intent.clone(),
	};
	ensure!(
		serde_json::to_vec(&value)?.len() as u64 <= MAX_MANIFEST_BYTES,
		"unchanged artifact manifest cap"
	);
	Ok(value)
}

pub(super) async fn exists(directory: &Path, name: &str) -> Result<bool> {
	match tokio::fs::symlink_metadata(directory.join(name)).await {
		Ok(_) => Ok(true),
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
		Err(error) => Err(error.into()),
	}
}

pub(super) async fn write(directory: &Path, name: &str, value: &Value) -> Result<()> {
	let raw = serde_json::to_vec(value)?;
	ensure!(
		raw.len() as u64 <= MAX_MANIFEST_BYTES,
		"bounded immutable research record"
	);
	write_record(directory, name, &raw).await
}

pub(super) async fn read(directory: &Path, name: &str) -> Result<Value> {
	let raw = crate::mcp::rea_files::read_private_bounded(
		&directory.join(name),
		&[directory.to_owned()],
		MAX_MANIFEST_BYTES,
	)
	.await?;
	crate::mcp::rea_evidence::parse_unique_json(&raw)
}

pub(super) async fn reserve_pair(root: &Path) -> Result<()> {
	quota(root, 2 * (MAX_COMPRESSED as u64 + MAX_MANIFEST_BYTES)).await?;
	let mut entries = tokio::fs::read_dir(root).await?;
	let mut count = 0;
	while entries.next_entry().await?.is_some() {
		count += 1;
	}
	ensure!(
		count + 2 <= MAX_ARTIFACTS,
		"candidate and original inverse require two existing-quota slots"
	);
	Ok(())
}

async fn retained(root: &Path, directory: &Path, expected: &Manifest) -> Result<Vec<u8>> {
	verify_private_directory(directory).await?;
	let raw = crate::mcp::rea_files::read_private_bounded(
		&directory.join("manifest.json"),
		&[root.to_owned()],
		MAX_MANIFEST_BYTES,
	)
	.await?;
	let observed: Manifest =
		serde_json::from_value(crate::mcp::rea_evidence::parse_unique_json(&raw)?)?;
	ensure!(
		serde_json::to_vec(&observed)? == serde_json::to_vec(expected)?,
		"immutable research artifact manifest differs"
	);
	let (mut file, before) =
		crate::mcp::rea_files::open_confined(&directory.join("model.json.gz"), &[root.to_owned()])
			.await?;
	#[cfg(unix)]
	{
		use std::os::unix::fs::MetadataExt;
		ensure!(
			before.nlink() == 1
				&& before.uid() == unsafe { libc::geteuid() }
				&& before.mode() & 0o777 == 0o600,
			"private singly-linked retained gzip required"
		);
	}
	let count = expected.intent.bytes(expected.inverse)?;
	ensure!(before.len() == count as u64, "complete gzip extent differs");
	let mut bytes = vec![0; count];
	file.read_exact(&mut bytes).await?;
	unchanged(&before, &file.metadata().await?)?;
	ensure!(
		digest(&bytes) == expected.target_sha256,
		"complete gzip readback SHA differs"
	);
	Ok(bytes)
}

pub(super) async fn present(
	root: &Path,
	intent: &model::TrialIntent,
	inverse: bool,
) -> Result<Option<Vec<u8>>> {
	let expected = manifest(intent, inverse)?;
	if !exists(root, &expected.artifact_id).await? {
		return Ok(None);
	}
	Ok(Some(
		retained(root, &root.join(&expected.artifact_id), &expected).await?,
	))
}

fn stage(root: &Path, intent: &model::TrialIntent, inverse: bool) -> Result<PathBuf> {
	Ok(root.join(format!(
		".pending-renewal-q147-{}",
		intent.artifact_id(inverse)?
	)))
}

fn reservation(intent: &model::TrialIntent) -> Result<Value> {
	let expected = manifest(intent, true)?;
	Ok(json!({"schema":"hepta.renewal.q147.inverse-reservation.v1",
		"journal_id":intent.id()?,"intent_sha256":intent.sha()?,"artifact_id":expected.artifact_id,
		"target_sha256":intent.target(true)?,"original_gzip_bytes":intent.bytes(true)?,
		"manifest_sha256":digest(&serde_json::to_vec(&expected)?),
		"occupies_existing_artifact_quota":true,"no_additional_inverse_capacity_required":true}))
}

async fn reset(directory: &Path, root: &Path, expected: &[u8], incoming: usize) -> Result<()> {
	if tokio::fs::symlink_metadata(directory).await.is_ok() {
		verify_private_directory(directory).await?;
		let mut entries = tokio::fs::read_dir(directory).await?;
		while let Some(entry) = entries.next_entry().await? {
			let name = entry.file_name();
			ensure!(
				name == "manifest.json"
					|| name == "model.json.gz"
					|| name == ".pending-manifest.json",
				"unowned entry in research stage"
			);
			let meta = tokio::fs::symlink_metadata(entry.path()).await?;
			ensure!(
				meta.is_file() && !meta.file_type().is_symlink(),
				"invalid research stage member"
			);
			#[cfg(unix)]
			{
				use std::os::unix::fs::MetadataExt;
				ensure!(
					meta.nlink() == 1
						&& meta.uid() == unsafe { libc::geteuid() }
						&& meta.mode() & 0o777 == 0o600,
					"private singly-linked stage member required"
				);
			}
		}
		if exists(directory, "manifest.json").await? {
			read_exact_record(&directory.join("manifest.json"), directory, expected).await?;
		}
		tokio::fs::remove_dir_all(directory).await?;
	}
	quota(root, incoming as u64 + MAX_MANIFEST_BYTES).await?;
	private_directory(directory).await?;
	write_record(directory, "manifest.json", expected).await
}

pub(super) async fn reserve_inverse(
	root: &Path,
	journal: &Path,
	prepared: &model::Prepared,
) -> Result<()> {
	let intent = &prepared.intent;
	model::relation(intent, &prepared.parent, &prepared.candidate)?;
	let original = model::original(intent, &prepared.parent)?;
	let expected = manifest(intent, true)?;
	let destination = stage(root, intent, true)?;
	reset(
		&destination,
		root,
		&serde_json::to_vec(&expected)?,
		original.len(),
	)
	.await?;
	let mut output = create_private(&destination.join("model.json.gz")).await?;
	output.write_all(&original).await?;
	output.sync_all().await?;
	drop(output);
	tokio::fs::File::open(&destination)
		.await?
		.sync_all()
		.await?;
	tokio::fs::File::open(root).await?.sync_all().await?;
	ensure!(
		retained(root, &destination, &expected).await? == original,
		"durable inverse reservation readback differs"
	);
	write(
		journal,
		"renewal-inverse-reservation.json",
		&reservation(intent)?,
	)
	.await
}

pub(super) async fn original_backup(
	root: &Path,
	journal: &Path,
	intent: &model::TrialIntent,
) -> Result<Vec<u8>> {
	ensure!(
		read(journal, "renewal-inverse-reservation.json").await? == reservation(intent)?,
		"original inverse-capacity reservation differs"
	);
	let original = if let Some(original) = present(root, intent, true).await? {
		original
	} else {
		retained(root, &stage(root, intent, true)?, &manifest(intent, true)?).await?
	};
	model::original(intent, &original)
}

fn names(inverse: bool) -> (&'static str, &'static str) {
	if inverse {
		(
			"renewal-inverse-intent.json",
			"renewal-inverse-outcome.json",
		)
	} else {
		(
			"renewal-candidate-intent.json",
			"renewal-candidate-outcome.json",
		)
	}
}

fn publication_intent(intent: &model::TrialIntent, inverse: bool) -> Result<Value> {
	Ok(json!({"schema":"hepta.renewal.q147.publication-intent.v1",
		"journal_id":intent.id()?,"intent_sha256":intent.sha()?,"artifact_id":intent.artifact_id(inverse)?,
		"target_sha256":intent.target(inverse)?,"inverse":inverse}))
}

pub(super) fn receipt(root: &Path, intent: &model::TrialIntent, inverse: bool) -> Result<Value> {
	let id = intent.artifact_id(inverse)?;
	Ok(
		json!({"schema":"hepta.renewal.q147.artifact-receipt.v1","artifact_id":id,
		"artifact_path":root.join(&id).join("model.json.gz"),"sha256":intent.target(inverse)?,
		"complete_bytes":intent.bytes(inverse)?,"inverse":inverse,"function":intent.function(inverse)?,
		"source_modified":false,"incumbent_pointer_modified":false,"quality_verified":false,"promotion":false}),
	)
}

pub(super) async fn reconcile(
	root: &Path,
	journal: &Path,
	intent: &model::TrialIntent,
	inverse: bool,
) -> Result<Option<Value>> {
	let (intent_name, outcome_name) = names(inverse);
	let Some(_) = present(root, intent, inverse).await? else {
		ensure!(
			!exists(journal, outcome_name).await?,
			"completed research artifact disappeared"
		);
		return Ok(None);
	};
	ensure!(
		read(journal, intent_name).await? == publication_intent(intent, inverse)?,
		"published research artifact lacks its sealed intent"
	);
	write(
		journal,
		outcome_name,
		&json!({"schema":"hepta.renewal.q147.publication-outcome.v1",
		"intent":publication_intent(intent, inverse)?,"complete_byte_readback_verified":true}),
	)
	.await?;
	Ok(Some(receipt(root, intent, inverse)?))
}

/// Called only while holding the common cohort lock. Original reservation is never recreated here.
pub(super) async fn publish(
	root: &Path,
	journal: &Path,
	intent: &model::TrialIntent,
	inverse: bool,
	raw: &[u8],
) -> Result<Value> {
	ensure!(
		raw.len() == intent.bytes(inverse)? && digest(raw) == intent.target(inverse)?,
		"publication bytes differ from sealed research intent"
	);
	if let Some(receipt) = reconcile(root, journal, intent, inverse).await? {
		return Ok(receipt);
	}
	let original = original_backup(root, journal, intent).await?;
	if inverse {
		ensure!(
			raw == original,
			"original inverse differs from durable reservation"
		);
	} else {
		model::relation(intent, &original, raw)?;
	}
	let expected = manifest(intent, inverse)?;
	write(
		journal,
		names(inverse).0,
		&publication_intent(intent, inverse)?,
	)
	.await?;
	test_boundary(if inverse {
		"inverse-intent"
	} else {
		"candidate-intent"
	})
	.await?;
	let pending = stage(root, intent, inverse)?;
	if !inverse {
		reset(&pending, root, &serde_json::to_vec(&expected)?, raw.len()).await?;
		let mut output = create_private(&pending.join("model.json.gz")).await?;
		output.write_all(raw).await?;
		output.sync_all().await?;
		drop(output);
		tokio::fs::File::open(&pending).await?.sync_all().await?;
	}
	test_boundary(if inverse {
		"inverse-staged"
	} else {
		"candidate-staged"
	})
	.await?;
	rename_exclusive(&pending, &root.join(&expected.artifact_id)).await?;
	tokio::fs::File::open(root).await?.sync_all().await?;
	#[cfg(all(feature = "research-fixed-b-publication-barrier", target_os = "linux"))]
	if !inverse && intent.certified_fixed_b_consumed() {
		publication_barrier::after_candidate_fsync(root, journal, intent).await?;
	}
	test_boundary(if inverse {
		"inverse-published"
	} else {
		"candidate-published"
	})
	.await?;
	reconcile(root, journal, intent, inverse)
		.await?
		.context("published complete research artifact is missing")
}
