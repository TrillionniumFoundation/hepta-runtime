// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Complete PT artifacts share the existing cohort lock, quota, journal and exclusive rename owner.
use super::*;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
	schema: String,
	artifact_id: String,
	original_journal_id: String,
	original_plan_sha256: String,
	target_sha256: String,
	inverse: bool,
	parent_artifact_id: Option<String>,
	function_capsule: Value,
	plan: model::Plan,
}

fn manifest(plan: &model::Plan, inverse: bool) -> Result<Manifest> {
	let value = Manifest {
		schema: "hepta.weight.shared-checkpoint-compact.v1".into(),
		artifact_id: plan.artifact_id(inverse)?,
		original_journal_id: plan.id()?,
		original_plan_sha256: plan.sha()?,
		target_sha256: plan.target_sha(inverse).into(),
		inverse,
		parent_artifact_id: if inverse {
			Some(plan.artifact_id(false)?)
		} else {
			None
		},
		function_capsule: plan.function_capsule(inverse),
		plan: plan.clone(),
	};
	ensure!(
		serde_json::to_vec(&value)?.len() as u64 <= MAX_MANIFEST_BYTES,
		"complete checkpoint compact manifest exceeds unchanged 512 KiB cap"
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
	let bytes = serde_json::to_vec(value)?;
	ensure!(
		bytes.len() as u64 <= MAX_MANIFEST_BYTES,
		"bounded original checkpoint record"
	);
	write_record(directory, name, &bytes).await
}

pub(super) async fn read(directory: &Path, name: &str) -> Result<Value> {
	let bytes = crate::mcp::rea_files::read_private_bounded(
		&directory.join(name),
		&[directory.to_owned()],
		MAX_MANIFEST_BYTES,
	)
	.await?;
	crate::mcp::rea_evidence::parse_unique_json(&bytes)
}

pub(super) async fn reserve_pair(root: &Path) -> Result<()> {
	quota(root, 2 * (model::BYTES as u64 + MAX_MANIFEST_BYTES)).await?;
	let mut entries = tokio::fs::read_dir(root).await?;
	let mut count = 0usize;
	while entries.next_entry().await?.is_some() {
		count += 1;
	}
	ensure!(
		count + 2 <= MAX_ARTIFACTS,
		"candidate and inverse require two existing-quota slots"
	);
	Ok(())
}

async fn retained_bytes(root: &Path, directory: &Path, expected: &Manifest) -> Result<Vec<u8>> {
	verify_private_directory(&directory).await?;
	let raw = crate::mcp::rea_files::read_private_bounded(
		&directory.join("manifest.json"),
		&[root.to_owned()],
		MAX_MANIFEST_BYTES,
	)
	.await?;
	let actual: Manifest =
		serde_json::from_value(crate::mcp::rea_evidence::parse_unique_json(&raw)?)?;
	ensure!(
		serde_json::to_vec(&actual)? == serde_json::to_vec(expected)?,
		"complete checkpoint manifest differs from original sealed plan"
	);
	let (mut file, before) =
		crate::mcp::rea_files::open_confined(&directory.join("model.pt"), &[root.to_owned()])
			.await?;
	#[cfg(unix)]
	{
		use std::os::unix::fs::MetadataExt;
		ensure!(
			before.nlink() == 1
				&& before.uid() == unsafe { libc::geteuid() }
				&& before.mode() & 0o777 == 0o600,
			"retained full checkpoint must be private and singly linked"
		);
	}
	ensure!(
		before.len() == model::BYTES as u64,
		"fixed complete checkpoint extent"
	);
	let mut bytes = vec![0; model::BYTES];
	file.read_exact(&mut bytes).await?;
	unchanged(&before, &file.metadata().await?)?;
	ensure!(
		digest(&bytes) == expected.target_sha256,
		"complete checkpoint readback SHA differs"
	);
	Ok(bytes)
}

pub(super) async fn present(
	root: &Path,
	plan: &model::Plan,
	inverse: bool,
) -> Result<Option<Vec<u8>>> {
	let expected = manifest(plan, inverse)?;
	if !exists(root, &expected.artifact_id).await? {
		return Ok(None);
	}
	Ok(Some(
		retained_bytes(root, &root.join(&expected.artifact_id), &expected).await?,
	))
}

fn inverse_reservation(plan: &model::Plan) -> Result<Value> {
	let expected = manifest(plan, true)?;
	Ok(json!({
		"schema":"hepta.shared-checkpoint.inverse-reservation.v1",
		"journal_id":plan.id()?,"plan_sha256":plan.sha()?,
		"artifact_id":expected.artifact_id,"complete_checkpoint_bytes":model::BYTES,
		"manifest_sha256":digest(&serde_json::to_vec(&expected)?),
		"target_sha256":plan.parent_sha256,"occupies_existing_artifact_quota":true,
		"inverse_requires_no_additional_store_capacity":true
	}))
}

fn inverse_stage(root: &Path, plan: &model::Plan) -> Result<PathBuf> {
	Ok(root.join(format!(".pending-shared-pt-{}", plan.artifact_id(true)?)))
}

async fn reserved_inverse(root: &Path, journal: &Path, plan: &model::Plan) -> Result<Vec<u8>> {
	ensure!(
		read(journal, "pt-inverse-reservation.json").await? == inverse_reservation(plan)?,
		"original durable inverse-capacity reservation differs"
	);
	retained_bytes(root, &inverse_stage(root, plan)?, &manifest(plan, true)?).await
}

/// Reserve actual inverse bytes/count durably before any candidate publication.
/// Other owners' existing quota checks count this private two-file stage.
pub(super) async fn reserve_inverse(
	root: &Path,
	journal: &Path,
	plan: &model::Plan,
	candidate: &[u8],
) -> Result<()> {
	let original = model::restore(plan, candidate)?;
	let expected = manifest(plan, true)?;
	let stage = inverse_stage(root, plan)?;
	reset(&stage, root, &serde_json::to_vec(&expected)?).await?;
	let mut output = create_private(&stage.join("model.pt")).await?;
	output.write_all(&original).await?;
	output.sync_all().await?;
	drop(output);
	tokio::fs::File::open(&stage).await?.sync_all().await?;
	tokio::fs::File::open(root).await?.sync_all().await?;
	ensure!(
		retained_bytes(root, &stage, &expected).await? == original,
		"durable inverse-capacity byte reservation failed"
	);
	write(
		journal,
		"pt-inverse-reservation.json",
		&inverse_reservation(plan)?,
	)
	.await
}

fn names(inverse: bool) -> (&'static str, &'static str) {
	if inverse {
		("pt-inverse-intent.json", "pt-inverse-outcome.json")
	} else {
		("pt-candidate-intent.json", "pt-candidate-outcome.json")
	}
}

fn intent(plan: &model::Plan, inverse: bool) -> Result<Value> {
	let expected = manifest(plan, inverse)?;
	Ok(json!({
		"schema":"hepta.shared-checkpoint.publication-intent.v1",
		"journal_id":plan.id()?,"plan_sha256":plan.sha()?,
		"artifact_id":expected.artifact_id,"inverse":inverse,
		"manifest_sha256":digest(&serde_json::to_vec(&expected)?)
	}))
}

async fn reset(stage: &Path, root: &Path, expected: &[u8]) -> Result<()> {
	if tokio::fs::symlink_metadata(stage).await.is_ok() {
		verify_private_directory(stage).await?;
		let mut entries = tokio::fs::read_dir(stage).await?;
		while let Some(entry) = entries.next_entry().await? {
			let name = entry.file_name();
			ensure!(
				name == "manifest.json" || name == "model.pt" || name == ".pending-manifest.json",
				"interrupted fixed checkpoint stage contains an unowned entry"
			);
			let meta = tokio::fs::symlink_metadata(entry.path()).await?;
			ensure!(
				meta.is_file() && !meta.file_type().is_symlink(),
				"invalid checkpoint stage file"
			);
			#[cfg(unix)]
			{
				use std::os::unix::fs::MetadataExt;
				ensure!(
					meta.nlink() == 1
						&& meta.uid() == unsafe { libc::geteuid() }
						&& meta.mode() & 0o777 == 0o600,
					"checkpoint stage members must be private and singly linked"
				);
			}
		}
		if exists(stage, "manifest.json").await? {
			read_exact_record(&stage.join("manifest.json"), stage, expected).await?;
		}
		tokio::fs::remove_dir_all(stage).await?;
	}
	quota(root, model::BYTES as u64 + MAX_MANIFEST_BYTES).await?;
	private_directory(stage).await?;
	write_record(stage, "manifest.json", expected).await
}

pub(super) fn receipt(
	root: &Path,
	plan: &model::Plan,
	inverse: bool,
	reused: bool,
) -> Result<Value> {
	let id = plan.artifact_id(inverse)?;
	Ok(json!({
		"schema":"hepta.shared-checkpoint.artifact-receipt.v1","artifact_id":id,
		"artifact_path":root.join(&id).join("model.pt"),
		"manifest_path":root.join(&id).join("manifest.json"),
		"sha256":plan.target_sha(inverse),"complete_bytes":model::BYTES,
		"inverse":inverse,"reused":reused,"function_capsule":plan.function_capsule(inverse),
		"source_modified":false,"incumbent_pointer_modified":false,
		"quality_gate_verified":false,"production_eligible":false
	}))
}

pub(super) async fn reconcile(
	root: &Path,
	journal: &Path,
	plan: &model::Plan,
	inverse: bool,
) -> Result<Option<Value>> {
	let (intent_name, outcome_name) = names(inverse);
	let Some(_) = present(root, plan, inverse).await? else {
		ensure!(
			!exists(journal, outcome_name).await?,
			"completed checkpoint artifact disappeared"
		);
		return Ok(None);
	};
	ensure!(
		read(journal, intent_name).await? == intent(plan, inverse)?,
		"published checkpoint lacks its original sealed intent"
	);
	write(
		journal,
		outcome_name,
		&json!({
			"schema":"hepta.shared-checkpoint.publication-outcome.v1",
			"intent":intent(plan,inverse)?,"target_sha256":plan.target_sha(inverse),
			"complete_byte_readback_verified":true
		}),
	)
	.await?;
	Ok(Some(receipt(root, plan, inverse, true)?))
}

/// Requires the original shared store lock for the whole candidate/inverse transaction.
pub(super) async fn publish(
	root: &Path,
	journal: &Path,
	plan: &model::Plan,
	inverse: bool,
	bytes: &[u8],
) -> Result<Value> {
	ensure!(
		bytes.len() == model::BYTES && digest(bytes) == plan.target_sha(inverse),
		"publication bytes differ from the original plan"
	);
	if let Some(value) = reconcile(root, journal, plan, inverse).await? {
		return Ok(value);
	}
	let expected = manifest(plan, inverse)?;
	let (intent_name, _) = names(inverse);
	write(journal, intent_name, &intent(plan, inverse)?).await?;
	test_boundary(if inverse {
		"inverse-intent"
	} else {
		"candidate-intent"
	})
	.await?;
	let stage = root.join(format!(".pending-shared-pt-{}", expected.artifact_id));
	if inverse {
		// The original private stage occupies the quota already. Validate and rename;
		// never release its reserved slot and ask for fresh capacity after a crash.
		ensure!(
			reserved_inverse(root, journal, plan).await? == bytes,
			"independent candidate-derived inverse differs from the reserved original"
		);
	} else {
		let _ = reserved_inverse(root, journal, plan).await?;
		reset(&stage, root, &serde_json::to_vec(&expected)?).await?;
		let mut output = create_private(&stage.join("model.pt")).await?;
		output.write_all(bytes).await?;
		output.sync_all().await?;
		drop(output);
		tokio::fs::File::open(&stage).await?.sync_all().await?;
	}
	test_boundary(if inverse {
		"inverse-staged"
	} else {
		"candidate-staged"
	})
	.await?;
	rename_exclusive(&stage, &root.join(&expected.artifact_id)).await?;
	tokio::fs::File::open(root).await?.sync_all().await?;
	test_boundary(if inverse {
		"inverse-published"
	} else {
		"candidate-published"
	})
	.await?;
	reconcile(root, journal, plan, inverse)
		.await?
		.context("published complete checkpoint is missing")
}

#[cfg(all(test, target_os = "linux"))]
#[path = "weight_artifact_shared_cosine_store_tests.rs"]
mod tests;
