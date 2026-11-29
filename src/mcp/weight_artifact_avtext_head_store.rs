// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Compact fixed-program publication and exact inverse in the existing artifact store.
//! Two files are published atomically; the semantic function capsule is inside the manifest.

use super::*;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Manifest {
	pub schema: String,
	pub artifact_id: String,
	pub original_plan_sha256: String,
	pub original_journal_id: String,
	pub request_id: String,
	pub source_path: String,
	pub source_sha256: String,
	pub target_sha256: String,
	pub source_size_bytes: u64,
	pub members: Vec<model::CompactMember>,
	pub inverse: bool,
	pub changed_bytes: u64,
	pub parent_artifact_id: Option<String>,
	pub function_capsule: Value,
}

impl Manifest {
	fn id(&self) -> Result<String> {
		let mut value = serde_json::to_value(self)?;
		value
			.as_object_mut()
			.context("head manifest object")?
			.remove("artifact_id");
		// This is a new closed manifest schema in the cohort namespace. Generic cohort
		// readers reject its schema; generic single-tensor enumeration already skips wc1_.
		Ok(format!("wc1_{}", digest(&serde_json::to_vec(&value)?)))
	}
	pub fn from_plan(plan: &Plan, inverse: bool) -> Result<Self> {
		let parent = if inverse {
			Some(Self::from_plan(plan, false)?.artifact_id)
		} else {
			None
		};
		let source_path = if let Some(id) = &parent {
			plan.state
				.join("weight-artifacts-v1")
				.join(id)
				.join("model.safetensors")
				.to_string_lossy()
				.into_owned()
		} else {
			plan.authority["source_path"]
				.as_str()
				.context("source-bound session path")?
				.into()
		};
		let changes = model::expand(&plan.members, plan.source_size_bytes, inverse)?;
		let mut changed_bytes = 0u64;
		for change in &changes {
			changed_bytes += weight_tensor::unhex(&change.expected_hex)?
				.iter()
				.zip(weight_tensor::unhex(&change.replacement_hex)?)
				.filter(|(a, b)| **a != *b)
				.count() as u64;
		}
		let mut result = Self {
			schema: "hepta.weight.avtext-head-compact.v1".into(),
			artifact_id: String::new(),
			original_plan_sha256: plan.sha()?,
			original_journal_id: plan.id()?,
			request_id: digest(&serde_json::to_vec(
				&json!({"schema":"hepta.avtext-head.publication-key.v1","plan":plan.sha()?,"inverse":inverse}),
			)?),
			source_path,
			source_sha256: if inverse {
				plan.candidate.artifact_sha256.clone()
			} else {
				plan.parent.artifact_sha256.clone()
			},
			target_sha256: if inverse {
				plan.parent.artifact_sha256.clone()
			} else {
				plan.candidate.artifact_sha256.clone()
			},
			source_size_bytes: plan.source_size_bytes,
			members: plan.members.clone(),
			inverse,
			changed_bytes,
			parent_artifact_id: parent,
			function_capsule: plan.capsule(inverse)?,
		};
		result.artifact_id = result.id()?;
		ensure!(
			serde_json::to_vec(&result)?.len() as u64 <= MAX_MANIFEST_BYTES,
			"unchanged 512 KiB manifest cap"
		);
		Ok(result)
	}
	fn intent(&self, saved: &journal::Saved) -> Result<Value> {
		Ok(
			json!({"schema":"hepta.avtext-head.publication-intent.v1","original_attempt_sha256":saved.sha()?,
			"original_plan_sha256":saved.plan.sha()?,"artifact_id":self.artifact_id,
			"manifest_sha256":digest(&serde_json::to_vec(self)?),"request_id":self.request_id,
			"inverse":self.inverse,"function_capsule":self.function_capsule}),
		)
	}
	pub fn receipt(&self, root: &Path, reused: bool, recovered: bool) -> Value {
		json!({"schema":"hepta.avtext-head.artifact-receipt.v1","artifact_id":self.artifact_id,
			"artifact_path":root.join(&self.artifact_id).join("model.safetensors"),
			"manifest_path":root.join(&self.artifact_id).join("manifest.json"),
			"sha256":self.target_sha256,"source_sha256":self.source_sha256,"members":1,"changed_words":model::HEAD_WORDS,
			"changed_bytes":self.changed_bytes,"function_capsule":self.function_capsule,
			"parent_artifact_id":self.parent_artifact_id,"reused":reused,"recovered_publication":recovered,
			"source_modified":false,"incumbent_pointer_modified":false,"production_eligible":false})
	}
}

pub(super) async fn present(root: &Path, expected: &Manifest) -> Result<bool> {
	let directory = root.join(&expected.artifact_id);
	if !journal::exists(root, &expected.artifact_id).await? {
		return Ok(false);
	}
	verify_private_directory(&directory).await?;
	let bytes = rea_files::read_private_bounded(
		&directory.join("manifest.json"),
		&[root.to_owned()],
		MAX_MANIFEST_BYTES,
	)
	.await?;
	let actual: Manifest =
		serde_json::from_value(crate::mcp::rea_evidence::parse_unique_json(&bytes)?)?;
	ensure!(
		actual.schema == "hepta.weight.avtext-head-compact.v1"
			&& actual.id()? == expected.artifact_id
			&& serde_json::to_vec(&actual)? == serde_json::to_vec(expected)?,
		"retained compact artifact or function capsule changed"
	);
	let _ = open(root, expected).await?;
	Ok(true)
}

pub(super) async fn open(
	root: &Path,
	manifest: &Manifest,
) -> Result<(tokio::fs::File, std::fs::Metadata, Vec<u8>)> {
	let path = root.join(&manifest.artifact_id).join("model.safetensors");
	let (mut file, before) = rea_files::open_confined(&path, &[root.to_owned()]).await?;
	#[cfg(unix)]
	{
		use std::os::unix::fs::MetadataExt;
		ensure!(
			before.nlink() == 1
				&& before.uid() == unsafe { libc::geteuid() }
				&& before.mode() & 0o777 == 0o600,
			"retained head model must be private and singly linked"
		);
	}
	ensure!(
		before.len() == manifest.source_size_bytes,
		"retained model extent differs"
	);
	let raw = capture(&mut file, &before, &manifest.target_sha256).await?;
	let function: model::Function =
		serde_json::from_value(manifest.function_capsule["function"].clone())
			.context("retained head function capsule")?;
	let _ = model::bind(&raw, &function, &manifest.members)?;
	Ok((file, before, raw))
}

async fn publication_directory(saved: &journal::Saved, manifest: &Manifest) -> Result<PathBuf> {
	journal_directory(&saved.plan.state, &manifest.request_id).await
}

async fn verify_intent(
	directory: &Path,
	saved: &journal::Saved,
	manifest: &Manifest,
) -> Result<()> {
	ensure!(
		journal::read(directory, "intent.json", 8192).await? == manifest.intent(saved)?,
		"publication differs from original immutable plan/clock seal"
	);
	Ok(())
}

async fn complete(
	root: &Path,
	directory: &Path,
	saved: &journal::Saved,
	manifest: &Manifest,
	reused: bool,
) -> Result<Value> {
	ensure!(
		present(root, manifest).await?,
		"published fixed-program artifact missing"
	);
	verify_intent(directory, saved, manifest).await?;
	let completed = journal::exists(directory, "outcome.json").await?;
	journal::write(directory, "outcome.json", &json!({"schema":"hepta.avtext-head.publication-outcome.v1",
		"intent":manifest.intent(saved)?,"target_sha256":manifest.target_sha256,"full_bytes_verified":true}), 8192).await?;
	Ok(manifest.receipt(root, reused, reused && !completed))
}

/// Only the caller holding the original shared store lock can publish this private schema.
pub(super) async fn publish(
	root: &Path,
	saved: &journal::Saved,
	manifest: &Manifest,
	mut source: tokio::fs::File,
	before: std::fs::Metadata,
) -> Result<Value> {
	ensure!(
		serde_json::to_vec(manifest)?
			== serde_json::to_vec(&Manifest::from_plan(&saved.plan, manifest.inverse)?)?,
		"publication cannot replace the admitted fixed derivation"
	);
	let directory = publication_directory(saved, manifest).await?;
	journal::write(&directory, "intent.json", &manifest.intent(saved)?, 8192).await?;
	let destination = root.join(&manifest.artifact_id);
	let reused = present(root, manifest).await?;
	ensure!(
		reused || !journal::exists(&directory, "outcome.json").await?,
		"completed publication cannot be replayed"
	);
	if !reused {
		unchanged(&before, &source.metadata().await?)?;
		let stage = root.join(format!(".pending-avhead-{}", manifest.artifact_id));
		let bytes = serde_json::to_vec(manifest)?;
		reset_stage(&stage, &bytes, root, before.len() + MAX_MANIFEST_BYTES).await?;
		let mut output = create_private(&stage.join("model.safetensors")).await?;
		let changes = model::expand(
			&manifest.members,
			manifest.source_size_bytes,
			manifest.inverse,
		)?;
		let (source_sha, target_sha, changed) =
			transform_changes(&mut source, Some(&mut output), &changes, before.len()).await?;
		unchanged(&before, &source.metadata().await?)?;
		ensure!(
			source_sha == manifest.source_sha256
				&& target_sha == manifest.target_sha256
				&& changed == manifest.changed_bytes,
			"fixed selected-head source changed; no publication"
		);
		output.sync_all().await?;
		drop(output);
		tokio::fs::File::open(&stage).await?.sync_all().await?;
		rename_exclusive(&stage, &destination).await?;
		tokio::fs::File::open(root).await?.sync_all().await?;
		execution::test_boundary(if manifest.inverse {
			"inverse-published"
		} else {
			"candidate-published"
		})
		.await?;
	}
	complete(root, &directory, saved, manifest, reused).await
}

pub(super) async fn reconcile(
	root: &Path,
	saved: &journal::Saved,
	inverse: bool,
) -> Result<Option<Value>> {
	let manifest = Manifest::from_plan(&saved.plan, inverse)?;
	let directory = saved
		.plan
		.state
		.join("weight-cohort-journal-v1")
		.join(&manifest.request_id);
	if !present(root, &manifest).await? {
		ensure!(
			!journal::exists(&directory, "outcome.json").await?,
			"completed artifact disappeared; replay forbidden"
		);
		return Ok(None);
	}
	verify_private_directory(&directory).await?;
	Ok(Some(
		complete(root, &directory, saved, &manifest, true).await?,
	))
}

pub(super) async fn inverse(root: &Path, saved: &journal::Saved) -> Result<Value> {
	if let Some(receipt) = reconcile(root, saved, true).await? {
		return Ok(receipt);
	}
	let candidate = Manifest::from_plan(&saved.plan, false)?;
	ensure!(
		reconcile(root, saved, false).await?.is_some(),
		"retained original candidate required for inverse"
	);
	let (file, before, _) = open(root, &candidate).await?;
	let inverse = Manifest::from_plan(&saved.plan, true)?;
	ensure!(
		inverse.artifact_id != candidate.artifact_id
			&& inverse.function_capsule != candidate.function_capsule,
		"projection-head inverse requires a distinct atomic function capsule"
	);
	publish(root, saved, &inverse, file, before).await
}
