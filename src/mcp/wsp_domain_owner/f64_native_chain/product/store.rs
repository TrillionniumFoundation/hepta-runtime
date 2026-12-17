// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Whole-container CAS and crash-recoverable, monotonic research model versions.
use super::super::artifact::{self, Snapshot, Triplet};
use super::{io, profile::Loaded};
use crate::mcp::wsp_model::Handle;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct State {
	pub schema: String,
	pub model_id: String,
	pub profile_sha256: String,
	pub principal_sha256: String,
	pub policy_sha256: String,
	pub feature_pipeline_sha256: String,
	pub numerical_profile_sha256: String,
	pub generation: String,
	pub revocation: String,
	pub phase: String,
	pub transaction: Option<String>,
	pub pins: Triplet,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Intent {
	pub schema: String,
	pub request_id: String,
	pub operation: String,
	pub expected: Handle,
	pub plan_sha256: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Commit {
	pub schema: String,
	pub request_id: String,
	pub reason: String,
	pub before: State,
	pub after: State,
	pub observations: serde_json::Value,
	pub fresh_model_quality_proved: bool,
	pub production_adoption: bool,
}

pub(super) fn bytes<T: Serialize>(value: &T) -> Result<Vec<u8>> {
	let mut raw = serde_json::to_vec(value)?;
	raw.push(b'\n');
	Ok(raw)
}

pub(super) fn initial(p: &Loaded) -> State {
	State {
		schema: "wsp-f64-model-state.v1".into(),
		model_id: p.profile.model_id.clone(),
		profile_sha256: p.profile_sha.clone(),
		principal_sha256: p.profile.principal_sha256.clone(),
		policy_sha256: p.profile.policy_sha256.clone(),
		feature_pipeline_sha256: p.profile.feature_pipeline_sha256.clone(),
		numerical_profile_sha256: p.profile.numerical_profile_sha256.clone(),
		generation: "0".into(),
		revocation: "0".into(),
		phase: "parent".into(),
		transaction: None,
		pins: p.pair.parent.pins.clone(),
	}
}

impl State {
	pub fn handle(&self) -> Result<Handle> {
		Ok(Handle {
			model_id: self.model_id.clone(),
			generation: self.generation.clone(),
			revocation: self.revocation.clone(),
			record_sha256: artifact::sha(&bytes(self)?),
			artifact_sha256: self.pins.artifact.sha256.clone(),
			profile_sha256: self.profile_sha256.clone(),
			feature_pipeline_sha256: self.feature_pipeline_sha256.clone(),
			numerical_profile_sha256: self.numerical_profile_sha256.clone(),
		})
	}
	pub fn require(&self, expected: &Handle) -> Result<()> {
		if self.handle()? != *expected {
			bail!("WSP_MODEL stale version/hash/pipeline/revocation CAS");
		}
		Ok(())
	}
	pub(super) fn next(&self, pins: &Triplet, request_id: &str, restored: bool) -> Result<Self> {
		let mut after = self.clone();
		after.generation = artifact::decimal(&self.generation)?
			.checked_add(1)
			.context("generation overflow")?
			.to_string();
		after.revocation = artifact::decimal(&self.revocation)?
			.checked_add(u64::from(restored))
			.context("revocation overflow")?
			.to_string();
		after.phase = if restored { "restored" } else { "candidate" }.into();
		after.transaction = Some(request_id.to_owned());
		after.pins = pins.clone();
		Ok(after)
	}
}

pub(super) async fn snapshot(root: &Path, source: &Snapshot) -> Result<()> {
	io::retain(
		root,
		&format!("{}.gz", source.pins.artifact.sha256),
		&source.raw,
	)
	.await?;
	io::retain(
		root,
		&format!("{}.json", source.pins.canonical.sha256),
		&source.canonical,
	)
	.await?;
	io::retain(
		root,
		&format!("{}.bin", source.pins.payload.sha256),
		&source.payload,
	)
	.await
}

pub(super) async fn check_snapshot(root: &Path, pins: &Triplet) -> Result<Snapshot> {
	let raw = io::read(
		&root.join(format!("{}.gz", pins.artifact.sha256)),
		artifact::CONTAINER_CAP,
	)
	.await?;
	let canonical = io::read(
		&root.join(format!("{}.json", pins.canonical.sha256)),
		artifact::JSON_CAP,
	)
	.await?;
	let parsed = Snapshot::from_bytes(raw, canonical, pins)?;
	if io::read(
		&root.join(format!("{}.bin", pins.payload.sha256)),
		artifact::HEAD_BYTES,
	)
	.await? != parsed.payload
	{
		bail!("whole stored head differs");
	}
	Ok(parsed)
}

pub(super) async fn read(p: &Loaded) -> Result<State> {
	let path = p.root.join("CURRENT.json");
	if !io::exists(&path).await? {
		return Ok(initial(p));
	}
	let raw = io::read(&path, 16384).await?;
	let state: State = serde_json::from_value(crate::mcp::rea_evidence::parse_unique_json(&raw)?)?;
	let base = initial(p);
	if state.schema != base.schema
		|| state.model_id != base.model_id
		|| state.profile_sha256 != base.profile_sha256
		|| state.principal_sha256 != base.principal_sha256
		|| state.policy_sha256 != base.policy_sha256
		|| state.feature_pipeline_sha256 != base.feature_pipeline_sha256
		|| state.numerical_profile_sha256 != base.numerical_profile_sha256
		|| bytes(&state)? != raw
	{
		bail!("persisted ModelStore authority or canonical record differs");
	}
	if matches!(&p.chain, super::profile::PreparedChain::NegativeFull64(_))
		&& (state.phase == "candidate" || (state.phase == "restored" && state.generation != "1"))
	{
		bail!("negative profile cannot contain an adopted candidate or a second-cycle state");
	}
	let expected = match state.phase.as_str() {
		"parent" if state.transaction.is_none() => base,
		"candidate" => base.next(
			&p.pair.candidate.pins,
			state
				.transaction
				.as_deref()
				.context("candidate transaction")?,
			false,
		)?,
		"restored" => {
			let id = state
				.transaction
				.as_deref()
				.context("restored transaction")?;
			if state.generation == "1" {
				base.next(&p.pair.parent.pins, id, true)?
			} else {
				base.next(&p.pair.candidate.pins, id, false)?
					.next(&p.pair.parent.pins, id, true)?
			}
		}
		_ => bail!("invalid fixed-pair ModelStore phase"),
	};
	if state != expected {
		bail!("ModelStore monotonic fixed-pair state differs");
	}
	check_snapshot(&p.root, &state.pins).await?;
	Ok(state)
}

pub(super) fn commit(
	p: &Loaded,
	before: &State,
	id: &str,
	restored: bool,
	observations: serde_json::Value,
) -> Result<Commit> {
	let pins = if restored {
		&p.pair.parent.pins
	} else {
		&p.pair.candidate.pins
	};
	Ok(Commit {
		schema: "wsp-f64-model-commit.v1".into(),
		request_id: id.into(),
		reason: match (&p.chain, restored) {
			(super::profile::PreparedChain::NegativeFull64(_), false) => {
				bail!("negative full64 profile never publishes a candidate");
			}
			(super::profile::PreparedChain::NegativeFull64(_), true) => {
				"verified_negative_full64_fresh_Q60_forward_inverse_whole_parent"
			}
			(super::profile::PreparedChain::TwoCoordinate(_), true) => {
				"verified_two_coordinate_native_inverse_full_container"
			}
			(super::profile::PreparedChain::TwoCoordinate(_), false) => {
				"verified_two_coordinate_native_patch_and_retained_full64"
			}
			(_, true) => "verified_native_inverse_and_domain_rollback",
			(_, false) => "verified_native_patch_and_retained_risk_pass",
		}
		.into(),
		before: before.clone(),
		after: before.next(pins, id, restored)?,
		observations,
		fresh_model_quality_proved: false,
		production_adoption: false,
	})
}

/// The durable commit intent is issued only after fresh opaque native evidence.
/// Recovery may finish its exact publication; it grants no further native launch.
pub(super) fn verify_commit(p: &Loaded, commit: &Commit, file: &str) -> Result<()> {
	if matches!(&p.chain, super::profile::PreparedChain::NegativeFull64(_))
		&& file != "apply.commit.json"
	{
		bail!(
			"negative full64 restoration is the original apply transaction, not explicit rollback"
		);
	}
	super::profile::name(&commit.request_id)?;
	let initial = self::initial(p);
	let expected_before = match file {
		"apply.commit.json" => initial,
		"rollback.commit.json" => {
			initial.next(&p.pair.candidate.pins, &commit.request_id, false)?
		}
		_ => bail!("closed commit publication name required"),
	};
	if commit.before != expected_before {
		bail!("commit predecessor is not this fixed-pair transaction");
	}
	let restored = commit.after.phase == "restored";
	let expected = self::commit(
		p,
		&commit.before,
		&commit.request_id,
		restored,
		commit.observations.clone(),
	)?;
	if bytes(&expected)? != bytes(commit)? {
		bail!("retained commit contract differs");
	}
	Ok(())
}

pub(super) async fn finish(p: &Loaded, commit: &Commit, file: &str) -> Result<State> {
	verify_commit(p, commit, file)?;
	check_snapshot(&p.root, &commit.after.pins).await?;
	let before = bytes(&commit.before)?;
	let after = bytes(&commit.after)?;
	let current = io::read(&p.root.join("CURRENT.json"), 16384).await?;
	if current != before && current != after {
		bail!("transaction no longer owns this model version");
	}
	io::retain(&p.root, file, &bytes(commit)?).await?;
	io::publish(&p.root.join("CURRENT.json"), &after, Some(&before)).await?;
	io::retain(
		&p.root,
		&format!("{file}.done"),
		artifact::sha(&bytes(commit)?).as_bytes(),
	)
	.await?;
	Ok(commit.after.clone())
}

pub(super) async fn retained_commit(p: &Loaded, file: &str) -> Result<Option<Commit>> {
	let path = p.root.join(file);
	if !io::exists(&path).await? {
		return Ok(None);
	}
	let raw = io::read(&path, 65536).await?;
	let commit = serde_json::from_value(crate::mcp::rea_evidence::parse_unique_json(&raw)?)?;
	Ok(Some(commit))
}

/// A completion marker is evidence only for its exact canonical commit and
/// original request. Inspect is read-only: malformed records are errors, never
/// an implicit completion or permission to repair/re-execute a transaction.
pub(super) enum Completion {
	NotStarted,
	Pending,
	Complete(Box<Commit>),
}

pub(super) async fn inspect_completion(
	root: &Path,
	file: &str,
	intent: Option<&Intent>,
) -> Result<Completion> {
	let operation = match file {
		"apply.commit.json" => "apply",
		"rollback.commit.json" => "rollback",
		_ => bail!("closed commit inspection name required"),
	};
	let marker = root.join(format!("{file}.done"));
	if !io::exists(&marker).await? {
		if intent.is_none() && io::exists(&root.join(file)).await? {
			bail!("retained model commit has no original request");
		}
		return Ok(if intent.is_some() {
			Completion::Pending
		} else {
			Completion::NotStarted
		});
	}
	let intent = intent.context("model completion marker has no original request")?;
	let done = io::read(&marker, 64)
		.await
		.context("malformed model completion marker")?;
	let raw = io::read(&root.join(file), 65536)
		.await
		.context("model completion marker has no bounded retained commit")?;
	let commit: Commit =
		serde_json::from_value(crate::mcp::rea_evidence::parse_unique_json(&raw)?)?;
	if bytes(&commit)? != raw {
		bail!("model completion commit is not canonical");
	}
	super::require_intent(
		intent,
		&commit.request_id,
		operation,
		Some(&commit.before.handle()?),
	)?;
	if done != artifact::sha(&raw).as_bytes() {
		bail!("model completion marker differs from retained commit digest");
	}
	Ok(Completion::Complete(Box::new(commit)))
}
