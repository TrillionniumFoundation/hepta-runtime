// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Staging records have their own commitment, never HIA's 1024-byte state.
use super::super::owner_contract::{decimal, digest};
use crate::mcp::weight_tensor::ExactElementEdit;
#[cfg(target_os = "linux")]
use anyhow::anyhow;
use anyhow::{bail, Result};
use rmcp::schemars;
use serde::{Deserialize, Serialize};
#[cfg(target_os = "linux")]
use sha2::{Digest, Sha256};
#[cfg(target_os = "linux")]
pub(super) const RECORD_CAP: usize = 64 * 1024;
pub(super) const REQUEST_CAP: usize = 256 * 1024;
#[cfg(target_os = "linux")]
pub(super) const OP_LIMIT: usize = 64;
#[cfg(target_os = "linux")]
pub(super) fn sha(b: &[u8]) -> String {
	Sha256::digest(b)
		.iter()
		.map(|x| format!("{x:02x}"))
		.collect()
}
pub(super) fn encode<T: Serialize>(v: &T, max: usize) -> Result<Vec<u8>> {
	let b = serde_json::to_vec(v)?;
	if b.len() > max {
		bail!("bounded staging record exceeded")
	}
	Ok(b)
}
#[cfg(target_os = "linux")]
pub(super) fn decode<T: serde::de::DeserializeOwned>(b: &[u8]) -> Result<T> {
	Ok(serde_json::from_value(
		crate::mcp::rea_evidence::parse_unique_json(b)?,
	)?)
}
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Handle {
	pub model: String,
	pub generation: String,
	pub epoch: String,
	pub revocation: String,
	pub record_sha256: String,
	pub artifact_sha256: String,
	pub feature_pipeline_sha256: String,
	pub numerical_profile_sha256: String,
}
#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum Operation {
	Inspect {
		#[serde(default)]
		offset: u16,
		#[serde(default = "default_page_size")]
		limit: u16,
	},
	Plan {
		edits: Vec<ExactElementEdit>,
	},
	StagedEdit {
		plan_sha256: String,
	},
	/// Observe one operator-resolved original job; never submit a job.
	Verify {
		evidence_manifest_sha256: String,
	},
	Rollback,
}
fn default_page_size() -> u16 {
	64
}
#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Request {
	pub profile: String,
	pub key: String,
	#[serde(default)]
	pub expected: Option<Handle>,
	pub op: Operation,
}
impl Request {
	pub(super) fn validate(&self) -> Result<()> {
		if self.profile.is_empty()
			|| self.profile.len() > 64
			|| !self
				.profile
				.bytes()
				.all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
			|| self.key.is_empty()
			|| self.key.len() > 128
			|| !self
				.key
				.bytes()
				.all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
		{
			bail!("closed profile and stable operation key required")
		}
		if let Some(h) = &self.expected {
			for d in [
				&h.model,
				&h.record_sha256,
				&h.artifact_sha256,
				&h.feature_pipeline_sha256,
				&h.numerical_profile_sha256,
			] {
				digest(d)?
			}
			if decimal(&h.generation)? == 0 {
				bail!("zero staging generation")
			}
			decimal(&h.epoch)?;
			decimal(&h.revocation)?;
		} else if !matches!(&self.op, Operation::Inspect { .. }) {
			bail!("exact staging handle required")
		}
		match &self.op {
			Operation::Inspect { offset, limit }
				if *offset > 1024 || *limit == 0 || *limit > 256 =>
			{
				bail!("inspect page must contain 1..256 elements")
			}
			Operation::Plan { edits }
				if edits.is_empty()
					|| edits.len() > 1024
					|| edits
						.iter()
						.any(|e| e.expected_hex.len() != 8 || e.replacement_hex.len() != 8) =>
			{
				bail!("this staging profile admits 1..1024 exact F32 edits")
			}
			Operation::StagedEdit { plan_sha256 } => digest(plan_sha256)?,
			Operation::Verify {
				evidence_manifest_sha256,
			} => digest(evidence_manifest_sha256)?,
			_ => {}
		}
		encode(self, REQUEST_CAP)?;
		Ok(())
	}
}
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg(target_os = "linux")]
pub(super) struct Artifact {
	pub id: String,
	pub sha256: String,
	pub bytes: u64,
}
#[cfg(target_os = "linux")]
impl Artifact {
	pub(super) fn validate(&self) -> Result<()> {
		let tail = self
			.id
			.strip_prefix("wa1_")
			.or_else(|| self.id.strip_prefix("wc1_"))
			.ok_or_else(|| anyhow!("native artifact ID required"))?;
		digest(tail)?;
		digest(&self.sha256)?;
		if self.bytes == 0 || self.bytes > 2 * 1024 * 1024 * 1024 {
			bail!("native artifact byte cap")
		}
		Ok(())
	}
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg(target_os = "linux")]
pub(super) struct NativeAuthority {
	pub protocol_sha256: String,
	pub qualified_image_sha256: String,
	pub controller_authority_sha256: String,
	pub ndu_authority_sha256: String,
}
#[cfg(target_os = "linux")]
impl NativeAuthority {
	pub(super) fn validate(&self) -> Result<()> {
		for d in [
			&self.protocol_sha256,
			&self.qualified_image_sha256,
			&self.controller_authority_sha256,
			&self.ndu_authority_sha256,
		] {
			digest(d)?
		}
		Ok(())
	}
}
/// Installed by the operator; never accepted in a public MCP request.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg(target_os = "linux")]
pub(super) struct Profile {
	pub schema: String,
	pub profile: String,
	pub principal: String,
	pub model: String,
	pub initial: Artifact,
	pub feature_pipeline_sha256: String,
	pub numerical_profile_sha256: String,
	pub tensor_name: String,
	pub allowed_indices: Vec<u64>,
	pub maximum_update_l2_norm: f64,
	pub native_authority: Option<NativeAuthority>,
}
#[cfg(target_os = "linux")]
impl Profile {
	pub(super) fn validate(&self, request: &Request, principal: &str) -> Result<()> {
		if self.schema != "hepta.wsp-staging-profile.v1"
			|| self.profile != request.profile
			|| self.principal != principal
		{
			bail!("operator staging profile or credential principal differs")
		}
		for d in [
			&self.principal,
			&self.model,
			&self.feature_pipeline_sha256,
			&self.numerical_profile_sha256,
		] {
			digest(d)?
		}
		self.initial.validate()?;
		if self.tensor_name.is_empty()
			|| self.tensor_name.len() > 4096
			|| self.allowed_indices.is_empty()
			|| self.allowed_indices.len() > 1024
			|| self.allowed_indices.windows(2).any(|w| w[0] >= w[1])
			|| self.allowed_indices.last().is_some_and(|x| *x >= 536870912)
			|| !self.maximum_update_l2_norm.is_finite()
			|| self.maximum_update_l2_norm < 0.0
		{
			bail!("operator tensor/element/radius profile is invalid")
		}
		if let Some(a) = &self.native_authority {
			a.validate()?
		}
		Ok(())
	}
}
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg(target_os = "linux")]
pub(super) enum Phase {
	Seeded,
	Staged,
	GateVerified,
	Restored,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg(target_os = "linux")]
pub(super) struct GateProof {
	pub original_request_digest: String,
	pub job_id: String,
	pub full_u64_return: String,
	pub native_after_state_sha256: String,
	pub evidence_manifest_sha256: String,
	pub semantics: super::super::native_domain_verify::Semantics,
	pub owner_closure_sha256: String,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg(target_os = "linux")]
pub(super) struct State {
	pub schema: String,
	pub profile_sha256: String,
	pub model: String,
	pub principal: String,
	pub generation: String,
	pub epoch: String,
	pub revocation: String,
	pub phase: Phase,
	pub last_operation_key: Option<String>,
	pub artifact: Artifact,
	pub parent: Option<Artifact>,
	pub gate: Option<GateProof>,
	pub feature_pipeline_sha256: String,
	pub numerical_profile_sha256: String,
}
#[cfg(target_os = "linux")]
impl State {
	pub(super) fn handle(&self, raw: &[u8]) -> Handle {
		Handle {
			model: self.model.clone(),
			generation: self.generation.clone(),
			epoch: self.epoch.clone(),
			revocation: self.revocation.clone(),
			record_sha256: sha(raw),
			artifact_sha256: self.artifact.sha256.clone(),
			feature_pipeline_sha256: self.feature_pipeline_sha256.clone(),
			numerical_profile_sha256: self.numerical_profile_sha256.clone(),
		}
	}
	pub(super) fn validate(&self, p: &Profile, profile_sha: &str) -> Result<()> {
		if self.schema != "hepta.wsp-staging-state.v1"
			|| self.profile_sha256 != profile_sha
			|| self.model != p.model
			|| self.principal != p.principal
			|| self.feature_pipeline_sha256 != p.feature_pipeline_sha256
			|| self.numerical_profile_sha256 != p.numerical_profile_sha256
		{
			bail!("staging state differs from operator profile")
		}
		if decimal(&self.generation)? == 0 {
			bail!("zero staging generation")
		}
		decimal(&self.epoch)?;
		decimal(&self.revocation)?;
		self.artifact.validate()?;
		if let Some(parent) = &self.parent {
			parent.validate()?
		}
		if matches!(self.phase, Phase::Staged | Phase::GateVerified) && self.parent.is_none() {
			bail!("candidate parent absent")
		}
		if matches!(self.phase, Phase::Seeded | Phase::Restored) && self.parent.is_some() {
			bail!("settled state has candidate parent")
		}
		if self.phase == Phase::GateVerified && self.gate.is_none() {
			bail!("native gate provenance absent")
		}
		if matches!(self.phase, Phase::Seeded | Phase::Staged) && self.gate.is_some() {
			bail!("unexpected native gate provenance")
		}
		if let Some(g) = &self.gate {
			for d in [
				&g.original_request_digest,
				&g.native_after_state_sha256,
				&g.evidence_manifest_sha256,
			] {
				digest(d)?
			}
			digest(&g.owner_closure_sha256)?;
			g.semantics.validate_record(&g.full_u64_return)?;
			let pass = g.semantics.disposition
				== super::super::native_domain_verify::Disposition::RiskPass;
			if g.job_id.is_empty()
				|| g.job_id.len() > 200
				|| g.job_id.chars().any(char::is_control)
				|| (self.phase == Phase::GateVerified && !pass)
				|| (self.phase == Phase::Restored && pass)
			{
				bail!("native VERIFY disposition does not match the artifact staging phase")
			}
		}
		if let Some(key) = &self.last_operation_key {
			if key.is_empty()
				|| key.len() > 128
				|| !key
					.bytes()
					.all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
			{
				bail!("invalid committed operation key")
			}
		} else if self.phase != Phase::Seeded
			|| self.generation != "1"
			|| self.epoch != "0"
			|| self.revocation != "0"
			|| self.artifact != p.initial
			|| self.parent.is_some()
			|| self.gate.is_some()
		{
			bail!("noninitial state has no committed original request")
		}
		Ok(())
	}
	pub(super) fn next(&self, rollback: bool) -> Result<Self> {
		let mut s = self.clone();
		s.generation = decimal(&self.generation)?
			.checked_add(1)
			.ok_or_else(|| anyhow!("staging generation exhausted"))?
			.to_string();
		if rollback {
			s.epoch = decimal(&self.epoch)?
				.checked_add(1)
				.ok_or_else(|| anyhow!("staging epoch exhausted"))?
				.to_string();
			s.revocation = decimal(&self.revocation)?
				.checked_add(1)
				.ok_or_else(|| anyhow!("staging revocation exhausted"))?
				.to_string();
		}
		Ok(s)
	}
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg(target_os = "linux")]
pub(super) struct Plan {
	pub schema: String,
	pub profile_sha256: String,
	pub expected: Handle,
	pub source: Artifact,
	pub tensor_name: String,
	pub edits: Vec<ExactElementEdit>,
	pub target_sha256: String,
	pub changed_bytes: u64,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg(target_os = "linux")]
pub(super) struct Intent {
	pub schema: String,
	pub key: String,
	pub request_sha256: String,
	pub before_record_sha256: String,
}
/// Private bytes select the exact original job; public JSON cannot supply argv.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg(target_os = "linux")]
pub(super) struct EvidenceManifest {
	pub schema: String,
	pub principal: String,
	pub model: String,
	pub profile_sha256: String,
	pub before_record_sha256: String,
	pub candidate_artifact_sha256: String,
	pub feature_pipeline_sha256: String,
	pub numerical_profile_sha256: String,
	pub original: crate::mcp::runtime::jobs::ProcessStartParams,
	pub original_request_digest: String,
	pub native: NativeAuthority,
	pub gate_before_state_sha256: String,
	pub gate_event_sha256: String,
	pub gate_event_manifest_sha256: String,
	pub expected_native_after_state_sha256: String,
}
