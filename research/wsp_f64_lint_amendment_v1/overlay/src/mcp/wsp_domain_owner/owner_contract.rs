// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Typed model-domain admission and recovery decisions. No filesystem or FFI.
//! An operator-owned store must authenticate its Snapshot under a shared writer
//! fence. A JSON request or this pure module cannot supply that authority.
//! Snapshot admission and recovery are test-only reference decisions; the live
//! F32 staging and isolated F64 owner use their own concrete storage contracts.

use anyhow::{bail, Context, Result};
use rmcp::schemars;
use serde::{Deserialize, Serialize};

pub const STATE_BYTES: usize = 1024;
pub const EVENT_BYTES: usize = 2048;

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ModelHandle {
	pub model: String,
	/// Canonical decimal strings, never JSON floating-point or machine usize.
	pub generation: String,
	pub epoch: String,
	pub revocation: String,
	pub state_sha256: String,
	pub artifact_sha256: String,
	pub feature_pipeline_sha256: String,
	pub numerical_profile_sha256: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
	Inspect,
	Plan,
	Edit,
	Verify,
	AcceptResearch,
	Rollback,
	Revoke,
	ObserveOriginal,
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DomainRequest {
	pub profile: String,
	pub operation: Operation,
	pub key: String,
	pub expected: ModelHandle,
	/// Immutable operator-resolved manifest. Never a host path, program, or argv.
	pub event_manifest_sha256: String,
	/// Read/observation deadline only; never injected into the worker payload.
	pub observation_timeout_ms: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg(test)]
pub enum EffectPhase {
	Idle,
	PendingOriginal,
	AppliedObserved,
	InversePending,
	RestoredObserved,
	Quarantined,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg(test)]
pub struct PendingIdentity {
	pub operation_key: String,
	pub host: String,
	pub request_digest: String,
	pub event_manifest_sha256: String,
	pub before_state_sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg(test)]
pub struct Snapshot {
	pub schema: String,
	pub principal: String,
	pub handle: ModelHandle,
	pub generation_high_water: String,
	pub phase: EffectPhase,
	pub pending: Option<PendingIdentity>,
	pub writer_fence_epoch: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg(test)]
pub enum Admission {
	PrepareSingleEffect,
	ObserveOriginal(PendingIdentity),
	RejectForReconciliation,
}

#[cfg(test)]
impl PartialEq for PendingIdentity {
	fn eq(&self, other: &Self) -> bool {
		self.operation_key == other.operation_key
			&& self.host == other.host
			&& self.request_digest == other.request_digest
			&& self.event_manifest_sha256 == other.event_manifest_sha256
			&& self.before_state_sha256 == other.before_state_sha256
	}
}
#[cfg(test)]
impl Eq for PendingIdentity {}

pub fn decimal(value: &str) -> Result<u64> {
	if value.is_empty()
		|| value.len() > 20
		|| (value.len() > 1 && value.starts_with('0'))
		|| !value.bytes().all(|byte| byte.is_ascii_digit())
	{
		bail!("canonical full-width decimal u64 required");
	}
	value.parse::<u64>().context("u64 overflow")
}

pub fn digest(value: &str) -> Result<()> {
	if value.len() != 64
		|| value
			.bytes()
			.any(|b| !b.is_ascii_digit() && !(b'a'..=b'f').contains(&b))
		|| value.bytes().all(|b| b == b'0')
	{
		bail!("nonzero lowercase SHA256 required");
	}
	Ok(())
}

pub fn validate_handle(handle: &ModelHandle) -> Result<()> {
	digest(&handle.model)?;
	digest(&handle.state_sha256)?;
	digest(&handle.artifact_sha256)?;
	digest(&handle.feature_pipeline_sha256)?;
	digest(&handle.numerical_profile_sha256)?;
	if decimal(&handle.generation)? == 0 {
		bail!("zero model generation");
	}
	decimal(&handle.epoch)?;
	decimal(&handle.revocation)?;
	Ok(())
}

/// Must be called while holding the model's durable writer admission fence.
/// A pending operation always retains its original identity; no replacement key.
#[cfg(test)]
pub fn admit(
	principal: &str,
	profile: &str,
	snapshot: &Snapshot,
	request: &DomainRequest,
) -> Result<Admission> {
	digest(principal)?;
	if snapshot.schema != "hepta-wsp-model-owner-v1"
		|| snapshot.principal != principal
		|| request.profile != profile
		|| request.key.is_empty()
		|| request.key.len() > 128
		|| !request
			.key
			.bytes()
			.all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
		|| !(1..=30_000).contains(&request.observation_timeout_ms)
	{
		bail!("operator profile, caller scope, key or observation budget mismatch");
	}
	validate_handle(&snapshot.handle)?;
	validate_handle(&request.expected)?;
	digest(&request.event_manifest_sha256)?;
	let high = decimal(&snapshot.generation_high_water)?;
	if high < decimal(&snapshot.handle.generation)? || decimal(&snapshot.writer_fence_epoch)? == 0 {
		bail!("invalid durable model allocator or writer-fence epoch");
	}
	if snapshot.handle.model != request.expected.model {
		bail!("cross-model handle");
	}
	if let Some(pending) = &snapshot.pending {
		digest(&pending.request_digest)?;
		digest(&pending.event_manifest_sha256)?;
		digest(&pending.before_state_sha256)?;
		if !matches!(
			snapshot.phase,
			EffectPhase::PendingOriginal | EffectPhase::InversePending | EffectPhase::Quarantined
		) {
			bail!("pending effect with an inconsistent durable phase");
		}
		if request.operation != Operation::ObserveOriginal && request.key != pending.operation_key {
			return Ok(Admission::RejectForReconciliation);
		}
		if request.key == pending.operation_key
			&& request.event_manifest_sha256 != pending.event_manifest_sha256
		{
			bail!("original operation key reused with a different immutable event");
		}
		return Ok(Admission::ObserveOriginal(pending.clone()));
	}
	if matches!(
		snapshot.phase,
		EffectPhase::PendingOriginal | EffectPhase::InversePending | EffectPhase::Quarantined
	) {
		return Ok(Admission::RejectForReconciliation);
	}
	if request.expected != snapshot.handle {
		bail!("stale generation, epoch, revocation, pipeline, profile or artifact");
	}
	if request.operation == Operation::ObserveOriginal {
		bail!("original pending identity absent; do not invent a replacement launch");
	}
	Ok(Admission::PrepareSingleEffect)
}

/// Counter arithmetic only. Physical restoration and durable commit are separate.
/// Fresh generation for the original parent content invalidates all older handles.
#[cfg(test)]
pub fn restored_counters(
	high: &str,
	epoch: &str,
	revocation: &str,
) -> Result<(String, String, String)> {
	let generation = decimal(high)?
		.checked_add(1)
		.context("generation exhausted")?;
	let epoch = decimal(epoch)?.checked_add(1).context("epoch exhausted")?;
	let revocation = decimal(revocation)?
		.checked_add(1)
		.context("revocation exhausted")?;
	Ok((
		generation.to_string(),
		epoch.to_string(),
		revocation.to_string(),
	))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg(test)]
pub enum RecoveryDecision {
	ObserveSameOriginal,
	ReconstructExactReturnedState,
	AuthorizeOneBoundInverse,
	PublishVerifiedFreshParent,
	KeepQuarantined,
}

/// These booleans are internal verifier facts, not deserializable public inputs.
/// The verifier must derive them from the original opaque NativeTerminalOutput,
/// original full ledger and whole-artifact bytes. This is a decision table only.
#[cfg(test)]
pub struct RecoveryFacts {
	pub(crate) original_terminal_authenticated: bool,
	pub(crate) original_request_exact: bool,
	pub(crate) original_output_complete: bool,
	pub(crate) native_return_and_state_exact: bool,
	pub(crate) physical_candidate_known: bool,
	pub(crate) reconstructed_state_durably_fenced: bool,
	pub(crate) inverse_intent_already_present: bool,
	pub(crate) inverse_terminal_authenticated: bool,
	pub(crate) inverse_return_and_state_exact: bool,
	pub(crate) all_words_canonical_and_original_gzip_restored: bool,
}

#[cfg(test)]
pub fn recover(facts: &RecoveryFacts) -> RecoveryDecision {
	if facts.inverse_intent_already_present {
		if !facts.inverse_terminal_authenticated {
			return RecoveryDecision::ObserveSameOriginal;
		}
		if facts.original_terminal_authenticated
			&& facts.original_request_exact
			&& facts.original_output_complete
			&& facts.native_return_and_state_exact
			&& facts.reconstructed_state_durably_fenced
			&& facts.inverse_return_and_state_exact
			&& facts.all_words_canonical_and_original_gzip_restored
		{
			return RecoveryDecision::PublishVerifiedFreshParent;
		}
		return RecoveryDecision::KeepQuarantined;
	}
	if !facts.original_terminal_authenticated {
		return RecoveryDecision::ObserveSameOriginal;
	}
	if !facts.original_request_exact
		|| !facts.original_output_complete
		|| !facts.native_return_and_state_exact
	{
		return RecoveryDecision::KeepQuarantined;
	}
	if !facts.reconstructed_state_durably_fenced {
		return RecoveryDecision::ReconstructExactReturnedState;
	}
	if facts.physical_candidate_known {
		RecoveryDecision::AuthorizeOneBoundInverse
	} else {
		RecoveryDecision::KeepQuarantined
	}
}

#[cfg(test)]
#[path = "owner_contract_tests.rs"]
mod tests;
