// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Opt-in immutable F32 staging; never a production checkpoint pointer.
//! Native verification observes an original durable request and does not launch
//! a scientific job or turn a successful byte gate into model quality.
#[cfg(target_os = "linux")]
#[path = "staging_io.rs"]
mod io;
#[cfg(target_os = "linux")]
#[path = "staging_store.rs"]
mod store;
#[path = "staging_types.rs"]
mod types;
use crate::mcp::runtime::caller_scope::OwnerScope;
#[cfg(target_os = "linux")]
use anyhow::Context;
use anyhow::{bail, Result};
#[cfg(all(test, target_os = "linux"))]
use types::Handle;
#[cfg(target_os = "linux")]
use types::Operation;
pub use types::Request;
#[cfg(target_os = "linux")]
static OWNER_CAPACITY: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

/// Retain the genuine effect lease and model lock after caller disconnect.
/// Process interruption leaves one exact pending key, never an implicit replay.
pub async fn execute(request: Request, scope: OwnerScope) -> Result<String> {
	request.validate()?;
	if !scope.authenticated() {
		bail!("WSP staging requires verified credential continuity")
	}
	#[cfg(not(target_os = "linux"))]
	{
		let _ = scope;
		bail!("WSP staging requires Linux descriptor, flock and renameat2 semantics")
	}
	#[cfg(target_os = "linux")]
	{
		if std::env::var("HEPTA_EFFECT_OWNER_FENCE_REQUIRED")
			.ok()
			.as_deref()
			!= Some("1")
		{
			bail!("WSP staging requires the existing enforced effect-owner fence")
		}
		let capacity = OWNER_CAPACITY
			.try_acquire()
			.context("WSP staging owner busy; no queued effect")?;
		let admission = crate::mcp::runtime::effect_owner_fence::admit_new_effect().await?;
		let state = crate::mcp::runtime::config::runtime_config()?
			.state_dir
			.clone();
		tokio::spawn(async move {
			let _retained = (capacity, admission);
			let value =
				execute_with_state(&state, scope.owner(), &request, store::Boundary::None).await?;
			// Durable key remains recovery authority if response delivery fails.
			scope.annotate(serde_json::to_string(&value)?, false)
		})
		.await
		.context("retained WSP staging owner did not complete")?
	}
}

#[cfg(target_os = "linux")]
// Heap-own each asynchronous operation independently. In an unoptimized build,
// inlining the unused native observation branch into every filesystem future
// made nested callers carry its entire state machine on the test-thread stack.
// This changes allocation/layout only: all decisions, awaits and effects retain
// their original order, and no runtime or test stack limit is enlarged.
fn execute_with_state<'a>(
	state: &'a std::path::Path,
	principal: &'a str,
	request: &'a Request,
	stop: store::Boundary,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<serde_json::Value>> + Send + 'a>> {
	Box::pin(async move {
		let mut model = Box::pin(store::Store::open(state, principal, request)).await?;
		if let Operation::Inspect { offset, limit } = &request.op {
			return Box::pin(model.inspect(*offset, *limit)).await;
		}
		if let Some(done) = model.historical(request)? {
			model.clear_completed_pending(request)?;
			return Ok(done);
		}
		match &request.op {
			Operation::Inspect { .. } => unreachable!(),
			Operation::Plan { edits } => Box::pin(model.plan(request, edits, stop)).await,
			Operation::StagedEdit { plan_sha256 } => {
				Box::pin(model.staged_edit(request, plan_sha256, stop)).await
			}
			Operation::Rollback => Box::pin(model.rollback(request, None, stop)).await,
			Operation::Verify {
				evidence_manifest_sha256,
			} => {
				Box::pin(observe_bound_original(
					&mut model,
					request,
					evidence_manifest_sha256,
					stop,
				))
				.await
			}
		}
	})
}

#[cfg(target_os = "linux")]
fn resolve_evidence(
	model: &store::Store,
	request: &Request,
	id: &str,
) -> Result<(
	types::EvidenceManifest,
	super::native_receipt_adapter::ExpectedGateReturn,
)> {
	use super::owner_contract::digest;
	use types::*;
	digest(id)?;
	let (base, before) = model.base(request)?;
	if base.phase != Phase::Staged {
		bail!("native evidence requires this exact unresolved staged candidate")
	}
	// Either outcome must fit the next persisted counter domain before intent.
	base.next(false)?;
	base.next(true)?;
	let authority = model
		.profile
		.native_authority
		.as_ref()
		.context("operator has not installed a qualified native authority")?;
	let raw = io::Directory::open(&model.state_root)?
		.child(store::EVIDENCE, false)?
		.read(&format!("{id}.json"), REQUEST_CAP)?
		.context("operator-resolved original evidence is absent")?;
	if sha(&raw) != id {
		bail!("complete private evidence manifest identity differs")
	}
	let m: EvidenceManifest = decode(&raw)?;
	for d in [
		&m.profile_sha256,
		&m.before_record_sha256,
		&m.candidate_artifact_sha256,
		&m.feature_pipeline_sha256,
		&m.numerical_profile_sha256,
		&m.original_request_digest,
		&m.gate_before_state_sha256,
		&m.gate_event_sha256,
		&m.gate_event_manifest_sha256,
		&m.expected_native_after_state_sha256,
	] {
		digest(d)?
	}
	m.native.validate()?;
	if m.schema != "hepta.wsp-staging-original-evidence.v1"
		|| m.principal != model.profile.principal
		|| m.model != model.profile.model
		|| m.profile_sha256 != model.profile_sha
		|| m.before_record_sha256 != sha(&before)
		|| m.candidate_artifact_sha256 != base.artifact.sha256
		|| m.feature_pipeline_sha256 != model.profile.feature_pipeline_sha256
		|| m.numerical_profile_sha256 != model.profile.numerical_profile_sha256
		|| encode(&m.native, RECORD_CAP)? != encode(authority, RECORD_CAP)?
		|| crate::mcp::runtime::jobs::request_digest(&m.original)? != m.original_request_digest
	{
		bail!("private original request, artifact, pipeline, numerical profile or native authority differs")
	}
	let expected = super::native_receipt_adapter::ExpectedGateReturn {
		protocol_sha256: m.native.protocol_sha256.clone(),
		qualified_image_sha256: m.native.qualified_image_sha256.clone(),
		before_state_sha256: m.gate_before_state_sha256.clone(),
		event_sha256: m.gate_event_sha256.clone(),
		event_manifest_sha256: m.gate_event_manifest_sha256.clone(),
		original_request_digest: m.original_request_digest.clone(),
		controller_authority_sha256: m.native.controller_authority_sha256.clone(),
		ndu_authority_sha256: m.native.ndu_authority_sha256.clone(),
	};
	// The actual publisher is F32 safetensors. The qualified gate is fit53 F64.
	// A private digest alone cannot install an unimplemented cross-format bridge.
	super::native_domain_verify::require_current_staging_bridge()?;
	Ok((m, expected))
}

#[cfg(target_os = "linux")]
async fn observe_bound_original(
	model: &mut store::Store,
	request: &Request,
	id: &str,
	stop: store::Boundary,
) -> Result<serde_json::Value> {
	let (m, expected) = resolve_evidence(model, request, id)?;
	let frame_raw = io::Directory::open(&model.state_root)?
		.child(store::EVIDENCE, false)?
		.read(&format!("{}.json", m.gate_event_manifest_sha256), 32 * 1024)?
		.context("complete operator-resolved native VERIFY frame is absent")?;
	let prepared =
		super::native_domain_verify::PreparedVerify::from_operator_manifest(&frame_raw, &expected)?;
	let (bound_base, _) = model.base(request)?;
	if prepared.parent_artifact_sha256()
		!= bound_base
			.parent
			.as_ref()
			.context("staged original parent absent")?
			.sha256
		|| prepared.candidate_artifact_sha256() != m.candidate_artifact_sha256
		|| prepared.feature_pipeline_sha256() != m.feature_pipeline_sha256
		|| prepared.numerical_profile_sha256() != m.numerical_profile_sha256
		|| prepared.expected_after_sha256() != m.expected_native_after_state_sha256
	{
		bail!("qualified native VERIFY frame differs from the staged candidate/profile")
	}
	model.retain_verification_intent(request, stop)?;
	// Only this opaque original terminal creates a successful GateProof.
	// None, timeout, transport or framing errors keep the SAME pending original.
	let observed =
		super::native_receipt_adapter::observe_original(&m.original, &expected, 30_000).await?;
	let Some(observed) = observed else {
		return Ok(
			serde_json::json!({"schema":"hepta.wsp-staging-pending.v1","operation_key":request.key,
            "current":model.summary(),"original_request_digest":m.original_request_digest,
            "pending_original":true,"new_job_submitted":false,"automatic_retry":false,"model_quality_claimed":false}),
		);
	};
	let joined = prepared.join_original(observed)?;
	let proof = types::GateProof {
		original_request_digest: m.original_request_digest,
		job_id: joined.job_id().to_owned(),
		full_u64_return: joined.full_u64_return().to_string(),
		native_after_state_sha256: joined.after_sha256().to_owned(),
		evidence_manifest_sha256: id.to_owned(),
		semantics: joined.semantics().clone(),
		owner_closure_sha256: joined.owner_closure_sha256().to_owned(),
	};
	if !proof.semantics.disposition.requires_artifact_rollback() {
		model.gate_accepted(request, proof, stop).await
	} else {
		// FAIL and UNRESOLVED both return 1024; protocol refusals keep their
		// full status. Every branch restores artifact bytes only. This does
		// not fabricate a completed native domain ROLLBACK transition.
		model.rollback(request, Some(proof), stop).await
	}
}
#[cfg(all(test, target_os = "linux"))]
#[path = "staging_tests.rs"]
mod tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "staging_semantics_tests.rs"]
mod semantics_tests;
