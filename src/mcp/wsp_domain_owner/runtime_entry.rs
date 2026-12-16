// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Narrow adapter seam to the existing native/jobs owner, disabled by default.
//! This is not the registered MCP surface or a durable model-store implementation.
//! Its entry guard must come from the real model store, never a stub or user JSON.

use crate::mcp::runtime::caller_scope::OwnerScope;
use crate::mcp::runtime::jobs::{self, ProcessStartParams};
use crate::native;
use anyhow::{bail, Result};

/// Operator-created after actual release/source/ABI qualification. There is no
/// Deserialize implementation and no model-facing way to enable this capability.
pub struct QualifiedRoute {
	pub(crate) enabled: bool,
	pub(crate) profile: String,
	pub(crate) principal: String,
	pub(crate) original_request_digest: String,
	pub(crate) gate_protocol_sha256: String,
	pub(crate) gate_qualification_sha256: String,
	pub(crate) model_store_qualification_sha256: String,
}

/// The persisted original request is selected by the store/resolver, not from
/// DomainRequest fields. Existing calls use the separate observe function.
pub async fn dispatch_new_with_model_entry<F, G>(
	route: &QualifiedRoute,
	scope: &OwnerScope,
	original: ProcessStartParams,
	enter_model_fence: F,
) -> Result<String>
where
	F: FnOnce(&ProcessStartParams) -> Result<G> + Send + 'static,
	G: Send + 'static,
{
	if !route.enabled {
		bail!("WSP_DOMAIN_DISABLED: no qualified registered model owner");
	}
	if !scope.authenticated() || scope.owner() != route.principal.as_str() {
		bail!("durable credential owner differs");
	}
	if route.profile != "fit53-domain-research-v1" {
		bail!("closed research profile required");
	}
	for pin in [
		&route.original_request_digest,
		&route.gate_protocol_sha256,
		&route.gate_qualification_sha256,
		&route.model_store_qualification_sha256,
	] {
		super::owner_contract::digest(pin)?;
	}
	if jobs::request_digest(&original)? != route.original_request_digest {
		bail!("durably bound original request differs");
	}
	if std::env::var("HEPTA_EFFECT_OWNER_FENCE_REQUIRED")
		.ok()
		.as_deref()
		!= Some("1")
	{
		bail!("shared effect-owner fence must be configured, not legacy optional mode");
	}
	// Existing jobs start_job_with_entry retains this non-cloneable callback and
	// its guard in the independent transport owner through original-child reap.
	// The model registry's pending intent remains after the guard is released
	// and blocks another writer until the ORIGINAL scientific job is resolved.
	let global = crate::mcp::runtime::effect_owner_fence::admit_new_effect().await?;
	global.require_new_process_identity(&original.host, original.idempotency_key.as_deref())?;
	native::execute_or_observe_with_entry(original, move |bound| {
		let model = enter_model_fence(bound)?;
		Ok((global, model))
	})
	.await
}

/// This path never invokes start_job, does not consume a launch permit, and does
/// not infer a negative effect history from a missing original local binding.
pub async fn observe_pending_original(original: ProcessStartParams) -> Result<Option<String>> {
	native::observe_request(original).await
}

/// The future server handler calls this before resolving profiles. Default
/// configuration has no route; adding source files alone exposes no capability.
pub fn default_registration_enabled() -> bool {
	false
}
