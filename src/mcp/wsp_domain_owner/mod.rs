// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! WSP domain contracts and opt-in immutable F32 staging handler.
//! HIA implements the byte-domain gate. Rust owns identity/transport/storage
//! adaptation. The separate staging tool never changes a live model pointer.

pub(crate) mod native_domain_verify;
pub(crate) mod native_receipt_adapter;
pub(crate) mod owner_contract;
// runtime_entry.rs remains an unintegrated dispatch design, outside this module graph.
// No qualified durable ModelStore consumes that seam. The operator-only F64 chain
// below does not turn this deferred production requirement into a completed owner.
pub(crate) mod staging;

use crate::mcp::runtime::caller_scope::OwnerScope;
use anyhow::Result;

/// Concrete safe handler for the proposed disabled-default registration seam.
/// No enabling path is exposed until a real model-store/evidence resolver and
/// the new HIA image have separate actual qualification and operator approval.
pub fn execute_disabled(
	scope: &OwnerScope,
	request: owner_contract::DomainRequest,
) -> Result<String> {
	owner_contract::validate_handle(&request.expected)?;
	owner_contract::digest(&request.event_manifest_sha256)?;
	Ok(serde_json::json!({
		"schema":"hepta-wsp-domain-unavailable-v1",
		"profile":request.profile,
		"operation":request.operation,
		"key":request.key,
		"enabled":false,
		"code":"WSP_DOMAIN_NOT_REGISTERED_OR_QUALIFIED",
		"native_gate_source_manifest":"da13988d996eaf104d85fafb58bc68d6bdf7e143",
		"gate_build_actual":false,
		"model_store_actual_qualified":false,
		"native_calls":0,
		"production_adoption":false,
		"credential_metadata_resume":scope.authenticated(),
		"authenticated_chatgpt_caller_isolation":false
	})
	.to_string())
}

// Isolated operator experiment; no MCP enable or production owner.
pub mod f64_native_chain;
