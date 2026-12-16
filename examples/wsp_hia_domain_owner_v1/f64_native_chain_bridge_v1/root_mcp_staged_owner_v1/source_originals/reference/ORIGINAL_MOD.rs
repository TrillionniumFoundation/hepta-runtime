// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Disabled-by-default operator research seam; no MCP registration or live owner.
#[path = "f64_artifact.rs"]
mod artifact;
mod journal;
mod owner;
mod packet;
mod rollback;

/// Call only from the isolated operator executable with a root-reviewed exact
/// plan SHA and, for execution, the existing Runtime policy initialized normally.
/// This public seam is not an MCP authorization issuer.
pub async fn operator_plan(
	path: &std::path::Path,
	sha256: &str,
	execute: bool,
) -> anyhow::Result<serde_json::Value> {
	owner::run(path, sha256, execute).await
}
