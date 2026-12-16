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

mod mcp_contract;
mod mcp_owner;

/// Research-only separated MCP transport. The trusted root authenticates H
/// originals; this seam creates no host policy or opaque Runtime witness.
pub async fn mcp_step(
	plan: &std::path::Path,
	plan_sha: &str,
	grant: &std::path::Path,
	grant_sha: &str,
	incoming: Option<(&std::path::Path, &str)>,
) -> anyhow::Result<serde_json::Value> {
	async fn role(
		path: &std::path::Path,
		expected: &str,
		cap: usize,
	) -> anyhow::Result<mcp_owner::ExactFile> {
		artifact::digest(expected)?;
		let bytes = journal::read(path, cap).await?;
		let pin = artifact::Pin::of(&bytes);
		if pin.sha256 != expected {
			anyhow::bail!("full root-approved control file differs");
		}
		Ok(mcp_owner::ExactFile {
			path: path.to_owned(),
			pin,
		})
	}
	let root_grant = role(grant, grant_sha, 16384).await?;
	let original = match incoming {
		Some((path, sha)) => Some(role(path, sha, mcp_contract::BUNDLE_CAP).await?),
		None => None,
	};
	mcp_owner::run(plan, plan_sha, &root_grant, original.as_ref()).await
}

#[cfg(target_os = "linux")]
pub(crate) mod product;
