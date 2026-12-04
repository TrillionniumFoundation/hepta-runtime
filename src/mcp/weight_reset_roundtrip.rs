// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Fixed Reset edit/proof/inverse lifecycle in the existing artifact and journal
//! owners. No original file, active pointer or serving model is overwritten.

use anyhow::{ensure, Result};
use rmcp::schemars;
use serde::{Deserialize, Serialize};
#[cfg(target_os = "linux")]
use serde_json::{json, Value};
#[cfg(target_os = "linux")]
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::OwnedSemaphorePermit;

#[cfg(target_os = "linux")]
use super::identity;
use super::SourceContent;
use crate::mcp::{runtime, weight_tensor::PatchTensorParams};

#[cfg(target_os = "linux")]
#[path = "weight_reset_transaction.rs"]
mod transaction;

#[cfg(target_os = "linux")]
const SEMANTICS: &str = "hepta.reset-scalar.owner-roundtrip.v1";
#[cfg(target_os = "linux")]
const MAX_RESULT: usize = 256 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProofInput {
	/// Only the compiled unitless scalar Reset profile is admitted.
	pub profile: String,
	/// Current native read-only checker identity, not standalone v2 or a binary hash.
	pub expected_guard_implementation_sha256: String,
	pub plan_json: String,
	pub expected_plan_sha256: String,
	/// This roundtrip admits at most 256 KiB; the shared journal remains capped at 1 MiB.
	pub certificate_json: String,
	pub expected_certificate_sha256: String,
	pub source_files: Vec<SourceContent>,
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Params {
	/// Explicit isolated edit of the original 76-byte reset_r:F32[1] fixture.
	/// This is an action intent; the proof still reads the actual owner's bytes.
	pub patch: PatchTensorParams,
	pub proof: ProofInput,
	/// Named source identity of this complete fixed roundtrip adapter and owner join.
	pub expected_implementation_sha256: String,
}

#[cfg(target_os = "linux")]
pub(super) fn source_identity() -> Value {
	let inputs: &[(&str, &[u8])] = &[
		("Cargo.toml", include_bytes!("../../Cargo.toml")),
		("Cargo.lock", include_bytes!("../../Cargo.lock")),
		("rustfmt.toml", include_bytes!("../../rustfmt.toml")),
		("src/mcp/mod.rs", include_bytes!("mod.rs")),
		("src/mcp/server.rs", include_bytes!("server.rs")),
		("src/mcp/weight_reset.rs", include_bytes!("weight_reset.rs")),
		(
			"src/mcp/weight_reset/rational.rs",
			include_bytes!("weight_reset/rational.rs"),
		),
		(
			"src/mcp/weight_reset/schema.rs",
			include_bytes!("weight_reset/schema.rs"),
		),
		(
			"src/mcp/weight_reset/verifier.rs",
			include_bytes!("weight_reset/verifier.rs"),
		),
		(
			"src/mcp/weight_reset/identity.rs",
			include_bytes!("weight_reset/identity.rs"),
		),
		(
			"src/mcp/weight_reset/contract.json",
			include_bytes!("weight_reset/contract.json"),
		),
		(
			"src/mcp/weight_artifact.rs",
			include_bytes!("weight_artifact.rs"),
		),
		(
			"src/mcp/weight_artifact_reset.rs",
			include_bytes!("weight_artifact_reset.rs"),
		),
		(
			"src/mcp/weight_tensor.rs",
			include_bytes!("weight_tensor.rs"),
		),
		("src/mcp/rea_files.rs", include_bytes!("rea_files.rs")),
		("src/mcp/rea_evidence.rs", include_bytes!("rea_evidence.rs")),
		(
			"src/mcp/weight_reset_roundtrip.rs",
			include_bytes!("weight_reset_roundtrip.rs"),
		),
		(
			"src/mcp/weight_reset_transaction.rs",
			include_bytes!("weight_reset_transaction.rs"),
		),
		(
			"src/mcp/weight_reset_transaction_records.rs",
			include_bytes!("weight_reset_transaction_records.rs"),
		),
		(
			"src/mcp/weight_artifact_reset_roundtrip.rs",
			include_bytes!("weight_artifact_reset_roundtrip.rs"),
		),
		(
			"src/mcp/weight_guard_journal.rs",
			include_bytes!("weight_guard_journal.rs"),
		),
		(
			"src/mcp/runtime/effect_owner_fence.rs",
			include_bytes!("runtime/effect_owner_fence.rs"),
		),
	];
	let mut hash = Sha256::new();
	hash.update(b"hepta-reset-roundtrip-owner-named-source-v1\0");
	let mut files = Vec::new();
	for (name, bytes) in inputs {
		hash.update(name.as_bytes());
		hash.update([0]);
		hash.update((bytes.len() as u64).to_be_bytes());
		hash.update(bytes);
		files.push(json!({"path":name,"bytes":bytes.len(),"sha256":identity::hash(bytes)}));
	}
	let digest: String = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
	json!({"implementation_sha256":digest,"files":files,"complete_binary_identity":false})
}

#[cfg(target_os = "linux")]
fn guard_params(
	params: &Params,
	expected: &crate::mcp::weight_artifact::reset::roundtrip::Expected,
) -> super::ResetCertificateParams {
	super::ResetCertificateParams {
		profile: params.proof.profile.clone(),
		artifact_id: expected.artifact_id().into(),
		expected_candidate_sha256: expected.candidate_sha256().into(),
		expected_baseline_sha256: crate::mcp::weight_artifact::reset::BASELINE_SHA.into(),
		expected_implementation_sha256: params.proof.expected_guard_implementation_sha256.clone(),
		plan_json: params.proof.plan_json.clone(),
		expected_plan_sha256: params.proof.expected_plan_sha256.clone(),
		certificate_json: params.proof.certificate_json.clone(),
		expected_certificate_sha256: params.proof.expected_certificate_sha256.clone(),
		source_files: params.proof.source_files.clone(),
	}
}

async fn retained(
	params: Params,
	roots: Vec<PathBuf>,
	state: PathBuf,
	permit: OwnedSemaphorePermit,
	end: Instant,
) -> Result<String> {
	#[cfg(target_os = "linux")]
	{
		let value = transaction::execute(params, roots, state, Arc::new(permit), end).await?;
		let text = serde_json::to_string(&value)?;
		ensure!(
			text.len() <= MAX_RESULT,
			"Reset roundtrip result exceeds 256 KiB"
		);
		Ok(text)
	}
	#[cfg(not(target_os = "linux"))]
	{
		let _ = (params, roots, state, permit, end);
		anyhow::bail!("native Reset roundtrip is qualified only on Linux")
	}
}

pub async fn evaluate(params: Params) -> Result<String> {
	ensure!(
		cfg!(target_os = "linux"),
		"native Reset roundtrip is qualified only on Linux"
	);
	let config = runtime::runtime_config()?;
	let admission = runtime::effect_owner_fence::admit_new_effect().await?;
	let workers = super::WORKERS
		.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(1)))
		.clone();
	run_owned(
		params,
		config.controller_workspace_roots.clone(),
		config.state_dir.clone(),
		workers,
		admission,
	)
	.await
}

async fn run_owned<G: Send + 'static>(
	params: Params,
	roots: Vec<PathBuf>,
	state: PathBuf,
	workers: Arc<tokio::sync::Semaphore>,
	admission: G,
) -> Result<String> {
	// The same existing Reset worker owns the complete transaction. Its permit is
	// shared with blocking arithmetic; the retained task also owns the effect fence.
	super::run_retained(workers, move |permit, end| async move {
		let _admission = admission;
		retained(params, roots, state, permit, end).await
	})
	.await
}

#[cfg(all(test, target_os = "linux"))]
#[path = "weight_reset_roundtrip_tests.rs"]
mod tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "weight_reset_roundtrip_crash_tests.rs"]
mod crash_tests;
