// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Read-only native join of an owner-held scalar artifact and an exact Reset proof.
//! The sole supported law is a declared unitless fixture, not a market model.

use anyhow::{ensure, Context, Result};
use rmcp::schemars;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::future::Future;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

mod identity;
mod rational;
mod schema;
pub(crate) mod verifier;

#[path = "weight_reset_roundtrip.rs"]
pub mod roundtrip;

use super::weight_artifact::reset;
pub use schema::SourceContent;
use verifier::check_deadline;

const PROFILE: &str = "hepta.reset-linear-reward.scalar-envelope.v1";
const MAX_RESULT_BYTES: usize = 128 * 1024;
static WORKERS: OnceLock<Arc<Semaphore>> = OnceLock::new();

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResetCertificateParams {
	/// Exactly hepta.reset-linear-reward.scalar-envelope.v1. No other law is admitted.
	pub profile: String,
	/// Original wa1_ patch of the fixed 76-byte reset_r:F32[1] baseline; never a path.
	pub artifact_id: String,
	/// Complete published candidate SHA256. The owner reads the actual four bytes.
	pub expected_candidate_sha256: String,
	/// Fixed original baseline commitment. The recorded source must still be present.
	pub expected_baseline_sha256: String,
	/// Named native adapter/core/owner source identity, distinct from standalone v2.
	pub expected_implementation_sha256: String,
	/// Exact UTF-8 prospective plan (at most 32 KiB), including the typed fixed law.
	pub plan_json: String,
	pub expected_plan_sha256: String,
	/// Exact UTF-8 certificate (at most 4 MiB). All bounds and coverage are recomputed.
	pub certificate_json: String,
	pub expected_certificate_sha256: String,
	/// Exactly generate.py and THEOREM.md, at most 64 KiB each. Never executed.
	pub source_files: Vec<SourceContent>,
}

struct Commitment {
	hash: Sha256,
	bytes: usize,
	end: Instant,
}

impl Write for Commitment {
	fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
		if bytes.len() > verifier::MAX_ENVELOPE_BYTES.saturating_sub(self.bytes)
			|| Instant::now() >= self.end
		{
			return Err(std::io::Error::other(
				"Reset canonical request byte/deadline budget exceeded",
			));
		}
		self.hash.update(bytes);
		self.bytes += bytes.len();
		Ok(bytes.len())
	}
	fn flush(&mut self) -> std::io::Result<()> {
		Ok(())
	}
}

fn admit(params: &ResetCertificateParams, end: Instant) -> Result<(String, usize)> {
	check_deadline(end)?;
	ensure!(
		params.profile == PROFILE,
		"unsupported native Reset profile"
	);
	ensure!(
		params.artifact_id.len() == 68,
		"bounded native Reset artifact ID required"
	);
	for value in [
		&params.expected_candidate_sha256,
		&params.expected_baseline_sha256,
		&params.expected_implementation_sha256,
		&params.expected_plan_sha256,
		&params.expected_certificate_sha256,
	] {
		ensure!(
			identity::valid_digest(value),
			"native Reset digests require lowercase SHA256"
		);
	}
	ensure!(
		!params.plan_json.is_empty()
			&& params.plan_json.len() <= 32 * 1024
			&& !params.certificate_json.is_empty()
			&& params.certificate_json.len() <= 4 * 1024 * 1024
			&& params.source_files.len() == 2
			&& params
				.source_files
				.iter()
				.all(|x| x.path.len() <= 32 && x.utf8_contents.len() <= 64 * 1024),
		"native Reset plan, certificate or source byte budget exceeded"
	);
	ensure!(
		identity::source_identity()["checker_source_sha256"]
			== params.expected_implementation_sha256,
		"native Reset implementation identity differs from selected source"
	);
	let mut commitment = Commitment {
		hash: Sha256::new(),
		bytes: 0,
		end,
	};
	// This bounds a second traversal; MCP transport deserialization has already occurred.
	serde_json::to_writer(&mut commitment, params)?;
	let digest = commitment
		.hash
		.finalize()
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect();
	check_deadline(end)?;
	Ok((digest, commitment.bytes))
}

async fn execute(
	params: ResetCertificateParams,
	roots: Vec<PathBuf>,
	state: PathBuf,
	permit: Arc<OwnedSemaphorePermit>,
	end: Instant,
) -> Result<String> {
	let (request_sha256, request_bytes) = admit(&params, end)?;
	let snapshot = reset::snapshot(
		&params.artifact_id,
		&params.expected_candidate_sha256,
		&params.expected_baseline_sha256,
		&roots,
		&state,
		end,
	)
	.await?;
	let envelope = schema::Envelope {
		plan_json: params.plan_json,
		expected_plan_sha256: params.expected_plan_sha256,
		certificate_json: params.certificate_json,
		expected_certificate_sha256: params.expected_certificate_sha256,
		expected_checker_source_sha256: params.expected_implementation_sha256,
		candidate_f32_le_hex: snapshot.candidate_hex(),
		baseline_f32_le_hex: snapshot.baseline_hex(),
		source_files: params.source_files,
	};
	let (proof, _permit, mut snapshot) = tokio::task::spawn_blocking(move || {
		// The permit follows the actual blocking work, even if its JoinHandle is lost.
		let result = verifier::verify(envelope, end);
		(result, permit, snapshot)
	})
	.await
	.context("native Reset arithmetic worker failed")?;
	// Errors still complete the final owner recheck. This tool never modifies a model.
	snapshot.recheck(end).await?;
	let proof = proof?;
	let result = json!({
		"schema":"hepta.weight.reset-scalar-owner-certificate.v1", "profile":PROFILE,
		"status":"fixed_fixture_proof_verified_against_owner_bytes",
		"request_sha256":request_sha256, "canonical_request_bytes":request_bytes,
		"owner":snapshot.receipt()?, "proof":proof,
		"native_implementation":identity::source_identity(),
		"original_standalone_v2_identity_is_historical_reference_not_this_checker":true,
		"maximum_concurrent_workers":1, "cooperative_whole_operation_seconds":30,
		"deadline_includes_admission_owner_read_arithmetic_final_recheck_and_serialization":true,
		"caller_cancellation_does_not_release_running_worker":true,
		"hard_wall_process_kill":false, "request_transport_allocation_bounded_here":false,
		"candidate_word_supplied_by_caller":false, "baseline_word_supplied_by_caller":false,
		"effect_authority":false, "production_admission":false, "incumbent_adoption":false,
		"artifact_written":false, "live_parameters_modified":false, "restore_performed_by_this_call":false,
		"actual_priced_net_utility_or_market_law_verified":false,
		"scope":"Exact compact scalar Reset fixture only. Owner bytes are observed, not adopted; future mutation and external market semantics are not certified."
	});
	check_deadline(end)?;
	let encoded = serde_json::to_string(&result)?;
	ensure!(
		encoded.len() <= MAX_RESULT_BYTES,
		"native Reset result byte budget exceeded"
	);
	check_deadline(end)?;
	Ok(encoded)
}

async fn run_retained<F, Fut>(workers: Arc<Semaphore>, work: F) -> Result<String>
where
	F: FnOnce(OwnedSemaphorePermit, Instant) -> Fut + Send + 'static,
	Fut: Future<Output = Result<String>> + Send + 'static,
{
	let permit = workers
		.try_acquire_owned()
		.context("native Reset verifier busy; no work admitted or queued")?;
	let end = Instant::now() + Duration::from_secs(30);
	// Dropping an RPC future drops only its JoinHandle. This owner keeps both open
	// descriptors and capacity until final checking; blocking work also owns capacity.
	tokio::spawn(work(permit, end))
		.await
		.context("native Reset retained worker failed")?
}

pub async fn verify(params: ResetCertificateParams) -> Result<String> {
	let config = super::runtime::runtime_config()?;
	let workers = WORKERS.get_or_init(|| Arc::new(Semaphore::new(1))).clone();
	run_retained(workers, move |permit, end| {
		execute(
			params,
			config.controller_workspace_roots.clone(),
			config.state_dir.clone(),
			Arc::new(permit),
			end,
		)
	})
	.await
}

#[cfg(test)]
#[path = "weight_reset_tests.rs"]
mod tests;
