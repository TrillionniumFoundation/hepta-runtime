// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! The independent reference law uses one retained native policy transaction.
//! An identical request re-enters the existing journal owner, revalidates actual
//! artifacts and recomputes the entire proof; no completion is a cached PASS.

use anyhow::{ensure, Result};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::{compare, policy, sha, Params};
use crate::mcp::weight_artifact::policy_reference::{Bound, Expected};
use crate::mcp::weight_guard_journal::linux as journal;
use crate::mcp::weight_tensor::PatchTensorParams;

#[path = "weight_policy_reference_records.rs"]
mod records;
use records::{Entry, Mode};

const SEMANTICS: &str = "hepta.fit53-fixed-reference.native-roundtrip.v1";

fn error_text(error: &anyhow::Error) -> String {
	format!("{error:#}").chars().take(2048).collect()
}

fn retain_failure(entry: &Entry, output: &mut Value, phase: &str) {
	let bytes = match serde_json::to_vec(output) {
		Ok(bytes) => bytes,
		Err(error) => {
			output["first_failure_retention_error"] = json!(error.to_string());
			return;
		}
	};
	let record = json!({"phase":phase,"accepted":false,"semantic_sha256":sha(&bytes),
		"outcome":output["outcome"],"error":output["error"],"restored_original_bytes":output["restored_original_bytes"]});
	match entry.first_failure(&record) {
		Ok(hash) => {
			output["first_failure_sha256"] = json!(hash);
		}
		Err(error) => {
			output["first_failure_retention_error"] = json!(error_text(&error));
		}
	}
}

fn failed(entry: &Entry, phase: &str, error: &anyhow::Error, started: Instant) -> Value {
	let mut output = json!({"schema":"hepta.weight.reference-policy-roundtrip.v1","semantics":SEMANTICS,
		"journal_id":entry.id,"intent_sha256":entry.intent_hash,"accepted":false,
		"phase":phase,"outcome":"rejected_recovery_unverified","error":error_text(error),
		"restored_original_bytes":false,"current_durable_completion":false,
		"explicit_same_request_reconcile":entry.mode == Mode::InterruptedRecovery,
		"source_modified":false,"active_model_modified":false,"incumbent_adoption":false,
		"production_eligible":false,"background_recovery":false,"wall_seconds":started.elapsed().as_secs_f64()});
	retain_failure(entry, &mut output, phase);
	output
}

pub(super) async fn execute(
	params: Params,
	roots: &[PathBuf],
	state: &Path,
	program: policy::Program,
	patch: PatchTensorParams,
	mut output: Value,
	proof_end: Instant,
) -> Result<Value> {
	let started = Instant::now();
	ensure!(
		Instant::now() < proof_end,
		"reference prepublication deadline exceeded"
	);
	ensure!(
		(1..=64).contains(&roots.len()),
		"reference owner requires bounded workspace roots"
	);
	let (state, _state_pin) = journal::absolute_directory(state, true)?;
	let roots = roots
		.iter()
		.map(|p| journal::absolute_directory(p, false).map(|v| v.0))
		.collect::<Result<Vec<_>>>()?;
	ensure!(
		!Path::new(&params.path).starts_with(&state),
		"reference source must be outside artifact state"
	);
	let mut expected = Expected::new(
		patch,
		params.checkpoint_json.clone(),
		program.before.clone(),
		program.after.clone(),
		&roots,
		proof_end,
	)
	.await?;
	// This file and kernel source remain exact inputs even if a caller changes
	// an inert physical metadata field in a new request: its journal identity changes.
	let entry = Entry::open(&params, &roots, &state, &expected).await?;
	let owner_end = Instant::now() + Duration::from_secs(360);
	journal::failpoint("reference_after_intent").await?;
	let mut candidate = match expected.candidate(&state, owner_end).await {
		Ok(value) => value,
		Err(error) => return Ok(failed(&entry, "candidate_authentication", &error, started)),
	};
	let mut prior_restore = None;
	if entry.completed() {
		if candidate.is_none() {
			return Ok(failed(
				&entry,
				"completed_candidate_missing",
				&anyhow::anyhow!("completed candidate is absent; publication is not replayed"),
				started,
			));
		}
		prior_restore = match expected.restored(&state, owner_end).await {
			Ok(Some(value)) => Some(value),
			Ok(None) => {
				return Ok(failed(
					&entry,
					"completed_inverse_missing",
					&anyhow::anyhow!("completed inverse is absent; publication is not replayed"),
					started,
				))
			}
			Err(error) => {
				return Ok(failed(
					&entry,
					"completed_inverse_authentication",
					&error,
					started,
				))
			}
		};
	}
	let mut publication_error = None;
	if candidate.is_none() {
		if Instant::now() >= proof_end {
			return Ok(failed(
				&entry,
				"prepublication_deadline",
				&anyhow::anyhow!("proof budget exhausted before publication"),
				started,
			));
		}
		if let Err(error) = expected.publish(&roots, &state).await {
			publication_error = Some(error_text(&error));
		}
		if let Err(error) = journal::failpoint("reference_after_publication_before_candidate").await
		{
			publication_error.get_or_insert_with(|| error_text(&error));
		}
		candidate = match expected.candidate(&state, owner_end).await {
			Ok(value) => value,
			Err(error) => return Ok(failed(&entry, "publication_readback", &error, started)),
		};
	}
	let Some(mut candidate) = candidate else {
		return Ok(failed(
			&entry,
			"publication_unverified",
			&anyhow::anyhow!(
				"candidate publication absent: {}",
				publication_error.as_deref().unwrap_or("no owner receipt")
			),
			started,
		));
	};
	// Every exit after observing authenticated publication passes the canonical
	// inverse below. No timeout drops this future or releases the retained permit.
	let candidate_receipt = candidate.receipt();
	let candidate_record = entry.candidate(&candidate_receipt);
	let record_error = candidate_record.as_ref().err().map(error_text);
	let mut quality = match candidate_record {
		Ok(()) => compare(program, &params, proof_end).await,
		Err(error) => Err(error),
	};
	if let Err(error) = journal::failpoint("reference_after_candidate_before_restore").await {
		quality = Err(error);
	}
	let restored = if let Some(value) = prior_restore {
		Ok(value)
	} else {
		expected.restore(&state, owner_end).await
	};
	let boundary_error = journal::failpoint("reference_after_inverse_before_completion")
		.await
		.err()
		.as_ref()
		.map(error_text);
	let (restoration, restoration_error) = finish_inverse(restored, owner_end).await;
	let candidate_error = candidate
		.recheck(owner_end)
		.await
		.err()
		.as_ref()
		.map(error_text);
	let source_error = expected
		.source_recheck(&roots, owner_end)
		.await
		.err()
		.as_ref()
		.map(error_text);
	let (quality_value, quality_error) = match quality {
		Ok(value) => (Some(value), None),
		Err(error) => (None, Some(error_text(&error))),
	};
	let restored_original = restoration.is_some();
	let accepted = entry.mode == Mode::Evaluation
		&& entry.first_failure_sha256.is_none()
		&& quality_value
			.as_ref()
			.is_some_and(|v| v["accepted"] == true)
		&& restored_original
		&& publication_error.is_none()
		&& record_error.is_none()
		&& boundary_error.is_none()
		&& candidate_error.is_none()
		&& source_error.is_none();
	let outcome = if !restored_original {
		"rejected_recovery_unverified"
	} else if entry.mode == Mode::InterruptedRecovery {
		"interrupted_rejected_and_restored"
	} else if accepted {
		"fixed_reference_proved_and_restored"
	} else {
		"rejected_and_restored"
	};
	let semantic = json!({"mode":entry.mode,"accepted":accepted,"outcome":outcome,
		"candidate":candidate_receipt,"quality":quality_value,"quality_error":quality_error,
		"publication_error":publication_error,"candidate_record_error":record_error,
		"candidate_revalidation_error":candidate_error,"source_revalidation_error":source_error,
		"owner_phase_error":boundary_error,"restoration":restoration,"restoration_error":restoration_error,
		"restored_original_bytes":restored_original,"original_complete_overlay_sha256":params.expected_sha256,
		"original_complete_checkpoint_sha256":params.expected_checkpoint_sha256,
		"environment_reference_sha256":params.environment_reference.as_ref().map(|v|&v.expected_packet_sha256)});
	output["schema"] = json!("hepta.weight.reference-policy-roundtrip.v1");
	output["semantics"] = json!(SEMANTICS);
	output["operation"] = json!("roundtrip");
	output["journal_id"] = json!(entry.id);
	output["intent_sha256"] = json!(entry.intent_hash);
	output["semantic_sha256"] = json!(sha(&serde_json::to_vec(&semantic)?));
	output["quality_error"] = semantic["quality_error"].clone();
	output["candidate_record_error"] = semantic["candidate_record_error"].clone();
	output["candidate_revalidation_error"] = semantic["candidate_revalidation_error"].clone();
	output["source_revalidation_error"] = semantic["source_revalidation_error"].clone();
	output["restoration_error"] = semantic["restoration_error"].clone();
	output["quality"] = semantic["quality"].clone();
	output["candidate"] = semantic["candidate"].clone();
	output["restoration"] = semantic["restoration"].clone();
	output["restored_original_bytes"] = json!(restored_original);
	output["artifacts_published"] = json!(true);
	output["accepted"] = json!(false);
	output["outcome"] = json!(outcome);
	output["current_durable_completion"] = json!(false);
	output["completed_request_revalidated"] = json!(entry.completed());
	output["explicit_same_request_reconcile"] = json!(entry.mode == Mode::InterruptedRecovery);
	output["interruption_recovery_verified"] = json!(false);
	output["prepublication_expectation_is_not_observed_publication"] = json!(true);
	output["recovery_may_publish_previously_absent_isolated_candidate"] =
		json!(entry.mode == Mode::InterruptedRecovery);
	output["background_recovery"] = json!(false);
	output["process_crash_compensation_claimed"] = json!(false);
	output["crash_recovery_scope"] = json!(
		"explicit identical-request reconciliation only; no background or cross-version guarantee"
	);
	output["caller_cancellation_releases_owner"] = json!(false);
	output["proof_cooperative_seconds"] = json!(30);
	output["owner_readback_cooperative_seconds"] = json!(360);
	output["proof_budget_is_not_renewed_for_compensation"] = json!(true);
	output["external_source_unchanged_verified"] =
		json!(semantic["source_revalidation_error"].is_null());
	output["active_model_modified"] = json!(false);
	output["incumbent_adoption"] = json!(false);
	output["environment_packet_authenticated"] = json!(true);
	output["population_decoder_authenticated"] = json!(false);
	output["hard_wall_process_kill"] = json!(false);
	if !accepted {
		retain_failure(&entry, &mut output, "quality_or_owner_refusal");
	}
	if restored_original
		&& record_error.is_none()
		&& candidate_error.is_none()
		&& source_error.is_none()
	{
		match entry.complete(&semantic) {
			Ok(hash) => {
				output["completion_sha256"] = json!(hash);
				output["current_durable_completion"] = json!(true);
				output["accepted"] = json!(accepted);
				output["interruption_recovery_verified"] =
					json!(entry.mode == Mode::InterruptedRecovery);
				journal::failpoint("reference_after_completion").await?;
			}
			Err(error) => {
				output["completion_error"] = json!(error_text(&error));
				output["accepted"] = json!(false);
				output["outcome"] = json!("restored_but_durable_completion_unverified");
				retain_failure(&entry, &mut output, "completion_refusal");
			}
		}
	}
	output["wall_seconds"] = json!(started.elapsed().as_secs_f64());
	Ok(output)
}

async fn finish_inverse(restored: Result<Bound>, end: Instant) -> (Option<Value>, Option<String>) {
	match restored {
		Ok(mut binding) => match binding.recheck(end).await {
			Ok(()) => (Some(binding.receipt()), None),
			Err(error) => (None, Some(error_text(&error))),
		},
		Err(error) => (None, Some(error_text(&error))),
	}
}
