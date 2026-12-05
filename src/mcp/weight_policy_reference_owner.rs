// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! The fixed environment-law policy uses authenticated owner-held F64 bytes,
//! existing exclusive publication and mandatory inverse in one retained task.

use anyhow::{ensure, Result};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::{compare, Params};
use crate::mcp::weight_artifact::policy_reference::{Bound, Expected};
use crate::mcp::weight_guard_journal::linux as journal;
use crate::mcp::weight_semantic::core::policy;
use crate::mcp::weight_tensor::PatchTensorParams;

#[path = "weight_policy_reference_records.rs"]
mod records;
use records::{Entry, Mode};

const SEMANTICS: &str = "hepta.policy-reference.owner-roundtrip.v1";
const NDU_SEMANTICS: &str = "hepta.policy-cost-only-q32.owner-roundtrip.v1";

fn transaction_semantics(params: &Params) -> &'static str {
	if super::is_cost_only(&params.profile) {
		NDU_SEMANTICS
	} else {
		SEMANTICS
	}
}

fn error_text(error: &anyhow::Error) -> String {
	format!("{error:#}").chars().take(2048).collect()
}

fn retain_failure(entry: &Entry, output: &mut Value) {
	match entry.first_failure(output) {
		Ok(first) => output["this_failure_durably_retained"] = json!(first),
		Err(error) => output["failure_retention_error"] = json!(error_text(&error)),
	}
}

fn failure_output(mut output: Value, phase: &str, error: &anyhow::Error, start: Instant) -> Value {
	output["accepted"] = json!(false);
	output["quality"] = json!({"accepted":false,"verdict":"OWNER_OR_RECOVERY_UNVERIFIED"});
	output["phase"] = json!(phase);
	output["error"] = json!(error_text(error));
	output["outcome"] = json!("rejected_recovery_unverified");
	output["restored_original_bytes"] = json!(false);
	output["source_revalidated"] = json!(false);
	output["current_durable_completion"] = json!(false);
	output["wall_seconds"] = json!(start.elapsed().as_secs_f64());
	output
}

fn failed(
	entry: &Entry,
	output: Value,
	phase: &str,
	error: &anyhow::Error,
	start: Instant,
) -> Value {
	let mut output = failure_output(output, phase, error, start);
	retain_failure(entry, &mut output);
	output
}

/// Publication acknowledgement or the first candidate readback can fail after
/// durable bytes exist. The identity was minted from the authenticated source,
/// so an incomplete request can still attempt that owner's verified inverse.
/// Completed requests never recreate missing outputs.
#[allow(clippy::too_many_arguments)]
async fn compensate_refused(
	entry: &Entry,
	expected: &mut Expected,
	roots: &[PathBuf],
	state: &Path,
	output: Value,
	phase: &str,
	error: &anyhow::Error,
	start: Instant,
	end: Instant,
) -> Value {
	if entry.completed() {
		return failed(entry, output, phase, error, start);
	}
	let mut output = failure_output(output, phase, error, start);
	output["inverse_attempted_after_unverified_publication"] = json!(true);
	let (inverse_pin, restore_error) =
		finish_inverse(expected.restore(state, end).await, end).await;
	let source_error = expected.source_recheck(roots, end).await.err();
	output["restoration"] = inverse_pin
		.as_ref()
		.map(Bound::receipt)
		.unwrap_or(Value::Null);
	output["restoration_error"] = json!(restore_error);
	output["restored_original_bytes"] = json!(inverse_pin.is_some());
	output["source_revalidated"] = json!(source_error.is_none());
	output["source_revalidation_error"] = json!(source_error.as_ref().map(error_text));
	if inverse_pin.is_some() {
		output["outcome"] = json!("rejected_with_authenticated_inverse");
	}
	output["wall_seconds"] = json!(start.elapsed().as_secs_f64());
	retain_failure(entry, &mut output);
	output
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn execute(
	params: Params,
	roots: &[PathBuf],
	state: &Path,
	program: policy::Program,
	patch: PatchTensorParams,
	mut output: Value,
	started: Instant,
	proof_end: Instant,
) -> Result<Value> {
	ensure!(
		Instant::now() < proof_end,
		"reference proof deadline already expired"
	);
	ensure!(
		(1..=64).contains(&roots.len()),
		"reference owner requires bounded configured roots"
	);
	let (state, _state_pin) = journal::absolute_directory(state, true)?;
	let roots = roots
		.iter()
		.map(|p| journal::absolute_directory(p, false).map(|v| v.0))
		.collect::<Result<Vec<_>>>()?;
	let mut expected = Expected::new(
		patch,
		params.checkpoint_json.clone(),
		program.before.clone(),
		program.after.clone(),
		&roots,
		proof_end,
	)
	.await?;
	let entry = Entry::open(&params, &roots, &state, &expected).await?;
	output["operation"] = json!("roundtrip");
	output["transaction_semantics"] = json!(transaction_semantics(&params));
	output["journal_id"] = json!(entry.id);
	output["intent_sha256"] = json!(entry.intent_hash);
	output["prior_completion_present"] = json!(entry.completed());
	output["completed_request_revalidated"] = json!(false);
	output["previous_rejection_retained"] = json!(entry.prior_failure);
	output["explicit_same_request_reconcile"] = json!(entry.mode == Mode::InterruptedRecovery);
	output["background_recovery"] = json!(false);
	output["active_model_modified"] = json!(false);
	output["incumbent_adoption"] = json!(false);
	output["native_inverse_mandatory_after_observed_publication"] = json!(true);
	output["caller_cancellation_releases_owner"] = json!(false);
	output["proof_budget_is_not_renewed_for_compensation"] = json!(true);
	output["hard_wall_process_kill"] = json!(false);
	// This independent owner/readback budget does not renew the numerical proof
	// deadline. Publication and inverse futures are never abandoned on timeout.
	let owner_end = Instant::now() + Duration::from_secs(360);
	journal::failpoint("reference_after_intent").await?;
	let mut candidate = match expected.candidate(&state, owner_end).await {
		Ok(value) => value,
		Err(error) => {
			return Ok(compensate_refused(
				&entry,
				&mut expected,
				&roots,
				&state,
				output,
				"candidate_authentication",
				&error,
				started,
				owner_end,
			)
			.await)
		}
	};
	let mut prior_restore = None;
	if entry.completed() {
		if candidate.is_none() {
			return Ok(failed(
				&entry,
				output,
				"completed_candidate_missing",
				&anyhow::anyhow!("completed candidate absent; publication is not replayed"),
				started,
			));
		}
		prior_restore = match expected.restored(&state, owner_end).await {
			Ok(Some(value)) => Some(value),
			Ok(None) => {
				return Ok(failed(
					&entry,
					output,
					"completed_inverse_missing",
					&anyhow::anyhow!("completed inverse absent; publication is not replayed"),
					started,
				))
			}
			Err(error) => {
				return Ok(failed(
					&entry,
					output,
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
				output,
				"prepublication_deadline",
				&anyhow::anyhow!("reference numerical proof deadline expired"),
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
			Err(error) => {
				return Ok(compensate_refused(
					&entry,
					&mut expected,
					&roots,
					&state,
					output,
					"publication_readback",
					&error,
					started,
					owner_end,
				)
				.await)
			}
		};
	}
	let Some(mut candidate) = candidate else {
		return Ok(compensate_refused(
			&entry,
			&mut expected,
			&roots,
			&state,
			output,
			"publication_unverified",
			&anyhow::anyhow!(
				"candidate not observed after publication: {}",
				publication_error.as_deref().unwrap_or("no owner receipt")
			),
			started,
			owner_end,
		)
		.await);
	};
	// From observed publication until inverse completion there are no early ?
	// exits. The same retained owner/fence survives a dropped caller waiter.
	let candidate_receipt = candidate.receipt();
	let recorded = entry.candidate(&candidate_receipt);
	let record_error = recorded.as_ref().err().map(error_text);
	let mut quality = if let Err(error) = recorded {
		Err(error)
	} else {
		compare(program, &params, proof_end).await
	};
	if let Err(error) = journal::failpoint("reference_after_candidate_before_restore").await {
		quality = Err(error);
	}
	let inverse = if let Some(value) = prior_restore {
		Ok(value)
	} else {
		expected.restore(&state, owner_end).await
	};
	let boundary_error = journal::failpoint("reference_after_inverse_before_completion")
		.await
		.err();
	let (inverse_pin, restoration_error) = finish_inverse(inverse, owner_end).await;
	let restoration = inverse_pin.as_ref().map(Bound::receipt);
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
	let (quality, quality_error) = match quality {
		Ok(value) => (value, None),
		Err(error) => (
			json!({"accepted":false,"verdict":"INCOMPLETE_OR_INVALID_EVALUATION",
			"full_requested_cohort_qualified":false}),
			Some(error_text(&error)),
		),
	};
	let restored = restoration.is_some();
	let accepted = entry.mode == Mode::Evaluation
		&& !entry.prior_failure
		&& quality["accepted"] == true
		&& restored
		&& publication_error.is_none()
		&& record_error.is_none()
		&& boundary_error.is_none()
		&& candidate_error.is_none()
		&& source_error.is_none()
		&& quality_error.is_none();
	let outcome = if !restored {
		"rejected_recovery_unverified"
	} else if entry.mode == Mode::InterruptedRecovery {
		"interrupted_rejected_and_restored"
	} else if accepted && super::is_cost_only(&params.profile) {
		"cost_only_ndu_policy_qualified_and_restored"
	} else if accepted {
		"fixed_reference_policy_qualified_and_restored"
	} else {
		"rejected_and_restored"
	};
	let mut semantic = json!({"mode":entry.mode,"accepted":accepted,"outcome":outcome,
		"candidate":candidate_receipt,"quality":quality,"quality_error":quality_error,
		"publication_error":publication_error,"candidate_record_error":record_error,
		"candidate_revalidation_error":candidate_error,"source_revalidation_error":source_error,
		"owner_phase_error":boundary_error.as_ref().map(error_text),
		"restoration":restoration,"restoration_error":restoration_error,
		"restored_original_bytes":restored,"source_revalidated":source_error.is_none(),
		"original_sha256":params.expected_sha256});
	if super::is_cost_only(&params.profile) {
		semantic["objective_profile"] = json!(policy::COST_ONLY_NDU_PROFILE);
		semantic["owner_profile"] = json!(params.profile);
		semantic["environment_law"] = output["environment_law"].clone();
	}
	output["result"] = semantic.clone();
	output["candidate"] = semantic["candidate"].clone();
	output["quality"] = semantic["quality"].clone();
	output["restoration"] = semantic["restoration"].clone();
	output["restored_original_bytes"] = json!(restored);
	output["source_revalidated"] = semantic["source_revalidated"].clone();
	output["artifacts_published"] = json!(true);
	output["accepted"] = json!(false);
	output["outcome"] = json!(outcome);
	output["current_durable_completion"] = json!(false);
	output["interruption_recovery_verified"] = json!(false);
	if !accepted {
		retain_failure(&entry, &mut output);
	}
	if restored && record_error.is_none() && candidate_error.is_none() && source_error.is_none() {
		match entry.complete(&semantic) {
			Ok(hash) => {
				output["completion_sha256"] = json!(hash);
				output["current_durable_completion"] = json!(true);
				output["completed_request_revalidated"] = json!(entry.completed());
				output["accepted"] = json!(accepted);
				output["interruption_recovery_verified"] =
					json!(entry.mode == Mode::InterruptedRecovery);
				journal::failpoint("reference_after_completion").await?;
			}
			Err(error) => {
				output["completion_error"] = json!(error_text(&error));
				output["result"]["accepted"] = json!(false);
				output["outcome"] = json!("restored_but_durable_completion_unverified");
				retain_failure(&entry, &mut output);
			}
		}
	}
	output["wall_seconds"] = json!(started.elapsed().as_secs_f64());
	Ok(output)
}

async fn finish_inverse(inverse: Result<Bound>, end: Instant) -> (Option<Bound>, Option<String>) {
	match inverse {
		Ok(mut bound) => match bound.recheck(end).await {
			Ok(()) => (Some(bound), None),
			Err(error) => (None, Some(error_text(&error))),
		},
		Err(error) => (None, Some(error_text(&error))),
	}
}
