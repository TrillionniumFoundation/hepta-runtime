// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! One retained Reset transaction, with mandatory inverse after every observed
//! publication and explicit same-request recovery of incomplete durable intent.

use anyhow::{ensure, Result};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::OwnedSemaphorePermit;

use super::{guard_params, identity, source_identity, Params, SEMANTICS};
use crate::mcp::weight_artifact::reset::{
	roundtrip::{Bound, Expected},
	BASELINE_SHA,
};
use crate::mcp::weight_guard_journal::linux as journal;

#[path = "weight_reset_transaction_records.rs"]
mod records;
use records::{Entry, Mode};

fn error_text(error: &anyhow::Error) -> String {
	format!("{error:#}").chars().take(2048).collect()
}

fn retain_failure(entry: &Entry, report: &mut Value) {
	let retained = entry.first_failure(report);
	report["this_failure_durably_retained"] = json!(retained.as_ref().is_ok_and(|x| *x));
	if let Err(error) = retained {
		report["failure_retention_error"] = json!(error_text(&error));
	}
}

fn failed(entry: &Entry, phase: &str, error: &anyhow::Error, started: Instant) -> Value {
	let mut report = json!({
		"schema":"hepta.weight.reset-scalar-roundtrip.v1", "semantics":SEMANTICS,
		"journal_id":entry.id, "intent_sha256":entry.intent_hash, "accepted":false,
		"outcome":"rejected_recovery_unverified", "phase":phase,"error":error_text(error),
		"proof_verified":false,"restored_original_bytes":false,
		"current_durable_completion":false,"interruption_recovery_verified":false,
		"source_modified":false,"production_eligible":false,"incumbent_adoption":false,
		"active_model_modified":false,"background_recovery":false,
		"explicit_same_request_reconcile":entry.mode == Mode::InterruptedRecovery,
		"wall_seconds":started.elapsed().as_secs_f64(),
	});
	retain_failure(entry, &mut report);
	report
}

pub(super) async fn execute(
	params: Params,
	roots: Vec<PathBuf>,
	state: PathBuf,
	permit: Arc<OwnedSemaphorePermit>,
	proof_end: Instant,
) -> Result<Value> {
	let started = Instant::now();
	super::super::check_deadline(proof_end)?;
	ensure!(
		(1..=64).contains(&roots.len()),
		"Reset roundtrip requires configured bounded roots"
	);
	ensure!(
		identity::valid_digest(&params.expected_implementation_sha256)
			&& source_identity()["implementation_sha256"] == params.expected_implementation_sha256,
		"Reset roundtrip implementation identity differs"
	);
	ensure!(
		params.proof.certificate_json.len() <= 256 * 1024,
		"Reset roundtrip certificate exceeds its 256 KiB journal-compatible budget"
	);
	let expected = Expected::new(&params.patch)?;
	let proof_params = guard_params(&params, &expected);
	super::super::admit(&proof_params, proof_end)?;
	let (state, _state_pin) = journal::absolute_directory(&state, true)?;
	let roots = roots
		.iter()
		.map(|p| journal::absolute_directory(p, false).map(|v| v.0))
		.collect::<Result<Vec<_>>>()?;
	let entry = Entry::open(&params, &roots, &state, &expected).await?;
	// This distinct owner/readback budget never renews the original proof budget.
	// An expired proof must still attempt the inverse. No timeout drops a running
	// publication/inverse future or releases the retained owner fence.
	let owner_end = Instant::now() + Duration::from_secs(360);
	journal::failpoint("reset_after_intent").await?;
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
				&anyhow::anyhow!(
					"completed Reset candidate is absent; completed publication is not replayed"
				),
				started,
			));
		}
		prior_restore = match expected.restored(&state, owner_end).await {
			Ok(Some(value)) => Some(value),
			Ok(None) => {
				return Ok(failed(
					&entry,
					"completed_inverse_missing",
					&anyhow::anyhow!(
						"completed Reset inverse is absent; completed publication is not replayed"
					),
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
		if let Err(error) = super::super::check_deadline(proof_end) {
			return Ok(failed(&entry, "prepublication_deadline", &error, started));
		}
		if let Err(error) = expected.publish(&roots, &state).await {
			// The artifact may already have reached its atomic publication boundary.
			// Its owner-derived identity exists before dispatch, so still inspect it.
			publication_error = Some(error_text(&error));
		}
		if let Err(error) = journal::failpoint("reset_after_publication_before_candidate").await {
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
				"Reset candidate was not observed after publication attempt: {}",
				publication_error.as_deref().unwrap_or("no owner receipt")
			),
			started,
		));
	};
	// There is no early return from this region before attempting compensation.
	let candidate_receipt = candidate.receipt();
	let recorded_candidate = entry.candidate(&candidate_receipt);
	let record_error = recorded_candidate.as_ref().err().map(error_text);
	let mut proof = if let Err(error) = recorded_candidate {
		Err(error)
	} else {
		super::super::execute(
			proof_params,
			roots,
			state.clone(),
			permit.clone(),
			proof_end,
		)
		.await
		.and_then(|text| serde_json::from_str::<Value>(&text).map_err(Into::into))
	};
	if let Err(error) = journal::failpoint("reset_after_candidate_before_restore").await {
		proof = Err(error);
	}
	let restored = if let Some(value) = prior_restore {
		// Reauthenticate the retained inverse, never recreate a deleted completed
		// output between a pathname check and a publication call.
		Ok(value)
	} else {
		expected.restore(&state, owner_end).await
	};
	let boundary_error = journal::failpoint("reset_after_inverse_before_completion")
		.await
		.err();
	let (restoration, restoration_error) = finish_inverse(restored, owner_end).await;
	let candidate_error = candidate
		.recheck(owner_end)
		.await
		.err()
		.as_ref()
		.map(error_text);
	let (proof_value, proof_error) = match proof {
		Ok(value) => (Some(value), None),
		Err(error) => (None, Some(error_text(&error))),
	};
	let restored_original = restoration.is_some();
	let proof_verified = proof_value.is_some() && candidate_error.is_none();
	let accepted = entry.mode == Mode::Evaluation
		&& proof_verified
		&& restored_original
		&& publication_error.is_none()
		&& record_error.is_none()
		&& boundary_error.is_none();
	let outcome = if !restored_original {
		"rejected_recovery_unverified"
	} else if entry.mode == Mode::InterruptedRecovery {
		"interrupted_rejected_and_restored"
	} else if accepted {
		"fixed_fixture_proved_and_restored"
	} else {
		"rejected_and_restored"
	};
	let semantic = json!({
		"mode":entry.mode,"accepted":accepted,"outcome":outcome,
		"candidate":candidate_receipt,"proof":proof_value,"proof_error":proof_error,
		"proof_verified":proof_verified,"publication_error":publication_error,
		"candidate_record_error":record_error,"candidate_revalidation_error":candidate_error,
		"owner_phase_error":boundary_error.as_ref().map(error_text),
		"restoration":restoration,"restoration_error":restoration_error,
		"restored_original_bytes":restored_original,"original_sha256":BASELINE_SHA,
	});
	let mut output = json!({
		"schema":"hepta.weight.reset-scalar-roundtrip.v1","semantics":SEMANTICS,
		"journal_id":entry.id,"intent_sha256":entry.intent_hash,
		"implementation":source_identity(),"result":semantic,
		"accepted":false,"current_durable_completion":false,
		"completed_request_revalidated":entry.completed(),
		"explicit_same_request_reconcile":entry.mode == Mode::InterruptedRecovery,
		"interruption_recovery_verified":false,"background_recovery":false,
		"native_inverse_mandatory_after_observed_publication":true,
		"single_retained_reset_worker_and_effect_fence":true,
		"proof_cooperative_seconds":30,"owner_readback_cooperative_seconds":360,
		"proof_budget_is_not_renewed_for_compensation":true,
		"caller_cancellation_releases_owner":false,"hard_wall_process_kill":false,
		"source_modified":false,"active_model_modified":false,"incumbent_adoption":false,
		"production_eligible":false,"market_law_or_measured_cost_authenticated":false,
		"same_uid_privileged_tampering_excluded":false,
		"prior_interrupted_call_cost_known":false,
	});
	if !accepted {
		retain_failure(&entry, &mut output);
	}
	if restored_original && record_error.is_none() && candidate_error.is_none() {
		match entry.complete(&semantic) {
			Ok(hash) => {
				output["completion_sha256"] = json!(hash);
				output["current_durable_completion"] = json!(true);
				output["accepted"] = json!(accepted);
				output["interruption_recovery_verified"] =
					json!(entry.mode == Mode::InterruptedRecovery);
				journal::failpoint("reset_after_completion").await?;
			}
			Err(error) => {
				output["completion_error"] = json!(error_text(&error));
				output["result"]["accepted"] = json!(false);
				output["result"]["outcome"] = json!("restored_but_durable_completion_unverified");
				retain_failure(&entry, &mut output);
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
