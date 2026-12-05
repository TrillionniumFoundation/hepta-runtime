// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Native construction reuses the retained owner, journal and whole-bundle store.
//! No proposed certificate, neural weights or integer table enters this request.

use super::super::{implementation_sha256, ConstructParams};
use super::{
	admission, error,
	records::{Entry, Mode},
	store::{Bundles, Store},
	SEMANTICS,
};
use crate::mcp::{
	weight_global_program_capture as source, weight_guard_journal::linux as journal,
	weight_semantic::core::policy,
};
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn failure(
	entry: &Entry,
	phase: &str,
	err: &anyhow::Error,
	started: Instant,
	counts: &policy::CaptureCounters,
	progress: &policy::ConstructionProgress,
) -> Value {
	let (attempted, completed) = counts.counts();
	let report = json!({
		"phase":phase,"error":error(err),"accepted":false,"restored_original_bytes":false,
		"admission_sha256":entry.admission_sha256,"request_sha256":entry.request_sha256,
		"native_encode_attempts_this_invocation":attempted,
		"native_encode_completions_this_invocation":completed,
		"candidate_encode_calls":0,"construction_progress":progress.snapshot(),
		"candidate_publication_attempted_this_invocation":false,
		"historical_publication_or_failure_not_overwritten":true
	});
	let (first_failure_sha256, retention_error) = match entry.first_failure(&report) {
		Ok(hash) => (Some(hash), None),
		Err(e) => (None, Some(error(&e))),
	};
	let mut output = json!({
		"schema":"hepta.global-q32.native-construction-owner.v1","semantics":SEMANTICS,
		"accepted":false,"outcome":"REJECTED_BEFORE_CANDIDATE_PUBLICATION",
		"phase":phase,"error":error(err),"journal_id":entry.id,
		"admission_sha256":entry.admission_sha256,"request_sha256":entry.request_sha256,
		"intent_sha256":entry.intent_hash,"restored_original_bytes":false,
		"first_result_durable":first_failure_sha256.is_some(),
		"first_failure_sha256":first_failure_sha256,"first_failure_retention_error":retention_error,
		"current_durable_completion":false,"construction_progress":progress.snapshot()
	});
	output["native_encode_attempts_this_invocation"] = json!(attempted);
	output["native_encode_completions_this_invocation"] = json!(completed);
	output["candidate_encode_calls"] = json!(0);
	output["candidate_publication_attempted_this_invocation"] = json!(false);
	output["prior_completion_observed_at_entry"] = json!(entry.completed());
	output["prior_completion_used_as_current_qualification"] = json!(false);
	output["current_revalidation_succeeded"] = json!(false);
	output["source_write_performed"] = json!(false);
	output["active_model_modified"] = json!(false);
	output["incumbent_adoption"] = json!(false);
	output["production_eligible"] = json!(false);
	output["background_recovery"] = json!(false);
	output["wall_seconds"] = json!(started.elapsed().as_secs_f64());
	output
}

pub(in super::super) async fn execute<G: Send + Sync + 'static>(
	params: ConstructParams,
	roots: &[PathBuf],
	state: &Path,
	retained: (Arc<tokio::sync::OwnedSemaphorePermit>, Arc<G>),
) -> Result<Value> {
	let started = Instant::now();
	let proof_end = started + Duration::from_secs(30);
	let owner_end = started + Duration::from_secs(360);
	super::super::validate_construct(&params)?;
	ensure!(
		(1..=64).contains(&roots.len()),
		"construction workspace root count domain"
	);
	let (state, _state_pin) = journal::absolute_directory(state, true)?;
	let roots = roots
		.iter()
		.map(|p| journal::absolute_directory(p, false).map(|v| v.0))
		.collect::<Result<Vec<_>>>()?;
	let mut original = source::capture(params.source.clone(), &roots, &state, proof_end).await?;
	let stable = admission::Admission::mint_construct(&original.worker_model(), &params)?;
	source::reverify(&mut original, &roots, proof_end).await?;
	let entry = Entry::open_construct(&params, &roots, &state, &stable).await?;
	let counters = Arc::new(policy::CaptureCounters::default());
	let progress = Arc::new(policy::ConstructionProgress::default());
	if let Err(e) = journal::failpoint("global_q32_construct_after_intent").await {
		return Ok(failure(
			&entry,
			"after_intent",
			&e,
			started,
			&counters,
			&progress,
		));
	}
	let model = original.worker_model();
	let task_params = params.clone();
	let task_counts = counters.clone();
	let task_progress = progress.clone();
	let worker_retained = (retained.0.clone(), retained.1.clone());
	let constructed = tokio::task::spawn_blocking(move || {
		let _retained = worker_retained;
		policy::construct_global_program(
			model,
			&task_params,
			&task_counts,
			&task_progress,
			proof_end,
		)
	})
	.await
	.context("native construction worker panicked or could not join")
	.and_then(|v| v);
	let verified = match constructed {
		Ok(value) => value,
		Err(e) => {
			return Ok(failure(
				&entry,
				"native_capture_construction_and_proof",
				&e,
				started,
				&counters,
				&progress,
			))
		}
	};
	// The capability was minted only after exact construction and independent
	// proof. It is consumed below; it is never reconstructed from returned JSON.
	if let Err(e) = source::reverify(&mut original, &roots, proof_end).await {
		return Ok(failure(
			&entry,
			"source_postproof_reverify",
			&e,
			started,
			&counters,
			&progress,
		));
	}
	let (bundles, verified_receipt) =
		match Bundles::from_constructed(&params, original.bytes(), verified) {
			Ok(value) => value,
			Err(e) => {
				return Ok(failure(
					&entry,
					"constructed_expected_bundles",
					&e,
					started,
					&counters,
					&progress,
				))
			}
		};
	let store = match Store::open(&state, proof_end).await {
		Ok(value) => value,
		Err(e) => {
			return Ok(failure(
				&entry,
				"store_open",
				&e,
				started,
				&counters,
				&progress,
			))
		}
	};
	if let Err(e) = source::reverify(&mut original, &roots, proof_end).await {
		return Ok(failure(
			&entry,
			"source_prepublication_reverify",
			&e,
			started,
			&counters,
			&progress,
		));
	}
	let candidate_existed_at_entry = match store.read(&bundles.candidate, proof_end) {
		Ok(value) => value.is_some(),
		Err(e) => {
			return Ok(failure(
				&entry,
				"candidate_prepublication_authentication",
				&e,
				started,
				&counters,
				&progress,
			))
		}
	};
	if entry.completed() {
		for bundle in [&bundles.baseline, &bundles.candidate, &bundles.inverse] {
			match store.read(bundle, proof_end) {
				Ok(Some(_)) => {}
				Ok(None) => {
					return Ok(failure(
						&entry,
						"completed_member_missing",
						&anyhow::anyhow!(
							"completed constructed bundle is absent; publication is not replayed"
						),
						started,
						&counters,
						&progress,
					))
				}
				Err(e) => {
					return Ok(failure(
						&entry,
						"completed_member_authentication",
						&e,
						started,
						&counters,
						&progress,
					))
				}
			}
		}
	} else if let Err(e) = store.reserve(&bundles, proof_end) {
		return Ok(failure(
			&entry,
			"store_reservation",
			&e,
			started,
			&counters,
			&progress,
		));
	}
	// All publication attempts, including partial/uncertain ones, proceed to
	// the original whole-bundle inverse. No new owner/cleanup system is used.
	let publication = (|| -> Result<()> {
		store.publish(&bundles.baseline, proof_end)?;
		store.publish(&bundles.candidate, proof_end)
	})();
	let mut publication_error = publication.err().as_ref().map(error);
	if let Err(e) =
		journal::failpoint("global_q32_construct_after_publication_before_candidate").await
	{
		publication_error.get_or_insert_with(|| error(&e));
	}
	let actual = store.read(&bundles.candidate, proof_end);
	let candidate_observed = matches!(&actual, Ok(Some(_)));
	// Store::read checks every actual member byte against the exact private
	// capability's expected bytes. This is a byte binding, not a second proof.
	let mut proof = match actual {
		Ok(Some(_)) => entry
			.candidate(&bundles.candidate.receipt())
			.map(|()| verified_receipt),
		Ok(None) => Err(anyhow::anyhow!(
			"constructed candidate publication not observed"
		)),
		Err(e) => Err(e),
	};
	let proof_source = source::reverify(&mut original, &roots, proof_end).await;
	let source_bound = proof_source.is_ok() && candidate_observed;
	if let Err(e) = proof_source {
		proof = Err(e);
	}
	if let Ok(value) = &mut proof {
		value["source_fd_final_reverification_still_required"] = json!(false);
		value["source_descriptor_authenticated"] = json!(source_bound);
		value["actual_published_members_exactly_equal_verified_members"] = json!(true);
	}
	if let Err(e) = journal::failpoint("global_q32_construct_after_proof_before_inverse").await {
		proof = Err(e);
	}
	let restoration = (|| -> Result<()> {
		if !entry.completed() {
			store.publish(&bundles.inverse, owner_end)?;
		}
		ensure!(
			store.read(&bundles.inverse, owner_end)?.is_some(),
			"constructed inverse missing"
		);
		ensure!(
			bundles.inverse.content_sha256 == bundles.baseline.content_sha256,
			"constructed whole inverse differs"
		);
		Ok(())
	})();
	let boundary_error = journal::failpoint("global_q32_construct_after_inverse_before_completion")
		.await
		.err()
		.as_ref()
		.map(error);
	let candidate_final = store
		.read(&bundles.candidate, owner_end)
		.and_then(|v| v.context("constructed final candidate absent"));
	let baseline_final = store
		.read(&bundles.baseline, owner_end)
		.and_then(|v| v.context("constructed final baseline absent"));
	let source_final = source::reverify(&mut original, &roots, owner_end).await;
	let restored = restoration.is_ok();
	let source_unchanged = source_final.is_ok();
	let (quality, quality_error) = match proof {
		Ok(v) => (Some(v), None),
		Err(e) => (None, Some(error(&e))),
	};
	let restoration_error = restoration.err().as_ref().map(error);
	let candidate_error = candidate_final.err().as_ref().map(error);
	let baseline_error = baseline_final.err().as_ref().map(error);
	let source_error = source_final.err().as_ref().map(error);
	let accepted = entry.mode == Mode::Evaluation
		&& entry.first_failure_sha256.is_none()
		&& quality.as_ref().is_some_and(|v| v["accepted"] == true)
		&& source_bound
		&& restored
		&& source_unchanged
		&& candidate_observed
		&& publication_error.is_none()
		&& candidate_error.is_none()
		&& baseline_error.is_none()
		&& boundary_error.is_none();
	let counts = counters.counts();
	let mut semantic = json!({
		"schema":"hepta.global-q32.native-construction-semantic.v1","semantics":SEMANTICS,
		"profile":params.profile,"implementation_sha256":implementation_sha256(),
		"admission_sha256":entry.admission_sha256,"first_request_sha256":entry.request_sha256,
		"accepted":accepted,"mode":entry.mode,
		"outcome":if accepted{"NATIVE_PROGRAM_CONSTRUCTED_VERIFIED_AND_RESTORED"}
			else if restored{"PROGRAM_REJECTED_AND_RESTORED"}else{"REJECTED_RECOVERY_UNVERIFIED"},
		"baseline":bundles.baseline.receipt(),"candidate":bundles.candidate.receipt(),"inverse":bundles.inverse.receipt(),
		"candidate_publication_observed":candidate_observed,"quality":quality,"quality_error":quality_error,
		"publication_error":publication_error,"restoration_error":restoration_error,
		"candidate_error":candidate_error,"baseline_error":baseline_error,"source_error":source_error
	});
	semantic["boundary_error"] = json!(boundary_error);
	semantic["construction_progress"] = progress.snapshot();
	semantic["whole_artifact_inverse_verified"] = json!(restored);
	semantic["restored_original_bytes"] = json!(restored);
	semantic["source_unchanged"] = json!(source_unchanged);
	semantic["source_descriptor_authenticated_within_shared_proof_deadline"] = json!(source_bound);
	semantic["baseline_encode_attempts"] = json!(counts.0);
	semantic["baseline_encode_completions"] = json!(counts.1);
	semantic["candidate_encode_calls"] = json!(0);
	semantic["caller_candidate_members_accepted"] = json!(false);
	semantic["source_write_performed"] = json!(false);
	semantic["source_network_words_modified"] = json!(false);
	semantic["active_model_modified"] = json!(false);
	semantic["external_trading_actions_performed"] = json!(false);
	semantic["incumbent_adoption"] = json!(false);
	semantic["production_eligible"] = json!(false);
	semantic["global_gain_requires_complete_legal_episode"] = json!(true);
	semantic["baseline_fallback"] = json!(false);
	semantic["aborted_episode_gain_certified"] = json!(false);
	semantic["financial_actions_rolled_back"] = json!(false);
	semantic["background_recovery"] = json!(false);
	semantic["complete_execution_closure_claimed"] = json!(false);
	semantic["first_failure_sha256"] = json!(entry.first_failure_sha256);
	let invocation = json!({
		"prior_completion_observed_at_entry":entry.completed(),
		"candidate_existed_at_entry":candidate_existed_at_entry,
		"candidate_observed_after_publication":candidate_observed,
		"recovery_performed_new_candidate_publication":entry.mode==Mode::InterruptedRecovery
			&& !candidate_existed_at_entry && candidate_observed,
		"recovery_is_read_only":false,"recovery_can_adopt":false
	});
	let mut first_result_retention_error = None;
	if !accepted {
		let report = json!({
			"accepted":false,"phase":"native_construction_qualification_and_inverse",
			"complete_semantic_before_first_failure_binding":semantic.clone(),
			"invocation":invocation.clone()
		});
		match entry.first_failure(&report) {
			Ok(hash) => semantic["first_failure_sha256"] = json!(hash),
			Err(e) => {
				first_result_retention_error = Some(error(&e));
				semantic["first_failure_retention_error"] = json!(first_result_retention_error);
			}
		}
	}
	let (completion_sha256, completion_error) = if let Some(message) = &first_result_retention_error
	{
		(
			None,
			Some(format!(
				"first full construction result was not durably retained: {message}"
			)),
		)
	} else {
		match entry.complete(&semantic) {
			Ok(hash) => (Some(hash), None),
			Err(e) => (None, Some(error(&e))),
		}
	};
	let first_result_durable = first_result_retention_error.is_none()
		&& (semantic["first_failure_sha256"].is_string() || completion_sha256.is_some());
	let completion_ok = completion_error.is_none();
	Ok(json!({
		"schema":"hepta.global-q32.native-construction-owner.v1",
		"journal_id":entry.id,"intent_sha256":entry.intent_hash,
		"admission_sha256":entry.admission_sha256,"first_request_sha256":entry.request_sha256,
		"accepted":accepted && completion_ok && first_result_durable,"semantic":semantic,
		"first_result_durable":first_result_durable,"first_result_retention_error":first_result_retention_error,
		"invocation":invocation,"completion_sha256":completion_sha256,"completion_error":completion_error,
		"current_durable_completion":completion_ok,
		"completed_request_revalidated":entry.completed() && completion_ok,
		"wall_seconds":started.elapsed().as_secs_f64()
	}))
}
