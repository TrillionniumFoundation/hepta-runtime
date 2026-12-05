// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Retained isolated owner. Every attempted candidate publication reaches the
//! canonical whole-bundle inverse. Crash recovery requires the identical request.

use super::{documents, implementation_sha256, Params};
use crate::mcp::{
	weight_global_program_capture as source, weight_guard_journal::linux as journal,
	weight_semantic::core::policy,
};
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[path = "weight_global_program_admission.rs"]
mod admission;
#[path = "weight_global_program_construct_owner.rs"]
mod construct;
#[path = "weight_global_program_records.rs"]
mod records;
#[path = "weight_global_program_store.rs"]
mod store;
pub(super) use construct::execute as execute_construct;
use records::{Entry, Mode};
use store::{Bundles, Store};
const SEMANTICS: &str = "hepta.global-q32.native-program-roundtrip.v2";

fn error(error: &anyhow::Error) -> String {
	format!("{error:#}").chars().take(2048).collect()
}
fn failure(entry: &Entry, phase: &str, err: &anyhow::Error, started: Instant) -> Value {
	let report = json!({"phase":phase,"error":error(err),"accepted":false,"restored_original_bytes":false,
		"admission_sha256":entry.admission_sha256,"request_sha256":entry.request_sha256,
		"native_encode_attempts_this_invocation":0,"native_encode_completions_this_invocation":0,
		"candidate_publication_attempted_this_invocation":false,
		"historical_publication_or_failure_not_overwritten":true});
	let (first_failure_sha256, retention_error) = match entry.first_failure(&report) {
		Ok(hash) => (Some(hash), None),
		Err(e) => (None, Some(error(&e))),
	};
	json!({"schema":"hepta.global-q32.owner.v1","semantics":SEMANTICS,"accepted":false,
		"outcome":"REJECTED_RECOVERY_UNVERIFIED","phase":phase,"error":error(err),
		"journal_id":entry.id,"admission_sha256":entry.admission_sha256,"request_sha256":entry.request_sha256,
		"intent_sha256":entry.intent_hash,"restored_original_bytes":false,
		"first_result_durable":first_failure_sha256.is_some(),"first_failure_sha256":first_failure_sha256,
		"first_failure_retention_error":retention_error,
		"current_durable_completion":false,"source_write_performed":false,"active_model_modified":false,
		"incumbent_adoption":false,"production_eligible":false,"background_recovery":false,
		"wall_seconds":started.elapsed().as_secs_f64()})
}

pub(super) async fn execute<G: Send + Sync + 'static>(
	params: Params,
	roots: &[PathBuf],
	state: &Path,
	retained: (Arc<tokio::sync::OwnedSemaphorePermit>, Arc<G>),
) -> Result<Value> {
	let started = Instant::now();
	let proof_end = started + Duration::from_secs(30);
	let owner_end = started + Duration::from_secs(360);
	super::validate(&params)?;
	ensure!(
		(1..=64).contains(&roots.len()),
		"global workspace root count domain"
	);
	let (state, _state_pin) = journal::absolute_directory(state, true)?;
	let roots = roots
		.iter()
		.map(|p| journal::absolute_directory(p, false).map(|v| v.0))
		.collect::<Result<Vec<_>>>()?;
	let mut original = source::capture(params.source.clone(), &roots, &state, proof_end).await?;
	let stable = admission::Admission::mint(&original.worker_model(), &params)?;
	source::reverify(&mut original, &roots, proof_end).await?;
	let entry = Entry::open(&params, &roots, &state, &stable).await?;
	// The first complete request is locked before any proposed member is read.
	if let Err(e) = journal::failpoint("global_q32_after_intent").await {
		return Ok(failure(&entry, "after_intent", &e, started));
	}
	let mut inputs = match documents::Captured::read(&params, &roots, &state, proof_end).await {
		Ok(value) => value,
		Err(e) => return Ok(failure(&entry, "proof_member_capture", &e, started)),
	};
	let bundles = match Bundles::new(&params, original.bytes(), inputs.bytes()) {
		Ok(value) => value,
		Err(e) => return Ok(failure(&entry, "expected_bundles", &e, started)),
	};
	let store = match Store::open(&state, proof_end).await {
		Ok(value) => value,
		Err(e) => return Ok(failure(&entry, "store_open", &e, started)),
	};
	if let Err(e) = source::reverify(&mut original, &roots, proof_end).await {
		return Ok(failure(
			&entry,
			"source_prepublication_reverify",
			&e,
			started,
		));
	}
	if let Err(e) = inputs.reverify(&roots, proof_end).await {
		return Ok(failure(
			&entry,
			"member_prepublication_reverify",
			&e,
			started,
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
			))
		}
	};
	if entry.completed() {
		// Completed records never authorize recreation of missing/corrupt effects.
		for bundle in [&bundles.baseline, &bundles.candidate, &bundles.inverse] {
			match store.read(bundle, proof_end) {
				Ok(Some(_)) => {}
				Ok(None) => {
					return Ok(failure(
						&entry,
						"completed_member_missing",
						&anyhow::anyhow!(
							"completed immutable bundle is absent; publication is not replayed"
						),
						started,
					))
				}
				Err(e) => {
					return Ok(failure(
						&entry,
						"completed_member_authentication",
						&e,
						started,
					))
				}
			}
		}
	} else {
		if let Err(e) = store.reserve(&bundles, proof_end) {
			return Ok(failure(&entry, "store_reservation", &e, started));
		}
	}
	// From this point even partial/uncertain publication reaches the inverse.
	let publication = (|| -> Result<()> {
		store.publish(&bundles.baseline, proof_end)?;
		store.publish(&bundles.candidate, proof_end)
	})();
	let mut publication_error = publication.err().as_ref().map(error);
	if let Err(e) = journal::failpoint("global_q32_after_publication_before_candidate").await {
		publication_error.get_or_insert_with(|| error(&e));
	}
	let actual = store.read(&bundles.candidate, proof_end);
	let candidate_observed = matches!(&actual, Ok(Some(_)));
	let counters = Arc::new(policy::CaptureCounters::default());
	let mut proof = match actual {
		Ok(Some(mut members)) => match entry.candidate(&bundles.candidate.receipt()) {
			Err(e) => Err(e),
			Ok(()) => {
				let certificate = members
					.remove("certificate.json")
					.context("actual certificate absent");
				let network = members
					.remove("network.json")
					.context("actual network absent");
				let table = members.remove("table.json").context("actual table absent");
				match (certificate, network, table) {
					(Ok(certificate), Ok(network), Ok(table)) => {
						let model = original.worker_model();
						let params = params.clone();
						let counts = counters.clone();
						let worker_retained = (retained.0.clone(), retained.1.clone());
						tokio::task::spawn_blocking(move || {
							let _retained = worker_retained;
							policy::verify_global_program(
								model,
								&params,
								&certificate,
								&network,
								&table,
								&counts,
								proof_end,
							)
						})
						.await
						.context("global proof worker panicked or could not join")
						.and_then(|v| v)
					}
					_ => Err(anyhow::anyhow!(
						"global complete actual program members unavailable"
					)),
				}
			}
		},
		Ok(None) => Err(anyhow::anyhow!("global candidate publication not observed")),
		Err(e) => Err(e),
	};
	// This is the same absolute deadline as native capture and every proof phase.
	let proof_source = source::reverify(&mut original, &roots, proof_end).await;
	let proof_members = inputs.reverify(&roots, proof_end).await;
	let source_bound = proof_source.is_ok() && proof_members.is_ok();
	if let Err(e) = proof_source {
		proof = Err(e)
	}
	if let Err(e) = proof_members {
		proof = Err(e)
	}
	if let Ok(value) = &mut proof {
		value["source_fd_final_reverification_still_required"] = json!(false);
		value["source_descriptor_authenticated"] = json!(source_bound);
	}
	if let Err(e) = journal::failpoint("global_q32_after_proof_before_inverse").await {
		proof = Err(e)
	}
	// This is full baseline member reproduction, not an inverse of selected fields.
	let restoration = (|| -> Result<()> {
		if !entry.completed() {
			store.publish(&bundles.inverse, owner_end)?;
		}
		ensure!(
			store.read(&bundles.inverse, owner_end)?.is_some(),
			"global inverse missing"
		);
		ensure!(
			bundles.inverse.content_sha256 == bundles.baseline.content_sha256,
			"global whole inverse differs"
		);
		Ok(())
	})();
	let boundary_error = journal::failpoint("global_q32_after_inverse_before_completion")
		.await
		.err()
		.as_ref()
		.map(error);
	let candidate_final = store
		.read(&bundles.candidate, owner_end)
		.and_then(|v| v.context("global final candidate absent"));
	let baseline_final = store
		.read(&bundles.baseline, owner_end)
		.and_then(|v| v.context("global final baseline absent"));
	let source_final = source::reverify(&mut original, &roots, owner_end).await;
	let inputs_final = inputs.reverify(&roots, owner_end).await;
	let restored = restoration.is_ok();
	let source_unchanged = source_final.is_ok();
	let input_unchanged = inputs_final.is_ok();
	let (quality, quality_error) = match proof {
		Ok(v) => (Some(v), None),
		Err(e) => (None, Some(error(&e))),
	};
	let restoration_error = restoration.err().as_ref().map(error);
	let candidate_error = candidate_final.err().as_ref().map(error);
	let baseline_error = baseline_final.err().as_ref().map(error);
	let source_error = source_final.err().as_ref().map(error);
	let input_error = inputs_final.err().as_ref().map(error);
	let accepted = entry.mode == Mode::Evaluation
		&& entry.first_failure_sha256.is_none()
		&& quality.as_ref().is_some_and(|v| v["accepted"] == true)
		&& source_bound
		&& restored
		&& source_unchanged
		&& input_unchanged
		&& candidate_observed
		&& publication_error.is_none()
		&& candidate_error.is_none()
		&& baseline_error.is_none()
		&& boundary_error.is_none();
	let counts = counters.counts();
	let mut semantic = json!({"schema":"hepta.global-q32.owner-semantic.v1","semantics":SEMANTICS,
		"profile":params.profile,"implementation_sha256":implementation_sha256(),
		"admission_sha256":entry.admission_sha256,"first_request_sha256":entry.request_sha256,
		"accepted":accepted,"mode":entry.mode,
		"outcome":if accepted{"PROGRAM_QUALIFIED_AND_RESTORED"}else if restored{"PROGRAM_REJECTED_AND_RESTORED"}else{"REJECTED_RECOVERY_UNVERIFIED"},
		"baseline":bundles.baseline.receipt(),"candidate":bundles.candidate.receipt(),"inverse":bundles.inverse.receipt(),
		"candidate_publication_observed":candidate_observed,"quality":quality,"quality_error":quality_error,
		"publication_error":publication_error,"restoration_error":restoration_error,"candidate_error":candidate_error,
		"baseline_error":baseline_error,"source_error":source_error,"input_error":input_error,"boundary_error":boundary_error});
	semantic["whole_artifact_inverse_verified"] = json!(restored);
	semantic["restored_original_bytes"] = json!(restored);
	semantic["source_unchanged"] = json!(source_unchanged);
	semantic["input_members_unchanged"] = json!(input_unchanged);
	semantic["source_descriptor_authenticated_within_shared_proof_deadline"] = json!(source_bound);
	semantic["baseline_encode_attempts"] = json!(counts.0);
	semantic["baseline_encode_completions"] = json!(counts.1);
	semantic["candidate_encode_calls"] = json!(0);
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
	let invocation = json!({"candidate_existed_at_entry":candidate_existed_at_entry,
		"candidate_observed_after_publication":candidate_observed,
		"recovery_performed_new_candidate_publication":entry.mode==Mode::InterruptedRecovery
			&& !candidate_existed_at_entry && candidate_observed,
		"recovery_is_read_only":false,"recovery_can_adopt":false});
	let mut first_result_retention_error = None;
	if !accepted {
		let report = json!({"accepted":false,"phase":"qualification_and_inverse",
			"complete_semantic_before_first_failure_binding":semantic.clone(),"invocation":invocation.clone()});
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
				"first full result was not durably retained: {message}"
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
	Ok(
		json!({"schema":"hepta.global-q32.owner.v1","journal_id":entry.id,"intent_sha256":entry.intent_hash,
		"admission_sha256":entry.admission_sha256,"first_request_sha256":entry.request_sha256,
		"accepted":accepted && completion_ok && first_result_durable,"semantic":semantic,
		"first_result_durable":first_result_durable,"first_result_retention_error":first_result_retention_error,
		"invocation":invocation,"completion_sha256":completion_sha256,"completion_error":completion_error,
		"current_durable_completion":completion_ok,"completed_request_revalidated":entry.completed() && completion_ok,
		"wall_seconds":started.elapsed().as_secs_f64()}),
	)
}
