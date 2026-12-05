// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Finite native research loop over immutable predeclared network candidates.
//! Every numerical evaluation is the existing full-policy guard. Publication
//! always uses its typed artifact owner, and every ordinary result is followed
//! by independent full-byte inverse verification before another proposal runs.

use anyhow::{ensure, Context, Result};
use rmcp::schemars;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::{
	rea_files, runtime, weight_artifact,
	weight_artifact::session as journal,
	weight_circuit::{self, sha, InspectedCircuit},
	weight_config, weight_forward, weight_policy, weight_semantic,
};

pub const PROFILE: &str = "hepta.joint-renewal.finite-weight-session.v1";
const MAX_PROPOSALS: usize = 8;
const MAX_SESSION_REQUEST_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Proposal {
	pub proposal_id: String,
	pub checkpoint_path: String,
	pub expected_checkpoint_sha256: String,
	pub maximum_update_l2_norm: f64,
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Budget {
	pub maximum_attempts: usize,
	pub maximum_cumulative_changed_words: usize,
	pub maximum_world_evaluation_slots: usize,
	/// Cooperative scientific deadline, starting before input capture. This
	/// is not a claim that bounded filesystem compensation is instantaneous.
	pub cooperative_evaluation_milliseconds: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Params {
	pub profile: String,
	pub expected_implementation_sha256: String,
	pub session_key: String,
	pub circuit: weight_circuit::Params,
	pub expected_circuit_sha256: String,
	/// Only the original raw or row-normalized linear policy objective.
	pub policy_profile: String,
	pub expected_policy_implementation_sha256: String,
	pub worlds: Vec<weight_policy::PublicSchedule>,
	pub proposals: Vec<Proposal>,
	pub budget: Budget,
	pub declared_edit_cost: f64,
	pub minimum_net_gain: f64,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
	QualifiedResearchCandidateNduUnpriced,
	FrozenCandidatesExhausted,
	AttemptBudgetExhausted,
	ChangedWordBudgetExhausted,
	WorldBudgetExhausted,
	CooperativeDeadlineReached,
	OriginalSourceChanged,
	RestorationNotVerified,
	KernelOutcomeUnresolved,
	InterruptedSessionRequiresReconciliation,
}

#[derive(Default, Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Counters {
	pub attempts_reserved: usize,
	pub cumulative_changed_words_reserved: usize,
	pub world_evaluation_slots_reserved: usize,
	pub native_guard_calls_started: usize,
}

pub fn implementation_sha256() -> String {
	let mut hash = Sha256::new();
	hash.update(b"hepta.finite-weight-session.compiled-closure.v1\0");
	hash.update(weight_circuit::implementation_sha256().as_bytes());
	hash.update(weight_policy::implementation_sha256().as_bytes());
	for bytes in [
		include_bytes!("weight_session.rs").as_slice(),
		include_bytes!("weight_artifact_session.rs").as_slice(),
	] {
		hash.update((bytes.len() as u64).to_le_bytes());
		hash.update(bytes);
	}
	hash.finalize()
		.iter()
		.map(|byte| format!("{byte:02x}"))
		.collect()
}

pub fn implementation_identities() -> Value {
	json!({"session_profile":PROFILE,"session_implementation_sha256":implementation_sha256(),
		"circuit_implementation_sha256":weight_circuit::implementation_sha256(),
		"policy_implementation_sha256":weight_policy::implementation_sha256()})
}

/// Bounded, duplicate-key rejecting decoding for the explicit research driver.
/// This pure parser does not initialize a runtime or grant any effect authority.
pub fn parse_research_json(bytes: &[u8]) -> Result<Value> {
	ensure!(
		bytes.len() <= MAX_SESSION_REQUEST_BYTES,
		"research JSON exceeds 4 MiB"
	);
	super::rea_evidence::parse_unique_json(bytes)
}

fn validate(params: &Params) -> Result<()> {
	// This session's cached replay predates the stronger per-request Q32 owner.
	// A new objective must not silently inherit its zero-forward replay contract.
	ensure!(
		matches!(
			params.policy_profile.as_str(),
			weight_semantic::core::policy::PROFILE
				| weight_semantic::core::policy::NORMALIZED_PROFILE
		),
		"finite-session.v1 admits only its raw or normalized linear policy profiles"
	);
	ensure!(
		cfg!(target_os = "linux")
			&& params.profile == PROFILE
			&& params.expected_implementation_sha256 == implementation_sha256()
			&& params.expected_policy_implementation_sha256
				== weight_policy::implementation_sha256()
			&& weight_config::valid_sha256(&params.expected_circuit_sha256),
		"finite session platform, profile or compiled identity differs"
	);
	ensure!(
		serde_json::to_vec(params)?.len() <= MAX_SESSION_REQUEST_BYTES
			&& !params.proposals.is_empty()
			&& params.proposals.len() <= MAX_PROPOSALS
			&& !params.worlds.is_empty()
			&& params.worlds.len() <= 128,
		"finite frozen session input budget"
	);
	ensure!(
		params.budget.maximum_attempts <= MAX_PROPOSALS
			&& params.budget.maximum_cumulative_changed_words <= MAX_PROPOSALS * 4324
			&& params.budget.maximum_world_evaluation_slots <= MAX_PROPOSALS * 128
			&& params.budget.cooperative_evaluation_milliseconds <= 240_000,
		"finite session cumulative budget outside profile"
	);
	ensure!(
		params.declared_edit_cost.is_finite()
			&& params.declared_edit_cost >= 0.
			&& params.minimum_net_gain.is_finite()
			&& params.minimum_net_gain >= 0.,
		"finite session cost and value threshold"
	);
	let mut names = HashSet::new();
	let mut candidates = HashSet::new();
	for proposal in &params.proposals {
		ensure!(
			!proposal.proposal_id.is_empty()
				&& proposal.proposal_id.len() <= 128
				&& names.insert(&proposal.proposal_id)
				&& candidates.insert(&proposal.expected_checkpoint_sha256)
				&& weight_config::valid_sha256(&proposal.expected_checkpoint_sha256)
				&& Path::new(&proposal.checkpoint_path).is_absolute()
				&& proposal.checkpoint_path.len() <= 4096
				&& proposal.maximum_update_l2_norm.is_finite()
				&& proposal.maximum_update_l2_norm >= 0.,
			"finite candidate identity or radius"
		);
	}
	Ok(())
}

async fn capture_proposals(params: &Params, roots: &[PathBuf]) -> Result<Vec<Vec<u8>>> {
	let mut result = Vec::with_capacity(params.proposals.len());
	for proposal in &params.proposals {
		let (mut file, before) =
			rea_files::open_confined(Path::new(&proposal.checkpoint_path), roots).await?;
		ensure!(
			before.len() <= 1024 * 1024,
			"candidate checkpoint byte budget"
		);
		let (digest, bytes) =
			weight_forward::capture(&mut file, before.len(), 0, before.len() as usize).await?;
		#[cfg(unix)]
		rea_files::ensure_unchanged(&before, &file.metadata().await?)?;
		ensure!(
			digest == proposal.expected_checkpoint_sha256,
			"captured proposal full SHA256 mismatch"
		);
		std::str::from_utf8(&bytes).context("proposal is not UTF8 checkpoint JSON")?;
		result.push(bytes);
	}
	Ok(result)
}

fn policy_request(params: &Params, index: usize, bytes: &[u8]) -> Result<weight_policy::Params> {
	Ok(weight_policy::Params {
		operation: weight_policy::Operation::Roundtrip,
		profile: params.policy_profile.clone(),
		environment_reference: None,
		expected_implementation_sha256: params.expected_policy_implementation_sha256.clone(),
		path: params.circuit.path.clone(),
		expected_sha256: params.circuit.expected_sha256.clone(),
		checkpoint_json: params.circuit.checkpoint_json.clone(),
		expected_checkpoint_sha256: params.circuit.expected_checkpoint_sha256.clone(),
		candidate_checkpoint_json: std::str::from_utf8(bytes)?.into(),
		expected_candidate_checkpoint_sha256: params.proposals[index]
			.expected_checkpoint_sha256
			.clone(),
		worlds: params.worlds.clone(),
		maximum_update_l2_norm: params.proposals[index].maximum_update_l2_norm,
		declared_edit_cost: params.declared_edit_cost,
		minimum_net_gain: params.minimum_net_gain,
	})
}

async fn unchanged(params: &Params, source: &InspectedCircuit, roots: &[PathBuf]) -> Result<()> {
	let current = weight_circuit::inspect_with_roots(&params.circuit, roots).await?;
	ensure!(
		current.source_bytes == source.source_bytes && current.ir_sha256 == source.ir_sha256,
		"original complete source changed during finite session"
	);
	Ok(())
}

async fn inverse_matches(
	id: &str,
	params: &Params,
	source: &InspectedCircuit,
	state: &Path,
) -> Result<()> {
	let (mut file, before, digest) = weight_artifact::open_pinned_artifact(id, state).await?;
	ensure!(
		digest == params.circuit.expected_sha256
			&& before.len() == source.source_bytes.len() as u64,
		"native inverse full-container identity differs"
	);
	weight_policy::authenticate(
		&mut file,
		&params.circuit.expected_sha256,
		&params.circuit.checkpoint_json,
		&source.words,
	)
	.await?;
	let (digest, bytes) =
		weight_forward::capture(&mut file, before.len(), 0, before.len() as usize).await?;
	#[cfg(unix)]
	rea_files::ensure_unchanged(&before, &file.metadata().await?)?;
	ensure!(
		digest == params.circuit.expected_sha256 && bytes == source.source_bytes,
		"native inverse does not reproduce every original container byte"
	);
	Ok(())
}

async fn verify_replay(
	result: &Value,
	params: &Params,
	source: &InspectedCircuit,
	state: &Path,
) -> Result<()> {
	ensure!(
		result["implementation_sha256"] == implementation_sha256()
			&& result["circuit_sha256"] == source.ir_sha256,
		"retained session implementation differs"
	);
	let attempts = result["attempts"]
		.as_array()
		.context("retained attempt list")?;
	for attempt in attempts {
		if let Some(id) = attempt["restoration_artifact_id"].as_str() {
			inverse_matches(id, params, source, state).await?;
		}
	}
	Ok(())
}

async fn persist_admitted(
	owner: &journal::Owner,
	index: usize,
	admitted: &Value,
	counters: &Counters,
	deadline: Instant,
) -> Result<()> {
	owner
		.record(
			&format!("attempt_{index:02}_admitted.json"),
			&json!({
				"native_admission":admitted,"counters":counters,
				"native_guard_dispatch_entered":false,
				"counter_scope":"current proposal budget reserved; started count contains only earlier kernel entries",
				"remaining_science_milliseconds":deadline.saturating_duration_since(Instant::now()).as_millis()
			}),
		)
		.await?;
	Ok(())
}

pub(super) async fn run_with_roots(
	params: Params,
	roots: &[PathBuf],
	state: &Path,
) -> Result<Value> {
	let started = Instant::now();
	validate(&params)?;
	let deadline =
		started + Duration::from_millis(params.budget.cooperative_evaluation_milliseconds);
	let source = weight_circuit::inspect_with_roots(&params.circuit, roots).await?;
	ensure!(
		source.ir_sha256 == params.expected_circuit_sha256,
		"finite plan does not bind the inspected circuit"
	);
	let original_path = tokio::fs::canonicalize(&params.circuit.path).await?;
	if let Ok(private) = tokio::fs::canonicalize(state).await {
		ensure!(
			!original_path.starts_with(private),
			"finite session original must be outside private artifact state"
		);
	}
	let proposals = capture_proposals(&params, roots).await?;
	let request_bytes = serde_json::to_vec(&params)?;
	let request_sha = sha(&request_bytes);
	let circuit = serde_json::to_vec(&weight_circuit::receipt(&params.circuit, &source))?;
	let owner = match journal::claim(
		state,
		&params.session_key,
		&request_bytes,
		&source.source_bytes,
		&circuit,
		&proposals,
	)
	.await?
	{
		journal::Claim::New(owner) => owner,
		journal::Claim::Complete(mut value) => {
			verify_replay(&value, &params, &source, state).await?;
			unchanged(&params, &source, roots).await?;
			value["retained_result_replayed"] = json!(true);
			value["this_call_native_guard_calls"] = json!(0);
			return Ok(value);
		}
		journal::Claim::Incomplete { session_id } => {
			return Ok(json!({
				"schema":"hepta.weight.finite-session-result.v1", "session_id":session_id,
				"stop_reason":StopReason::InterruptedSessionRequiresReconciliation,
				"request_sha256":request_sha,"this_call_native_guard_calls":0,
				"automatic_resume":false,"production_eligible":false
			}))
		}
	};
	let mut counters = Counters::default();
	let mut attempts = Vec::new();
	let mut stop = StopReason::FrozenCandidatesExhausted;
	for (index, bytes) in proposals.iter().enumerate() {
		if counters.attempts_reserved >= params.budget.maximum_attempts {
			stop = StopReason::AttemptBudgetExhausted;
			break;
		}
		if Instant::now() >= deadline {
			stop = StopReason::CooperativeDeadlineReached;
			break;
		}
		if let Err(error) = unchanged(&params, &source, roots).await {
			stop = StopReason::OriginalSourceChanged;
			owner
				.record("source_change.json", &json!({"error":format!("{error:#}")}))
				.await?;
			break;
		}
		counters.attempts_reserved += 1;
		owner.record(&format!("attempt_{index:02}_requested.json"),&json!({
			"proposal_index":index,"proposal_id":params.proposals[index].proposal_id,
			"checkpoint_sha256":params.proposals[index].expected_checkpoint_sha256,
			"request_sha256":request_sha,"counters":counters,"elapsed_seconds":started.elapsed().as_secs_f64()
		})).await?;
		let request = policy_request(&params, index, bytes)?;
		let admitted = match weight_policy::session_candidate_budget(&request) {
			Ok(value) => value,
			Err(error) => {
				unchanged(&params, &source, roots).await?;
				let record = owner
					.record(
						&format!("attempt_{index:02}_result.json"),
						&json!({
							"phase":"admission_rejected","error":format!("{error:#}"),
							"original_full_bytes_preserved":true,"native_guard_calls":0,"counters":counters
						}),
					)
					.await?;
				attempts.push(
					json!({"proposal_index":index,"status":"admission_rejected","record":record}),
				);
				continue;
			}
		};
		let words = admitted["changed_words"]
			.as_u64()
			.context("native candidate word count")? as usize;
		let next_words = counters
			.cumulative_changed_words_reserved
			.checked_add(words)
			.context("cumulative word budget overflow")?;
		let next_worlds = counters
			.world_evaluation_slots_reserved
			.checked_add(params.worlds.len())
			.context("world budget overflow")?;
		if next_words > params.budget.maximum_cumulative_changed_words {
			stop = StopReason::ChangedWordBudgetExhausted;
			break;
		}
		if next_worlds > params.budget.maximum_world_evaluation_slots {
			stop = StopReason::WorldBudgetExhausted;
			break;
		}
		if Instant::now() >= deadline {
			stop = StopReason::CooperativeDeadlineReached;
			break;
		}
		counters.cumulative_changed_words_reserved = next_words;
		counters.world_evaluation_slots_reserved = next_worlds;
		persist_admitted(&owner, index, &admitted, &counters, deadline).await?;
		// A durable admission reserves budget, but is not a dispatched kernel.
		// Count entry only after that write has completed successfully.
		counters.native_guard_calls_started += 1;
		let kernel = weight_policy::run_session_attempt(request, roots, state, deadline).await;
		let mut record = match kernel {
			Ok(value) => value,
			Err(error) => {
				stop = StopReason::KernelOutcomeUnresolved;
				json!({"accepted":false,"kernel_error":format!("{error:#}"),"publication_outcome_unresolved":true})
			}
		};
		let mut inverse_id = None;
		let mut inverse_ok = false;
		if let Some(id) = record["restoration"]["artifact_id"].as_str() {
			inverse_id = Some(id.to_string());
			match inverse_matches(id, &params, &source, state).await {
				Ok(()) => inverse_ok = true,
				Err(error) => record["independent_inverse_error"] = json!(format!("{error:#}")),
			}
		}
		let original = unchanged(&params, &source, roots).await;
		let original_ok = original.is_ok();
		if let Err(error) = original {
			record["independent_original_error"] = json!(format!("{error:#}"));
		}
		record["independent_inverse_full_bytes_match"] = json!(inverse_ok);
		record["independent_original_full_bytes_match"] = json!(original_ok);
		record["session_counters"] = json!(counters);
		ensure!(
			serde_json::to_vec(&record)?.len() <= 2 * 1024 * 1024,
			"native guard receipt exceeds session bound"
		);
		let receipt = owner
			.record(&format!("attempt_{index:02}_result.json"), &record)
			.await?;
		let accepted = record["accepted"] == true && inverse_ok && original_ok;
		attempts.push(json!({"proposal_index":index,"status":if accepted {"qualified_research_candidate"} else {"refused"},
			"candidate_artifact_id":record["candidate"]["artifact_id"],"restoration_artifact_id":inverse_id,
			"independent_inverse_full_bytes_match":inverse_ok,"original_full_bytes_preserved":original_ok,
			"record":receipt}));
		if !original_ok {
			stop = StopReason::OriginalSourceChanged;
			break;
		}
		if stop == StopReason::KernelOutcomeUnresolved {
			break;
		}
		if !inverse_ok {
			stop = StopReason::RestorationNotVerified;
			break;
		}
		if accepted {
			stop = StopReason::QualifiedResearchCandidateNduUnpriced;
			break;
		}
	}
	let original_preserved = unchanged(&params, &source, roots).await.is_ok();
	if !original_preserved {
		stop = StopReason::OriginalSourceChanged;
	}
	let result = json!({
		"schema":"hepta.weight.finite-session-result.v1","profile":PROFILE,
		"implementation_sha256":implementation_sha256(),"session_id":owner.session_id()?,
		"request_sha256":request_sha,"circuit_sha256":source.ir_sha256,
		"base_container_sha256":params.circuit.expected_sha256,"base_checkpoint_sha256":params.circuit.expected_checkpoint_sha256,
		"stop_reason":stop,"counters":counters,"attempts":attempts,
		"selection_policy":"first_qualified_in_frozen_order","retained_result_replayed":false,
		"this_call_native_guard_calls":counters.native_guard_calls_started,"original_full_bytes_preserved":original_preserved,
		"ndu_status":"Unpriced","ndu_reason":"actual registered measurement/profile/price host capabilities not connected",
		"declared_edit_cost":params.declared_edit_cost,"cost_calibration_performed":false,
		"elapsed_wall_seconds":started.elapsed().as_secs_f64(),
		"cooperative_science_deadline_includes_input_capture":true,
		"compensation_not_cancelled_at_science_deadline":true,
		"active_model_pointer_changed":false,"original_file_written":false,"production_eligible":false,
		"process_crash_compensation_claimed":false,"global_weight_space_optimum_established":false
	});
	owner.finish(&result).await?;
	Ok(result)
}

pub async fn run(params: Params) -> Result<String> {
	let worker = weight_semantic::acquire_shared_worker()?;
	let config = runtime::runtime_config()?;
	let roots = config.controller_workspace_roots.clone();
	let state = config.state_dir.clone();
	let admission = runtime::effect_owner_fence::admit_new_effect().await?;
	// The retained owner keeps ordinary inverse compensation alive after waiter cancellation.
	tokio::spawn(async move {
		let _worker = worker;
		let _admission = admission;
		let value = run_with_roots(params, &roots, &state).await?;
		weight_semantic::encode_result(&value)
	})
	.await
	.context("finite research session owner failed")?
}

#[cfg(all(test, target_os = "linux"))]
#[path = "weight_session_tests.rs"]
mod tests;
