// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Closed cached F32 readout transaction owner. Numerical acceptance is only a
//! conditional cached-input certificate, never NDU, a full model, a holdout,
//! Torch/HIP equivalence or activation authority. Parent paths are never edited.

use anyhow::{ensure, Context, Result};
use rmcp::schemars;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
use super::weight_artifact::cached_readout::Expected;
#[cfg(target_os = "linux")]
use super::weight_guard_journal::linux as journal;
use super::{runtime, weight_semantic};

#[path = "weight_cached_readout_baseline.rs"]
mod baseline;
#[path = "weight_cached_readout_capacity.rs"]
mod capacity;
#[path = "weight_cached_readout_packet.rs"]
pub(crate) mod packet;
#[cfg(target_os = "linux")]
#[path = "weight_cached_readout_planner.rs"]
mod planner;
#[cfg(target_os = "linux")]
#[path = "weight_cached_readout_records.rs"]
mod records;
#[path = "weight_cached_readout_semantic.rs"]
pub(super) mod semantic;

pub(super) const SEMANTICS: &str = "hepta.laya.scorer3-cached-exact-and-software-f32-roundtrip.v1";
const SCIENCE_SECONDS: u64 = 30;
const COMPENSATION_SECONDS: u64 = 60;

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PacketRequest {
	/// Absolute source-only packet manifest under the controller roots.
	pub manifest_path: String,
	/// Exact complete manifest byte digest, never a caller PASS flag.
	pub expected_manifest_sha256: String,
	/// One existing named candidate in the committed typed packet.
	pub candidate_name: String,
}

/// Parent-only planner identity; no candidate, objective score or caller verdict.
#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReferenceRequest {
	pub manifest_path: String,
	pub expected_manifest_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CapacityParams {
	pub reference: ReferenceRequest,
	pub expected_implementation_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
// Each tagged variant is already an object; expose that root premise to MCP.
#[schemars(extend("type" = "object"))]
pub enum Params {
	/// Capture and evaluate bounded bytes without publishing any artifact.
	Plan {
		packet: PacketRequest,
		expected_implementation_sha256: String,
	},
	/// Retained owner publishes, verifies, then always publishes exact inverse.
	Roundtrip {
		packet: PacketRequest,
		expected_implementation_sha256: String,
	},
	/// Recover only a prior durable intent. No candidate creation or new proof.
	Reconcile {
		journal_id: String,
		expected_intent_sha256: String,
	},
}

pub(crate) fn sha(bytes: &[u8]) -> String {
	Sha256::digest(bytes)
		.iter()
		.map(|byte| format!("{byte:02x}"))
		.collect()
}

pub(crate) fn deadline(until: Instant) -> Result<()> {
	ensure!(
		Instant::now() < until,
		"cached readout fixed operation deadline expired"
	);
	Ok(())
}

/// Named compiled sources, deliberately not a binary/compiler closure claim.
pub(super) fn implementation_sha256() -> String {
	let named = [
		(
			"owner",
			include_bytes!("weight_cached_readout.rs").as_slice(),
		),
		(
			"packet",
			include_bytes!("weight_cached_readout_packet.rs").as_slice(),
		),
		(
			"records",
			include_bytes!("weight_cached_readout_records.rs").as_slice(),
		),
		(
			"semantic",
			include_bytes!("weight_cached_readout_semantic.rs").as_slice(),
		),
		(
			"capacity",
			include_bytes!("weight_cached_readout_capacity.rs").as_slice(),
		),
		(
			"baseline",
			include_bytes!("weight_cached_readout_baseline.rs").as_slice(),
		),
		(
			"planner",
			include_bytes!("weight_cached_readout_planner.rs").as_slice(),
		),
		(
			"artifact_adapter",
			include_bytes!("weight_artifact_cached_readout.rs").as_slice(),
		),
		(
			"pair_reservation",
			include_bytes!("weight_artifact_cached_reservation.rs").as_slice(),
		),
		("artifact", include_bytes!("weight_artifact.rs").as_slice()),
		(
			"journal",
			include_bytes!("weight_guard_journal.rs").as_slice(),
		),
		("tensor", include_bytes!("weight_tensor.rs").as_slice()),
		("rea_model", include_bytes!("rea_model.rs").as_slice()),
		("rea_files", include_bytes!("rea_files.rs").as_slice()),
		("rea_evidence", include_bytes!("rea_evidence.rs").as_slice()),
		("forward", include_bytes!("weight_forward.rs").as_slice()),
		("config", include_bytes!("weight_config.rs").as_slice()),
		(
			"cargo_manifest",
			include_bytes!("../../Cargo.toml").as_slice(),
		),
		("cargo_lock", include_bytes!("../../Cargo.lock").as_slice()),
	];
	let mut hash = Sha256::new();
	for (name, bytes) in named {
		hash.update((name.len() as u64).to_le_bytes());
		hash.update(name.as_bytes());
		hash.update((bytes.len() as u64).to_le_bytes());
		hash.update(bytes);
	}
	hash.finalize()
		.iter()
		.map(|byte| format!("{byte:02x}"))
		.collect()
}

/// A separate read-only MCP route: retained CPU custody, no weight-effect fence.
pub async fn evaluate_capacity(params: CapacityParams) -> Result<String> {
	#[cfg(not(target_os = "linux"))]
	{
		let _ = params;
		anyhow::bail!("cached capacity admission requires Linux");
	}
	#[cfg(target_os = "linux")]
	{
		let config = runtime::runtime_config()?;
		let roots = config.controller_workspace_roots.clone();
		let worker = weight_semantic::acquire_shared_worker()?;
		let value = tokio::spawn(async move {
			let _worker = worker;
			run_capacity_with_roots(params, &roots).await
		})
		.await
		.context("cached capacity retained worker failed")??;
		weight_semantic::encode_result(&value)
	}
}

#[cfg(target_os = "linux")]
pub(super) async fn run_capacity_with_roots(
	params: CapacityParams,
	roots: &[PathBuf],
) -> Result<Value> {
	check_implementation(&params.expected_implementation_sha256)?;
	planner::plan(params.reference, roots).await
}

pub async fn evaluate(params: Params) -> Result<String> {
	let config = runtime::runtime_config()?;
	let roots = config.controller_workspace_roots.clone();
	let state = config.state_dir.clone();
	let admission = if matches!(&params, Params::Plan { .. }) {
		None
	} else {
		Some(runtime::effect_owner_fence::admit_new_effect().await?)
	};
	let value = spawn_owned(params, roots, state, admission)?
		.await
		.context("cached retained owner task failed")??;
	weight_semantic::encode_result(&value)
}

fn spawn_owned<G: Send + 'static>(
	params: Params,
	roots: Vec<PathBuf>,
	state: PathBuf,
	admission: G,
) -> Result<tokio::task::JoinHandle<Result<Value>>> {
	let worker = weight_semantic::acquire_shared_worker()?;
	Ok(tokio::spawn(async move {
		// Dropping the RPC waiter's JoinHandle does not cancel this owner. Both
		// the global CPU permit and effect admission remain inside the task.
		let _worker = worker;
		let _admission = admission;
		run_with_roots(params, &roots, &state).await
	}))
}

#[cfg(target_os = "linux")]
async fn normalized(roots: &[PathBuf], state: &Path) -> Result<(Vec<PathBuf>, PathBuf)> {
	let roots = roots.to_vec();
	let state = state.to_owned();
	tokio::task::spawn_blocking(move || {
		ensure!(
			!roots.is_empty() && roots.len() <= 64,
			"cached controller roots are missing or excessive"
		);
		let roots = roots
			.iter()
			.map(|root| journal::absolute_directory(root, false).map(|v| v.0))
			.collect::<Result<Vec<_>>>()?;
		let state = journal::absolute_directory(&state, true)?.0;
		Ok((roots, state))
	})
	.await
	.context("cached root admission task failed")?
}

async fn arithmetic(inputs: &packet::Inputs, bytes: &[u8], until: Instant) -> Result<Value> {
	let inputs = inputs.clone();
	let bytes = bytes.to_vec();
	tokio::task::spawn_blocking(move || Ok(serde_json::to_value(inputs.evaluate(&bytes, until)?)?))
		.await
		.context("cached arithmetic worker failed")?
}

fn scope() -> Value {
	json!({
		"profile": semantic::PROFILE,
		"semantics": SEMANTICS,
		"implementation_sha256": implementation_sha256(),
		"source_fingerprint_is_complete_execution_closure": false,
		"cached_input_byte_authentication_required_for_fresh_evaluation": true,
		"full_model_feature_provenance_verified": false,
		"torch_hip_operator_equivalence_proven": false,
		"independent_holdout_proven": false,
		"ndu_value_proven": false,
		"end_to_end_model_quality_proven": false,
		"activation_authority": false,
		"parent_path_modified": false,
		"maximum_concurrent_workers": 1,
		"science_cooperative_deadline_seconds": SCIENCE_SECONDS,
		"compensation_cooperative_deadline_seconds": COMPENSATION_SECONDS,
		"cooperative_deadlines_are_hard_wall_limits": false,
	})
}

fn issue(phase: &str, error: &anyhow::Error) -> Value {
	json!({"phase":phase,"error":format!("{error:#}").chars().take(4096).collect::<String>()})
}

pub(super) async fn run_with_roots(
	params: Params,
	roots: &[PathBuf],
	state: &Path,
) -> Result<Value> {
	#[cfg(not(target_os = "linux"))]
	{
		let _ = (params, roots, state);
		anyhow::bail!("cached readout transactions require Linux");
	}
	#[cfg(target_os = "linux")]
	{
		let (roots, state) = normalized(roots, state).await?;
		match params {
			Params::Reconcile {
				journal_id,
				expected_intent_sha256,
			} => {
				let (mut entry, expected) =
					records::Entry::recover(&journal_id, &expected_intent_sha256, &roots, &state)
						.await?;
				recover(&mut entry, &expected, &state).await
			}
			Params::Plan {
				packet,
				expected_implementation_sha256,
			} => {
				check_implementation(&expected_implementation_sha256)?;
				let until = Instant::now() + Duration::from_secs(SCIENCE_SECONDS);
				let mut admitted = packet::Admitted::capture(&packet, &roots, until).await?;
				ensure!(
					!Path::new(&admitted.source_path).starts_with(&state),
					"cached original source must remain outside artifact state"
				);
				let mut expected = Expected::new(
					&admitted.source_path,
					&admitted.parent_bytes,
					&admitted.candidate_bytes,
					&roots,
					until,
				)
				.await?;
				let report = arithmetic(&admitted.inputs, &admitted.candidate_bytes, until).await?;
				admitted.recheck(&roots, until).await?;
				expected.source_recheck(&roots, until).await?;
				Ok(json!({
					"schema":"hepta.cached-readout.plan.v1","scope":scope(),
					"publication_performed":false,"source_provenance":admitted.provenance,
					"expected_candidate_id":expected.artifact_id(),
					"planned_changed_a_words":expected.changed_words(),
					"prepublication_expectation_is_not_observed_publication":true,
					"numerical_report":report,
				}))
			}
			Params::Roundtrip {
				packet,
				expected_implementation_sha256,
			} => {
				check_implementation(&expected_implementation_sha256)?;
				roundtrip(packet, &roots, &state).await
			}
		}
	}
}

fn check_implementation(expected: &str) -> Result<()> {
	ensure!(
		expected == implementation_sha256(),
		"cached named implementation source digest differs"
	);
	Ok(())
}

#[cfg(target_os = "linux")]
async fn roundtrip(request: PacketRequest, roots: &[PathBuf], state: &Path) -> Result<Value> {
	let until = Instant::now() + Duration::from_secs(SCIENCE_SECONDS);
	let mut admitted = packet::Admitted::capture(&request, roots, until).await?;
	ensure!(
		!Path::new(&admitted.source_path).starts_with(state),
		"cached original source must remain outside artifact state"
	);
	let mut expected = Expected::new(
		&admitted.source_path,
		&admitted.parent_bytes,
		&admitted.candidate_bytes,
		roots,
		until,
	)
	.await?;
	let mut entry =
		records::Entry::open(&request, roots, state, &expected, &admitted.provenance).await?;
	if !entry.fresh {
		// Historical identity is never a way to rerun optimization or recreate
		// deleted artifacts. Explicit reconciliation works without this packet.
		return recover(&mut entry, &expected, state).await;
	}
	journal::failpoint("cached_after_intent").await?;
	let mut publication_attempted = false;
	let mut proof = async {
		deadline(until)?;
		expected.source_recheck(roots, until).await?;
		admitted.recheck(roots, until).await?;
		publication_attempted = true;
		expected.publish(state, &entry.intent_hash, until).await?;
		journal::failpoint("cached_after_publication").await?;
		let mut bound = expected
			.candidate(state, until)
			.await?
			.context("cached candidate is absent after publication")?;
		entry.candidate(&bound.receipt())?;
		let report = arithmetic(&admitted.inputs, bound.bytes(), until).await?;
		bound.recheck(until).await?;
		admitted.recheck(roots, until).await?;
		expected.source_recheck(roots, until).await?;
		Ok::<_, anyhow::Error>((report, bound))
	}
	.await;

	// No error after a publication attempt returns past this compensation
	// block. An expired science budget cannot consume the inverse budget.
	let compensation_until = Instant::now() + Duration::from_secs(COMPENSATION_SECONDS);
	let inverse = if publication_attempted {
		Some(
			expected
				.restore(state, &entry.intent_hash, compensation_until)
				.await,
		)
	} else {
		None
	};
	let mut failures = Vec::new();
	if let Err(error) = &proof {
		failures.push(issue("publication_or_scientific_validation", error));
	}
	let mut restoration = Value::Null;
	let mut inverse_verified = false;
	if let Some(result) = inverse {
		match result {
			Ok(mut bound) => match bound.recheck(compensation_until).await {
				Ok(()) => {
					restoration = bound.receipt();
					inverse_verified = true;
				}
				Err(error) => failures.push(issue("inverse_byte_custody", &error)),
			},
			Err(error) => failures.push(issue("inverse_verification", &error)),
		}
	}
	if let Ok((_, bound)) = &mut proof {
		if let Err(error) = bound.recheck(compensation_until).await {
			failures.push(issue("candidate_final_custody", &error));
		}
	}
	if let Err(error) = admitted.recheck(roots, compensation_until).await {
		failures.push(issue("packet_final_custody", &error));
	}
	if let Err(error) = expected.source_recheck(roots, compensation_until).await {
		failures.push(issue("original_final_custody", &error));
	}
	let report = proof
		.as_ref()
		.ok()
		.map(|(report, _)| report.clone())
		.unwrap_or(Value::Null);
	let conditional_pass = report["conditional_cached_profile_passed"] == true;
	if proof.is_ok() && !conditional_pass {
		failures.push(
			json!({"phase":"numerical_profile","error":"fixed cached profile refused the candidate"}),
		);
	}
	if !failures.is_empty() {
		entry.first_failure(&json!({"failures":failures}))?;
	}
	let accepted = conditional_pass
		&& inverse_verified
		&& failures.is_empty()
		&& entry.first_failure_sha256.is_none();
	let result = json!({
		"schema":"hepta.cached-readout.roundtrip.v1","scope":scope(),"mode":"fresh_evaluation",
		"journal_id":entry.id,"intent_sha256":entry.intent_hash,
		"conditional_cached_transaction_accepted":accepted,
		"candidate_pair_publication_attempted":publication_attempted,
		"inverse_source":"original_intent_bound_fsynced_parent_reservation",
		"candidate":proof.as_ref().ok().map(|(_,bound)|bound.receipt()),
		"restoration":restoration,"inverse_verified":inverse_verified,
		"original_source_custody_rechecked":failures.iter().all(|v|v["phase"]!="original_final_custody"),
		"source_provenance":admitted.provenance,"numerical_report":report,
		"first_failure_sha256":entry.first_failure_sha256,"failures":failures,
	});
	journal::failpoint("cached_after_inverse").await?;
	let completion = entry.complete(&result)?;
	let mut output = result;
	output["completion_sha256"] = json!(completion);
	Ok(output)
}

#[cfg(target_os = "linux")]
async fn recover(entry: &mut records::Entry, expected: &Expected, state: &Path) -> Result<Value> {
	let until = Instant::now() + Duration::from_secs(COMPENSATION_SECONDS);
	let completed = entry.completed();
	let prior_completion = entry.historic_completion_sha256();
	let mut failures = Vec::new();
	let mut candidate_receipt = Value::Null;
	let mut candidate_present = false;
	let candidate = expected.candidate(state, until).await;
	let mut bound_candidate = None;
	match candidate {
		Ok(Some(bound)) => {
			candidate_present = true;
			candidate_receipt = bound.receipt();
			if let Err(error) = entry.candidate(&candidate_receipt) {
				failures.push(issue("recovery_candidate_receipt", &error));
			}
			bound_candidate = Some(bound);
		}
		Ok(None) => failures.push(json!({
			"phase":"recovery_candidate_absent",
			"error":"candidate absent; reconciliation never republishes a missing candidate",
		})),
		Err(error) => failures.push(issue("recovery_candidate_authentication", &error)),
	}
	let mut inverse_verified = false;
	let mut restoration = Value::Null;
	// A completed transaction must retain its existing inverse; do not heal a
	// deleted historical output and silently convert that loss into success.
	let inverse = if completed {
		expected.restored(state, until).await.and_then(|value| {
			value.context("completed cached transaction lost its inverse artifact")
		})
	} else {
		// If candidate authentication failed, still attempt the closed native
		// inverse. A missing/corrupt artifact yields an explicit failed proof.
		expected.restore(state, &entry.intent_hash, until).await
	};
	match inverse {
		Ok(mut bound) => match bound.recheck(until).await {
			Ok(()) => {
				restoration = bound.receipt();
				inverse_verified = true;
			}
			Err(error) => failures.push(issue("recovery_inverse_custody", &error)),
		},
		Err(error) => failures.push(issue("recovery_inverse", &error)),
	}
	if let Some(bound) = &mut bound_candidate {
		if let Err(error) = bound.recheck(until).await {
			failures.push(issue("recovery_candidate_final_custody", &error));
		}
	}
	if !completed {
		// Interrupted runs remain rejected even when exact compensation works.
		failures.push(json!({
            "phase":"interrupted_owner","error":"no fresh numerical completion exists; recovery grants no acceptance",
        }));
	}
	if !failures.is_empty() {
		entry.first_failure(&json!({"failures":failures}))?;
	}
	let result = json!({
		"schema":"hepta.cached-readout.reconciliation.v1","scope":scope(),
		"mode":if completed {"completed_artifacts_revalidated"}else{"interrupted_inverse_recovery"},
		"journal_id":entry.id,"intent_sha256":entry.intent_hash,
		"conditional_cached_transaction_accepted":false,"fresh_numerical_evaluation_performed":false,
		"historical_completion_sha256":prior_completion,"candidate_republished":false,
		"candidate_present_and_authenticated":candidate_present,"candidate":candidate_receipt,
		"restoration":restoration,"inverse_verified":inverse_verified,
		"feature_packet_required_for_recovery":false,"original_source_inode_revalidated":false,
		"inverse_source":"original_intent_bound_fsynced_parent_reservation",
		"first_failure_sha256":entry.first_failure_sha256,"failures":failures,
	});
	let completion = entry.complete(&result)?;
	let mut output = result;
	output["completion_sha256"] = json!(completion);
	Ok(output)
}

#[cfg(all(test, target_os = "linux"))]
#[path = "weight_cached_readout_tests.rs"]
mod tests;
