// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//! Always-compensated Q147 research copies; no trained checkpoint or live pointer is writable.
use super::*;
use crate::mcp::{
	rea_model::session::weight::renewal_trial::{Authority, Input, Operation},
	runtime,
};
use anyhow::ensure;

#[path = "weight_artifact_renewal_q147_store.rs"]
mod artifact;
#[path = "weight_artifact_renewal_fixed_b_model.rs"]
mod fixed_b;
#[path = "weight_artifact_renewal_q147_model.rs"]
mod model;
#[cfg(all(feature = "research-fixed-b-publication-barrier", target_os = "linux"))]
#[path = "weight_artifact_renewal_fixed_b_barrier.rs"]
mod publication_barrier;

fn budget() -> Value {
	json!({"schema":"hepta.renewal.q147.research-budget.v1","preparation_seconds":60,
		"complete_model_gzip_max_bytes":crate::mcp::weight_renewal_q147::MAX_COMPRESSED,
		"edited_f64_words":147,"protected_belief_words":49,"relative_l2_radius":"1/2",
		"generic_request_cap_unchanged":1024*1024,"generic_edit_cap_unchanged":1024,
		"artifact_manifest_bytes":MAX_MANIFEST_BYTES,"store_quota_bytes_unchanged":MAX_STORE_BYTES,
		"mandatory_original_inverse":true,"inverse_bytes_and_slot_reserved_before_candidate":true,
		"cold_inverse_needs_no_new_capacity":true,"caller_timeout_does_not_cancel_original_inverse":true,
		"source_only_deadline_is_cooperative":true,"publication_is_not_hard_realtime":true,
		"compiler_calls":0,"model_forwards":0,"graph_builds":0,"dp_calls":0,"gradient_calls":0,
		"native_verified_plan_handoff_implemented":false,"quality_gate_implemented_here":false})
}

async fn test_boundary(name: &str) -> Result<()> {
	#[cfg(test)]
	{
		if name == "inverse-published"
			&& std::env::var("HEPTA_TEST_RENEWAL_Q147_ACK_ERROR").as_deref() == Ok("1")
		{
			bail!("injected original inverse publication acknowledgement error");
		}
		if std::env::var("HEPTA_TEST_RENEWAL_Q147_PHASE").as_deref() == Ok(name) {
			tokio::fs::write(std::env::var("HEPTA_TEST_RENEWAL_Q147_MARKER")?, name).await?;
			loop {
				if let Ok(release) = std::env::var("HEPTA_TEST_RENEWAL_Q147_RELEASE") {
					if tokio::fs::try_exists(release).await? {
						break;
					}
				}
				tokio::time::sleep(Duration::from_millis(20)).await;
			}
		}
	}
	let _ = name;
	Ok(())
}

async fn preflight(input: &Input, authority: &Authority) -> Result<model::Prepared> {
	let started = std::time::Instant::now();
	let proposal = authority.proposal(input).await?;
	let mut prepared = model::prepare(proposal, authority)?;
	authority.revalidate_source(input).await?;
	prepared.seconds = started.elapsed().as_secs_f64();
	Ok(prepared)
}

async fn prepare(input: Input, authority: &Authority) -> Result<Value> {
	let prepared = tokio::time::timeout(Duration::from_secs(60), preflight(&input, authority))
		.await
		.context("research preparation exceeded sixty seconds")??;
	Ok(
		json!({"schema":"hepta.renewal.q147.research-preparation.v1","status":"RESEARCH_BYTES_PREPARED",
		"journal_id":prepared.intent.id()?,"intent_sha256":prepared.intent.sha()?,
		"byte_transform":prepared.intent.byte_transform,"budget":budget(),
		"candidate_artifact_id":prepared.intent.artifact_id(false)?,"inverse_artifact_id":prepared.intent.artifact_id(true)?,
		"preparation_wall_seconds":prepared.seconds,"journal_written":false,"artifact_published":false,
		"compiler_execution_authenticated":false,"native_verified_plan_consumed":false,
		"quality_verified":false,"write_authority_granted":false,"promotion":false}),
	)
}

fn seal(intent: &model::TrialIntent) -> Result<Value> {
	Ok(
		json!({"schema":"hepta.renewal.q147.original-trial-seal.v1","journal_id":intent.id()?,
		"intent_sha256":intent.sha()?,"budget":budget(),"automatic_retry":false,"mandatory_inverse":true}),
	)
}

async fn load(
	state: &Path,
	id: &str,
	expected: &str,
	authority: &Authority,
) -> Result<(PathBuf, model::TrialIntent)> {
	ensure!(
		crate::mcp::weight_config::valid_sha256(id)
			&& crate::mcp::weight_config::valid_sha256(expected),
		"original journal and intent digests required"
	);
	let root = state.join("weight-cohort-journal-v1");
	verify_private_directory(&root).await?;
	let directory = root.join(id);
	verify_private_directory(&directory).await?;
	let value = artifact::read(&directory, "renewal-q147-intent.json").await?;
	ensure!(
		value["authority"] == *authority.binding(),
		"Renewal research trial unavailable or not authorized"
	);
	let intent: model::TrialIntent = serde_json::from_value(value)?;
	intent.validate(authority)?;
	ensure!(
		intent.id()? == id
			&& intent.sha()? == expected
			&& artifact::read(&directory, "renewal-q147-seal.json").await? == seal(&intent)?,
		"original trial seal differs"
	);
	Ok((directory, intent))
}

fn note(errors: &mut Vec<Value>, phase: &str, error: anyhow::Error) {
	errors.push(json!({"phase":phase,"error_sha256":digest(error.to_string().as_bytes())}));
}

async fn compensate(
	root: &Path,
	journal: &Path,
	intent: &model::TrialIntent,
	errors: &mut Vec<Value>,
) -> Result<(Value, Value, bool, bool)> {
	let attempted = artifact::exists(journal, "renewal-candidate-intent.json").await?
		|| artifact::exists(root, &intent.artifact_id(false)?).await?
		|| artifact::exists(journal, "renewal-candidate-outcome.json").await?;
	if !attempted {
		return Ok((Value::Null, Value::Null, false, false));
	}
	// This entire original was reserved and authenticated before any publication attempt.
	// Its exact inverse remains safe even if the candidate has since become unreadable.
	let original = artifact::original_backup(root, journal, intent).await?;
	let checked_candidate = async {
		let receipt = artifact::reconcile(root, journal, intent, false)
			.await?
			.context("candidate is not present")?;
		let actual = artifact::present(root, intent, false)
			.await?
			.context("candidate disappeared")?;
		model::relation(intent, &original, &actual)?;
		Ok::<_, anyhow::Error>(receipt)
	}
	.await;
	let (candidate, candidate_verified) = match checked_candidate {
		Ok(receipt) => (receipt, true),
		Err(error) => {
			note(errors, "candidate_validation", error);
			(Value::Null, false)
		}
	};
	if let Err(error) = artifact::publish(root, journal, intent, true, &original).await {
		note(errors, "inverse_publication", error);
	}
	let restored = artifact::reconcile(root, journal, intent, true)
		.await?
		.context("original inverse remains pending")?;
	let readback = artifact::present(root, intent, true)
		.await?
		.context("original inverse artifact missing")?;
	ensure!(
		readback == original && model::original(intent, &readback)? == original,
		"actual inverse bytes differ from pinned original"
	);
	Ok((candidate, restored, candidate_verified, true))
}

async fn finish(
	root: &Path,
	journal: &Path,
	intent: &model::TrialIntent,
	mut errors: Vec<Value>,
	recovered: bool,
) -> Result<Value> {
	let (candidate, inverse, candidate_verified, restored) =
		match compensate(root, journal, intent, &mut errors).await {
			Ok(outcome) => outcome,
			Err(error) => {
				note(&mut errors, "mandatory_inverse", error);
				(Value::Null, Value::Null, false, false)
			}
		};
	let status = if restored {
		if candidate_verified {
			"RESTORED"
		} else {
			"RESTORED_WITH_UNVERIFIED_CANDIDATE"
		}
	} else if errors.is_empty() {
		"ABORTED_BEFORE_PUBLICATION"
	} else {
		"UNKNOWN_INVERSE_REQUIRED"
	};
	let mut outcome = json!({"schema":"hepta.renewal.q147.research-trial-result.v1","status":status,
		"journal_id":intent.id()?,"intent_sha256":intent.sha()?,"candidate":candidate,"restoration":inverse,
		"candidate_bytes_and_scope_verified":candidate_verified,"restoration_verified":restored,"recovered":recovered,
		"original_checkpoint_gzip_sha256":intent.target(true)?,"proposed_checkpoint_gzip_sha256":intent.target(false)?,
		"errors":errors,"budget":budget(),"source_modified":false,"live_pointer_modified":false,
		"source_or_session_required_for_inverse":false,"compiler_execution_authenticated":false,
		"native_verified_plan_consumed":intent.native_plan_consumed(),"quality_verified":false,"numeric_parity_verified":false,
		"production_eligible":false,"promotion":false,"automatic_retry":false});
	if intent.native_plan_consumed() {
		outcome["native_plan_binding"] = intent.original_source["native_plan"].clone();
		outcome["budget"]["native_verified_plan_handoff_implemented"] = json!(true);
		outcome["budget"]["scope"] =
			json!("byte compensation only; source planning charged separately");
	}
	if intent.certified_fixed_b_consumed() {
		outcome["native_fixed_b_certificate_consumed"] = json!(true);
		outcome["native_fixed_b_binding"] = fixed_b::binding(intent).clone();
		outcome["budget"]["scope"] = json!(
			"byte compensation only; fixed-B proposal and exact certificate charged separately"
		);
	}
	let name = if restored || status == "ABORTED_BEFORE_PUBLICATION" {
		if recovered {
			"renewal-q147-recovery.json"
		} else {
			"renewal-q147-complete.json"
		}
	} else {
		"renewal-q147-unknown.json"
	};
	if artifact::exists(journal, name).await? {
		let prior = artifact::read(journal, name).await?;
		ensure!(
			prior["recovered"].is_boolean()
				&& prior["errors"]
					.as_array()
					.is_some_and(|rows| rows.len() <= 8
						&& rows.iter().all(|row| row["phase"]
							.as_str()
							.is_some_and(|s| s.len() <= 64)
							&& row["error_sha256"]
								.as_str()
								.is_some_and(crate::mcp::weight_config::valid_sha256))),
			"bounded prior outcome diagnostics"
		);
		outcome["errors"] = prior["errors"].clone();
		outcome["recovered"] = prior["recovered"].clone();
		ensure!(
			outcome == prior,
			"saved trial outcome differs from independent current byte verification"
		);
		return Ok(prior);
	}
	artifact::write(journal, name, &outcome).await?;
	Ok(outcome)
}

async fn source_check(authority: &Authority, input: Option<&Input>) -> Result<()> {
	if let Some(input) = input {
		return authority.revalidate_source(input).await;
	}
	#[cfg(test)]
	{
		authority.revalidate()
	}
	#[cfg(not(test))]
	{
		let _ = authority;
		bail!("original retained source is required before a new publication")
	}
}

async fn commit_prepared(
	root: &Path,
	state: &Path,
	prepared: model::Prepared,
	authority: &Authority,
	input: Option<&Input>,
) -> Result<Value> {
	source_check(authority, input).await?;
	prepared.intent.validate(authority)?;
	artifact::reserve_pair(root).await?;
	let journal = journal_directory(state, &prepared.intent.id()?).await?;
	artifact::write(
		&journal,
		"renewal-q147-intent.json",
		&serde_json::to_value(&prepared.intent)?,
	)
	.await?;
	artifact::write(&journal, "renewal-q147-seal.json", &seal(&prepared.intent)?).await?;
	test_boundary("intent-sealed").await?;
	artifact::reserve_inverse(root, &journal, &prepared).await?;
	test_boundary("inverse-reserved").await?;
	let mut errors = Vec::new();
	let publication = async {
		source_check(authority, input).await?;
		artifact::publish(root, &journal, &prepared.intent, false, &prepared.candidate).await
	}
	.await;
	if let Err(error) = publication {
		note(&mut errors, "candidate_publication", error);
	}
	// Compensation has no source/current-policy/forward-budget dependency after admission.
	finish(root, &journal, &prepared.intent, errors, false).await
}

async fn roundtrip(
	input: Input,
	id: String,
	expected: String,
	authority: &Authority,
	state: &Path,
) -> Result<Value> {
	ensure!(
		crate::mcp::weight_config::valid_sha256(&id)
			&& crate::mcp::weight_config::valid_sha256(&expected),
		"original intent identity required"
	);
	authority.revalidate_source(&input).await?;
	let root = store_root(state).await?;
	let _lock = lock_store(&root).await?;
	if artifact::exists(&state.join("weight-cohort-journal-v1"), &id).await? {
		let (journal, intent) = load(state, &id, &expected, authority).await?;
		ensure!(
			artifact::exists(&journal, "renewal-q147-complete.json").await?
				|| artifact::exists(&journal, "renewal-q147-recovery.json").await?,
			"uncertain original trial requires explicit recovery; no automatic replay"
		);
		return finish(&root, &journal, &intent, Vec::new(), true).await;
	}
	let prepared = tokio::time::timeout(Duration::from_secs(60), preflight(&input, authority))
		.await
		.context("original research preparation deadline")??;
	ensure!(
		prepared.intent.id()? == id && prepared.intent.sha()? == expected,
		"prepared intent differs; no publication"
	);
	commit_prepared(&root, state, prepared, authority, Some(&input)).await
}

async fn recover(
	id: String,
	expected: String,
	authority: &Authority,
	state: &Path,
) -> Result<Value> {
	authority.revalidate()?;
	let root = store_root(state).await?;
	let _lock = lock_store(&root).await?;
	let (journal, intent) = load(state, &id, &expected, authority).await?;
	finish(&root, &journal, &intent, Vec::new(), true).await
}

/// The source compiler alone constructs this handle; no request JSON can do so.
pub(super) struct NativePrepared(model::Prepared);

impl NativePrepared {
	pub(super) fn commitment(&self) -> Result<Value> {
		Ok(json!({
			"journal_id":self.0.intent.id()?,"intent_sha256":self.0.intent.sha()?,
			"native_plan":self.0.intent.original_source["native_plan"],
			"byte_preparation_wall_seconds":self.0.seconds
		}))
	}
}

pub(super) fn prepare_native(
	candidate: crate::mcp::weight_renewal_bias_compile::OwnedVerifiedBiasCandidate,
	authority: &Authority,
) -> Result<NativePrepared> {
	Ok(NativePrepared(model::prepare_native(candidate, authority)?))
}

/// Called with the existing store lock and retained owner; publication always compensates.
pub(super) async fn commit_native(
	root: &Path,
	state: &Path,
	prepared: NativePrepared,
	authority: &Authority,
	input: &Input,
) -> Result<Value> {
	commit_prepared(root, state, prepared.0, authority, Some(input)).await
}

pub(super) async fn recover_native(
	id: String,
	expected: String,
	authority: &Authority,
	state: &Path,
) -> Result<Value> {
	recover(id, expected, authority, state).await
}

/// Separate capability from a single-bias Plan and from an unverified research proposal.
pub(super) struct CertifiedFixedBPrepared(model::Prepared);

impl CertifiedFixedBPrepared {
	pub(super) fn commitment(&self) -> Result<Value> {
		Ok(
			json!({"journal_id":self.0.intent.id()?,"intent_sha256":self.0.intent.sha()?,
            "native_fixed_b":fixed_b::binding(&self.0.intent),
            "byte_preparation_wall_seconds":self.0.seconds}),
		)
	}
}

pub(super) fn prepare_fixed_b(
	candidate: crate::mcp::weight_renewal_fixed_b_compile::OwnedCertifiedFixedBCandidate,
	authority: &Authority,
) -> Result<CertifiedFixedBPrepared> {
	Ok(CertifiedFixedBPrepared(fixed_b::prepare(
		candidate, authority,
	)?))
}

pub(super) async fn commit_fixed_b(
	root: &Path,
	state: &Path,
	prepared: CertifiedFixedBPrepared,
	authority: &Authority,
	input: &Input,
) -> Result<Value> {
	commit_prepared(root, state, prepared.0, authority, Some(input)).await
}

pub(super) async fn recover_fixed_b(
	id: String,
	expected: String,
	authority: &Authority,
	state: &Path,
) -> Result<Value> {
	recover(id, expected, authority, state).await
}

pub(in crate::mcp) async fn run(
	operation: Operation,
	authority: Authority,
	admission: runtime::effect_owner_fence::AdmissionPermit,
) -> Result<Value> {
	ensure!(
		cfg!(target_os = "linux"),
		"research artifact publication requires Linux"
	);
	let state = runtime::runtime_config()?.state_dir.clone();
	let guards = owner_guards_from_admission(admission).await?;
	retained_transaction(guards, async move {
		match operation {
			Operation::Prepare { source } => prepare(source, &authority).await,
			Operation::Roundtrip {
				source,
				expected_journal_id,
				expected_intent_sha256,
			} => {
				roundtrip(
					source,
					expected_journal_id,
					expected_intent_sha256,
					&authority,
					&state,
				)
				.await
			}
			Operation::Recover {
				journal_id,
				expected_intent_sha256,
			} => recover(journal_id, expected_intent_sha256, &authority, &state).await,
		}
	})
	.await
}

#[cfg(all(test, target_os = "linux"))]
#[path = "weight_artifact_renewal_q147_tests.rs"]
mod tests;
