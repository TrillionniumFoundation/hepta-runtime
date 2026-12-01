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
//! Durable once-only source planning joined to the existing mandatory Q147 inverse.
use super::*;
use crate::mcp::{
	rea_model::session::weight::{
		renewal_fixed_b::Operation,
		renewal_trial::{Authority, Input},
	},
	runtime, weight_renewal_fixed_b_compile as compiler, weight_semantic,
};
use anyhow::ensure;
use compiler::NumericProfile;
use std::time::Instant;

const CLAIM: &str = "renewal-fixed-b-claim.json";
const EXECUTION: &str = "renewal-fixed-b-execution.json";
const CERTIFICATE: &str = "renewal-fixed-b-certificate.json";
const TRIAL: &str = "renewal-fixed-b-trial.json";

#[cfg(test)]
static PAUSE_AFTER_CLAIM: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
#[cfg(test)]
static CLAIM_OBSERVED: tokio::sync::Notify = tokio::sync::Notify::const_new();
#[cfg(test)]
static RELEASE_CLAIM: tokio::sync::Notify = tokio::sync::Notify::const_new();

async fn after_claim() {
	#[cfg(test)]
	if PAUSE_AFTER_CLAIM.load(std::sync::atomic::Ordering::SeqCst) {
		CLAIM_OBSERVED.notify_one();
		RELEASE_CLAIM.notified().await;
	}
}

async fn read_raw(directory: &Path, name: &str) -> Result<Vec<u8>> {
	crate::mcp::rea_files::read_private_bounded(
		&directory.join(name),
		&[directory.to_owned()],
		MAX_MANIFEST_BYTES,
	)
	.await
}

async fn read(directory: &Path, name: &str) -> Result<Value> {
	crate::mcp::rea_evidence::parse_unique_json(&read_raw(directory, name).await?)
}

async fn write(directory: &Path, name: &str, value: &Value) -> Result<()> {
	let raw = serde_json::to_vec(value)?;
	ensure!(
		raw.len() as u64 <= MAX_MANIFEST_BYTES,
		"bounded native planning record"
	);
	write_record(directory, name, &raw).await
}

async fn exists(path: &Path) -> Result<bool> {
	match tokio::fs::symlink_metadata(path).await {
		Ok(_) => Ok(true),
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
		Err(error) => Err(error.into()),
	}
}

fn id(semantic: &Value) -> Result<String> {
	Ok(digest(&serde_json::to_vec(semantic)?))
}

fn limits() -> Value {
	json!({
		"compute_seconds":60,"compute_deadline":"cooperative; no new child or hard interrupt",
		"graph_nodes":8192,"cell_total_nodes":20000,"cell_rows":16384,
		"exact_envelope_operations":1000000,"cell_exact_operations":50000000,
		"exact_integer_bits":8192,"certificate_bytes":65536,"proposal_dense_bytes":25165824,
		"ordinary_request_bytes":1048576,"generic_tensor_edit_cap":1024,
		"compensation":"mandatory; independent of compute deadline",
		"relative_q147_radius":"1/2","protected_belief_words":49,
		"cohort":"one original GEN list index0","value_units":compiler::VALUE_UNITS,
		"target":"canonical fixed-learned-B envelope initial value",
		"full_q147_minimum_edit":false,"new_fresh_quality_gate":false,
		"semantic_attempt_budget_refunded_or_refreshed":false
	})
}

fn response(attempt: &str, status: &str, profile: NumericProfile) -> Value {
	let numeric = match profile {
		NumericProfile::LegacyV1 => "existing source-generated legacy host-tanh/host-exp profile",
		NumericProfile::FusedTanhExp235V2 => {
			"native mass/85sum/49sum; qualified fused tanh and exp235 trace six words"
		}
	};
	json!({
		"schema":"hepta.renewal.gen0-native-fixed-b-trial.v1",
		"attempt_id":attempt,"status":status,"method":compiler::method(profile),"limits":limits(),
		"native_numeric_profile":numeric,
		"original_numpy_strict_gate":"0/5_UNCHANGED",
		"original_numpy_parity_verified":false,"independent_quality_verified":false,
		"full_q147_global_optimum":false,"source_mutated":false,
		"live_pointer_modified":false,"production_adoption":false,"automatic_retry":false
	})
}

async fn prepare(input: &Input, authority: &Authority, profile: NumericProfile) -> Result<Value> {
	let source = authority.native_source(input).await?;
	let semantic = compiler::semantic_with_profile(&source, profile)?;
	let attempt = id(&semantic)?;
	authority.revalidate_source(input).await?;
	let mut output = response(&attempt, "SOURCE_PREPARED_NO_COMPUTE", profile);
	output["semantic_binding"] = semantic;
	if profile == NumericProfile::FusedTanhExp235V2 {
		output["numeric_profile"] = compiler::numeric_binding(profile);
	}
	output["attempt_claimed"] = json!(false);
	output["graph_calls"] = json!(0);
	output["numerical_proposals"] = json!(0);
	output["artifact_publications"] = json!(0);
	Ok(output)
}

async fn load_claim(
	state: &Path,
	attempt: &str,
	authority: &Authority,
) -> Result<(PathBuf, Value)> {
	ensure!(
		crate::mcp::weight_config::valid_sha256(attempt),
		"complete semantic attempt ID"
	);
	authority.revalidate()?;
	let directory = state.join("weight-cohort-journal-v1").join(attempt);
	verify_private_directory(&directory).await?;
	let saved = read(&directory, CLAIM).await?;
	ensure!(
		saved["authority"] == *authority.binding(),
		"Renewal native attempt unavailable or not authorized"
	);
	let profile = compiler::profile_for_method(&saved["semantic"]["method"])?;
	compiler::validate_retained_numeric(&saved["numeric_profile"], profile)?;
	ensure!(
		saved["schema"] == "hepta.renewal.gen0-native-fixed-b-claim.v1"
			&& id(&saved["semantic"])? == attempt
			&& saved["attempt_id"] == attempt,
		"original native attempt binding differs"
	);
	Ok((directory, saved))
}

pub(super) async fn reconcile(attempt: &str, authority: &Authority, state: &Path) -> Result<Value> {
	reconcile_profile(attempt, authority, state, None).await
}

pub(super) async fn reconcile_profile(
	attempt: &str,
	authority: &Authority,
	state: &Path,
	requested_profile: Option<NumericProfile>,
) -> Result<Value> {
	let root = store_root(state).await?;
	let lock = lock_store(&root).await?;
	let (directory, saved) = load_claim(state, attempt, authority).await?;
	let profile = compiler::profile_for_method(&saved["semantic"]["method"])?;
	ensure!(
		requested_profile.is_none_or(|requested| requested == profile),
		"requested profile differs from original charged attempt"
	);
	if !exists(&directory.join(TRIAL)).await? {
		let mut out = response(attempt, "UNKNOWN_NATIVE_PREFIX_NO_RETRY", profile);
		if exists(&directory.join(EXECUTION)).await? {
			let execution = read(&directory, EXECUTION).await?;
			out["status"] = json!(if execution["complete"] == false {
				"NATIVE_COMPUTE_FAILED_NO_PUBLICATION"
			} else {
				"COMPILED_NO_PUBLICATION"
			});
			out["native_execution"] = compiler::summary(&execution)?;
		}
		return Ok(out);
	}
	let trial = read(&directory, TRIAL).await?;
	ensure!(
		trial["native_fixed_b"]["method"] == compiler::method(profile),
		"original trial method differs from charged attempt"
	);
	let journal = trial["journal_id"]
		.as_str()
		.context("original trial journal")?
		.to_owned();
	let expected = trial["intent_sha256"]
		.as_str()
		.context("original trial intent")?
		.to_owned();
	ensure!(
		crate::mcp::weight_config::valid_sha256(&journal)
			&& crate::mcp::weight_config::valid_sha256(&expected),
		"complete original trial commitments"
	);
	let published_journal = exists(&state.join("weight-cohort-journal-v1").join(&journal)).await?;
	drop(lock);
	if !published_journal {
		return Ok(response(attempt, "COMPILED_NO_PUBLICATION", profile));
	}
	// Restore first. A damaged optional proof file must never suppress a valid inverse.
	let restored = renewal_q147::recover_fixed_b(journal, expected, authority, state).await?;
	let mut out = response(attempt, "ORIGINAL_TRIAL_RECONCILED", profile);
	if profile == NumericProfile::FusedTanhExp235V2 {
		out["numeric_profile"] = saved["numeric_profile"].clone();
	}
	out["trial"] = restored;
	let proof = async {
		let raw = read_raw(&directory, CERTIFICATE).await?;
		let execution = read_raw(&directory, EXECUTION).await?;
		ensure!(
			digest(&raw) == trial["native_fixed_b"]["certificate_sha256"]
				&& digest(&execution) == trial["native_fixed_b"]["native_execution_record_sha256"],
			"original native evidence bytes differ"
		);
		Ok::<_, anyhow::Error>((raw, execution))
	}
	.await;
	out["native_evidence_bytes_reverified"] = json!(proof.is_ok());
	if let Ok((raw, execution)) = proof {
		out["certificate_sha256"] = json!(digest(&raw));
		out["native_execution"] =
			compiler::summary(&crate::mcp::rea_evidence::parse_unique_json(&execution)?)?;
	}
	Ok(out)
}

async fn execute(
	input: Input,
	expected_attempt: String,
	authority: &Authority,
	state: &Path,
	profile: NumericProfile,
) -> Result<Value> {
	ensure!(
		crate::mcp::weight_config::valid_sha256(&expected_attempt),
		"prepared semantic attempt ID"
	);
	let source = authority.native_source(&input).await?;
	match profile {
		NumericProfile::LegacyV1 => {
			execute_admitted(source, input, expected_attempt, authority, state).await
		}
		NumericProfile::FusedTanhExp235V2 => {
			execute_admitted_profile(source, input, expected_attempt, authority, state, profile)
				.await
		}
	}
}

async fn execute_admitted(
	source: crate::mcp::rea_model::session::weight::renewal_source::Source,
	input: Input,
	expected_attempt: String,
	authority: &Authority,
	state: &Path,
) -> Result<Value> {
	execute_admitted_profile(
		source,
		input,
		expected_attempt,
		authority,
		state,
		NumericProfile::LegacyV1,
	)
	.await
}

async fn execute_admitted_profile(
	source: crate::mcp::rea_model::session::weight::renewal_source::Source,
	input: Input,
	expected_attempt: String,
	authority: &Authority,
	state: &Path,
	profile: NumericProfile,
) -> Result<Value> {
	let semantic = compiler::semantic_with_profile(&source, profile)?;
	let attempt = id(&semantic)?;
	ensure!(
		attempt == expected_attempt,
		"prepared native attempt differs"
	);
	let root = store_root(state).await?;
	let lock = lock_store(&root).await?;
	let location = state.join("weight-cohort-journal-v1").join(&attempt);
	if exists(&location).await? {
		let _ = load_claim(state, &attempt, authority).await?;
		drop(lock);
		return reconcile(&attempt, authority, state).await;
	}
	// Busy admission has executed nothing and must not consume a semantic attempt.
	let capacity = weight_semantic::reserve_shared_worker()?;
	let deadline = Instant::now() + Duration::from_secs(60);
	let directory = journal_directory(state, &attempt).await?;
	let mut claim = json!({
		"schema":"hepta.renewal.gen0-native-fixed-b-claim.v1","attempt_id":attempt,
		"authority":authority.binding(),"semantic":semantic,"limits":limits(),
		"registered_profile_source_sha256":compiler::implementation(),
		"registered_profile_hash_scope":"five registration/source files plus root manifest and lock; not full ELF or dynamic closure",
		"source_session":input.session_id,"source_capsule_sha256":input.capsule_sha256,
		"budget_charged_before_native_worker":true,"automatic_retry":false
	});
	if profile == NumericProfile::FusedTanhExp235V2 {
		claim["numeric_profile"] = compiler::numeric_binding(profile);
	}
	write(&directory, CLAIM, &claim).await?;
	authority.revalidate_source(&input).await?;
	drop(lock);
	after_claim().await;
	let work = move || {
		Ok(match profile {
			NumericProfile::LegacyV1 => compiler::compile(source, deadline),
			NumericProfile::FusedTanhExp235V2 => {
				compiler::compile_with_profile(source, deadline, profile)
			}
		})
	};
	let computation = weight_semantic::run_reserved_worker(capacity, work).await;
	let lock = lock_store(&root).await?;
	let computation = match computation {
		Ok(value) => value,
		Err(error) => {
			write(
				&directory,
				EXECUTION,
				&json!({
					"complete":false,"stage":"native_worker_admission_or_join",
					"error_sha256":digest(error.to_string().as_bytes()),
					"internal_work_unknown":true,"automatic_retry":false
				}),
			)
			.await?;
			drop(lock);
			return reconcile(&attempt, authority, state).await;
		}
	};
	write(&directory, EXECUTION, &computation.report).await?;
	let Some(candidate) = computation.candidate else {
		drop(lock);
		return reconcile(&attempt, authority, state).await;
	};
	ensure!(
		Instant::now() < deadline,
		"native deadline expired before byte publication"
	);
	authority.revalidate_source(&input).await?;
	ensure!(
		candidate.evidence_bytes().len() <= 65536,
		"complete internally generated certificate cap"
	);
	write_record(&directory, CERTIFICATE, candidate.evidence_bytes()).await?;
	let prepared = renewal_q147::prepare_fixed_b(candidate, authority)?;
	let commitment = prepared.commitment()?;
	ensure!(
		Instant::now() < deadline,
		"fixed-B byte preparation expired before publication admission"
	);
	// This durable mapping precedes every candidate publication or reserved inverse.
	write(&directory, TRIAL, &commitment).await?;
	let trial = renewal_q147::commit_fixed_b(&root, state, prepared, authority, &input).await?;
	let mut out = response(
		&attempt,
		"NATIVE_CERTIFIED_FIXED_B_TRIAL_COMPLETED",
		profile,
	);
	out["trial"] = trial;
	if profile == NumericProfile::FusedTanhExp235V2 {
		out["numeric_profile"] = claim["numeric_profile"].clone();
	}
	out["native_execution"] = compiler::summary(&computation.report)?;
	out["certificate_sha256"] = commitment["native_fixed_b"]["certificate_sha256"].clone();
	out["post_compile_byte_preparation_wall_seconds"] =
		commitment["byte_preparation_wall_seconds"].clone();
	out["native_evidence_bytes_reverified"] = json!(true);
	Ok(out)
}

pub(in crate::mcp) async fn run(
	profile: NumericProfile,
	operation: Operation,
	authority: Authority,
	admission: runtime::effect_owner_fence::AdmissionPermit,
) -> Result<Value> {
	ensure!(
		cfg!(all(target_os = "linux", target_arch = "x86_64")),
		"fixed native owner platform"
	);
	let state = runtime::runtime_config()?.state_dir.clone();
	let guards = owner_guards_from_admission(admission).await?;
	retained_transaction(guards, async move {
		match operation {
			Operation::Prepare { source } => prepare(&source, &authority, profile).await,
			Operation::Roundtrip {
				source,
				expected_attempt_id,
			} => execute(source, expected_attempt_id, &authority, &state, profile).await,
			Operation::Recover { attempt_id } => {
				reconcile_profile(&attempt_id, &authority, &state, Some(profile)).await
			}
		}
	})
	.await
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
#[path = "weight_artifact_renewal_fixed_b_tests.rs"]
mod tests;
