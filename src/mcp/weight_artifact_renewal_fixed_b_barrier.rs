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
//! Opt-in research-only hold after durable Fixed-B candidate publication.
//! The launch commitment is an observation selector, never a source or owner grant.
use super::*;
use crate::mcp::weight_renewal_fixed_b_compile as compiler;
use serde::Deserialize;
use std::future::Future;

const ENV_SHA: &str = "HEPTA_RESEARCH_FIXED_B_PUBLICATION_BARRIER_SHA256";
const DIRECTORY: &str = "research-fixed-b-publication-barrier-v1";
const ARM: &str = "ARM.json";
const MARKER: &str = "PUBLICATION_BARRIER.json";
const CONFIG_CAP: u64 = 8192;
const RECEIPT_CAP: usize = 16384;
const PROTOCOL_SHA: &str = "adca7eed0c7dc63a5d884fc44f8e8431d7dae56eb44d0566d522eb8dae405d10";
// The completed fit53/v2 semantic budget is never refreshed by this observer.
// Fixed fit11/GEN0 is selected by the complete scoped authorized-call inventory.
const PARENT_SHA: &str = "fd4e8104066879320811d8276eb96ff524fcb224f80aab4dd20dacb4a9d628e9";
const GRAPH_SHA: &str = "bd762cfa909cdc42157185435caee15acb998b5421ac062305907e193e34ae09";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Arm {
	schema: String,
	execution_id: String,
	nonce_sha256: String,
	state_dir: PathBuf,
	expected_attempt_id: String,
	expected_method: String,
	original_protocol_sha256: String,
	original_gzip_sha256: String,
	original_graph_gzip_sha256: String,
	expected_math_source_sha256: String,
	expected_registered_source_sha256: String,
	expected_barrier_source_sha256: String,
}

fn source_sha256() -> String {
	let mut value = Sha256::new();
	value.update(b"hepta.research.fixed-b-publication-barrier-source-not-elf.v1\0");
	for bytes in [
		include_bytes!("weight_artifact_renewal_fixed_b_barrier.rs").as_slice(),
		include_bytes!("weight_artifact_renewal_q147.rs").as_slice(),
		include_bytes!("weight_artifact_renewal_q147_store.rs").as_slice(),
		include_bytes!("../../Cargo.toml").as_slice(),
		include_bytes!("../../Cargo.lock").as_slice(),
	] {
		value.update((bytes.len() as u64).to_le_bytes());
		value.update(bytes);
	}
	value
		.finalize()
		.iter()
		.map(|byte| format!("{byte:02x}"))
		.collect()
}

fn validate_arm(arm: &Arm, state: &Path) -> Result<()> {
	ensure!(
		arm.schema == "hepta.research.fixed-b-publication-barrier-arm.v1"
			&& !arm.execution_id.is_empty()
			&& arm.execution_id.len() <= 128
			&& arm
				.execution_id
				.bytes()
				.all(|byte| { byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' })
			&& arm.state_dir == state
			&& state.is_absolute()
			&& state.components().all(|part| matches!(
				part,
				std::path::Component::RootDir | std::path::Component::Normal(_)
			)),
		"research barrier execution/state identity differs"
	);
	for value in [
		&arm.nonce_sha256,
		&arm.expected_attempt_id,
		&arm.original_protocol_sha256,
		&arm.original_gzip_sha256,
		&arm.original_graph_gzip_sha256,
		&arm.expected_math_source_sha256,
		&arm.expected_registered_source_sha256,
		&arm.expected_barrier_source_sha256,
	] {
		ensure!(
			crate::mcp::weight_config::valid_sha256(value),
			"research barrier requires complete SHA256 commitments"
		);
	}
	let profile = compiler::NumericProfile::FusedTanhExp235V2;
	ensure!(
		arm.expected_method == compiler::method(profile)
			&& arm.original_protocol_sha256 == PROTOCOL_SHA
			&& arm.original_gzip_sha256 == PARENT_SHA
			&& arm.original_graph_gzip_sha256 == GRAPH_SHA
			&& compiler::numeric_binding(profile)["math_source_sha256"]
				== arm.expected_math_source_sha256
			&& arm.expected_registered_source_sha256 == compiler::implementation()
			&& arm.expected_barrier_source_sha256 == source_sha256(),
		"research barrier source/profile selector differs"
	);
	Ok(())
}

async fn record(directory: &Path, name: &str) -> Result<(Value, Value)> {
	let raw = crate::mcp::rea_files::read_private_bounded(
		&directory.join(name),
		&[directory.to_owned()],
		MAX_MANIFEST_BYTES,
	)
	.await?;
	let value = crate::mcp::rea_evidence::parse_unique_json(&raw)?;
	Ok((value, json!({"bytes":raw.len(),"sha256":digest(&raw)})))
}

async fn require_absent(directory: &Path, names: &[&str]) -> Result<()> {
	for name in names {
		ensure!(
			!artifact::exists(directory, name).await?,
			"research barrier refuses an existing outcome or marker"
		);
	}
	Ok(())
}

/// A visible marker must never race a normal return into compensation. Even if
/// marker write/fsync/readback fails, do not resume. Only the separately owned
/// controller can clean up this process; a missing/invalid marker is not a hit.
async fn hold_after_marker_attempt<F>(write: F) -> Result<()>
where
	F: Future<Output = Result<()>>,
{
	let _marker_result = write.await;
	std::future::pending::<Result<()>>().await
}

/// Caller is the real candidate rename -> root fsync path, before reconcile.
/// It still holds the original store lock and retained owner guards, including
/// the effect-owner fence when that fence is required by launch configuration.
pub(super) async fn after_candidate_fsync(
	root: &Path,
	journal: &Path,
	intent: &model::TrialIntent,
) -> Result<()> {
	let Some(expected_config) = std::env::var_os(ENV_SHA) else {
		return Ok(());
	};
	let expected_config = expected_config
		.into_string()
		.map_err(|_| anyhow::anyhow!("research barrier launch digest is not UTF-8"))?;
	ensure!(
		crate::mcp::weight_config::valid_sha256(&expected_config),
		"research barrier launch digest differs"
	);
	ensure!(
		intent.certified_fixed_b_consumed()
			&& intent.authority["schema"] == "hepta.renewal.q147.research-owner.v1"
			&& intent.authority["credential_bound"] == true,
		"research barrier requires the internal fixed-B candidate and credential-bound authority"
	);
	let state = crate::mcp::runtime::runtime_config()?.state_dir.clone();
	verify_private_directory(&state).await?;
	ensure!(
		tokio::fs::canonicalize(&state).await? == state
			&& root == state.join("weight-artifacts-v1")
			&& journal == state.join("weight-cohort-journal-v1").join(intent.id()?),
		"research barrier requires its exact private runtime state"
	);
	let directory = state.join(DIRECTORY);
	verify_private_directory(&directory).await?;
	require_absent(&directory, &[MARKER, ".pending-PUBLICATION_BARRIER.json"]).await?;
	let config_raw = crate::mcp::rea_files::read_private_bounded(
		&directory.join(ARM),
		std::slice::from_ref(&state),
		CONFIG_CAP,
	)
	.await?;
	ensure!(
		digest(&config_raw) == expected_config,
		"research barrier private launch commitment differs"
	);
	let arm: Arm =
		serde_json::from_value(crate::mcp::rea_evidence::parse_unique_json(&config_raw)?)?;
	validate_arm(&arm, &state)?;
	fixed_b::validate_binding(intent)?;
	let binding = fixed_b::binding(intent);
	ensure!(
		binding["method"] == arm.expected_method
			&& binding["numeric_profile"]["math_source_sha256"] == arm.expected_math_source_sha256
			&& intent.target(true)? == arm.original_gzip_sha256,
		"research barrier typed candidate differs"
	);
	let native = state
		.join("weight-cohort-journal-v1")
		.join(&arm.expected_attempt_id);
	verify_private_directory(&native).await?;
	let (claim, claim_pin) = record(&native, "renewal-fixed-b-claim.json").await?;
	let (trial, trial_pin) = record(&native, "renewal-fixed-b-trial.json").await?;
	let (execution, execution_pin) = record(&native, "renewal-fixed-b-execution.json").await?;
	let (certificate, certificate_pin) =
		record(&native, "renewal-fixed-b-certificate.json").await?;
	let semantic = &claim["semantic"];
	ensure!(
		claim["schema"] == "hepta.renewal.gen0-native-fixed-b-claim.v1"
			&& claim["attempt_id"] == arm.expected_attempt_id
			&& digest(&serde_json::to_vec(semantic)?) == arm.expected_attempt_id
			&& claim["authority"] == intent.authority
			&& semantic["method"] == arm.expected_method
			&& semantic["original_protocol_sha256"] == arm.original_protocol_sha256
			&& semantic["original_gzip_sha256"] == arm.original_gzip_sha256
			&& semantic["original_graph_gzip_sha256"] == arm.original_graph_gzip_sha256
			&& claim["registered_profile_source_sha256"] == arm.expected_registered_source_sha256
			&& claim["budget_charged_before_native_worker"] == true
			&& claim["numeric_profile"] == binding["numeric_profile"]
			&& trial["journal_id"] == intent.id()?
			&& trial["intent_sha256"] == intent.sha()?
			&& trial["native_fixed_b"] == *binding
			&& execution_pin["sha256"] == binding["native_execution_record_sha256"]
			&& certificate_pin["sha256"] == binding["certificate_sha256"]
			&& execution["complete"] == true
			&& execution["method"] == arm.expected_method
			&& certificate["numeric_profile"] == binding["numeric_profile"],
		"research barrier native claim/trial/evidence chain differs"
	);
	require_absent(
		journal,
		&[
			"renewal-candidate-outcome.json",
			"renewal-inverse-intent.json",
			"renewal-inverse-outcome.json",
			"renewal-q147-complete.json",
			"renewal-q147-recovery.json",
			"renewal-q147-unknown.json",
		],
	)
	.await?;
	ensure!(
		!artifact::exists(root, &intent.artifact_id(true)?).await?,
		"research barrier inverse already published"
	);
	let (saved_intent, intent_pin) = record(journal, "renewal-q147-intent.json").await?;
	let (saved_seal, seal_pin) = record(journal, "renewal-q147-seal.json").await?;
	let (reservation, reservation_pin) =
		record(journal, "renewal-inverse-reservation.json").await?;
	let (publication, publication_pin) = record(journal, "renewal-candidate-intent.json").await?;
	ensure!(
		saved_intent == serde_json::to_value(intent)?
			&& saved_seal == seal(intent)?
			&& publication["schema"] == "hepta.renewal.q147.publication-intent.v1"
			&& publication["journal_id"] == intent.id()?
			&& publication["intent_sha256"] == intent.sha()?
			&& publication["artifact_id"] == intent.artifact_id(false)?
			&& publication["target_sha256"] == intent.target(false)?
			&& publication["inverse"] == false,
		"research barrier byte journal chain differs"
	);
	let original = artifact::original_backup(root, journal, intent).await?;
	let candidate = artifact::present(root, intent, false)
		.await?
		.context("research barrier published candidate missing")?;
	model::relation(intent, &original, &candidate)?;
	let receipt = json!({
		"schema":"hepta.research.fixed-b-publication-barrier-hit.v1",
		"phase":"candidate-renamed-and-root-fsynced-before-outcome",
		"execution_id":arm.execution_id,"nonce_sha256":arm.nonce_sha256,
		"arm":{"bytes":config_raw.len(),"sha256":expected_config},
		"process_id":std::process::id(),
		"state_dir_sha256":digest(state.as_os_str().as_encoded_bytes()),
		"barrier_source_sha256":source_sha256(),
		"registered_source_sha256":compiler::implementation(),
		"method":arm.expected_method,"math_source_sha256":arm.expected_math_source_sha256,
		"attempt_id":arm.expected_attempt_id,
		"journal_id":intent.id()?,"intent_sha256":intent.sha()?,
		"authority_sha256":digest(&serde_json::to_vec(&intent.authority)?),
		"native_records":{"claim":claim_pin,"trial":trial_pin,
			"execution":execution_pin,"certificate":certificate_pin},
		"byte_records":{"intent":intent_pin,"seal":seal_pin,
			"inverse_reservation":reservation_pin,"candidate_intent":publication_pin},
		"inverse_reservation":reservation,
		"original_gzip":{"bytes":original.len(),"sha256":digest(&original)},
		"candidate_gzip":{"bytes":candidate.len(),"sha256":digest(&candidate)},
		"candidate_artifact_id":intent.artifact_id(false)?,
		"inverse_artifact_id":intent.artifact_id(true)?,
		"native_order":{"inverse_file_directory_and_root_fsync_completed":true,
			"candidate_file_and_stage_fsync_completed":true,
			"candidate_exclusive_rename_completed":true,
			"candidate_root_fsync_completed":true,
			"candidate_outcome_absent":true,"inverse_publication_absent":true,
			"completion_recovery_and_unknown_absent":true},
		"observer":{"native_records_read":4,"byte_records_read":4,
			"whole_original_and_candidate_verified":true,
			"additional_byte_relation_checks":1,"new_model_or_solver_calls":0},
		"hold":"no return after marker write attempt, including marker I/O failure",
		"marker_own_fsync_attested_by_marker_content":false,
		"source_commitment_not_full_executable_attestation":true,
		"controller_pidfd_executable_and_http_authority_checks_still_required":true,
		"production_permission":false,"old_release_4d51_qualified":false,
		"quality_verified":false,"power_loss_recovery_proved":false
	});
	let raw = serde_json::to_vec(&receipt)?;
	ensure!(raw.len() <= RECEIPT_CAP, "research barrier receipt cap");
	// All fallible admission happens before this point. Never propagate a write
	// error back to the publisher after any marker bytes could become visible.
	hold_after_marker_attempt(write_record(&directory, MARKER, &raw)).await
}

#[cfg(test)]
#[path = "weight_artifact_renewal_fixed_b_barrier_tests.rs"]
mod tests;
