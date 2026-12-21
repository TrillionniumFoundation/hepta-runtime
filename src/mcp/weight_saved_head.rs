// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Opt-in saved-H trial in the existing immutable cohort owner and journal.
use super::*;
use rmcp::schemars;

// Read-only projection extends this existing evaluation subtree so the original
// mutation owner's eight source inputs remain byte-identical.
#[path = "weight_artifact_evaluation.rs"]
pub mod evaluation;

#[path = "weight_saved_head_batch.rs"]
mod batch;
#[path = "weight_saved_head_data.rs"]
mod data;
#[cfg(test)]
#[path = "weight_saved_head_exact.rs"]
mod exact;
#[path = "weight_saved_head_kernel.rs"]
mod kernel;
#[path = "weight_saved_head_screen.rs"]
mod screen;

pub use kernel::Installation as NativeInstallation;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Installation {
	pub native: NativeInstallation,
	pub qualification_root: PathBuf,
}

impl Installation {
	pub(crate) fn validate(&self) -> Result<()> {
		self.native.validate()?;
		let root = self
			.qualification_root
			.to_str()
			.context("saved-head qualification root is UTF-8")?;
		if root.len() > 4096 || !crate::mcp::weight_config::absolute_normal_path(root) {
			bail!("saved-head qualification root requires a bounded absolute operator path");
		}
		Ok(())
	}
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Generation {
	pub artifact_id: String,
	pub request_id: String,
	pub checkpoint_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TrialParams {
	pub request_id: String,
	pub parent: Generation,
	pub candidate: Generation,
	pub expected_profile_sha256: String,
	pub expected_qualified_inputs_sha256: String,
	/// Predeclared complete action contract; this is never a quality gate.
	pub expected_policy_sha256: String,
	/// A bound from zero through 88 screen/head/argmax calls. Eighteen screen
	/// calls precede complete head/argmax pairs of at most 2048 rows each.
	/// Checkpoint parsers and inverse patch calls are counted separately.
	pub maximum_native_calls: u8,
}

fn validate(params: &TrialParams) -> Result<()> {
	let valid = crate::mcp::weight_config::valid_sha256;
	if usize::from(params.maximum_native_calls) > batch::MAX_CALLS
		|| !super::valid_id(&params.parent.artifact_id)
		|| !super::valid_id(&params.candidate.artifact_id)
		|| params.parent.artifact_id == params.candidate.artifact_id
		|| [
			&params.request_id,
			&params.parent.request_id,
			&params.candidate.request_id,
			&params.parent.checkpoint_sha256,
			&params.candidate.checkpoint_sha256,
			&params.expected_profile_sha256,
			&params.expected_qualified_inputs_sha256,
			&params.expected_policy_sha256,
		]
		.iter()
		.any(|v| !valid(v))
		|| params.parent.checkpoint_sha256 != data::BP4_SHA
		|| params.expected_qualified_inputs_sha256 != data::INPUTS_SHA
	{
		bail!("saved-head identity, fixed prior qualification or Gamma34/head call bound rejected");
	}
	Ok(())
}

fn generation(subject: &EvaluationSubject) -> Generation {
	Generation {
		artifact_id: subject.artifact_id.clone(),
		request_id: subject.request_id.clone(),
		checkpoint_sha256: subject.target_sha256.clone(),
	}
}

fn bind_generations(
	params: &TrialParams,
	parent: &EvaluationSubject,
	candidate: &EvaluationSubject,
) -> Result<()> {
	if generation(parent) != params.parent
		|| generation(candidate) != params.candidate
		|| parent.production_eligible
		|| candidate.production_eligible
		|| candidate.source_sha256 != parent.target_sha256
		|| candidate.restoration_of.is_some()
	{
		bail!("saved-head immutable parent/candidate generation or lineage mismatch");
	}
	Ok(())
}

fn narrow_members(members: &[Member]) -> Result<()> {
	if members.is_empty() || members.len() > 2 {
		bail!("saved-head edits require only Q147 members");
	}
	for member in members {
		let limit = match member.tensor_name.as_str() {
			"network.w2" => 144,
			"network.b2" => 3,
			_ => bail!("saved-head edit is outside Q147"),
		};
		if member
			.edits
			.iter()
			.any(|e| e.index >= limit || e.expected_hex.len() != 8 || e.replacement_hex.len() != 8)
		{
			bail!("saved-head edit crosses body/B or F32 storage boundaries");
		}
	}
	Ok(())
}

fn implementation_sha() -> String {
	let mut hash = Sha256::new();
	for bytes in [
		include_str!("weight_saved_head.rs"),
		include_str!("weight_saved_head_batch.rs"),
		include_str!("weight_saved_head_screen.rs"),
		include_str!("weight_saved_head_kernel.rs"),
		include_str!("weight_saved_head_data.rs"),
		include_str!("weight_artifact_cohort.rs"),
		include_str!("weight_artifact_hia_patch.rs"),
	] {
		hash.update((bytes.len() as u64).to_le_bytes());
		hash.update(bytes.as_bytes());
	}
	hex(&hash.finalize())
}

fn request_identity(
	params: &TrialParams,
	installation: &Installation,
) -> Result<(String, Vec<u8>)> {
	let raw = serde_json::to_vec(&json!({"schema":"hepta.weight.saved-head-trial-request.v3",
		"request":params,"installation":installation,"implementation_sha256":implementation_sha(),
		"HIA_program_slot_generation_is_not_model_generation":true}))?;
	Ok((digest(&raw), raw))
}

async fn record(journal: &Path, name: &str, value: &Value) -> Result<()> {
	let raw = serde_json::to_vec(value)?;
	if raw.len() as u64 > MAX_MANIFEST_BYTES {
		bail!("saved-head record exceeds the existing manifest cap");
	}
	write_record(journal, name, &raw).await
}

async fn read_record(journal: &Path, name: &str) -> Result<Option<Value>> {
	let path = journal.join(name);
	if !tokio::fs::try_exists(&path).await? {
		return Ok(None);
	}
	let raw = crate::mcp::rea_files::read_private_bounded(
		&path,
		&[journal.to_owned()],
		MAX_MANIFEST_BYTES,
	)
	.await?;
	Ok(Some(crate::mcp::rea_evidence::parse_unique_json(&raw)?))
}

async fn checkpoint_from_owner(id: &str, expected: &str, state: &Path) -> Result<data::Checkpoint> {
	let (mut file, before, committed) = open_pinned(id, state).await?;
	if committed != expected || before.len() != 17592 {
		bail!("saved-head complete checkpoint identity mismatch");
	}
	let directory = crate::mcp::rea_model::inspect_snapshot_directory(&mut file).await?;
	if directory["result"]["tensors"].as_array().map(Vec::len) != Some(4) {
		bail!("native tensor directory must contain four fixed tensors");
	}
	file.seek(std::io::SeekFrom::Start(0)).await?;
	let mut raw = vec![0; 17592];
	file.read_exact(&mut raw).await?;
	unchanged(&before, &file.metadata().await?)?;
	if digest(&raw) != expected {
		bail!("saved-head complete checkpoint changed during capture");
	}
	data::checkpoint(&raw)
}

async fn call_counts(journal: &Path) -> Result<(usize, usize)> {
	let mut intents = 0;
	let mut returned = 0;
	for ordinal in 0..batch::MAX_CALLS {
		intents += usize::from(
			read_record(journal, &format!("call-{ordinal}.started.json"))
				.await?
				.is_some(),
		);
		returned += usize::from(
			read_record(journal, &format!("call-{ordinal}.returned.json"))
				.await?
				.is_some(),
		);
	}
	if returned > intents {
		bail!("saved-head returned call has no retained intent");
	}
	Ok((intents, returned))
}

async fn run_native(
	params: &TrialParams,
	installation: &Installation,
	state: &Path,
	journal: &Path,
) -> Result<Value> {
	if usize::from(params.maximum_native_calls) < screen::BATCHES {
		bail!("saved-head native budget cannot cover the eighteen required native Gamma34 calls");
	}
	let parent = checkpoint_from_owner(
		&params.parent.artifact_id,
		&params.parent.checkpoint_sha256,
		state,
	)
	.await?;
	let candidate = checkpoint_from_owner(
		&params.candidate.artifact_id,
		&params.candidate.checkpoint_sha256,
		state,
	)
	.await?;
	let root = installation.qualification_root.clone();
	let inputs = tokio::task::spawn_blocking(move || data::prepare(root, parent, candidate))
		.await
		.context("saved-head input preparation failed")??;
	record(journal, "inputs.json", &inputs.receipt).await?;
	let native = installation.native.clone();
	let expected = params.expected_profile_sha256.clone();
	let kernels = Arc::new(
		tokio::task::spawn_blocking(move || kernel::Kernels::load(&native, &expected))
			.await
			.context("saved-head kernel loading failed")??,
	);
	record(journal, "kernels.json", &kernels.identity()).await?;
	let mut stable = Vec::with_capacity(data::STATES);
	for (ordinal, batch) in inputs.batches.iter().enumerate() {
		record(
			journal,
			&format!("call-{ordinal}.started.json"),
			&json!({"kind":"screen","offset":batch.offset,"rows":batch.rows,
				"input_sha256":digest(&batch.wire),"kernel_sha256":kernel::SCREEN_SHA}),
		)
		.await?;
		let wire = batch.wire.clone();
		let rows = batch.rows;
		let handle = kernels.clone();
		let output = tokio::task::spawn_blocking(move || handle.screen(&wire, rows))
			.await
			.context("Gamma34 screen did not return normally")??;
		record(
			journal,
			&format!("call-{ordinal}.returned.json"),
			&serde_json::to_value(&output.receipt)?,
		)
		.await?;
		if !output.receipt.passed {
			bail!("native Gamma34 screen refused or failed its guards");
		}
		screen::accept(batch, &output.bytes, &inputs.policy, &mut stable)?;
	}
	let mut prepared = tokio::task::spawn_blocking(move || data::finish(inputs, stable))
		.await
		.context("saved-head screened input preparation failed")??;
	record(journal, "prepared.json", &prepared.receipt).await?;

	let kernel_identity = kernels.identity();
	for index in 0..prepared.batches.len() {
		let (head_ordinal, argmax_ordinal) =
			batch::pair_ordinals(index, params.maximum_native_calls)?;
		let current = &prepared.batches[index];
		let rows = current.ids.len();
		record(
			journal,
			&format!("call-{head_ordinal}.started.json"),
			&json!({"kind":"head","batch":index,"unresolved_offset":current.offset,
				"input_sha256":digest(&current.wire),"rows":rows}),
		)
		.await?;
		let head_input = current.wire.clone();
		let handle = kernels.clone();
		let head = tokio::task::spawn_blocking(move || handle.head(&head_input, rows))
			.await
			.context("head call did not return normally")??;
		record(
			journal,
			&format!("call-{head_ordinal}.returned.json"),
			&serde_json::to_value(&head.receipt)?,
		)
		.await?;
		if !head.receipt.passed {
			bail!("native head refused or failed its guards");
		}
		record(
			journal,
			&format!("call-{argmax_ordinal}.started.json"),
			&json!({"kind":"argmax","batch":index,
				"input_sha256":digest(&head.bytes),"rows":rows}),
		)
		.await?;
		let score_input = head.bytes.clone();
		let handle = kernels.clone();
		let actions = tokio::task::spawn_blocking(move || handle.argmax(&score_input, rows))
			.await
			.context("argmax call did not return normally")??;
		record(
			journal,
			&format!("call-{argmax_ordinal}.returned.json"),
			&serde_json::to_value(&actions.receipt)?,
		)
		.await?;
		if !actions.receipt.passed {
			bail!("native argmax refused or failed its guards");
		}
		data::scatter(&mut prepared, index, &head.bytes, &actions.bytes)?;
	}
	data::complete(&prepared)?;
	let policy_sha = digest(&prepared.policy);
	let evaluated = json!({"schema":"hepta.weight.saved-head-policy.v3","policy_sha256":policy_sha,
		"policy_hex":hex(&prepared.policy),"states":data::STATES,
		"stable_reused_states":data::STATES-prepared.unresolved,"actual_native_head_rows":prepared.unresolved,
		"actual_native_screen_rows":data::STATES,"actual_native_screen_calls":screen::BATCHES,
		"actual_native_head_calls":prepared.batches.len(),
		"actual_native_argmax_calls":prepared.batches.len(),
		"head_batches_completed":prepared.next_batch,"maximum_rows_per_head_batch":kernel::MAX_ROWS,
		"stable_mask_sha256":prepared.receipt["stable_mask_sha256"],
		"host_stability_margin_comparisons":0,
		"host_first_legal_guards_on_native_head_rows":prepared.unresolved,
		"kernel_identity":kernel_identity,"new_Actor":0,"new_value_DP":0,"new_optimizer":0,
		"new_dot_oracle":0,"full_Actor_equivalence":false,"quality_admission":false});
	record(journal, "policy.json", &evaluated).await?;
	if policy_sha != params.expected_policy_sha256 {
		bail!("complete policy differs from the predeclared contract");
	}
	Ok(evaluated)
}

async fn restore_failure(
	params: &TrialParams,
	state: &Path,
	journal: &Path,
	request_digest: &str,
	patch_installation: Option<hia_patch::Installation>,
	failure: Value,
) -> Result<Value> {
	if read_record(journal, "failure.json").await?.is_none() {
		record(journal, "failure.json", &failure).await?;
	}
	let failure = read_record(journal, "failure.json")
		.await?
		.context("retained trial failure")?;
	let restore_request_id =
		digest(format!("hepta.saved-head.inverse.v1:{request_digest}").as_bytes());
	let restored = restore_with_installation(
		RestoreCohortParams {
			request_id: restore_request_id.clone(),
			artifact_id: params.candidate.artifact_id.clone(),
		},
		state,
		patch_installation,
	)
	.await;
	let (intents, returned) = call_counts(journal).await?;
	let base = json!({"schema":"hepta.weight.saved-head-trial-result.v3","request_digest":request_digest,
		"parent_generation":params.parent,"candidate_generation":params.candidate,
		"passed":false,"failure":failure,"restore_request_id":restore_request_id,
		"native_call_intents":intents,"native_calls_returned":returned,
		"native_count_scope":"screen_head_argmax_only; checkpoint_descriptor_and_patch_exports_separate",
		"unknown_native_calls_not_retried":intents!=returned,"quality_admission":false,
		"production_incumbent_modified":false,"original_parent_preserved":true,
		"new_Actor":0,"new_value_DP":0,"new_optimizer":0,"new_dot_oracle":0});
	match restored {
		Ok(restored) => {
			let id = restored["artifact_id"]
				.as_str()
				.context("inverse artifact identity")?;
			let subject = evaluation_subject_with_state(id, state).await?;
			if subject.target_sha256 != params.parent.checkpoint_sha256
				|| subject.restoration_of.as_deref() != Some(params.candidate.artifact_id.as_str())
			{
				bail!("inverse failed complete parent/generation verification");
			}
			let mut outcome = base;
			outcome["recovery_complete"] = json!(true);
			outcome["selected_generation"] = serde_json::to_value(generation(&subject))?;
			outcome["inverse_owner_receipt"] = restored;
			record(journal, "outcome.json", &outcome).await?;
			Ok(outcome)
		}
		Err(error) => {
			let mut incomplete = base;
			incomplete["recovery_complete"] = json!(false);
			incomplete["recovery_error"] = json!(error.to_string());
			incomplete["selected_generation"] = serde_json::to_value(&params.parent)?;
			// Preserve the first failure. Reconciliation may use only the same
			// inverse identity; it cannot replay any unknown native work.
			if read_record(journal, "first-restore-error.json")
				.await?
				.is_none()
			{
				record(journal, "first-restore-error.json", &incomplete).await?;
			}
			Ok(incomplete)
		}
	}
}

async fn trial_owned(
	params: TrialParams,
	installation: Installation,
	state: PathBuf,
	patch_installation: Option<hia_patch::Installation>,
) -> Result<Value> {
	let (request_digest, request_raw) = request_identity(&params, &installation)?;
	let journal_key =
		digest(format!("hepta.saved-head.journal.v1:{}", params.request_id).as_bytes());
	let journal = journal_directory(&state, &journal_key).await?;
	let _journal_lock = lock_store(&journal).await?;
	write_record(&journal, "request.json", &request_raw).await?;
	let parent = evaluation_subject_with_state(&params.parent.artifact_id, &state).await?;
	let candidate = evaluation_subject_with_state(&params.candidate.artifact_id, &state).await?;
	bind_generations(&params, &parent, &candidate)?;
	let saved = read_cohort(
		&state.join("weight-artifacts-v1"),
		&params.candidate.artifact_id,
	)
	.await?;
	if Path::new(&saved.request.path) != parent.artifact_path.as_path() {
		bail!("candidate source must be the exact retained parent artifact path");
	}
	if let Some(outcome) = read_record(&journal, "outcome.json").await? {
		if outcome["request_digest"] != request_digest {
			bail!("completed saved-head request identity conflict");
		}
		let selected: Generation = serde_json::from_value(outcome["selected_generation"].clone())?;
		if generation(&evaluation_subject_with_state(&selected.artifact_id, &state).await?)
			!= selected
		{
			bail!("completed selected generation readback mismatch");
		}
		return Ok(outcome);
	}
	if read_record(&journal, "started.json").await?.is_some() {
		return restore_failure(&params, &state, &journal, &request_digest, patch_installation,
			json!({"reason":"interrupted retained trial; native work is not repeated","historical_execution_unknown":true})).await;
	}
	record(
		&journal,
		"started.json",
		&json!({"request_digest":request_digest,
		"parent_generation":params.parent,"candidate_generation":params.candidate,
		"rollback_uses_original_cohort_owner":true}),
	)
	.await?;
	let attempt = async {
		narrow_members(&saved.request.members)?;
		let policy = run_native(&params, &installation, &state, &journal).await?;
		let after_parent =
			evaluation_subject_with_state(&params.parent.artifact_id, &state).await?;
		let after_candidate =
			evaluation_subject_with_state(&params.candidate.artifact_id, &state).await?;
		bind_generations(&params, &after_parent, &after_candidate)?;
		Ok::<Value, anyhow::Error>(policy)
	}
	.await;
	match attempt {
		Ok(policy) => {
			let (intents, returned) = call_counts(&journal).await?;
			let outcome = json!({"schema":"hepta.weight.saved-head-trial-result.v3","request_digest":request_digest,
				"passed":true,"parent_generation":params.parent,"candidate_generation":params.candidate,
				"selected_generation":params.candidate,"policy":policy,"native_call_intents":intents,
				"native_calls_returned":returned,"unknown_native_calls_not_retried":false,
				"native_count_scope":"screen_head_argmax_only; checkpoint_descriptor_and_patch_exports_separate",
				"recovery_complete":true,"restore_required":false,"quality_admission":false,
				"production_incumbent_modified":false,"original_parent_preserved":true});
			record(&journal, "outcome.json", &outcome).await?;
			Ok(outcome)
		}
		Err(error) => {
			restore_failure(
				&params,
				&state,
				&journal,
				&request_digest,
				patch_installation,
				json!({"reason":error.to_string(),"historical_execution_unknown":false}),
			)
			.await
		}
	}
}

pub async fn trial(params: TrialParams) -> Result<String> {
	validate(&params)?;
	let config = crate::mcp::runtime::runtime_config()?;
	let installation = config
		.weight_saved_head_hia
		.clone()
		.context("saved-head research installation is disabled")?;
	installation.validate()?;
	if params.expected_profile_sha256 != installation.native.profile_sha256 {
		bail!("asserted saved-head profile differs from operator installation");
	}
	let state = config.state_dir.clone();
	let patch_installation = config.weight_cohort_hia.clone();
	let guards = owner_guards().await?;
	let operation =
		async move { trial_owned(params, installation, state, patch_installation).await };
	let result = tokio::time::timeout(Duration::from_secs(120), retained_transaction(guards, operation)).await
		.context("saved-head response cutoff; retained owner continues; reconcile only this request identity")??;
	Ok(serde_json::to_string(&result)?)
}
