// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! SOURCE-ONLY fixed research transaction: R3 -> saved R1 -> value gate -> inverse.
//! One retained owner task spans both stages. All native calls and replay barriers
//! remain in the original operate/validate_owned/restore_owned implementations.
//! The inverse creates another immutable artifact; no live pointer is installed.

use super::*;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TransactionRequest {
	pub request_id: String,
	pub patch: PatchRequest,
	pub value_contract_path: String,
	pub value_contract_sha256: String,
}

pub(super) fn child_key(request_id: &str, phase: &str) -> String {
	digest(format!("gzip-f64-real24-transaction:{phase}:{request_id}").as_bytes())
}

pub(super) async fn execute(
	p: TransactionRequest,
	roots: &[PathBuf],
	state: &Path,
	kernel: &InstalledKernel,
) -> Result<Value> {
	if !super::super::super::weight_config::valid_sha256(&p.request_id)
		|| !super::super::super::weight_config::valid_sha256(&p.value_contract_sha256)
		|| !super::super::super::weight_config::absolute_normal_path(&p.value_contract_path)
		|| p.value_contract_path.len() > 4096
		|| p.patch.request_id != child_key(&p.request_id, "forward")
		|| p.patch.expected_source_sha256
			!= "90bfccc4a25c7facf56fa960f6cd613ee994602a7ed7cc97b3e9ec8ea80b1aff"
		|| p.patch.expected_target_sha256
			!= "fcfcab250494f24bdbf63d086aa6b8246ac35e13f4978cfb432eb033feb29348"
		|| p.patch.problem_sha256
			!= "f5bc58a5959ea82b20a766c6ed68a58dd047f029dec7a9feb65ee863a8799cef"
	{
		bail!("real24 research transaction requires the original fixed models and distinct stable child keys");
	}
	validate_request(&p.patch)?;
	let root = store_root(state).await?;
	let binding = json!({
		"schema":"hepta.weight.gzip-f64-real24-transaction-request.v1",
		"request":p, "roots":roots, "state":state,
		"owner":owner_identity(state,kernel)?, "implementation":implementation(),
		"kernel":kernel.identity()
	});
	let request_digest = digest(&serde_json::to_vec(&binding)?);
	let journal = {
		let _lock = lock_store(&root).await?;
		let journal = cohort::journal_directory(state, &p.request_id).await?;
		put_json(&journal, "request.json", &binding).await?;
		journal
	};
	// Re-entering operate uses its durable original outcome. An intent without a
	// return is UNKNOWN and cannot turn into a repeated native call here.
	let forward = operate(
		Operation {
			request: p.patch.clone(),
			parent_artifact_id: None,
			generation: 0,
			direction: 0,
			original_r3_sha256: p.patch.expected_source_sha256.clone(),
		},
		roots, state, kernel, None,
	).await?;
	let artifact_id = forward["subject"]["artifact_id"]
		.as_str().context("completed forward artifact id")?.to_owned();
	{
		let _lock = lock_store(&root).await?;
		put_json(&journal, "forward.subject.json", &json!({
			"request_digest":request_digest, "subject":forward["subject"]
		})).await?;
	}
	let validation_key = child_key(&p.request_id, "value-validation");
	let validated = validate_owned(
		ValidateRequest {
			request_id: validation_key.clone(),
			artifact_id: artifact_id.clone(),
			gate: AcceptanceGate::SavedRawMassRootLoss {
				contract_path: p.value_contract_path.clone(),
				contract_sha256: p.value_contract_sha256.clone(),
			},
		},
		roots, state, kernel,
	).await?;
	let outcome = &validated["outcome"];
	if outcome["accepted_research_evidence"] != false
		|| outcome["recovery_complete"] != true
		|| outcome["gate"]["passed"] != false
	{
		bail!("fixed real24 loss transaction cannot complete without a rejected gate and inverse");
	}
	let restored_id = outcome["restored_artifact_id"]
		.as_str().context("value rejection has no restored artifact")?;
	let _lock = lock_store(&root).await?;
	let (original_forward, _) = read_artifact(&root, &artifact_id).await?;
	let (inverse, restored_bytes) = read_artifact(&root, restored_id).await?;
	let exact_original = codec::decode_hex(&original_forward.source_gzip_hex, codec::MAX_GZIP_BYTES)?;
	if restored_bytes != exact_original
		|| inverse.operation.parent_artifact_id.as_deref() != Some(artifact_id.as_str())
		|| inverse.operation.generation != 1 || inverse.operation.direction != 1
		|| inverse.operation.request.expected_target_sha256 != p.patch.expected_source_sha256
		|| inverse.operation.request.expected_target_head_sha256 != p.patch.expected_source_head_sha256
		|| inverse.owner_sha256 != original_forward.owner_sha256
		|| inverse.implementation_sha256 != original_forward.implementation_sha256
		|| inverse.kernel != original_forward.kernel
	{
		bail!("real24 inverse did not restore the complete original gzip under the same owner lineage");
	}
	let completed_value = outcome["gate"]["evidence"]["completed_saved_value_evidence"] == true
		&& outcome["gate"]["evidence"]["value_rejection"] == true;
	let result = json!({
		"schema":"hepta.weight.gzip-f64-real24-transaction-outcome.v1",
		"request_digest":request_digest, "transaction_request_id":p.request_id,
		"forward_request_id":p.patch.request_id, "validation_request_id":validation_key,
		"forward_subject":forward["subject"], "validation_outcome":outcome,
		"saved_value_status":if completed_value {"KNOWN_STRICT_COMMON_LAW_ROOT_LOSS"}
			else {"UNKNOWN_OR_INVALID_SAVED_EVIDENCE"},
		"complete_original_gzip_restored":true, "source_gzip_sha256":digest(&restored_bytes),
		"restored_artifact_id":restored_id, "failed_candidate_preserved":true,
		"native_forward_source_generation":0, "native_inverse_source_generation":1,
		"one_retained_owner_transaction":true, "new_native_value_calls":0,
		"new_Actor_DP_training_or_candidate_selection_calls":0,
		"source_modified":false, "incumbent_pointer_modified":false,
		"model_quality_admitted":false, "NDU_quality_admitted":false,
		"production_eligible":false
	});
	// All fields above are stable on reconciliation. Invocation-specific call
	// counts stay outside this record, so a completed replay cannot rewrite it.
	let calls = forward["actual_native_patch_calls_this_invocation"].as_u64()
		.context("forward actual native call count")?
		.checked_add(validated["actual_native_patch_calls_this_invocation"].as_u64()
			.context("inverse actual native call count")?)
		.context("actual native count overflow")?;
	if calls > 2 {
		bail!("research transaction exceeded one forward plus one inverse");
	}
	put_json(&journal, "outcome.json", &result).await?;
	Ok(json!({"outcome":result, "actual_native_patch_calls_this_invocation":calls,
		"journal_path":journal, "value_evidence_replayed_numerically":false}))
}
