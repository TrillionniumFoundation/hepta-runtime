// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Versioned exact-proof consumption inside the existing immutable cohort owner.
//! A proof certifies one frozen mathematical problem, never model adoption.
use super::*;
use rmcp::schemars;

#[path = "weight_q147_kkt_data.rs"]
mod data;
#[path = "weight_q147_kkt_kernel.rs"]
mod kernel;
#[cfg(test)]
#[path = "weight_q147_kkt_tests.rs"]
mod tests;

pub use kernel::Installation;
pub use super::saved_head::Generation;

const REQUEST_SCHEMA: &str = "hepta.weight.q147-kkt-proof-request.v1";
const RESULT_SCHEMA: &str = "hepta.weight.q147-kkt-proof-result.v1";

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VerifyParams {
    pub schema: String,
    pub request_id: String,
    pub parent: Generation,
    pub candidate: Generation,
    pub expected_parent_identity_sha256: String,
    pub expected_candidate_identity_sha256: String,
    pub expected_profile_sha256: String,
    pub expected_problem_sha256: String,
    pub expected_witness_sha256: String,
    pub expected_qualification_sha256: String,
    /// Zero through five. All five actual proof buffers must fit before work starts.
    pub maximum_native_calls: u8,
}

fn validate(params: &VerifyParams) -> Result<()> {
    let valid = crate::mcp::weight_config::valid_sha256;
    if params.schema != REQUEST_SCHEMA || usize::from(params.maximum_native_calls) > data::CALLS
        || !super::valid_id(&params.parent.artifact_id)
        || !super::valid_id(&params.candidate.artifact_id)
        || params.parent.artifact_id == params.candidate.artifact_id
        || [
            &params.request_id, &params.parent.request_id, &params.candidate.request_id,
            &params.parent.checkpoint_sha256, &params.candidate.checkpoint_sha256,
            &params.expected_parent_identity_sha256, &params.expected_candidate_identity_sha256,
            &params.expected_profile_sha256, &params.expected_problem_sha256,
            &params.expected_witness_sha256, &params.expected_qualification_sha256,
        ].iter().any(|value| !valid(value))
        || params.parent.checkpoint_sha256 != data::BP4_SHA
        || params.candidate.checkpoint_sha256 != data::D_SHA
        || params.expected_problem_sha256 != data::problem_sha()
        || params.expected_witness_sha256 != data::witness_sha()
        || params.expected_qualification_sha256 != kernel::QUALIFICATION_SHA
    {
        bail!("Q147 KKT version, generation, fixed problem or native call bound rejected");
    }
    Ok(())
}

fn require_budget(limit: u8) -> Result<()> {
    if usize::from(limit) != data::CALLS {
        bail!("Q147 KKT native budget must cover the complete five-call proof");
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

// Stored provenance and the mathematical problem have separate digest domains.
// These are exact recorded commitments, not a new authenticity attestation.
fn recorded_identity(identity: &Identity) -> String {
    let mut hash = Sha256::new();
    hash.update(b"hepta.weight.cohort-identity.v1\0");
    for value in [
        &identity.code_sha256, &identity.tensor_map_sha256, &identity.data_manifest_sha256,
        &identity.objective_sha256, &identity.dependency_manifest_sha256,
    ] {
        hash.update(value.as_bytes());
    }
    hex(&hash.finalize())
}

fn bind_generations(params: &VerifyParams, parent: &EvaluationSubject, candidate: &EvaluationSubject) -> Result<()> {
    if generation(parent) != params.parent || generation(candidate) != params.candidate
        || parent.production_eligible || candidate.production_eligible
        || parent.source_size_bytes != 17592 || candidate.source_size_bytes != 17592
        || candidate.source_sha256 != parent.target_sha256 || candidate.restoration_of.is_some()
        || recorded_identity(&parent.identity) != params.expected_parent_identity_sha256
        || recorded_identity(&candidate.identity) != params.expected_candidate_identity_sha256
    {
        bail!("Q147 KKT owned generation, lineage or recorded provenance identity mismatch");
    }
    Ok(())
}

fn narrow_members(members: &[Member]) -> Result<()> {
    if members.is_empty() || members.len() > 2 {
        bail!("Q147 KKT requires only the frozen Q147 edit members");
    }
    for member in members {
        let limit = match member.tensor_name.as_str() {
            "network.w2" => 144, "network.b2" => 3,
            _ => bail!("Q147 KKT edit is outside Q147"),
        };
        if member.edits.iter().any(|edit|
            edit.index >= limit || edit.expected_hex.len() != 8 || edit.replacement_hex.len() != 8)
        {
            bail!("Q147 KKT edit crosses fixed body/B or F32 storage");
        }
    }
    Ok(())
}

fn implementation_sha() -> String {
    let mut hash = Sha256::new();
    for source in [
        include_str!("weight_q147_kkt.rs"), include_str!("weight_q147_kkt_data.rs"),
        include_str!("weight_q147_kkt_kernel.rs"), include_str!("weight_q147_kkt_problem.json"),
        include_str!("weight_q147_kkt_witness.json"), include_str!("weight_artifact_cohort.rs"),
        include_str!("weight_artifact_hia_patch.rs"),
    ] {
        hash.update((source.len() as u64).to_le_bytes());
        hash.update(source.as_bytes());
    }
    hex(&hash.finalize())
}

fn request_identity(params: &VerifyParams, installation: &Installation, state: &Path) -> Result<(String, Vec<u8>)> {
    let raw = serde_json::to_vec(&json!({
        "schema":"hepta.weight.q147-kkt-owner-request.v1","request":params,
        "installation":installation,"state_directory":state,
        "implementation_sha256":implementation_sha(),
        "implementation_hash_scope":"seven_enumerated_consumer_and_owner_files_not_full_build_closure",
        "proof_does_not_change_historical_planning_or_quality":true
    }))?;
    Ok((digest(&raw), raw))
}

async fn record(journal: &Path, name: &str, value: &Value) -> Result<()> {
    let raw = serde_json::to_vec(value)?;
    if raw.len() as u64 > MAX_MANIFEST_BYTES {
        bail!("Q147 KKT record exceeds the existing manifest bound");
    }
    write_record(journal, name, &raw).await
}

async fn read_record(journal: &Path, name: &str) -> Result<Option<Value>> {
    let path = journal.join(name);
    if !tokio::fs::try_exists(&path).await? { return Ok(None); }
    let raw = crate::mcp::rea_files::read_private_bounded(
        &path, &[journal.to_owned()], MAX_MANIFEST_BYTES
    ).await?;
    Ok(Some(crate::mcp::rea_evidence::parse_unique_json(&raw)?))
}

async fn checkpoint_from_owner(id: &str, expected: &str, state: &Path) -> Result<Vec<u8>> {
    let (mut file, before, committed) = open_pinned(id, state).await?;
    if committed != expected || before.len() != 17592 {
        bail!("Q147 KKT complete owned checkpoint identity mismatch");
    }
    let mut bytes = vec![0; 17592];
    file.read_exact(&mut bytes).await?;
    unchanged(&before, &file.metadata().await?)?;
    if digest(&bytes) != expected {
        bail!("Q147 KKT owned checkpoint changed during complete capture");
    }
    Ok(bytes)
}

fn inverse_key(request_digest: &str) -> String {
    digest(format!("hepta.q147-kkt.inverse.v1:{request_digest}").as_bytes())
}

fn bind_receipt(value: &Value, spec: &data::WireSpec) -> Result<()> {
    if value["role"] != "q147_kkt" || value["passed"] != true || value["status"] != 0 || value["status_hex"] != "0000000000000000"
        || value["input_sha256"] != spec.sha256 || value["output_sha256"] != spec.expected_output_sha256
        || value["input_bytes"] != spec.bytes || value["output_bytes"] != data::OUTPUT_BYTES
        || value["input_unchanged"] != true || value["canaries_unchanged"] != true
        || value["mxcsr_before"].as_u64().filter(|word| *word <= u64::from(u32::MAX)).is_none()
        || value["mxcsr_before"] != value["mxcsr_after_native"]
        || value["mxcsr_before"] != value["mxcsr_after_host_restore"]
    {
        bail!("Q147 KKT native receipt differs from complete qualified output or guards");
    }
    Ok(())
}

async fn call_progress(journal: &Path, request_digest: &str, complete: bool) -> Result<(usize, usize)> {
    let specs = data::fixed_specs()?;
    let mut directory = tokio::fs::read_dir(journal).await?;
    let mut entries = 0usize;
    while let Some(entry) = directory.next_entry().await? {
        entries += 1;
        if entries > 32 { bail!("Q147 KKT journal record bound exceeded"); }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("call-") && !specs.iter().any(|spec|
            name == format!("call-{}.started.json", spec.ordinal)
                || name == format!("call-{}.returned.json", spec.ordinal))
        {
            bail!("Q147 KKT journal contains an unowned native ordinal");
        }
    }
    let mut started = 0usize;
    let mut returned = 0usize;
    let mut gap = false;
    for spec in &specs {
        let intent = read_record(journal, &format!("call-{}.started.json", spec.ordinal)).await?;
        let result = read_record(journal, &format!("call-{}.returned.json", spec.ordinal)).await?;
        if let Some(intent) = intent {
            if gap || intent["request_digest"] != request_digest
                || intent["spec"] != serde_json::to_value(spec)?
            {
                bail!("Q147 KKT call intent changed identity or skipped an ordinal");
            }
            started += 1;
            if let Some(result) = result {
                if result["request_digest"] != request_digest || result["ordinal"] != spec.ordinal {
                    bail!("Q147 KKT returned call changed request identity or ordinal");
                }
                if complete { bind_receipt(&result["receipt"], spec)?; }
                returned += 1;
            } else {
                gap = true;
            }
        } else {
            if result.is_some() { bail!("Q147 KKT returned call has no intent"); }
            gap = true;
        }
    }
    if complete && (started != data::CALLS || returned != data::CALLS) {
        bail!("Q147 KKT certificate lacks the complete five-call chain");
    }
    Ok((started, returned))
}

fn bind_certificate(certificate: &Value, params: &VerifyParams, request_digest: &str) -> Result<()> {
    let specs = data::fixed_specs()?;
    let inputs: Vec<_> = specs.iter().map(|spec| spec.sha256.as_str()).collect();
    let outputs: Vec<_> = specs.iter().map(|spec| spec.expected_output_sha256.as_str()).collect();
    if certificate["schema"] != "hepta.weight.q147-kkt-certificate.v1"
        || certificate["request_digest"] != request_digest
        || certificate["parent_generation"] != serde_json::to_value(&params.parent)?
        || certificate["candidate_generation"] != serde_json::to_value(&params.candidate)?
        || certificate["parent_recorded_identity_sha256"] != params.expected_parent_identity_sha256
        || certificate["candidate_recorded_identity_sha256"] != params.expected_candidate_identity_sha256
        || certificate["profile_sha256"] != params.expected_profile_sha256
        || certificate["problem_sha256"] != params.expected_problem_sha256
        || certificate["witness_sha256"] != params.expected_witness_sha256
        || certificate["qualification_sha256"] != params.expected_qualification_sha256
        || certificate["qualification_protocol_sha256"] != kernel::QUALIFICATION_PROTOCOL_SHA
        || certificate["kernel_sha256"] != kernel::KERNEL_SHA
        || certificate["hia_source_sha256"] != kernel::HIA_SOURCE_SHA
        || certificate["implementation_sha256"] != implementation_sha()
        || certificate["problem"] != data::problem()?
        || certificate["native_input_sha256"] != serde_json::to_value(inputs)?
        || certificate["native_output_sha256"] != serde_json::to_value(outputs)?
        || certificate["coverage"] != data::counts()
        || certificate["native_calls"] != data::CALLS
        || certificate["continuous_frozen_inner_KKT_verified"] != true
        || certificate["exact_RN32_to_candidate_verified"] != true
        || certificate["historical_D_planning_gate"] != false
        || certificate["quality_admission"] != false || certificate["production_admission"] != false
        || certificate["new_Actor"] != 0 || certificate["new_DP"] != 0
        || certificate["new_optimizer"] != 0 || certificate["new_host_KKT_oracle"] != 0
        || !certificate["inputs_receipt_sha256"].as_str().is_some_and(crate::mcp::weight_config::valid_sha256)
        || !certificate["kernel_identity_sha256"].as_str().is_some_and(crate::mcp::weight_config::valid_sha256)
        || certificate["scope"] != "frozen_continuous_inner_KKT_and_RN32_only"
    {
        bail!("Q147 KKT certificate changed generation, problem, evidence or admission scope");
    }
    Ok(())
}

async fn run_native(params: &VerifyParams, installation: &Installation, state: &Path,
    journal: &Path, request_digest: &str) -> Result<Value>
{
    require_budget(params.maximum_native_calls)?;
    let parent = checkpoint_from_owner(
        &params.parent.artifact_id, &params.parent.checkpoint_sha256, state).await?;
    let candidate = checkpoint_from_owner(
        &params.candidate.artifact_id, &params.candidate.checkpoint_sha256, state).await?;
    let root = installation.qualification_root.clone();
    let prepared = tokio::task::spawn_blocking(move || data::prepare(root, parent, candidate))
        .await.context("KKT complete input capture did not return")??;
    record(journal, "inputs.json", &prepared.receipt).await?;
    let native = installation.clone();
    let profile = params.expected_profile_sha256.clone();
    let handle = Arc::new(tokio::task::spawn_blocking(move ||
        kernel::Kernel::load(&native, &profile))
        .await.context("KKT qualified ELF loading did not return")??);
    let kernel_identity = handle.identity();
    record(journal, "kernels.json", &kernel_identity).await?;
    for (spec, wire) in prepared.specs.iter().zip(&prepared.wires) {
        record(journal, &format!("call-{}.started.json", spec.ordinal),
            &json!({"request_digest":request_digest,"spec":spec})).await?;
        let owned_wire = wire.clone();
        let owned_spec = spec.clone();
        let owned_kernel = handle.clone();
        let output = tokio::task::spawn_blocking(move ||
            owned_kernel.run(&owned_wire, &owned_spec))
            .await.context("KKT native call did not return normally")??;
        let receipt = serde_json::to_value(&output.receipt)?;
        record(journal, &format!("call-{}.returned.json", spec.ordinal),
            &json!({"request_digest":request_digest,"ordinal":spec.ordinal,"receipt":receipt})).await?;
        bind_receipt(&receipt, spec)?;
        data::check_output(spec, &output.bytes)?;
    }
    call_progress(journal, request_digest, true).await?;
    let inputs: Vec<_> = prepared.specs.iter().map(|spec| spec.sha256.as_str()).collect();
    let outputs: Vec<_> = prepared.specs.iter().map(|spec| spec.expected_output_sha256.as_str()).collect();
    let certificate = json!({
        "schema":"hepta.weight.q147-kkt-certificate.v1",
        "request_digest":request_digest,
        "parent_generation":params.parent,"candidate_generation":params.candidate,
        "parent_recorded_identity_sha256":params.expected_parent_identity_sha256,
        "candidate_recorded_identity_sha256":params.expected_candidate_identity_sha256,
        "profile_sha256":params.expected_profile_sha256,
        "problem_sha256":data::problem_sha(),"witness_sha256":data::witness_sha(),
        "qualification_sha256":kernel::QUALIFICATION_SHA,
        "qualification_protocol_sha256":kernel::QUALIFICATION_PROTOCOL_SHA,
        "kernel_sha256":kernel::KERNEL_SHA,"hia_source_sha256":kernel::HIA_SOURCE_SHA,
        "implementation_sha256":implementation_sha(),
        "inputs_receipt_sha256":digest(&serde_json::to_vec(&prepared.receipt)?),
        "kernel_identity_sha256":digest(&serde_json::to_vec(&kernel_identity)?),
        "problem":data::problem()?,"native_input_sha256":inputs,"native_output_sha256":outputs,
        "coverage":data::counts(),"native_calls":data::CALLS,
        "continuous_frozen_inner_KKT_verified":true,"exact_RN32_to_candidate_verified":true,
        "scope":"frozen_continuous_inner_KKT_and_RN32_only",
        "historical_D_planning_gate":false,"quality_admission":false,"production_admission":false,
        "new_Actor":0,"new_DP":0,"new_optimizer":0,"new_host_KKT_oracle":0
    });
    bind_certificate(&certificate, params, request_digest)?;
    Ok(certificate)
}

fn bind_outcome(outcome: &Value, params: &VerifyParams, request_digest: &str) -> Result<()> {
    if outcome["schema"] != RESULT_SCHEMA || outcome["request_digest"] != request_digest
        || outcome["parent_generation"] != serde_json::to_value(&params.parent)?
        || outcome["candidate_generation"] != serde_json::to_value(&params.candidate)?
        || outcome["problem_sha256"] != params.expected_problem_sha256
        || outcome["witness_sha256"] != params.expected_witness_sha256
        || outcome["qualification_sha256"] != params.expected_qualification_sha256
        || outcome["historical_D_planning_gate"] != false
        || outcome["quality_admission"] != false || outcome["production_admission"] != false
        || outcome["production_incumbent_modified"] != false
        || outcome["selection_scope"] != "retained_research_generation_only"
        || outcome["original_parent_preserved"] != true
        || outcome["passed"].as_bool().is_none()
        || outcome["recovery_complete"] != true
    {
        bail!("Q147 KKT retained outcome changed request, generation or admission scope");
    }
    Ok(())
}

async fn cached_outcome(outcome: Value, params: &VerifyParams, request_digest: &str,
    journal: &Path, state: &Path) -> Result<Value>
{
    bind_outcome(&outcome, params, request_digest)?;
    let selected: Generation = serde_json::from_value(outcome["selected_generation"].clone())?;
    let subject = evaluation_subject_with_state(&selected.artifact_id, state).await?;
    if generation(&subject) != selected {
        bail!("Q147 KKT retained selected generation failed full owner readback");
    }
    let passed = outcome["passed"] == true;
    let (started, returned) = call_progress(journal, request_digest, passed).await?;
    if outcome["native_call_intents"] != started || outcome["native_calls_returned"] != returned
        || outcome["unknown_native_calls_not_retried"] != (started != returned)
    {
        bail!("Q147 KKT retained native counts differ from the actual owned call chain");
    }
    if passed {
        if selected != params.candidate || outcome["restore_required"] != false {
            bail!("Q147 KKT successful receipt changed its candidate");
        }
        let certificate = read_record(journal, "certificate.json").await?
            .context("complete original KKT certificate")?;
        bind_certificate(&certificate, params, request_digest)?;
        if outcome["certificate"] != certificate
            || outcome["certificate_sha256"] != digest(&serde_json::to_vec(&certificate)?)
        {
            bail!("Q147 KKT cached certificate hash or full bytes changed");
        }
        let inputs = read_record(journal, "inputs.json").await?
            .context("retained complete KKT input receipt")?;
        let kernels = read_record(journal, "kernels.json").await?
            .context("retained exact KKT kernel identity")?;
        data::check_prepared_receipt(&inputs)?;
        if certificate["inputs_receipt_sha256"] != digest(&serde_json::to_vec(&inputs)?)
            || certificate["kernel_identity_sha256"] != digest(&serde_json::to_vec(&kernels)?)
            || kernels != kernel::expected_identity(&params.expected_profile_sha256)
        {
            bail!("Q147 KKT cached proof lost its input or qualified kernel identity binding");
        }
    } else {
        let restore_key = inverse_key(request_digest);
        let failure = read_record(journal, "failure.json").await?.context("retained first KKT failure")?;
        if outcome["failure"] != failure || outcome["restore_request_id"] != restore_key
            || selected.request_id != restore_key || selected.checkpoint_sha256 != params.parent.checkpoint_sha256
            || subject.restoration_of.as_deref() != Some(params.candidate.artifact_id.as_str())
            || outcome["inverse_owner_receipt"]["artifact_id"] != selected.artifact_id
            || outcome["inverse_owner_receipt"]["sha256"] != params.parent.checkpoint_sha256
        {
            bail!("Q147 KKT retained failure changed its first failure or complete parent inverse");
        }
    }
    Ok(outcome)
}

async fn restore_failure(params: &VerifyParams, state: &Path, journal: &Path,
    request_digest: &str, patch_installation: Option<hia_patch::Installation>, failure: Value) -> Result<Value>
{
    if read_record(journal, "failure.json").await?.is_none() {
        record(journal, "failure.json", &failure).await?;
    }
    let first_failure = read_record(journal, "failure.json").await?.context("retained first proof failure")?;
    let restore_request_id = inverse_key(request_digest);
    let restored = restore_with_installation(RestoreCohortParams {
        request_id: restore_request_id.clone(), artifact_id: params.candidate.artifact_id.clone(),
    }, state, patch_installation).await;
    let (started, returned) = call_progress(journal, request_digest, false).await?;
    let mut outcome = json!({
        "schema":RESULT_SCHEMA,"request_digest":request_digest,
        "parent_generation":params.parent,"candidate_generation":params.candidate,
        "problem_sha256":params.expected_problem_sha256,"witness_sha256":params.expected_witness_sha256,
        "qualification_sha256":params.expected_qualification_sha256,
        "passed":false,"failure":first_failure,"restore_request_id":restore_request_id,
        "native_call_intents":started,"native_calls_returned":returned,
        "native_count_scope":"KKT_proof_only; checkpoint_descriptor_and_patch_exports_separate",
        "unknown_native_calls_not_retried":started!=returned,
        "historical_D_planning_gate":false,"quality_admission":false,"production_admission":false,
        "production_incumbent_modified":false,"original_parent_preserved":true,
        "selection_scope":"retained_research_generation_only",
        "new_Actor":0,"new_DP":0,"new_optimizer":0,"new_host_KKT_oracle":0
    });
    match restored {
        Ok(restored) => {
            let id = restored["artifact_id"].as_str().context("retained inverse artifact identity")?;
            let subject = evaluation_subject_with_state(id, state).await?;
            if subject.target_sha256 != params.parent.checkpoint_sha256
                || subject.request_id != restore_request_id
                || subject.restoration_of.as_deref() != Some(params.candidate.artifact_id.as_str())
            {
                bail!("Q147 KKT inverse failed full parent bytes and generation verification");
            }
            outcome["recovery_complete"] = json!(true);
            outcome["selected_generation"] = serde_json::to_value(generation(&subject))?;
            outcome["inverse_owner_receipt"] = restored;
            bind_outcome(&outcome, params, request_digest)?;
            record(journal, "outcome.json", &outcome).await?;
            Ok(outcome)
        }
        Err(error) => {
            outcome["recovery_complete"] = json!(false);
            outcome["recovery_error"] = json!(error.to_string());
            outcome["selected_generation"] = serde_json::to_value(&params.parent)?;
            if read_record(journal, "first-restore-error.json").await?.is_none() {
                record(journal, "first-restore-error.json", &outcome).await?;
            }
            // Reconciliation is allowed only under this same request/inverse identity.
            Ok(outcome)
        }
    }
}

async fn verify_owned(params: VerifyParams, installation: Installation, state: PathBuf,
    patch_installation: Option<hia_patch::Installation>) -> Result<Value>
{
    let (request_digest, request_raw) = request_identity(&params, &installation, &state)?;
    let journal_key = digest(format!("hepta.q147-kkt.journal.v1:{}", params.request_id).as_bytes());
    let journal = journal_directory(&state, &journal_key).await?;
    let _journal_lock = lock_store(&journal).await?;
    write_record(&journal, "request.json", &request_raw).await?;
    let parent = evaluation_subject_with_state(&params.parent.artifact_id, &state).await?;
    let candidate = evaluation_subject_with_state(&params.candidate.artifact_id, &state).await?;
    bind_generations(&params, &parent, &candidate)?;
    let saved = read_cohort(&state.join("weight-artifacts-v1"), &params.candidate.artifact_id).await?;
    if Path::new(&saved.request.path) != parent.artifact_path.as_path() {
        bail!("KKT candidate source must be the exact retained parent artifact path");
    }
    if let Some(outcome) = read_record(&journal, "outcome.json").await? {
        return cached_outcome(outcome, &params, &request_digest, &journal, &state).await;
    }
    if read_record(&journal, "started.json").await?.is_some() {
        return restore_failure(&params, &state, &journal, &request_digest, patch_installation,
            json!({"reason":"interrupted retained proof; native work is not repeated",
                "historical_execution_unknown":true})).await;
    }
    record(&journal, "started.json", &json!({
        "request_digest":request_digest,"parent_generation":params.parent,
        "candidate_generation":params.candidate,"problem_sha256":params.expected_problem_sha256,
        "witness_sha256":params.expected_witness_sha256,
        "rollback_uses_original_cohort_owner":true
    })).await?;
    let attempt = async {
        narrow_members(&saved.request.members)?;
        let certificate = run_native(&params, &installation, &state, &journal, &request_digest).await?;
        let parent_after = evaluation_subject_with_state(&params.parent.artifact_id, &state).await?;
        let candidate_after = evaluation_subject_with_state(&params.candidate.artifact_id, &state).await?;
        bind_generations(&params, &parent_after, &candidate_after)?;
        bind_certificate(&certificate, &params, &request_digest)?;
        let (started, returned) = call_progress(&journal, &request_digest, true).await?;
        record(&journal, "certificate.json", &certificate).await?;
        let outcome = json!({
            "schema":RESULT_SCHEMA,"request_digest":request_digest,"passed":true,
            "parent_generation":params.parent,"candidate_generation":params.candidate,
            "selected_generation":params.candidate,
            "problem_sha256":params.expected_problem_sha256,"witness_sha256":params.expected_witness_sha256,
            "qualification_sha256":params.expected_qualification_sha256,
            "certificate_sha256":digest(&serde_json::to_vec(&certificate)?),"certificate":certificate,
            "native_call_intents":started,"native_calls_returned":returned,
            "native_count_scope":"KKT_proof_only; checkpoint_descriptor_and_patch_exports_separate",
            "unknown_native_calls_not_retried":false,"restore_required":false,"recovery_complete":true,
            "historical_D_planning_gate":false,"quality_admission":false,"production_admission":false,
            "production_incumbent_modified":false,"original_parent_preserved":true,
            "selection_scope":"retained_research_generation_only"
        });
        bind_outcome(&outcome, &params, &request_digest)?;
        record(&journal, "outcome.json", &outcome).await?;
        Ok::<Value, anyhow::Error>(outcome)
    }.await;
    match attempt {
        Ok(outcome) => Ok(outcome),
        Err(error) => restore_failure(&params, &state, &journal, &request_digest, patch_installation,
            json!({"reason":error.to_string(),"native_execution_uncertainty_is_recorded_by_call_chain":true})).await,
    }
}

pub async fn verify(params: VerifyParams) -> Result<String> {
    validate(&params)?;
    let config = crate::mcp::runtime::runtime_config()?;
    let installation = config.weight_q147_kkt_hia.clone()
        .context("Q147 KKT research installation is disabled")?;
    installation.validate()?;
    if params.expected_profile_sha256 != installation.profile_sha256 {
        bail!("asserted Q147 KKT profile differs from operator installation");
    }
    let state = config.state_dir.clone();
    let patch_installation = config.weight_cohort_hia.clone();
    let guards = owner_guards().await?;
    let operation = async move { verify_owned(params, installation, state, patch_installation).await };
    let result = tokio::time::timeout(Duration::from_secs(120), retained_transaction(guards, operation))
        .await.context("Q147 KKT response cutoff; retained owner continues; reconcile only this request identity")??;
    Ok(serde_json::to_string(&result)?)
}
