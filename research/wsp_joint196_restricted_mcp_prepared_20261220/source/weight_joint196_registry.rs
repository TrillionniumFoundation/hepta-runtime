// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Operator-pinned registry for the already-qualified Joint196 host planner.
//! These types are not MCP parameters. No tool can register or alter evidence.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use super::weight_joint196_plan::{self as plan, ApprovedEvidence, PlanParams, PreparedPlan, RowFamily};
use super::weight_joint196_linear::{self as linear, BatchReceipt, LinearRow};

pub(crate) const REGISTRY_CAP: u64 = 4 * 1024 * 1024;
pub(crate) const PLAN_CAP: u64 = 128 * 1024;
pub(crate) const RESULT_CAP: u64 = 16 * 1024 * 1024;
pub(crate) const TERMINAL_CAP: u64 = 128 * 1024;
pub(crate) const ROWS_CAP: u64 = 4 * 1024 * 1024;
pub(crate) const SUBJECT_CAP: u64 = 65536;

pub(crate) fn sha(raw: &[u8]) -> String {
    Sha256::digest(raw).iter().map(|byte| format!("{byte:02x}")).collect()
}
pub(crate) fn digest(value: &str) -> Result<()> {
    if value.len() != 64 || !value.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
        bail!("canonical lowercase SHA256 required");
    }
    Ok(())
}
pub(crate) fn key(value: &str) -> Result<()> {
    if value.is_empty() || value.len() > 96
        || !value.bytes().all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c)) {
        bail!("bounded registry key required");
    }
    Ok(())
}
pub(crate) fn absolute(path: &Path) -> Result<()> {
    let text = path.to_str().context("operator path must be UTF-8")?;
    if !path.is_absolute() || text.len() > 4096 || text.contains(['\0', '\r', '\n'])
        || path.components().any(|c| matches!(c, Component::ParentDir)) {
        bail!("bounded absolute operator path without traversal required");
    }
    Ok(())
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FilePin {
    pub path: PathBuf,
    pub bytes: u64,
    pub sha256: String,
}
impl FilePin {
    fn validate(&self, cap: u64) -> Result<()> {
        absolute(&self.path)?;
        digest(&self.sha256)?;
        if self.bytes == 0 || self.bytes > cap { bail!("registered file size exceeds fixed role cap"); }
        Ok(())
    }
    pub(crate) async fn read(&self, roots: &[PathBuf], cap: u64) -> Result<Vec<u8>> {
        self.validate(cap)?;
        // Reuse descriptor-relative roots, no-symlink checks and original
        // same-open-fd metadata checks. Hash pins bind captured bytes.
        let raw = super::rea_files::read_private_bounded(&self.path, roots, cap).await?;
        if raw.len() as u64 != self.bytes || sha(&raw) != self.sha256 {
            bail!("operator-registered file bytes changed");
        }
        Ok(raw)
    }
}

/// Deserializable only as part of the fixed operator registry, never as a
/// JsonSchema tool parameter. The original ApprovedEvidence is not modified.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EvidenceRecord {
    pub key: String,
    pub result_sha256: String,
    pub source_baseline_sha256: String,
    pub target_candidate_sha256: String,
    pub design_sha256: String,
    pub fixed_upstream_sha256: String,
    pub fixed_belief_sha256: String,
    pub evaluator_sha256: String,
    pub owner_terminal_sha256: String,
    pub record_scope: String,
    pub evaluated_world_manifest_sha256: String,
    pub transition_law_contract_sha256: String,
    pub evaluated_worlds: u64,
    pub evaluated_states: u64,
    pub exposed_finite_design_only: bool,
}
impl EvidenceRecord {
    fn approved(&self) -> ApprovedEvidence {
        ApprovedEvidence {
            key: self.key.clone(), result_sha256: self.result_sha256.clone(),
            source_baseline_sha256: self.source_baseline_sha256.clone(),
            target_candidate_sha256: self.target_candidate_sha256.clone(),
            design_sha256: self.design_sha256.clone(),
            fixed_upstream_sha256: self.fixed_upstream_sha256.clone(),
            fixed_belief_sha256: self.fixed_belief_sha256.clone(),
            evaluator_sha256: self.evaluator_sha256.clone(),
            owner_terminal_sha256: self.owner_terminal_sha256.clone(),
            record_scope: self.record_scope.clone(),
            evaluated_world_manifest_sha256: self.evaluated_world_manifest_sha256.clone(),
            transition_law_contract_sha256: self.transition_law_contract_sha256.clone(),
            evaluated_worlds: self.evaluated_worlds, evaluated_states: self.evaluated_states,
            exposed_finite_design_only: self.exposed_finite_design_only,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LinearRegistration {
    pub batch_key: String,
    pub file: FilePin,
    pub family: RowFamily,
    pub family_manifest_sha256: String,
    pub compiler_sha256: String,
    pub arithmetic_contract_sha256: String,
    pub first_row: u64,
    pub rows: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PlanRegistration {
    pub plan_key: String,
    pub request: FilePin,
    pub expected_plan_sha256: String,
    pub saved_result: FilePin,
    pub owner_terminal: FilePin,
    pub evidence: EvidenceRecord,
    pub linear_batches: Vec<LinearRegistration>,
    /// Exact original owner subject already reviewed and pinned by operator.
    /// Absence disables inverse preparation for this entry.
    pub original_owner_subject: Option<FilePin>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Registry {
    pub schema: String,
    pub registry_id: String,
    pub production_enabled: bool,
    pub quality_admission: bool,
    pub entries: Vec<PlanRegistration>,
}
impl Registry {
    pub(crate) fn parse(raw: &[u8]) -> Result<Self> {
        if raw.is_empty() || raw.len() as u64 > REGISTRY_CAP { bail!("bounded registry required"); }
        let registry: Self = serde_json::from_slice(raw)?;
        registry.validate()?;
        Ok(registry)
    }
    fn validate(&self) -> Result<()> {
        if self.schema != "hepta.weight.joint196.operator-registry.research.v1"
            || self.production_enabled || self.quality_admission
            || self.entries.is_empty() || self.entries.len() > 8 {
            bail!("nonempty research-only registry with no quality admission required");
        }
        key(&self.registry_id)?;
        let mut keys = BTreeSet::new();
        let mut total_batches = 0usize;
        for entry in &self.entries {
            key(&entry.plan_key)?;
            if !keys.insert(&entry.plan_key) { bail!("duplicate registry plan key"); }
            digest(&entry.expected_plan_sha256)?;
            entry.request.validate(PLAN_CAP)?;
            entry.saved_result.validate(RESULT_CAP)?;
            entry.owner_terminal.validate(TERMINAL_CAP)?;
            if entry.saved_result.sha256 != entry.evidence.result_sha256
                || entry.owner_terminal.sha256 != entry.evidence.owner_terminal_sha256
                || !entry.evidence.exposed_finite_design_only {
                bail!("approved evidence must bind retained result/terminal and exposed design only");
            }
            if let Some(subject) = &entry.original_owner_subject { subject.validate(SUBJECT_CAP)?; }
            if entry.linear_batches.len() > 256 { bail!("too many batches for one plan"); }
            total_batches += entry.linear_batches.len();
            if total_batches > 1024 { bail!("bounded total registry batches required"); }
            let mut batches = BTreeSet::new();
            for batch in &entry.linear_batches {
                key(&batch.batch_key)?;
                if !batches.insert(&batch.batch_key) { bail!("duplicate registered batch key"); }
                batch.file.validate(ROWS_CAP)?;
                for pin in [&batch.family_manifest_sha256, &batch.compiler_sha256,
                    &batch.arithmetic_contract_sha256] { digest(pin)?; }
                if batch.rows == 0 || batch.rows > 256 || batch.first_row.checked_add(batch.rows).is_none() {
                    bail!("bounded nonempty registered row span required");
                }
            }
        }
        Ok(())
    }
    pub(crate) fn entry(&self, requested_key: &str) -> Result<PlanRegistration> {
        key(requested_key)?;
        self.entries.iter().find(|p| p.plan_key == requested_key).cloned()
            .context("unknown operator-approved plan key")
    }
}

pub(crate) struct LoadedPlan {
    pub prepared: PreparedPlan,
    pub target_q: Vec<u64>,
}
pub(crate) fn prepare_bytes(entry: &PlanRegistration, request: &[u8], result: &[u8], terminal: &[u8]) -> Result<LoadedPlan> {
    for (raw, pin) in [(request, &entry.request), (result, &entry.saved_result), (terminal, &entry.owner_terminal)] {
        if raw.len() as u64 != pin.bytes || sha(raw) != pin.sha256 { bail!("captured registry file pin mismatch"); }
    }
    let params: PlanParams = serde_json::from_slice(request)?;
    let target_hex = params.target_head_le_hex.clone();
    let prepared = plan::prepare(params, &entry.evidence.approved(), result)?;
    if prepared.plan_sha256 != entry.expected_plan_sha256 { bail!("registered plan identity mismatch"); }
    // prepare already validated canonical full196 lowercase finite words.
    let target_raw = target_hex.as_bytes().chunks_exact(2).map(|pair| {
        let text = std::str::from_utf8(pair).context("validated head hexadecimal")?;
        Ok(u8::from_str_radix(text, 16)?)
    }).collect::<Result<Vec<_>>>()?;
    let target_q = target_raw[..147*8].chunks_exact(8)
        .map(|b| u64::from_le_bytes(b.try_into().expect("complete head word")))
        .collect::<Vec<_>>();
    Ok(LoadedPlan { prepared, target_q })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LinearFile {
    schema: String,
    plan_sha256: String,
    family: RowFamily,
    first_row: u64,
    rows: Vec<LinearRow>,
}
pub(crate) fn verify_registered_batch(loaded: &LoadedPlan, batch: &LinearRegistration, raw: &[u8]) -> Result<BatchReceipt> {
    if !matches!(batch.family, RowFamily::ReferenceValueComparison | RowFamily::ProtectedPathComparison
        | RowFamily::TargetActionComparison | RowFamily::QuantizationReserve) {
        bail!("this linear route does not verify Belief trust or quadratic parent radius");
    }
    if raw.len() as u64 != batch.file.bytes || sha(raw) != batch.file.sha256 { bail!("registered row file changed"); }
    let file: LinearFile = serde_json::from_slice(raw)?;
    if file.schema != "hepta.weight.joint196.registered-linear-batch.v1"
        || file.plan_sha256 != loaded.prepared.plan_sha256
        || file.family != batch.family || file.first_row != batch.first_row
        || file.rows.len() as u64 != batch.rows {
        bail!("row file is not bound to this exact registered plan and row span");
    }
    let origin = loaded.prepared.constraint_bindings.iter().find(|b| b.family == batch.family)
        .context("registered batch family is absent from the original prepared plan")?;
    if origin.manifest_sha256 != batch.family_manifest_sha256
        || origin.compiler_sha256 != batch.compiler_sha256
        || origin.arithmetic_contract_sha256 != batch.arithmetic_contract_sha256
        || batch.first_row.checked_add(batch.rows).is_none_or(|end| end > origin.rows) {
        bail!("registered row span exceeds or rebinds its declared compiler/manifest origin");
    }
    // This exact host check has no floating dot-product or caller tolerance.
    // Registry origin binding is not a recomputation of scientific provenance.
    linear::verify_batch(&loaded.target_q, &file.rows)
}
