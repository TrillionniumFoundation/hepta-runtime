// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Pure preparation of a traceable Q147 request for the existing typed owner.
//! This module does not solve constraints, load an ELF, execute a model, publish
//! an artifact or grant quality admission. The owner rechecks gzip/head/non-Q.
//! Do not expose ApprovedEvidence through an untrusted MCP request.

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use super::weight_artifact::f64_gzip;

pub const HEAD_WORDS: usize = 196;
pub const Q_WORDS: usize = 147;
pub const FEATURES: usize = 49;
const HEAD_BYTES: usize = HEAD_WORDS * 8;
const MAG: u64 = 0x7fff_ffff_ffff_ffff;
const Q_LIMIT: u64 = 0x5f30_0000_0000_0000;

fn sha(raw: &[u8]) -> String {
    Sha256::digest(raw).iter().map(|b| format!("{b:02x}")).collect()
}
fn digest(s: &str) -> Result<()> {
    if s.len() != 64 || !s.bytes().all(|x| x.is_ascii_digit() || (b'a'..=b'f').contains(&x)) {
        bail!("exact lowercase SHA256 required");
    }
    Ok(())
}
fn token(s: &str) -> Result<()> {
    if s.is_empty() || s.len() > 128
        || !s.bytes().all(|c| c.is_ascii_alphanumeric() || b"-_./".contains(&c)) {
        bail!("bounded semantic identity token required");
    }
    Ok(())
}
fn path(s: &str) -> Result<()> {
    let p = std::path::Path::new(s);
    if s.len() > 4096 || !p.is_absolute() || s.contains(['\0', '\n', '\r'])
        || p.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
        bail!("bounded absolute owner path without traversal required");
    }
    Ok(())
}
fn exact_head(text: &str) -> Result<(Vec<u8>, Vec<u64>)> {
    if text.len() != HEAD_BYTES * 2 {
        bail!("complete little-endian 196-word binary64 head required");
    }
    let raw = text.as_bytes().chunks_exact(2).map(|pair| {
        let nibble = |b| match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            _ => bail!("canonical lowercase word bytes required"),
        };
        Ok(nibble(pair[0])? * 16 + nibble(pair[1])?)
    }).collect::<Result<Vec<_>>>()?;
    let words = raw.chunks_exact(8)
        .map(|b| u64::from_le_bytes(b.try_into().expect("exact eight-byte chunk")))
        .collect::<Vec<_>>();
    if words.iter().any(|w| (w >> 52) & 2047 == 2047)
        || words[..Q_WORDS].iter().any(|w| w & MAG > Q_LIMIT) {
        bail!("finite head and original Q147 literal magnitude bound required");
    }
    Ok((raw, words))
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RowFamily {
    ReferenceValueComparison, ProtectedPathComparison, TargetActionComparison,
    BeliefTrust, ParentRadius, QuantizationReserve,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConstraintBinding {
    pub family: RowFamily,
    pub manifest_sha256: String,
    pub compiler_sha256: String,
    pub rows: u64,
    pub input_design_sha256: String,
    /// Caller records the exact intended scope; this module does not evaluate it.
    pub arithmetic_contract_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StateWitness {
    pub state_key: String,
    pub hidden_row_sha256: String,
    pub legal_mask: u8,
    pub required_action: u8,
    pub role: String,
    pub law_manifest_sha256: String,
    pub path_evidence_sha256: String,
}
impl StateWitness {
    fn validate(&self) -> Result<()> {
        token(&self.state_key)?;
        if self.legal_mask == 0 || self.legal_mask > 63 || self.required_action > 5
            || self.legal_mask & (1 << self.required_action) == 0
            || !matches!(self.role.as_str(), "target" | "protected_path") {
            bail!("valid legal target/path action required");
        }
        for s in [&self.hidden_row_sha256, &self.law_manifest_sha256,
            &self.path_evidence_sha256] { digest(s)?; }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlanParams {
    pub schema: String,
    pub source_path: String,
    pub target_path: String,
    pub source_gzip_sha256: String,
    pub target_gzip_sha256: String,
    pub source_head_sha256: String,
    pub target_head_sha256: String,
    pub source_head_le_hex: String,
    pub target_head_le_hex: String,
    pub source_non_q_raw_sha256: String,
    pub target_non_q_raw_sha256: String,
    pub fixed_upstream_sha256: String,
    pub fixed_belief_sha256: String,
    pub design_sha256: String,
    /// Compiled constraint problem identity is distinct from the data design.
    pub problem_sha256: String,
    pub protocol_sha256: String,
    pub constraint_bindings: Vec<ConstraintBinding>,
    pub state_witnesses: Vec<StateWitness>,
    pub squared_q_step: f64_gzip::SquaredBudget,
    pub saved_value_evidence_key: String,
}

/// Operator-owned binding, constructed from an independently reviewed saved
/// receipt. A digest authenticates bytes relative to this pinned registry; it
/// does not establish mathematical truth or portability of an evaluator.
#[derive(Clone, Debug)]
pub struct ApprovedEvidence {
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
    /// This registry only binds an already exposed finite design. A saved
    /// all49/common-theta result cannot grant new-world or global promotion.
    pub exposed_finite_design_only: bool,
}
#[derive(Clone, Debug, Serialize)]
pub struct CoordinateChange {
    pub flat_head_index: usize,
    pub affine_row: usize,
    pub feature_index: usize,
    pub tensor: &'static str,
    pub tensor_row: usize,
    pub tensor_column: Option<usize>,
    pub action: &'static str,
    pub before_le_hex: String,
    pub after_le_hex: String,
}
#[derive(Serialize)]
pub struct PreparedPlan {
    pub schema: &'static str,
    pub plan_sha256: String,
    pub patch_request: f64_gzip::PatchRequest,
    pub changes: Vec<CoordinateChange>,
    pub constraint_bindings: Vec<ConstraintBinding>,
    pub state_witnesses: Vec<StateWitness>,
    pub saved_value_binding: Value,
    pub verification_boundary: Value,
}
fn bytes_hex(raw: &[u8]) -> String {
    raw.iter().map(|b| format!("{b:02x}")).collect()
}

/// Machine-readable semantic catalog. The first-passage/reset semantics are
/// explicitly absent from this endpoint-renewal checkpoint family.
pub fn catalog() -> Value {
    json!({
        "schema":"hepta.weight.joint196.semantic-catalog.v1",
        "checkpoint_schema":"joint-policy-v1",
        "public_dimensions":43,"head_dimensions":[85,48,4],
        "input_order":[{"role":"public","width":43},
            {"role":"posterior_mass","width":33},{"role":"endpoint_bank","width":9}],
        "hidden":{"width":48,"activation":"tanh","appended_bias":1,"features":49},
        "head_word_order":"row-major, 48 weights followed by that row's bias",
        "editable_rows":[{"row":0,"action":1,"name":"WAIT","range":[0,49]},
            {"row":1,"action":2,"name":"READ","range":[49,98]},
            {"row":2,"action":3,"name":"REPAIR","range":[98,147]}],
        "protected_row":{"row":3,"name":"learned belief logit","range":[147,196]},
        "terminal_scores":["STOP=0","SUBMIT0=1-2*sigmoid(belief_logit)",
            "SUBMIT1=2*sigmoid(belief_logit)-1"],
        "all_upstream_and_non_q_raw_JSON_protected":true,
        "first_passage_or_latent_reset_implemented":false,
        "saved_catalog_is_not_a_general_circuit_discovery_algorithm":true,
        "native_solver":false,"production_eligible":false
    })
}

pub fn prepare(
    p: PlanParams, approved: &ApprovedEvidence, saved_result_bytes: &[u8],
) -> Result<PreparedPlan> {
    if p.schema != "hepta.weight.joint196.traceable-plan-request.v1"
        || p.constraint_bindings.is_empty() || p.constraint_bindings.len() > 16
        || p.state_witnesses.is_empty() || p.state_witnesses.len() > 128
        || saved_result_bytes.is_empty() || saved_result_bytes.len() > 16 * 1024 * 1024 {
        bail!("bounded exact Joint196 preparation contract required");
    }
    path(&p.source_path)?; path(&p.target_path)?;
    for s in [&p.source_gzip_sha256,&p.target_gzip_sha256,&p.source_head_sha256,
        &p.target_head_sha256,&p.source_non_q_raw_sha256,&p.target_non_q_raw_sha256,
        &p.fixed_upstream_sha256,&p.fixed_belief_sha256,&p.design_sha256,&p.problem_sha256,
        &p.protocol_sha256,&approved.result_sha256,&approved.evaluator_sha256,
        &approved.owner_terminal_sha256,&approved.evaluated_world_manifest_sha256,
        &approved.transition_law_contract_sha256] { digest(s)?; }
    token(&p.saved_value_evidence_key)?;
    token(&approved.record_scope)?;
    if !approved.exposed_finite_design_only || approved.evaluated_worlds == 0
        || approved.evaluated_worlds > 1_000_000 || approved.evaluated_states == 0
        || approved.evaluated_states > 100_000_000 {
        bail!("saved evidence must identify a bounded already-exposed finite design");
    }
    for text in [&p.squared_q_step.numerator_hex,&p.squared_q_step.denominator_hex] {
        if text.is_empty() || text.len() > 2048
            || (text.len() > 1 && text.starts_with('0'))
            || !text.bytes().all(|x| x.is_ascii_digit() || (b'a'..=b'f').contains(&x)) {
            bail!("bounded canonical nonnegative exact step budget required");
        }
    }
    if p.squared_q_step.denominator_hex == "0" {
        bail!("positive exact step denominator required");
    }
    if p.source_gzip_sha256 == p.target_gzip_sha256
        || p.source_path == p.target_path
        || p.source_non_q_raw_sha256 != p.target_non_q_raw_sha256 {
        bail!("distinct immutable artifacts with identical non-Q raw commitment required");
    }
    let (before, bwords) = exact_head(&p.source_head_le_hex)?;
    let (after, awords) = exact_head(&p.target_head_le_hex)?;
    if sha(&before) != p.source_head_sha256 || sha(&after) != p.target_head_sha256
        || before[Q_WORDS*8..] != after[Q_WORDS*8..]
        || sha(&before[Q_WORDS*8..]) != p.fixed_belief_sha256 {
        bail!("full head hash or literal protected Belief49 mismatch");
    }
    if approved.key != p.saved_value_evidence_key
        || approved.source_baseline_sha256 != p.source_gzip_sha256
        || approved.target_candidate_sha256 != p.target_gzip_sha256
        || approved.design_sha256 != p.design_sha256
        || approved.fixed_upstream_sha256 != p.fixed_upstream_sha256
        || approved.fixed_belief_sha256 != p.fixed_belief_sha256
        || sha(saved_result_bytes) != approved.result_sha256 {
        bail!("operator-approved value receipt is not bound to this exact edit and design");
    }
    // Evidence binding does not parse or recompute the evaluator's claim.
    // The complete original bytes and operator-approved source/terminal pins
    // remain explicit obligations for the later acceptance policy.
    let mut families = BTreeSet::new();
    for row in &p.constraint_bindings {
        for s in [&row.manifest_sha256,&row.compiler_sha256,
            &row.input_design_sha256,&row.arithmetic_contract_sha256] { digest(s)?; }
        if row.rows == 0 || row.rows > 1_000_000
            || row.input_design_sha256 != p.design_sha256
            || !families.insert(serde_json::to_string(&row.family)?) {
            bail!("unique nonempty constraint families bound to the same design required");
        }
    }
    for required in ["reference_value_comparison","protected_path_comparison",
        "target_action_comparison","belief_trust","parent_radius"] {
        if !families.contains(&format!("\"{required}\"")) {
            bail!("complete declared reference/path/target/trust/radius families required");
        }
    }
    let mut witness_keys = BTreeSet::new();
    let mut targets = 0;
    for witness in &p.state_witnesses {
        witness.validate()?;
        if !witness_keys.insert(&witness.state_key) { bail!("duplicate state witness"); }
        targets += usize::from(witness.role == "target");
    }
    if targets != 1 { bail!("exactly one preselected target required"); }
    let mut changes = Vec::new();
    for i in 0..Q_WORDS {
        if bwords[i] == awords[i] { continue; }
        let row = i / FEATURES;
        let feature = i % FEATURES;
        changes.push(CoordinateChange {
            flat_head_index:i, affine_row:row, feature_index:feature,
            tensor:if feature == 48 { "network.b2" } else { "network.w2" },
            tensor_row:row, tensor_column:(feature < 48).then_some(feature),
            action:["WAIT","READ","REPAIR"][row],
            before_le_hex:bytes_hex(&before[i*8..i*8+8]),
            after_le_hex:bytes_hex(&after[i*8..i*8+8]),
        });
    }
    if changes.is_empty() { bail!("nonempty Q147 difference required"); }
    let value_binding = json!({
        "evidence_key":approved.key,"result_sha256":approved.result_sha256,
        "evaluator_sha256":approved.evaluator_sha256,
        "owner_terminal_sha256":approved.owner_terminal_sha256,
        "scope":approved.record_scope,
        "evaluated_world_manifest_sha256":approved.evaluated_world_manifest_sha256,
        "transition_law_contract_sha256":approved.transition_law_contract_sha256,
        "evaluated_worlds":approved.evaluated_worlds,
        "evaluated_states":approved.evaluated_states,
        "exposed_finite_design_only":true,
        "new_world_generalization_checked":false,"global_NDU_promotion":false,
        "baseline_model_sha256":approved.source_baseline_sha256,
        "candidate_model_sha256":approved.target_candidate_sha256,
        "saved_claim_bound_without_reexecution":true,"quality_admission":false
    });
    let preimage = json!({
        "schema":"hepta.weight.joint196.plan-identity.v1","request":&p,
        "catalog_sha256":sha(&serde_json::to_vec(&catalog())?),
        "value_binding":&value_binding,"changes":&changes
    });
    let plan_sha256 = sha(&serde_json::to_vec(&preimage)?);
    // The old owner computes its own request/operation identity and revalidates
    // complete files. This plan digest is only the fixed request_id input.
    let patch_request = f64_gzip::PatchRequest {
        request_id:plan_sha256.clone(),
        source_path:p.source_path,target_path:p.target_path,
        expected_source_sha256:p.source_gzip_sha256,
        expected_target_sha256:p.target_gzip_sha256,
        expected_source_head_sha256:p.source_head_sha256,
        expected_target_head_sha256:p.target_head_sha256,
        problem_sha256:p.problem_sha256,protocol_sha256:p.protocol_sha256,
        squared_q_step:p.squared_q_step,
    };
    Ok(PreparedPlan {
        schema:"hepta.weight.joint196.traceable-prepared-plan.v1",
        plan_sha256,patch_request,changes,
        constraint_bindings:p.constraint_bindings,state_witnesses:p.state_witnesses,
        saved_value_binding:value_binding,
        verification_boundary:json!({
            "literal_196_head_and_Q_only_difference_checked":true,
            "source_target_gzip_projection_checked_here":false,
            "non_q_raw_commitment_is_claimed_until_original_owner_rechecks":true,
            "constraint_rows_recomputed_here":false,"squared_step_checked_here":false,
            "reference_value_or_native_policy_recomputed_here":false,
            "acceptance_gate_still_required":true,"source_step_does_not_replace_parent_radius":true,"owner_mutations":0,
            "native_calls":0,"optimizer_calls":0,"production_eligible":false
        }),
    })
}

/// Turn a byte-pinned subject obtained from the original owner into that
/// owner's existing inverse request. This function does not publish, restore,
/// authenticate an arbitrary caller's digest, or override the owner journal.
/// expected_subject_sha256 must come from the operator's actual route receipt.
pub fn bind_inverse(
    plan: &PreparedPlan, subject_bytes: &[u8], expected_subject_sha256: &str,
) -> Result<f64_gzip::RestoreRequest> {
    digest(expected_subject_sha256)?;
    if subject_bytes.is_empty() || subject_bytes.len() > 65536
        || sha(subject_bytes) != expected_subject_sha256 {
        bail!("bounded exact original-owner subject receipt required");
    }
    let subject: Value = serde_json::from_slice(subject_bytes)?;
    let id = subject["artifact_id"].as_str().ok_or_else(|| anyhow::anyhow!("artifact id"))?;
    digest(id.strip_prefix("wg64_").ok_or_else(|| anyhow::anyhow!("original owner artifact namespace"))?)?;
    if subject["schema"] != "hepta.weight.gzip-f64-evaluation-subject.v1"
        || subject["source_sha256"] != plan.patch_request.expected_source_sha256
        || subject["target_sha256"] != plan.patch_request.expected_target_sha256
        || subject["head196_sha256"] != plan.patch_request.expected_target_head_sha256
        || subject["original_r3_sha256"] != plan.patch_request.expected_source_sha256
        || subject["generation"] != 1 || !subject["restoration_of"].is_null()
        || subject["all_non_q_raw_values_unchanged"] != true
        || subject["complete_head_verified"] != true
        || subject["source_modified"] != false || subject["incumbent_pointer_modified"] != false
        || subject["production_eligible"] != false {
        bail!("inverse subject does not bind this exact immutable forward plan");
    }
    let request_id = sha(&serde_json::to_vec(&json!({
        "schema":"hepta.weight.joint196.inverse-plan-identity.v1",
        "forward_plan_sha256":plan.plan_sha256,"subject_sha256":expected_subject_sha256,
        "restore_exact_original_gzip_sha256":plan.patch_request.expected_source_sha256
    }))?);
    Ok(f64_gzip::RestoreRequest {request_id,artifact_id:id.to_owned()})
}

#[cfg(test)]
#[path = "weight_joint196_plan_tests.rs"]
mod tests;

