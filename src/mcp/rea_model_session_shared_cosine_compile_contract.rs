// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Fixed semantic budget and worker-result validation. Caller records never authenticate execution.
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use super::{hash, source::Source};
use super::super::shared_cosine::capsule;
use crate::mcp::{rea_evidence, weight_norm};

pub(super) const MAX_STDOUT: usize = 24 + 64*1024 + 96*256*4;
pub(super) const MAX_STDERR: usize = 64*1024;
pub(super) const METHOD: &str = "one-analytic-gradient-rank16-exact-JVP-objective-matched-ball";

pub(super) fn budget() -> Value {
    json!({"wall_seconds":75,"cpu_seconds":70,"address_space_bytes":1024*1024*1024u64,
        "train_score_contexts":1,"target_ce_gradients":1,"exact_two_sided_jvps":16,
        "svd":1,"symmetric_eigensolves":1,"dev_score_contexts":4,
        "held_score_contexts":0,"optimizer_updates":0,"encoder_forwards":0})
}

pub(super) fn semantic(source: &Source) -> Result<(String, Value)> {
    let value = json!({"schema":"hepta.shared-cosine-semantic-budget.v1",
        "profile":"shared_cosine_cremad96x256_source_compiler_v1",
        "source":source.identity(),"function":capsule::function(),
        "method":METHOD,"budget":budget()});
    Ok((hash(&serde_json::to_vec(&value)?),value))
}

pub(super) fn frame(source: &Source, attempt: &str) -> Result<Vec<u8>> {
    ensure!(crate::mcp::weight_config::valid_sha256(attempt), "fixed attempt ID differs");
    let mut bytes = Vec::with_capacity(88 + source.parent.len() + source.basis.len());
    bytes.extend(b"WSPCMP01");
    bytes.extend((source.parent.len() as u64).to_le_bytes());
    bytes.extend((source.basis.len() as u64).to_le_bytes());
    bytes.extend(attempt.as_bytes());
    bytes.extend(&source.parent);
    bytes.extend(&source.basis);
    Ok(bytes)
}

pub(super) fn exact_radius(parent: &[u8], candidate: &[u8]) -> Result<Value> {
    ensure!(parent.len() == 96*256*4 && candidate.len() == parent.len(),
        "complete selected F32 head size differs");
    let pairs = parent.chunks_exact(4).zip(candidate.chunks_exact(4))
        .map(|(a,b)| Ok((f32::from_le_bytes(a.try_into()?), f32::from_le_bytes(b.try_into()?))))
        .collect::<Result<Vec<_>>>()?;
    let result = weight_norm::check_shared_cosine_ratio(pairs)?;
    ensure!(result.within_budget, "actual selected F32 candidate exceeds exact 1/5 radius");
    Ok(serde_json::to_value(result)?)
}

pub(super) struct Output {
    pub evidence: Vec<u8>,
    pub candidate: Vec<u8>,
    pub summary: Value,
}

pub(super) fn output(bytes: &[u8], source: &Source, attempt: &str, input_sha: &str) -> Result<Output> {
    ensure!((24..=MAX_STDOUT).contains(&bytes.len()) && bytes.starts_with(b"WSPRES01"),
        "compiler worker output magic or cap differs");
    let number = |i:usize| -> Result<usize> {
        Ok(usize::try_from(u64::from_le_bytes(bytes[i..i+8].try_into()?))?)
    };
    let json_size = number(8)?;
    let candidate_size = number(16)?;
    ensure!((1..=64*1024).contains(&json_size) && candidate_size == 96*256*4
        && 24usize.checked_add(json_size).and_then(|n| n.checked_add(candidate_size)) == Some(bytes.len()),
        "compiler output members are missing, oversized or have trailing bytes");
    let evidence = bytes[24..24+json_size].to_vec();
    let candidate = bytes[24+json_size..].to_vec();
    let value = rea_evidence::parse_unique_json(&evidence)?;
    let selected_sha = hash(&candidate);
    let original = &source.authenticated;
    let binding = &value["source"];
    let compilation = &value["compilation"];
    ensure!(value["schema"] == "hepta.native-objective-compiler.worker-result.v1"
        && value["protocol"] == "source-stdio-v1"
        && value["attempt_id"] == attempt && value["input_frame_sha256"] == input_sha
        && value["completed"] == true && value["held_loaded"] == false
        && value["model_mutated"] == false && value["promotion"] == false
        && value["server_authorization_issued"] == false
        && value["complete_execution_closure_authenticated"] == false
        && value["post_read_file_open_network_process_denial_installed"] == true
        && value["selected_bytes"].as_u64() == Some((96*256*4) as u64)
        && value["selected_sha256"] == selected_sha,
        "worker protocol, execution flags or selected-byte binding differs");
    ensure!(binding["seed"].as_u64() == Some(u64::from(original.seed))
        && binding["checkpoint_sha256"] == original.checkpoint_sha256
        && binding["basis_sha256"] == original.basis_sha256
        && binding["arrays"]["W0"] == hash(&original.head)
        && binding["parent_head_from_original_storage"] == true
        && binding["pickle_executed"] == false && binding["held_loaded"] == false
        && compilation["source"] == *binding,
        "worker source tuple differs from the retained authenticated originals");
    ensure!(compilation["schema"] == "hepta.native-objective-compiler.research.v1"
        && compilation["method"] == METHOD && compilation["function"] == capsule::function()
        && compilation["candidate_sha256"] == selected_sha
        && compilation["gradient_free"] == false && compilation["network_autograd"] == false
        && compilation["optimizer_updates"] == 0 && compilation["promotion"] == false
        && compilation["fresh_holdout_evidence"] == false && compilation["ndu_global_optimum"] == false,
        "worker changed the fixed derivative-assisted research method");
    let expected = budget();
    for key in ["train_score_contexts","target_ce_gradients","exact_two_sided_jvps","svd",
        "symmetric_eigensolves","dev_score_contexts","held_score_contexts","optimizer_updates","encoder_forwards"] {
        ensure!(compilation["cost"][key] == expected[key], "worker completed cost differs");
    }
    let choices = compilation["selection"]["candidates"].as_array().context("four compiler choices required")?;
    let index = compilation["selection"]["index"].as_u64().context("selected index required")?;
    ensure!(choices.len() == 4 && index < 4, "worker choice range differs");
    for (position, choice) in choices.iter().enumerate() {
        ensure!(choice["index"].as_u64() == Some(position as u64),
            "worker four-choice indices differ");
    }
    ensure!(choices[index as usize]["candidate_sha256"] == selected_sha,
        "worker selected artifact is not its recorded winner");
    if index == 0 { ensure!(candidate == original.head, "KEEP must be exact original bytes"); }
    let radius = exact_radius(&original.head, &candidate)?;
    Ok(Output { evidence, candidate, summary:json!({
        "candidate_sha256":selected_sha,"selected_index":index,"exact_radius":radius,
        "compiler_reported_cost":compilation["cost"],
        "dev_selection_recomputed_independently":false,"quality_gate_verified":false,
        "held_loaded":false,"weight_write_authority":false,"promotion":false}) })
}
