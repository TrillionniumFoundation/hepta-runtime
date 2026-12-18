// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Byte-bound reuse of the five actual qualified KKT buffers. No witness encoding.
use super::kernel;
use crate::mcp::weight_artifact::cohort::hia_patch;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

pub(super) const BP4_SHA: &str =
    "1bdaf05d66424bf5659a4f3fe9bad4a185aec1ae4bb38b5bee97bca8fe05b134";
pub(super) const D_SHA: &str =
    "6c97919fcac25af82e61691c05e66ad2fa4dd101cedfcb6c63c0066a51ae9d95";
pub(super) const CALLS: usize = 5;
pub(super) const OUTPUT_BYTES: usize = 51584;
const COMMON_BYTES: usize = 47424;
const BASE_WORDS_AT: usize = 41568;
const CANDIDATE_WORDS_AT: usize = 42744;

fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|byte| format!("{byte:02x}")).collect()
}
pub(super) fn problem_sha() -> String {
    digest(include_bytes!("weight_q147_kkt_problem.json"))
}
pub(super) fn witness_sha() -> String {
    digest(include_bytes!("weight_q147_kkt_witness.json"))
}
pub(super) fn problem() -> Result<Value> {
    crate::mcp::rea_evidence::parse_unique_json(include_bytes!("weight_q147_kkt_problem.json"))
}
pub(super) fn counts() -> Value {
    json!({"variables":147,"nonnegative_multipliers":4,"active_equalities":4,
        "inequality_rows":3423,"box_checks":294,"RN32_checks":147,"fixed_terminal_checks":1138})
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct FilePin {
    pub path: String,
    pub bytes: usize,
    pub sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct WireSpec {
    pub ordinal: usize,
    pub name: String,
    pub mode: u64,
    pub n: u64,
    pub start: u64,
    pub path: String,
    pub bytes: usize,
    pub sha256: String,
    pub output_bytes: usize,
    pub expected_output_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Witness {
    schema: String,
    problem_sha256: String,
    qualification_sha256: String,
    qualification_protocol_sha256: String,
    kernel_sha256: String,
    hia_source_sha256: String,
    normalization_sha256: String,
    common_prefix_sha256: String,
    binding_files: Vec<FilePin>,
    wires: Vec<WireSpec>,
}

pub(super) struct Prepared {
    pub specs: Vec<WireSpec>,
    pub wires: Vec<Vec<u8>>,
    pub receipt: Value,
}

fn relative(path: &str) -> Result<&Path> {
    let path = Path::new(path);
    if path.as_os_str().is_empty() || path.is_absolute()
        || path.components().any(|part| !matches!(part, Component::Normal(_)))
    {
        bail!("KKT input metadata requires a normal relative file path");
    }
    Ok(path)
}

fn contract() -> Result<Witness> {
    let value: Witness = serde_json::from_value(
        crate::mcp::rea_evidence::parse_unique_json(include_bytes!("weight_q147_kkt_witness.json"))?
    )?;
    if value.schema != "hepta.weight.q147-kkt-witness.v1"
        || value.problem_sha256 != problem_sha()
        || value.qualification_sha256 != kernel::QUALIFICATION_SHA
        || value.qualification_protocol_sha256 != kernel::QUALIFICATION_PROTOCOL_SHA
        || value.kernel_sha256 != kernel::KERNEL_SHA
        || value.hia_source_sha256 != kernel::HIA_SOURCE_SHA
        || value.binding_files.len() != 13
        || !crate::mcp::weight_config::valid_sha256(&value.common_prefix_sha256)
    {
        bail!("compiled KKT witness contract is inconsistent");
    }
    let paths: BTreeSet<_> = value.binding_files.iter().map(|file| file.path.as_str()).collect();
    if paths.len() != 13 || value.binding_files.iter().any(|file|
        file.bytes > 1048576 || !crate::mcp::weight_config::valid_sha256(&file.sha256))
    {
        bail!("compiled KKT binding file bounds are inconsistent");
    }
    if !value.binding_files.iter().any(|file|
        file.path == "retained/output/NORMALIZATION_BINDING.json"
            && file.sha256 == value.normalization_sha256)
    {
        bail!("compiled normalization identity is inconsistent");
    }
    validate_specs(&value.wires)?;
    Ok(value)
}

pub(super) fn fixed_specs() -> Result<Vec<WireSpec>> {
    Ok(contract()?.wires)
}

pub(super) fn validate_specs(specs: &[WireSpec]) -> Result<()> {
    if specs.len() != CALLS {
        bail!("KKT requires the complete five-buffer proof");
    }
    let starts = [0_u64, 0, 1024, 2048, 3072];
    let rows = [4_u64, 1024, 1024, 1024, 351];
    let mut paths = BTreeSet::new();
    for (i, spec) in specs.iter().enumerate() {
        let mode = if i == 0 { 1 } else { 2 };
        let bytes = if i == 0 { 95760 } else { COMMON_BYTES + 704 * rows[i] as usize };
        if spec.ordinal != i || spec.mode != mode || spec.n != rows[i]
            || spec.start != starts[i] || spec.bytes != bytes
            || spec.output_bytes != OUTPUT_BYTES || spec.bytes > 1048576
            || !crate::mcp::weight_config::valid_sha256(&spec.sha256)
            || !crate::mcp::weight_config::valid_sha256(&spec.expected_output_sha256)
            || !paths.insert(spec.path.as_str())
        {
            bail!("KKT buffer order, exact coverage or qualified extent rejected");
        }
        relative(&spec.path)?;
    }
    Ok(())
}

fn word(bytes: &[u8], offset: usize) -> Result<u64> {
    let array: [u8; 8] = bytes.get(offset..offset + 8)
        .context("bounded KKT uint64 word")?.try_into()?;
    Ok(u64::from_le_bytes(array))
}

pub(super) fn q147_words(raw: &[u8]) -> Result<Vec<u32>> {
    if raw.len() != 17592 {
        bail!("fixed KKT checkpoint extent must be 17592 bytes");
    }
    let mut result = Vec::with_capacity(147);
    for row in 0..3 {
        for column in 0..49 {
            let offset = if column == 48 { 17576 + row * 4 } else { 16808 + (row * 48 + column) * 4 };
            let value = u32::from_le_bytes(raw[offset..offset + 4].try_into()?);
            if value & 0x7f800000 == 0x7f800000 {
                bail!("KKT checkpoint Q147 contains a nonfinite F32 word");
            }
            result.push(value);
        }
    }
    Ok(result)
}

pub(super) fn check_output(spec: &WireSpec, raw: &[u8]) -> Result<()> {
    if raw.len() != OUTPUT_BYTES || digest(raw) != spec.expected_output_sha256 {
        bail!("KKT returned bytes differ from the retained complete output");
    }
    let core = spec.mode == 1;
    let header = [
        u64::from_le_bytes(*b"KKT_PASS"), spec.mode, spec.n, spec.start,
        if core { 147 } else { 0 }, if core { 294 } else { 0 },
        if core { 147 } else { 0 }, if core { 1138 } else { 0 },
    ];
    for (i, expected) in header.iter().enumerate() {
        if word(raw, 8 * i)? != *expected {
            bail!("KKT output coverage header mismatch");
        }
    }
    if raw[64..].iter().any(|byte| *byte != 0) {
        bail!("KKT successful scratch output must be cleared");
    }
    Ok(())
}

pub(super) fn prepare(root: PathBuf, parent: Vec<u8>, candidate: Vec<u8>) -> Result<Prepared> {
    if digest(&parent) != BP4_SHA || digest(&candidate) != D_SHA {
        bail!("KKT frozen problem does not match both complete owned checkpoints");
    }
    let parent_words = q147_words(&parent)?;
    let candidate_words = q147_words(&candidate)?;
    let witness = contract()?;
    let mut total = 0usize;
    let mut qualification = None;
    for item in &witness.binding_files {
        let bytes = hia_patch::read_installed(&root.join(relative(&item.path)?), 1048576, true)?;
        if bytes.len() != item.bytes || digest(&bytes) != item.sha256 {
            bail!("KKT original qualification/source identity mismatch: {}", item.path);
        }
        total = total.checked_add(bytes.len()).context("KKT input byte sum")?;
        if total > 8 * 1024 * 1024 {
            bail!("KKT complete retained input set exceeds 8 MiB");
        }
        if item.path == "output/RESULT.json" {
            qualification = Some(crate::mcp::rea_evidence::parse_unique_json(&bytes)?);
        }
    }
    let qualified = qualification.context("original native qualification result")?;
    if qualified["passed"] != true || qualified["native_calls"] != 59
        || qualified["native_calls_returned"] != 59 || qualified["native_evidence_calls"] != 5
        || qualified["kernel_sha256"] != kernel::KERNEL_SHA
        || qualified["source_sha256"] != kernel::HIA_SOURCE_SHA
        || qualified["original_D_model_sha256"] != D_SHA
        || qualified["historical_D_planning_gate_changed"] != false
        || qualified["quality_admission"] != false || qualified["production_admission"] != false
    {
        bail!("original KKT qualification or historical gate contract rejected");
    }
    let mut wires = Vec::with_capacity(CALLS);
    for spec in &witness.wires {
        let bytes = hia_patch::read_installed(&root.join(relative(&spec.path)?), 1048576, true)?;
        total = total.checked_add(bytes.len()).context("KKT wire byte sum")?;
        if total > 8 * 1024 * 1024 || bytes.len() != spec.bytes || digest(&bytes) != spec.sha256
            || digest(&bytes[128..COMMON_BYTES]) != witness.common_prefix_sha256
        {
            bail!("retained KKT wire extent, complete hash or common solution differs");
        }
        let expected = [
            u64::from_le_bytes(*b"HQKKT001"), 1, spec.mode, spec.n, 3423, spec.start,
            147, 49, 4, 280, 1600, 51520, 1138, 69, 0, 0,
        ];
        for (index, expected_word) in expected.iter().enumerate() {
            if word(&bytes, index * 8)? != *expected_word {
                bail!("retained KKT input ABI header mismatch");
            }
        }
        for j in 0..147 {
            if word(&bytes, BASE_WORDS_AT + 8 * j)? != u64::from(parent_words[j])
                || word(&bytes, CANDIDATE_WORDS_AT + 8 * j)? != u64::from(candidate_words[j])
            {
                bail!("KKT witness's BP4 or rounded candidate words differ from owned generation");
            }
        }
        wires.push(bytes);
    }
    let receipt = json!({
        "schema":"hepta.weight.q147-kkt-prepared.v1",
        "parent_checkpoint_sha256":BP4_SHA,"candidate_checkpoint_sha256":D_SHA,
        "problem_sha256":problem_sha(),"witness_sha256":witness_sha(),
        "qualification_sha256":kernel::QUALIFICATION_SHA,
        "qualification_protocol_sha256":kernel::QUALIFICATION_PROTOCOL_SHA,
        "normalization_sha256":witness.normalization_sha256,
        "common_prefix_sha256":witness.common_prefix_sha256,
        "binding_files":witness.binding_files,"wires":witness.wires,
        "captured_original_input_bytes":total,"all_five_inputs_frozen_before_native":true,
        "native_calls_required":CALLS,"coverage":counts(),
        "host_witness_encoding":0,"host_KKT_oracle":0,
        "historical_D_planning_gate":false,"quality_admission":false,"production_admission":false
    });
    check_prepared_receipt(&receipt)?;
    Ok(Prepared { specs: witness.wires, wires, receipt })
}

pub(super) fn check_prepared_receipt(value: &Value) -> Result<()> {
    let witness = contract()?;
    let total: usize = witness.binding_files.iter().map(|file| file.bytes).sum::<usize>()
        + witness.wires.iter().map(|wire| wire.bytes).sum::<usize>();
    if value["schema"] != "hepta.weight.q147-kkt-prepared.v1"
        || value["parent_checkpoint_sha256"] != BP4_SHA || value["candidate_checkpoint_sha256"] != D_SHA
        || value["problem_sha256"] != problem_sha() || value["witness_sha256"] != witness_sha()
        || value["qualification_sha256"] != kernel::QUALIFICATION_SHA
        || value["qualification_protocol_sha256"] != kernel::QUALIFICATION_PROTOCOL_SHA
        || value["normalization_sha256"] != witness.normalization_sha256
        || value["common_prefix_sha256"] != witness.common_prefix_sha256
        || value["binding_files"] != serde_json::to_value(&witness.binding_files)?
        || value["wires"] != serde_json::to_value(&witness.wires)?
        || value["captured_original_input_bytes"] != total
        || value["all_five_inputs_frozen_before_native"] != true || value["native_calls_required"] != CALLS
        || value["coverage"] != counts() || value["host_witness_encoding"] != 0 || value["host_KKT_oracle"] != 0
        || value["historical_D_planning_gate"] != false || value["quality_admission"] != false
        || value["production_admission"] != false
    {
        bail!("KKT complete retained input receipt changed source, coverage or admission scope");
    }
    Ok(())
}
