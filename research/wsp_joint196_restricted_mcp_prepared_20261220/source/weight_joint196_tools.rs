// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Research-only MCP preparation adapter. No solver or owner mutation route.
//! Caller inputs are keys/asserted identities, never ApprovedEvidence, files,
//! weights, constraints, execution configuration or a quality override.

use anyhow::{bail, Context, Result};
use rmcp::schemars::{self, JsonSchema};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use super::weight_joint196_registry::{self as registry, FilePin, LoadedPlan, PlanRegistration, Registry};

pub const TOOLS: &[&str] = &[
    "weight_joint196_catalog", "weight_joint196_prepare",
    "weight_joint196_check_linear", "weight_joint196_prepare_inverse",
];
const RESPONSE_CAP: usize = 2 * 1024 * 1024;
static REGISTRY: tokio::sync::OnceCell<Arc<Registry>> = tokio::sync::OnceCell::const_new();
// A running blocking exact check retains this permit even if its caller drops.
// Finite bounds are not a whole-process CPU/RSS sandbox.
static HOST_WORK: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Installation {
    pub schema: String,
    pub registry_path: PathBuf,
    pub registry_bytes: u64,
    pub registry_sha256: String,
    pub production_enabled: bool,
}
impl Installation {
    pub(crate) fn validate(&self) -> Result<()> {
        if self.schema != "hepta.weight.joint196-mcp-installation.research.v1"
            || self.production_enabled || !cfg!(all(target_os="linux",target_arch="x86_64"))
            || self.registry_bytes == 0 || self.registry_bytes > registry::REGISTRY_CAP {
            bail!("bounded Linux x86-64 research-only Joint196 installation required");
        }
        registry::absolute(&self.registry_path)?;
        registry::digest(&self.registry_sha256)?;
        Ok(())
    }
    async fn load(&self, roots: &[PathBuf]) -> Result<Arc<Registry>> {
        self.validate()?;
        let pin = FilePin {path:self.registry_path.clone(),bytes:self.registry_bytes,sha256:self.registry_sha256.clone()};
        let raw = pin.read(roots, registry::REGISTRY_CAP).await?;
        Ok(Arc::new(Registry::parse(&raw)?))
    }
}

pub(crate) fn enabled() -> bool {
    super::runtime::config::maybe_runtime_config().is_some_and(|c|
        c.weight_joint196_planner.is_some() && c.weight_gzip_f64_hia.is_some())
}
async fn installed(expected_registry: &str) -> Result<(Arc<Registry>, Vec<PathBuf>, String)> {
    registry::digest(expected_registry)?;
    let config = super::runtime::runtime_config()?;
    if config.weight_gzip_f64_hia.is_none() { bail!("Joint196 planner disabled without the original operator gzip owner installation"); }
    let fixed = config.weight_joint196_planner.as_ref()
        .context("Joint196 MCP planner disabled by operator configuration")?;
    fixed.validate()?;
    if fixed.registry_sha256 != expected_registry { bail!("requested registry revision differs from fixed operator revision"); }
    let roots = config.controller_workspace_roots.clone();
    let registry = REGISTRY.get_or_try_init(|| fixed.load(&roots)).await?.clone();
    Ok((registry, roots, fixed.registry_sha256.clone()))
}

fn sha_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    serde_json::from_value(json!({"type":"string","pattern":"^[0-9a-f]{64}$","minLength":64,"maxLength":64})).expect("constant SHA schema")
}
fn key_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    serde_json::from_value(json!({"type":"string","pattern":"^[A-Za-z0-9_.-]{1,96}$","minLength":1,"maxLength":96})).expect("constant key schema")
}
#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CatalogParams {
    #[schemars(schema_with="sha_schema")]
    pub expected_registry_sha256: String,
}
#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PrepareParams {
    #[schemars(schema_with="sha_schema")]
    pub expected_registry_sha256: String,
    #[schemars(schema_with="key_schema")]
    pub plan_key: String,
}
#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LinearParams {
    #[schemars(schema_with="sha_schema")]
    pub expected_registry_sha256: String,
    #[schemars(schema_with="key_schema")]
    pub plan_key: String,
    #[schemars(schema_with="sha_schema")]
    pub expected_plan_sha256: String,
    #[schemars(schema_with="key_schema")]
    pub batch_key: String,
}
#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InverseParams {
    #[schemars(schema_with="sha_schema")]
    pub expected_registry_sha256: String,
    #[schemars(schema_with="key_schema")]
    pub plan_key: String,
    #[schemars(schema_with="sha_schema")]
    pub expected_plan_sha256: String,
}

fn response(registry_id: &str, registry_sha: &str, result: Value) -> Result<String> {
    let raw = serde_json::to_string(&json!({
        "schema":"hepta.weight.joint196-mcp-response.research.v1",
        "route":{"registry_id":registry_id,"operator_registry_sha256":registry_sha,
            "operator_registry_is_fixed":true,"caller_cannot_supply_approved_evidence":true,
            "production_eligible":false,"quality_admission":false,"global_NDU_promotion":false,
            "native_HIA_calls":0,"model_calls":0,"Actor_calls":0,"DP_calls":0,
            "optimizer_calls":0,"owner_mutations":0,"host_checker_is_not_native_solver":true},
        "result":result
    }))?;
    if raw.len() > RESPONSE_CAP { bail!("bounded Joint196 response exceeded"); }
    Ok(raw)
}
async fn bytes_for_plan(entry: &PlanRegistration, roots: &[PathBuf]) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    // Deliberately sequential bounded reads; no caller paths and no partial
    // evidence accepted if a later immutable file fails its binding.
    let request = entry.request.read(roots, registry::PLAN_CAP).await?;
    let saved = entry.saved_result.read(roots, registry::RESULT_CAP).await?;
    let terminal = entry.owner_terminal.read(roots, registry::TERMINAL_CAP).await?;
    Ok((request, saved, terminal))
}
fn asserted_plan(loaded: &LoadedPlan, expected: &str) -> Result<()> {
    registry::digest(expected)?;
    if loaded.prepared.plan_sha256 != expected { bail!("caller expected a different registered plan"); }
    Ok(())
}

pub async fn catalog(p: CatalogParams) -> Result<String> {
    let _permit = HOST_WORK.try_acquire().context("Joint196 host preparation busy")?;
    let (registered, _, pin) = installed(&p.expected_registry_sha256).await?;
    response(&registered.registry_id, &pin, json!({
        "catalog":super::weight_joint196_plan::catalog(),
        "approved_plan_keys":registered.entries.iter().map(|e|e.plan_key.as_str()).collect::<Vec<_>>(),
        "read_only":true,"automatic_circuit_discovery":false
    }))
}
pub async fn prepare(p: PrepareParams) -> Result<String> {
    let permit = HOST_WORK.try_acquire().context("Joint196 host preparation busy")?;
    let (registered, roots, pin) = installed(&p.expected_registry_sha256).await?;
    let entry = registered.entry(&p.plan_key)?;
    let (request, saved, terminal) = bytes_for_plan(&entry, &roots).await?;
    let registry_id = registered.registry_id.clone();
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let loaded = registry::prepare_bytes(&entry, &request, &saved, &terminal)?;
        response(&registry_id, &pin, json!({"plan_key":entry.plan_key,"prepared":loaded.prepared,
            "next_owner_tool":"weight_gzip_f64_patch","owner_request_executed":false,
            "batch_keys":entry.linear_batches.iter().map(|b|b.batch_key.as_str()).collect::<Vec<_>>()
        }))
    }).await.context("Joint196 host prepare task failed")?
}
pub async fn check_linear(p: LinearParams) -> Result<String> {
    let permit = HOST_WORK.try_acquire().context("Joint196 host preparation busy")?;
    let (registered, roots, pin) = installed(&p.expected_registry_sha256).await?;
    let entry = registered.entry(&p.plan_key)?;
    registry::key(&p.batch_key)?;
    let batch = entry.linear_batches.iter().find(|b|b.batch_key == p.batch_key).cloned()
        .context("unknown operator-registered row batch")?;
    let (request, saved, terminal) = bytes_for_plan(&entry, &roots).await?;
    let row_bytes = batch.file.read(&roots, registry::ROWS_CAP).await?;
    let registry_id = registered.registry_id.clone();
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let loaded = registry::prepare_bytes(&entry, &request, &saved, &terminal)?;
        asserted_plan(&loaded, &p.expected_plan_sha256)?;
        let checked = registry::verify_registered_batch(&loaded, &batch, &row_bytes)?;
        response(&registry_id, &pin, json!({"plan_key":entry.plan_key,
            "plan_sha256":loaded.prepared.plan_sha256,"batch_key":batch.batch_key,
            "row_file_sha256":batch.file.sha256,"family":batch.family,
            "family_manifest_sha256":batch.family_manifest_sha256,
            "compiler_sha256":batch.compiler_sha256,"first_row":batch.first_row,
            "registered_rows":batch.rows,"checker":checked,
            "provenance_recomputed":false,"whole_design_coverage_checked":false,
            "native_policy_or_value_verified":false
        }))
    }).await.context("Joint196 exact host batch task failed")?
}
pub async fn prepare_inverse(p: InverseParams) -> Result<String> {
    let permit = HOST_WORK.try_acquire().context("Joint196 host preparation busy")?;
    let (registered, roots, pin) = installed(&p.expected_registry_sha256).await?;
    let entry = registered.entry(&p.plan_key)?;
    let subject_pin = entry.original_owner_subject.clone()
        .context("operator registry has no original owner subject for this plan")?;
    let (request, saved, terminal) = bytes_for_plan(&entry, &roots).await?;
    let subject = subject_pin.read(&roots, registry::SUBJECT_CAP).await?;
    // Read the original owner subject, not a parallel simulated owner store.
    let pinned_subject: Value = serde_json::from_slice(&subject)?;
    let artifact = pinned_subject["artifact_id"].as_str().context("original owner artifact id")?;
    let current_subject = super::weight_artifact::f64_gzip::evaluation_subject(artifact).await?;
    if current_subject != pinned_subject { bail!("current original-owner subject differs from operator-pinned receipt"); }
    let registry_id = registered.registry_id.clone();
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let loaded = registry::prepare_bytes(&entry, &request, &saved, &terminal)?;
        asserted_plan(&loaded, &p.expected_plan_sha256)?;
        let restore = super::weight_joint196_plan::bind_inverse(&loaded.prepared, &subject, &subject_pin.sha256)?;
        response(&registry_id, &pin, json!({"plan_key":entry.plan_key,
            "plan_sha256":loaded.prepared.plan_sha256,"original_subject_sha256":subject_pin.sha256,
            "original_owner_subject_reads":1,"restore_request":restore,
            "next_owner_tool":"weight_gzip_f64_restore","owner_request_executed":false
        }))
    }).await.context("Joint196 inverse preparation task failed")?
}

#[cfg(test)]
#[path="weight_joint196_tools_tests.rs"]
mod tests;
