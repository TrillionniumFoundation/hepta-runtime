// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Receipt-bound decisions for one already-published native HCSN candidate.
//!
//! No evaluator, slot operation, patch, restore or incumbent change is launched.
//! A successful decision is an isolated research plan under a pinned configured
//! producer's attestation. It is not a proof of holdout independence, NDU model
//! correctness, production eligibility or globally optimal parameter selection.

use anyhow::{anyhow, bail, Context, Result};
use num_bigint::BigInt;
use rmcp::schemars;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use super::hia_provider::owned::OriginalOwner;
use super::rea_evidence::parse_unique_json;
use super::rea_files::{read_bounded, read_private_bounded};
use super::runtime::config::runtime_config;
use super::weight::receipt::{self, CompletedCall};
use super::weight_artifact::cohort::{PatchParams, RestoreCohortParams, TrainingContract};
use super::weight_config::valid_sha256;

const POLICY_SCHEMA: &str = "hepta.weight.hcsn-evaluation-policy.v1";
const RECEIPT_SCHEMA: &str = "hepta.weight.hcsn-paired-evaluation.v1";
const CALL_SCHEMA: &str = "hepta.weight.hcsn-paired-evaluation-request.v1";
const EVALUATION_OPERATION: &str = "hcsn_paired_evaluation";
const MODEL_BYTES: u64 = 1526;
const MAX_RECORD_BYTES: u64 = 512 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EvaluationBudget {
	pub maximum_queries_per_model: u64,
	pub maximum_cpu_nanoseconds_per_model: u64,
	pub maximum_wall_milliseconds_per_model: u64,
	pub maximum_memory_bytes: u64,
	pub cpu_threads: u64,
	/// Identity of the pinned producer's full aggregate accounting method.
	pub accounting_definition_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FrozenDomain {
	pub holdout_sha256: String,
	pub split_sha256: String,
	pub ordered_rows_sha256: String,
	pub feature_snapshot_sha256: String,
	pub observations: u64,
	pub budget: EvaluationBudget,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EvaluatorIdentity {
	pub provider: String,
	pub profile_sha256: String,
	pub worker_sha256: String,
	pub worker_package_sha256: String,
	pub native_client_sha256: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
	Higher,
	Lower,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NoHarmMetric {
	pub metric_sha256: String,
	pub units_sha256: String,
	pub direction: Direction,
	/// 16 lowercase hex digits of a finite, nonnegative IEEE-754 binary64
	/// u64 bit pattern. This is not checkpoint byte-order hex.
	pub maximum_degradation_f64_bits: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EvaluationPolicy {
	pub schema: String,
	pub baseline_sha256: String,
	pub evaluator: EvaluatorIdentity,
	pub domain: FrozenDomain,
	/// The NDU utility definition and units are separate from the original
	/// HCSN ten-logit objective. This never rewrites that codec identity.
	pub ndu_definition_sha256: String,
	pub ndu_units_sha256: String,
	/// A strict higher-is-better improvement above this nonnegative finite
	/// binary64 bit pattern is required.
	pub minimum_ndu_improvement_f64_bits: String,
	/// One to sixteen distinct controls, fixed before candidate publication.
	pub no_harm: Vec<NoHarmMetric>,
	pub frozen_unix_ms: u64,
	pub expires_unix_ms: u64,
	pub maximum_receipt_age_ms: u64,
}

#[derive(Clone, Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AcceptancePlanParams {
	pub artifact_id: String,
	/// SHA of compact sorted-key JSON for this typed policy must already equal
	/// the original candidate's identity.data_manifest_sha256.
	pub policy: EvaluationPolicy,
	pub evaluator_session_id: String,
	pub evaluator_request_id: String,
	/// Whole original stdout frame including its exact framing bytes.
	pub evaluator_response_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct MetricValue {
	metric_sha256: String,
	units_sha256: String,
	value_f64_bits: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Usage {
	queries: u64,
	cpu_nanoseconds: u64,
	wall_milliseconds: u64,
	peak_memory_bytes: u64,
	terminal_accounting_complete: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Measurement {
	model_sha256: String,
	domain: FrozenDomain,
	ndu_definition_sha256: String,
	ndu_units_sha256: String,
	ndu_utility_f64_bits: String,
	no_harm: Vec<MetricValue>,
	usage: Usage,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct PairedEvaluation {
	schema: String,
	artifact_id: String,
	policy_sha256: String,
	original_request_sha256: String,
	baseline: Measurement,
	candidate: Measurement,
}

struct CapturedCandidate {
	request: PatchParams,
	candidate_sha256: String,
	intent_sha256: String,
	native_phases_sha256: String,
	records: Vec<(PathBuf, Vec<u8>)>,
	baseline: Vec<u8>,
}

fn sha(bytes: &[u8]) -> String {
	Sha256::digest(bytes)
		.iter()
		.map(|byte| format!("{byte:02x}"))
		.collect()
}

fn value_sha(value: &impl Serialize) -> Result<String> {
	let bytes = super::hia_provider::canonical(&serde_json::to_value(value)?)?;
	Ok(sha(&bytes))
}

fn original_value_sha(value: &Value) -> Result<String> {
	// These existing journal identities use the original serializer, unchanged.
	Ok(sha(&serde_json::to_vec(value)?))
}

fn require_sha(value: &str) -> Result<()> {
	if !valid_sha256(value) {
		bail!("evaluation identity requires complete lowercase SHA-256");
	}
	Ok(())
}

fn artifact_id(value: &str) -> Result<()> {
	if value.len() != 68 || !value.starts_with("wc1_") || !valid_sha256(&value[4..]) {
		bail!("a complete original cohort artifact identity is required");
	}
	Ok(())
}

fn finite_units(word: &str) -> Result<BigInt> {
	if word.len() != 16
		|| !word
			.bytes()
			.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
	{
		bail!("metric value must be a complete lowercase binary64 bit pattern");
	}
	let bits = u64::from_str_radix(word, 16)?;
	let exponent = (bits >> 52) & 0x7ff;
	if exponent == 0x7ff {
		bail!("non-finite evaluator values cannot produce an acceptance plan");
	}
	let fraction = bits & ((1_u64 << 52) - 1);
	let mantissa = if exponent == 0 {
		fraction
	} else {
		(1_u64 << 52) | fraction
	};
	let magnitude = BigInt::from(mantissa) << exponent.saturating_sub(1) as usize;
	Ok(if bits >> 63 == 0 {
		magnitude
	} else {
		-magnitude
	})
}

fn nonnegative_units(word: &str) -> Result<BigInt> {
	let value = finite_units(word)?;
	if value < BigInt::from(0_u8) {
		bail!("policy tolerances must be nonnegative");
	}
	Ok(value)
}

fn validate_policy(policy: &EvaluationPolicy, now: u64) -> Result<String> {
	let encoded = serde_json::to_vec(policy)?;
	if policy.schema != POLICY_SCHEMA
		|| encoded.len() > 16 * 1024
		|| policy.frozen_unix_ms == 0
		|| policy.frozen_unix_ms > now
		|| policy.expires_unix_ms < now
		|| policy.maximum_receipt_age_ms == 0
		|| policy.domain.observations == 0
		|| policy.evaluator.provider.is_empty()
		|| policy.evaluator.provider.len() > 128
		|| !(1..=16).contains(&policy.no_harm.len())
	{
		bail!("evaluation policy is stale, incomplete or outside its bounded schema");
	}
	for pin in [
		&policy.baseline_sha256,
		&policy.evaluator.profile_sha256,
		&policy.evaluator.worker_sha256,
		&policy.evaluator.worker_package_sha256,
		&policy.evaluator.native_client_sha256,
		&policy.domain.holdout_sha256,
		&policy.domain.split_sha256,
		&policy.domain.ordered_rows_sha256,
		&policy.domain.feature_snapshot_sha256,
		&policy.domain.budget.accounting_definition_sha256,
		&policy.ndu_definition_sha256,
		&policy.ndu_units_sha256,
	] {
		require_sha(pin)?;
	}
	let budget = &policy.domain.budget;
	if budget.maximum_queries_per_model == 0
		|| budget.maximum_cpu_nanoseconds_per_model == 0
		|| budget.maximum_wall_milliseconds_per_model == 0
		|| budget.maximum_memory_bytes == 0
		|| !(1..=8).contains(&budget.cpu_threads)
	{
		bail!("each model requires an explicit nonzero frozen evaluation budget");
	}
	nonnegative_units(&policy.minimum_ndu_improvement_f64_bits)?;
	let mut metrics = BTreeSet::new();
	for metric in &policy.no_harm {
		require_sha(&metric.metric_sha256)?;
		require_sha(&metric.units_sha256)?;
		nonnegative_units(&metric.maximum_degradation_f64_bits)?;
		if !metrics.insert(&metric.metric_sha256) {
			bail!("no-harm metrics must be distinct and in their fixed policy order");
		}
	}
	value_sha(policy)
}

fn phase_owner(value: &Value, pin: &str, operation: &str) -> Result<()> {
	let digest = value[pin]
		.as_str()
		.context("original native phase owner identity missing")?;
	OriginalOwner::new(digest, &value[operation])?;
	Ok(())
}

fn verify_native_captures(arguments: &Value, result: &Value) -> Result<()> {
	let inputs = arguments["arguments"]
		.as_array()
		.filter(|rows| rows.len() == 3)
		.context("original native request omitted a borrowed buffer")?;
	let outputs = result["buffers"]
		.as_array()
		.filter(|rows| rows.len() == 3)
		.context("original native terminal omitted a complete capture")?;
	if result.as_object().map(|row| row.len()) != Some(3)
		|| result["code"]
			.as_u64()
			.is_none_or(|code| code > u32::MAX as u64)
	{
		bail!("original native terminal lacks its exact Core return value");
	}
	let mut total = 0_usize;
	for (index, (input, output)) in inputs.iter().zip(outputs).enumerate() {
		let hex = input["bytes_hex"]
			.as_str()
			.context("original native input bytes missing")?;
		if input.as_object().map(|row| row.len()) != Some(1)
			|| hex.is_empty()
			|| hex.len() % 2 != 0
			|| !hex
				.bytes()
				.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
		{
			bail!("original native input byte frame is incomplete");
		}
		total = total
			.checked_add(hex.len() / 2)
			.context("native byte extent overflow")?;
		if total > 128 * 1024
			|| output.as_object().map(|row| row.len()) != Some(3)
			|| output["argument"].as_u64() != Some(index as u64)
			|| output["byte_length"].as_u64() != Some((hex.len() / 2) as u64)
		{
			bail!("original native capture ordinal or exact extent differs");
		}
		require_sha(
			output["sha256"]
				.as_str()
				.context("native capture SHA missing")?,
		)?;
		if index == 0 {
			let bytes: Result<Vec<u8>> = hex
				.as_bytes()
				.chunks_exact(2)
				.map(|pair| Ok(u8::from_str_radix(std::str::from_utf8(pair)?, 16)?))
				.collect();
			if output["sha256"] != sha(&bytes?) {
				bail!("original native read-only plan capture changed");
			}
		}
		if (index == 1 && hex.len() as u64 > 2 * MODEL_BYTES)
			|| (index == 2 && hex != "a5".repeat(64))
		{
			bail!("original native HCSN span or receipt sentinel differs");
		}
	}
	Ok(())
}

fn verify_native_phases(intent_raw: &[u8], phases: &[Value]) -> Result<String> {
	if phases.len() != 6 {
		bail!("all six original native request and observation records are required");
	}
	let intent_sha = sha(intent_raw);
	for (index, phase, tool) in [
		(0, "acquire", "hia_slot_acquire"),
		(2, "invoke", "hia_slot_invoke"),
		(4, "release", "hia_slot_release"),
	] {
		let row = &phases[index];
		let args = &row["arguments"];
		if row.as_object().map(|o| o.len()) != Some(3)
			|| row["schema"] != "hepta.weight.original-slot-request.v1"
			|| row["tool"] != tool
			|| args["request_key"] != format!("cohort-hia-{phase}-{intent_sha}")
			|| args["consumer_schema"] != "hepta.hia.slot-consumer.v1"
		{
			bail!("original native phase changed its exact request lineage");
		}
	}
	let acquire = &phases[1];
	let invoke = &phases[3];
	let release = &phases[5];
	let invoke_args = &phases[2]["arguments"];
	let release_args = &phases[4]["arguments"];
	require_sha(
		acquire["request"]["catalog_sha256"]
			.as_str()
			.context("original native catalog identity missing")?,
	)?;
	phase_owner(acquire, "owner_sha256", "operation")?;
	phase_owner(invoke, "invocation_owner_sha256", "invocation_operation")?;
	phase_owner(release, "release_owner_sha256", "release_operation")?;
	if acquire.as_object().map(|row| row.len()) != Some(5)
		|| invoke.as_object().map(|row| row.len()) != Some(9)
		|| release.as_object().map(|row| row.len()) != Some(6)
		|| acquire["scope"] != "original_acquisition_not_current_liveness"
		|| acquire["request"] != phases[0]["arguments"]
		|| !acquire["lease"].is_object()
		|| !acquire["request"]["context"].is_object()
		|| invoke_args["catalog_sha256"] != acquire["request"]["catalog_sha256"]
		|| release_args["catalog_sha256"] != acquire["request"]["catalog_sha256"]
		|| invoke_args["lease"] != acquire["lease"]
		|| release_args["lease"] != acquire["lease"]
		|| invoke_args["context"] != acquire["request"]["context"]
		|| invoke_args["function"] != "f0"
		|| invoke["schema"] != "hepta.weight.original-slot-invocation.v1"
		|| invoke["terminal_kind"] != "observed_invocation"
		|| invoke["helper_result_admitted"] != true
		|| invoke["result"]["status"] != "returned"
		|| invoke["acquisition_owner_sha256"] != acquire["owner_sha256"]
		|| invoke["request_arguments_sha256"] != original_value_sha(invoke_args)?
		|| release["schema"] != "hepta.weight.original-slot-release.v1"
		|| release["acquisition_owner_sha256"] != acquire["owner_sha256"]
		|| release["request_arguments_sha256"] != original_value_sha(release_args)?
		|| release["lease"] != acquire["lease"]
	{
		bail!("original native invocation or release is incomplete or unknown; retain it");
	}
	verify_native_captures(invoke_args, &invoke["result"])?;
	require_sha(
		invoke["observation_receipt_sha256"]
			.as_str()
			.context("original native result byte identity missing")?,
	)?;
	value_sha(&phases)
}

async fn retained_model_sha(id: &str, state: &Path) -> Result<String> {
	let (_file, metadata, expected) =
		super::weight_artifact::open_pinned_artifact(id, state).await?;
	if metadata.len() != MODEL_BYTES {
		bail!("acceptance planning requires the original complete HCSNQ001 model");
	}
	// The original typed opener verifies codec, norm and manifest. Also capture
	// the final named model through the same bounded private-file owner and
	// compare all bytes, rather than assuming a later open retained that inode.
	let model = state
		.join("weight-artifacts-v1")
		.join(id)
		.join("model.hcsnq");
	let raw = read_private_bounded(&model, &[state.to_owned()], MODEL_BYTES).await?;
	if raw.len() as u64 != MODEL_BYTES || sha(&raw) != expected {
		bail!("complete retained native model bytes changed after typed verification");
	}
	Ok(expected)
}

async fn capture_candidate(
	id: &str,
	policy: &EvaluationPolicy,
	policy_sha: &str,
	state: &Path,
	roots: &[PathBuf],
) -> Result<CapturedCandidate> {
	artifact_id(id)?;
	let manifest_path = state
		.join("weight-artifacts-v1")
		.join(id)
		.join("manifest.json");
	let raw = read_private_bounded(&manifest_path, &[state.to_owned()], MAX_RECORD_BYTES).await?;
	let manifest = parse_unique_json(&raw)?;
	let candidate_sha256 = manifest["target_sha256"]
		.as_str()
		.context("original native candidate identity missing")?
		.to_owned();
	require_sha(&candidate_sha256)?;
	let request: PatchParams = serde_json::from_value(manifest["request"].clone())?;
	let mut content = manifest.clone();
	content
		.as_object_mut()
		.context("original cohort manifest is not an object")?
		.remove("artifact_id");
	if manifest["schema"] != "hepta.weight.native-cohort-hcsn-qvi.v2"
		|| manifest["artifact_id"] != id
		|| format!("wc1_{}", original_value_sha(&content)?) != id
		|| manifest["source_size_bytes"] != MODEL_BYTES
		|| !manifest["parent_artifact_id"].is_null()
		|| !manifest["restored_source_sha256"].is_null()
		|| !manifest["native_hcsn"].is_object()
		|| request.identity.data_manifest_sha256 != policy_sha
		|| request.expected_sha256 != policy.baseline_sha256
		|| request.expected_sha256 == candidate_sha256
		|| !matches!(&request.training, TrainingContract::InferenceOnly)
		|| !valid_sha256(&request.request_id)
	{
		bail!("candidate differs from its original parent, policy or native construction");
	}
	// Admit the fixed 1526-byte schema and content ID before the shared typed
	// verifier; a caller-selected large F32 cohort is never fully streamed here.
	if retained_model_sha(id, state).await? != candidate_sha256 {
		bail!("original native candidate full bytes differ from the captured manifest");
	}
	let baseline = read_bounded(Path::new(&request.path), roots, MODEL_BYTES).await?;
	if baseline.len() as u64 != MODEL_BYTES || sha(&baseline) != request.expected_sha256 {
		bail!("original baseline checkpoint is unavailable or stale");
	}
	let journal = state
		.join("weight-cohort-journal-v1")
		.join(&request.request_id);
	let mut records = vec![(manifest_path, raw)];
	let mut values = Vec::new();
	for name in [
		"intent.json",
		"outcome.json",
		"hia-acquire.request.json",
		"hia-acquire.observation.json",
		"hia-invoke.request.json",
		"hia-invoke.observation.json",
		"hia-release.request.json",
		"hia-release.observation.json",
	] {
		let path = journal.join(name);
		let bytes = read_private_bounded(&path, &[state.to_owned()], MAX_RECORD_BYTES).await?;
		values.push(parse_unique_json(&bytes)?);
		records.push((path, bytes));
	}
	let intent = &values[0];
	let expected_outcome = json!({
		"schema":"hepta.weight.cohort-outcome.v1",
		"intent":intent,"target_sha256":candidate_sha256,"all_members_verified":true,
	});
	if intent.as_object().map(|o| o.len()) != Some(4)
		|| intent["schema"] != "hepta.weight.cohort-intent.v1"
		|| intent["artifact_id"] != id
		|| intent["manifest_sha256"] != sha(&records[0].1)
		|| values[1] != expected_outcome
	{
		bail!("native cohort publication has no matching complete original outcome");
	}
	require_sha(
		intent["request_digest"]
			.as_str()
			.context("original native request digest missing")?,
	)?;
	let native_phases_sha256 = verify_native_phases(&records[1].1, &values[2..])?;
	Ok(CapturedCandidate {
		request,
		candidate_sha256,
		intent_sha256: sha(&records[1].1),
		native_phases_sha256,
		records,
		baseline,
	})
}

fn check_measurement(
	measurement: &Measurement,
	policy: &EvaluationPolicy,
	model: &str,
) -> Result<()> {
	if measurement.model_sha256 != model
		|| measurement.domain != policy.domain
		|| measurement.ndu_definition_sha256 != policy.ndu_definition_sha256
		|| measurement.ndu_units_sha256 != policy.ndu_units_sha256
		|| measurement.no_harm.len() != policy.no_harm.len()
	{
		bail!("paired measurements do not use the same frozen model/domain/metric/budget");
	}
	finite_units(&measurement.ndu_utility_f64_bits)?;
	for (value, metric) in measurement.no_harm.iter().zip(&policy.no_harm) {
		if value.metric_sha256 != metric.metric_sha256 || value.units_sha256 != metric.units_sha256
		{
			bail!("no-harm receipt differs from its full fixed metric inventory");
		}
		finite_units(&value.value_f64_bits)?;
	}
	let usage = &measurement.usage;
	let budget = &policy.domain.budget;
	if !usage.terminal_accounting_complete
		|| usage.queries == 0
		|| usage.queries > budget.maximum_queries_per_model
		|| usage.cpu_nanoseconds == 0
		|| usage.cpu_nanoseconds > budget.maximum_cpu_nanoseconds_per_model
		|| usage.wall_milliseconds == 0
		|| usage.wall_milliseconds > budget.maximum_wall_milliseconds_per_model
		|| usage.peak_memory_bytes == 0
		|| usage.peak_memory_bytes > budget.maximum_memory_bytes
	{
		bail!("evaluator accounting is incomplete, unknown or beyond its unchanged budget");
	}
	Ok(())
}

fn decide(
	params: &AcceptancePlanParams,
	candidate: &CapturedCandidate,
	observed: &CompletedCall,
	now: u64,
) -> Result<Value> {
	let policy = &params.policy;
	let policy_sha = validate_policy(policy, now)?;
	let producer = &policy.evaluator;
	if original_value_sha(&observed.request)? != observed.request_sha256
		|| observed.request["id"] != params.evaluator_request_id
		|| observed.request["session_id"] != params.evaluator_session_id
		|| observed.request["op"] != "analyze"
		|| observed.response["id"] != params.evaluator_request_id
		|| observed.response["ok"] != true
		|| candidate.request.identity.data_manifest_sha256 != policy_sha
		|| candidate.request.expected_sha256 != policy.baseline_sha256
		|| observed.profile_sha256 != producer.profile_sha256
		|| observed.worker_sha256 != producer.worker_sha256
		|| observed.worker_package_sha256 != producer.worker_package_sha256
		|| observed.native_client_sha256 != producer.native_client_sha256
		|| observed.provider != producer.provider
		|| observed.memory_bytes != policy.domain.budget.maximum_memory_bytes
		|| observed.cpu_threads != policy.domain.budget.cpu_threads
		|| observed.job_created_unix_ms < policy.frozen_unix_ms
		|| observed.terminal_unix_ms < observed.job_created_unix_ms
		|| observed.terminal_unix_ms > now
		|| now - observed.terminal_unix_ms > policy.maximum_receipt_age_ms
		|| observed.terminal_unix_ms > policy.expires_unix_ms
	{
		bail!("original evaluator producer, resource policy or terminal freshness differs");
	}
	let pair_wall = policy
		.domain
		.budget
		.maximum_wall_milliseconds_per_model
		.checked_mul(2)
		.context("paired evaluator wall budget overflow")?;
	let timeout = observed.request["params"]["timeout_ms"]
		.as_u64()
		.context("original paired evaluator timeout missing")?;
	if timeout == 0 || timeout > pair_wall {
		bail!("original evaluator request exceeds its frozen wall budget");
	}
	let contract = json!({
		"schema":CALL_SCHEMA,"artifact_id":params.artifact_id,
		"baseline_sha256":candidate.request.expected_sha256,
		"candidate_sha256":candidate.candidate_sha256,"policy_sha256":policy_sha,
	});
	if observed.request["params"]["operation"] != EVALUATION_OPERATION
		|| observed.request["params"]["evaluation"] != contract
	{
		bail!("original evaluator request did not commit this exact candidate and policy");
	}
	let report: PairedEvaluation = serde_json::from_value(observed.response["result"].clone())?;
	if report.schema != RECEIPT_SCHEMA
		|| report.artifact_id != params.artifact_id
		|| report.policy_sha256 != policy_sha
		|| report.original_request_sha256 != observed.request_sha256
		|| observed.response_sha256 != params.evaluator_response_sha256
	{
		bail!("exact evaluator receipt is not bound to the original paired request");
	}
	check_measurement(&report.baseline, policy, &candidate.request.expected_sha256)?;
	check_measurement(&report.candidate, policy, &candidate.candidate_sha256)?;
	if report.baseline.usage.queries != report.candidate.usage.queries {
		bail!("paired evaluator query counts differ under the fixed comparison protocol");
	}
	let gain = finite_units(&report.candidate.ndu_utility_f64_bits)?
		- finite_units(&report.baseline.ndu_utility_f64_bits)?;
	let ndu_ok = gain > nonnegative_units(&policy.minimum_ndu_improvement_f64_bits)?;
	let mut controls = Vec::with_capacity(policy.no_harm.len());
	let mut no_harm_ok = true;
	for (index, metric) in policy.no_harm.iter().enumerate() {
		let baseline = finite_units(&report.baseline.no_harm[index].value_f64_bits)?;
		let candidate = finite_units(&report.candidate.no_harm[index].value_f64_bits)?;
		let delta = match metric.direction {
			Direction::Higher => candidate - baseline,
			Direction::Lower => baseline - candidate,
		};
		let passed = delta >= -nonnegative_units(&metric.maximum_degradation_f64_bits)?;
		no_harm_ok &= passed;
		controls.push(json!({"metric_sha256":metric.metric_sha256,"passed":passed}));
	}
	let accepted = ndu_ok && no_harm_ok;
	let restore = if accepted {
		None
	} else {
		let request_id = value_sha(&json!({
			"schema":"hepta.weight.hcsn-rejected-evaluation-restore-plan.v1",
			"artifact_id":params.artifact_id,"intent_sha256":candidate.intent_sha256,
			"policy_sha256":policy_sha,"response_sha256":observed.response_sha256,
		}))?;
		if request_id == candidate.request.request_id {
			bail!("restore plan must not reuse the original patch request identity");
		}
		Some(RestoreCohortParams {
			request_id,
			artifact_id: params.artifact_id.clone(),
		})
	};
	Ok(json!({
		"schema":"hepta.weight.hcsn-acceptance-plan.v1",
		"decision":if accepted {"accept_isolated_candidate"} else {"plan_exact_inverse"},
		"artifact_id":params.artifact_id,"baseline_sha256":candidate.request.expected_sha256,
		"candidate_sha256":candidate.candidate_sha256,"policy_sha256":policy_sha,
		"original_patch_request_id":candidate.request.request_id,
		"original_native_intent_sha256":candidate.intent_sha256,
		"original_native_phases_sha256":candidate.native_phases_sha256,
		"evaluator_response_sha256":observed.response_sha256,
		"evaluator_request_sha256":observed.request_sha256,
		"evaluator_job_id":observed.job_id,
		"evaluator_job_request_sha256":observed.job_request_sha256,
		"evaluator_observation_sha256":observed.observation_sha256,
		"original_evaluator_launch_state":observed.original_launch_state,
		"evaluator_terminal_unix_ms":observed.terminal_unix_ms,
		"ndu_strict_improvement":ndu_ok,"no_harm":controls,
		"comparison":"exact signed binary64 dyadic integers; no rounded subtraction",
		"restore_plan":restore,
		"restore_target_tool":if accepted {Value::Null} else {json!("weight_hcsn_restore_owned")},
		"restore_requires_separate_current_acquisition":!accepted,
		"restore_admission_required":!accepted,
		"incumbent_modified":false,"candidate_modified":false,
		"evaluator_replayed":false,"native_slot_replayed":false,
		"planned_operation_executed":false,
		"evidence_scope":"complete retained native transaction plus original configured producer receipt",
		"accounting_scope":"pinned evaluator attestation; no independent resident-process cost reconstruction",
		"holdout_independence_verified":false,"ndu_definition_independently_verified":false,
		"numerical_error_margin_verified":false,"statistical_generalization_verified":false,
		"production_eligible":false,
		"planner_source_sha256":sha(include_bytes!("weight_hcsn_acceptance.rs")),
	}))
}

/// This read-only path deliberately has no provider selection or effect-owner
/// permit. An error produces no acceptance or restore parameters. Unknown
/// original native/evaluator state never creates a replacement key or job.
pub async fn plan(params: AcceptancePlanParams) -> Result<String> {
	let config = runtime_config()?;
	let now = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
	let policy_sha = validate_policy(&params.policy, now)?;
	require_sha(&params.evaluator_response_sha256)?;
	let candidate = capture_candidate(
		&params.artifact_id,
		&params.policy,
		&policy_sha,
		&config.state_dir,
		&config.controller_workspace_roots,
	)
	.await?;
	let observed = receipt::observe(
		&params.evaluator_session_id,
		&params.evaluator_request_id,
		&params.evaluator_response_sha256,
	)
	.await?;
	let now = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
	let mut decision = decide(&params, &candidate, &observed, now)?;
	let restore_id = decision["restore_plan"]["request_id"]
		.as_str()
		.map(str::to_owned);
	if let Some(request_id) = restore_id {
		let path = config
			.state_dir
			.join("weight-cohort-journal-v1")
			.join(&request_id);
		match tokio::fs::symlink_metadata(&path).await {
			Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
			Ok(_) => {
				decision["original_restore_request_id"] = json!(request_id);
				decision["decision"] = json!("retain_unqualified");
				decision["reason"] =
					json!("restore identity already retained; observe only its original owner");
				decision["restore_plan"] = Value::Null;
				decision["restore_admission_required"] = json!(false);
				decision["restore_target_tool"] = Value::Null;
				decision["restore_requires_separate_current_acquisition"] = json!(false);
			}
			Err(error) => return Err(error.into()),
		}
	}
	for (path, raw) in &candidate.records {
		if read_private_bounded(
			path,
			std::slice::from_ref(&config.state_dir),
			MAX_RECORD_BYTES,
		)
		.await? != *raw
		{
			bail!(
				"native candidate or original phase record changed during evaluation observation"
			);
		}
	}
	if read_bounded(
		Path::new(&candidate.request.path),
		&config.controller_workspace_roots,
		MODEL_BYTES,
	)
	.await? != candidate.baseline
	{
		bail!("original baseline changed during evaluation observation");
	}
	if retained_model_sha(&params.artifact_id, &config.state_dir).await?
		!= candidate.candidate_sha256
	{
		bail!("native candidate changed during evaluation observation");
	}
	Ok(serde_json::to_string(&decision)?)
}

#[cfg(test)]
#[path = "weight_hcsn_acceptance_tests.rs"]
mod tests;
