// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! A distinct retained local-exec scientific contract for a real full64 rejection.
//! All 206 original outputs are byte checked. This runs no Actor, graph DP or HIA.
//! Raw execution provenance is externally authenticated by the private installer;
//! a unified-exec terminal has no embedded session id or H request digest.
use super::profile::{File, Profile};
use super::two_coordinate_rational::{self as exact, Distribution, Rat};
use super::{artifact, two_coordinate};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

const STATUS: &str = "COMPLETE_FIXED_CANDIDATE_ORIGINAL_ACTOR_FULL64";
const MAX_TOTAL: usize = 16 * 1024 * 1024;
const SOURCE_OWNER: &str = "3227c86559710807caed4d90975051dc466e551cf6b9abd0c787d0cbc9c49afa";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Authority {
	pub schema: String,
	pub source_prepublication_commit: String,
	pub actual_publication_commit: String,
	pub expected_session_id: u64,
	pub exec_start: File,
	pub exec_terminal: File,
	pub root_dispatch: File,
	pub frozen_local_request: File,
	pub source_manifest: File,
	pub source_files: BTreeMap<String, File>,
	pub output_files: BTreeMap<String, File>,
	pub point: File,
}

#[derive(Clone, Debug, Serialize)]
pub(super) struct Quality {
	pub schema: String,
	pub authority: artifact::Pin,
	pub result: artifact::Pin,
	pub complete: artifact::Pin,
	pub manifest: artifact::Pin,
	pub original_exec_start: artifact::Pin,
	pub original_exec_terminal: artifact::Pin,
	pub original_root_dispatch: artifact::Pin,
	pub original_session_id: u64,
	pub original_session_id_present_in_terminal: bool,
	pub original_terminal_session_association: String,
	pub original_origin_authenticated_by_runtime: bool,
	pub original_a5: BTreeMap<String, bool>,
	pub stronger: BTreeMap<String, bool>,
	pub accepted: bool,
	pub original_files_verified: usize,
	pub original_bytes_verified: usize,
	pub complete_stoploss_distributions: usize,
	pub complete_stoploss_knots: usize,
	pub new_actor_or_dp_calls: u64,
	pub native_full64_arithmetic: bool,
	pub original_counts: Value,
	pub old_X_score_word_gate_claimed: bool,
	pub complete_X_MARGIN_policy_cache_qualified: bool,
	pub production_adoption: bool,
}
#[derive(Clone, Debug)]
pub(super) struct Verdict {
	pub original_a5: BTreeMap<String, bool>,
	pub stronger: BTreeMap<String, bool>,
	pub accepted: bool,
	pub knots: usize,
}

fn commit_name(s: &str) -> Result<()> {
	if s.len() != 40
		|| !s
			.bytes()
			.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
	{
		bail!("full immutable Git commit required");
	}
	Ok(())
}
fn source_name(s: &str) -> Result<()> {
	if s.is_empty()
		|| s.len() > 160
		|| s.starts_with('/')
		|| s.contains('\\')
		|| s.split('/').any(|p| p.is_empty() || p == "." || p == "..")
	{
		bail!("safe bounded complete member name required");
	}
	Ok(())
}
fn pin_fields(value: &Value, expected: &artifact::Pin) -> Result<()> {
	if value["bytes"].as_u64() != Some(expected.bytes) || value["sha256"] != expected.sha256 {
		bail!("whole original bytes/SHA differ");
	}
	Ok(())
}
fn words(payload: &[u8]) -> Result<Vec<String>> {
	[113usize, 146]
		.into_iter()
		.map(|i| {
			let a: [u8; 8] = payload
				.get(i * 8..i * 8 + 8)
				.context("complete saved head word")?
				.try_into()?;
			Ok(format!("{:016x}", u64::from_le_bytes(a)))
		})
		.collect()
}
fn execution(
	authority: &Authority,
	start: &Value,
	terminal: &Value,
	dispatch: &Value,
	request: &Value,
	result: &Value,
	complete: &Value,
) -> Result<()> {
	let s = map(start, "original unified-exec start")?;
	let t = map(terminal, "original unified-exec terminal")?;
	let keys = |v: &serde_json::Map<String, Value>, expected: &[&str]| -> Result<()> {
		if v.len() != expected.len() || expected.iter().any(|k| !v.contains_key(*k)) {
			bail!("complete original unified-exec response shape differs");
		}
		Ok(())
	};
	keys(
		s,
		&[
			"chunk_id",
			"wall_time_seconds",
			"session_id",
			"original_token_count",
			"output",
		],
	)?;
	keys(
		t,
		&[
			"chunk_id",
			"wall_time_seconds",
			"exit_code",
			"original_token_count",
			"output",
		],
	)?;
	if authority.expected_session_id == 0
		|| start["session_id"].as_u64() != Some(authority.expected_session_id)
		|| start["output"] != ""
		|| start["original_token_count"].as_u64() != Some(0)
		|| terminal["exit_code"].as_i64() != Some(0)
	{
		bail!("original local scientific start or successful terminal differs");
	}
	for v in [start, terminal] {
		let c = v["chunk_id"].as_str().context("original chunk id")?;
		if c.is_empty()
			|| c.len() > 64
			|| !c.bytes().all(|b| b.is_ascii_hexdigit())
			|| v["wall_time_seconds"]
				.as_f64()
				.is_none_or(|x| !x.is_finite() || x < 0.0)
		{
			bail!("bounded actual execution chunk/time required");
		}
	}
	if start["chunk_id"] == terminal["chunk_id"]
		|| dispatch["source_commit"] != authority.source_prepublication_commit
		|| dispatch["stage_originals_fully_verified"].as_bool() != Some(true)
		|| dispatch["all99_pins_match"].as_bool() != Some(true)
		|| dispatch["AST15"].as_bool() != Some(true)
		|| dispatch["unique_scientific_attempt"].as_u64() != Some(1)
		|| dispatch["request"] != request["exec_command"]
		|| request["schema"] != "fixed-candidate-original-Actor-full64-local-exec-request.v1"
		|| request["status"] != "PREPARED_NOT_EXECUTED"
		|| request["automatic_retry"].as_bool() != Some(false)
		|| request["old98_native_qualification_not_reused"].as_bool() != Some(true)
		|| request["old_X_word_gate_not_claimed"].as_bool() != Some(true)
		|| request["owner"]["sha256"] != SOURCE_OWNER
	{
		bail!("actual dispatch and frozen local scientific request are not bound");
	}
	pin_fields(&request["source_manifest"], &authority.source_manifest.pin)?;
	let cmd = request["exec_command"]["cmd"]
		.as_str()
		.context("exact original command")?;
	let argv = request["argv"].as_array().context("exact original argv")?;
	if argv.len() != 5
		|| argv[0] != "-I"
		|| argv[1] != "-B"
		|| argv[2] != "-u"
		|| argv[4] != authority.source_manifest.pin.sha256
		|| !cmd.ends_with(&format!(" {}", authority.source_manifest.pin.sha256))
	{
		bail!("original source closure is not the dispatched argument");
	}
	let stdout = terminal["output"]
		.as_str()
		.context("complete terminal output")?;
	if stdout.is_empty() || stdout.len() > 65536 {
		bail!("bounded complete original local terminal output required");
	}
	let end = crate::mcp::rea_evidence::parse_unique_json(stdout.as_bytes())?;
	for (name, key) in [
		("RESULTS", "RESULTS.json"),
		("COMPLETE", "COMPLETE.json"),
		("MANIFEST", "MANIFEST.json"),
	] {
		value_pin(
			&end[name],
			&authority
				.output_files
				.get(key)
				.context("complete original summary")?
				.pin,
		)?;
	}
	if end["status"] != STATUS
		|| end["counts"] != result["counts"]
		|| end["counts"] != complete["counts"]
		|| end["passes_all_quality_gates"].as_bool() != Some(false)
	{
		bail!("raw local terminal does not join exact completed negative scientific outputs");
	}
	Ok(())
}
fn local_math(v: &Value, receipt: &[u8]) -> Result<()> {
	if receipt.len() != 256 {
		bail!("whole current-candidate expected Q60 receipt required");
	}
	let word = |i: usize| -> Result<u64> {
		Ok(u64::from_le_bytes(
			receipt
				.get(i * 8..i * 8 + 8)
				.context("receipt word")?
				.try_into()?,
		))
	};
	let wide = |i: usize| -> Result<i128> {
		Ok(i128::from_le_bytes(
			receipt
				.get(i * 8..i * 8 + 16)
				.context("signed receipt pair")?
				.try_into()?,
		))
	};
	for (key, index) in [
		("D_I_Q120", 10),
		("D_O_Q120", 12),
		("norm_squared_Q120", 14),
		("tau_I_Q120", 16),
		("tau_O_Q120", 18),
	] {
		if v[key].as_str() != Some(wide(index)?.to_string().as_str()) {
			bail!("original mathematical local gate differs from the exact current candidate");
		}
	}
	for (key, index) in [("delta_w_Q60", 8), ("delta_b_Q60", 9)] {
		if v[key].as_str() != Some((word(index)? as i64).to_string().as_str()) {
			bail!("original exact saved-word delta differs");
		}
	}
	eq_flags(
		&v["gates"],
		&BTreeMap::from([
			("I_strict_upper".into(), true),
			("O_strict_lower".into(), true),
			("L2_squared_le_one".into(), true),
			("both_slots_changed".into(), true),
			("nonempty".into(), true),
		]),
	)?;
	if v["native_executed"].as_bool() != Some(false)
		|| v["old98_positive_qualification_not_reused"].as_bool() != Some(true)
	{
		bail!("original mathematical check must not impersonate native qualification");
	}
	Ok(())
}
fn value_pin(value: &Value, expected: &artifact::Pin) -> Result<()> {
	let actual: artifact::Pin = serde_json::from_value(value.clone())?;
	if actual != *expected {
		bail!("complete retained original file pin differs");
	}
	Ok(())
}
fn map<'a>(v: &'a Value, at: &str) -> Result<&'a serde_json::Map<String, Value>> {
	v.as_object()
		.with_context(|| format!("complete object required: {at}"))
}
fn roots() -> Vec<String> {
	let mut out = Vec::with_capacity(64);
	for group in ["iid", "ood"] {
		for world in 0..16 {
			for law in ["learned", "independent"] {
				out.push(format!("{group}_{world:02}/{law}"));
			}
		}
	}
	out
}
fn groups() -> [&'static str; 4] {
	[
		"iid/learned",
		"iid/independent",
		"ood/learned",
		"ood/independent",
	]
}
fn exact_keys(v: &Value, wanted: &[String]) -> Result<()> {
	let m = map(v, "closed full domain")?;
	if m.len() != wanted.len() || wanted.iter().any(|k| !m.contains_key(k)) {
		bail!("incomplete, extra or crossed world/law domain");
	}
	Ok(())
}
fn bool_value(v: &Value) -> Result<bool> {
	v.as_bool().context("explicit typed boolean required")
}
fn eq_flags(v: &Value, computed: &BTreeMap<String, bool>) -> Result<()> {
	let m = map(v, "complete gate map")?;
	if m.len() != computed.len() {
		bail!("missing or extra gate");
	}
	for (k, expected) in computed {
		if bool_value(m.get(k).context("missing named original gate")?)? != *expected {
			bail!("retained gate outcome differs at {k}");
		}
	}
	Ok(())
}
fn rational_roots(v: &Value) -> Result<BTreeMap<String, Rat>> {
	exact_keys(v, &roots())?;
	roots()
		.into_iter()
		.map(|k| Ok((k.clone(), Rat::value(&v[&k])?)))
		.collect()
}
fn group_distribution(v: &Value, group: &str) -> Result<Vec<Distribution>> {
	let rows = v[group]
		.as_array()
		.context("sixteen original root laws required")?;
	if rows.len() != 16 {
		bail!("complete group world count differs");
	}
	rows.iter().map(exact::distribution).collect()
}
const SOURCE_PINS: &[(&str, &str)] = &[
	(
		"run_full64.py",
		"3227c86559710807caed4d90975051dc466e551cf6b9abd0c787d0cbc9c49afa",
	),
	(
		"PROTOCOL.json",
		"6e29666da4b0d6abfbf6328a148091dabe7257bf755e3c1586359ca1c9aa3b00",
	),
	(
		"POLICY_CACHE_THEORY.zh-CN.md",
		"e851ab70fe7529e192c7c7124aaccf188b6e77cec4af719408b07bfb1e153f85",
	),
	(
		"joint_deploy.original.py",
		"c91ef40c484000e2a2b923425467c03fbbfb4e15a1f54856f6c850f9242c8e26",
	),
	(
		"joint_task.original.py",
		"51139ba57004f2a5d69381af2f781b3717404318f122d8b6bec8416004efffa5",
	),
	(
		"legacy_task.original.py",
		"d8e88364932bb344e4df811f40163550e9c198b8e34778b5664c72367f4bde06",
	),
	(
		"fixed_value_core.original.py",
		"e9b40048b1f59e231ee5e1721a4333e0599ea3923174efa93f3fd7fdf98f4404",
	),
	(
		"legacy_finite.original.py",
		"4f889c30d1b09b3c33c30f3ba5d2d2bf0998fc03d8a233a658a89813bac9883c",
	),
	(
		"legacy_risk.original.py",
		"1fee1a7f472339d983850c0491a9a06d469c691ae293fa1e9e3974ea982e6266",
	),
	(
		"finite_pool.original.py",
		"b923f90778f2febfa5856ea9c009c70f6df4895dbf494be845b4e21b85c34334",
	),
	(
		"exact_line.original.py",
		"07562856232ae85bf9d7f1a76c8ee88fc29eb8d559e8a422a5b0db2c790b2006",
	),
	(
		"data.original.py",
		"b26414d201a902362450aa3d1ee659c7147ae3472fa1f6dab4c6fa1f9719c851",
	),
	(
		"two_coordinate_contract.original.py",
		"9999b414e874cc33dbb9e459ac62b81fc7a887cd78fb0bf7f57709dceaba0f85",
	),
	(
		"quality_policy_cache.py",
		"4eea12d2bc10702f3f1c8d3dbb66cb12d4a251f57632f56e4851c0e0c4e7cfce",
	),
	(
		"run_two_actor.original.py",
		"44949377c7e832ddb83c06d5f69d8349bff0ade0bc716711716c608d79b88456",
	),
	(
		"endpoint_worker.original.py",
		"397dbd509ed4012476284590fe72f80f3872abbec1316b66b9dc9ae3676c1b9b",
	),
	(
		"compile_old32_case.original.py",
		"60d6c52a2f75759b4bf4493a573de5d77ad9853380e30891903a07b41bf00cda",
	),
];

pub(super) async fn prepare(
	authority: &Authority,
	authority_pin: &artifact::Pin,
	pair: &artifact::Pair,
	profile: &Profile,
	constants_pin: &artifact::Pin,
	expected_local_receipt: &[u8],
) -> Result<Quality> {
	let started = Instant::now();
	let deadline = || -> Result<()> {
		if started.elapsed() > Duration::from_secs(30) {
			bail!("negative full64 evidence deadline");
		}
		Ok(())
	};
	commit_name(&authority.source_prepublication_commit)?;
	commit_name(&authority.actual_publication_commit)?;
	if authority.schema != "wsp-two-coordinate-local-exec-negative-full64-authority.v1"
		|| authority.source_files.len() != 17
		|| authority.output_files.len() != 206
	{
		bail!("distinct closed local-exec negative scientific authority required");
	}
	let mut total = 0usize;
	let mut paths = BTreeSet::new();
	let mut raw = BTreeMap::<String, Vec<u8>>::new();
	let extras = [
		("_start", &authority.exec_start, 65536),
		("_terminal", &authority.exec_terminal, 65536),
		("_dispatch", &authority.root_dispatch, 65536),
		("_request", &authority.frozen_local_request, 65536),
		("_source", &authority.source_manifest, 65536),
		("_point", &authority.point, 65536),
	];
	for (name, file, cap) in extras {
		deadline()?;
		if !paths.insert(file.path.clone()) {
			bail!("duplicate authority evidence path");
		}
		let b = two_coordinate::read_private(file, cap, profile).await?;
		total = total
			.checked_add(b.len())
			.context("bounded authority size")?;
		if total > MAX_TOTAL {
			bail!("whole evidence input cap");
		}
		raw.insert(name.to_owned(), b);
	}
	for (name, file) in &authority.output_files {
		deadline()?;
		source_name(name)?;
		if !paths.insert(file.path.clone()) {
			bail!("distinct original output path required");
		}
		let b = two_coordinate::read_private(file, 16 * 1048576, profile).await?;
		total = total
			.checked_add(b.len())
			.context("bounded original evidence size")?;
		if total > MAX_TOTAL {
			bail!("whole evidence input cap");
		}
		if raw.insert(name.clone(), b).is_some() {
			bail!("original output name collides with a reserved evidence role");
		}
	}
	let original_bytes = authority.output_files.values().try_fold(0usize, |n, f| {
		n.checked_add(usize::try_from(f.pin.bytes)?)
			.context("bounded original output bytes")
	})?;
	let parse = |key: &str| -> Result<Value> {
		crate::mcp::rea_evidence::parse_unique_json(
			raw.get(key).context("required complete original")?,
		)
	};
	let source = parse("_source")?;
	if source["schema"] != "fixed-candidate-original-Actor-full64-source.v1"
		|| map(&source["source_files"], "full original source closure")?.len() != 17
		|| map(&source["input_files"], "full original input closure")?.len() != 81
		|| source["source_files"]["run_full64.py"]["sha256"] != SOURCE_OWNER
	{
		bail!("qualified new scientific source contract differs");
	}
	let mut source_total = authority.source_manifest.pin.bytes;
	for role in ["source_files", "input_files"] {
		for (name, pin) in map(&source[role], "complete source/input pins")? {
			source_name(name)?;
			let p: artifact::Pin = serde_json::from_value(pin.clone())?;
			artifact::digest(&p.sha256)?;
			source_total = source_total
				.checked_add(p.bytes)
				.context("complete original input bound")?;
		}
	}
	if source_total > 32 * 1048576 {
		bail!("closed original input cap differs");
	}
	for (name, sha) in SOURCE_PINS {
		deadline()?;
		let file = authority
			.source_files
			.get(*name)
			.context("every original source member required")?;
		value_pin(&source["source_files"][*name], &file.pin)?;
		if file.pin.sha256 != *sha || !paths.insert(file.path.clone()) {
			bail!("original source identity or distinct path differs");
		}
		let b = two_coordinate::read_private(file, 1048576, profile).await?;
		total = total
			.checked_add(b.len())
			.context("bounded full source read")?;
		if total > MAX_TOTAL {
			bail!("whole evidence source cap");
		}
	}
	if artifact::sha(&serde_json::to_vec(&source["source_files"])?)
		!= profile.feature_pipeline_sha256
	{
		bail!("explicit new pipeline does not bind all seventeen scientific source members");
	}
	value_pin(
		&source["input_files"]["Q60_CONSTANTS.original.json"],
		constants_pin,
	)?;
	value_pin(
		&source["input_files"]["MARGIN.original.json.gz"],
		&pair.parent.pins.artifact,
	)?;
	value_pin(
		&source["input_files"]["PROPOSAL.original.json"],
		&authority.point.pin,
	)?;
	let manifest = parse("MANIFEST.json")?;
	let complete = parse("COMPLETE.json")?;
	let result = parse("RESULTS.json")?;
	let proof = parse("private/ENDPOINT_PROOF.json")?;
	let baseline = parse("private/BASELINE_AUTHORITY.original.json")?;
	let margin = parse("private/ORIGINAL_MARGIN_RESULT.original.json")?;
	let distributions = parse("private/ROOT_RISK_DISTRIBUTIONS.json")?;
	let identity = parse("CHECKPOINT_IDENTITY.json")?;
	let intent = parse("RUN_STARTED.json")?;
	let math = parse("LOCAL_Q60_MATHEMATICAL_ADMISSION.json")?;
	let point = parse("_point")?;
	let files = map(&manifest["files"], "complete original output manifest")?;
	if files.len() != 204 {
		bail!("closed full64 original output count differs");
	}
	let mut bytes = 0u64;
	for (name, pin) in files {
		source_name(name)?;
		if name == "MANIFEST.json" || name == "COMPLETE.json" {
			bail!("manifest must not claim its own terminal files");
		}
		let file = authority
			.output_files
			.get(name)
			.context("manifest output omitted from custody")?;
		value_pin(pin, &file.pin)?;
		bytes = bytes
			.checked_add(file.pin.bytes)
			.context("bounded original output sum")?;
	}
	if manifest["stored_bytes"].as_u64() != Some(bytes) || bytes > 128 * 1048576 {
		bail!("complete actual output byte accounting differs");
	}
	let file_pin = |name: &str| -> Result<&artifact::Pin> {
		Ok(&authority
			.output_files
			.get(name)
			.context("required original output file")?
			.pin)
	};
	value_pin(&complete["results"], file_pin("RESULTS.json")?)?;
	value_pin(&complete["manifest"], file_pin("MANIFEST.json")?)?;
	if complete["status"] != STATUS
		|| result["status"] != STATUS
		|| result["schema"] != "fixed-candidate-original-Actor-policy-cache-full64-result.v1"
		|| result["counts"] != complete["counts"]
		|| result["passes_all_quality_gates"].as_bool() != Some(false)
		|| complete["passes_all_quality_gates"].as_bool() != Some(false)
		|| result["negative_full64_quality_observed"].as_bool() != Some(true)
		|| result["production_adoption"].as_bool() != Some(false)
		|| result["native_qualification"].as_bool() != Some(false)
		|| result["old98_positive_receipt_reused"].as_bool() != Some(false)
		|| result["new_complete_X_MARGIN_policy_cache_qualification"].as_bool() != Some(true)
		|| result["old_X_word_gate_not_claimed"].as_bool() != Some(true)
		|| result["old_A_word_gate_retained"].as_bool() != Some(true)
		|| result["numeric_profile_before_after_equal"].as_bool() != Some(true)
		|| result["full_candidate_evaluation_not_just_two_retained_states"].as_bool() != Some(true)
		|| result["no_search_no_retry_no_training"].as_bool() != Some(true)
		|| result["no_fresh_generalization_claim"].as_bool() != Some(true)
		|| result["candidate_was_selected_after_prior_Fresh_exposure"].as_bool() != Some(true)
		|| result["quality_rejection_is_a_complete_scientific_outcome_not_execution_failure"]
			.as_bool()
			!= Some(true)
	{
		bail!("this independent scope requires a complete actual full64 rejection, never a forged acceptance flag");
	}
	for (key, n) in [
		("worlds", 32),
		("state_rows", 15066),
		("A_full_word_gate_rows", 15066),
		("MARGIN_policy_cache_rows", 15066),
		("X_policy_cache_rows", 15066),
		("predict_attempts", 60264),
		("predict_returns", 60264),
		("represent_attempts", 60264),
		("represent_returns", 60264),
		("candidate_five_protected_score_rows", 15066),
		("same_representation_comparisons", 45198),
		("all_action_edges_validated", 32486),
		("law_graphs_validated", 64),
		("candidate_value_passes", 64),
		("candidate_value_updates", 30132),
		("risk_distribution_passes", 64),
		("risk_evaluator_calls_started", 64),
		("risk_evaluator_calls_returned", 64),
		("risk_state_updates_completed", 30132),
		("original_legal_calls", 15066),
		("stoploss_distribution_checks", 64),
		("candidate_checkpoint_writes", 1),
		("candidate_checkpoint_readbacks", 1),
		("native", 0),
		("neighbor_search", 0),
		("training", 0),
		("new_baseline_DP", 0),
		("new_worlds", 0),
		("seed_draws", 0),
	] {
		if result["counts"][key].as_u64() != Some(n) {
			bail!("complete frozen actual scientific count differs at {key}");
		}
	}
	for name in ["A", "X", "MARGIN", "CANDIDATE"] {
		if result["per_model_counts"][name] != json!({"attempts":15066,"returns":15066}) {
			bail!("actual per-model call boundary differs");
		}
	}
	value_pin(&result["source_manifest"], &authority.source_manifest.pin)?;
	value_pin(&result["candidate"], &pair.candidate.pins.canonical)?;
	value_pin(&result["parent"], &pair.parent.pins.canonical)?;
	value_pin(&result["candidate_gzip"], &pair.candidate.pins.artifact)?;
	value_pin(&result["candidate_point"], &authority.point.pin)?;
	value_pin(
		&manifest["files"]["private/candidate_00.json.gz"],
		&pair.candidate.pins.artifact,
	)?;
	value_pin(
		&result["prior_two_Actor"],
		&serde_json::from_value(source["input_files"]["TWO_ACTOR_RESULTS.original.json"].clone())?,
	)?;
	let mut whole_inputs = map(&source["source_files"], "source member pins")?.clone();
	for (name, pin) in map(&source["input_files"], "input member pins")? {
		if whole_inputs.insert(name.clone(), pin.clone()).is_some() {
			bail!("source/input role collision");
		}
	}
	if result["full_input_pins"] != Value::Object(whole_inputs) {
		bail!("original execution did not bind all ninety-eight source and input files");
	}
	if identity["support"] != json!([113, 146])
		|| identity["protected_network_words"].as_u64() != Some(4322)
		|| identity["whole_model_outside_two_slots_equal"].as_bool() != Some(true)
		|| identity["new_words"] != json!(words(&pair.candidate.payload)?)
		|| point["head_word_support"] != json!([113, 146])
		|| point["new_words"] != identity["new_words"]
		|| point["parent_canonical_sha256"] != pair.parent.pins.canonical.sha256
	{
		bail!("whole model and exact saved two-word point differ");
	}
	for (key, pin) in [
		("candidate", &pair.candidate.pins.canonical),
		("candidate_gzip", &pair.candidate.pins.artifact),
		("parent", &pair.parent.pins.canonical),
	] {
		value_pin(&identity[key], pin)?;
		if key != "candidate_gzip" {
			value_pin(&intent[key], pin)?;
		}
		value_pin(&proof[key], pin)?;
	}
	if intent["schema"] != "fixed-candidate-original-Actor-full64-intent.v1"
		|| intent["model_order"] != json!(["A", "X", "MARGIN", "CANDIDATE"])
		|| intent["predict_per_model"].as_u64() != Some(15066)
		|| intent["maximum_predict"].as_u64() != Some(60264)
		|| intent["candidate_value_passes"].as_u64() != Some(64)
		|| intent["candidate_risk_passes"].as_u64() != Some(64)
		|| intent["automatic_retry"].as_bool() != Some(false)
		|| intent["new_baseline_DP"].as_u64() != Some(0)
		|| intent["negative_quality_not_assumed"].as_bool() != Some(true)
		|| intent["words"] != identity["new_words"]
	{
		bail!("complete original intent differs");
	}
	value_pin(&intent["source_manifest"], &authority.source_manifest.pin)?;
	if proof["schema"] != "fixed-candidate-policy-cache-full64-proof.v1"
		|| proof["whole_A_word_gate"].as_bool() != Some(true)
		|| proof["whole_X_MARGIN_policy_cache"].as_bool() != Some(true)
		|| proof["historical_X_output_word_equivalence_not_claimed"].as_bool() != Some(true)
		|| proof["current_candidate64_value_and_risk_recomputed"].as_bool() != Some(true)
		|| proof["new_baseline_DP"].as_u64() != Some(0)
	{
		bail!("original complete policy-cache proof differs");
	}
	value_pin(&proof["source_manifest"], &authority.source_manifest.pin)?;
	for (key, name, input) in [
		(
			"baseline_authority",
			"private/BASELINE_AUTHORITY.original.json",
			"BASELINE_AUTHORITY.original.json",
		),
		(
			"MARGIN_result",
			"private/ORIGINAL_MARGIN_RESULT.original.json",
			"ORIGINAL_MARGIN_RESULT.original.json",
		),
	] {
		value_pin(&proof[key], file_pin(name)?)?;
		value_pin(&source["input_files"][input], file_pin(name)?)?;
	}
	if proof["CASE"] != source["input_files"]["CASE.original.json.gz"] {
		bail!("whole state/law graph identity differs");
	}
	let members = proof["members"]
		.as_array()
		.context("complete 32-forward/64-risk original membership")?;
	if members.len() != 96 {
		bail!("full scientific original membership differs");
	}
	let mut expected_members = BTreeSet::new();
	for g in ["iid", "ood"] {
		for i in 0..16 {
			expected_members.insert(format!("private/{g}_{i:02}/ACTUAL_FORWARD.json.gz"));
			for law in ["learned", "independent"] {
				expected_members.insert(format!(
					"private/{g}_{i:02}/{law}/candidate_0_VALUES_RISK.json.gz"
				));
			}
		}
	}
	let mut seen = BTreeSet::new();
	for row in members {
		let name = row["path"].as_str().context("actual scientific member")?;
		if !seen.insert(name.to_owned())
			|| !expected_members.contains(name)
			|| row["pin"] != manifest["files"][name]
		{
			bail!("missing, crossed or duplicate complete forward/risk original");
		}
	}
	if seen != expected_members {
		bail!("whole scientific membership differs");
	}
	if raw["NUMERIC_PROFILE_BEFORE.json"] != raw["NUMERIC_PROFILE_AFTER.json"]
		|| artifact::sha(&raw["NUMERIC_PROFILE_BEFORE.json"]) != profile.numerical_profile_sha256
	{
		bail!("original numeric image/profile changed or registration differs");
	}
	if margin["status"] != "COMPLETE_SAME_CELL_MARGIN_ACTUAL_ENDPOINT"
		|| margin["passes_original_five_gates_and_strict_X_and_X_risk"].as_bool() != Some(true)
		|| margin["checkpoint"]["canonical"] != serde_json::to_value(&pair.parent.pins.canonical)?
	{
		bail!("actual incumbent MARGIN benchmark differs");
	}
	local_math(&math, expected_local_receipt)?;
	if result["local_Q60_math"] != math {
		bail!("local predicate record differs");
	}
	execution(
		authority,
		&parse("_start")?,
		&parse("_terminal")?,
		&parse("_dispatch")?,
		&parse("_request")?,
		&result,
		&complete,
	)?;
	let verdict = recheck(&result, &baseline, &margin, &distributions, &deadline)?;
	// This research profile only exercises a real quality rejection. It never
	// grants candidate publication even when a different file reports acceptance.
	if verdict.accepted
		|| verdict.stronger["per_root_J_non_drop_vs_X"]
		|| verdict.stronger["every_world_law_complete_stoploss_nonincrease_vs_X"]
	{
		bail!("negative profile requires both original per-root value and all-threshold risk rejection");
	}
	deadline()?;
	Ok(Quality{
        schema:"wsp-two-coordinate-local-exec-negative-full64-recheck.v1".into(),
        authority:authority_pin.clone(), result:file_pin("RESULTS.json")?.clone(),
        complete:file_pin("COMPLETE.json")?.clone(), manifest:file_pin("MANIFEST.json")?.clone(),
        original_exec_start:authority.exec_start.pin.clone(), original_exec_terminal:authority.exec_terminal.pin.clone(),
        original_root_dispatch:authority.root_dispatch.pin.clone(), original_session_id:authority.expected_session_id,
        original_session_id_present_in_terminal:false,
        original_terminal_session_association:"private installer binds the raw terminal chunk to the original session; complete stdout SHA links exact result/manifest/complete; no embedded terminal session id is claimed".into(),
        original_origin_authenticated_by_runtime:false, original_a5:verdict.original_a5,
        stronger:verdict.stronger, accepted:false, original_files_verified:206, original_bytes_verified:original_bytes,
        complete_stoploss_distributions:64, complete_stoploss_knots:verdict.knots,
        new_actor_or_dp_calls:0, native_full64_arithmetic:false, original_counts:result["counts"].clone(),
        old_X_score_word_gate_claimed:false, complete_X_MARGIN_policy_cache_qualified:true, production_adoption:false,
    })
}

pub(super) fn recheck(
	result: &Value,
	baseline: &Value,
	margin: &Value,
	distributions: &Value,
	deadline: &impl Fn() -> Result<()>,
) -> Result<Verdict> {
	let keys: Vec<String> = groups().iter().map(|g| (*g).to_owned()).collect();
	exact_keys(distributions, &keys)?;
	for name in ["A", "X"] {
		exact_keys(&baseline["root_distributions"][name], &keys)?;
	}
	let actual = rational_roots(&result["root_values_exact"])?;
	let a = rational_roots(&baseline["A_roots"])?;
	let x = rational_roots(&baseline["X_roots"])?;
	exact_keys(&margin["all64_root_comparison"], &roots())?;
	exact_keys(&result["all64_root_comparison"], &roots())?;
	exact_keys(
		&result["unchanged_stronger_full64_gates"]["complete_stoploss_checks"],
		&roots(),
	)?;
	let zero = Rat::integer(0);
	let (mut sum_a, mut sum_x, mut sum_margin) = (zero.clone(), zero.clone(), zero.clone());
	let mut sums = BTreeMap::new();
	let mut deltas = BTreeMap::new();
	for root in roots() {
		deadline()?;
		let delta = actual[&root].sub(&x[&root])?;
		deltas.insert(root.clone(), delta.clone());
		let da = actual[&root].sub(&a[&root])?;
		let dm = actual[&root].sub(&Rat::value(
			&margin["all64_root_comparison"][&root]["actual"],
		)?)?;
		sum_a = sum_a.add(&da)?;
		sum_x = sum_x.add(&delta)?;
		sum_margin = sum_margin.add(&dm)?;
		let (world, law) = root.split_once('/').context("fixed root")?;
		let group = format!(
			"{}/{}",
			world.split('_').next().context("fixed group")?,
			law
		);
		let prior = sums.remove(&group).unwrap_or_else(|| zero.clone());
		sums.insert(group, prior.add(&da)?);
		let row = &result["all64_root_comparison"][&root];
		if Rat::value(&row["actual"])? != actual[&root]
			|| Rat::value(&row["A"])? != a[&root]
			|| Rat::value(&row["AXIS1"])? != x[&root]
			|| Rat::value(&row["delta_A"])? != da
			|| Rat::value(&row["delta_AXIS1"])? != delta
			|| Rat::value(&row["MARGIN"])?
				!= Rat::value(&margin["all64_root_comparison"][&root]["actual"])?
			|| Rat::value(&row["delta_MARGIN"])? != dm
		{
			bail!("complete root table/provenance comparison differs");
		}
		if Rat::value(&result["unchanged_stronger_full64_gates"]["root_deltas_vs_X"][&root])?
			!= delta
		{
			bail!("original per-root stronger delta differs");
		}
	}
	let mut cvar = BTreeMap::new();
	let mut es0 = BTreeMap::new();
	let mut stoploss_ok = true;
	let mut knots_count = 0usize;
	for group in groups() {
		deadline()?;
		let new = group_distribution(&distributions, group)?;
		let old_a = group_distribution(&baseline["root_distributions"]["A"], group)?;
		let old_x = group_distribution(&baseline["root_distributions"]["X"], group)?;
		let (nc, ne) = exact::metrics(&exact::mixture(&new)?)?;
		let (ac, ae) = exact::metrics(&exact::mixture(&old_a)?)?;
		let (xc, xe) = exact::metrics(&exact::mixture(&old_x)?)?;
		for (record, cv, es) in [
			(&result["root_mixture_risk_metrics"][group], &nc, &ne),
			(&baseline["A_risk"][group], &ac, &ae),
			(&baseline["X_risk"][group], &xc, &xe),
		] {
			if Rat::value(&record["lower_CVaR_5_percent"])? != *cv
				|| Rat::value(&record["expected_shortfall_at_zero"])? != *es
			{
				bail!("original mixture-before-quantile risk definition differs");
			}
		}
		cvar.insert(group.to_owned(), nc.sub(&ac)?);
		es0.insert(group.to_owned(), ne.sub(&ae)?);
		let (g, law) = group.split_once('/').context("fixed group/law")?;
		for world in 0..16 {
			deadline()?;
			let root = format!("{g}_{world:02}/{law}");
			let knots = exact::all_stoploss(&new[world], &old_x[world])?;
			knots_count = knots_count
				.checked_add(knots.len())
				.context("bounded exact knots")?;
			if knots_count > 186624 {
				bail!("complete all64 knot cap exceeded");
			}
			let safe = knots.iter().all(|(_, delta)| *delta <= zero);
			stoploss_ok &= safe;
			let record =
				&result["unchanged_stronger_full64_gates"]["complete_stoploss_checks"][&root];
			if bool_value(&record["safe"])? != safe
				|| record["new_atoms"].as_u64() != Some(new[world].len() as u64)
				|| record["old_atoms"].as_u64() != Some(old_x[world].len() as u64)
			{
				bail!("retained complete stoploss outcome differs");
			}
			let recorded = record["knots"]
				.as_array()
				.context("complete exact knot ledger")?;
			if recorded.len() > 2917 {
				bail!("bounded original knot ledger");
			}
			let mut seen = BTreeMap::new();
			for row in recorded {
				let knot = Rat::value(&row["knot"])?;
				let delta = Rat::value(&row["new_minus_old"])?;
				if seen.insert(knot, delta).is_some() {
					bail!("duplicate exact risk knot");
				}
			}
			let computed: BTreeMap<_, _> = knots.iter().cloned().collect();
			for (knot, delta) in &knots {
				if seen.get(knot) != Some(delta) {
					bail!("original risk ledger omits or changes a support knot");
				}
			}
			// The original ledger may also include zero. Such extras must be true,
			// and cannot substitute for any knot from either full support.
			for (knot, delta) in seen {
				if !computed.contains_key(&knot)
					&& exact::stoploss(&new[world], &knot)?
						.sub(&exact::stoploss(&old_x[world], &knot)?)?
						!= delta
				{
					bail!("extra recorded exact risk knot differs");
				}
			}
		}
	}
	let flags = map(
		&result["truthful_evidence"],
		"complete typed original execution flags",
	)?;
	let required = [
		"whole_source_and_profile_bound",
		"parent_word_identity",
		"one_REPAIR_W2_word_and_REPAIR_bias_only",
		"complete_actual_forward",
		"baseline_full_score_word_and_complete_policy_cache_gate",
		"whole_graph_contract",
		"actual_value_and_legacy_risk_complete",
		"risk_mean_correction_identity",
	];
	if flags.len() != required.len() || required.iter().any(|k| !flags.contains_key(*k)) {
		bail!("complete original execution evidence required");
	}
	let mut evidence = true;
	for key in required {
		evidence &= bool_value(&flags[key])?;
	}
	let original_a5 = BTreeMap::from([
		("evidence_complete".into(), evidence),
		("strict_primary_mean_gain".into(), sum_a > zero),
		(
			"four_group_primary_mean_non_drop".into(),
			sums.values().all(|v| *v >= zero),
		),
		(
			"four_group_legacy_CVaR_non_drop".into(),
			cvar.values().all(|v| *v >= zero),
		),
		(
			"four_group_legacy_shortfall_non_increase".into(),
			es0.values().all(|v| *v <= zero),
		),
	]);
	let positive = |prefix: &str, limit: usize| {
		(0..limit).any(|i| {
			["learned", "independent"]
				.iter()
				.all(|law| deltas[&format!("{prefix}_{i:02}/{law}")] > zero)
		})
	};
	let stronger = BTreeMap::from([
		(
			"per_root_J_non_drop_vs_X".into(),
			deltas.values().all(|v| *v >= zero),
		),
		(
			"every_world_law_complete_stoploss_nonincrease_vs_X".into(),
			stoploss_ok,
		),
		(
			"both_laws_strict_positive_in_an_IID_world".into(),
			positive("iid", 16),
		),
		(
			"both_laws_strict_positive_in_a_non_ood15_OOD_world".into(),
			positive("ood", 15),
		),
		(
			"full64_mean_J_strictly_above_MARGIN".into(),
			sum_margin > zero,
		),
	]);
	eq_flags(
		&result["original_A5_numerical_gates_with_new_explicit_cache_evidence"]["gates"],
		&original_a5,
	)?;
	eq_flags(
		&result["unchanged_stronger_full64_gates"]["gates"],
		&stronger,
	)?;
	if Rat::value(
		&result["original_A5_numerical_gates_with_new_explicit_cache_evidence"]["delta_J_exact"],
	)? != sum_a.div_int(64)?
		|| Rat::value(&result["unchanged_stronger_full64_gates"]["J_delta_all64_vs_X"])?
			!= sum_x.div_int(64)?
		|| Rat::value(&result["unchanged_stronger_full64_gates"]["J_delta_all64_vs_MARGIN"])?
			!= sum_margin.div_int(64)?
	{
		bail!("complete exact aggregate objectives differ");
	}
	let accepted = original_a5.values().all(|b| *b) && stronger.values().all(|b| *b);
	if bool_value(&result["passes_all_quality_gates"])? != accepted {
		bail!("original completed execution was misreported as quality acceptance");
	}

	deadline()?;
	Ok(Verdict {
		original_a5,
		stronger,
		accepted,
		knots: knots_count,
	})
}

#[cfg(test)]
#[path = "negative_full64_tests.rs"]
mod tests;
