// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! SOURCE-ONLY: consume the one completed real24 common-law loss experiment.
//! This is bounded saved-evidence consumption, not a fresh native/value run.
//! Fixed whole-file pins prevent callers from supplying their own pass flags.
//! The original complete archive is retained by hash; this module does not
//! decode ZIP members or claim authentication against another same-UID writer.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const KEY: &str = "wsp601614-rawmass-saved-potentials-threeworld24-20261220-v1";
const PROTOCOL: &str = "71498b1dc374b6bbd76448fbd36d9f8180ca5a8e6ff437fd475215565ecdd5ee";
const R3: &str = "90bfccc4a25c7facf56fa960f6cd613ee994602a7ed7cc97b3e9ec8ea80b1aff";
const R1: &str = "fcfcab250494f24bdbf63d086aa6b8246ac35e13f4978cfb432eb033feb29348";
const PROBLEM: &str = "f5bc58a5959ea82b20a766c6ed68a58dd047f029dec7a9feb65ee863a8799cef";
const KERNEL: &str = "b4583ade25928955507dbbc588dc8e0eb2770d335ba153530d9c91fbf50b4d6a";
const MAX_FILE: u64 = 2 * 1024 * 1024;
const MAX_TOTAL: u64 = 4 * 1024 * 1024;
const MAX_CONTRACT: u64 = 128 * 1024;
const ROLES: &[&str] = &[
	"archive", "archive_byte_review", "worker", "roots", "calls", "graphs",
	"source_admission", "profile", "completion", "launcher", "mirror", "protocol",
	"request", "tool", "root_admission", "root_byte_review", "prior_exact",
	"prior_binding", "prior_domain", "prior_worker", "prior_lifted_q",
];
const CASES: &[(&str, u64, u64)] = &[
	("old33_08_train_07", 8, 319),
	("old33_10_train_09", 10, 311),
	("exposed128_iid_46", 95, 991),
];

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Pin {
	bytes: u64,
	sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FrozenPins {
	schema: String,
	files: BTreeMap<String, Pin>,
}

/// Constructed only from read_artifact's verified original owner manifest.
/// Source generation zero and published generation one are different fields.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OwnerBinding {
	pub owner_sha256: String,
	pub implementation_sha256: String,
	pub kernel_identity_sha256: String,
	pub patch_request_id: String,
	pub patch_request_digest: String,
	pub source_gzip_sha256: String,
	pub target_gzip_sha256: String,
	pub source_head196_sha256: String,
	pub target_head196_sha256: String,
	pub non_q_raw_commitment_sha256: String,
	pub problem_sha256: String,
	pub patch_protocol_sha256: String,
	pub native_source_generation: u64,
	pub published_artifact_generation: u64,
	pub direction: u64,
}

pub struct OwnedSubject<'a> {
	pub artifact_id: &'a str,
	pub binding: OwnerBinding,
	pub complete_target_head: &'a [u8],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Contract {
	schema: String,
	scientific_key: String,
	expected_owner: OwnerBinding,
	/// Only file locations are relocatable. Identities come from compiled pins.
	files: BTreeMap<String, String>,
}

fn sha(raw: &[u8]) -> String {
	Sha256::digest(raw).iter().map(|x| format!("{x:02x}")).collect()
}

fn valid_sha(value: &str) -> bool {
	value.len() == 64
		&& value.bytes().all(|x| x.is_ascii_digit() || (b'a'..=b'f').contains(&x))
}

fn require(condition: bool, label: &str) -> Result<()> {
	if !condition {
		bail!("saved real24 value evidence rejected: {label}");
	}
	Ok(())
}

fn unique(raw: &[u8]) -> Result<Value> {
	crate::mcp::rea_evidence::parse_unique_json(raw)
}

fn boolean(value: &Value, field: &str, expected: bool) -> Result<()> {
	require(value.get(field).and_then(Value::as_bool) == Some(expected), field)
}

fn integer(value: &Value, field: &str, expected: u64) -> Result<()> {
	require(value.get(field).and_then(Value::as_u64) == Some(expected), field)
}

fn pin_matches(value: &Value, bytes: &[u8]) -> bool {
	value.get("bytes").and_then(Value::as_u64) == Some(bytes.len() as u64)
		&& value.get("sha256").and_then(Value::as_str) == Some(sha(bytes).as_str())
}

fn one<'a>(rows: &'a Value, field: &str, name: &str) -> Result<&'a Value> {
	let rows = rows.as_array().context("original pin list")?;
	let found: Vec<_> = rows.iter().filter(|x| x[field] == name).collect();
	require(found.len() == 1, "unique original pin")?;
	Ok(found[0])
}

fn canonical_positive_integer(value: &Value) -> Result<u64> {
	let token = value.as_str().context("root bound is an exact integer string")?;
	require(!token.is_empty() && token.len() <= 20, "root integer extent")?;
	let number = token.parse::<u64>().context("nonnegative exact root integer")?;
	require(number > 0 && number.to_string() == token, "strict positive root bound")?;
	Ok(number)
}

async fn read_pin(path: &str, pin: &Pin, roots: &[PathBuf]) -> Result<Vec<u8>> {
	require(path.len() <= 4096 && crate::mcp::weight_config::absolute_normal_path(path),
		"bounded absolute evidence path")?;
	require(pin.bytes > 0 && pin.bytes <= MAX_FILE && valid_sha(&pin.sha256),
		"finite compiled file pin")?;
	let raw = crate::mcp::rea_files::read_bounded(Path::new(path), roots, MAX_FILE).await?;
	require(raw.len() as u64 == pin.bytes && sha(&raw) == pin.sha256,
		"complete saved bytes and compiled SHA")?;
	Ok(raw)
}

fn check_owner(contract: &Contract, owned: &OwnedSubject<'_>) -> Result<()> {
	let b = &owned.binding;
	require(contract.schema == "hepta.weight.saved-rawmass-root-loss-contract.real24.v1"
		&& contract.scientific_key == KEY && contract.expected_owner == *b,
		"exact current owner and patch binding")?;
	for value in [
		&b.owner_sha256, &b.implementation_sha256, &b.kernel_identity_sha256,
		&b.patch_request_id, &b.patch_request_digest, &b.source_gzip_sha256,
		&b.target_gzip_sha256, &b.source_head196_sha256, &b.target_head196_sha256,
		&b.non_q_raw_commitment_sha256, &b.problem_sha256, &b.patch_protocol_sha256,
	] {
		require(valid_sha(value), "owner binding digest")?;
	}
	require(owned.artifact_id.strip_prefix("wg64_").is_some_and(valid_sha)
		&& b.source_gzip_sha256 == R3 && b.target_gzip_sha256 == R1
		&& b.problem_sha256 == PROBLEM && b.native_source_generation == 0
		&& b.published_artifact_generation == 1 && b.direction == 0
		&& owned.complete_target_head.len() == 196 * 8
		&& sha(owned.complete_target_head) == b.target_head196_sha256,
		"original forward artifact, exact full model and complete head")
}

fn check_terminal(raw: &BTreeMap<String, Vec<u8>>, docs: &BTreeMap<String, Value>) -> Result<()> {
	let worker = &docs["worker"];
	let launcher = &docs["launcher"];
	let completion = &docs["completion"];
	let mirror = &docs["mirror"];
	require(worker["schema"] == "hepta.rawmass-real-value24.result.v1"
		&& launcher["schema"] == "hepta.rawmass-real-value24.launch-result.v1"
		&& completion["schema"] == "hepta.rawmass-real-value24.completion.v1"
		&& mirror["schema"] == "hepta.rawmass-real-value24.persistent-terminal-mirror.v1",
		"actual producer schemas")?;
	for document in [worker, launcher] {
		require(document["execution_key"] == KEY && document["protocol_sha256"] == PROTOCOL,
			"one original successful execution identity")?;
		boolean(document, "passed", true)?;
		boolean(document, "automatic_retry", false)?;
		boolean(document, "NDU_quality_admission", false)?;
		boolean(document, "production_admission", false)?;
	}
	boolean(worker, "scientific_completed", true)?;
	boolean(completion, "passed", true)?;
	boolean(completion, "functional_and_resource_passed", true)?;
	boolean(completion, "terminal_mirror_passed", true)?;
	boolean(mirror, "passed", true)?;
	// The small mirror is not the archive; never inflate its preservation claim.
	boolean(mirror, "full_native_archive_retained", false)?;
	integer(launcher, "unique_fork_started", 1)?;
	integer(launcher, "child_returncode", 0)?;
	integer(launcher, "raw_wait_status", 0)?;
	boolean(launcher, "actual_observed_CPU_within_30s", true)?;
	boolean(launcher, "immutable_inputs_verified_after_terminal", true)?;
	require(launcher["failure"].is_null() && launcher["stop_reason"].is_null()
		&& !launcher.as_object().context("launcher object")?.contains_key("final_identity_error")
		&& pin_matches(&launcher["worker_result"], &raw["worker"])
		&& launcher["worker_counters"] == worker["counters"], "whole worker terminal")?;
	let terminal = &docs["tool"]["terminal"];
	integer(terminal, "exit_code", 0)?;
	require(terminal.get("session_id").is_none(), "external process actually terminated")?;
	let observed = unique(terminal["output"].as_str().context("original terminal stdout")?.as_bytes())?;
	for name in ["completion_passed", "launch_result_passed", "terminal_mirror_passed"] {
		boolean(&observed, name, true)?;
	}
	require(observed["completion_sha256"] == sha(&raw["completion"])
		&& observed["completion_bytes"] == raw["completion"].len(), "external complete receipt identity")?;
	for (name, role) in [("WORKER_RESULT.json", "worker"), ("CALL_RESULTS.json", "calls") ] {
		require(pin_matches(one(&mirror["files"], "path", name)?, &raw[role]), "actual mirror link")?;
	}
	let files = completion["files"].as_array().context("complete execution inventory")?;
	require(files.len() == 167, "complete original exec and claim inventory")?;
	let mut total = 0u64;
	let mut seen = BTreeSet::new();
	for pin in files {
		let root = pin["root"].as_str().context("inventory root")?;
		let path = pin["path"].as_str().context("inventory path")?;
		require(matches!(root, "execution" | "claim") && !path.starts_with('/')
			&& !path.split('/').any(|x| x == ".." || x.is_empty())
			&& seen.insert((root, path)), "closed unique relative inventory")?;
		total = total.checked_add(pin["bytes"].as_u64().context("inventory byte count")?)
			.context("inventory sum overflow")?;
	}
	integer(completion, "bytes_before_completion", total)?;
	let reviewed = &docs["root_byte_review"];
	boolean(reviewed, "passed", true)?;
	integer(reviewed, "new_scientific_calls", 0)?;
	integer(reviewed, "full_execution_and_claim_files", 167)?;
	integer(reviewed, "all_complete_output_pairs_byte_equal", 24)?;
	boolean(reviewed, "native_qualification_flags_all_zero", true)?;
	require(reviewed["files"] == completion["files"]
		&& pin_matches(&reviewed["completion"], &raw["completion"]), "independent complete byte-review link")?;
	let archived = &docs["archive_byte_review"];
	require(pin_matches(&archived["archive"], &raw["archive"]), "complete original archive identity")?;
	integer(archived, "all_members_reread", 215)?;
	integer(archived, "all_payload_hashes_verified", 214)?;
	integer(archived, "complete_actual_files", 168)?;
	integer(archived, "new_scientific_calls", 0)?;
	Ok(())
}

// The raw numerator is T(W)-W, without a direction-dependent sign flip.
// Lower potentials require nonnegative numerators; upper potentials require
// nonpositive numerators. Zero is valid in both directions.
fn check_residual_counts(summary: &Value, states: u64, direction: u64) -> Result<()> {
	require(matches!(direction, 1 | 2), "known potential direction")?;
	integer(summary, "direction", direction)?;
	integer(summary, "mathematically_refused_rows", 0)?;
	integer(summary, "first_refused_row", u64::MAX)?;
	let positive = summary.get("positive_numerators").and_then(Value::as_u64)
		.context("positive numerator count is u64")?;
	let negative = summary.get("negative_numerators").and_then(Value::as_u64)
		.context("negative numerator count is u64")?;
	let zero = summary.get("zero_numerators").and_then(Value::as_u64)
		.context("zero numerator count is u64")?;
	let total = positive.checked_add(negative).and_then(|n| n.checked_add(zero))
		.context("numerator count sum overflow")?;
	require(total == states, "complete numerator count partition")?;
	integer(summary, if direction == 1 { "negative_numerators" } else { "positive_numerators" }, 0)
}

fn check_graphs(raw: &BTreeMap<String, Vec<u8>>, docs: &BTreeMap<String, Value>) -> Result<()> {
	let worker = &docs["worker"];
	for (field, role) in [("calls", "calls"), ("graph_manifest", "graphs"),
		("root_enclosure_results", "roots"), ("source_admission", "source_admission"),
		("profile", "profile")] {
		require(pin_matches(&worker[field], &raw[role]), "worker complete object links")?;
	}
	for name in ["all_row_inequalities_passed", "all_six_strict_negative_root_bounds",
		"native_source_whole_DAG_NDU_production_flags_all_zero", "common_law_not_candidate_own",
		"all_original_46686_and_fixed177_outcomes_unchanged"] { boolean(worker, name, true)?; }
	for name in ["new_model_quality_improvement", "general_Fraction_directly_accepted_by_native",
		"event_stream_poisoned"] { boolean(worker, name, false)?; }
	integer(worker, "complete_native_graphs", 24)?;
	integer(worker, "reference_graphs", 24)?;
	integer(worker, "complete_native_rows", 12968)?;
	integer(worker, "complete_native_edges", 6676)?;
	integer(worker, "mathematically_refused_graphs", 0)?;
	integer(worker, "new_Actor", 0)?;
	integer(worker, "new_value_DP", 0)?;
	require(worker["kernel_sha256"] == KERNEL, "qualified rawmass implementation")?;
	let counters = &worker["counters"];
	for (name, value) in [("target_call_intents",24), ("target_calls_returned",24),
		("reference_intents",24), ("reference_returns",24), ("condition_pass_returns",24),
		("root_finalization_intents",1), ("root_finalization_returns",1),
		("fegetenv_call_intents",73), ("fegetenv_calls_returned",73),
		("fesetenv_call_intents",24), ("fesetenv_calls_returned",24)] {
		integer(counters, name, value)?;
	}
	for name in ["MCP_calls", "owner_publications", "new_model_candidates",
		"model_Actor_DP_RN32_solver_training_calls", "source_generations", "top_level_emit_calls",
		"scalar_helper_external_calls", "old_functional_gates_repeated", "pre_store_refusal_returns",
		"mathematical_rejection_returns"] { integer(counters, name, 0)?; }
	require(worker["source_function_entries"] == worker["source_function_returns"]
		&& worker["source_function_entries"] == worker["source_function_entry_caps"],
		"same original source-call closure")?;
	let calls = docs["calls"].as_array().context("24 complete actual calls")?;
	let graphs = docs["graphs"]["graphs"].as_array().context("24 fixed graph bindings")?;
	require(calls.len() == 24 && graphs.len() == 24, "24 complete graph/call pairs")?;
	let mut states = 0u64;
	let mut edges = 0u64;
	for (i, (call, graph)) in calls.iter().zip(graphs).enumerate() {
		let (case, original_ordinal, n) = CASES[i / 8];
		let law = if i % 8 < 4 { "independent" } else { "learned" };
		let arm = if i % 4 < 2 { "reference_r3" } else { "native_final" };
		let model = if i % 4 < 2 { R3 } else { R1 };
		let mode = if i % 2 == 0 { "lower" } else { "upper" };
		integer(call, "ordinal", i as u64)?;
		integer(graph, "ordinal", i as u64)?;
		require(call["name"] == graph["name"]
			&& call["entry"] == "hia_bellman_rawmass_f64_potential_v1", "fixed actual graph identity")?;
		for name in ["passed", "all_rows_passed", "complete_output_reference_equal", "complete_output_equal",
			"readonly_inputs_unchanged", "inputs_physically_readonly", "canaries_unchanged",
			"host_environment_restored", "mxcsr_preserved_and_original_restored",
			"x87_control_word_preserved_and_restored", "source_binding_passed"] { boolean(call, name, true)?; }
		for name in ["full_u64_return", "ABI_status_high32", "Core_status_low32"] { integer(call, name, 0)?; }
		let shape = &graph["shape"];
		require(shape["case_id"] == case && shape["law"] == law && shape["arm"] == arm
			&& shape["mode"] == mode, "fixed policy/law/lower-upper order")?;
		integer(shape, "case_ordinal", original_ordinal)?;
		integer(shape, "states", n)?;
		let summary = &call["bellman_summary"];
		for (name, value) in [("DONE",1), ("states",n), ("attempted_rows",n),
			("completed_rows",n), ("direction",if mode == "lower" {1} else {2}),
			("magnitude_limbs",66), ("grid_shift",2148)] { integer(summary, name, value)?; }
		check_residual_counts(summary, n, if mode == "lower" { 1 } else { 2 })?;
		for name in ["source_qualified", "whole_DAG_qualified", "NDU_admitted", "production"] {
			integer(summary, name, 0)?;
		}
		let e = shape["edges"].as_u64().context("graph edge count")?;
		integer(summary, "edges", e)?;
		states = states.checked_add(n).context("row sum overflow")?;
		edges = edges.checked_add(e).context("edge sum overflow")?;
		let commitments = &graph["binding"]["commitments"];
		let policy = &one(commitments, "role", "policy")?["payload"];
		let law_binding = &one(commitments, "role", "law")?["payload"];
		require(policy["model_sha256"] == model && policy["arm"] == arm
			&& law_binding["law"] == law && law_binding["case_id"] == case,
			"whole model and common-law provenance")?;
		boolean(law_binding, "common_not_candidate_own", true)?;
		let output = &call["output"];
		require(output["bytes"] == graph["expected_output"]["bytes"]
			&& output["sha256"] == graph["expected_output"]["sha256"], "whole workspace reference identity")?;
		let path = format!("worker/native_outputs/{i:02}.bin");
		let pin = one(&docs["completion"]["files"], "path", &path)?;
		require(pin["root"] == "execution" && pin["bytes"] == output["bytes"]
			&& pin["sha256"] == output["sha256"], "complete collection contains each actual output")?;
	}
	require(states == 12968 && edges == 6676, "complete fixed real24 row/edge totals")?;
	Ok(())
}

fn check_roots(docs: &BTreeMap<String, Value>) -> Result<Value> {
	let bounds = docs["roots"]["fixed_root_bounds"].as_array().context("six strict loss bounds")?;
	require(bounds.len() == 6, "six fixed common-law roots")?;
	for (i, bound) in bounds.iter().enumerate() {
		let case = CASES[i / 2].0;
		let law = if i % 2 == 0 { "independent" } else { "learned" };
		require(bound["case_id"] == case && bound["law"] == law, "fixed root and law")?;
		integer(bound, "root", 0)?;
		integer(bound, "grid_denominator_power_two", 45)?;
		canonical_positive_integer(&bound["r3_lower_minus_r1_upper_grid"])?;
		for name in ["strict_loss_enclosure", "root_comparison_evaluated",
			"common_law_not_candidate_own", "interpretation_requires_all_source_and_lower_upper_row_gates"] {
			boolean(bound, name, true)?;
		}
		boolean(bound, "new_model_quality_or_deployment_admission", false)?;
		let wanted: Vec<u64> = (4*i as u64..4*i as u64+4).collect();
		require(bound["required_graph_ordinals"] == serde_json::to_value(wanted)?,
			"root bound depends on the same four checked graphs")?;
	}
	require(docs["root_byte_review"]["strict_negative_root_bounds"] == docs["roots"]["fixed_root_bounds"],
		"independent root saved-byte review")?;
	Ok(docs["roots"]["fixed_root_bounds"].clone())
}

fn prior_structure(owned: &OwnedSubject<'_>, raw: &BTreeMap<String, Vec<u8>>,
	docs: &BTreeMap<String, Value>) -> Result<Value> {
	let prior = &docs["prior_exact"];
	let worker = &docs["prior_worker"];
	let binding = &docs["prior_binding"];
	require(worker["scientific_key"] == "wsp601614-q147-native-final-rn32-original46686-20261220-v1"
		&& worker["candidate"] == binding["candidate"] && binding["candidate"]["sha256"] == R1,
		"earlier structural result belongs to this full candidate")?;
	integer(prior, "all_original_constraint_checks_including_radius", 46686)?;
	boolean(prior, "passed", false)?;
	boolean(prior, "original_parent_R4_pass", true)?;
	boolean(worker, "exact_original46686_passed", false)?;
	boolean(&docs["prior_domain"], "rounded_original_outer_box_passed", true)?;
	let old = prior["old_failed_indices"].as_array().context("original old failure indices")?;
	let new = prior["new_failed_indices"].as_array().context("original new failure indices")?;
	require(old.len() == 23 && new.len() == 4, "prior 23/4 failures stay rejected")?;
	for (name, role) in [("EXACT_ORIGINAL46686_RESULT.json", "prior_exact"),
		("CANDIDATE_BINDING.json", "prior_binding"), ("PARAMETER_DOMAIN_DIAGNOSTICS.json", "prior_domain"),
		("CANDIDATE_Q147_EXACT_LIFT.f64le", "prior_lifted_q")] {
		require(pin_matches(one(&worker["retained_outputs"], "path", name)?, &raw[role]),
			"earlier complete structural object links")?;
	}
	require(raw["prior_lifted_q"].as_slice() == &owned.complete_target_head[..147*8],
		"original R1 stored Q words equal current owned complete head")?;
	Ok(json!({"original46686_admitted":false, "old_failed_indices":old, "new_failed_indices":new,
		"original_parent_R4_pass":true, "rounded_original_outer_box_passed":true,
		"original_exact_result_sha256":sha(&raw["prior_exact"]),
		"structural_and_value_rejections_are_separate":true,
		"new_original46686_calls":0}))
}

/// Completed loss is Ok(gate_accepted=false); incomplete or conflicting bytes
/// are Err. Both enter the existing owner's fixed-key inverse, with distinct
/// journal evidence. This finite consumer has no positive quality-admission arm.
pub async fn consume(contract_path: &str, contract_sha256: &str,
	owned: OwnedSubject<'_>, roots: &[PathBuf]) -> Result<Value> {
	require(valid_sha(contract_sha256) && contract_path.len() <= 4096
		&& crate::mcp::weight_config::absolute_normal_path(contract_path), "contract identity/path")?;
	let contract_raw = crate::mcp::rea_files::read_bounded(Path::new(contract_path), roots, MAX_CONTRACT).await?;
	require(!contract_raw.is_empty() && sha(&contract_raw) == contract_sha256, "whole contract identity")?;
	let contract: Contract = serde_json::from_value(unique(&contract_raw)?)?;
	check_owner(&contract, &owned)?;
	let frozen: FrozenPins = serde_json::from_value(unique(include_bytes!("weight_saved_rawmass_value_pins.json"))?)?;
	let wanted: BTreeSet<_> = ROLES.iter().copied().collect();
	require(frozen.schema == "hepta.weight.saved-rawmass-root-loss-pins.real24.v1"
		&& frozen.files.keys().map(String::as_str).collect::<BTreeSet<_>>() == wanted
		&& contract.files.keys().map(String::as_str).collect::<BTreeSet<_>>() == wanted,
		"closed compiled and supplied role sets")?;
	let total = frozen.files.values().try_fold(0u64, |n, pin|
		n.checked_add(pin.bytes).context("evidence sum overflow"))?;
	require(total <= MAX_TOTAL, "total saved-evidence byte cap")?;
	let mut raw = BTreeMap::new();
	let mut docs = BTreeMap::new();
	for role in ROLES {
		let bytes = read_pin(&contract.files[*role], &frozen.files[*role], roots).await?;
		if !matches!(*role, "archive" | "prior_lifted_q") { docs.insert((*role).to_owned(), unique(&bytes)?); }
		raw.insert((*role).to_owned(), bytes);
	}
	require(sha(&raw["protocol"]) == PROTOCOL, "original real24 producer protocol")?;
	check_terminal(&raw, &docs)?;
	check_graphs(&raw, &docs)?;
	let bounds = check_roots(&docs)?;
	let prior = prior_structure(&owned, &raw, &docs)?;
	for role in ROLES {
		require(read_pin(&contract.files[*role], &frozen.files[*role], roots).await? == raw[*role],
			"all saved bytes unchanged at return")?;
	}
	require(crate::mcp::rea_files::read_bounded(Path::new(contract_path), roots, MAX_CONTRACT).await?
		== contract_raw, "contract unchanged at return")?;
	Ok(json!({
		"schema":"hepta.weight.saved-rawmass-root-loss-decision.real24.v1",
		"gate_accepted":false, "completed_saved_value_evidence":true,
		"value_rejection":true, "reason":"six_strict_common_law_root_losses",
		"artifact_id":owned.artifact_id, "owner_binding":owned.binding,
		"gate_contract_sha256":contract_sha256, "scientific_key":KEY,
		"original_protocol_sha256":PROTOCOL, "original_worker_sha256":sha(&raw["worker"]),
		"original_complete_archive_sha256":sha(&raw["archive"]),
		"compiled_evidence_pins":frozen.files, "complete_saved_evidence_bytes":total,
		"input_readback_complete":true, "strict_negative_root_bounds":bounds,
		"bound_direction":"V_R1(root)-V_R3(root) <= -positive_integer * 2^-45 < 0",
		"common_laws_not_candidate_own":true, "worlds":3, "native_graphs_previously_completed":24,
		"previous_original46686":prior, "requires_original_owner_inverse":true,
		"same_uid_writer_authentication_claimed":false,
		"archive_members_redecoded_in_consumer":false,
		"fresh_native_or_reference_value_validation":false,
		"new_native_value_calls":0, "new_DP_Actor_model_training_or_rounding_calls":0,
		"model_quality_admitted":false, "NDU_quality_admitted":false,
		"entire177_world_claim":false, "production_eligible":false,
		"source_modified":false, "incumbent_pointer_modified":false
	}))
}

// Called only by the one explicitly ignored owner integration test. These
// fixed metadata cases invoke no HIA, model, value, solver or file consumer.
#[cfg(test)]
pub(super) fn qualify_directional_residual_counts() -> Result<Value> {
	let row = |positive: u64, negative: u64, zero: u64, direction: u64| json!({
		"direction":direction, "positive_numerators":positive,
		"negative_numerators":negative, "zero_numerators":zero,
		"mathematically_refused_rows":0, "first_refused_row":u64::MAX
	});
	let mut cases: Vec<(&str, Value, u64, u64, bool)> = vec![
		("lower_positive", row(3,0,0,1), 3, 1, true),
		("upper_negative", row(0,3,0,2), 3, 2, true),
		("lower_reverse_sign", row(0,3,0,1), 3, 1, false),
		("upper_reverse_sign", row(3,0,0,2), 3, 2, false),
		("lower_all_zero", row(0,0,3,1), 3, 1, true),
		("upper_all_zero", row(0,0,3,2), 3, 2, true),
		("lower_positive_and_zero", row(2,0,1,1), 3, 1, true),
		("upper_negative_and_zero", row(0,2,1,2), 3, 2, true),
		("lower_mixed_signs", row(1,1,1,1), 3, 1, false),
		("upper_mixed_signs", row(1,1,1,2), 3, 2, false),
		("incomplete_count", row(2,0,0,1), 3, 1, false),
		("excess_count", row(4,0,0,1), 3, 1, false),
		("count_sum_overflow", row(u64::MAX,0,1,1), 3, 1, false),
		("direction_mismatch", row(3,0,0,2), 3, 1, false),
		("unknown_direction", row(0,0,3,3), 3, 3, false),
	];
	for (name, field, value) in [
		("negative_integer_count", "positive_numerators", json!(-1)),
		("string_count", "positive_numerators", json!("3")),
		("floating_count", "positive_numerators", json!(3.0)),
		("null_count", "positive_numerators", Value::Null),
		("unexpected_first_refusal", "first_refused_row", json!(0)),
		("nonzero_refusal_count", "mathematically_refused_rows", json!(1)),
	] {
		let mut input = row(3,0,0,1); input[field] = value;
		cases.push((name, input, 3, 1, false));
	}
	let mut missing = row(3,0,0,1);
	missing.as_object_mut().context("fixed metadata fixture object")?.remove("zero_numerators");
	cases.push(("missing_count", missing, 3, 1, false));
	require(cases.len() == 22, "fixed directional metadata case count")?;
	let mut reports = Vec::new();
	let mut accepted = 0u64;
	for (name, input, states, direction, expected) in cases {
		let observed = check_residual_counts(&input, states, direction);
		require(observed.is_ok() == expected, name)?;
		if observed.is_ok() { accepted += 1; }
		reports.push(json!({"name":name, "input":input, "states":states,
			"expected_direction":direction, "expected_accept":expected,
			"actual_accept":observed.is_ok(), "error":observed.err().map(|e|format!("{e:#}"))}));
	}
	require(accepted == 6, "fixed six accepted directional metadata cases")?;
	Ok(json!({"schema":"hepta.real24-owner.directional-residual-count-qualification.v1",
		"passed":true, "cases":reports, "accepted":accepted, "rejected":16,
		"new_native_or_value_or_model_or_DP_calls":0,
		"scope":"fixed metadata predicate, not a rerun of the original 24 value graphs"}))
}
