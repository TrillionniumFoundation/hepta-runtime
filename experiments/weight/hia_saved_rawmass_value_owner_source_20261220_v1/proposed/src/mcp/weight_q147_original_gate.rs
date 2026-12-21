// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! SOURCE-ONLY v2 owner extension: consume a completed original Q147 gate.
//! No matrix decode, rounding, head, solver, model, or HIA call occurs here.
//! The fixed R1 producer is deliberately distinct from the cumulative8 producer.
//! Receipts are commitments to reviewed research evidence, not authentication
//! against a writer with the same operating-system identity.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const KEY: &str = "wsp601614-q147-native-final-rn32-original46686-20261220-v1";
const NATIVE_KEY: &str = "wsp601614-q147-native-fixed-sweep-20261220-v1";
const PROTOCOL_SHA: &str = "c5072471d25e1006b4d51cc0daee7caeb99f53dd3b8390132b1f9bc6698a38fd";
const NATIVE_PROTOCOL_SHA: &str = "0aff4ca5c2b894f5a6348831599481843db0843f8ecde69517019c1af9f64375";
const NATIVE_POINT_SHA: &str = "0a98bb8a23a8d1f3d81eb65010b087e30a24194ac422d47f9b0c056ab9507f77";
const NATIVE_OUTPUT_SHA: &str = "9860c4605d92e37e019dc6ca9142b685e4e166ac5fb9deca9011852c81ccc822";
const PROBLEM_SHA: &str = "f5bc58a5959ea82b20a766c6ed68a58dd047f029dec7a9feb65ee863a8799cef";
const R3_SHA: &str = "90bfccc4a25c7facf56fa960f6cd613ee994602a7ed7cc97b3e9ec8ea80b1aff";
const MAX_FILE: usize = 512 * 1024;
const MAX_TOTAL: usize = 4 * 1024 * 1024;

const ROLES: &[&str] = &[
    "protocol", "worker", "exact", "domain", "candidate_binding", "native_binding",
    "fixed", "intent", "entry", "supervisor", "process", "tool", "archive_manifest",
    "local_manifest", "archive", "candidate_gzip", "lifted_q", "original_q",
];

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FilePin {
    pub path: String,
    pub bytes: usize,
    pub sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Contract {
    schema: String,
    scientific_key: String,
    expected_candidate_sha256: String,
    expected_candidate_head196_sha256: String,
    expected_owner_problem_sha256: String,
    expected_owner_protocol_sha256: String,
    files: BTreeMap<String, FilePin>,
}

/// Values originate in the original owner's fully verified private manifest.
/// No caller-supplied bool can substitute for read_artifact/projected.
pub struct OwnedSubject<'a> {
    pub source_gzip_sha256: &'a str,
    pub target_gzip_sha256: &'a str,
    pub target_head196_sha256: &'a str,
    pub problem_sha256: &'a str,
    pub protocol_sha256: &'a str,
    pub complete_target_head: &'a [u8],
}

fn sha(raw: &[u8]) -> String {
    Sha256::digest(raw).iter().map(|x| format!("{x:02x}")).collect()
}

fn valid_sha(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|x| x.is_ascii_digit() || (b'a'..=b'f').contains(&x))
}

fn unique(raw: &[u8]) -> Result<Value> {
    crate::mcp::rea_evidence::parse_unique_json(raw)
}

fn require(ok: bool, name: &str) -> Result<()> {
    if !ok { bail!("saved original46686 evidence binding failed: {name}"); }
    Ok(())
}

fn boolean(v: &Value, key: &str) -> Result<bool> {
    v.get(key).and_then(Value::as_bool).with_context(|| format!("missing bool: {key}"))
}

fn exact_bool(v: &Value, key: &str, wanted: bool) -> Result<()> {
    require(boolean(v, key)? == wanted, key)
}

fn integer(v: &Value, key: &str, wanted: u64) -> Result<()> {
    require(v.get(key).and_then(Value::as_u64) == Some(wanted), key)
}

fn empty(v: &Value, key: &str) -> Result<()> {
    require(v.get(key).and_then(Value::as_array).is_some_and(Vec::is_empty), key)
}

fn pin_matches(v: &Value, raw: &[u8]) -> bool {
    v.get("bytes").and_then(Value::as_u64) == Some(raw.len() as u64)
        && v.get("sha256").and_then(Value::as_str) == Some(sha(raw).as_str())
}

fn one_pin<'a>(rows: &'a Value, field: &str, name: &str) -> Result<&'a Value> {
    let rows = rows.as_array().context("original pin list")?;
    let matches: Vec<_> = rows.iter().filter(|r| r.get(field).and_then(Value::as_str) == Some(name)).collect();
    require(matches.len() == 1, "unique retained output role")?;
    Ok(matches[0])
}

fn indices(v: &Value, name: &str, bound: u64) -> Result<Vec<u64>> {
    let rows = v.get(name).and_then(Value::as_array).with_context(|| format!("missing {name}"))?;
    require(rows.len() <= bound as usize, "failure index count")?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let i = row.as_u64().context("integer failed index")?;
        require(i < bound && out.last().is_none_or(|p| *p < i), "ordered unique original failed index")?;
        out.push(i);
    }
    Ok(out)
}

fn json_document<'a>(docs: &'a BTreeMap<String, Value>, role: &str) -> Result<&'a Value> {
    docs.get(role).with_context(|| format!("missing JSON evidence role {role}"))
}

async fn pinned(pin: &FilePin, roots: &[PathBuf]) -> Result<Vec<u8>> {
    require(pin.bytes > 0 && pin.bytes <= MAX_FILE && valid_sha(&pin.sha256)
        && pin.path.len() <= 4096
        && crate::mcp::weight_config::absolute_normal_path(&pin.path), "finite original file pin")?;
    let raw = crate::mcp::rea_files::read_bounded(Path::new(&pin.path), roots, MAX_FILE as u64).await?;
    require(raw.len() == pin.bytes && sha(&raw) == pin.sha256, "whole input bytes and SHA")?;
    Ok(raw)
}

fn validate_contract(c: &Contract, owned: &OwnedSubject<'_>) -> Result<()> {
    let roles: BTreeSet<_> = c.files.keys().map(String::as_str).collect();
    require(c.schema == "hepta.weight.saved-original46686-contract.r1"
        && c.scientific_key == KEY && roles == ROLES.iter().copied().collect(), "closed R1 evidence contract")?;
    let mut total = 0usize;
    for pin in c.files.values() {
        total = total.checked_add(pin.bytes).context("input sum overflow")?;
        require(pin.bytes > 0 && pin.bytes <= MAX_FILE, "per-file 512KiB cap")?;
    }
    require(total <= MAX_TOTAL, "total 4MiB evidence cap")?;
    for s in [&c.expected_candidate_sha256, &c.expected_candidate_head196_sha256,
        &c.expected_owner_problem_sha256, &c.expected_owner_protocol_sha256] {
        require(valid_sha(s), "exact contract digest")?;
    }
    require(owned.source_gzip_sha256 == R3_SHA
        && c.expected_owner_problem_sha256 == PROBLEM_SHA
        && owned.problem_sha256 == c.expected_owner_problem_sha256
        && owned.protocol_sha256 == c.expected_owner_protocol_sha256
        && owned.target_gzip_sha256 == c.expected_candidate_sha256
        && owned.target_head196_sha256 == c.expected_candidate_head196_sha256
        && owned.complete_target_head.len() == 196 * 8
        && sha(owned.complete_target_head) == owned.target_head196_sha256, "original owned generation and head")?;
    require(c.files["protocol"].sha256 == PROTOCOL_SHA
        && c.files["original_q"].sha256 == NATIVE_POINT_SHA
        && c.files["original_q"].bytes == 147 * 8
        && c.files["lifted_q"].bytes == 147 * 8
        && c.files["candidate_gzip"].sha256 == owned.target_gzip_sha256, "R1 producer and unique endpoint")?;
    Ok(())
}

fn check_original_counts(result: &Value) -> Result<()> {
    let counts = &result["counts"];
    for (name, n) in [
        ("native_endpoint_bindings_started",1), ("native_endpoint_bindings_completed",1),
        ("candidate_freeze_intents",1), ("candidate_checkpoint_write_intents",1),
        ("candidate_checkpoints_created",1), ("RN32_coordinate_conversion_intents",147),
        ("RN32_coordinate_conversions",147), ("RN32_neighbour_checks",147),
        ("F32_exact_F64_lifts",147), ("actual_F32_to_F64_lift_word_checks",147),
        ("stored_reloaded_head_word_checks",196), ("shared_problem_load_completed",1),
        ("shared_integer_decoder_calls",1), ("original_rational_values_decoded",38483),
        ("final_exact_candidate_checks_started",1), ("final_exact_candidate_checks_completed",1),
        ("final_original_active_comparisons",13165), ("final_original_old_active_comparisons",8865),
        ("final_original_new_active_comparisons",4300), ("saved_old_constant_predicates_checked",11094),
        ("saved_new_constant_predicates_checked",6022), ("saved_fixed_B_trust_predicates_checked",16404),
        ("final_head_radius_checks",1), ("final_head_norm_summands",196),
    ] { integer(counts, name, n)?; }
    for name in ["training_steps","solver_calls","native_target_calls","Actor_calls","body_H_recomputations",
        "belief_clip_sigmoid_calls","DP_calls","new_labels","witness_selection_calls","common_compiler_calls",
        "new_B_dot_products","native_projection_postcheck_calls","Aq_training_products","AT_gradient_products"] {
        integer(counts, name, 0)?;
    }
    let products = counts["final_Q_exact_dot_products"].as_u64().context("finite exact form count")?;
    let terms = counts["final_Q_exact_dot_terms"].as_u64().context("finite exact term count")?;
    require(products <= 26330 && terms <= 1290170, "original exact evaluation count")?;
    Ok(())
}

fn check_terminal_chain(
    raw: &BTreeMap<String, Vec<u8>>,
    docs: &BTreeMap<String, Value>,
) -> Result<Value> {
    let worker = json_document(docs, "worker")?;
    let entry = json_document(docs, "entry")?;
    let supervisor = json_document(docs, "supervisor")?;
    let process = json_document(docs, "process")?;
    let tool = json_document(docs, "tool")?;
    let local = json_document(docs, "local_manifest")?;
    let archive_manifest = json_document(docs, "archive_manifest")?;
    for document in [worker, entry, supervisor, process, tool, archive_manifest] {
        require(document["scientific_key"] == KEY, "one original diagnostic key")?;
    }
    for e in [entry, supervisor] {
        exact_bool(e, "scientific_completed", true)?;
        exact_bool(e, "worker_import_started", true)?;
        exact_bool(e, "same_process_entry_receipt_not_an_independent_watchdog", true)?;
        exact_bool(e, "worker_scientific_completed_observation", true)?;
        exact_bool(e, "automatic_retry", false)?;
        integer(e, "worker_exit_code", 0)?;
        integer(e, "exit_code", 0)?;
        require(e["last_entry_stage"] == "worker_returned"
            && e["last_known_worker_counts"] == worker["counts"]
            && pin_matches(&e["worker_result"], &raw["worker"]), "entry bound to the actual whole worker")?;
    }
    exact_bool(supervisor, "archive_complete", true)?;
    require(supervisor.get("archive_error").is_none()
        && pin_matches(&supervisor["archive"], &raw["archive"]), "complete original archive hash")?;
    require(process["schema"] == "hepta.q147.native-endpoint-local-process-receipt.v1"
        && process["child_CPU_accounting_method"] == "Popen.wait plus RUSAGE_CHILDREN delta; not explicit wait4",
        "actual local process receipt kind")?;
    for (name, n) in [("subprocess_launch_attempts",1),("scientific_child_launches",1),
        ("child_exit_code",0),("parent_exit_code",0),("declared_artifacts_present",2)] {
        integer(process, name, n)?;
    }
    for name in ["child_timed_out","official_Colab_attestation_claimed","cloud_identity_replayed",
        "original_cloud_business_state_modified","automatic_retry","upstream_negative_native_inner_RESULT_modified"] {
        exact_bool(process, name, false)?;
    }
    exact_bool(process, "input_bytes_unchanged_after", true)?;
    require(process["launch_error"].is_null() && process.get("error").is_none()
        && process.get("cleanup_error_type").is_none(), "successful process without hidden failure")?;
    let user_cpu = process["child_user_CPU_seconds"].as_f64().context("original user CPU")?;
    let system_cpu = process["child_system_CPU_seconds"].as_f64().context("original system CPU")?;
    require(user_cpu.is_finite() && user_cpu >= 0.0 && system_cpu.is_finite() && system_cpu >= 0.0,
        "original nonnegative user and system costs")?;
    let cpu = user_cpu + system_cpu;
    let wall = process["child_wall_seconds"].as_f64().context("original child wall")?;
    require(cpu.is_finite() && (0.0..=46.0).contains(&cpu)
        && wall.is_finite() && (0.0..=63.0).contains(&wall), "original resource observations")?;
    require(tool["schema"] == "hepta.actual-tool-observation.v1", "original normal exec observation")?;
    let terminal = &tool["terminal"];
    integer(terminal, "exit_code", 0)?;
    require(terminal.get("session_id").is_none(), "outer tool actually terminated")?;
    let stdout = terminal["output"].as_str().context("complete terminal stdout")?;
    let terminal_json = unique(stdout.as_bytes())?;
    require(terminal_json["stage"] == "parent_terminal"
        && pin_matches(&terminal_json["receipt"], &raw["process"]), "terminal pins the full original process receipt")?;
    for (name, n) in [("exit_code",0),("child_exit_code",0),("scientific_child_launches",1)] {
        integer(&terminal_json, name, n)?;
    }
    let admission = &tool["frozen_request_and_root_admission"]["admission"];
    require(admission["scientific_key"] == KEY
        && admission["protocol_sha256"] == PROTOCOL_SHA
        && admission["envelope_sha256"] == process["envelope_sha256"]
        && admission["actual_unique_absolute_Q147_object_sha256"] == NATIVE_OUTPUT_SHA,
        "original dispatch admission and output identity")?;
    require(local["schema"] == "hepta.local-retained-artifacts.v1", "actual local collection schema")?;
    exact_bool(local, "official_provider_manifest", false)?;
    exact_bool(local, "presence_is_not_scientific_success", true)?;
    let files = local["files"].as_array().context("exact two local artifacts")?;
    require(files.len() == 2, "two declared artifacts")?;
    for (name, role) in [("OUTPUTS.zip","archive"),("SUPERVISOR_RESULT.json","supervisor")] {
        let expected = format!("{KEY}/{name}");
        let p = one_pin(&local["files"], "path", &expected)?;
        exact_bool(p, "present", true)?;
        require(pin_matches(p, &raw[role]), "complete collected artifact bytes")?;
    }
    integer(local, "total_bytes", (raw["archive"].len() + raw["supervisor"].len()) as u64)?;
    integer(process, "retained_declared_artifact_bytes", (raw["archive"].len() + raw["supervisor"].len()) as u64)?;
    exact_bool(archive_manifest, "scientific_completed", true)?;
    exact_bool(archive_manifest, "whole_RESULT_and_entry_flags_required_for_scientific_claim", true)?;
    exact_bool(archive_manifest, "all_partial_outputs_retained_without_retry", true)?;
    require(pin_matches(&archive_manifest["protocol_raw"], &raw["protocol"])
        && archive_manifest["protocol_raw"]["path"] == "ADMITTED_PROTOCOL.json",
        "original archive manifest protocol pin")?;
    let retained = worker["retained_outputs"].as_array().context("worker retained outputs")?;
    require(retained.len() == 17, "complete original worker output inventory")?;
    let archived = archive_manifest["files"].as_array().context("complete archived file list")?;
    require(archived.len() == retained.len() + 2, "archive inventory adds only worker and entry")?;
    let mut seen = BTreeSet::new();
    for p in archived {
        let name = p["path"].as_str().context("archive role")?;
        require(!name.contains('/') && !name.contains('\\') && seen.insert(name), "flat unique archive metadata")?;
        if name == "RESULT.json" {
            require(pin_matches(p, &raw["worker"]), "archive full worker result")?;
        } else if name == "ENTRY_RESULT.json" {
            require(pin_matches(p, &raw["entry"]), "archive original entry result")?;
        } else {
            require(p == one_pin(&worker["retained_outputs"], "path", name)?, "complete archived worker inventory")?;
        }
    }
    for (name, role) in [
        ("EXACT_ORIGINAL46686_RESULT.json","exact"),("PARAMETER_DOMAIN_DIAGNOSTICS.json","domain"),
        ("CANDIDATE_BINDING.json","candidate_binding"),("ORIGINAL_NATIVE_ENDPOINT_BINDING.json","native_binding"),
        ("FIXED_CONSTANT_AND_B_TRUST_RESULT.json","fixed"),("INTENT.json","intent"),
        ("QUARANTINED_CANDIDATE_MODEL.json.gz","candidate_gzip"),
        ("CANDIDATE_Q147_EXACT_LIFT.f64le","lifted_q"),("ORIGINAL_NATIVE_ENDPOINT_Q147.f64le","original_q"),
    ] {
        require(pin_matches(one_pin(&worker["retained_outputs"],"path",name)?, &raw[role]),
            "whole selected scientific object binding")?;
    }
    Ok(json!({
        "original_process_exit_code":0, "original_worker_exit_code":0,
        "original_supervisor_archive_complete":true, "original_whole_archive_sha256":sha(&raw["archive"]),
        "original_execution_observation_sha256":sha(&raw["tool"]),
        "original_process_receipt_sha256":sha(&raw["process"]),
        "whole_18_supplied_files_verified":true,
        "archive_membership_reparsed":false,
        "archive_inventory_scope":"whole pinned archive plus original manifest/worker/supervisor links; no new ZIP decoder",
        "original_receipts_are_not_authentication_against_same_uid_writers":true,
        "new_scientific_or_native_calls":0
    }))
}

fn check_candidate_binding(
    owned: &OwnedSubject<'_>,
    raw: &BTreeMap<String, Vec<u8>>,
    docs: &BTreeMap<String, Value>,
) -> Result<()> {
    let r = json_document(docs,"worker")?;
    let c = json_document(docs,"candidate_binding")?;
    let n = json_document(docs,"native_binding")?;
    let p = json_document(docs,"protocol")?;
    let intent = json_document(docs,"intent")?;
    require(p["scientific_key"] == KEY && sha(&raw["protocol"]) == PROTOCOL_SHA, "exact reviewed original producer")?;
    integer(p, "maximum_candidates", 1)?;
    integer(p, "maximum_RN32_coordinates", 147)?;
    integer(p, "all_original_constraint_checks_including_radius", 46686)?;
    for name in ["training_steps","solver_calls","native_target_calls","Actor_calls","DP_calls",
        "body_H_recomputations","new_labels","witness_selection_calls",
        "maximum_common_compilations","native_projection_postcheck_calls"] {
        integer(p,name,0)?;
    }
    require(intent["scientific_key"] == KEY && intent["protocol_sha256"] == PROTOCOL_SHA,
        "worker durable intent binds exact protocol")?;
    exact_bool(intent,"one_original_native_final_point",true)?;
    integer(intent,"maximum_new_candidates",1)?;
    exact_bool(intent,"upstream_native_contract_unchanged",true)?;
    integer(intent,"all_proposer_training_model_calls",0)?;
    require(pin_matches(&r["candidate"], &raw["candidate_gzip"])
        && r["candidate"] == c["candidate"]
        && r["candidate"]["sha256"] == owned.target_gzip_sha256
        && sha(&raw["candidate_gzip"]) == owned.target_gzip_sha256
        && raw["lifted_q"].as_slice() == &owned.complete_target_head[..147*8],
        "candidate full gzip and literal Q147 match the original owned artifact")?;
    integer(c,"selected_native_call_ordinal",26)?;
    integer(c,"stored_reloaded_head_word_checks",196)?;
    integer(c,"actual_F32_to_F64_lift_word_checks",147)?;
    integer(c,"full_model_candidates",1)?;
    for name in ["absolute_point_rounding","all_non_Q_fields_unchanged","quarantined_pending_new_exact_checks"] {
        exact_bool(c,name,true)?;
    }
    exact_bool(c,"original_native_planning_RESULT_modified",false)?;
    exact_bool(c,"actual_Actor_NDU_OOS_or_deployment_qualified",false)?;
    require(pin_matches(&c["source_endpoint"],&raw["original_q"])
        && sha(&raw["original_q"]) == NATIVE_POINT_SHA
        && n["native_scientific_key"] == NATIVE_KEY
        && n["native_protocol"]["sha256"] == NATIVE_PROTOCOL_SHA
        && n["unique_final_object"]["path"] == "native_outputs/26.bin"
        && n["unique_final_object"]["sha256"] == NATIVE_OUTPUT_SHA
        && n["unique_final_object"]["bytes"] == 129224
        && pin_matches(&n["point_x"],&raw["original_q"]), "unique original final point, not another iterate")?;
    exact_bool(n,"native_point_is_absolute_Q147",true)?;
    integer(n,"new_native_or_projection_postcheck_calls",0)?;
    exact_bool(n,"native_planning_RESULT_will_not_be_modified",true)?;
    require(n["original_wire_bindings"]["exact_problem_sha256"] == PROBLEM_SHA
        && n["original_wire_bindings"]["run_contract_sha256"] == NATIVE_PROTOCOL_SHA,
        "original exact problem and run contract")?;
    // Original tightened-inner status is retained, not used as the new gate.
    let inner = boolean(&n["native_continuous_posterior"],"same_linear_domain_and_radius_admitted")?;
    require(boolean(r,"upstream_native_continuous_domain_admitted")? == inner, "original negative inner result preserved")?;
    Ok(())
}

fn decide(
    owned: &OwnedSubject<'_>,
    raw: &BTreeMap<String, Vec<u8>>,
    docs: &BTreeMap<String, Value>,
) -> Result<Value> {
    let r = json_document(docs,"worker")?;
    exact_bool(r,"scientific_completed",true)?;
    integer(r,"exit_code",0)?;
    exact_bool(r,"input_source_pins_unchanged",true)?;
    exact_bool(r,"automatic_retry",false)?;
    for name in ["Python_denial_attempts","extra_science_denial_attempts"] { empty(r,name)?; }
    for name in ["gradient_training","actual_Actor_quality_qualified","NDU_or_root_value_qualified",
        "OOS_qualified","deployment_eligible","native_original_inner_postcheck_reexecuted",
        "upstream_native_RESULT_modified"] { exact_bool(r,name,false)?; }
    exact_bool(r,"native_execution_is_not_retroactively_qualified_by_this_result",true)?;
    exact_bool(r,"native_inner_failure_can_coexist_with_a_completed_original_gate_diagnostic",true)?;
    check_original_counts(r)?;
    let terminal = check_terminal_chain(raw,docs)?;
    check_candidate_binding(owned,raw,docs)?;
    let fixed = json_document(docs,"fixed")?;
    for (name,n) in [("old_constants",11094),("new_constants",6022),("fixed_B_trust",16404),
        ("original_rational_values",38483),("new_B_dot_products",0),("new_H_dot_products",0),
        ("new_log_exp_tanh_or_bound_derivations",0)] { integer(fixed,name,n)?; }
    exact_bool(fixed,"all_saved_scalar_predicates_passed",true)?;
    exact_bool(fixed,"constant_and_trust_inheritance_requires_all_non_Q_fields_unchanged",true)?;
    let e = json_document(docs,"exact")?;
    for (name,n) in [("old_comparisons",19959),("new_comparisons",10322),
        ("old_active_comparisons_recomputed",8865),("new_active_comparisons_recomputed",4300),
        ("old_constant_predicates_reused",11094),("new_constant_predicates_reused",6022),
        ("fixed_B_trust_rows_reused_without_recomputation",16404),
        ("all_original_constraint_checks_including_radius",46686)] { integer(e,name,n)?; }
    for name in ["constant_and_trust_reuse_requires_all_non_Q_fields_unchanged",
        "active_exact_comparisons_include_original_positive_margins",
        "no_further_candidate_or_search_authorized"] { exact_bool(e,name,true)?; }
    exact_bool(e,"tightened_solver_feasibility_or_optimality_claimed",false)?;
    exact_bool(e,"actual_Actor_NDU_value_and_OOS_qualified",false)?;
    let old_fail = indices(e,"old_failed_indices",19959)?;
    let new_fail = indices(e,"new_failed_indices",10322)?;
    let radius = boolean(e,"original_parent_R4_pass")?;
    let original_pass = old_fail.is_empty() && new_fail.is_empty() && radius;
    require(boolean(e,"passed")? == original_pass
        && boolean(r,"exact_original46686_passed")? == original_pass, "original complete46686 boolean consistency")?;
    let domain = json_document(docs,"domain")?;
    for name in ["F32_RN_even_proved_coordinatewise","all_non_Q_fields_unchanged",
        "original_B49_bytes_unchanged_without_F32_assumption",
        "outer_box_is_reported_separately_from_original46686",
        "inner_or_delta_failure_does_not_select_another_point"] { exact_bool(domain,name,true)?; }
    let outer_fail = indices(domain,"rounded_outer_box_failed_coordinates",147)?;
    let outer_pass = boolean(domain,"rounded_original_outer_box_passed")?;
    require(outer_pass == outer_fail.is_empty()
        && boolean(r,"rounded_original_outer_box_passed")? == outer_pass, "outer parameter domain consistency")?;
    let accepted = original_pass && outer_pass;
    require(boolean(r,"original_contract_and_parameter_domain_passed")? == accepted
        && r["status"] == if accepted { "NATIVE_FINAL_RN32_ORIGINAL_CONTRACT_PASSED" }
                           else { "NATIVE_FINAL_RN32_ORIGINAL_CONTRACT_REJECTED" },
        "completed scientific acceptance differs from process success")?;
    Ok(json!({
        "schema":"hepta.weight.saved-original46686-decision.r1",
        "gate_accepted":accepted,
        "original46686_contract_admitted":original_pass,
        "outer_parameter_domain_admitted":outer_pass,
        "model_quality_admitted":false,
        "completed_original_evidence":true,
        "reason":if accepted {"frozen_original_contract_and_outer_domain_passed"}
                 else {"frozen_original_contract_or_outer_domain_rejected"},
        "candidate_sha256":owned.target_gzip_sha256,
        "candidate_head196_sha256":owned.target_head196_sha256,
        "original_worker_sha256":sha(&raw["worker"]),
        "original_exact_result_sha256":sha(&raw["exact"]),
        "old_comparisons":19959, "new_comparisons":10322,
        "old_active_comparisons":8865, "new_active_comparisons":4300,
        "old_constant_comparisons":11094, "new_constant_comparisons":6022,
        "fixed_B_trust_comparisons":16404, "full196_parent_radius_checks":1,
        "old_failed_indices":old_fail, "new_failed_indices":new_fail,
        "original_parent_R4_pass":radius,
        "rounded_original_outer_box_passed":outer_pass,
        "rounded_outer_box_failed_coordinates":outer_fail,
        "native_tightened_inner_result_preserved":r["upstream_native_continuous_domain_admitted"],
        "native_inner_failure_is_not_an_original_gate_failure":true,
        "original_terminal_binding":terminal,
        "requires_original_owner_inverse":!accepted,
        "new_rounding_or_constraint_evaluation":false,
        "new_model_Actor_DP_solver_or_native_calls":0,
        "cached_contract_acceptance_is_not_new_model_quality":true,
        "NDU_or_root_value_admission":false,
        "production_eligible":false,
        "incumbent_pointer_modified":false
    }))
}

/// Unknown or malformed evidence is Err. The v2 caller MUST persist that error
/// as passed=false and enter the unchanged original stable-key inverse path.
/// A completed scientific rejection is Ok with gate_accepted=false, retaining
/// both original failure lists. Never collapse these two cases into success.
pub async fn consume(
    contract_path: &str,
    contract_sha256: &str,
    owned: OwnedSubject<'_>,
    roots: &[PathBuf],
) -> Result<Value> {
    require(valid_sha(contract_sha256)
        && contract_path.len() <= 4096
        && crate::mcp::weight_config::absolute_normal_path(contract_path), "pinned contract identity")?;
    let contract_raw = crate::mcp::rea_files::read_bounded(
        Path::new(contract_path), roots, MAX_FILE as u64).await?;
    require(!contract_raw.is_empty() && sha(&contract_raw) == contract_sha256, "complete contract bytes")?;
    let c: Contract = serde_json::from_value(unique(&contract_raw)?)?;
    validate_contract(&c,&owned)?;
    let mut raw = BTreeMap::new();
    for role in ROLES { raw.insert((*role).to_owned(),pinned(&c.files[*role],roots).await?); }
    let mut docs = BTreeMap::new();
    for (role, bytes) in &raw {
        if !matches!(role.as_str(),"archive"|"candidate_gzip"|"lifted_q"|"original_q") {
            docs.insert(role.clone(),unique(bytes)?);
        }
    }
    let mut decision = decide(&owned,&raw,&docs)?;
    // Read the exact original bytes again. This is bounded byte readback only;
    // it does not rerun the historical scientific checks or emit a candidate.
    for role in ROLES {
        require(pinned(&c.files[*role],roots).await? == raw[*role], "original input bytes unchanged at return")?;
    }
    require(crate::mcp::rea_files::read_bounded(Path::new(contract_path),roots,MAX_FILE as u64).await?
        == contract_raw, "gate contract unchanged at return")?;
    decision["gate_contract_sha256"] = json!(contract_sha256);
    decision["whole_input_pins"] = serde_json::to_value(&c.files)?;
    decision["input_readback_complete"] = json!(true);
    Ok(decision)
}
