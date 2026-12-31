# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Content-bound composite origin checks. No model/head/native imports."""
import io
from pathlib import Path
import zlib
import zipfile
from original import shadow_contract as O

FAILED_ZIP_SHA = "1e0289ae3fcc37076d7d4f05619d53d0809fc1af777e9279f7aada00f9b806ba"
FAILED_RESULT_SHA = "4dfafd63c89c12b0c77f18b4ffd8a6c4465f063770d49d616ff218863de079ba"
FAILED_EXECUTION_SHA = "9f9d4c24d1fc0abd529e11ba181cd4fb0e95112984dc11b1a9b4aa131cd9143c"
PREFIX_SHA = "a8295272853f7eb65e5e97c36f4485f9e4d6a09279ccd8c0321a2da7bcbc2cfd"
PREFIX_REVIEW_SHA = "69705d22dfa5fbad699617ad430458062572db88c2f6812f7522ba19226fa322"
ORIGINAL_FREEZE_SHA = "e96353ebd4d1bfd0827a2dd044996b892b168192393637ba0f8b74d5b9d4491a"
FIXED_ORIGIN = {
    "original_failed_zip": (1574159, FAILED_ZIP_SHA),
    "original_failed_results": (529598, FAILED_RESULT_SHA),
    "original_failed_execution": (9990, FAILED_EXECUTION_SHA),
    "prefix1472": (6549448, PREFIX_SHA),
    "prefix_admission": (4646, PREFIX_REVIEW_SHA),
}

def bounded_member(archive, member):
    info = archive.getinfo(member)
    O.need(not info.is_dir() and 0 <= info.file_size <= O.MAX_FILE
           and not member.startswith("/") and ".." not in Path(member).parts,
           "Bounded exact regular ZIP member required")
    raw = archive.read(member)
    O.need(len(raw) == info.file_size, "ZIP uncompressed length changed")
    return raw

def open_archive(raw):
    O.need(type(raw) is bytes and 0 < len(raw) <= O.MAX_FILE, "Bounded archive required")
    archive = zipfile.ZipFile(io.BytesIO(raw))
    names = archive.namelist()
    O.need(len(names) == len(set(names)), "Duplicate archive members forbidden")
    O.need(sum(x.file_size for x in archive.infolist()) <= 2 * O.MAX_FILE,
           "Composite archive expansion exceeds fixed bound")
    return archive

def gzip_plain(raw, *, completed):
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    plain = decoder.decompress(raw, O.MAX_FILE + 1)
    O.need(len(plain) <= O.MAX_FILE and not decoder.unconsumed_tail,
           "Bounded gzip expansion required")
    plain += decoder.flush()
    O.need(len(plain) <= O.MAX_FILE and not decoder.unused_data,
           "One bounded gzip member required")
    O.need(decoder.eof is completed, "Gzip completion status differs from real origin")
    return plain

def validate_original(raw):
    """Authenticate failed records and original 30 scientific source files."""
    for role, (size, expected) in FIXED_ORIGIN.items():
        O.need(len(raw[role]) == size and O.digest(raw[role]) == expected,
               "Original failed/prefix bytes differ: " + role)
    O.need(O.digest(raw["fresh_source_freeze"]) == ORIGINAL_FREEZE_SHA,
           "The original 30-source freeze changed")
    f = O.strict_json(raw["fresh_source_freeze"])
    p = O.strict_json(raw["prefix_admission"])
    e = O.strict_json(raw["original_failed_execution"])
    r = O.strict_json(raw["original_failed_results"])
    O.need(e["status"] == "failed" and e["main_timed_out"] is True
           and "main_exit_code" not in e and e["counts_finalized"] is False
           and r["status"] == "running",
           "Original failed physical execution must remain failed/unfinalized")
    expected = dict(schema="hepta.fresh-prefix-admission.bd7197.v1",
        review_pass=True, original_run_failed=True, original_counts_finalized=False,
        shadow_admitted=False, full_validation_pass=False, prefix_rows=1472,
        prefix_pairs=736, prefix_bytes=6549448, prefix_sha256=PREFIX_SHA,
        source_artifact_sha256=FAILED_ZIP_SHA, source_freeze_sha256=ORIGINAL_FREEZE_SHA,
        result_snapshot_sha256=FAILED_RESULT_SHA, execution_sha256=FAILED_EXECUTION_SHA,
        gzip_eof=False, selection_rule="maximum complete mirror-pair prefix only")
    O.need(all(type(p.get(k)) is type(v) and p.get(k) == v for k,v in expected.items()),
           "Prefix review does not describe authenticated failed origin")
    O.need(p["actual_core_bound"]["lower"] == 239556
           and p["actual_core_bound"]["upper"] == 239752,
           "Original cumulative interval changed")
    prefix = raw["prefix1472"]
    O.need(prefix.endswith(b"\n") and prefix.count(b"\n") == 1472,
           "Exactly 1472 original complete lines required")
    O.need(len(f["source_sha256"]) == 30, "Original 30-file source identity required")
    with open_archive(raw["original_failed_zip"]) as z:
        O.need(bounded_member(z, "results/EXECUTION_IDENTITY.json") == raw["original_failed_execution"]
               and bounded_member(z, "results/science/RESULTS.json") == raw["original_failed_results"],
               "Original failure records differ from real archive")
        for role, member in O.ZIP_MEMBERS.items():
            if role not in ("fresh_results", "fresh_episodes", "fresh_check", "fresh_execution"):
                O.need(bounded_member(z, member) == raw[role],
                       "Frozen scientific input differs from original archive: " + role)
        for relative, expected in f["source_sha256"].items():
            path = Path(relative)
            O.need(not path.is_absolute() and ".." not in path.parts and O.sha_string(expected),
                   "Original relative source identity required")
            O.need(O.digest(bounded_member(z, "sources/" + relative)) == expected,
                   "Original scientific source differs from its freeze")
        O.need(bounded_member(z, "results/science/SOURCE_FREEZE.json") == raw["fresh_source_freeze"],
               "Original archived science/source freezes differ")
        O.need(bounded_member(z, "results/science/COLD_INPUTS.npy") == raw["original_cold_inputs"],
               "Original cold replay input bytes changed")
        gz = bounded_member(z, p["source_gzip_member"])
        O.need(O.digest(gz) == p["source_gzip_sha256"],
               "Failed gzip identity differs from prefix admission")
        O.need(gzip_plain(gz, completed=False) == prefix,
               "Original gzip complete-line prefix differs from exact admitted bytes")
    return f

from original.shadow_contract import (
    need, strict_json, digest, REPRESENTATIONS, ADMISSION_SHA, FAMILIES,
    ARRAYS, FRESH_PROTOCOL_SHA,
)

def validate_numeric_panel(raw, f):
    """Original panel mathematics/gates, with explicitly separate projection."""
    r, c = (strict_json(raw[n]) for n in ("fresh_results", "fresh_check"))
    source_sha = digest(raw["fresh_source_freeze"])
    need(r["status"] == c["status"] == "completed"
         and r["completed_episodes"] == 1536 and r["seed_pairs_started"] == 768
         and r["input_generation_attempts"] == r["inputs_generated"] == 1536,
         "Original unique panel did not complete")
    need(c["mechanical_checks_pass"] is True and c["q_reference_tolerance_pass"] is True
         and all(c["field_qualification"][x]["ideal_q_decision_stability_pass"] is True
                 for x in REPRESENTATIONS), "Original numerical qualification did not pass")
    need(r["source_freeze_sha256"] == c["source_freeze_sha256"] == source_sha
         and r["source_identity"] == c["source_identity"]
         and r["source_identity"]["source_freeze_sha256"] == source_sha
         and c["science_execution_id"] == r["execution_id"]
         and c["result_sha256"] == digest(raw["fresh_results"]), "Fresh execution identity chain differs")
    need(r["admission_identity"] == c["admission_identity"] == f["admission_identity"]
         and r["admission_identity"]["admission_manifest_sha256"] == ADMISSION_SHA
         and r["source_sha256"] == f["source_sha256"],
         "Source/admission identity does not match completed execution")
    need(all(r[k] == 0 for k in ("lp_calls", "optimizer_calls", "calibration_calls",
                                 "new_candidate_materializations")) and r["field_selection"] is False
         and all(r[k] is True for k in ("source_unchanged", "field_unchanged", "freeze_unchanged")),
         "Immutable candidate execution contract changed")
    task = r["task_admission"]
    need(set(task) == set(REPRESENTATIONS), "Two task gate groups required")
    for rep in REPRESENTATIONS:
        gate = task[rep]
        need(set(gate["gates"]) == set(FAMILIES)
             and all(type(v) is bool for v in gate["gates"].values())
             and gate["finite_panel_budget_pass"] is all(gate["gates"].values())
             and gate["deployment_adopted"] is False
             and gate["population_noninferiority_claimed"] is False,
             "Original 12 finite-panel gate record changed")
    need(strict_json(raw["candidate_independent_review"])["review_pass"] is True,
         "Frozen stored-field guard independent review missing")
    for rep in REPRESENTATIONS:
        q = strict_json(raw[rep + "_qualification"])
        need(q["status"] == "completed" and q["accepted"] is True and q["guard_completed"] is True
             and q["head_readout_rows_completed"] == 354
             and q["candidate_array_sha256"] == ARRAYS[rep + "_nonnegative_residual"][2],
             "Actual F32 field qualification does not bind candidate")
    plain = gzip_plain(raw["fresh_episodes"], completed=True)
    need(plain.startswith(raw["prefix1472"]) and plain.endswith(b"\n")
         and plain.count(b"\n") == 1536
         and plain[len(raw["prefix1472"]):].count(b"\n") == 64,
         "Full panel must preserve exact prefix and append only 64 complete lines")
    return dict(original_task_gates={rep: task[rep]["gates"] for rep in REPRESENTATIONS},
                all_original_task_gates=all(task[rep]["finite_panel_budget_pass"] for rep in REPRESENTATIONS),
                composite_numeric_qualification=True, science_execution_id=r["execution_id"],
                original_fresh_provider=r["provider"],
                fresh_source_freeze_sha256=source_sha, fresh_protocol_sha256=FRESH_PROTOCOL_SHA,
                source_identity=f["source_sha256"], summaries=r["summaries"])

