# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Authenticate original execution and retain its bytes; no old scientific code executes."""
import io
from pathlib import Path
import zipfile
from pg3_io import (MiB, need, parse, canonical, identity, sha, checked_read, checked_sha,
                    child_path, make_parents, write_new, new_directory, unzipped_json)

class Authority:
    def __init__(self, source, binding, output, check):
        self.source, self.binding, self.output, self.check = Path(source), binding, Path(output), check
        self.raw, self.reads, self.role_reads = {}, [], []
        self.roles_seen = set()
        self.counts = {"original_bytes_read": 0, "original_files_read": 0,
            "original_role_files_read": 0, "original_role_bytes_read": 0,
            "evidence_gzip_decodes": 0, "evidence_gzip_decoded_bytes": 0,
            "retained_forward_worlds": 0, "retained_forward_states": 0,
            "retained_values_law_worlds": 0, "retained_primary_states": 0,
            "retained_mean_correction_identities": 0,
            "retained_root_mixtures": 0, "retained_root_mixture_atom_terms": 0}
        self.measurement_complete = False
        self.root_risk = None
        for name, pin in sorted(binding["originals"].items()):
            check()
            raw = checked_read(pin["path"], pin, 16*MiB, self.reads)
            self.raw[name] = raw
            self.counts["original_bytes_read"] += len(raw)
            self.counts["original_files_read"] += 1
        need(len(self.raw) == 224 and self.counts["original_bytes_read"] == 11969143,
             "whole fixed Stage B/source/selection/control originals")
        self.trusted = {name: checked_read(self.source/name, pin, 1024*1024)
                        for name, pin in binding["prior_authority_files"].items()}
        self.validate_chain()

    def obj(self, name):
        return parse(self.raw[name])

    def validate_chain(self):
        b = self.binding
        self.result = r = self.obj("B/RESULTS.json")
        complete = self.obj("B/COMPLETE.json")
        manifest = self.obj("B/MANIFEST.json")
        request = self.obj("request/STAGE_B_REQUEST_ACTUAL.json")
        owner = self.obj("owner/OWNER_RESULT.json")
        intent = self.obj("owner/OWNER_INTENT.json")
        child = self.obj("owner/CHILD_STARTED.json")
        status = parse(self.trusted["ORIGINAL_H_STATUS.json"])
        go = parse(self.trusted["ORIGINAL_ROOT_GO.json"])
        hrequest = parse(self.trusted["ORIGINAL_H_REQUEST.json"])
        need(status["job_id"] == b["original_science"]["job_id"]
             and status["state"] == "succeeded" and type(status["exit_code"]) is int
             and status["exit_code"] == 0 and status["output_complete"] is True
             and status["output_durable"] is True and status["terminal_publication_confirmed"] is True
             and status["timed_out"] is False and status["cancelled"] is False
             and status["automatic_retry"] is False, "authoritative original H terminal result")
        need(go["h_request"] == hrequest and hrequest["host"] == "rog"
             and hrequest["executable"] == b["python"]["path"]
             and go["actual_request"] == identity(self.raw["request/STAGE_B_REQUEST_ACTUAL.json"]),
             "root-bound original H request and Stage B authorization")
        need(go["source_commit"] == b["original_science"]["source_commit"]
             and go["source_seal"] == identity(self.raw["source/SOURCE_SEAL.json"])
             and go["protocol"] == identity(self.raw["source/PROTOCOL_FROZEN.json"]),
             "original root source closure")
        need(request["source_directory"] == b["original_science"]["source_directory"]
             and request["run_root"] == b["original_science"]["run_root"]
             and request["evidence_directory"] == b["original_science"]["evidence_directory"]
             and request["stage"] == owner["stage"] == intent["stage"] == child["stage"] == "B",
             "single original Stage B namespace")

        req_pin = identity(self.raw["request/STAGE_B_REQUEST_ACTUAL.json"])
        need(owner["request"] == intent["request"] == req_pin
             and owner["status"] == "CHILD_SUCCEEDED" and owner["exit_code"] == 0
             and owner["child_started"] is True and owner["reaped"] is True
             and owner["new_key_retry"] is False and owner["error"] is None
             and owner["child_evidence_directory"] == request["evidence_directory"]
             and intent["maximum_children"] == 1 and intent["no_retry"] is True
             and child["identity"]["observed"] is True
             and child["identity"]["pid"] == owner["child_pid"]
             and child["identity"]["start_ticks"] > 0,
             "original request/owner/reaped child completion chain")
        need(owner["execution_context"] == request["execution_context"] == r["execution_context"],
             "preserve original context, including its pending textual field")
        need(complete["manifest"] == identity(self.raw["B/MANIFEST.json"])
             and complete["results"] == identity(self.raw["B/RESULTS.json"])
             and r["status"] == complete["status"] == "COMPLETE_ACTUAL_PG3_POINTS",
             "original complete/manifest/results linkage")
        expected_names = {n[2:] for n in self.raw if n.startswith("B/")} - {"MANIFEST.json", "COMPLETE.json"}
        need(set(manifest["files"]) == expected_names and len(expected_names) == 171
             and manifest["stored_bytes"] == sum(len(self.raw["B/"+n]) for n in expected_names)
             == 11131430, "complete original 171-member output set")
        for name, pin in manifest["files"].items():
            need(identity(self.raw["B/"+name]) == pin, "every original output identity")
        need(r["counts"] == complete["counts"] == b["original_science"]["expected_counts"],
             "all completed original workload counters")
        need(r["selected_ordinals"] == [4, 5] and set(r["candidate_evaluations"]) == {"4", "5"}
             and r["source_seal"] == request["source_seal"] == go["source_seal"]
             and r["protocol"] == request["protocol"] == go["protocol"],
             "original selected pool and code identities")
        need(r["production_adoption"] is False and r["accepted_pool_ordinal"] is None
             and r["PG3_is_A_alias"] is True, "retain original rejection outcome")
        seal = self.obj("source/SOURCE_SEAL.json")
        source_names = {n[7:] for n in self.raw if n.startswith("source/")} - {"SOURCE_SEAL.json"}
        need(set(seal["files"]) == source_names and len(source_names) == 33, "whole original 33-file source closure")
        for name, pin in seal["files"].items():
            need(identity(self.raw["source/"+name]) == pin, "original source-byte binding")
        actors = self.obj("source/ACTOR_SOURCE_PINS.json")["files"]
        need(set(actors) == set(request["actor_source_paths"]) == {n[6:] for n in self.raw if n.startswith("actor/")},
             "whole original four-file Actor closure")
        for name, pin in actors.items():
            need(identity(self.raw["actor/"+name]) == {"bytes": pin["bytes"], "sha256": pin["sha256"]}
                 and request["actor_source_paths"][name] == b["originals"]["actor/"+name]["path"],
                 "original MatMult Actor source identity")
        before, after = self.obj("B/NUMERIC_PROFILE_BEFORE.json"), self.obj("B/NUMERIC_PROFILE_AFTER.json")
        need(before == after == request["numeric_profile"]["numerical_contract"]
             and before["python"] == [3,12,16] and before["numpy"] == "2.3.5"
             and before["affinity"] == [0] and before["byteorder"] == "little",
             "complete original numerical context, not current-host forward reproduction")
        need(self.obj("B/CHECKPOINT_IDENTITIES.json") == r["checkpoint_identities"], "physical candidate output chain")
        self.request = request
        self.role_pins = self.obj("source/STAGE_B_ROLE_PINS.json")
        need(set(self.role_pins["roles"]) == set(request["original_paths"])
             and self.role_pins["summary"] == {"roles": 226, "bytes": 186402025},
             "all original input roles predeclared")
        need(identity(canonical(self.role_pins))["sha256"] == r["input_pins_sha256"],
             "original input role canonical identity")
        self.validate_selection(go, request)
        self.validate_prior_native()

    def validate_selection(self, go, request):
        a = self.obj("stage_a/RESULTS")
        c = self.obj("stage_a/COMPLETE")
        m = self.obj("stage_a/MANIFEST.json")
        owner = self.obj("stage_a/OWNER_RESULT.json")
        link = self.obj("B/STAGE_A_LINK.json")
        for name, pin in link.items():
            need(identity(self.raw["stage_a/"+name]) == pin, "full original selection-link bytes")
        need(c["results"] == identity(self.raw["stage_a/RESULTS"])
             and c["manifest"] == identity(self.raw["stage_a/MANIFEST.json"])
             and c["status"] == a["status"] == "COMPLETE_PG3_REFERENCE"
             and a["selected_ordinals"] == [4,5] and a["training_complete"] is True
             and a["source_seal"] == self.result["source_seal"],
             "completed predeclared training/selection; no retraining")
        need(owner["status"] == "CHILD_SUCCEEDED" and owner["exit_code"] == 0
             and owner["reaped"] is True and owner["stage"] == "A"
             and identity(self.raw["stage_a/OWNER_RESULT.json"]) == go["stage_a"]["OWNER"],
             "original Stage A owner completion")
        mapping = {"POOL":"private/POOL.json", "SELECTED_ACTIONS":"private/SELECTED_ACTIONS.json.gz",
                   "TRAINING_CHECKPOINTS":"private/TRAINING_CHECKPOINTS.json", "RESULTS":"RESULTS.json"}
        for key, name in mapping.items():
            need(m["files"][name] == identity(self.raw["stage_a/"+key]), "selected artifact manifest linkage")
        self.pool = self.obj("stage_a/POOL")
        need(type(self.pool) is list and len(self.pool) == 12 and self.pool[4]["ordinal"] == 4,
             "complete fixed twelve-point pool")
        self.selected_actions = unzipped_json(self.raw["stage_a/SELECTED_ACTIONS"], self.counts)
        need(self.selected_actions["selected_ordinals"] == [4,5], "fixed selected reference actions")
        self.stage_a = a

    def validate_prior_native(self):
        r = parse(self.trusted["PRIOR_REAL_QUALIFICATION.json"])
        a = parse(self.trusted["PRIOR_REAL_ROOT_AUDIT.json"])
        p = parse(self.trusted["PRIOR_NATIVE13_RESULT.json"])
        audit = parse(self.trusted["PRIOR_NATIVE13_AUDIT.json"])
        need(r["status"] == "PASS" and r["native_counts"] == r["native_returned"]
             == {"controller":43,"patch":5} and r["whole_original_gzip_restore_cases"] == 2
             and r["controller_image_sha256"] == self.binding["native"]["controller_files"]["transaction.so"]["sha256"]
             and r["patch_image_sha256"] == self.binding["native"]["patch_files"]["word_patch.so"]["sha256"],
             "actual prior qualified images and inverse paths")
        need(a["status"] == "PASS" and a["original_native_calls"] == r["native_counts"]
             and a["authenticated_members"] == 104 and a["ledger_entries"] == 96
             and a["whole_gzip_restore_cases"] == 2, "actual root independent qualification audit")
        need(audit["status"] == "PASS_INDEPENDENT_RESTORATION_AUDIT"
             and len(audit["checks"]) == 675 and audit["final_phase"] == "ROLLED_BACK"
             and audit["original_qualification_result_sha256"] == sha(self.trusted["PRIOR_NATIVE13_RESULT.json"])
             and audit["new_native_model_solver_DP_training_build_calls"] == 0
             and audit["restored_parameter_words"] == 196
             and audit["original_native_counts"] == {"controller":11,"patch":2},
             "actual native13 original byte audit, not static README")
        need(p["status"] == "PASS" and p["native_counts"] == {"controller":11,"patch":2}
             and p["cleanup"]["phase"] == "ROLLED_BACK" and p["journal_complete"] is False
             and p["cleanup"]["status"] == "RESTORED_WITHOUT_COMPLETE"
             and audit["whole_model_and_container_readback"]["all_original_gzip_bytes_equal"] is True,
             "original real native13 final restoration and absence of COMPLETE preserved")
        self.prior_scope = {"prior_qualification": identity(self.trusted["PRIOR_REAL_QUALIFICATION.json"]),
            "prior_native13_audit": identity(self.trusted["PRIOR_NATIVE13_AUDIT.json"]),
            "historical_qualified_counts": {"controller":43,"patch":5},
            "historical_native13_counts": {"controller":11,"patch":2},
            "old_fixtures_reexecuted": 0}

    def role(self, name, decode=True):
        need(name not in self.roles_seen, "original role consumed exactly once")
        self.check()
        raw = checked_read(self.request["original_paths"][name], self.role_pins["roles"][name],
                           8*MiB, self.role_reads)
        self.roles_seen.add(name)
        self.counts["original_role_files_read"] += 1
        self.counts["original_role_bytes_read"] += len(raw)
        return parse(raw) if decode else raw

    def finish_roles(self):
        need(self.roles_seen == set(self.role_pins["roles"])
             and self.counts["original_role_files_read"] == 226
             and self.counts["original_role_bytes_read"] == 186402025,
             "complete original role-byte authentication")

    def archive(self):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_STORED, allowZip64=False) as z:
            for name, raw in sorted(self.raw.items()):
                item = zipfile.ZipInfo(name, (1980,1,1,0,0,0))
                item.external_attr = 0o100600 << 16
                z.writestr(item, raw)
        raw = stream.getvalue()
        need(len(raw) <= 16*MiB, "whole retained bundle member cap")
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            need(z.namelist() == sorted(self.raw), "exact complete archive member set")
            for name, expected in self.raw.items():
                need(z.read(name) == expected, "full original archive CRC and bytes")
        write_new(self.output/"private"/"RETAINED_ORIGINALS.zip", raw, 16*MiB)
        return raw

def copy_native(binding, output, reads):
    b = binding["native"]
    root = Path(output)/"dependencies"
    new_directory(root)
    core = root/"core"
    new_directory(core)
    target_core = core/"wsp_native_candidate_transaction"
    new_directory(target_core)
    raw = checked_read(Path(b["core_directory"])/"SOURCE_PROTOCOL.json", b["core_protocol"], 262144, reads)
    protocol = parse(raw)
    need(protocol["compiler_commit"] == b["compiler_commit"], "original compiler binding")
    need(len(protocol["source_sha256"]) == 15 and len(protocol["support_sha256"]) == 3,
         "whole native source/support closure")
    copied = {"core/wsp_native_candidate_transaction/SOURCE_PROTOCOL.json": raw}
    for name, digest in protocol["source_sha256"].items():
        child_path(target_core, name)
        copied["core/wsp_native_candidate_transaction/"+name] = checked_sha(
            Path(b["core_directory"])/name, digest, 262144, reads)
    for name, digest in protocol["support_sha256"].items():
        child_path(core, name)
        copied["core/"+name] = checked_sha(Path(b["core_directory"]).parent/name, digest, 262144, reads)
    copied["controller_target/BUILD_BINDING.json"] = checked_read(
        Path(b["controller_target"])/"BUILD_BINDING.json", b["controller_binding"], 262144, reads)
    for kind in ("controller", "patch"):
        for name, pin in b[kind+"_files"].items():
            copied[kind+"_target/"+name] = checked_read(Path(b[kind+"_target"])/name, pin, MiB, reads)
    for name, content in copied.items():
        path = child_path(root, name)
        make_parents(path, root)
        write_new(path, content)
    need(len(copied) == 26, "exact copied source/support/native closure")
    return root, {n:identity(raw) for n,raw in copied.items()}
