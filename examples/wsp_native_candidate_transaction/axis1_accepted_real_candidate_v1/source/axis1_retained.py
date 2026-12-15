# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Authenticate original execution and retain its bytes; no old scientific code executes."""
import io
from pathlib import Path
import zipfile
from axis1_io import (MiB, need, parse, canonical, identity, sha, checked_read, checked_sha,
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
            "retained_root_mixtures": 0, "retained_root_mixture_atom_terms": 0,
            "retained_reference_action_disagreements": 0}
        self.measurement_complete = False
        self.root_risk = None
        for name, pin in sorted(binding["originals"].items()):
            check()
            raw = checked_read(pin["path"], pin, 16*MiB, self.reads)
            self.raw[name] = raw
            self.counts["original_bytes_read"] += len(raw)
            self.counts["original_files_read"] += 1
        need(len(self.raw) == 218 and self.counts["original_bytes_read"] == 11147085,
             "whole fixed actual-axis/source/reference/control originals")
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
        request = self.obj("request/ACTUAL_REQUEST.json")
        owner = self.obj("owner/OWNER_RESULT.json")
        status = parse(self.trusted["ORIGINAL_H_STATUS.json"])
        go = parse(self.trusted["ORIGINAL_ROOT_GO.json"])
        hrequest = parse(self.trusted["ORIGINAL_H_REQUEST.json"])
        req_raw = self.raw["request/ACTUAL_REQUEST.json"]
        req_pin = identity(req_raw)
        need(status["job_id"] == b["original_science"]["job_id"]
             and status["state"] == "succeeded" and type(status["exit_code"]) is int
             and status["exit_code"] == 0 and status["output_complete"] is True
             and status["output_durable"] is True and status["terminal_publication_confirmed"] is True
             and status["timed_out"] is False and status["cancelled"] is False
             and status["automatic_retry"] is False, "authoritative original H terminal result")
        need(go["decision"] == "GO_ONCE_TWO_FIXED_CANDIDATES"
             and go["h_request"] == hrequest and hrequest["host"] == "rog"
             and hrequest["executable"] == b["python"]["path"]
             and hrequest["idempotency_key"] == "wsp-axis-union-actual-validate-20261215-5177-v1"
             and hrequest["stdin"].encode() == req_raw
             and parse(hrequest["args"][-1].encode()) == req_pin and go["request"] == req_pin,
             "exact original actual dispatch payload and root authorization")
        need(go["source_seal"] == identity(self.raw["source/SOURCE_SEAL.json"])
             and go["protocol"] == identity(self.raw["source/PROTOCOL_FROZEN.json"])
             and go["locked_words"] == ["bf83adbf316f892d","bf8480383956717e"],
             "original exact locked proposal words and source closure")
        qh = go["qualification_terminal"]
        need(qh["job_id"] == go["qualification_job"] and qh["state"] == "succeeded"
             and type(qh["exit_code"]) is int and qh["exit_code"] == 0
             and qh["output_complete"] is True and qh["output_durable"] is True
             and qh["terminal_publication_confirmed"] is True and go["new_pure_checks_passed"] == 13,
             "original actual source qualification authority; never rerun")
        need(request["source_directory"] == b["original_science"]["source_directory"]
             and request["run_root"] == b["original_science"]["run_root"]
             and request["evidence_directory"] == b["original_science"]["evidence_directory"]
             and request["stage"] == owner["stage"] == "VALIDATE",
             "single original actual-axis namespace")
        need(owner["request"] == req_pin and owner["status"] == "CHILD_SUCCEEDED"
             and type(owner["exit_code"]) is int and owner["exit_code"] == 0
             and owner["child_started"] is True and owner["reaped"] is True
             and type(owner["child_pid"]) is int and owner["child_pid"] > 0
             and owner["new_key_retry"] is False and owner["error"] is None
             and owner["child_evidence_directory"] == request["evidence_directory"],
             "retained original request/owner/reaped child completion chain")
        need(owner["execution_context"] == request["execution_context"] == r["execution_context"],
             "preserve original complete execution context")
        need(complete["manifest"] == identity(self.raw["B/MANIFEST.json"])
             and complete["results"] == identity(self.raw["B/RESULTS.json"])
             and r["status"] == complete["status"] == "COMPLETE_ACTUAL_AXIS_PROPOSALS",
             "original complete/manifest/results linkage")
        expected_names = {n[2:] for n in self.raw if n.startswith("B/")} - {"MANIFEST.json","COMPLETE.json"}
        need(set(manifest["files"]) == expected_names and len(expected_names) == 172
             and manifest["stored_bytes"] == sum(len(self.raw["B/"+n]) for n in expected_names)
             == 10644974, "complete original172-member output set")
        for name, pin in manifest["files"].items():
            need(identity(self.raw["B/"+name]) == pin, "every original output identity")
        need(r["counts"] == complete["counts"] == b["original_science"]["expected_counts"],
             "all completed original workload counters")
        need(r["fixed_reference_proposal_indices"] == [0,1]
             and set(r["candidate_evaluations"]) == {"0","1"}
             and r["source_seal"] == request["source_seal"] == go["source_seal"]
             and r["protocol"] == request["protocol"] == go["protocol"],
             "original selected proposals and code identities")
        need(r["production_adoption"] is False and r["accepted_reference_proposal_index"] == 1
             and r["no_candidate_accepted_retain_A"] is False and r["training_steps"] == 0
             and r["all_state_or_individual_root_non_drop_gate"] is False
             and r["reference_risk_constrained_axis_optimum_claim"] is False
             and r["fresh_holdout_claim"] is False, "retain original limited accepted outcome")
        need(r["candidate_evaluations"]["1"]["reference_action_disagreements"] == 1
             and r["candidate_evaluations"]["1"]["reference_label_agreement_is_gate"] is False,
             "actual reference disagreement must be retained")
        seal = self.obj("source/SOURCE_SEAL.json")
        source_names = {n[7:] for n in self.raw if n.startswith("source/")} - {"SOURCE_SEAL.json"}
        need(set(seal["files"]) == source_names and len(source_names) == 31, "whole original31-file source closure")
        for name, pin in seal["files"].items():
            need(identity(self.raw["source/"+name]) == pin, "original source-byte binding")
        actors = self.obj("source/ACTOR_SOURCE_PINS.json")["files"]
        need(set(actors) == set(request["actor_source_paths"]) == {n[6:] for n in self.raw if n.startswith("actor/")},
             "whole original four-file Actor closure")
        for name, pin in actors.items():
            need(identity(self.raw["actor/"+name]) == {"bytes":pin["bytes"],"sha256":pin["sha256"]}
                 and request["actor_source_paths"][name] == b["originals"]["actor/"+name]["path"],
                 "original MatMult Actor source identity")
        before, after = self.obj("B/NUMERIC_PROFILE_BEFORE.json"), self.obj("B/NUMERIC_PROFILE_AFTER.json")
        need(before == after == request["numeric_profile"]["numerical_contract"]
             and before["python"] == [3,12,16] and before["numpy"] == "2.3.5"
             and before["affinity"] == [0] and before["byteorder"] == "little",
             "complete original numerical context, not a current-host model replay")
        need(self.obj("B/CHECKPOINT_IDENTITIES.json") == r["checkpoint_identities"], "physical candidate output chain")
        self.request = request
        self.role_pins = self.obj("source/INPUT_PINS.json")
        need(set(self.role_pins["roles"]) == set(request["original_paths"])
             and self.role_pins["summary"] == {"roles":232,"bytes":186582561},
             "all original input roles predeclared")
        need(identity(canonical(self.role_pins))["sha256"] == r["input_pins_sha256"],
             "original input role canonical identity")
        self.validate_selection(go, request)
        self.validate_prior_native()

    def validate_selection(self, go, request):
        cfg = self.obj("source/PROTOCOL_FROZEN.json")
        names = ("axis_RESULTS","axis_MANIFEST","axis_COMPLETE","axis_OWNER_RESULT",
                 "axis_SELECTED_POINTS","axis_REFERENCE_ACTIONS")
        need(set(self.role_pins["axis_control_roles"]) == set(names), "exact six inherited reference roles")
        for name in names:
            need(self.role(name,False) == self.raw["reference/"+name], "fresh exact original reference role")
        a = self.obj("reference/axis_RESULTS")
        c = self.obj("reference/axis_COMPLETE")
        m = self.obj("reference/axis_MANIFEST")
        owner = self.obj("reference/axis_OWNER_RESULT")
        authority = cfg["reference_authority"]
        link = self.obj("B/REFERENCE_AUTHORITY_LINK.json")
        for name in names:
            need(link[name] == identity(self.raw["reference/"+name]) ==
                 self.role_pins["roles"][name] == authority["input_identities"][name],
                 "full original selected-reference link bytes")
        need(link == self.result["reference_authority_link"]
             and c["status"] == a["status"] == "COMPLETE_REFERENCE_PRIMARY_AXIS_UNION_OPTIMUM"
             and c["results"] == identity(self.raw["reference/axis_RESULTS"])
             and c["manifest"] == identity(self.raw["reference/axis_MANIFEST"])
             and c["counts"] == a["counts"] and c["counts"]["selected_reference_action_rows"] == 30132,
             "completed inherited reference search, not rerun")
        need(owner["status"] == "CHILD_SUCCEEDED" and owner["exit_code"] == 0
             and owner["reaped"] is True and owner["stage"] == "SWEEP"
             and owner["request"] == authority["request"]
             and owner["child_evidence_directory"] == authority["directory"]
             and a["source_seal"] == authority["source_seal"] and a["protocol"] == authority["protocol"],
             "original reference owner and frozen source")
        mapping = {"axis_RESULTS":"RESULTS.json","axis_SELECTED_POINTS":"private/SELECTED_POINTS.json",
                   "axis_REFERENCE_ACTIONS":"private/SELECTED_REFERENCE_ACTIONS.json.gz"}
        for key,name in mapping.items():
            need(m["files"][name] == identity(self.raw["reference/"+key]), "reference selected artifact manifest")
        points = self.obj("reference/axis_SELECTED_POINTS")
        need(type(points) is list and len(points) == 2 and points == a["selected_proposals"]
             and [p["proposal_ordinal"] for p in points] == [0,1]
             and [p["proposed_word_hex"] for p in points] == go["locked_words"]
             and all(p["axis_action"] == 2 and p["checkpoint_encoded"] is False
                     and p["actual_NumPy_verified"] is False and p["risk_verified"] is False for p in points),
             "exact original reference endpoints, no new selection or status promotion")
        self.pool = points
        self.selected_actions = unzipped_json(self.raw["reference/axis_REFERENCE_ACTIONS"],self.counts)
        need(self.selected_actions["selected_count"] == 2 and
             self.selected_actions["scope"] == "reference only; not original NumPy actual verification",
             "fixed reference action data, not actual decisions")
        self.reference_result = a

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
             and self.counts["original_role_files_read"] == 232
             and self.counts["original_role_bytes_read"] == 186582561,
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
