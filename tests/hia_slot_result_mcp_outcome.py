"""Assess only the explicit three-owner lane's actual retained outcomes.

This reader does not run HIA, refresh a snapshot, confer execution authority, or
turn the hosted adapters into native owners. The original integration program
owns the behavior checks; this reader requires its complete successful report,
original stage outcomes, and unchanged selected source/component bytes.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat


STAGES = ("dependencies", "source_before", "source_controls", "lane_controls",
          "build", "cold", "native_mcp", "source_after")
ROLES = {
    "journal": ("HEPTA_HIA_AGENT_JOURNAL_MANIFEST", "hepta.hia.agent-journal-native.v2"),
    "slot_ledger": ("HEPTA_HIA_SLOT_LEDGER_MANIFEST", "hepta.hia.slot-ledger-native.v1"),
    "slot_result": ("HEPTA_HIA_SLOT_RESULT_MANIFEST", "hepta.hia.slot-result-native.v1"),
}
REQUIRED_CHECKS = (
    "common_catalog_and_native_installation", "actual_identity_image_accept_and_reject",
    "actual_tools_list_and_frozen_family_contract_match",
    "reviewed_and_current_runtime_catalog_original_controls", "eleven_tool_scripted_loop",
    "native_lease_survives_rollback_and_release_refuses",
    "actual_request_profile_and_helper_bound_report_retained", "restart_exact_replay_without_new_job",
    "old_operation_observed_through_native_owner", "wrong_pin_unknown_keeps_original_job_across_restart",
    "native_slot_result_actual_MCP_SSH_and_current_HIA_serialization",
    "native_slot_status_actual_MCP_SSH_journal13_ledger2",
    "native_slot_status_same_key_replay_new_key_fresh",
    "native_slot_status_key_conflict_keeps_original_owner",
    "native_slot_status_restart_keeps_original_snapshot_and_provenance", "fixed_candidate_source_preserved",
)
OBSERVATIONS = {"missing", "held-before-rollback", "held-after-rollback", "released"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def equal(left, right):
    return canonical(left) == canonical(right)


def digest(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result


class Captures:
    """Retain each exact original regular-file read through terminal recheck."""

    def __init__(self):
        self.records = {}

    @staticmethod
    def identity(value):
        return (value.st_dev, value.st_ino, value.st_mode, value.st_nlink,
                value.st_size, value.st_mtime_ns, value.st_ctime_ns)

    @classmethod
    def read(cls, path):
        path = Path(path)
        require(path.is_absolute() and path.resolve(strict=True) == path,
                "evidence path is not canonical")
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            before = os.fstat(fd)
            require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
                    "evidence must be one regular file")
            chunks = []
            while True:
                chunk = os.read(fd, 1024 * 1024)
                if not chunk:
                    break
                chunks.append(chunk)
            raw = b"".join(chunks)
            after = os.fstat(fd)
            require(cls.identity(before) == cls.identity(after) == cls.identity(path.lstat())
                    and len(raw) == before.st_size, "evidence changed during capture")
            return raw, cls.identity(before)
        finally:
            os.close(fd)

    def take(self, path):
        path = Path(path)
        current = self.read(path)
        if path in self.records:
            require(current == self.records[path], "captured evidence changed")
        else:
            self.records[path] = current
        return self.records[path][0]

    def json(self, path):
        return json.loads(self.take(path), object_pairs_hook=unique_object,
                          parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)))

    def recheck(self):
        for path, expected in self.records.items():
            require(self.read(path) == expected, "evidence changed before terminal decision")

    def pins(self):
        return {str(path): {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
                for path, (raw, _) in self.records.items()}


def assess(*, outcomes, before, after, report, cold_raw, expected_runtime, expected_hepta):
    """Pure semantic admission; caller retains/rechecks all original file bytes."""
    require(type(outcomes) is dict and set(outcomes) == set(STAGES)
            and all(type(value) is str and value == "success" for value in outcomes.values()),
            "a mandatory original lane stage did not succeed")
    for sha in (expected_runtime, expected_hepta):
        require(type(sha) is str and re.fullmatch(r"[0-9a-f]{40}", sha), "invalid source commit")
    for phase, source in (("before", before), ("after", after)):
        require(type(source) is dict and source.get("schema") == "hepta.runtime.consumer-lane-source-pair.v1"
                and source.get("status") == "PASS" and source.get("phase") == phase
                and source.get("fresh_complete_Git_blob_and_mode_check") is True,
                "complete source attestation did not pass")
        require(set(source.get("sources", {})) == {"runtime", "hepta"}, "source pair is incomplete")
        for name, expected in (("runtime", expected_runtime), ("hepta", expected_hepta)):
            value = source["sources"][name]
            require(type(value) is dict and value.get("commit") == expected
                    and type(value.get("tree")) is str and re.fullmatch(r"[0-9a-f]{40}", value["tree"])
                    and type(value.get("complete_file_count")) is int and value["complete_file_count"] > 0,
                    "source tuple or complete file count differs")
        require(digest(source.get("catalog_sha256")), "catalog identity is absent")
        require(type(source.get("implementations")) is dict and set(source["implementations"]) == {
                    "scripts/source_byte_boundary.py", "scripts/qualification_path_fence.py",
                    "scripts/local_qualification.py"}, "source inspectors differ")
    require(equal(before["sources"], after["sources"])
            and equal(before["implementations"], after["implementations"])
            and before["catalog_sha256"] == after["catalog_sha256"], "source evidence drifted")
    require(type(report) is dict and report.get("schema") == "hepta.runtime.hia-native-helper-integration.v1"
            and report.get("status") == "PASS" and report.get("cleanup_errors") == [],
            "original MCP scene did not finish successfully and cleanly")
    expected_sources = {name: {key: before["sources"][name][key] for key in ("commit", "tree")}
                        for name in ("runtime", "hepta")}
    require(equal(report.get("sources"), expected_sources)
            and equal(report.get("sources_after"), expected_sources), "MCP used a different source tuple")
    checks = report.get("checks")
    require(type(checks) is dict and set(REQUIRED_CHECKS) <= set(checks)
            and all(value is True for value in checks.values()), "original behavior checks are incomplete")
    slot = report.get("native_slot_status")
    require(type(slot) is dict and slot.get("status") == "PASS", "three-owner scene did not pass")
    scope = slot.get("scope", {})
    require(scope.get("result_owner") == ROLES["slot_result"][0]
            and scope.get("decision_and_result_JSON_owner") == "source_selected_HIA_slot_result"
            and scope.get("original_identity_only_scene_preserved") is True
            and scope.get("original_eleven_tool_loop_preserved") is True
            and scope.get("worker_report_and_SQLite_adapters_hosted") is True
            and all(scope.get(name) is False for name in (
                "exact_result_native_entry_count_measured", "whole_worker_native",
                "production_deployed", "formal_proof", "execution_authority_granted")),
            "three-owner scope changed")
    prepared = slot.get("preparation", {})
    require(prepared.get("schema") == "hepta.runtime.native-slot-result-preparation.v1"
            and prepared.get("status") == "PASS"
            and type(prepared.get("wall_budget_seconds")) is int and prepared["wall_budget_seconds"] == 60
            and type(prepared.get("elapsed_seconds")) in (int, float)
            and math.isfinite(prepared["elapsed_seconds"]) and 0 <= prepared["elapsed_seconds"] < 60
            and prepared.get("slot_result_decision_and_serialization_built") is True
            and prepared.get("slot_result_native_invocation_qualified") is False
            and prepared.get("production_activated") is False
            and prepared.get("whole_worker_native") is False,
            "the unchanged three-owner construction gate did not pass")
    require(digest(prepared.get("compiler_sha256"))
            and prepared.get("cold_report_sha256") == hashlib.sha256(cold_raw).hexdigest(),
            "preparation is not bound to this actual fresh cold report")
    identities = prepared.get("identities", {})
    files = prepared.get("files", {})
    require(type(identities) is dict and set(identities) == set(ROLES)
            and type(files) is dict and set(files) == {role + "/" + kind
                for role in ROLES for kind in ("manifest", "image", "build")},
            "the complete three-owner inputs are absent")
    for role, (selector, schema) in ROLES.items():
        item = identities[role]
        require(type(item) is dict and item.get("selector") == selector and item.get("schema") == schema
                and item.get("compiler_sha256") == prepared["compiler_sha256"]
                and all(digest(item.get(name)) for name in ("manifest_sha256", "image_sha256", "source_sha256")),
                "component identity differs")
    require(equal(slot.get("components_after"), {"identities": identities, "files": files}),
            "final component readback differs")
    require(type(slot.get("observations")) is dict and set(slot["observations"]) == OBSERVATIONS
            and type(slot.get("original_workers")) is dict and set(slot["original_workers"]) == OBSERVATIONS,
            "original observation or durable owner is absent")
    require(slot.get("installation", {}).get("catalog_sha256") == before["catalog_sha256"]
            and digest(slot.get("bundle_sha256"))
            and slot["installation"].get("native_helpers_sha256") == slot["bundle_sha256"],
            "ordinary installation changed its catalog or helper bundle")
    return prepared


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage-directory", required=True, type=Path)
    parser.add_argument("--mcp-directory", required=True, type=Path)
    parser.add_argument("--cold-report", required=True, type=Path)
    parser.add_argument("--runtime-source", required=True)
    parser.add_argument("--hepta-source", required=True)
    args = parser.parse_args()
    capture = Captures()
    result = {"schema": "hepta.runtime.native-slot-result-lane-outcome.v1", "status": "HOLD",
              "runtime_source": args.runtime_source, "hepta_source": args.hepta_source,
              "original_stage_outcomes": {name: os.environ.get(name.upper() + "_OUTCOME", "") for name in STAGES},
              "native_result_entry_count_measured": False, "whole_worker_native": False,
              "all_137_tools_native": False, "production_activated": False,
              "replaces_original_common_gate": False, "fresh_cold_budget_seconds": 180,
              "cold_cleanup_seconds": 3, "component_construction_budget_seconds": 60}
    try:
        stage = args.stage_directory.resolve(strict=True)
        mcp = args.mcp_directory.resolve(strict=True)
        report = capture.json(mcp / "report.json")
        prepared = assess(outcomes=result["original_stage_outcomes"],
            before=capture.json(stage / "source-before.json"),
            after=capture.json(stage / "source-after.json"), report=report,
            cold_raw=capture.take(args.cold_report), expected_runtime=args.runtime_source,
            expected_hepta=args.hepta_source)
        for name, value in prepared["files"].items():
            require(type(value) is dict and type(value.get("path")) is str,
                    "component file record is absent")
            path = Path(value["path"])
            role, kind = name.split("/")
            component_root = mcp / "native-slot-status" / role
            require(path.parent == component_root and
                    (kind == "image" or path.name == {"manifest": "manifest.json", "build": "build.json"}[kind]),
                    "component record escaped the actual preparation directory")
            raw = capture.take(path)
            require(type(value.get("bytes")) is int and value["bytes"] == len(raw)
                    and value.get("sha256") == hashlib.sha256(raw).hexdigest(), "component bytes changed")
        bundle = capture.take(mcp / "native-slot-status" / "native-helpers.json")
        require(hashlib.sha256(bundle).hexdigest() == report["native_slot_status"]["bundle_sha256"],
                "ordinary selected bundle changed")
        capture.recheck()
        result["status"] = "PASS"
    except BaseException as error:
        result["error"] = {"type": type(error).__name__, "message": str(error)}
    result["actual_report_files"] = capture.pins()
    args.stage_directory.mkdir(parents=True, exist_ok=True)
    (args.stage_directory / "slot-result-outcomes.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
