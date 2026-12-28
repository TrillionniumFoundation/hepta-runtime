# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Separate read-only post-failure root observation; no Worker or policy changes."""
from __future__ import annotations
import argparse
import hashlib
import os
from pathlib import Path
import re
import sys
import time

import protocol as p
import observe_kernel_audit as audit
from observe_kernel_audit import (CAPTURE_SECONDS, PLATFORM_PROFILE, STDOUT_LIMIT,
                                 bounded_capture, error_value)

CASES = frozenset(("failed", "cancelled", "timed_out", "live_descendant",
                  "incomplete_cleanup", "lost_keeper", "pending_intent",
                  "unknown_launch", "exec_refused"))


def select_original(qualification):
    hosted_path = Path(qualification) / "REPORT.json"
    hosted_raw = p.capture(hosted_path)
    hosted = p.decode(hosted_raw)
    if not (type(hosted) is dict
            and hosted.get("schema") == "hepta.runtime.worker-hosted-qualification.v1"
            and hosted.get("status") == "FAILED" and hosted.get("source_profile") == "current"):
        raise ValueError("original current-profile hosted failure is unavailable")
    formal_path = Path(qualification) / "formal" / "REPORT.json"
    formal_raw = p.capture(formal_path)
    formal = p.decode(formal_raw)
    stages = [row for row in hosted.get("steps", [])
              if type(row) is dict and row.get("name") == "formal-worker"]
    if (len(stages) != 1 or stages[0].get("status") != "FAILED"
            or type(stages[0].get("exit")) is not int or stages[0]["exit"] == 0
            or type(stages[0].get("timeout_seconds")) is not int
            or stages[0]["timeout_seconds"] != 600):
        raise ValueError("original unprivileged Worker did not return its failure")
    index = stages[0].get("failure_evidence", {})
    if (index.get("path") != "formal/REPORT.json" or index.get("status") != "RETAINED"
            or type(index.get("bytes")) is not int or index["bytes"] != len(formal_raw)
            or index.get("sha256") != hashlib.sha256(formal_raw).hexdigest()):
        raise ValueError("original hosted/formal failure relation differs")
    if not (type(formal) is dict
            and formal.get("schema") == "hepta.runtime.worker-terminal-formal-development.v1"
            and formal.get("status") == "FAIL" and "manager_scope" not in formal
            and "execution_protocol" not in formal):
        raise ValueError("original unprivileged formal failure is unavailable")
    prior = formal.get("failed_case", {})
    case = prior.get("case")
    if type(case) is not str or case not in CASES or prior.get("status") != "RETAINED":
        raise ValueError("original failed case is unavailable")
    if prior.get("path") != case + "/CASE.json":
        raise ValueError("original failed case path differs")
    root = Path(qualification) / "formal" / case
    case_raw = p.capture(root / "CASE.json")
    if (type(prior.get("bytes")) is not int or prior["bytes"] != len(case_raw)
            or prior.get("sha256") != hashlib.sha256(case_raw).hexdigest()):
        raise ValueError("original failed case bytes differ")
    report = p.decode(case_raw)
    if report.get("case") != case or report.get("status") != "FAIL":
        raise ValueError("original case identity or status differs")
    window = report["kernel_audit_window"]
    anchor = window["anchor"]
    if anchor.get("path") != "kernel-audit-before-start.json":
        raise ValueError("original boot anchor path differs")
    anchor_path = root / anchor["path"]
    anchor_raw = p.capture(anchor_path, 65536)
    if (type(anchor.get("bytes")) is not int or anchor["bytes"] != len(anchor_raw)
            or anchor.get("sha256") != hashlib.sha256(anchor_raw).hexdigest()):
        raise ValueError("original boot anchor changed")
    observed = p.decode(anchor_raw)
    if (observed.get("schema") != "hepta.runtime.original-worker-kernel-audit-anchor.v1"
            or observed.get("clock") != window.get("before_start")
            or observed.get("original_bindings") != window.get("original_bindings")):
        raise ValueError("original boot anchor relation differs")
    held = {hosted_path: hosted_raw, formal_path: formal_raw,
            root / "CASE.json": case_raw, anchor_path: anchor_raw}
    return root, report, window, held


def observer_inputs():
    """Record finite source and executable identities; no alternate tool lookup."""
    python = Path("/usr/bin/python3").resolve(strict=True)
    if python.parent != Path("/usr/bin") or re.fullmatch(r"python3\.[0-9]+", python.name) is None:
        raise ValueError("system observation Python selection differs")
    paths = (Path("/usr/bin/sudo"), Path("/usr/bin/timeout"), python,
             Path(audit.__file__).resolve(strict=True), Path(__file__).resolve(strict=True),
             Path(p.__file__).resolve(strict=True))
    held = {}
    for path in paths:
        limit = (32 << 20) if path.parent == Path("/usr/bin") else (256 << 10)
        row, _ = audit.platform_read(str(path), limit, keep=False)
        if row.get("status") != "OBSERVED" or row.get("complete") is not True:
            raise ValueError("observation input unavailable: " + str(path))
        physical = row["physical_before"]
        if path.parent == Path("/usr/bin") and (physical["st_uid"] != 0 or physical["st_mode"] & 0o022):
            raise ValueError("system observer executable ownership differs")
        held[path] = (row, limit)
    return str(python), held


def capture_privileged_context(root, report, observation, output, deadline, python):
    """Observe only after a retained original failure, in a separate three seconds."""
    result = {"schema": "hepta.runtime.failed-worker-privileged-platform-capture.v1",
              "status": "NOT_REQUESTED_NO_BOUND_REFUSAL", "diagnostic_only": True,
              "permission_cause_determined": False, "kernel_event_birth_identity_proved": False,
              "execution_proved": False, "lease_release_authorized": False,
              "security_policy_changed": False, "other_identity_selected": False,
              "separate_observer_budget_seconds": CAPTURE_SECONDS,
              "observer_scope": "separate-post-failure-root-read-only",
              "original_worker_qualification_unchanged": True}
    try:
        files = report.get("failure_observations", {}).get("files", {})
        retained = files.get("worker-release-launch-diagnostic.json", {})
        if report.get("status") != "FAIL" or retained.get("status") != "retained":
            return result
        if deadline <= time.monotonic():
            result["status"] = "UNAVAILABLE_ORIGINAL_OBSERVER_DEADLINE"
            return result
        if retained.get("path") != "failed-original-worker-release-launch-diagnostic.json":
            raise ValueError("platform input is not the original retained diagnostic")
        raw = p.capture(Path(root) / retained["path"], 65536)
        if len(raw) != retained.get("bytes") or hashlib.sha256(raw).hexdigest() != retained.get("sha256"):
            raise ValueError("original launch diagnostic changed")
        diagnostic_raw = raw
        diagnostic = p.decode(raw)
        if diagnostic != retained.get("value"):
            raise ValueError("decoded launch diagnostic changed")
        child, popen = diagnostic.get("child_preexec", {}), diagnostic.get("failed_popen", {})
        record = child.get("record", {})
        boot = observation["before_start"]["boot_id"]
        if not (diagnostic.get("errno") == 13 and type(diagnostic.get("errno")) is int
                and diagnostic.get("error_type") == "PermissionError"
                and type(record.get("uid")) is int and type(record.get("euid")) is int
                and 0 < os.getuid() == os.geteuid() == record["uid"] == record["euid"]
                and type(diagnostic.get("uid")) is int and type(diagnostic.get("euid")) is int
                and diagnostic["uid"] == record["uid"] and diagnostic["euid"] == record["euid"]
                and re.fullmatch(r"/proc/self/fd/[0-9]+", diagnostic.get("target", ""))
                and child.get("status") == "observed"
                and child.get("child_birth_identity_observed") is True
                and type(child.get("bytes")) is int and child["bytes"] == len(p.canonical(record)[:-1])
                and child.get("sha256") == hashlib.sha256(p.canonical(record)[:-1]).hexdigest()
                and re.fullmatch(r"[1-9][0-9]*", record.get("start_ticks", ""))
                and popen.get("status") == "observed" and popen.get("original_wait_observed") is True
                and popen.get("constructor_returned") is False
                and popen.get("source") == "original_cpython_popen_exception_traceback"
                and type(record.get("pid")) is int and record["pid"] > 0
                and popen.get("child_pid") == record["pid"]
                and record.get("parent_pid") == diagnostic.get("pid")
                and record.get("boot_id") == {"complete": True, "text": boot + "\n"}
                and record.get("kernel_context", {}).get("lsm_current") == {
                    "status": "observed", "value": {"complete": True,
                    "text": PLATFORM_PROFILE + " (enforce)\n"}}):
            return result
        result["original_diagnostic"] = {key: retained[key] for key in ("path", "bytes", "sha256")}
        result["original_bindings"] = observation["original_bindings"]
        result["original_child"] = {"pid": record["pid"], "start_ticks": record.get("start_ticks"),
                                    "boot_id": boot, "target": diagnostic["target"],
                                    "uid": record["uid"], "euid": record["euid"],
                                    "profile": PLATFORM_PROFILE}
        remaining = deadline - time.monotonic()
        result["remaining_seconds"] = max(0, remaining)
        if remaining < 2.5:
            result["status"] = "UNAVAILABLE_ORIGINAL_OBSERVER_DEADLINE"
            return result
        # The root timeout supervisor owns its root child. The unprivileged
        # observer never relies on permission to signal a privileged descendant.
        argv = ["/usr/bin/sudo", "-n", "--", "/usr/bin/timeout",
                "--signal=TERM", "--kill-after=0.25s", "2s", python,
                "-I", "-S", "-B", str(Path(audit.__file__).resolve(strict=True)),
                "--capture-privileged-platform-context", boot, str(record["uid"])]
        captured = bounded_capture(argv, seconds=min(CAPTURE_SECONDS, remaining))
        streams = captured.pop("streams")
        result["transport"] = captured
        result["streams"] = {}
        decoded = None
        for name, row in streams.items():
            raw = row.pop("raw")
            path = "privileged-platform-context." + name + ".bin"
            p.publish(Path(output) / path, raw)
            if p.capture(Path(output) / path, STDOUT_LIMIT) != raw:
                raise ValueError("retained platform observation changed")
            result["streams"][name] = {**row, "path": path, "bytes": len(raw),
                                       "sha256": hashlib.sha256(raw).hexdigest()}
            if name == "stdout" and row["eof_observed"] and not row["prefix_only"]:
                try:
                    decoded = p.decode(raw)
                except Exception:
                    pass
        complete = (captured["command_transport_complete"] is True
                    and type(captured["exit_code"]) is int and captured["exit_code"] == 0
                    and type(decoded) is dict
                    and decoded.get("schema") == "hepta.runtime.failed-worker-privileged-platform-context.v1"
                    and decoded.get("status") == "OBSERVED_SAME_BOOT_ROOT_CONTEXT"
                    and decoded.get("observer_scope") == "separate-post-failure-root-read-only"
                    and type(decoded.get("original_unprivileged_uid")) is int
                    and decoded["original_unprivileged_uid"] == record["uid"]
                    and decoded.get("expected_boot_id") == boot
                    and decoded.get("boot_before", {}).get("text") == boot + "\n"
                    and decoded.get("boot_after") == decoded.get("boot_before")
                    and decoded.get("uname_after") == decoded.get("uname_before")
                    and type(decoded.get("uid")) is int and decoded["uid"] == 0
                    and type(decoded.get("euid")) is int and decoded["euid"] == 0
                    and decoded.get("diagnostic_only") is True
                    and all(decoded.get(key) is False for key in (
                        "permission_cause_determined", "kernel_event_birth_identity_proved",
                        "boot_image_identity_proved", "execution_proved", "lease_release_authorized",
                        "security_policy_changed", "other_identity_selected",
                        "observer_identity_is_failed_exec_identity")))
        if p.capture(Path(root) / retained["path"], 65536) != diagnostic_raw:
            raise ValueError("original launch diagnostic changed after root observation")
        result["status"] = "SAME_BOOT_ROOT_PLATFORM_CONTEXT_RETAINED" if complete else "PARTIAL_OR_UNAVAILABLE"
    except Exception as error:
        result.update(status="UNAVAILABLE", **error_value(error))
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--qualification-root", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    qualification, output = Path(args.qualification_root), Path(args.output)
    if (not qualification.is_absolute() or not output.is_absolute()
            or qualification.name != "hia-worker-terminal"
            or output.name != "hia-worker-terminal-root-context"
            or qualification.parent != output.parent
            or qualification.resolve(strict=True) != qualification
            or output.parent.resolve(strict=True) != output.parent
            or output.exists() or os.getuid() == 0 or os.geteuid() != os.getuid()):
        raise ValueError("independent unprivileged observation output differs")
    os.umask(0o077)
    output.mkdir(mode=0o700)
    result = {"schema": "hepta.runtime.post-failure-root-observation.v1",
              "status": "UNAVAILABLE", "diagnostic_only": True,
              "permission_cause_determined": False, "execution_proved": False,
              "lease_release_authorized": False, "original_reports_modified": False,
              "security_policy_changed": False, "closure_errors": []}
    held, tools = {}, {}
    try:
        root, report, window, held = select_original(qualification)
        python, tools = observer_inputs()
        result["observer_inputs"] = [row for row, _ in tools.values()]
        result["original_case"] = {"path": str(root / "CASE.json"),
            "bytes": len(held[root / "CASE.json"]),
            "sha256": hashlib.sha256(held[root / "CASE.json"]).hexdigest()}
        result["observation"] = capture_privileged_context(
            root, report, window, output, time.monotonic() + CAPTURE_SECONDS, python)
        result["status"] = result["observation"]["status"]
    except Exception as error:
        result.update(error_value(error))
    finally:
        for path, raw in held.items():
            try:
                if p.capture(path) != raw:
                    raise ValueError("original evidence bytes changed")
            except Exception as error:
                result["closure_errors"].append({"path": str(path), **error_value(error)})
        for path, (before, limit) in tools.items():
            try:
                after, _ = audit.platform_read(str(path), limit, keep=False)
                if after != before:
                    raise ValueError("observer input bytes or identity changed")
            except Exception as error:
                result["closure_errors"].append({"path": str(path), **error_value(error)})
        if result["closure_errors"]:
            result["status"] = "UNAVAILABLE_CLOSURE"
        p.publish(output / "REPORT.json", p.canonical(result))
    # Diagnostic availability never upgrades the original failed qualification.
    print(p.canonical({"status": result["status"], "diagnostic_only": True}).decode(), end="")


if __name__ == "__main__":
    main()
