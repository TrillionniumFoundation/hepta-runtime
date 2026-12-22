# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read-only indexes of failed qualification evidence.

The original reports remain the evidence. These bounded indexes expose their
identities and error excerpts without changing execution or lease decisions.
"""
from __future__ import annotations
import hashlib
from pathlib import Path

import protocol as p
import kernel_denial_index

CASES = frozenset(("failed", "cancelled", "timed_out", "live_descendant",
                  "incomplete_cleanup", "lost_keeper", "pending_intent",
                  "unknown_launch", "exec_refused"))
LIMIT = 1 << 20
EXCERPT_LIMIT = 4096


def require(value, message):
    if not value:
        raise ValueError(message)


def initial(path):
    return {"path": path, "status": "UNAVAILABLE", "diagnostic_only": True,
            "execution_proved": False, "lease_release_authorized": False}


def excerpt(result, key, value):
    if type(value) is str:
        result[key] = value[:EXCERPT_LIMIT]
        result[key + "_truncated"] = len(value) > EXCERPT_LIMIT


def capture(path, result):
    raw = p.capture(path, LIMIT)
    result.update(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
    value = p.decode(raw)
    require(type(value) is dict, "failed evidence is not an object")
    return value


def mapping(value):
    return value if type(value) is dict else {}


def case_index(output, case):
    """Index one existing failed CASE; missing evidence stays unavailable."""
    result = initial(str(case) + "/CASE.json")
    result["case"] = case
    try:
        require(type(case) is str and case in CASES, "unknown failed case")
        value = capture(Path(output) / case / "CASE.json", result)
        require(value.get("case") == case and value.get("status") == "FAIL",
                "original failed case identity or status differs")
        require(type(value.get("error")) is str, "original case error is missing")
        result.update(status="RETAINED", reported_status="FAIL")
        excerpt(result, "reported_error", value["error"])
        files = mapping(mapping(value.get("failure_observations")).get("files"))
        terminal = mapping(files.get("exit.json"))
        if terminal.get("status") == "retained":
            excerpt(result, "observed_launch_error",
                    mapping(terminal.get("value")).get("launch_error"))
        diagnostic = mapping(files.get("worker-release-launch-diagnostic.json"))
        if diagnostic.get("status") == "retained":
            error_number = mapping(diagnostic.get("value")).get("errno")
            if type(error_number) is int:
                result["observed_launch_errno"] = error_number
        excerpt(result, "kernel_window_status",
                mapping(value.get("kernel_audit_window")).get("status"))
        result["kernel_exec_denial"] = kernel_denial_index.index(Path(output) / case, value)
    except Exception as error:
        result["status"] = "UNAVAILABLE"
        excerpt(result, "observation_error", type(error).__name__ + ": " + str(error))
    return result


def formal_index(output):
    """Expose a failed formal report and verify its existing case reference."""
    result = initial("formal/REPORT.json")
    try:
        value = capture(Path(output) / "formal" / "REPORT.json", result)
        require(value.get("schema") == "hepta.runtime.worker-terminal-formal-development.v1"
                and value.get("status") == "FAIL",
                "original failed formal report identity or status differs")
        require(type(value.get("error")) is str, "original formal error is missing")
        result.update(status="RETAINED", reported_status="FAIL")
        excerpt(result, "reported_error", value["error"])
        old = value.get("failed_case")
        if type(old) is dict:
            current = case_index(Path(output) / "formal", old.get("case"))
            if old.get("status") == "RETAINED" and current.get("status") == "RETAINED" and all(
                    current.get(key) == old.get(key) for key in ("path", "bytes", "sha256")):
                result["failed_case"] = current
            else:
                unavailable = initial("formal failed case")
                unavailable["observation_error"] = "original failed-case index no longer matches"
                result["failed_case"] = unavailable
    except Exception as error:
        result["status"] = "UNAVAILABLE"
        excerpt(result, "observation_error", type(error).__name__ + ": " + str(error))
    return result
