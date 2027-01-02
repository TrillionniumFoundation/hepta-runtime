# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read-only correlation of retained child and kernel refusal observations.

Journal messages lack the child's birth identity and use receive timestamps.
A match is a reported denial, never an execution, causality or release proof.
This index starts no observer, retries no launch and changes no host policy.
"""
from __future__ import annotations

import hashlib
import math
from pathlib import Path
import re
import uuid

import protocol as p

LIMIT = 1 << 20
RECORD_LIMIT = 1024
PREFIX = re.compile(r'^audit: type=1400 audit\([0-9]+(?:\.[0-9]+)?:[0-9]+\): ')
FIELD = re.compile(r'([a-z_]+)=("[^"\\\x00-\x1f]*"|[^\s"\\\x00-\x1f]+)(?:\s+|$)')


def require(value, message):
    if not value:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def retained(root, reference, name, limit=LIMIT):
    require(type(reference) is dict and reference.get("path") == name,
            "retained path differs: " + name)
    size = reference.get("bytes")
    require(type(size) is int and 0 <= size <= limit, "retained size differs: " + name)
    raw = p.capture(root / name, limit)
    require(len(raw) == size and digest(raw) == reference.get("sha256"),
            "retained bytes differ: " + name)
    return raw


def message_fields(message):
    if type(message) is not str or len(message) > 4096:
        return None
    prefix = PREFIX.match(message)
    if prefix is None:
        return None
    result, offset = {}, prefix.end()
    while offset < len(message):
        match = FIELD.match(message, offset)
        require(match is not None, "unsupported kernel audit message encoding")
        key, value = match.groups()
        require(key not in result, "duplicate kernel audit message field")
        result[key] = value[1:-1] if value.startswith('"') else value
        offset = match.end()
    return result


def index(root, case):
    """Index one failed case using only its privately retained original bytes."""
    result = {"schema": "hepta.runtime.original-worker-reported-exec-denial.v1",
        "status": "UNAVAILABLE", "diagnostic_only": True,
        "execution_proved": False, "lease_release_authorized": False,
        "permission_cause_determined": False, "kernel_events_attributed_to_worker": False,
        "kernel_event_birth_identity_proved": False, "journal_receive_time_only": True}
    try:
        root = Path(root)
        original_case = p.capture(root / "CASE.json", LIMIT)
        require(p.decode(original_case) == case and case.get("status") == "FAIL",
                "original failed case differs")
        window = case["kernel_audit_window"]
        require(window.get("status") == "RAW_WINDOW_RETAINED"
                and window["transport"].get("command_transport_complete") is True
                and window["transport"].get("exit_code") == 0,
                "complete original journal window is unavailable")
        anchor = p.decode(retained(root, window["anchor"], "kernel-audit-before-start.json"))
        binding = window["original_bindings"]
        require(anchor.get("schema") == "hepta.runtime.original-worker-kernel-audit-anchor.v1"
                and anchor.get("original_bindings") == binding
                and anchor.get("clock") == window["before_start"], "original anchor differs")
        boot = window["before_start"]["boot_id"]
        require(str(uuid.UUID(boot)) == boot and all(window[name]["boot_id"] == boot
                for name in ("at_first_failure", "after_original_cleanup")), "original boot differs")
        files, values, references = case["failure_observations"]["files"], {}, {}
        for name in ("request.json", "worker-release-cgroup.json", "worker-release-entry.json",
                     "worker-release-launch-diagnostic.json", "exit.json", "exit.witness.json"):
            row = files[name]
            require(row.get("status") == "retained", "original observation unavailable: " + name)
            raw = retained(root, row, "failed-original-" + name)
            values[name] = p.decode(raw)
            require(values[name] == row.get("value"), "decoded original observation differs: " + name)
            references[name] = {key: row[key] for key in ("path", "bytes", "sha256")}
        request, origin, entry = (values[name] for name in (
            "request.json", "worker-release-cgroup.json", "worker-release-entry.json"))
        diagnostic, terminal, witness = (values[name] for name in (
            "worker-release-launch-diagnostic.json", "exit.json", "exit.witness.json"))
        require(all(request.get(key) == binding[key] for key in ("job_id", "unit", "request_digest"))
                and request["hia_worker_release"]["subject_sha256"] == binding["subject_sha256"]
                and origin.get("unit") == binding["unit"] + ".service"
                and origin.get("boot_id") == boot, "original request or unit binding differs")
        require(all(item.get(key) == binding[key] for item in (origin, entry)
                    for key in ("job_id", "request_digest", "subject_sha256")),
                "original entry or origin binding differs")
        require(all(item.get("job_id") == binding["job_id"]
                    and item.get("launch_nonce") == request["launch_nonce"]
                    for item in (origin, terminal, witness))
                and witness.get("exit_sha256") == references["exit.json"]["sha256"],
                "original terminal publication binding differs")
        require(diagnostic.get("schema") == "hepta.hia.worker-launch-diagnostic.v1"
                and diagnostic.get("errno") == 13 and diagnostic.get("error_type") == "PermissionError"
                and re.fullmatch(r"/proc/self/fd/[0-9]+", diagnostic["target"]) is not None,
                "original procfd permission refusal is unavailable")
        child, popen = diagnostic["child_preexec"], diagnostic["failed_popen"]
        record = child["record"]
        child_raw = p.canonical(record)[:-1]
        require(record.get("schema") == "hepta.hia.worker-child-preexec.v1"
                and child.get("status") == "observed" and child.get("child_birth_identity_observed") is True
                and child.get("bytes") == len(child_raw) and child.get("sha256") == digest(child_raw),
                "original child preexec bytes differ")
        require(popen.get("status") == "observed" and popen.get("original_wait_observed") is True
                and popen.get("constructor_returned") is False
                and popen.get("source") == "original_cpython_popen_exception_traceback"
                and type(record["pid"]) is int and record["pid"] > 0
                and popen.get("child_pid") == record["pid"]
                and record.get("parent_pid") == diagnostic.get("pid") == origin.get("supervisor_pid")
                and record["pid"] != record["parent_pid"]
                and re.fullmatch(r"[1-9][0-9]*", record["start_ticks"]) is not None
                and record["boot_id"] == {"complete": True, "text": boot + "\n"},
                "original failed child identity differs")
        image = record["image"]
        require(all(type(image[key]) is int for key in ("device", "inode", "uid", "gid", "bytes", "mode"))
                and image["mode"] == entry["image_mode"] == 0o500
                and image["bytes"] == entry["image_bytes"]
                and entry["image_seals"] == 15
                and record["image_seals"] == {"status": "observed", "value": 15}
                and all(diagnostic[name] == {"status": "observed", "value": {**image, "regular_file": True}}
                        for name in ("image_before", "image_after")), "original sealed image identity differs")
        context = record["kernel_context"]["lsm_current"]
        require(context.get("status") == "observed" and context["value"].get("complete") is True,
                "complete original child LSM context is unavailable")
        text = context["value"]["text"]
        require(text.endswith(" (enforce)\n") and 0 < len(text) < 1024, "enforcing child LSM label unavailable")
        profile = text[:-11]
        status = record["process_status"]
        require(status.get("complete") is True, "complete original child UID observation unavailable")
        uids = status["fields"]["Uid"].split()
        require(len(uids) == 4 and all(re.fullmatch(r"[0-9]+", value) for value in uids), "child UID fields differ")
        started, finished, observed, deadline = (record["started_monotonic"], record["finished_monotonic"],
                                               diagnostic["observed_monotonic"], diagnostic["original_deadline_monotonic"])
        require(all(type(value) in (int, float) and math.isfinite(value)
                    for value in (started, finished, observed, deadline))
                and 0 <= started <= finished <= observed < deadline
                and deadline == entry["original_deadline_monotonic"]
                and window["before_start"]["monotonic_after_ns"] / 1e9 <= started
                and observed <= window["at_first_failure"]["monotonic_before_ns"] / 1e9
                <= window["after_original_cleanup"]["monotonic_before_ns"] / 1e9,
                "original monotonic observation window differs")
        streams = window["original_streams"]
        for name in ("stdout", "stderr"):
            require(streams[name].get("eof_observed") is True and streams[name].get("prefix_only") is False,
                    "journal stream is only a prefix")
        raw = retained(root, streams["stdout"], "kernel-audit.stdout.bin")
        retained(root, streams["stderr"], "kernel-audit.stderr.bin", 16 << 10)
        lines, matches = raw.splitlines(), []
        require(len(lines) <= RECORD_LIMIT, "journal record limit reached")
        wanted = {"apparmor": "DENIED", "operation": "exec", "class": "file", "error": "-13",
            "profile": profile, "name": diagnostic["target"], "pid": str(record["pid"]),
            "fsuid": uids[3], "ouid": str(image["uid"]), "requested_mask": "x", "denied_mask": "x"}
        for line_number, line in enumerate(lines, 1):
            event = p.decode(line)
            require(event.get("_BOOT_ID") == uuid.UUID(boot).hex
                    and event.get("_TRANSPORT") in ("kernel", "audit"), "journal envelope differs")
            fields = message_fields(event.get("MESSAGE"))
            if fields is None or any(fields.get(key) != value for key, value in wanted.items()):
                continue
            receive = event.get("__MONOTONIC_TIMESTAMP")
            require(type(receive) is str and re.fullmatch(r"[0-9]{1,20}", receive), "journal receive time unavailable")
            if not math.floor(started * 1e6) <= int(receive) <= math.ceil(observed * 1e6):
                continue
            matches.append({"line": line_number, "line_sha256": digest(line), "message": event["MESSAGE"],
                            "fields": fields, "journal_receive_monotonic_us": int(receive)})
        require(p.capture(root / "CASE.json", LIMIT) == original_case, "original failed case changed during indexing")
        result.update(matched_event_count=len(matches), original_bindings=binding,
            original_case_sha256=digest(original_case), original_files=references,
            kernel_stdout={key: streams["stdout"][key] for key in ("path", "bytes", "sha256")},
            child_observation={"pid": record["pid"], "start_ticks": record["start_ticks"],
                               "boot_id": boot, "sha256": child["sha256"]})
        result["status"] = "MATCHING_REPORTED_DENIAL" if len(matches) == 1 else "NO_UNIQUE_MATCH"
        if len(matches) == 1:
            result["reported_denial"] = matches[0]
            if profile == "unprivileged_userns" and matches[0]["fields"].get("info") == "Failed name lookup - disconnected path":
                result["environment_prerequisite"] = {
                    "code": "HIA_WORKER_SEALED_EXEC_LSM_PREREQUISITE",
                    "selected_lsm_profile": profile,
                    "requirement": "The selected host LSM policy must permit the original sealed-image execution, or the operator must install and explicitly select a qualified system-manager custody profile.",
                    "default_route_qualified": False,
                    "automatic_fallback": False,
                    "security_policy_changed": False}
    except Exception as error:
        result["observation_error"] = (type(error).__name__ + ": " + str(error))[:4096]
    return result


def receive_time_exclusions(root, case, original_index):
    """Explain time exclusions without changing or extending the original match.

    All original custody and matching checks run unchanged before and after this
    bounded read of the same retained stream. An excluded receive timestamp is
    not a syscall timestamp, child-birth binding, cause or authorization.
    """
    result = {
        "schema": "hepta.runtime.original-worker-receive-time-exclusions.v1",
        "status": "UNAVAILABLE", "diagnostic_only": True,
        "execution_proved": False, "lease_release_authorized": False,
        "permission_cause_determined": False,
        "kernel_events_attributed_to_worker": False,
        "kernel_event_birth_identity_proved": False,
        "journal_receive_time_only": True,
        "original_matcher_result_changed": False,
        "original_window_widened": False,
        "source_timestamp_substituted": False,
        "new_kernel_observation_started": False,
    }
    try:
        root = Path(root)
        verified = index(root, case)
        require(type(original_index) is dict
                and p.canonical(verified) == p.canonical(original_index),
                "original matcher result changed before exclusion indexing")
        require(verified.get("status") in (
                    "MATCHING_REPORTED_DENIAL", "NO_UNIQUE_MATCH")
                and type(verified.get("matched_event_count")) is int,
                "complete original matcher result is unavailable")
        original_case = p.capture(root / "CASE.json", LIMIT)
        require(digest(original_case) == verified["original_case_sha256"],
                "original failed case changed before exclusion indexing")
        fixed_case = p.decode(original_case)
        require(p.canonical(fixed_case) == p.canonical(case),
                "original failed case value changed")
        window = fixed_case["kernel_audit_window"]
        diagnostic = fixed_case["failure_observations"]["files"][
            "worker-release-launch-diagnostic.json"]["value"]
        record = diagnostic["child_preexec"]["record"]
        image = record["image"]
        profile = record["kernel_context"]["lsm_current"]["value"]["text"][:-11]
        uids = record["process_status"]["fields"]["Uid"].split()
        started, observed = record["started_monotonic"], diagnostic["observed_monotonic"]
        lower = math.floor(started * 1e6)
        upper = math.ceil(observed * 1e6)
        wanted = {"apparmor": "DENIED", "operation": "exec", "class": "file", "error": "-13",
            "profile": profile, "name": diagnostic["target"], "pid": str(record["pid"]),
            "fsuid": uids[3], "ouid": str(image["uid"]), "requested_mask": "x", "denied_mask": "x"}
        stream = window["original_streams"]["stdout"]
        raw = retained(root, stream, "kernel-audit.stdout.bin")
        lines = raw.splitlines()
        require(len(lines) <= RECORD_LIMIT, "journal record limit reached")
        excluded = []
        boot = uuid.UUID(window["before_start"]["boot_id"]).hex
        for line_number, line in enumerate(lines, 1):
            event = p.decode(line)
            require(event.get("_BOOT_ID") == boot
                    and event.get("_TRANSPORT") in ("kernel", "audit"),
                    "journal envelope differs")
            fields = message_fields(event.get("MESSAGE"))
            if fields is None or any(fields.get(key) != value for key, value in wanted.items()):
                continue
            receive = event.get("__MONOTONIC_TIMESTAMP")
            require(type(receive) is str and re.fullmatch(r"[0-9]{1,20}", receive),
                    "journal receive time unavailable")
            receive = int(receive)
            if lower <= receive <= upper:
                continue
            excluded.append({
                "line": line_number,
                "line_sha256": digest(line),
                "journal_receive_monotonic_us": receive,
                "position": "before_lower_bound" if receive < lower else "after_upper_bound",
                "distance_to_original_window_us": lower - receive if receive < lower else receive - upper,
            })
        require(p.capture(root / "CASE.json", LIMIT) == original_case,
                "original failed case changed during exclusion indexing")
        require(retained(root, stream, "kernel-audit.stdout.bin") == raw,
                "original journal changed during exclusion indexing")
        require(p.canonical(index(root, fixed_case)) == p.canonical(verified),
                "original matcher result changed during exclusion indexing")
        # Do not copy unbounded message text or choose an excluded event as a match.
        result.update(
            status="RETAINED_RECEIVE_TIME_EXCLUSIONS",
            original_matcher_status=verified["status"],
            original_matched_event_count=verified["matched_event_count"],
            original_matcher_sha256=digest(p.canonical(verified)),
            original_case_sha256=digest(original_case),
            kernel_stdout={key: stream[key] for key in ("path", "bytes", "sha256")},
            original_receive_window_us={"lower_inclusive": lower, "upper_inclusive": upper},
            compared_field_names=list(wanted),
            compared_fields_sha256=digest(p.canonical(wanted)),
            excluded_event_count=len(excluded),
            excluded_events=excluded,
        )
    except Exception as error:
        result["observation_error"] = (type(error).__name__ + ": " + str(error))[:4096]
    return result
