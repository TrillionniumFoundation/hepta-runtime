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


def sealed_stage_initial():
    return {
        "schema": "hepta.runtime.original-worker-sealed-exec-stage.v1",
        "status": "UNAVAILABLE", "diagnostic_only": True,
        "reported_classification_only": True,
        "execution_proved": False, "execution_authorized": False,
        "lease_release_authorized": False, "permission_cause_determined": False,
        "platform_compatibility_proved": False, "lifecycle_qualified": False,
        "original_matcher_result_changed": False, "original_window_widened": False,
        "new_execution_observed": False, "retry_attempted": False,
        "fallback_selected": False, "security_policy_changed": False,
    }


def sealed_exec_stage(root, case, original_index):
    """Index an existing classification after rechecking its retained bindings.

    This is not a launch-admission API. The original complete CASE, six private
    observations and unchanged kernel matcher must agree before and after the
    read. The reported sealed-exec stage identifies neither a permission cause
    nor a qualified lifecycle, even when its retained bindings are consistent.
    """
    result = sealed_stage_initial()
    try:
        root = Path(root)
        verified = kernel_denial_index.index(root, case)
        require(type(original_index) is dict
                and p.canonical(verified) == p.canonical(original_index),
                "original matcher result changed before sealed-stage indexing")
        require(verified.get("status") in ("MATCHING_REPORTED_DENIAL", "NO_UNIQUE_MATCH")
                and type(verified.get("matched_event_count")) is int,
                "complete original observations are unavailable")
        case_raw = p.capture(root / "CASE.json", LIMIT)
        require(p.canonical(p.decode(case_raw)) == p.canonical(case)
                and case.get("status") == "FAIL"
                and hashlib.sha256(case_raw).hexdigest() == verified["original_case_sha256"],
                "original failed CASE bytes differ")
        values, originals, references = {}, {}, {}
        files = case["failure_observations"]["files"]
        for name in ("request.json", "worker-release-cgroup.json", "worker-release-entry.json",
                     "worker-release-launch-diagnostic.json", "exit.json", "exit.witness.json"):
            row = files[name]
            require(row.get("status") == "retained", "original observation unavailable: " + name)
            raw = kernel_denial_index.retained(root, row, "failed-original-" + name)
            value = p.decode(raw)
            require(type(value) is dict and p.canonical(value) == p.canonical(row.get("value")),
                    "decoded original observation differs: " + name)
            reference = {key: row[key] for key in ("path", "bytes", "sha256")}
            require(p.canonical(reference) == p.canonical(verified["original_files"][name]),
                    "original observation identity differs: " + name)
            values[name], originals[name], references[name] = value, raw, reference
        request, origin, entry = (values[name] for name in (
            "request.json", "worker-release-cgroup.json", "worker-release-entry.json"))
        diagnostic, terminal, witness = (values[name] for name in (
            "worker-release-launch-diagnostic.json", "exit.json", "exit.witness.json"))
        child, popen = diagnostic["child_preexec"], diagnostic["failed_popen"]
        record, image = child["record"], child["record"]["image"]
        binding = verified["original_bindings"]
        require(diagnostic.get("schema") == "hepta.hia.worker-launch-diagnostic.v1"
                and diagnostic.get("scope") == "supervisor_launch_failure_before_capture_close"
                and diagnostic.get("diagnostic_only") is True
                and diagnostic.get("execution_proved") is False
                and diagnostic.get("permission_cause_determined") is False
                and type(diagnostic.get("errno")) is int and diagnostic["errno"] == 13
                and diagnostic.get("error_type") == "PermissionError",
                "original launch refusal classification prerequisites differ")
        require(popen.get("status") == child.get("status") == "observed"
                and popen.get("source") == "original_cpython_popen_exception_traceback"
                and popen.get("original_wait_observed") is True
                and popen.get("constructor_returned") is False
                and popen.get("execution_proved") is False
                and child.get("child_birth_identity_observed") is True
                and child.get("execution_proved") is False
                and type(child.get("bytes")) is int and 0 < child["bytes"] <= 4096
                and type(popen.get("child_pid")) is int
                and type(record.get("pid")) is int and record["pid"] > 0
                and popen["child_pid"] == record["pid"]
                and type(diagnostic.get("pid")) is int
                and type(record.get("parent_pid")) is int
                and type(origin.get("supervisor_pid")) is int
                and record["parent_pid"] == diagnostic["pid"] == origin["supervisor_pid"]
                and record["pid"] != record["parent_pid"],
                "original child birth or original Popen observation differs")
        expected_child = {"pid": record["pid"], "start_ticks": record["start_ticks"],
                          "boot_id": origin["boot_id"], "sha256": child["sha256"]}
        require(p.canonical(expected_child) == p.canonical(verified["child_observation"]),
                "original child observation binding differs")
        require(all(type(image.get(key)) is int for key in
                    ("device", "inode", "uid", "gid", "mode", "bytes"))
                and image["inode"] > 0 and image["bytes"] > 0 and image["mode"] == 0o500
                and p.canonical(record.get("image_path_stat"))
                    == p.canonical({"status": "observed", "value": image})
                and all(p.canonical(diagnostic.get(name)) == p.canonical(
                    {"status": "observed", "value": {**image, "regular_file": True}})
                    for name in ("image_before", "image_after")),
                "original child and supervisor sealed image differ")
        for owner in (record, diagnostic):
            require(all(type(owner.get(key)) is int for key in ("uid", "euid", "gid", "egid"))
                    and all(owner[key] == diagnostic[key] for key in ("uid", "euid", "gid", "egid"))
                    and image["uid"] == owner["euid"]
                    and p.canonical(owner.get("image_seals"))
                        == p.canonical({"status": "observed", "value": 15})
                    and p.canonical(owner.get("image_descriptor_flags"))
                        == p.canonical({"status": "observed", "value": 1}),
                    "original sealed image ownership, seals or descriptor flags differ")
        selection = request["hia_worker_release"]
        require(type(selection.get("subject_json")) is str, "original subject bytes are unavailable")
        subject_raw = selection["subject_json"].encode("utf-8")
        require(0 < len(subject_raw) <= LIMIT
                and hashlib.sha256(subject_raw).hexdigest() == binding["subject_sha256"],
                "original complete subject byte identity differs")
        subject = p.decode(subject_raw)
        require(p.canonical(subject) == subject_raw
                and subject.get("schema") == "hepta.hia.worker-release-subject.v1"
                and origin.get("schema") == "hepta.hia.worker-cgroup-origin.v1"
                and entry.get("schema") == "hepta.hia.worker-release-entry-capture.v1",
                "original subject, origin or image-capture schema differs")
        selected_image = subject["worker"]["entry"]
        require(type(selected_image) is dict
                and type(selected_image.get("bytes")) is int
                and type(selected_image.get("mode")) is int
                and type(entry.get("image_bytes")) is int
                and type(entry.get("image_mode")) is int
                and selected_image["bytes"] == image["bytes"] == entry["image_bytes"]
                and selected_image["mode"] == image["mode"] == entry["image_mode"]
                and type(entry.get("entry_sha256")) is str
                and len(entry["entry_sha256"]) == 64
                and all(c in "0123456789abcdef" for c in entry["entry_sha256"])
                and selected_image.get("sha256") == entry["entry_sha256"]
                and type(entry.get("image_seals")) is int and entry["image_seals"] == 15,
                "selected subject image and original capture receipt differ")
        require(type(terminal.get("exit_code")) is int and terminal["exit_code"] == 127
                and terminal.get("timed_out") is False and terminal.get("cancelled") is False
                and terminal.get("output_complete") is True and terminal.get("output_durable") is True
                and terminal.get("launch_error")
                    == "[Errno 13] Permission denied: '" + diagnostic["target"] + "'"
                and all(type(item.get("terminal_publication_protocol")) is int
                        and item["terminal_publication_protocol"] == 1 for item in (terminal, witness)),
                "original terminal does not report the bound complete exec refusal")
        expected = {
            "schema": "hepta.hia.sealed-entry-compatibility.v1",
            "status": "BLOCKED_OBSERVED_SEALED_EXEC",
            "scope": "one_original_sealed_launch_attempt",
            "reason": "original_child_exec_returned_eacces_for_bound_sealed_image",
            "diagnostic_only": True, "execution_proved": False, "execution_authorized": False,
            "platform_compatibility_proved": False, "permission_cause_determined": False,
            "retry_attempted": False, "fallback_selected": False, "policy_changed": False,
            "original_errno": 13, "child_pid": record["pid"],
            "child_start_ticks": record["start_ticks"], "child_record_sha256": child["sha256"],
            "image_device": image["device"], "image_inode": image["inode"],
            "next_action": "retain the failed job and review its bound child and kernel metadata",
        }
        require(p.canonical(diagnostic.get("sealed_compatibility")) == p.canonical(expected),
                "reported sealed classification does not match its complete original bindings")
        for name, raw in originals.items():
            require(kernel_denial_index.retained(root, references[name], "failed-original-" + name) == raw,
                    "original observation changed during sealed-stage indexing: " + name)
        require(p.capture(root / "CASE.json", LIMIT) == case_raw
                and p.canonical(kernel_denial_index.index(root, case)) == p.canonical(verified),
                "original CASE or matcher changed during sealed-stage indexing")
        result.update(status="RETAINED_BOUND_SEALED_EXEC_CLASSIFICATION",
            reported_stage="original_child_sealed_image_exec_refusal",
            reported_classification=expected, original_bindings=binding,
            original_case_sha256=verified["original_case_sha256"], original_files=references,
            child_observation=expected_child, image=image,
            captured_entry_sha256=entry["entry_sha256"],
            original_matcher_status=verified["status"],
            original_matched_event_count=verified["matched_event_count"],
            original_matcher_sha256=hashlib.sha256(p.canonical(verified)).hexdigest())
    except Exception as error:
        excerpt(result, "observation_error", type(error).__name__ + ": " + str(error))
    return result



def platform_index(root, window):
    result = initial("platform-context.stdout.bin")
    result.update(permission_cause_determined=False,
                  kernel_event_birth_identity_proved=False, boot_image_identity_proved=False)
    try:
        platform = window["platform_context"]
        require(platform.get("status") == "SAME_BOOT_PLATFORM_CONTEXT_RETAINED",
                "complete platform observation is unavailable")
        transport = platform["transport"]
        require(transport.get("command_transport_complete") is True
                and type(transport.get("exit_code")) is int and transport["exit_code"] == 0,
                "original platform observer did not complete")
        reference = platform["streams"]["stdout"]
        require(reference.get("path") == "platform-context.stdout.bin"
                and reference.get("eof_observed") is True and reference.get("prefix_only") is False,
                "platform stream is not its complete original bytes")
        value = capture(Path(root) / "platform-context.stdout.bin", result)
        require(all(type(result[key]) is type(reference.get(key))
                    and result[key] == reference[key] for key in ("bytes", "sha256")),
                "platform byte identity changed")
        boot = window["before_start"]["boot_id"]
        require(value.get("schema") == "hepta.runtime.failed-worker-platform-context.v1"
                and value.get("status") == "OBSERVED_SAME_BOOT_CONTEXT"
                and value.get("expected_boot_id") == boot
                and value.get("boot_before", {}).get("text") == boot + "\n"
                and value.get("boot_after") == value.get("boot_before")
                and value.get("uname_after") == value.get("uname_before"),
                "platform context is not the original boot")
        require(value.get("diagnostic_only") is True and all(value.get(key) is False for key in (
                "permission_cause_determined", "kernel_event_birth_identity_proved",
                "boot_image_identity_proved", "execution_proved", "lease_release_authorized",
                "security_policy_changed", "other_identity_selected",
                "observer_identity_is_failed_exec_identity")), "platform observation asserts authority")
        result.update(status="RETAINED", kernel=value["uname_before"],
            boot_id=boot, kernel_notes={key: mapping(value.get("kernel_notes")).get(key)
                          for key in ("path", "status", "complete", "bytes", "sha256")},
            installed_image_file=value.get("installed_image_file"),
            loaded_policy_status=mapping(value.get("loaded_policy")).get("status"),
            original_child=platform.get("original_child"))
    except Exception as error:
        excerpt(result, "observation_error", type(error).__name__ + ": " + str(error))
    return result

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
        window = mapping(value.get("kernel_audit_window"))
        if "platform_context" in window:
            result["platform_context"] = platform_index(Path(output) / case, window)
    except Exception as error:
        result["status"] = "UNAVAILABLE"
        excerpt(result, "observation_error", type(error).__name__ + ": " + str(error))
    if result.get("status") == "RETAINED" and "kernel_exec_denial" in result:
        # Secondary indexing may add context, never replace the original result.
        try:
            result["kernel_receive_time_exclusions"] = kernel_denial_index.receive_time_exclusions(
                Path(output) / case, value, result["kernel_exec_denial"])
        except Exception as error:
            result["kernel_receive_time_exclusions"] = {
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
                "observation_error": (type(error).__name__ + ": " + str(error))[:EXCERPT_LIMIT],
            }
        try:
            result["sealed_exec_failure_stage"] = sealed_exec_stage(
                Path(output) / case, value, result["kernel_exec_denial"])
        except Exception as error:
            unavailable = sealed_stage_initial()
            excerpt(unavailable, "observation_error", type(error).__name__ + ": " + str(error))
            result["sealed_exec_failure_stage"] = unavailable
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
