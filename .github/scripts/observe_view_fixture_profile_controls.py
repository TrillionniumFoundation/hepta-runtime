# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Run only source/profile controls and retain their complete original streams."""
from __future__ import annotations
import base64
import hashlib
import math
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
import traceback

ROOT = Path(__file__).resolve().parents[2]
INPUTS = [
    ".github/hia-current-native-source-tuple.json",
    ".github/scripts/hia_current_native_ci.py",
    ".github/scripts/hia_current_native_run.py",
    ".github/scripts/hia_current_native_summary.py",
    ".github/scripts/hia_native_collector_workflow.py",
    ".github/scripts/hia_native_filesystem_hex_profile.py",
    ".github/scripts/hia_native_observer_pipeline.py",
    ".github/scripts/hia_native_prepare.py",
    ".github/scripts/hia_native_view_fixture_profile.py",
    ".github/scripts/hia_shell_process_observer_pipeline.py",
    ".github/scripts/hia_shell_process_observer_profile.py",
    ".github/scripts/test_hia_current_native_ci.py",
    ".github/scripts/test_hia_native_collector_workflow.py",
    ".github/scripts/test_hia_native_filesystem_hex_profile.py",
    ".github/scripts/test_hia_native_observer_pipeline.py",
    ".github/scripts/test_hia_native_view_fixture_profile.py",
    ".github/scripts/test_hia_shell_process_observer_pipeline.py",
    ".github/workflows/hia-current-native-integration.yml",
    ".github/workflows/hia-current-native-original-runtime.yml",
    ".github/workflows/hia-current-native-original-shard.yml",
    ".github/workflows/hia-runtime-native.yml",
    ".github/workflows/hia-runtime-original-shard.yml",
    "scripts/hia_native_filesystem_public_build.py",
    "scripts/hia_native_filesystem_public_pipeline.py",
    "scripts/hia_native_filesystem_public_reference_source.py",
    "scripts/hia_native_pipeline.py",
    "scripts/hia_native_view_regex_search_public_qualification.py",
    "scripts/hia_native_view_regex_search_qualification.py",
    "scripts/hia_native_view_search_qualification.py",
    "scripts/qualify_hia_runtime_native.py",
    "tests/check_hia_operator_acceptance_config.py",
    "tests/hia_current_native_acceptance.py",
    "tests/hia_installed_public_jobs_integration.py",
    "tests/hia_native/evidence_snapshot.py",
    "tests/hia_native/filesystem_public/native_capture.py",
    "tests/hia_native/filesystem_public/replay_original.py",
    "tests/hia_native/filesystem_public/source_manifest.json",
    "tests/hia_native/filesystem_public/strict_original.py",
    "tests/hia_native/filesystem_sdk_oracle/source_manifest.json",
    "tests/hia_native/filesystem_sdk_oracle/strict_reference.py",
    "tests/hia_native/shell_process_cases.py",
    "tests/hia_native/shell_process_transport.py",
    "tests/hia_native/test_view_regex_search_native_evidence.py",
    "tests/hia_native/test_view_regex_search_public_evidence.py",
    "tests/hia_native/test_view_search_native_evidence.py"
]
FIXED = {
    ".github/scripts/hia_native_view_fixture_profile.py": {
        "bytes": 28908,
        "sha256": "978ac248a7caaa6247faeb7859ada9023674d45ef1cbe70c794bf682d954caef"
    },
    ".github/scripts/test_hia_native_view_fixture_profile.py": {
        "bytes": 31868,
        "sha256": "1e33e18ebfa28fa04d9033e592099e15292d27820e7773b6adf1a27cffa708da"
    },
    ".github/scripts/hia_native_observer_pipeline.py": {
        "bytes": 28692,
        "sha256": "8e0c54eeec2d285a222bce433908fcf10e5cc63b1fadfd9dede6296653da1c7a"
    },
    ".github/scripts/hia_native_filesystem_hex_profile.py": {
        "bytes": 30053,
        "sha256": "75ae08cf62346317603503cc50a4fc15841b27b807e6d3044275292eab71f6cf"
    },
    ".github/scripts/test_hia_native_observer_pipeline.py": {
        "bytes": 26420,
        "sha256": "2ee096d03056fb0d28877a4559d1a1505b26bdee01ea2c4f93f61706c3c7f0bf"
    },
    ".github/workflows/hia-current-native-original-runtime.yml": {
        "bytes": 43315,
        "sha256": "63de3c71e7cf835867693c78f07b4251731a5f78c555c8023465d0c7a56ffacf"
    },
    ".github/workflows/hia-current-native-original-shard.yml": {
        "bytes": 8681,
        "sha256": "86b0d278124b41a20a86145a2c20ad6f000bd19e38e43a8d6ce45a6968d76b94"
    },
    ".github/scripts/hia_native_collector_workflow.py": {
        "bytes": 18301,
        "sha256": "95ac556329cbeb05592efbf5255840a29f08eb351f611cfa9d1fd1290d274600"
    },
    ".github/scripts/hia_current_native_ci.py": {
        "bytes": 23814,
        "sha256": "14a158380873908faaacc93c54776d9735cb8cf8af1f561a5e509f1a6c8b9891"
    },
    ".github/workflows/hia-current-native-integration.yml": {
        "bytes": 20413,
        "sha256": "100eb78b7df85b7c5aa6120485eb1fed4d0d4615efd5aad426a21c9ebcaa15b8"
    }
}
CASES = (
    (".github/scripts/test_hia_native_view_fixture_profile.py", 35),
    (".github/scripts/test_hia_native_observer_pipeline.py", 28),
    (".github/scripts/test_hia_native_filesystem_hex_profile.py", 40),
    (".github/scripts/test_hia_current_native_ci.py", 21),
    (".github/scripts/test_hia_native_collector_workflow.py", 12),
)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def read(path):
    require(path.resolve(strict=True) == path, "source alias refused")
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "ordinary input required")
        chunks = []
        while block := os.read(fd, 1 << 20):
            chunks.append(block)
        raw = b"".join(chunks)
        require(len(raw) == before.st_size and stamp(before) == stamp(os.fstat(fd))
                == stamp(path.lstat()), "input changed during complete read")
        return raw, {"bytes": len(raw), "sha256": digest(raw),
                     "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
                     "mode": stat.S_IMODE(before.st_mode)}
    finally:
        os.close(fd)


def require(value, message):
    if not value:
        raise ValueError(message)


def save(path, value):
    raw = (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()
    temporary = path.with_name(path.name + ".pending")
    with temporary.open("wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def inputs():
    result = {}
    for name in INPUTS:
        _raw, row = read(ROOT / name)
        if name in FIXED:
            require({key: row[key] for key in ("bytes", "sha256")} == FIXED[name],
                    "frozen source control input differs: " + name)
        line = subprocess.check_output(["git", "-C", str(ROOT), "ls-tree", "HEAD", "--", name]).decode().strip()
        fields = line.split(None, 3)
        require(len(fields) == 4 and fields[1] == "blob" and fields[2] == row["git_blob"]
                and fields[3] == name and fields[0] == ("100755" if row["mode"] & 0o111 else "100644"),
                "actual Git source input bytes or mode differ: " + name)
        result[name] = row
    return result



TRACE_TEST = "test_original_scheduler_private_receipt_and_collect_execute_unchanged"


def successful_tests(text):
    """Accept one exact original scheduler diagnostic between its name and ok."""
    pattern = re.compile(r"^(" + TRACE_TEST
        + r") \(([^)\n]+)\) \.\.\. HIA_NATIVE_SCHEDULE ([^\n]+)\n"
          r"HIA_NATIVE_SCHEDULE ([^\n]+)\nok$", re.M)
    matches = list(pattern.finditer(text))
    require(len(matches) <= 1, "duplicate original scheduler diagnostic")

    def pairs(items):
        value = {}
        for key, item in items:
            require(key not in value, "duplicate scheduler JSON field")
            value[key] = item
        return value

    def decoded(raw):
        return json.loads(raw, object_pairs_hook=pairs,
            parse_constant=lambda value: (_ for _ in ()).throw(ValueError("nonfinite scheduler JSON")))

    for match in matches:
        name, identity, began, ended = match.groups()
        require(identity.endswith("." + name), "original test identity suffix differs")
        first, last = decoded(began), decoded(ended)
        require(type(first) is dict and set(first) == {"event", "name", "timeout_seconds"}
                and first["event"] == "started" and first["name"] == "test_filesystem_public.py"
                and type(first["timeout_seconds"]) is int and first["timeout_seconds"] == 180,
                "original scheduler start diagnostic differs")
        require(type(last) is dict and set(last) == {"elapsed_seconds", "event", "exit_code", "name", "timed_out"}
                and last["event"] == "finished" and last["name"] == first["name"]
                and type(last["exit_code"]) is int and last["exit_code"] == 0
                and last["timed_out"] is False and type(last["elapsed_seconds"]) in (int, float)
                and math.isfinite(last["elapsed_seconds"]) and 0 <= last["elapsed_seconds"] <= 180,
                "original scheduler completion diagnostic differs")
    normalized = pattern.sub(lambda match: match[1] + " (" + match[2] + ") ... ok", text)
    require("HIA_NATIVE_SCHEDULE" not in normalized, "unbound scheduler diagnostic")
    ok = re.findall(r"^(test_[^\s]+) \(([^)]+)\) \.\.\. ok$", normalized, re.M)
    require(all(identity.endswith("." + name) for name, identity in ok)
            and len(ok) == len(re.findall(r"^test_", normalized, re.M)),
            "incomplete or ambiguous original test result")
    return ok


def parser_controls():
    name = TRACE_TEST
    start = {"event": "started", "name": "test_filesystem_public.py", "timeout_seconds": 180}
    finish = {"elapsed_seconds": 0.02, "event": "finished", "exit_code": 0,
              "name": "test_filesystem_public.py", "timed_out": False}
    def sample(first=start, last=finish):
        return (name + " (__main__.Controls." + name + ") ... HIA_NATIVE_SCHEDULE "
                + json.dumps(first) + "\nHIA_NATIVE_SCHEDULE " + json.dumps(last) + "\nok\n")
    normal = "test_other (__main__.Controls.test_other) ... ok\n"
    actual = sample()
    require(successful_tests(normal) == [("test_other", "__main__.Controls.test_other")],
            "single-line parser positive control")
    require(successful_tests(actual) == [(name, "__main__.Controls." + name)],
            "original multiline parser positive control")
    refused = {
        "duplicate_trace": actual + actual,
        "other_case": actual.replace(name, "test_unknown_case"),
        "wrong_child": sample(last={**finish, "name": "other.py"}),
        "boolean_exit": sample(last={**finish, "exit_code": False}),
        "late_elapsed": sample(last={**finish, "elapsed_seconds": 180.001}),
        "boolean_elapsed": sample(last={**finish, "elapsed_seconds": False}),
        "boolean_budget": sample(first={**start, "timeout_seconds": True}),
        "timed_out": sample(last={**finish, "timed_out": True}),
        "missing_ok": actual.removesuffix("ok\n"),
        "failed_instead_of_ok": actual.removesuffix("ok\n") + "FAIL\n",
        "extra_diagnostic": actual.replace("\nok\n", "\nHIA_NATIVE_SCHEDULE {}\nok\n"),
        "duplicate_json_field": actual.replace('"event": "started"', '"event": "started", "event": "started"'),
        "nonfinite_elapsed": actual.replace('"elapsed_seconds": 0.02', '"elapsed_seconds": NaN'),
        "wrong_identity_suffix": actual.replace("__main__.Controls." + name, "__main__.Controls.other"),
    }
    for label, value in refused.items():
        try:
            successful_tests(value)
        except (ValueError, TypeError):
            continue
        raise ValueError("observer parser accepted negative control: " + label)
    return {"positive": 2, "refusals": sorted(refused), "status": "PASS"}

def main():
    require(len(sys.argv) == 2, "one private output directory required")
    output = Path(sys.argv[1]).absolute()
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    started = time.monotonic()
    deadline = started + 300
    report = {
        "schema": "hepta.runtime.view-fixture-profile-source-controls.v1",
        "status": "HOLD", "source_controls_only": True,
        "native_or_rust_executed": False, "original_three_suites_qualified": False,
        "whole_pipeline_qualified": False, "production_activated": False,
        "outer_budget_seconds": 300, "each_control_module_budget_seconds": 60,
        "pid": os.getpid(), "started_unix_ns": time.time_ns(), "stages": [],
        "source_head": subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"]).decode().strip(),
        "source_tree": subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD^{tree}"]).decode().strip(),
        "python": sys.version,
    }
    result = 1
    try:
        report["parser_controls"] = parser_controls()
        report["inputs_before"] = inputs()
        save(output / "report.json", report)
        for path, expected in CASES:
            require(time.monotonic() < deadline, "source controls outer budget exhausted")
            name = Path(path).stem
            began = time.monotonic()
            process = subprocess.run([sys.executable, "-I", "-B", str(ROOT / path), "-v"],
                cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                timeout=min(60, deadline - time.monotonic()))
            stdout, stderr = process.stdout, process.stderr
            (output / (name + ".stdout")).write_bytes(stdout)
            (output / (name + ".stderr")).write_bytes(stderr)
            text = stderr.decode("utf-8", "strict")
            ok = successful_tests(text)
            stage = {"path": path, "argv": [sys.executable, "-I", "-B", str(ROOT / path), "-v"],
                     "seconds": time.monotonic() - began, "exit_code": process.returncode,
                     "expected_tests": expected, "actual_unique_ok": len(set(ok)),
                     "all_test_identities": ok,
                     "stdout": {"bytes": len(stdout), "sha256": digest(stdout)},
                     "stderr": {"bytes": len(stderr), "sha256": digest(stderr)}}
            report["stages"].append(stage)
            save(output / "report.json", report)
            require(process.returncode == 0 and stdout == b"" and len(ok) == expected
                    and len(set(ok)) == expected and re.search(
                        r"\nRan " + str(expected) + r" tests in [0-9.]+s\n\nOK\n\Z", text),
                    "complete original source control module failed: " + path)
        report["inputs_after"] = inputs()
        require(report["inputs_after"] == report["inputs_before"], "source inputs changed during controls")
        report["status"] = "SOURCE_CONTROLS_PASS"
        result = 0
    except BaseException:
        report["error"] = traceback.format_exc()
    finally:
        report["seconds"] = time.monotonic() - started
        if report["seconds"] > 300:
            report["status"] = "HOLD"
            report["outer_budget_exhausted"] = True
            result = 1
        save(output / "report.json", report)
        if time.monotonic() > deadline:
            first = (output / "report.json").read_bytes()
            (output / "first-report-before-late-save.json").write_bytes(first)
            report.update(status="HOLD", outer_budget_exhausted=True,
                          first_report={"bytes": len(first), "sha256": digest(first)},
                          seconds=time.monotonic() - started)
            save(output / "report.json", report)
            result = 1
    raw = (output / "report.json").read_bytes()
    print(json.dumps({"status": report["status"], "report_bytes": len(raw), "report_sha256": digest(raw),
                      "tests": sum(row["actual_unique_ok"] for row in report["stages"]),
                      "source_controls_only": True, "native_qualified": False}, sort_keys=True), flush=True)
    packet = {"report": report, "original_streams": {path.name: path.read_text(encoding="utf-8")
        for path in sorted(output.iterdir()) if path.suffix in {".stdout", ".stderr"}}}
    print("VIEW_FIXTURE_CONTROL_PACKET_BASE64 " + base64.b64encode(
        json.dumps(packet, sort_keys=True, allow_nan=False).encode()).decode(), flush=True)
    if time.monotonic() > deadline:
        report.update(status="HOLD", outer_budget_exhausted=True,
                      late_stdout_flush=True, seconds=time.monotonic() - started)
        save(output / "report.json", report)
        return 1
    return result


if __name__ == "__main__":
    raise SystemExit(main())
