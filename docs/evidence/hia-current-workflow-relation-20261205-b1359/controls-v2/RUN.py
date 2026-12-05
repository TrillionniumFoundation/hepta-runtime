#!/usr/bin/env python3
"""Run only the nine frozen step-12 control entry points in one 120+3 owner."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
import traceback
import types

OWNER_SHA = "36946082b3345f45ee2b28f1f810a22936d182a586cd0404154dfb01b3bd53a2"
CASES = (
    ("common-source-controls", ("-m", "unittest", "discover", "-s", "scripts", "-p", "test_runtime_ci_contract.py", "-v"), 20),
    ("current-distribution-controls", ("tests/test_hia_current_bootstrap_distribution.py", "-v"), 45),
    ("current-distribution-integration-controls", ("tests/test_hia_current_distribution_integration.py", "-v"), 16),
    ("test_hia_current_native_protocol", ("tests/test_hia_current_native_protocol.py", "-v"), 7),
    ("test_hia_current_native_acceptance", ("tests/test_hia_current_native_acceptance.py", "-v"), 33),
    ("test_hia_current_native_lifecycle", ("tests/test_hia_current_native_lifecycle.py", "-v"), 21),
    ("test_hia_current_native_campaign", ("tests/test_hia_current_native_campaign.py", "-v"), 7),
    ("test_hia_current_rust_native_acceptance", ("tests/test_hia_current_rust_native_acceptance.py", "-v"), 15),
    ("test_hia_current_rust_native_campaign", ("tests/test_hia_current_rust_native_campaign.py", "-v"), 14),
)
ENV = {"PATH": str(Path(sys.executable).parent) + ":/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}

def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def stamp(s):
    return [s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns]

def read(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise ValueError("ordinary one-link complete file required")
        chunks = []
        while True:
            raw = os.read(fd, 1 << 20)
            if not raw:
                break
            chunks.append(raw)
        data = b"".join(chunks)
        if (len(data) != before.st_size or stamp(before) != stamp(os.fstat(fd))
                or stamp(before) != stamp(path.lstat())):
            raise ValueError("file changed during complete read")
        return data, stamp(before)
    finally:
        os.close(fd)

def create(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())

def snapshot(base, intent):
    result = {}
    for name, expected in sorted(intent["files"].items()):
        if name.startswith("/") or ".." in Path(name).parts:
            raise ValueError("noncanonical fixed source")
        raw, physical = read(base / name)
        if pin(raw) != expected or stat.S_IMODE(physical[2]) != 0o644:
            raise ValueError("frozen source differs: " + name)
        result[name] = {"pin": pin(raw), "physical": physical}
    return result

def child(base, output, intent_pin):
    started = time.monotonic_ns()
    report = {"schema": "hepta.runtime.step12-frozen-controls-child.v1", "status": "UNSETTLED", "cases": []}
    result = 1
    try:
        request_raw, _ = read(output / "OWNER.json.request.json")
        request = json.loads(request_raw)
        expected_command = [sys.executable, "-I", "-B", str(base / "RUN.py"), "--base", str(base),
                            "--intent-sha256", intent_pin, "--child"]
        if (request["command"] != expected_command or request["qualification_seconds"] != 120
                or request["cleanup_seconds"] != 3 or request["env"] != ENV):
            raise ValueError("original aggregate owner/request differs")
        deadline = request["deadline_ns"]
        report["owner_request"] = pin(request_raw)
        for name, tail, expected_methods in CASES:
            remaining = (deadline - time.monotonic_ns()) / 1e9
            if remaining <= 0:
                raise TimeoutError("original aggregate control budget exhausted")
            command = [sys.executable, "-I", "-B", *tail]
            row = {"name": name, "command": command, "expected_methods": expected_methods,
                   "started_ns": time.monotonic_ns()}
            report["cases"].append(row)
            stdout_path, stderr_path = output / (name + ".stdout"), output / (name + ".stderr")
            with stdout_path.open("xb") as stdout, stderr_path.open("xb") as stderr:
                observed = subprocess.run(command, cwd=base / "source", env=ENV,
                                          stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                          timeout=remaining, check=False)
            row["finished_ns"] = time.monotonic_ns()
            row["returncode"] = observed.returncode
            stdout, _ = read(stdout_path)
            stderr, _ = read(stderr_path)
            row["stdout"], row["stderr"] = pin(stdout), pin(stderr)
            actual_counts = re.findall(rb"Ran ([0-9]+) tests? in ", stderr)
            row["actual_counts"] = [int(value) for value in actual_counts]
            if (observed.returncode != 0 or actual_counts != [str(expected_methods).encode()]
                    or not stderr.endswith(b"\nOK\n") or row["finished_ns"] > deadline):
                raise ValueError("original source control did not pass: " + name)
            row["status"] = "PASS"
        report.update(status="PASS", methods=sum(c[2] for c in CASES), complete_original_step12=True)
        result = 0
    except BaseException as error:
        report["error"] = {"type": type(error).__name__, "message": str(error), "traceback": traceback.format_exc()}
    finally:
        report["elapsed_ns"] = time.monotonic_ns() - started
        create(output / "CHILD-RESULT.json", encoded(report))
    return result

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True, type=Path)
    parser.add_argument("--intent-sha256", required=True)
    parser.add_argument("--child", action="store_true")
    args = parser.parse_args()
    base = args.base.absolute()
    if base != base.resolve(strict=True):
        raise ValueError("canonical source directory required")
    intent_raw, _ = read(base / "INTENT.json")
    if hashlib.sha256(intent_raw).hexdigest() != args.intent_sha256:
        raise ValueError("intent changed")
    intent = json.loads(intent_raw)
    if (intent["qualification_seconds"] != 120 or intent["cleanup_seconds"] != 3
            or intent["cases"] != [[name, list(tail), count] for name, tail, count in CASES]):
        raise ValueError("exact original nine controls and aggregate budget required")
    output = base / "evidence" / "step12-v2"
    if args.child:
        return child(base, output, args.intent_sha256)
    output.parent.mkdir(exist_ok=True)
    output.mkdir()
    report = {"schema": "hepta.runtime.current-workflow-step12-controls.v1", "status": "UNSETTLED",
              "intent": pin(intent_raw), "production_workflow_changed": False,
              "original_failed_run": 47467817812, "original_failed_job": 145515926398,
              "native_product_execution": False, "mcp_execution": False, "model_execution": False,
              "business_workspace45_execution": False, "artifact26_execution": False,
              "same_installation_parent_qualified": False}
    started = time.monotonic_ns()
    rc = 1
    try:
        before = snapshot(base, intent)
        create(output / "SOURCE-BEFORE.json", encoded(before))
        python = Path(sys.executable).resolve(strict=True)
        python_raw, python_physical = read(python)
        report["interpreter"] = {"path": str(python), "version": sys.version,
                                 "pin": pin(python_raw), "physical": python_physical}
        owner_raw, _ = read(base / "ORIGINAL-OWNER.py")
        if hashlib.sha256(owner_raw).hexdigest() != OWNER_SHA:
            raise ValueError("original owner changed")
        owner = types.ModuleType("frozen_original_step12_owner")
        owner.__file__, owner.__package__ = str(base / "ORIGINAL-OWNER.py"), ""
        exec(compile(owner_raw, owner.__file__, "exec"), owner.__dict__)
        observed = owner.run_owned(
            [sys.executable, "-I", "-B", str(base / "RUN.py"), "--base", str(base),
             "--intent-sha256", args.intent_sha256, "--child"],
            cwd=base, env=ENV, stdout_path=output / "stdout", stderr_path=output / "stderr",
            receipt_path=output / "OWNER.json", qualification_seconds=120, cleanup_seconds=3)
        report["owner"] = observed
        cleanup = observed.get("cleanup", {})
        closed = (observed.get("subreaper_enabled") is True and observed.get("event_overflow") is False
                  and cleanup.get("complete") is True and cleanup.get("observed_echild") is True
                  and cleanup.get("leader_reaped") is True and cleanup.get("deadline_exceeded") is False
                  and cleanup.get("remaining_direct_children") == [] and cleanup.get("errors") == []
                  and type(cleanup.get("elapsed_ns")) is int and 0 <= cleanup["elapsed_ns"] <= 3_000_000_000)
        report["owner_closed"] = closed
        child_raw, _ = read(output / "CHILD-RESULT.json")
        report["child"] = {"pin": pin(child_raw), "result": json.loads(child_raw)}
        raw_names = ["stdout", "stderr", "OWNER.json", "OWNER.json.request.json", "OWNER.json.stdout.log",
                     "OWNER.json.stderr.log", "CHILD-RESULT.json"]
        raw_names += [name + suffix for name, _, _ in CASES for suffix in (".stdout", ".stderr")]
        report["originals"] = {}
        for name in raw_names:
            try:
                raw, physical = read(output / name)
            except FileNotFoundError:
                report["originals"][name] = {"missing": True}
            else:
                report["originals"][name] = {"pin": pin(raw), "physical": physical}
        after = snapshot(base, intent)
        create(output / "SOURCE-AFTER.json", encoded(after))
        after_python, after_python_physical = read(python)
        if after != before or after_python != python_raw or after_python_physical != python_physical:
            raise ValueError("complete fixed source/interpreter changed")
        report["all_fixed_sources_unchanged"] = True
        if (not closed or observed.get("returncode") != 0 or observed.get("timed_out") is not False
                or observed.get("exit_observed_before_deadline") is not True
                or report["child"]["result"].get("status") != "PASS"
                or report["child"]["result"].get("methods") != 178
                or any(row.get("missing") for row in report["originals"].values())):
            raise ValueError("original step12 source controls or owner not complete")
        report["status"] = "SOURCE_CONTROLS_PASS"
        rc = 0
    except BaseException as error:
        report["error"] = {"type": type(error).__name__, "message": str(error), "traceback": traceback.format_exc()}
    finally:
        report["elapsed_ns"] = time.monotonic_ns() - started
        create(output / "RESULT.json", encoded(report))
        raw, _ = read(output / "RESULT.json")
        print(json.dumps({"status": report["status"], "result": str(output / "RESULT.json"), "pin": pin(raw)}, sort_keys=True), flush=True)
    return rc

if __name__ == "__main__":
    raise SystemExit(main())
