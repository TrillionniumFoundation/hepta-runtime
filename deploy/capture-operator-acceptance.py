#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Explicit one-shot capture of the original single-host operator canary.

This entry requires a caller-pinned package and ready=true request. It never
runs during package admission, assembly, help or an inactive request. The
unchanged formal step owner is reused only for descendant lifecycle custody;
its use here does not claim a formal proof or authorize an installation.
"""
from __future__ import annotations
import argparse
import base64
import json
import os
from pathlib import Path
import shlex
import sys
import time
import types

ROOT = Path(__file__).resolve().parents[1]


def package_source():
    path = ROOT / "deploy/release_package.py"
    module = types.ModuleType("_operator_capture_package")
    module.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True), module.__dict__)
    return module


def original(raw):
    import hashlib
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "base64": base64.b64encode(raw).decode("ascii")}


def write_new(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())


def process_identity():
    raw = Path("/proc/self/stat").read_bytes()
    fields = raw[raw.rfind(b")") + 2:].split()
    return {"pid": os.getpid(), "start_ticks": int(fields[19]),
            "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip()}


def capture(request_path, expected_request_sha256):
    started = time.monotonic()
    deadline = started + 360
    package = package_source()
    request_path = request_path.absolute()
    request_pin, request_raw = package.read_member(
        package.canonical_root(request_path.parent), request_path.name,
        retain=True, limit=package.MAX_JSON_BYTES)
    package.matrix_require(request_pin["sha256"] == expected_request_sha256,
                           "explicit capture request digest differs")
    request = package.json_value(request_raw)
    package.matrix_require(type(request) is dict and set(request) == {
        "schema", "ready", "intent_id", "release_manifest", "expected_release_manifest_sha256",
        "binary", "hosts", "host", "sudo_smoke", "evidence_directory"}
        and request["schema"] == "hepta.runtime.operator-acceptance-capture.v1"
        and request["ready"] is True, "capture is not an explicit active request")
    package.matrix_require(sys.platform == "linux" and __debug__ and sys.flags.isolated == 1
                           and sys.dont_write_bytecode and sys.flags.optimize == 0,
                           "capture requires explicit Linux python -I -B with assertions")
    package.matrix_require(type(request["intent_id"]) is str and 0 < len(request["intent_id"]) <= 512
                           and not any(ord(c) < 32 for c in request["intent_id"])
                           and type(request["sudo_smoke"]) is bool, "invalid one-shot capture intent")
    hosts = package.operator_matrix_hosts(request["hosts"])
    chosen = next((row for row in hosts if row["host"] == request["host"]), None)
    package.matrix_require(chosen is not None, "capture target is not in the explicit host set")
    for name in ("BASH_ENV", "ENV", "PYTHONPATH", "PYTHONHOME", "PYTHONOPTIMIZE",
                 "PYTHONSTARTUP", "PYTHONINSPECT", "LD_PRELOAD", "LD_AUDIT"):
        package.matrix_require(not os.environ.get(name), "undeclared capture execution override: " + name)
    interpreter = Path(sys.executable).resolve(strict=True)
    capture_path = ROOT / "deploy/capture-operator-acceptance.py"
    actual_argv = list(sys.orig_argv)
    package.matrix_require(actual_argv == [
        str(interpreter), "-I", "-B", str(capture_path), "--request", str(request_path),
        "--request-sha256", expected_request_sha256], "capture invocation must be the exact recorded argv")
    selection = package.verify_release(ROOT, request["release_manifest"],
                                       request["expected_release_manifest_sha256"], request["binary"])
    binding = package.operator_matrix_binding(ROOT, selection["binary_sha256"], selection)
    formal = package.operator_owner_module(ROOT)
    evidence = Path(str(package._matrix_path(request["evidence_directory"])))
    package.matrix_require(evidence != ROOT and ROOT not in evidence.parents
                           and evidence.parent.resolve(strict=True) == evidence.parent
                           and not evidence.exists() and not evidence.is_symlink(),
                           "fresh external one-shot evidence directory required")
    selected_paths = {
        "interpreter": interpreter, "binary": Path(selection["binary"]), "capture": capture_path,
        "acceptance": ROOT / "tests/operator_acceptance.py",
        "http_client": ROOT / "tests/runtime_http_acceptance.py",
        "source_pair": ROOT / "config/hia-source-pair.json", "bash": Path("/usr/bin/bash"),
        **{name: ROOT / value["relative"] for name, value in package.OPERATOR_OWNER_PROGRAMS.items()},
    }
    originals = {}
    before = {}
    after = {}
    closure = []
    result = None
    row = None
    created = False
    retained_artifacts = {}
    def recheck_inputs():
        for name, (pin, raw) in originals.items():
            try:
                path = selected_paths[name]
                current, content = package.read_member(package.canonical_root(path.parent), path.name,
                                                       retain=True, limit=package.MAX_FILE_BYTES)
                after[name] = {"path": str(path), **{key: current[key] for key in ("bytes", "sha256", "identity")}}
                package.matrix_require((current, content) == (pin, raw), "capture input changed: " + name)
            except BaseException as error:
                closure.append(name + ": " + type(error).__name__ + ": " + str(error))
        for relative, captured in retained_artifacts.items():
            try:
                package.matrix_require(package.read_member(evidence, relative, retain=True,
                    limit=package.MAX_JSON_BYTES) == captured, "original owner output changed: " + relative)
            except BaseException as error:
                closure.append(relative + ": " + type(error).__name__ + ": " + str(error))
        try:
            package.recheck_selection(selection)
        except BaseException as error:
            closure.append("package: " + type(error).__name__ + ": " + str(error))
        try:
            package.matrix_require(package.read_member(
                package.canonical_root(request_path.parent), request_path.name,
                retain=True, limit=package.MAX_JSON_BYTES) == (request_pin, request_raw),
                "original capture request changed")
        except BaseException as error:
            closure.append("request: " + type(error).__name__ + ": " + str(error))
    try:
        for name, path in selected_paths.items():
            package.matrix_require(path.resolve(strict=True) == path, "capture input path alias refused")
            pin, raw = package.read_member(package.canonical_root(path.parent), path.name,
                                            retain=True, limit=package.MAX_FILE_BYTES)
            # Register each completed capture immediately, including on failure.
            originals[name] = (pin, raw)
            before[name] = {"path": str(path), **{key: pin[key] for key in ("bytes", "sha256", "identity")}}
            package._matrix_input(before[name])
        package.matrix_require(before["binary"]["sha256"] == binding["binary_sha256"],
                               "capture binary changed after package admission")
        for name, contract in {**package.OPERATOR_PROGRAMS, **package.OPERATOR_OWNER_PROGRAMS}.items():
            package.matrix_require(all(before[name][key] == contract[key] for key in ("bytes", "sha256")),
                                   "capture program differs from the retained profile")
        package.recheck_selection(selection)
        evidence.mkdir(mode=0o700); created = True
        (evidence / "steps").mkdir(mode=0o700); (evidence / "logs").mkdir(mode=0o700)
        output_path = evidence / "acceptance.json"
        argv = [str(interpreter), str(selected_paths["acceptance"]), "--binary", selection["binary"],
                "--ssh-target", chosen["ssh_target"], "--out", str(output_path)]
        if request["sudo_smoke"]:
            argv.append("--sudo-smoke")
        intent = {"schema": "hepta.runtime.operator-acceptance-intent.v1", "id": request["intent_id"],
                  "capture_request": original(request_raw), "capture_argv": actual_argv,
                  "capture_process": process_identity(), "binding": binding,
                  "test_argv": argv, "inputs_before": before, "package_selection": selection}
        intent_raw = package.canonical(intent) + b"\n"
        write_new(evidence / "INTENT.json", intent_raw)
        write_new(evidence / "REQUEST.json", request_raw)
        # No submit/retry loop exists. The create-only intent is durable before
        # the unchanged owner can spawn the original canary.
        step = {"index": 1, "name": "original operator_acceptance.py",
                "run": "exec " + shlex.join(argv) + "\n", "env": {}}
        env = dict(os.environ); env["PYTHONDONTWRITEBYTECODE"] = "1"
        package.matrix_require(time.monotonic() < deadline, "capture deadline exhausted before original call")
        row = formal.execute_step(step, ROOT, evidence, env,
                                  binding["source_pair"]["hepta_source_sha"], evidence.parent, "1", deadline)
        write_new(evidence / "STEP.json", package.canonical(row) + b"\n")
        package.matrix_require(type(row["returncode"]) is int and row["returncode"] == 0
                               and row["error"] is None and row["interrupted"] is False
                               and row["leader_reaped"] is True and row["group_remaining"] is False
                               and row["observed_echild"] is True,
                               "original acceptance owner did not finish successfully")
        fixed = ("steps/001.sh", "logs/001.stdout", "logs/001.stderr", "owners/001.request.json",
                 "owners/001.json", "owners/001.stdout", "owners/001.stderr")
        kept = {}
        for relative in fixed:
            _pin, raw = package.read_member(evidence, relative, retain=True, limit=package.MAX_JSON_BYTES)
            retained_artifacts[relative] = (_pin, raw)
            kept[relative] = original(raw)
        owner_request = package.json_value(base64.b64decode(kept["owners/001.request.json"]["base64"]))
        owner_result = package.json_value(base64.b64decode(kept["owners/001.json"]["base64"]))
        leader = next(value for value in owner_result["direct_and_adopted_children"]
                      if value["pid"] == owner_result["qualification_pid"])
        terminal = [value for value in owner_result["events"] if value["kind"] == "qualification_exit_observed"
                    and value["pid"] == leader["pid"]]
        package.matrix_require(len(terminal) == 1, "one original terminal observation required")
        _pin, raw = package.read_member(evidence, output_path.name, retain=True, limit=package.MAX_JSON_BYTES)
        retained_artifacts[output_path.name] = (_pin, raw)
        result = {"schema": package.OPERATOR_OBSERVATION_SCHEMA, "host": chosen["host"],
                  "selected_host": chosen, "binding": binding, "intent": original(intent_raw),
                  "request": {"id": request["intent_id"], "argv": argv, "cwd": str(ROOT), "timeout_seconds": 360},
                  "completion": {"request_id": request["intent_id"], "argv": argv,
                      "process": {"pid": leader["pid"], "start_id": "linux-start-ticks:" + str(leader["start_ticks"])},
                      "returncode": owner_result["returncode"], "timed_out": owner_result["timed_out"],
                      "cancelled": bool(owner_result["interrupted_signals"]),
                      "output_complete": owner_result["cleanup"]["complete"] is True,
                      "output_durable": row["observed_echild"] is True,
                      "elapsed_seconds": (terminal[0]["monotonic_ns"] - owner_request["started_ns"]) / 1e9},
                  "inputs_before": before, "inputs_after": after,
                  "stdout": kept["logs/001.stdout"], "stderr": kept["logs/001.stderr"],
                  "acceptance_output": {"path": str(output_path), "original": original(raw)},
                  "owner": {"row": row, "original_output": str(evidence), "files": kept}}
    finally:
        recheck_inputs()
        if created:
            write_new(evidence / "CLOSURE.json", package.canonical({
                "inputs_after": after, "errors": closure, "original_step_return": row}) + b"\n")
    package.matrix_require(result is not None and not closure, "capture has incomplete original input custody")
    validation_error = None
    try:
        package._operator_observation(original(package.canonical(result) + b"\n"), chosen, binding, request["sudo_smoke"])
    except BaseException as error:
        validation_error = type(error).__name__ + ": " + str(error)
        raise
    finally:
        # The same complete inputs and retained outputs are checked after the
        # final owner validator, before publishing a usable observation.
        recheck_inputs()
        write_new(evidence / "FINAL_CLOSURE.json", package.canonical({
            "inputs_after": after, "errors": closure, "validation_error": validation_error,
            "elapsed_seconds": time.monotonic() - started}) + b"\n")
    package.matrix_require(not closure and time.monotonic() <= deadline + 3,
                           "capture final custody or original 360+3 budget did not close")
    write_new(evidence / "OBSERVATION.json", package.canonical(result) + b"\n")
    return {"observation": str(evidence / "OBSERVATION.json"),
            "sha256": package.digest(package.canonical(result) + b"\n"),
            "host": chosen["host"], "service_installed": False, "installation_authorized": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--request", type=Path, required=True)
    parser.add_argument("--request-sha256", required=True)
    args = parser.parse_args()
    try:
        result = capture(args.request, args.request_sha256)
    except Exception as error:
        print("Operator acceptance capture refused: " + type(error).__name__ + ": " + str(error), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
