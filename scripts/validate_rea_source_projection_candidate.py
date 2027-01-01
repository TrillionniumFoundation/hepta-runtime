#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Observe the fixed REA source-projection candidate gates with real receipts.

This never runs Rust/native/provider operations, rewrites the original capture,
changes the original checker, or establishes product or parity qualification.
"""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
ORIGINAL = "156e689588ae5a55181326a215edf5f18f4fc2d7"
ORIGINAL_TREE = "bfe5dd7f0529e2df71bef9524ce4c83e754d88a0"
FIXED = "d4ccfa7e9ba9c30ef96a54bb5e28395080ff08e8"
PREFIX = "docs/qualification/rea-original-discovery-20261225/"
PRODUCER = "scripts/refresh_rea_local_source_projection.py"
CONTROLS = "tests/rea_local_source_projection_tests.py"
DRIVER = "scripts/validate_rea_source_projection_candidate.py"
WORKFLOW = ".github/workflows/terminal-source-observation.yml"
MERGE_DRIVER = "scripts/observe_hepta_source_merge_candidate.py"
OUTPUTS = (
    "docs/rea-native/compatibility/REA_6_8_0_CURRENT_SOURCE_LEDGER.json",
    "docs/rea-native/compatibility/REA_6_8_0_CURRENT_SOURCE_RELATION.json",
)
FIXED_INPUTS = {
    PRODUCER: (11377, "490b766001a2700d1b9c3188839e55d2959a05c7311a3236e7f6a8a25571517d"),
    CONTROLS: (12639, "3c7ea6fbe0615dca16f74b6921479e16f2ec68b8a0ff2e45d78aa391266810b4"),
    "docs/rea-native/compatibility/CURRENT_SOURCE_PROJECTION.md":
        (4552, "353e9f79528f2e60f093652e44c8ac2db39f9c50b7b302c49878cce43b9f8ba5"),
}
ORIGINAL_PRODUCER = (9480, "3e8938232c83717c2c8b681cc8efe4c5b498543c4c9f5ee0e6f0999a563a0356")
COUNTER_METHODS = (
    "test_valid_empty_index_appearing_after_output_cannot_pass",
    "test_retained_capture_changes_after_output_cannot_pass",
)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def pin_matches(raw, expected):
    return len(raw) == expected[0] and hashlib.sha256(raw).hexdigest() == expected[1]


def durable_json(path, value):
    path = Path(path)
    raw = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    temporary = path.with_name("." + path.name + ".temporary")
    with temporary.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)
    descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def git(root, *arguments):
    return subprocess.check_output(
        ["git", "-C", str(root), *arguments], stdin=subprocess.DEVNULL).decode().strip()


def selected_inputs():
    values = {}
    for name, expected in FIXED_INPUTS.items():
        raw = (ROOT / name).read_bytes()
        require(pin_matches(raw, expected), "fixed d4 input changed: " + name)
        values[name] = identity(raw)
    return values


def discovery_snapshot(root):
    names = git(root, "ls-files", "-z", "--", PREFIX).split("\0")
    rows = []
    for name in sorted(value for value in names if value):
        path = root / name
        raw = path.read_bytes()
        rows.append({"path": name, "mode": path.stat().st_mode & 0o777,
                     **identity(raw)})
    require(rows, "complete original discovery directory is missing")
    return rows


def run(output, label, command, cwd, expected=0):
    started = time.monotonic()
    prefix = output / label
    receipt = {
        "command": command, "cwd": str(cwd), "status": "STARTING",
        "started_utc": datetime.now(timezone.utc).isoformat(),
        "expected_exit_code": expected, "returncode": None,
    }
    durable_json(prefix.with_suffix(".receipt.json"), receipt)
    with prefix.with_suffix(".stdout").open("xb") as stdout, \
            prefix.with_suffix(".stderr").open("xb") as stderr:
        process = subprocess.Popen(
            command, cwd=cwd, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr)
        receipt.update(status="RUNNING", pid=process.pid)
        durable_json(prefix.with_suffix(".receipt.json"), receipt)
        _, status, usage = os.wait4(process.pid, 0)
        process.returncode = os.waitstatus_to_exitcode(status)
        receipt.update(
            status="EXITED", raw_wait_status=status, returncode=process.returncode,
            signal=os.WTERMSIG(status) if os.WIFSIGNALED(status) else None,
            expected_exit_observed=process.returncode == expected,
            elapsed_seconds=time.monotonic() - started,
            maxrss_kib=usage.ru_maxrss, user_seconds=usage.ru_utime,
            system_seconds=usage.ru_stime, output_validation="PENDING",
        )
        # Preserve the real kernel terminal result before any output fsync,
        # full read, digest calculation, or other post-exit validation.
        durable_json(prefix.with_suffix(".receipt.json"), receipt)
        stdout.flush()
        stderr.flush()
        os.fsync(stdout.fileno())
        os.fsync(stderr.fileno())
    receipt.update(
        output_validation="COMPLETE",
        stdout=identity(prefix.with_suffix(".stdout").read_bytes()),
        stderr=identity(prefix.with_suffix(".stderr").read_bytes()),
    )
    durable_json(prefix.with_suffix(".receipt.json"), receipt)
    print(json.dumps({"phase": label, "returncode": process.returncode,
                      "expected_exit_code": expected, "maxrss_kib": usage.ru_maxrss}),
          flush=True)
    require(process.returncode == expected, "unexpected process result: " + label)
    return receipt


def assert_test_count(output, label, count):
    raw = (output / (label + ".stderr")).read_text()
    counts = re.findall(r"^Ran (\d+) tests? in ", raw, re.M)
    require(counts == [str(count)] and raw.rstrip().endswith("OK"),
            "original complete unittest count/result differs: " + label)


def load_controls():
    spec = importlib.util.spec_from_file_location(
        "rea_projection_full_controls", ROOT / CONTROLS)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def counterexamples(original_root, report_path):
    """Run the two new controls against the exact old producer, keeping FAIL."""
    require(git(original_root, "rev-parse", "HEAD") == ORIGINAL
            and git(original_root, "rev-parse", "HEAD^{tree}") == ORIGINAL_TREE,
            "counterexample source identity differs")
    raw = (original_root / PRODUCER).read_bytes()
    require(pin_matches(raw, ORIGINAL_PRODUCER), "original 156 producer differs")
    controls = load_controls()
    controls.ROOT = original_root
    controls.AUTHOR = controls.AUTHOR.load(
        "_original_156_projection", original_root / PRODUCER, raw)
    observed_cases = []
    case_root = report_path.parent / "original-counterexample-cases"
    case_root.mkdir()
    original_write = controls.CurrentSourceProjectionTests.actual_write_with_mutation

    def snapshot(case, root):
        names = sorted(path.relative_to(root).as_posix()
                       for path in root.rglob("*")
                       if path.is_file() and path.relative_to(root).as_posix() not in OUTPUTS)
        return {name: {**identity(raw), "stamp": list(stamp)}
                for name, (raw, stamp) in case.input_snapshot(root, names).items()}

    def observed_write(case, root, target, mutate):
        before = snapshot(case, root)
        result = original_write(case, root, target, mutate)
        failure, returned, stdout = result
        directory = case_root / str(len(observed_cases))
        directory.mkdir()
        saved = []
        names = (*OUTPUTS, controls.AUTHOR.INDEX,
                 PREFIX + "original-probe.stdout", PREFIX + "original-probe.stderr",
                 PREFIX + "original-probe.process.json")
        for name in names:
            if not (root / name).exists():
                continue
            raw = (root / name).read_bytes()
            destination = directory / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            with destination.open("xb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            require(destination.read_bytes() == raw, "original counterexample copy changed")
            saved.append({"path": name, **identity(raw)})
        row = {
            "control": case.id(), "mutation_after_completed_write": target,
            "actual_main_return_value": returned,
            "actual_main_error": None if failure is None else repr(failure),
            "actual_main_stdout": stdout,
            "inputs_before": before, "inputs_after": snapshot(case, root),
            "saved_complete_files": saved,
            "native_execution_qualified": False, "provider_parity_established": False,
        }
        durable_json(directory / "CASE.json", row)
        observed_cases.append({"directory": directory.name, "control": case.id(),
                               "actual_main_return_value": returned,
                               "actual_main_error": row["actual_main_error"]})
        return result

    controls.CurrentSourceProjectionTests.actual_write_with_mutation = observed_write
    suite = unittest.TestSuite(
        controls.CurrentSourceProjectionTests(name) for name in COUNTER_METHODS)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    report = {
        "schema": "hepta.rea.source-projection-original-counterexamples.v1",
        "source_commit": ORIGINAL, "source_tree": ORIGINAL_TREE,
        "producer": {"path": PRODUCER, **identity(raw)},
        "observer_controls": {"source_commit": FIXED, "path": CONTROLS,
                              **identity((ROOT / CONTROLS).read_bytes())},
        "tests_run": result.testsRun, "successful": result.wasSuccessful(),
        "observed_cases": observed_cases,
        "failures": [{"id": test.id(), "traceback": detail} for test, detail in result.failures],
        "errors": [{"id": test.id(), "traceback": detail} for test, detail in result.errors],
        "skipped": [{"id": test.id(), "reason": reason} for test, reason in result.skipped],
        "expected_failures": len(result.expectedFailures),
        "unexpected_successes": len(result.unexpectedSuccesses),
        "native_execution_qualified": False, "provider_parity_established": False,
    }
    durable_json(report_path, report)
    return 0 if result.wasSuccessful() else 1


def validate_counterexamples(report):
    require(report["source_commit"] == ORIGINAL
            and report["source_tree"] == ORIGINAL_TREE
            and report["tests_run"] == 2 and report["successful"] is False
            and len(report["failures"]) == 4 and report["errors"] == []
            and report["skipped"] == [] and report["expected_failures"] == 0
            and report["unexpected_successes"] == 0
            and len(report["observed_cases"]) == 4
            and all(case["actual_main_return_value"] == 0
                    and case["actual_main_error"] is None for case in report["observed_cases"]),
            "original counterexample result is incomplete or masked")
    observed = Counter()
    for row in report["failures"]:
        methods = [name for name in COUNTER_METHODS if "." + name + " " in row["id"]]
        require(len(methods) == 1, "unexpected original failing control")
        observed[methods[0]] += 1
        require("AssertionError: 0 is not None" in row["traceback"]
                and "main returned success after" in row["traceback"]
                and '"source_projection_check": "PASS"' in row["traceback"],
                "old failure did not reach the actual successful terminal return")
    require(observed == Counter({name: 2 for name in COUNTER_METHODS}),
            "not every original late-index/capture case was observed")


def validate_mapping_output(output, label):
    value = json.loads((output / (label + ".stdout")).read_bytes())
    require(value["mapping_check"] == "PASS"
            and value["raw_reference_authenticity"] == "NOT_REVERIFIED"
            and value["parity_gate"] == "OPEN"
            and value["published_tools"] == 229 and value["qualified_tools"] == 0
            and value["open_tools"] == 229 and value["native_interfaces"] == 37,
            "source mapping result changed the frozen scope")


def validate(output):
    output = output.absolute()
    require(not output.exists(), "fresh evidence directory required")
    output.mkdir(parents=True, mode=0o700)
    original_root = output.parent / "rea-original-156-source"
    context = {
        "schema": "hepta.rea.source-projection-candidate-observation.v1",
        "source_commit": None, "source_tree": None,
        "fixed_candidate_commit": FIXED, "original_candidate_commit": ORIGINAL,
        "github_run_id": os.environ.get("GITHUB_RUN_ID"),
        "github_run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
        "python": sys.version, "python_executable": sys.executable,
        "status": "STARTING", "native_execution_qualified": False,
        "provider_parity_established": False, "product_qualified": False,
    }
    durable_json(output / "RUN.json", context)
    try:
        require(not original_root.exists(), "fresh original 156 source view required")
        context.update(
            source_commit=git(ROOT, "rev-parse", "HEAD"),
            source_tree=git(ROOT, "rev-parse", "HEAD^{tree}"),
            driver={"path": DRIVER, **identity(Path(__file__).read_bytes())},
            workflow={"path": WORKFLOW, **identity((ROOT / WORKFLOW).read_bytes())},
            fixed_inputs=selected_inputs(), status="RUNNING")
        durable_json(output / "RUN.json", context)
        before = discovery_snapshot(ROOT)
        durable_json(output / "ORIGINAL_DISCOVERY_BEFORE.json", before)
        require(context["source_commit"] == os.environ.get("GITHUB_SHA"),
                "GitHub push source identity differs")
        changed = git(ROOT, "diff", "--name-only", FIXED, "HEAD").splitlines()
        require(set(changed) == {DRIVER, WORKFLOW, MERGE_DRIVER} and len(changed) == 3,
                "CI candidate must differ from d4 only by the reviewed observation drivers/workflow")
        require(not git(ROOT, "status", "--porcelain", "--untracked-files=all"),
                "candidate source checkout is not clean")
        py = sys.executable
        run(output, "original-worktree", ["git", "worktree", "add", "--detach",
            str(original_root), ORIGINAL], ROOT)
        require(git(original_root, "rev-parse", "HEAD^{tree}") == ORIGINAL_TREE,
                "original 156 tree differs")
        require(discovery_snapshot(original_root) == before,
                "candidate changed the original discovery directory")

        run(output, "original-five-controls", [py, "-B", CONTROLS, "-v"], original_root)
        assert_test_count(output, "original-five-controls", 5)
        run(output, "original-counterexamples", [
            py, "-B", str(ROOT / DRIVER), "--counterexamples",
            "--original-root", str(original_root),
            "--output", str(output / "ORIGINAL_COUNTEREXAMPLES.json")], ROOT, expected=1)
        counter = json.loads((output / "ORIGINAL_COUNTEREXAMPLES.json").read_bytes())
        validate_counterexamples(counter)

        run(output, "fixed-seven-controls", [py, "-B", CONTROLS, "-v"], ROOT)
        assert_test_count(output, "fixed-seven-controls", 7)
        run(output, "original-ledger-controls", [
            py, "-B", "tests/rea_compatibility_ledger_tests.py", "-v"], ROOT)
        assert_test_count(output, "original-ledger-controls", 29)
        run(output, "original-capture-controls", [
            py, "-B", PREFIX + "check_capture_tests.py"], ROOT)
        assert_test_count(output, "original-capture-controls", 9)
        run(output, "original-capture-check", [py, "-B", PREFIX + "check_capture.py"], ROOT)

        common = [py, "-B", "scripts/rea_compatibility_ledger.py", "check-mapping",
                  "--environment", PREFIX + "ENVIRONMENT.json", "--ledger"]
        run(output, "original-stale-mapping", common + [PREFIX + "LEDGER.json"], ROOT, expected=2)
        old = json.loads((output / "original-stale-mapping.stderr").read_bytes())
        require(old == {"inventory_check": "FAIL",
                        "error": "stored ledger differs from current repository mapping/source projection"},
                "original stale-mapping failure changed or was masked")

        run(output, "generate-current", [py, "-B", PRODUCER, "--write"], ROOT)
        generated = output / "generated"
        generated.mkdir()
        pins = []
        for name in OUTPUTS:
            raw = (ROOT / name).read_bytes()
            destination = generated / Path(name).name
            with destination.open("xb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            require(destination.read_bytes() == raw, "generated output copy changed")
            pins.append({"path": name, **identity(raw)})
        durable_json(output / "GENERATED_OUTPUTS.json", pins)
        run(output, "check-current", [py, "-B", PRODUCER], ROOT)
        run(output, "mapping-normal", common + [OUTPUTS[0]], ROOT)
        validate_mapping_output(output, "mapping-normal")
        run(output, "mapping-strict", common + [OUTPUTS[0], "--require-parity"], ROOT, expected=3)
        validate_mapping_output(output, "mapping-strict")

        require(selected_inputs() == context["fixed_inputs"], "fixed candidate inputs drifted")
        require(discovery_snapshot(ROOT) == before
                and discovery_snapshot(original_root) == before,
                "original retained discovery bytes changed")
        require(not git(ROOT, "diff", "HEAD", "--name-only")
                and set(git(ROOT, "ls-files", "--others", "--exclude-standard").splitlines()) == set(OUTPUTS),
                "candidate changed files beyond the two generated outputs")
        require(not git(original_root, "status", "--porcelain", "--untracked-files=all"),
                "original 156 source view changed")
        for row in pins:
            require(identity((ROOT / row["path"]).read_bytes())
                    == {key: row[key] for key in ("bytes", "sha256")},
                    "generated output changed after final checks")
        shutil.copytree(ROOT / PREFIX, output / "original-discovery")
        context.update(
            status="OBSERVATION_COMPLETE",
            source_projection_controls_passed=True,
            original_control_counts={"baseline": 5, "late_counterexample_methods": 2,
                                     "late_counterexample_failures": 4, "ledger": 29, "capture": 9},
            fixed_control_count=7, original_counterexample_exit_code=1,
            original_stale_mapping_exit_code=2, normal_mapping_exit_code=0,
            strict_parity_exit_code=3, parity_gate="OPEN",
            published_tools=229, qualified_tools=0, open_tools=229,
            raw_reference_authenticity="NOT_REVERIFIED",
            original_discovery_reexecuted=False, generated_outputs=pins)
        durable_json(output / "RUN.json", context)
        print(json.dumps(context, sort_keys=True), flush=True)
        return 0
    except BaseException as error:
        context.update(status="FAIL", error=repr(error))
        durable_json(output / "RUN.json", context)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--counterexamples", action="store_true")
    parser.add_argument("--original-root", type=Path)
    args = parser.parse_args()
    if args.counterexamples:
        require(args.original_root is not None, "original source required")
        return counterexamples(args.original_root.resolve(strict=True), args.output)
    require(args.original_root is None, "original source is fixed by the candidate runner")
    return validate(args.output)


if __name__ == "__main__":
    raise SystemExit(main())
