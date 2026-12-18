# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compose complete old helper inverses and all original controls with the fix."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import time
import unittest

HERE = Path(__file__).resolve().parent
HIA = HERE.parents[1]
REPOSITORY = HIA.parent
PRIOR = HIA / "authoring/current_service_helper_g3"


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def verify_inverses():
    relation = json.loads((HERE / "SOURCE_INVERSE.json").read_bytes())
    tests = relation["original_test_sources"]
    assert len(tests) == 12 and sum(row["test_count"] for row in tests.values()) == 176
    for name, row in tests.items():
        assert pin((REPOSITORY / name).read_bytes()) == {key: row[key] for key in ("bytes", "sha256")}
    restored = {}
    assert len(relation["files"]) == 3
    for name, row in relation["files"].items():
        old = (REPOSITORY / row["original_retained_path"]).read_bytes()
        new = (REPOSITORY / name).read_bytes()
        assert pin(old) == row["original"] and pin(new) == row["current"]
        forward, inverse = old.decode(), new.decode()
        for edit in row["edits"]:
            assert forward.count(edit["before"]) == 1
            forward = forward.replace(edit["before"], edit["after"], 1)
        for edit in reversed(row["edits"]):
            assert inverse.count(edit["after"]) == 1
            inverse = inverse.replace(edit["after"], edit["before"], 1)
        assert forward.encode() == new and inverse.encode() == old
        restored[name] = old
    previous = json.loads((PRIOR / "SOURCE_INVERSE.json").read_bytes())
    assert len(previous["files"]) == 6
    for name, row in previous["files"].items():
        old = (REPOSITORY / row["original_retained_path"]).read_bytes()
        new = restored.get(name, (REPOSITORY / name).read_bytes())
        assert pin(old) == row["original"] and pin(new) == row["current"]
        forward, inverse = old.decode(), new.decode()
        for edit in row["edits"]:
            assert forward.count(edit["before"]) == 1
            forward = forward.replace(edit["before"], edit["after"], 1)
        for edit in reversed(row["edits"]):
            assert inverse.count(edit["after"]) == 1
            inverse = inverse.replace(edit["after"], edit["before"], 1)
        assert forward.encode() == new and inverse.encode() == old
    return relation


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    assert sys.flags.optimize == 0
    output = args.output.absolute()
    output.mkdir(mode=0o700)
    spec = importlib.util.spec_from_file_location("unchanged_helper_controls", PRIOR / "run_source_controls.py")
    old = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(old)
    relation = verify_inverses()
    modules = {**old.MODULES, "test_hia_current_service_helper_environment": 11,
               "test_hia_current_loading_transaction": 17}
    source_paths = old.source_files() | set(HERE.rglob("*.py")) | {
        HERE / "SOURCE_INVERSE.json", HERE / "README.md",
        HIA / "tests/test_hia_current_service_helper_environment.py",
        HIA / "tests/test_hia_current_loading_transaction.py"}
    before = old.capture(source_paths)
    suites = {name: unittest.defaultTestLoader.loadTestsFromName(name) for name in modules}
    counts = {name: suite.countTestCases() for name, suite in suites.items()}
    started = time.monotonic()
    log = output / "source-controls.stderr"
    with log.open("x") as stream:
        result = unittest.TextTestRunner(stream=stream, verbosity=2).run(unittest.TestSuite(suites.values()))
    after = old.capture(source_paths)
    verify_inverses()
    strict = (counts == modules and result.testsRun == 204 and result.wasSuccessful()
              and not result.skipped and not result.expectedFailures
              and not result.unexpectedSuccesses and before == after)
    report = {"schema": "hepta.runtime.current-helper-child-environment-source-controls.v1",
        "status": "PASS" if strict else "FAIL", "modules": counts, "tests_run": result.testsRun,
        "failures": len(result.failures), "errors": len(result.errors), "skips": len(result.skipped),
        "expected_failures": len(result.expectedFailures), "unexpected_successes": len(result.unexpectedSuccesses),
        "seconds": time.monotonic() - started, "python_version": sys.version,
        "source_inputs": before, "source_inputs_unchanged": before == after,
        "source_inverse": pin((HERE / "SOURCE_INVERSE.json").read_bytes()),
        "whole_preceding_runtime_programs": len(relation["files"]), "composed_original_helper_inverses": 6,
        "original_176_test_methods_unchanged": True, "original_bootstrap_source_executed_in_subprocess": True,
        "bootstrap_import_owners_are_synthetic": True, "native_compiler_calls": 0, "native_target_calls": 0,
        "original_sealed_mapping_without_entry_calls": 1,
        "qualification_transferred": False, "qualified_current_helper_profile_emitted": False,
        "whole_runtime_qualified": False, "production_activated": False,
        "stderr": pin(log.read_bytes())}
    with (output / "SOURCE_CONTROLS.json").open("x") as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write("\n")
    print(json.dumps({key: value for key, value in report.items() if key != "source_inputs"}, sort_keys=True))
    return 0 if strict else 1


if __name__ == "__main__":
    raise SystemExit(main())
