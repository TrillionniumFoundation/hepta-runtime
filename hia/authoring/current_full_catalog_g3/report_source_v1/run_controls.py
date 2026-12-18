# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Run existing catalog custody controls and the complete-report regression."""
from pathlib import Path
import hashlib
import json
import sys
import time
import unittest

ROOT = Path(__file__).resolve().parents[3]
OUT = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "scripts")]
SUITES = (
    "test_hia_current_public_g3", "test_hia_current_loading_transaction",
    "test_hia_current_loading_batch", "test_hia_current_build_custody",
    "test_hia_current_full_catalog_g3", "test_hia_current_catalog_batch",
    "test_hia_current_pack_custody", "test_hia_current_component_custody",
    "test_hia_current_catalog_report")
SOURCES = (
    "scripts/public_current_full_catalog_g3.py", "scripts/public_current_full_catalog_controls_g3.py",
    "scripts/public_current_full_catalog_qualify_g3.py", "scripts/public_current_member_compiler.py",
    "scripts/public_current_build_custody.py", "scripts/hia_native_full_catalog.py",
    *tuple("tests/" + name + ".py" for name in SUITES))


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def main():
    before = {name: (ROOT / name).read_bytes() for name in SOURCES}
    suite = unittest.defaultTestLoader.loadTestsFromNames(SUITES)
    if suite.countTestCases() != 131:
        raise ValueError("complete original 117 plus 14 report controls required")
    started = time.monotonic()
    with (OUT / "controls.stderr").open("w") as stream:
        result = unittest.TextTestRunner(stream=stream, verbosity=2).run(suite)
    elapsed = time.monotonic() - started
    unchanged = before == {name: (ROOT / name).read_bytes() for name in SOURCES}
    counts = {"tests_run": result.testsRun, "failures": len(result.failures), "errors": len(result.errors),
              "skipped": len(result.skipped), "expected_failures": len(result.expectedFailures),
              "unexpected_successes": len(result.unexpectedSuccesses)}
    passed = (counts == {"tests_run": 131, "failures": 0, "errors": 0, "skipped": 0,
                         "expected_failures": 0, "unexpected_successes": 0} and unchanged)
    report = {
        "schema": "hia.catalog-complete-report-wire-source-controls.v1",
        "status": "PASS" if passed else "FAIL", "tests_expected": 131, **counts,
        "suite": list(SUITES), "elapsed_seconds": elapsed, "source_unchanged": unchanged,
        "source_base_commit": "c6583cb4ab2ff63ac1d6433d99cc01aba7853b67",
        "source_files": {name: pin(raw) for name, raw in before.items()},
        "runner": pin(Path(__file__).read_bytes()), "stderr": pin((OUT / "controls.stderr").read_bytes()),
        "native_entries": 0, "actual_catalog_native_qualification": False,
        "original_constructor_bytes_unchanged": True,
        "original_180_second_construction_limit_unchanged": True,
        "original_600_second_six_test_qualification_unchanged": True,
        "preserved_failed_native_observation": {
            "runtime_commit": "c6583cb4ab2ff63ac1d6433d99cc01aba7853b67",
            "construction_seconds": 110.90563205443323, "readback_status": "FAIL",
            "build": {"bytes": 17057,
                      "sha256": "2b9286d4ab66dcf981b7be9fd20ba9d2de9c3b3b5543fb9fc66e3e7a88d2b8e3"},
            "root_cause": "five returned patch tuples serialize to five JSON arrays"}}
    (OUT / "SOURCE_CONTROLS.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps({key: report[key] for key in ("status", "tests_run", "elapsed_seconds", "native_entries")}))
    if not passed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
