"""Strict source/evidence reader gate for the explicit hosted slot-result lane."""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import time
import unittest

ROOT = Path(__file__).resolve().parents[3]
EXPECTED = 26
FILES = (
    "tests/hia_native_helper_mcp_integration.py",
    "tests/hia_slot_result_mcp_outcome.py",
    "tests/test_hia_slot_result_mcp_outcome.py",
    ".github/workflows/hia-slot-result-native-mcp.yml",
    "docs/qualification/slot-result-mcp-v2/original/hia-explicit-product-integration.yml",
    "docs/qualification/slot-result-mcp-v2/run_lane_controls.py",
)


def inventory():
    result = {}
    for name in FILES:
        path = ROOT / name
        if path.is_symlink() or not path.is_file():
            raise ValueError("source is not an original regular file: " + name)
        raw = path.read_bytes()
        result[name] = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    if not args.output.is_absolute() or output == ROOT or output.is_relative_to(ROOT):
        raise ValueError("gate evidence must be outside the selected source checkout")
    output.mkdir(parents=True, exist_ok=False)
    before = inventory()
    started = time.monotonic()
    module_path = ROOT / "tests/test_hia_slot_result_mcp_outcome.py"
    spec = importlib.util.spec_from_file_location("slot_result_lane_controls", module_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    suite = unittest.defaultTestLoader.loadTestsFromModule(module)
    expected = suite.countTestCases()
    if expected != EXPECTED or expected <= 0:
        raise RuntimeError("the complete fixed lane source suite changed")
    with (output / "source-controls.stderr").open("w") as stream:
        result = unittest.TextTestRunner(stream=stream, verbosity=2).run(suite)
    unchanged = inventory() == before
    passed = (result.wasSuccessful() and result.testsRun == expected and unchanged
              and not result.skipped and not result.expectedFailures and not result.unexpectedSuccesses)
    report = {"schema": "hepta.runtime.slot-result-mcp-lane-source-controls.v1",
        "passed": passed, "expected": expected, "tests_run": result.testsRun,
        "failures": len(result.failures), "errors": len(result.errors), "skipped": len(result.skipped),
        "expected_failures": len(result.expectedFailures), "unexpected_successes": len(result.unexpectedSuccesses),
        "source_unchanged": unchanged, "source_files": before, "native_calls": 0,
        "actual_mcp_qualified": False, "actual_worker_qualified": False,
        "elapsed_seconds": time.monotonic() - started}
    (output / "SOURCE_CONTROLS.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(report, sort_keys=True))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
