#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
from pathlib import Path
import argparse
import hashlib
import io
import json
import sys
import time
import types
import unittest
ROOT = Path(__file__).resolve().parents[3]
PROOF = Path(__file__).resolve().parent
parser = argparse.ArgumentParser(description="Run all original and added source controls with strict result admission")
parser.add_argument("--output", type=Path)
args = parser.parse_args()
DESTINATION = PROOF
if args.output is not None:
    assert args.output.is_absolute() and args.output.parent.resolve(strict=True) == args.output.parent
    assert not args.output.is_relative_to(ROOT)
    args.output.mkdir(mode=0o700, exist_ok=False)
    DESTINATION = args.output
SUITES = (
    ("test_hia_native_helper_mcp_integration.py", 113),
    ("test_hia_slot_status_mcp_integration.py", 10),
    ("test_hia_existing_dev_ssh.py", 9),
    ("test_hia_slot_result_mcp_integration.py", 18),
)
def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
suite = unittest.TestSuite()
sources = {}
for name, expected in SUITES:
    path = ROOT / "tests" / name
    raw = path.read_bytes()
    module = types.ModuleType("hia_source_" + path.stem)
    module.__file__ = str(path)
    sys.modules[module.__name__] = module
    exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
    selected = unittest.defaultTestLoader.loadTestsFromModule(module)
    assert selected.countTestCases() == expected, (name, selected.countTestCases(), expected)
    suite.addTest(selected)
    sources[name] = pin(raw)
sources["hia_native_helper_mcp_integration.py"] = pin((ROOT / "tests/hia_native_helper_mcp_integration.py").read_bytes())
expected = sum(value for _, value in SUITES)
started = time.monotonic()
stream = io.StringIO()
result = unittest.TextTestRunner(verbosity=2, stream=stream).run(suite)
unchanged = all(pin((ROOT / "tests" / name).read_bytes()) == value for name, value in sources.items())
passed = expected == 150 and result.testsRun == expected and result.wasSuccessful() and unchanged
passed = passed and not (result.failures or result.errors or result.skipped or result.expectedFailures or result.unexpectedSuccesses)
report = {"schema": "hepta.runtime.slot-result-mcp-source-controls.v1", "expected": expected,
    "tests_run": result.testsRun, "failures": len(result.failures), "errors": len(result.errors),
    "skipped": len(result.skipped), "expected_failures": len(result.expectedFailures),
    "unexpected_successes": len(result.unexpectedSuccesses), "elapsed_seconds": time.monotonic() - started,
    "source_files": sources, "source_unchanged": unchanged, "passed": passed, "native_calls": 0,
    "mcp_execution_qualified": False, "worker_execution_qualified": False}
(DESTINATION / "source-controls.stderr").write_text(stream.getvalue())
(DESTINATION / "SOURCE_CONTROLS.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
print(json.dumps(report, sort_keys=True))
if not passed:
    sys.stderr.write(stream.getvalue())
raise SystemExit(0 if passed else 1)
