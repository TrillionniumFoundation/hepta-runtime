"""Bounded source-only baseline/candidate checks; complete raw streams retained."""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "controls-v1"
FIELDS = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def snapshot():
    rows = {}
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file() or OUT in path.parents or "__pycache__" in path.parts:
            continue
        before = path.stat(); raw = path.read_bytes(); after = path.stat()
        assert tuple(getattr(before, key) for key in FIELDS) == tuple(getattr(after, key) for key in FIELDS)
        rows[str(path.relative_to(ROOT))] = {**pin(raw), "stamp": {key: getattr(after, key) for key in FIELDS}}
    return rows

def save(name, raw):
    with (OUT / name).open("xb") as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())

def main():
    OUT.mkdir()
    before = snapshot(); started = time.monotonic(); results = []
    baseline = """import importlib.util,sys,unittest
from pathlib import Path
root=Path.cwd()
spec=importlib.util.spec_from_file_location('batch_continuation_profile',root/'before/batch_continuation_profile.py')
module=importlib.util.module_from_spec(spec);sys.modules[spec.name]=module;spec.loader.exec_module(module)
import test_warning_namespace
names=['test_warning_namespace.WarningRegistryControls.test_actual_original_pipe_lifetime_has_owned_namespace','test_warning_namespace.WarningRegistryControls.test_actual_wide_pipe_lifetime_has_owned_namespace']
suite=unittest.defaultTestLoader.loadTestsFromNames(names)
result=unittest.TextTestRunner(verbosity=2).run(suite)
sys.exit(not result.wasSuccessful())
"""
    commands = [
        ("baseline", [sys.executable, "-B", "-c", baseline]),
        ("candidate", [sys.executable, "-B", "-m", "unittest", "-v",
                       "test_continuation_profile.SourceBindingControls",
                       "test_continuation_profile.ExplicitCommandControls",
                       "test_warning_namespace.WarningRegistryControls"]),
    ]
    for name, command in commands:
        begin = time.monotonic()
        result = subprocess.run(command, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=60, check=False)
        elapsed = time.monotonic() - begin
        save(name + ".stdout", result.stdout); save(name + ".stderr", result.stderr)
        results.append({"name": name, "argv": command, "returncode": result.returncode,
                        "elapsed_seconds": elapsed, "budget_seconds": 60,
                        "stdout": pin(result.stdout), "stderr": pin(result.stderr)})
        assert elapsed < 60
        if name == "baseline":
            assert result.returncode == 1
            assert b"selected module namespace changed: compare_batch_write_original" in result.stderr
            assert b"selected module namespace changed: compare_batch_write_wide_retained" in result.stderr
        else:
            assert result.returncode == 0 and result.stderr.rstrip().endswith(b"OK")
    after = snapshot(); assert before == after
    elapsed = time.monotonic() - started; assert elapsed < 180
    report = {"schema": "hepta.runtime.batch-warning-namespace-controls.v1",
              "status": "PASS_SOURCE_CONTROLS", "python": sys.version,
              "results": results, "complete_source_before": before,
              "complete_source_after": after, "elapsed_seconds": elapsed,
              "outer_diagnostic_budget_seconds": 180, "native_workload_executed": False,
              "original_batch_gate_qualified": False, "old_actual_failure_preserved": True}
    save("report.json", (json.dumps(report, indent=2, sort_keys=True) + "\n").encode())
    print(json.dumps({"status": report["status"], "results": results, "elapsed_seconds": elapsed,
                      "source_count": len(before)}, sort_keys=True), flush=True)

if __name__ == "__main__":
    main()
