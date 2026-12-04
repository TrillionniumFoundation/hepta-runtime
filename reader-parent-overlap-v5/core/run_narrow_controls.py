"""One bounded source/control run; never an original native qualification."""
import ast
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent
FILES = ("parallel_reader.py", "test_parallel_reader.py", "prepare.py", "frozen_compare.py",
         "frozen_qualifier.py", "frozen_pipeline.py", "plan.json", "dispatcher.py",
         "frozen_rust_pipeline.py", "reader_profile.py", "observe_ab.py", "test_reader_profile.py", "all_tests.py",
         "plan-original-v1.json", "derive_plan_v2.py", "frozen_batch_recipe.py",
         "plan-parent-materialization-v2.json", "derive_plan_v3.py",
         "frozen_hia_native_build.py", "frozen_hia_native_service_pipeline.py",
         "frozen_hia_native_directory_service_build.py", "frozen_hia_native_workdir_service_build.py",
         "test_parent_overlap.py", "all_overlap_tests.py", "narrow_tests.py", "overlap_addition.py.txt", "derive_overlap.py")
def whole():
    result = {}
    for name in FILES:
        path = ROOT / name
        a = path.stat()
        raw = path.read_bytes()
        b = path.stat()
        fields = lambda s: [s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_nlink,
                            s.st_size, s.st_mtime_ns, s.st_ctime_ns]
        assert fields(a) == fields(b) and a.st_size == len(raw)
        result[name] = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
                       "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
                       "identity": fields(a)}
    return result

name = sys.argv[1]
evidence = ROOT / name
evidence.mkdir(mode=0o700)
started = time.monotonic()
before = whole()
argv = [sys.executable, "-I", "-B", str(ROOT / "narrow_tests.py")]
result = {"schema": "runtime.parallel-original-readers.source-controls.v1", "status": "HOLD",
          "budget_seconds": 60, "cleanup_seconds": 3, "source_before": before, "command": argv,
          "original_native_gate_executed": False}
with (evidence / "stdout").open("xb") as out, (evidence / "stderr").open("xb") as err:
    child = subprocess.Popen(argv, stdout=out, stderr=err, start_new_session=True, cwd=ROOT, env={**os.environ, "HIA_OVERLAP_BOUNDARY_EVIDENCE": str(evidence)})
    try:
        result["returncode"] = child.wait(timeout=max(0.001, 60 - (time.monotonic() - started)))
    except subprocess.TimeoutExpired:
        result["timed_out"] = True
        os.killpg(child.pid, signal.SIGKILL)
        result["returncode"] = child.wait(timeout=3)
result["elapsed_seconds"] = time.monotonic() - started
result["source_after"] = whole()
test_trees = [ast.parse((ROOT / name).read_bytes()) for name in ("test_parallel_reader.py", "test_reader_profile.py", "test_parent_overlap.py")]
expected = sorted(n.name for tree in test_trees for cls in tree.body if isinstance(cls, ast.ClassDef)
                  for n in cls.body if isinstance(n, ast.FunctionDef) and n.name.startswith("test_"))
expected = ["test_child_exit_during_parent_exception_save_keeps_original_failure",
            "test_parent_failure_reaps_already_started_workers",
            "test_child_failure_inside_handled_parent_error_refuses_next_statement",
            "test_same_deadline_covers_parent_materialization_and_workers",
            "test_child_exit_during_terminal_encoding_keeps_latched_parent_error",
            "test_each_handler_restore_failure_keeps_parent_error_and_attempts_remaining_restores"]
expected = sorted(expected)
result["expected_test_methods"] = expected
for name in ("stdout", "stderr"):
    raw = (evidence / name).read_bytes()
    result[name] = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(), "text": raw.decode()}
stderr = result["stderr"]["text"]
passed = []
for line in stderr.splitlines():
    if line.endswith(" ... ok"):
        passed.append(line.split(" (", 1)[0])
result["actual_pass_methods"] = sorted(passed)
if (result["returncode"] == 0 and not result.get("timed_out")
        and result["elapsed_seconds"] < 60 and result["source_before"] == result["source_after"]
        and sorted(passed) == expected and "\nOK\n" in stderr
        and "skipped=" not in stderr and not result["stdout"]["bytes"]):
    result["status"] = "PASS_SOURCE_CONTROLS_ONLY"
result["retained_failure_controls"] = {method: json.loads((evidence / method / "readback.json").read_bytes()) for method in expected}
raw = (json.dumps(result, ensure_ascii=True, sort_keys=True, indent=2) + "\n").encode()
with (evidence / "report.json").open("xb") as stream:
    stream.write(raw); stream.flush(); os.fsync(stream.fileno())
print(json.dumps({"status": result["status"], "returncode": result["returncode"],
                  "tests": len(expected), "pass": len(passed), "elapsed": result["elapsed_seconds"],
                  "report": str(evidence / "report.json"), "sha256": hashlib.sha256(raw).hexdigest()}))
sys.exit(0 if result["status"] == "PASS_SOURCE_CONTROLS_ONLY" else 1)
