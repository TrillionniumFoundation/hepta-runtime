"""Retain exact-source controls and the unchanged original source suites."""
from pathlib import Path
import hashlib
import json
import os
import signal
import stat
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent
WORK = ROOT.parent
FIXTURE = WORK / "runtime-bytes-root-review/before"
REFERENCE = WORK / "runtime-r9-filesystem-callback-product-v1/reference"
CALLBACK_TEST = WORK / "runtime-bytes-fs-alias-fix-v1/test_combined_filesystem_callback.py"
COMPARISON = WORK / "runtime-r8-batch-continuation-v1/original/scripts/compare_hia_runtime_rust.py"
TEST = ROOT / "test_public_original_binding.py"
CANDIDATE = ROOT / "after/hia_native_observer_pipeline.py"
OUTPUT = ROOT / "actual-combined-controls-v1"
FIELDS = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid", "st_size", "st_mtime_ns", "st_ctime_ns")
FILES = sorted({p for p in FIXTURE.rglob("*") if p.is_file()} |
               {p for p in (ROOT / "after").glob("*.py")} |
               {REFERENCE / name for name in ("hia_native_runtime_mcp_pipeline.py", "hia_native_rust_pipeline.py")} |
               {CALLBACK_TEST, COMPARISON, TEST, Path(__file__).resolve()})
PINS = {
    ROOT / "after/hia_native_batch_fixture_copy_profile.py": "23e3a13246f998d8114e6cecc9f8a2b646b24c9b",
    ROOT / "after/hia_native_prepare.py": "921f73913d8682f033e16c64faf5b6943b3b0c65",
    CANDIDATE: "7522053f377d9b293d93c9409ebc348e4dab4c9f",
    ROOT / "after/hia_native_view_public_pipeline_profile.py": "d011435f980f667c758e8e9639540b3d4db1f03d",
    ROOT / "after/hia_native_view_public_original_profile.py": "050fcc2e5935b8b43bcd334c1b97e87ff2d3763f",
    TEST: "20a7f65179928aa797f2fc4f3e75e71c7c00800d",
    CALLBACK_TEST: "23504db70297105b53cc7a151ce2caeb75a43ece",
    REFERENCE / "hia_native_runtime_mcp_pipeline.py": "6f47484a542033a0e2e4c5e5bceea800667df4e6",
    REFERENCE / "hia_native_rust_pipeline.py": "2e719ae0470debd3d147e9dc86d70f8db5b4b046",
}


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def save(path, obj):
    with path.open("x") as stream:
        stream.write(json.dumps(obj, sort_keys=True, indent=2) + "\n")


def snapshot():
    rows = {}
    for path in FILES:
        before = path.lstat()
        assert stat.S_ISREG(before.st_mode)
        raw = path.read_bytes()
        after = path.lstat()
        assert all(getattr(before, field) == getattr(after, field) for field in FIELDS)
        rows[str(path.relative_to(WORK))] = {**pin(raw), "stamp": {field: str(getattr(after, field)) for field in FIELDS}}
    return rows


def run(label, argv, count):
    started = time.monotonic_ns()
    child = subprocess.Popen(argv, cwd=WORK, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    stat_raw = (Path("/proc") / str(child.pid) / "stat").read_text()
    starttime = stat_raw.rsplit(")", 1)[1].split()[19]
    timed_out, cleanup_started = False, None
    try:
        out, err = child.communicate(timeout=60)
    except subprocess.TimeoutExpired:
        timed_out, cleanup_started = True, time.monotonic_ns()
        os.killpg(child.pid, signal.SIGTERM)
        try:
            out, err = child.communicate(timeout=2)
        except subprocess.TimeoutExpired:
            os.killpg(child.pid, signal.SIGKILL)
            out, err = child.communicate(timeout=1)
    elapsed = time.monotonic_ns() - started
    cleanup_ns = 0 if cleanup_started is None else time.monotonic_ns() - cleanup_started
    assert child.poll() is not None
    try:
        os.waitpid(child.pid, os.WNOHANG)
        echild = False
    except ChildProcessError:
        echild = True
    try:
        os.killpg(child.pid, 0)
        group_absent = False
    except ProcessLookupError:
        group_absent = True
    (OUTPUT / (label + ".stdout")).write_bytes(out)
    (OUTPUT / (label + ".stderr")).write_bytes(err)
    row = {"label": label, "argv": argv, "cwd": str(WORK), "pid": child.pid,
           "pid_starttime_ticks": starttime, "returncode": child.returncode,
           "timed_out": timed_out, "qualification_seconds": 60, "cleanup_seconds": 3,
           "elapsed_ns": elapsed, "cleanup_elapsed_ns": cleanup_ns,
           "leader_reaped": True, "observed_echild": echild,
           "owned_process_group_absent": group_absent, "stdout": pin(out), "stderr": pin(err)}
    save(OUTPUT / (label + ".json"), row)
    assert echild and group_absent and not timed_out and child.returncode == 0
    assert ("Ran " + str(count) + " tests").encode() in err and err.endswith(b"\nOK\n")
    return row


def main():
    OUTPUT.mkdir(mode=0o700, exist_ok=False)
    before = snapshot()
    save(OUTPUT / "source-before.json", before)
    for path, expected in PINS.items():
        assert pin(path.read_bytes())["git_blob"] == expected, path
    report = {"schema": "hepta.runtime.r9-public-original.source-controls.v1", "status": "INCOMPLETE",
              "source_role": "ordinary acceptance pipeline; not the Rust MCP implementation",
              "python": sys.version, "results": [], "source_files": len(before), "stamp_fields": FIELDS,
              "native_or_rust_workload_executed": False, "original_native_gate_qualified": False,
              "whole_pipeline_qualified": False, "full_original_reports_or_seals_rewritten": False}
    try:
        report["results"].append(run("public-original-source-controls", [sys.executable, "-I", "-B", str(TEST),
            "--implementation", str(ROOT / "after")], 24))
        report["results"].append(run("combined-filesystem-eight-controls", [sys.executable, "-I", "-B", str(CALLBACK_TEST),
            "--dispatcher", str(CANDIDATE)], 8))
        code = '''import importlib.util,sys,unittest
from pathlib import Path
root=Path.cwd()
sys.path.insert(0,str(root/'runtime-bytes-root-review/before/.github/scripts'))
spec=importlib.util.spec_from_file_location('hia_native_observer_pipeline',root/'runtime-r9-combined-source-controls-v1/after/hia_native_observer_pipeline.py')
module=importlib.util.module_from_spec(spec);sys.modules[spec.name]=module;spec.loader.exec_module(module)
suite=unittest.defaultTestLoader.loadTestsFromNames(['test_hia_native_observer_pipeline','test_hia_native_view_fixture_profile'])
result=unittest.TextTestRunner(verbosity=2).run(suite)
sys.exit(not result.wasSuccessful())
'''
        report["results"].append(run("two-original-source-groups", [sys.executable, "-I", "-B", "-c", code], 64))
        report["status"] = "PASS_SOURCE_CONTROLS"
    finally:
        after = snapshot()
        save(OUTPUT / "source-after.json", after)
        report["source_before_after_equal"] = before == after
        report["source_before"] = pin((OUTPUT / "source-before.json").read_bytes())
        report["source_after"] = pin((OUTPUT / "source-after.json").read_bytes())
        save(OUTPUT / "report.json", report)
        assert before == after
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
