"""Run the complete original source-admission commands and explicit-entry controls."""
from pathlib import Path
import gzip
import hashlib
import json
import os
import re
import signal
import stat
import subprocess
import sys
import time
import traceback
import zipfile

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / "source"
OUTPUT = ROOT / "actual"
FIELDS = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid",
          "st_size", "st_mtime_ns", "st_ctime_ns")

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def read(path):
    assert path.resolve(strict=True) == path
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        assert stat.S_ISREG(before.st_mode) and before.st_nlink == 1
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(before.st_size + 1)
        stamp = lambda value: {key: str(getattr(value, key)) for key in FIELDS}
        assert len(raw) == before.st_size
        assert stamp(before) == stamp(os.fstat(fd)) == stamp(path.lstat())
        return raw, stamp(before)
    finally:
        os.close(fd)

def save(path, value):
    raw = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())

def snapshot(rows):
    result = {}
    for row in rows:
        raw, stamp = read(SOURCE / row["path"])
        assert pin(raw) == row["pin"] and int(stamp["st_mode"]) & 0o777 == row["mode"]
        result[row["path"]] = {"pin": pin(raw), "stamp": stamp}
    return result

def main():
    assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
    os.umask(0o022)
    started = time.monotonic()
    archive = read(ROOT / "control-delta.json.gz")[0]
    assert pin(archive)["sha256"] == sys.argv[1]
    spec = json.loads(gzip.decompress(archive))
    assert spec["schema"] == "hia.r10.source-admission-control-input.v1"
    rows = spec["files"]
    assert len(rows) == 199 and len({row["path"] for row in rows}) == 199
    SOURCE.mkdir(mode=0o700)
    OUTPUT.mkdir(mode=0o700)
    retained = Path(spec["copy_root"])
    copied = {}
    for row in rows:
        name = Path(row["path"])
        assert not name.is_absolute() and ".." not in name.parts
        if row.get("copy_from_retained_source"):
            raw, stamp = read(retained / name)
            copied[str(name)] = {"pin": pin(raw), "stamp": stamp}
            assert pin(raw) == row["pin"]
        else:
            raw = row["content"].encode()
            assert pin(raw) == row["pin"]
        target = SOURCE / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as stream:
            stream.write(raw)
        target.chmod(row["mode"])
    before = snapshot(rows)
    save(OUTPUT / "source-before.json", before)
    save(OUTPUT / "retained-copy-before.json", copied)
    scripts = SOURCE / ".github/scripts"
    commands = [
        ("current-ci", "test_hia_current_native_ci.py", ["-v"]),
        ("collector-transport", "test_hia_native_collector_transport.py", ["-v"]),
        ("collector-workflow", "test_hia_native_collector_workflow.py", ["-v"]),
        ("shell-profile", "test_hia_shell_process_observer_profile.py", ["-v"]),
        ("shell-pipeline", "test_hia_shell_process_observer_pipeline.py", ["-v"]),
        ("regular-materializer", "test_hia_native_regular_materializer.py", ["-v"]),
        ("real-os-profile", "test_hia_native_shell_real_os_profile.py", ["--original-source", str(SOURCE)]),
        ("real-os-pipeline", "test_hia_native_shell_real_os_pipeline.py", ["--original-source", str(SOURCE),
            "--original-pipeline", str(SOURCE / "scripts/hia_native_pipeline.py")]),
        ("filesystem-hex", "test_hia_native_filesystem_hex_profile.py", ["-v"]),
        ("combined-observer", "test_hia_native_observer_pipeline.py", ["-v"]),
        ("view-fixture", "test_hia_native_view_fixture_profile.py", ["-v"]),
        ("fusion-pages", "test_hia_fusion_relation_pages.py", ["-v"]),
        ("single-working", "test_hia_native_single_working_source.py", ["-v", "--original-prepare", str(scripts / "hia_native_prepare.py")]),
        ("public-entry", "test_hia_native_view_public_entry_profile.py", ["-v"]),
    ]
    report = {"schema": "hia.r10.original-source-admission-controls.v1", "groups": [],
        "input": pin(archive), "original_test_modules": 13, "added_entry_control_modules": 1,
        "original_CI_step_budget_seconds": 900, "development_absolute_limit_seconds": 300,
        "development_module_limit_seconds": 60, "development_cleanup_seconds": 3,
        "native_or_rust_executed": False, "original_assertions_unchanged": True,
        "source_relation_requalification_claimed": False, "installed_qualification": False,
        "data_preparation_elapsed_seconds": time.monotonic() - started}
    tests_started = time.monotonic()
    deadline = tests_started + 300
    for label, name, tail in commands:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            report["groups"].append({"group": label, "status": "SKIPPED_ABSOLUTE_DEADLINE"})
            continue
        command = [sys.executable, "-I", "-B", str(scripts / name), *tail]
        one = time.monotonic()
        timed_out = False
        cleanup_elapsed = None
        with (OUTPUT / (label + ".stdout")).open("xb") as stdout, (OUTPUT / (label + ".stderr")).open("xb") as stderr:
            child = subprocess.Popen(command, cwd=SOURCE, env={"PATH": "/usr/bin:/bin", "HOME": str(ROOT),
                "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"},
                stdout=stdout, stderr=stderr, start_new_session=True)
            try:
                code = child.wait(timeout=min(60, remaining))
            except subprocess.TimeoutExpired:
                timed_out = True
                cleanup_started = time.monotonic()
                os.killpg(child.pid, signal.SIGTERM)
                try:
                    code = child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    os.killpg(child.pid, signal.SIGKILL)
                    code = child.wait()
                cleanup_elapsed = time.monotonic() - cleanup_started
            for stream in (stdout, stderr):
                stream.flush()
                os.fsync(stream.fileno())
        elapsed = time.monotonic() - one
        try:
            os.killpg(child.pid, 0)
            group_absent = False
        except ProcessLookupError:
            group_absent = True
        err = read(OUTPUT / (label + ".stderr"))[0]
        counts = re.findall(rb"\nRan (\d+) tests? in [0-9.]+s\n", err)
        passed = code == 0 and not timed_out and group_absent and len(counts) == 1 and err.endswith(b"\nOK\n")
        row = {"group": label, "command": command, "returncode": code, "timed_out": timed_out,
            "process_group_absent": group_absent, "subreaper_or_ECHILD_receipt_claimed": False,
            "elapsed_seconds": elapsed, "cleanup_seconds": cleanup_elapsed,
            "tests": int(counts[0]) if len(counts) == 1 else None, "status": "PASS" if passed else "FAIL",
            "stdout": pin(read(OUTPUT / (label + ".stdout"))[0]), "stderr": pin(err)}
        report["groups"].append(row)
        print(json.dumps({k: row[k] for k in ("group", "returncode", "status", "tests", "elapsed_seconds")}), flush=True)
    after = snapshot(rows)
    save(OUTPUT / "source-after.json", after)
    report["all_source_bytes_modes_nine_stamps_unchanged"] = before == after
    copied_after = {}
    for name in copied:
        raw, stamp = read(retained / name)
        copied_after[name] = {"pin": pin(raw), "stamp": stamp}
    save(OUTPUT / "retained-copy-after.json", copied_after)
    report["retained_source_bytes_nine_stamps_unchanged"] = copied_after == copied
    report["test_elapsed_seconds"] = time.monotonic() - tests_started
    report["tests_passed"] = sum(row.get("tests", 0) or 0 for row in report["groups"] if row["status"] == "PASS")
    report["passed"] = (len(report["groups"]) == 14 and all(row["status"] == "PASS" for row in report["groups"])
        and before == after and copied == copied_after and report["test_elapsed_seconds"] <= 300)
    save(OUTPUT / "report.json", report)
    with zipfile.ZipFile(ROOT / "original-controls.zip", "x", zipfile.ZIP_DEFLATED) as archive_out:
        for file in sorted(OUTPUT.iterdir()):
            archive_out.write(file, file.name)
        archive_out.write(__file__, "run_controls.py")
    print(json.dumps({"passed": report["passed"], "tests_passed": report["tests_passed"],
        "test_elapsed_seconds": report["test_elapsed_seconds"], "archive": pin((ROOT / "original-controls.zip").read_bytes())}), flush=True)
    raise SystemExit(0 if report["passed"] else 1)

if __name__ == "__main__":
    main()
