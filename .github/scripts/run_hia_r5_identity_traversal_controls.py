"""Run isolated source controls for retained directory identity traversal.

Copyright (c) 2026 Muvon Un Limited.
This observer does not rerun or qualify the cancelled collector.
"""
from __future__ import annotations
import ast
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import time

START = time.monotonic()
DEADLINE = START + 300
ROOT = Path(__file__).resolve().parents[2]
OUTPUT = Path(os.environ["RUNNER_TEMP"]) / "hia-r5-identity-traversal-controls"
GROUPS = (
    ("filesystem", ".github/scripts/test_hia_native_filesystem_hex_profile.py", 64),
    ("dispatcher", ".github/scripts/test_hia_native_observer_pipeline.py", 29),
    ("view", ".github/scripts/test_hia_native_view_fixture_profile.py", 35),
)
EXTRA = (
    "scripts/hia_native_pipeline.py",
    "scripts/qualify_hia_runtime_native.py",
    "scripts/hia_native_filesystem_public_build.py",
    "scripts/hia_native_filesystem_public_pipeline.py",
    "scripts/hia_native_runtime_mcp_evidence.py",
    "scripts/hia_native_shell_process_evidence.py",
    "tests/hia_native/filesystem_public/strict_native.py",
    "tests/hia_native/shell_process_cases.py",
)
def require(value, message):
    if not value:
        raise ValueError(message)
def remaining():
    value = DEADLINE - time.monotonic()
    require(value > 0, "same 300-second source-control deadline exhausted")
    return value
def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()
def durable(path, raw):
    temporary = path.with_name(path.name + ".tmp")
    with temporary.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
def snapshot(names):
    rows = {}
    for name in sorted(names):
        remaining()
        path = ROOT / name
        before = path.lstat()
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and path.resolve(strict=True) == path, "ordinary source required: " + name)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            held = os.fstat(fd)
            fields = lambda value: [value.st_dev, value.st_ino, value.st_mode, value.st_uid,
                                    value.st_nlink, value.st_size, value.st_mtime_ns, value.st_ctime_ns]
            require(fields(held) == fields(before), "source changed before held read")
            chunks = []
            while True:
                data = os.read(fd, 1 << 20)
                if not data:
                    break
                chunks.append(data)
                remaining()
            raw = b"".join(chunks)
            require(fields(os.fstat(fd)) == fields(held) == fields(path.lstat())
                    and len(raw) == held.st_size, "source changed during held read")
            rows[name] = dict(pin(raw), fields=fields(held))
        finally:
            os.close(fd)
    return rows

def expired(signum, frame):
    raise TimeoutError("same 300-second source-control deadline exhausted")

def main():
    OUTPUT.mkdir(mode=0o700, exist_ok=False)
    report = dict(schema="hepta.runtime.r5-retained-directory-source-controls.v1",
                  status="HOLD", groups={}, source_head=os.environ.get("GITHUB_SHA"),
                  original_collector_qualified=False, native_workloads_reexecuted=False,
                  seconds=300, per_group_seconds=60, product_profile="filesystem-even-hex-v1")
    names = set(EXTRA)
    names.update(path.relative_to(ROOT).as_posix()
                 for path in (ROOT / ".github/scripts").glob("*.py"))
    names.update(path.relative_to(ROOT).as_posix()
                 for folder in ("tests/hia_native/filesystem_public",
                                "tests/hia_native/filesystem_sdk_oracle")
                 for path in (ROOT / folder).glob("*") if path.is_file())
    names.update(("tests/hia_native/shell_process_transport.py",))
    signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, remaining())
    succeeded = False
    try:
        before = snapshot(names)
        report["source_before"] = before
        for label, script, expected in GROUPS:
            for path in (ROOT / ".github/scripts/hia_native_filesystem_hex_profile.py", ROOT / script):
                compile(path.read_bytes(), str(path), "exec", dont_inherit=True)
            command = [sys.executable, "-I", "-B", str(ROOT / script), "-v"]
            begin = time.monotonic()
            completed = subprocess.run(command, cwd=ROOT, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, timeout=min(60, remaining()),
                                       env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
            elapsed = time.monotonic() - begin
            durable(OUTPUT / (label + ".stdout"), completed.stdout)
            durable(OUTPUT / (label + ".stderr"), completed.stderr)
            stderr = completed.stderr.decode("utf-8", "strict")
            identifiers = re.findall(r"(?m)^(test_[A-Za-z0-9_]+)\s+\(([^)]+)\)\s+\.\.\.", stderr)
            row = dict(command=command, exit_code=completed.returncode, elapsed_seconds=elapsed,
                       timeout_seconds=60, stdout=pin(completed.stdout), stderr=pin(completed.stderr),
                       identifiers=identifiers, expected=expected)
            report["groups"][label] = row
            require(completed.returncode == 0 and elapsed < 60
                    and len(identifiers) == expected
                    and len(set(tuple(value) for value in identifiers)) == expected
                    and re.search(r"\nRan " + str(expected) + r" tests? in [0-9.]+s\n\nOK\s*\Z", stderr)
                    and re.search(r"(?m)^test_.*\.\.\.\s+skipped(?:\s|$)", stderr) is None,
                    "complete original control group did not pass: " + label)
        after = snapshot(names)
        report["source_after"] = after
        require(after == before, "complete control inputs changed")
        report["status"] = "SOURCE_CONTROLS_PASS"
        report["count"] = sum(row["expected"] for row in report["groups"].values())
        report["elapsed_before_final_save"] = time.monotonic() - START
        remaining()
        durable(OUTPUT / "report.json", encoded(report))
        print(json.dumps({"status": report["status"], "count": report["count"],
                          "elapsed_seconds": report["elapsed_before_final_save"],
                          "report": pin(encoded(report)), "source_files": len(before),
                          "original_collector_qualified": False}, sort_keys=True), flush=True)
        remaining()
        succeeded = True
    except BaseException as error:
        report["status"] = "HOLD"
        report["error"] = dict(type=type(error).__name__, message=str(error))
        report["elapsed_seconds"] = time.monotonic() - START
        path = OUTPUT / ("terminal-hold.json" if (OUTPUT / "report.json").exists() else "report.json")
        durable(path, encoded(report))
        print(json.dumps({"status": "HOLD", "error": report["error"]}, sort_keys=True), flush=True)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
    return 0 if succeeded else 1
if __name__ == "__main__":
    raise SystemExit(main())
