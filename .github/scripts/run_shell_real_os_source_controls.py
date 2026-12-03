"""Run all original sparse controls and the explicit real-OS source/dispatcher controls.

Copyright (c) 2026 Muvon Un Limited.
This observer does not qualify the original shell case suite or the whole pipeline.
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
WORKSPACE = Path(os.environ["GITHUB_WORKSPACE"]).resolve()
ROOT = WORKSPACE / "control"
COMPONENT_HEAD = "dd0271ef5e21ebafc7e73df1752cb9e725b107d0"
OUTPUT = Path(os.environ["RUNNER_TEMP"]) / "hia-r7-shell-real-os-source-controls"
GROUPS = (('source', '.github/scripts/test_hia_current_native_ci.py', 21), ('transport', '.github/scripts/test_hia_native_collector_transport.py', 29), ('transport-workflow', '.github/scripts/test_hia_native_collector_workflow.py', 12), ('shell-profile', '.github/scripts/test_hia_shell_process_observer_profile.py', 24), ('shell-pipeline', '.github/scripts/test_hia_shell_process_observer_pipeline.py', 33), ('filesystem', '.github/scripts/test_hia_native_filesystem_hex_profile.py', 64), ('dispatcher', '.github/scripts/test_hia_native_observer_pipeline.py', 29), ('view', '.github/scripts/test_hia_native_view_fixture_profile.py', 35), ('pages', '.github/scripts/test_hia_fusion_relation_pages.py', 35), ('single-working', '.github/scripts/test_hia_native_single_working_source.py', 26), ('shell-real-os-source', '.github/scripts/test_hia_native_shell_real_os_profile.py', 33), ('shell-real-os-pipeline', '.github/scripts/test_hia_native_shell_real_os_pipeline.py', 27))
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
def snapshot(root, entries):
    rows = {}
    for name in sorted(entries):
        remaining()
        path = root / name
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
            blob = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
            mode = "100755" if held.st_mode & 0o111 else "100644"
            require([mode, blob] == entries[name], "source differs from actual Git index: " + name)
            rows[name] = dict(pin(raw), fields=fields(held), git_blob=blob, git_mode=mode)
        finally:
            os.close(fd)
    return rows

def git_inputs(root, expected_head, expected_count):
    head = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], timeout=min(30, remaining())).decode().strip()
    require(head == expected_head, "exact source head differs")
    raw = subprocess.check_output(["git", "-C", str(root), "ls-files", "--stage", "-t", "-z"], timeout=min(30, remaining()))
    entries = {}
    for line in raw.split(b"\0"):
        if not line:
            continue
        metadata, name = line.decode("utf-8", "strict").split("\t", 1)
        kind, mode, blob, stage = metadata.split()
        if kind == "S":
            continue
        require(kind == "H" and stage == "0" and mode in ("100644", "100755") and name not in entries,
                "ordinary unique active index entry required")
        entries[name] = [mode, blob]
    require(len(entries) == expected_count, "exact sparse file count differs")
    physical = set()
    for directory, dirs, files in os.walk(root, followlinks=False):
        if Path(directory) == root:
            dirs.remove(".git")
        for name in dirs:
            require(not (Path(directory) / name).is_symlink(), "source directory symlink")
        physical.update((Path(directory) / name).relative_to(root).as_posix() for name in files)
    require(physical == set(entries), "exact sparse namespace differs")
    return entries

def expired(signum, frame):
    raise TimeoutError("same 300-second source-control deadline exhausted")

def main():
    OUTPUT.mkdir(mode=0o700, exist_ok=False)
    report = dict(schema="hepta.runtime.shell-real-os-complete-sparse-controls.v1",
                  status="HOLD", groups={}, source_head=os.environ.get("GITHUB_SHA"),
                  original_collector_qualified=False, native_workloads_reexecuted=False,
                  seconds=300, per_group_seconds=60, product_profile="hepta.runtime.shell-real-os-esrch.v1", component_head=COMPONENT_HEAD, final_relation_qualified=False)
    signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, remaining())
    succeeded = False
    try:
        require(sys.version_info[:2] == (3, 12), "original Ubuntu source-control Python 3.12 required")
        entries = {"sparse": git_inputs(ROOT, COMPONENT_HEAD, 491)}
        before = {"sparse": snapshot(ROOT, entries["sparse"])}
        report["source_before"] = before
        for label, script, expected in GROUPS:
            root = ROOT
            for path in (root / ".github/scripts/hia_native_filesystem_hex_profile.py", root / script):
                compile(path.read_bytes(), str(path), "exec", dont_inherit=True)
            command = [sys.executable, "-I", "-B", str(root / script)]
            if label.startswith("shell-real-os-"):
                command.extend(["--original-source", str(ROOT)])
                if label == "shell-real-os-pipeline":
                    command.extend(["--original-pipeline", str(ROOT / "scripts/hia_native_pipeline.py")])
            else:
                command.append("-v")
            if label == "single-working":
                command.extend(["--original-prepare", str(ROOT / ".github/scripts/hia_native_prepare.py")])
            begin = time.monotonic()
            completed = subprocess.run(command, cwd=WORKSPACE, stdout=subprocess.PIPE,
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
        after = {"sparse": snapshot(ROOT, entries["sparse"])}
        report["source_after"] = after
        require(after == before, "complete control inputs changed")
        report["status"] = "SOURCE_CONTROLS_PASS"
        report["count"] = sum(row["expected"] for row in report["groups"].values())
        report["elapsed_before_final_save"] = time.monotonic() - START
        remaining()
        durable(OUTPUT / "report.json", encoded(report))
        packet = {"schema": "hepta.runtime.complete-source-controls-packet.v1", "files": {path.name: dict(pin(path.read_bytes()), base64=base64.b64encode(path.read_bytes()).decode()) for path in sorted(OUTPUT.iterdir()) if path.is_file()}}
        durable(OUTPUT / "complete-packet.json", encoded(packet))
        print(json.dumps({"status": report["status"], "count": report["count"],
                          "elapsed_seconds": report["elapsed_before_final_save"],
                          "report": pin(encoded(report)), "source_files": {key: len(value) for key, value in before.items()},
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
