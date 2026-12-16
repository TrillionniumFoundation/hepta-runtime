# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""One normal isolated uv sync; no shared venv, model, example or test."""
from __future__ import annotations

import ctypes
import json
import os
from pathlib import Path
import resource
import signal
import stat
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import ROOT, PYTHON, fsync_dir, pin, python_identity, require, save_new, verify_asset_receipt, verify_package
import run_once as process_control


def limits():
    os.sched_setaffinity(0, {0})
    resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))
    resource.setrlimit(resource.RLIMIT_CPU, (60, 61))
    resource.setrlimit(resource.RLIMIT_FSIZE, (256 << 20, 256 << 20))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def seal_task_runtime():
    """Prevent the unchanged isolated child from creating unbound bytecode."""
    rows = []
    for name in ("upstream", "venv"):
        root = ROOT / name
        require(root.is_dir() and not root.is_symlink(), "task runtime root")
        directories = [root]
        regular, links = 0, 0
        for path in sorted(root.rglob("*")):
            item = path.lstat()
            if stat.S_ISLNK(item.st_mode):
                links += 1
                continue
            if stat.S_ISDIR(item.st_mode):
                directories.append(path)
            else:
                require(stat.S_ISREG(item.st_mode), "unexpected task runtime file")
                os.chmod(path, stat.S_IMODE(item.st_mode) & ~0o222, follow_symlinks=False)
                regular += 1
        for path in sorted(directories, key=lambda p: len(p.parts), reverse=True):
            item = path.lstat()
            os.chmod(path, stat.S_IMODE(item.st_mode) & ~0o222, follow_symlinks=False)
            require(not os.access(path, os.W_OK), "task bytecode write exclusion not effective")
        rows.append({"root": str(root), "regular_files": regular, "directories": len(directories),
                     "symlinks_not_followed": links, "write_bits_removed": True,
                     "read_and_execute_bits_preserved": True})
    return rows


def main():
    seal, image = verify_package(), python_identity()
    assets = verify_asset_receipt()
    require(0 in os.sched_getaffinity(0), "CPU 0 unavailable")
    os.sched_setaffinity(0, {0})
    require(not (ROOT / "venv").exists(), "isolated venv already exists")
    setup = ROOT / "setup_v1"
    setup.mkdir(mode=0o700, exist_ok=False)
    fsync_dir(ROOT)
    libc = ctypes.CDLL(None, use_errno=True)
    require(libc.prctl(36, 1, 0, 0, 0) == 0, "subreaper setup failed")
    value = ctypes.c_int()
    require(libc.prctl(37, ctypes.byref(value), 0, 0, 0) == 0 and value.value == 1, "subreaper readback failed")
    require(not process_control.direct_children(), "unexpected existing child")
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, process_control.interrupted)
    uv = ROOT / "tools" / "uv" / "uv"
    argv = [str(uv), "--no-config", "--no-progress", "--verbose", "sync", "--locked", "--no-dev",
            "--python", str(PYTHON), "--project", str(ROOT / "upstream"),
            "--find-links", str(ROOT / "wheels")]
    env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8",
           "UV_PROJECT_ENVIRONMENT": str(ROOT / "venv"), "UV_CACHE_DIR": str(ROOT / "uv-cache"),
           "UV_PYTHON_DOWNLOADS": "never", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONNOUSERSITE": "1"}
    if "HOME" in os.environ:
        env["HOME"] = os.environ["HOME"]
    record = {"status": "PREPARED", "argv": argv, "uv": pin(uv, 64 << 20), "python": image,
              "source_seal": seal, "assets_before": assets, "launch_attempted": False,
              "started_confirmed": False, "returncode": None, "model_calls": 0,
              "scientific_calls": 0, "shared_venv_modified": False}
    save_new(setup / "STARTED.json", record)
    started, proc = time.monotonic(), None
    try:
        with open(setup / "stdout.txt", "xb") as out, open(setup / "stderr.txt", "xb") as err:
            record["launch_attempted"] = True
            proc = subprocess.Popen(argv, cwd=ROOT / "upstream", env=env, stdin=subprocess.DEVNULL,
                                    stdout=out, stderr=err, start_new_session=True, preexec_fn=limits)
            record["started_confirmed"], record["pid"] = True, proc.pid
            save_new(setup / "LAUNCHED.json", record)
            while proc.poll() is None and process_control.STOP is None and time.monotonic() - started < 240:
                time.sleep(0.05)
            if proc.poll() is None:
                record["status"] = "TIMEOUT_OR_INTERRUPTED"
                os.killpg(proc.pid, signal.SIGKILL)
            record["returncode"] = proc.wait(timeout=5)
            out.flush()
            err.flush()
            os.fsync(out.fileno())
            os.fsync(err.fileno())
    except BaseException as error:
        record["status"] = "SETUP_FAILED"
        record["error"] = {"type": type(error).__name__, "message": str(error)[:4000]}
        if proc is not None and proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
                record["returncode"] = proc.wait(timeout=5)
            except BaseException as cleanup_error:
                record["direct_cleanup_error"] = str(cleanup_error)[:1000]
    finally:
        record["cleanup"] = process_control.reap_remaining(10)
        record["wall_seconds"] = time.monotonic() - started
    try:
        record["assets_after"] = verify_asset_receipt()
        record["source_after"] = verify_package()
        clean = record["cleanup"]
        if (record["status"] == "PREPARED" and record["returncode"] == 0 and process_control.STOP is None
                and clean["all_children_reaped"] and not clean["signals"] and not clean["errors"]
                and record["assets_after"] == assets):
            record["sealed_task_runtime"] = seal_task_runtime()
            record["status"] = "ISOLATED_SETUP_COMPLETE_METADATA_BINDING_PENDING"
        elif record["status"] == "PREPARED":
            record["status"] = "SETUP_FAILED_OR_UNRESOLVED"
    except BaseException as error:
        record["status"] = "SETUP_FINALIZATION_FAILED"
        record["finalization_error"] = str(error)[:4000]
    record["stdout"] = pin(setup / "stdout.txt") if (setup / "stdout.txt").exists() else None
    record["stderr"] = pin(setup / "stderr.txt") if (setup / "stderr.txt").exists() else None
    save_new(setup / "SETUP_RECEIPT.json", record)
    print(json.dumps({"status": record["status"], "receipt": pin(setup / "SETUP_RECEIPT.json")}, sort_keys=True))
    return 0 if record["status"] == "ISOLATED_SETUP_COMPLETE_METADATA_BINDING_PENDING" else 1


if __name__ == "__main__":
    raise SystemExit(main())
