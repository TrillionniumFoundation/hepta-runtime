# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Create-only Desktop source materialization; no network or numerical imports."""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import stat
import sys
import time

HOME_PARENT = Path("/home/qian-qi")
SOURCE = Path("/home/qian-qi/wsp_weightcode_scan_replay_desktop_source_20261215_5177_v1")
CONTROL = HOME_PARENT / "wsp_weightcode_scan_desktop_source_materialization_20261215_5177_v1"
FUTURE_TASK = Path("/home/qian-qi/wsp_weightcode_scan_published_replay_desktop_20261215_5177_v1")
ENTRY = Path("/home/qian-qi/.local/share/uv/python/cpython-3.13.12-linux-x86_64-gnu/bin/python")
IMAGE = Path("/home/qian-qi/.local/share/uv/python/cpython-3.13.12-linux-x86_64-gnu/bin/python3.13")
IMAGE_BYTES = 29294624
IMAGE_SHA256 = "2f0d1c19c42c46668594cf96d6daab014349ddf9bce5f8bbcb153041805f5bfb"
CARRIER_BYTES = 204070
CARRIER_SHA256 = "75a3f14ed336dc9443ba15385d8c3db7fb985a7aca311bc1723090124de4c721"
SEAL_SHA256 = "e2b7a8f494d2f37888bc0875f22c9cdbf5c18d670413926db9ae3442c4624128"
EXPECTED_NAMES = ["BYTE_STAGE_REQUEST.json","DOWNLOAD_CONTRACT.json","ENV_BINDING_REQUEST.json","ENV_SETUP_REQUEST.json","HF_ORIGINAL_BINDINGS.json","PROTOCOL.json","RUNBOOK.md","SCIENCE_REQUEST.json","SOURCE_BINDINGS.json","SOURCE_REVIEW.zh-CN.md","SOURCE_SEAL.json","UPSTREAM_TREE.json","common.py","environment_binding.py","prepare_environment.py","result_audit.py","run_once.py","stage_assets.py"]
INPUT_CAP = 1 << 20

def require(ok, message):
    if not ok:
        raise RuntimeError(message)

def unique(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value, "duplicate JSON key")
        value[key] = item
    return value

def digest(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def read_regular(path, cap):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        a = os.fstat(fd)
        require(stat.S_ISREG(a.st_mode) and 0 <= a.st_size <= cap, "regular file/cap")
        chunks, total = [], 0
        while True:
            chunk = os.read(fd, min(1 << 20, cap - total + 1))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            require(total <= cap, "read cap")
        b = os.fstat(fd)
        fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
        require(all(getattr(a, k) == getattr(b, k) for k in fields), "file changed")
        require(total == a.st_size, "short file")
        return b"".join(chunks)
    finally:
        os.close(fd)

def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def write_new(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    fsync_dir(path.parent)
    require(read_regular(path, 2 << 20) == raw, "write readback differs")

def save_new(path, value):
    raw = (json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True, indent=2) + "\n").encode()
    write_new(path, raw)
    return digest(raw)

def alarm(signum, frame):
    raise TimeoutError("source materialization 20s admission/operation deadline")

def main():
    started = time.monotonic()
    require(sys.version_info[:3] == (3, 13, 12), "Python version")
    require(sys.flags.isolated and sys.dont_write_bytecode, "requires -I -B")
    require(ENTRY.resolve() == IMAGE and Path(sys.executable).resolve() == IMAGE, "Python entry/image")
    require(0 in os.sched_getaffinity(0), "CPU0 unavailable")
    os.sched_setaffinity(0, {0})
    resource.setrlimit(resource.RLIMIT_AS, (512 << 20, 512 << 20))
    resource.setrlimit(resource.RLIMIT_CPU, (10, 11))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (2 << 20, 2 << 20))
    signal.signal(signal.SIGALRM, alarm)
    signal.alarm(20)
    image = digest(read_regular(IMAGE, 32 << 20))
    require(image == {"bytes": IMAGE_BYTES, "sha256": IMAGE_SHA256}, "Python image pin")
    raw = sys.stdin.buffer.read(INPUT_CAP + 1)
    require(len(raw) <= INPUT_CAP and digest(raw) == {"bytes": CARRIER_BYTES, "sha256": CARRIER_SHA256},
            "carrier raw identity")
    carrier = json.loads(raw, object_pairs_hook=unique)
    require(set(carrier) == {"schema", "files"}
            and carrier["schema"] == "hepta.weightcode_scan.desktop_source_carrier_v1", "carrier schema")
    rows = carrier["files"]
    require(isinstance(rows, list) and len(rows) == 18, "source count")
    require([x["path"] for x in rows] == EXPECTED_NAMES, "exact ordered source namespace")
    source_bytes = {}
    for item in rows:
        require(set(item) == {"path", "content", "bytes", "sha256"}, "source row keys")
        require(isinstance(item["content"], str), "source text")
        content = item["content"].encode("utf-8")
        require(digest(content) == {"bytes": item["bytes"], "sha256": item["sha256"]}, "source identity")
        source_bytes[item["path"]] = content
    seal = json.loads(source_bytes["SOURCE_SEAL.json"], object_pairs_hook=unique)
    require(hashlib.sha256(source_bytes["SOURCE_SEAL.json"]).hexdigest() == SEAL_SHA256, "seal pin")
    require(seal["num_python"] == 6 and len(seal["files"]) == 17, "seal count")
    require([x["path"] for x in seal["files"]] == [x for x in EXPECTED_NAMES if x != "SOURCE_SEAL.json"],
            "seal exact namespace")
    for item in seal["files"]:
        require(digest(source_bytes[item["path"]]) == {"bytes": item["bytes"], "sha256": item["sha256"]},
                "seal member identity")
    require(stat.S_ISDIR(HOME_PARENT.lstat().st_mode), "home parent is not directory")
    require(not os.path.lexists(SOURCE) and not os.path.lexists(CONTROL)
            and not os.path.lexists(FUTURE_TASK), "exclusive source/control/future task must be absent")
    space = os.statvfs(HOME_PARENT)
    require(space.f_bavail * space.f_frsize >= 1 << 20, "source disk admission")
    CONTROL.mkdir(mode=0o700, exist_ok=False)
    fsync_dir(HOME_PARENT)
    record = {"schema": "hepta.weightcode_scan.desktop_source_materialization_receipt_v1",
              "status": "CLAIMED", "source": str(SOURCE), "control": str(CONTROL),
              "carrier": digest(raw), "seal_sha256": SEAL_SHA256,
              "python": {"entry": str(ENTRY), "real_image": str(IMAGE), **image},
              "cpu_affinity": [0], "written": [], "network_calls": 0,
              "setup_calls": 0, "model_calls": 0, "program_calls": 0, "native_calls": 0}
    save_new(CONTROL / "STARTED.json", record)
    try:
        SOURCE.mkdir(mode=0o700, exist_ok=False)
        fsync_dir(HOME_PARENT)
        for name in EXPECTED_NAMES:
            write_new(SOURCE / name, source_bytes[name])
            record["written"].append({"path": name, **digest(source_bytes[name])})
        require(sorted(x.name for x in SOURCE.iterdir()) == EXPECTED_NAMES, "output namespace differs")
        for name in EXPECTED_NAMES:
            require(read_regular(SOURCE / name, 2 << 20) == source_bytes[name], "final source readback")
        require(not os.path.lexists(FUTURE_TASK), "future science task unexpectedly exists")
        fsync_dir(SOURCE)
        record["status"] = "MATERIALIZED_EXACT_SOURCE_ONLY"
    except BaseException as error:
        record["status"] = "FAILED_PARTIAL_RETAINED"
        record["error"] = {"type": type(error).__name__, "message": str(error)[:2000]}
    finally:
        signal.alarm(0)
    record["wall_seconds"] = time.monotonic() - started
    # Final receipt/fsync is outside the 20s alarm; H40s remains the operator bound.
    receipt = save_new(CONTROL / "RESULT.json", record)
    print(json.dumps({"status": record["status"], "source_files": len(record["written"]),
                      "receipt_path": str(CONTROL / "RESULT.json"), "receipt": receipt}, sort_keys=True))
    return 0 if record["status"] == "MATERIALIZED_EXACT_SOURCE_ONLY" else 1

if __name__ == "__main__":
    raise SystemExit(main())
