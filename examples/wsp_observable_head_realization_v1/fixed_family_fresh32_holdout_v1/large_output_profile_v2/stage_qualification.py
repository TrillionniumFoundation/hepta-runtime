# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Create-only exact source staging for one pure-control qualification.

No provider or scientific module is imported. The target is a new task-private
directory. This program never registers a release, changes a map or runs tests.
"""
from pathlib import Path
import argparse
import hashlib
import json
import os
import resource
import stat
import sys

ROOT = Path("/home/qq/wsp_fresh32_large_output_qualification_ai395_20261215_5177_v2")
PYTHON = Path("/usr/bin/python3.14")
PYTHON_SHA = "52e0a13e60a981d8c4b6478be2ba5176f69da07948a056bf49cf6f077e30cb41"
PYTHON_BYTES = 7477160
PYTHON_VERSION = (3, 14, 4)
QUALIFICATION_HOME = Path("/home/qq")
MAX = 2 * 1024**2

def need(ok, code):
    if not ok:
        raise ValueError(code)

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def stamp(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns)

def read(path, cap):
    need(not path.is_symlink(), "regular source")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        first = os.fstat(fd)
        need(stat.S_ISREG(first.st_mode) and first.st_nlink == 1 and first.st_size <= cap,
             "bounded unique regular source")
        with os.fdopen(os.dup(fd), "rb") as f:
            data = f.read(cap + 1)
        need(len(data) == first.st_size and stamp(first) == stamp(os.fstat(fd))
             == stamp(path.lstat()), "complete stable original bytes")
        return data
    finally:
        os.close(fd)

def parse(data):
    def pairs(rows):
        obj = {}
        for k, v in rows:
            need(k not in obj, "unique object keys")
            obj[k] = v
        return obj
    return json.loads(data, object_pairs_hook=pairs)

def sync(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def write(path, data):
    with path.open("xb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--carrier-sha256", required=True)
    p.add_argument("--carrier-bytes", required=True, type=int)
    p.add_argument("--source-seal-sha256", required=True)
    a = p.parse_args()
    python_raw = read(PYTHON.resolve(), PYTHON_BYTES)
    need(Path(sys.executable).resolve() == PYTHON.resolve()
         and tuple(sys.version_info[:3]) == PYTHON_VERSION
         and pin(python_raw) == {"bytes": PYTHON_BYTES, "sha256": PYTHON_SHA}
         and Path.home() == QUALIFICATION_HOME, "exact AI395 control interpreter and home")
    qualification_profile = {"configured_H_host": "ai395", "home": str(Path.home()),
        "python_path": str(PYTHON), "python_version": list(sys.version_info[:3]),
        "python_image": pin(python_raw),
        "scope": "pure control qualification only; not the qiqian Colab scientific profile"}
    need(0 in os.sched_getaffinity(0), "CPU0 available")
    os.sched_setaffinity(0, {0})
    resource.setrlimit(resource.RLIMIT_AS, (512 * 1024**2, 512 * 1024**2))
    resource.setrlimit(resource.RLIMIT_CPU, (10, 11))
    resource.setrlimit(resource.RLIMIT_FSIZE, (8 * 1024**2, 8 * 1024**2))
    body = sys.stdin.buffer.read(MAX + 1)
    need(len(body) <= MAX, "bounded exact source carrier stdin")
    need(pin(body) == {"bytes": a.carrier_bytes, "sha256": a.carrier_sha256},
         "exact whole carrier")
    packet = parse(body)
    need(packet["schema"] == "fresh32-originals64-control-source-carrier-v2"
         and packet["source_directory"] == str(ROOT / "source")
         and packet["new_provider_science_calls"] == 0,
         "fixed source-only stage")
    rows = packet["files"]
    need(isinstance(rows, list) and len(rows) == 16, "fifteen active files and seal")
    names = set()
    content = {}
    for row in rows:
        need(set(row) == {"path", "content", "bytes", "sha256"}, "exact source row")
        name = row["path"]
        need(isinstance(name, str) and "/" not in name and "\\" not in name
             and name not in ("", ".", "..") and name not in names, "unique flat source")
        data = row["content"].encode("utf-8")
        need(len(data) <= MAX and pin(data) == {k: row[k] for k in ("bytes", "sha256")},
             "whole original source")
        names.add(name)
        content[name] = data
    seal_raw = content["SOURCE_SEAL.json"]
    need(pin(seal_raw)["sha256"] == a.source_seal_sha256, "root-reviewed exact seal")
    seal = parse(seal_raw)
    need(names == set(seal["files"]) | {"SOURCE_SEAL.json"}, "complete active closure")
    for name, expected in seal["files"].items():
        need(pin(content[name]) == expected, "all source identities")
    # The only mutation starts after every input check above.
    need(not ROOT.exists() and not ROOT.is_symlink(), "exclusive new stage root")
    ROOT.mkdir(mode=0o700, exist_ok=False)
    sync(ROOT.parent)
    source = ROOT / "source"
    source.mkdir(mode=0o700, exist_ok=False)
    for name in sorted(content):
        write(source / name, content[name])
    sync(source)
    for name in sorted(content):
        need(read(source / name, MAX) == content[name], "full source readback")
    result = {"schema": "fresh32-originals64-control-source-stage-v2",
        "status": "STAGED_SOURCE_ONLY", "carrier": pin(body), "carrier_source": "exact H process stdin",
        "source_seal": pin(seal_raw), "qualification_profile": qualification_profile,
        "files": {name: pin(content[name]) for name in sorted(content)},
        "source_directory": str(source), "tests_started": 0, "new_provider_science_calls": 0,
        "registry_writes": 0, "default_entry_changed": False, "no_retry": True}
    raw = (json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n").encode()
    write(ROOT / "STAGE_RESULT.json", raw)
    sync(ROOT)
    print(raw.decode(), end="", flush=True)

if __name__ == "__main__":
    main()
