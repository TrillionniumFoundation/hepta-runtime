#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Observe the real SSH capsule staging CLI on both sides of its link boundary."""
import argparse
import json
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys


STAGE = Path(__file__).resolve().parents[2] / "scripts/hia_native_ssh_proxy_stage.py"
CAPSULE = "hepta-ssh-fdpass"


def run_stage(args, path, name, injection=None):
    evidence = args.evidence / f"{name}.trace"
    command = [args.strace, "-qq", "-o", str(evidence), "-e", "trace=fsync,linkat,unlinkat"]
    if injection:
        command.extend(["-e", f"inject={injection}"])
    command.extend([sys.executable, "-I", "-S", "-B", str(STAGE), "--bundle", str(args.bundle),
                    "--runtime-commit", args.runtime_commit, "--manifest-sha256", args.manifest_sha256,
                    "--output", str(path)])
    result = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
    (args.evidence / f"{name}.stdout").write_bytes(result.stdout)
    (args.evidence / f"{name}.stderr").write_bytes(result.stderr)
    (args.evidence / f"{name}.exit").write_text(f"{result.returncode}\n")
    return result, evidence.read_text()


def linked(trace):
    return re.search(r"(?m)^linkat\(.*\)\s+= 0$", trace) is not None


def assert_file(path, expected):
    assert path.read_bytes() == expected, path
    info = path.lstat()
    assert stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o500, path
    return info.st_ino


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--runtime-commit", required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    args.strace = shutil.which("strace")
    if not args.strace:
        parser.error("strace is required to exercise staging syscall failures")

    work = args.evidence
    work.mkdir(mode=0o700)
    expected = (args.bundle / CAPSULE).read_bytes()
    failed = work / "unpublished"
    result, trace = run_stage(args, failed, "file-sync", "fsync:error=EIO:when=1")
    assert result.returncode == 1 and not result.stdout and not failed.exists()
    assert b"staging refused:" in result.stderr and "EIO" in trace and not linked(trace)
    assert not list(work.glob(".ssh-proxy-stage-*"))

    uncertain = work / "unconfirmed"
    result, trace = run_stage(args, uncertain, "directory-sync", "fsync:error=EIO:when=2")
    assert result.returncode == 3 and not result.stdout and b"durability or cleanup is unconfirmed" in result.stderr
    assert linked(trace) and "EIO" in trace and "(INJECTED)" in trace
    inode = assert_file(uncertain, expected)
    assert not list(work.glob(".ssh-proxy-stage-*"))

    result, trace = run_stage(args, uncertain, "existing")
    assert result.returncode == 1 and b"File exists" in result.stderr and not linked(trace)
    assert assert_file(uncertain, expected) == inode

    fresh = work / "confirmed"
    result, trace = run_stage(args, fresh, "fresh")
    assert result.returncode == 0 and linked(trace) and not result.stderr
    assert json.loads(result.stdout)["manifest_sha256"] == args.manifest_sha256
    assert assert_file(fresh, expected) != inode
    assert not list(work.glob(".ssh-proxy-stage-*"))

    cleanup = work / "cleanup-incomplete"
    result, trace = run_stage(args, cleanup, "cleanup", "unlinkat:error=EIO:when=1")
    assert result.returncode == 3 and not result.stdout and linked(trace) and "(INJECTED)" in trace
    assert re.search(r"(?m)^fsync\(\d+\)\s+= 0$", trace.split("linkat(", 1)[1])
    assert_file(cleanup, expected)
    assert assert_file(uncertain, expected) == inode
    print("PASS: pre-link refusal, post-link uncertainty, no replacement, and fresh durable staging")


if __name__ == "__main__":
    main()
