#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read actual stock VM identity and the selected clean source pair.

This observer neither changes policy nor starts a Worker. Its parent retains
the exact invocation, complete streams and original exit.
"""
from __future__ import annotations
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
import time
import uuid

SCHEMA = "hepta.runtime.stock-vm-worker-guest-admission.v1"


def require(value, message):
    if not value:
        raise ValueError(message)


def stamp(value):
    return [value.st_dev, value.st_ino, value.st_uid, value.st_gid,
            value.st_mode, value.st_nlink, value.st_size, value.st_mtime_ns, value.st_ctime_ns]


def ordinary(path, maximum):
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path,
            "canonical existing ordinary input required")
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_uid in (0, os.geteuid())
                and not before.st_mode & 0o022 and 0 < before.st_size <= maximum,
                "bounded immutable root/operator input required")
        raw = stream.read(maximum + 1)
        after = os.fstat(stream.fileno())
    require(len(raw) == before.st_size and stamp(before) == stamp(after) == stamp(path.lstat()),
            "ordinary input changed during complete capture")
    return raw, {"path": str(path), "bytes": len(raw), "sha256": sha256(raw).hexdigest(),
                 "native9": stamp(before)}


def kernel_text(path, maximum=4096):
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        raw = os.read(fd, maximum + 1)
        require(0 < len(raw) <= maximum and not os.read(fd, 1),
                "bounded complete kernel observation required")
    finally:
        os.close(fd)
    return raw.decode("ascii").strip()


def source(root, revision, expected_tree=None):
    root = Path(root)
    require(root.is_absolute() and root.resolve(strict=True) == root and root.is_dir()
            and re.fullmatch(r"[0-9a-f]{40}", revision),
            "explicit source directory and Git revision required")
    require(not any(name in os.environ for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE",
            "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_CONFIG_PARAMETERS",
            "GIT_CONFIG_COUNT", "GIT_REPLACE_REF_BASE")), "ambient Git redirection is not source admission")
    environment = {**os.environ, "GIT_OPTIONAL_LOCKS": "0"}
    def git(*args):
        argv = ["/usr/bin/git", "--no-replace-objects", "-c", "core.hooksPath=/dev/null",
                "-c", "core.fsmonitor=false", "-C", str(root), *args]
        result = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True,
                                timeout=20, env=environment)
        require(result.returncode == 0 and not result.stderr and len(result.stdout) <= 1 << 20,
                "original bounded source observation failed")
        return result.stdout
    before = root.stat()
    head = git("rev-parse", "HEAD").decode("ascii").strip()
    tree = git("rev-parse", "HEAD^{tree}").decode("ascii").strip()
    require(head == revision and re.fullmatch(r"[0-9a-f]{40}", tree)
            and (expected_tree is None or tree == expected_tree)
            and not git("status", "--porcelain=v1", "--untracked-files=all"),
            "exact clean selected source pair required")
    require(git("rev-parse", "HEAD").decode("ascii").strip() == head
            and stamp(root.stat()) == stamp(before), "selected source root or HEAD changed")
    return {"root": str(root), "revision": head, "tree": tree, "directory_native9": stamp(before)}


def observe(args):
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
            "run the guest observer with Python -I -S -B")
    require(sys.platform == "linux" and platform.machine() == "x86_64"
            and os.getuid() == os.geteuid() == args.operator_uid > 0
            and os.getgid() == os.getegid() == args.operator_gid > 0,
            "the original non-admin Linux x86-64 operator is required")
    started = time.monotonic_ns()
    boot = kernel_text("/proc/sys/kernel/random/boot_id")
    require(str(uuid.UUID(boot)) == boot, "canonical original boot identifier required")
    machine_raw, machine = ordinary("/etc/machine-id", 4096)
    require(re.fullmatch(rb"[0-9a-f]{32}", machine_raw.strip()), "complete machine identity required")
    apparmor = kernel_text("/sys/module/apparmor/parameters/enabled")
    restriction = kernel_text("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
    require(apparmor == "Y" and restriction == "1", "original stock AppArmor prerequisites differ")
    require(args.ssh_target == "hia-legacy-stock-operator", "explicit private stock operator route required")
    virtual = subprocess.run(["/usr/bin/systemd-detect-virt", "--vm"], stdin=subprocess.DEVNULL,
                             capture_output=True, timeout=10)
    require(virtual.returncode == 0 and not virtual.stderr and virtual.stdout == b"kvm\n",
            "actual selected KVM guest was not observed")
    python_path = Path(sys.executable).resolve(strict=True)
    _, python_pin = ordinary(python_path, 64 << 20)
    _, git_pin = ordinary(Path("/usr/bin/git").resolve(strict=True), 64 << 20)
    runtime = source(args.runtime_source, args.runtime_revision, args.runtime_tree)
    core = source(args.core_source, args.core_revision)
    require(kernel_text("/proc/sys/kernel/random/boot_id") == boot
            and ordinary("/etc/machine-id", 4096)[0] == machine_raw
            and kernel_text("/sys/module/apparmor/parameters/enabled") == apparmor
            and kernel_text("/proc/sys/kernel/apparmor_restrict_unprivileged_userns") == restriction
            and ordinary(python_path, 64 << 20)[1] == python_pin
            and ordinary(Path("/usr/bin/git").resolve(strict=True), 64 << 20)[1] == git_pin,
            "source observation changed its original kernel or tool identity")
    return {"schema": SCHEMA, "scope": "read-only-stock-vm-prerequisites",
        "runtime_revision": runtime["revision"], "runtime_tree": runtime["tree"],
        "core_revision": core["revision"], "core_tree": core["tree"],
        "machine_identity_sha256": sha256(machine_raw.strip()).hexdigest(),
        "boot_id": boot, "uid": os.geteuid(), "gid": os.getegid(),
        "platform": {"system": platform.system(), "machine": platform.machine(), "release": platform.release()},
        "kernel_release": platform.release(), "virtualization": virtual.stdout.decode().strip(),
        "ssh_target": args.ssh_target, "kernel_image_provenance_checked": False,
        "apparmor_enabled": apparmor, "restrict_unprivileged_userns": int(restriction),
        "runtime_source": runtime, "core_source": core,
        "tools": {"python": python_pin, "git": git_pin}, "machine_file": machine,
        "observation_monotonic_ns": [started, time.monotonic_ns()],
        "worker_started": False, "manager_installation_performed": False, "policy_changed": False,
        "source_pair_execution_qualified": False, "physical_cross_host_qualification": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("runtime-source", "core-source"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("runtime-revision", "runtime-tree", "core-revision", "ssh-target"):
        parser.add_argument("--" + name, required=True)
    for name in ("operator-uid", "operator-gid"):
        parser.add_argument("--" + name, type=int, required=True)
    result = observe(parser.parse_args())
    sys.stdout.buffer.write(json.dumps(result, sort_keys=True, ensure_ascii=False,
        allow_nan=False, separators=(",", ":")).encode() + b"\n")


if __name__ == "__main__":
    main()
