#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Stage reviewed production installer bytes in the explicitly selected guest.

Run captured code with sudo Python -I -S -B -c and a complete pinned JSON stdin.
This stage does not invoke the installer, start a Worker or change host policy.
"""
from __future__ import annotations
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import uuid

SCHEMA = "hepta.runtime.installed-terminal-gateway-staging-request.v1"
RESULT = "hepta.runtime.installed-terminal-gateway-staging-result.v1"
ROOT = Path("/root")
FILES = ("install.py", "gateway.py")


def require(value, message):
    if not value:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def native9(value):
    return [value.st_dev, value.st_ino, value.st_uid, value.st_gid,
            value.st_mode, value.st_nlink, value.st_size, value.st_mtime_ns, value.st_ctime_ns]


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON field")
        result[key] = value
    return result


def decode(raw, expected_size, expected_sha256):
    require(type(expected_size) is int and 0 < expected_size <= 256 << 10
            and len(raw) == expected_size and digest(raw) == expected_sha256,
            "complete selected staging request differs")
    value = json.loads(raw, object_pairs_hook=unique,
                       parse_constant=lambda _: (_ for _ in ()).throw(ValueError("non-finite JSON")))
    keys = {"schema", "boot_id", "machine_identity_sha256", "runtime_commit", "runtime_tree",
            "core_commit", "runtime_source", "operator_uid", "operator_gid",
            "administrator_uid", "administrator_gid", "package"}
    require(type(value) is dict and set(value) == keys and value["schema"] == SCHEMA,
            "closed staging request schema required")
    require(str(uuid.UUID(value["boot_id"])) == value["boot_id"], "canonical selected boot required")
    for name in ("runtime_commit", "runtime_tree", "core_commit"):
        require(type(value[name]) is str and re.fullmatch(r"[0-9a-f]{40}", value[name]),
                "explicit immutable source revision required")
    require(type(value["machine_identity_sha256"]) is str
            and re.fullmatch(r"[0-9a-f]{64}", value["machine_identity_sha256"]),
            "complete original machine identity digest required")
    require(all(type(value[name]) is int and value[name] == uid for name, uid in
            (("operator_uid", 1000), ("operator_gid", 1000),
             ("administrator_uid", 1001), ("administrator_gid", 1001))),
            "original private stock operator and administrator identities required")
    root = Path(value["runtime_source"])
    require(root.is_absolute() and ".." not in root.parts
            and root.is_relative_to("/home/hepta/task/material/unified-terminal-r1"),
            "original task guest source namespace required")
    require(type(value["package"]) is dict and set(value["package"]) == set(FILES),
            "exact production installer package required")
    package = {}
    for name in FILES:
        entry = value["package"][name]
        require(type(entry) is dict and set(entry) == {"bytes", "sha256", "git_blob", "data_base64"},
                "closed source package entry required")
        content = base64.b64decode(entry["data_base64"], validate=True)
        require(type(entry["bytes"]) is int and 0 < entry["bytes"] <= 128 << 10
                and len(content) == entry["bytes"] and digest(content) == entry["sha256"]
                and hashlib.sha1(b"blob " + str(len(content)).encode() + b"\0" + content).hexdigest()
                    == entry["git_blob"], "selected reviewed source bytes differ")
        package[name] = content
    return value, package


def kernel_text(path):
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        raw = os.read(fd, 4097)
        require(0 < len(raw) <= 4096 and not os.read(fd, 1), "bounded kernel identity required")
        return raw.decode("ascii").strip()
    finally:
        os.close(fd)


def capture(path, maximum):
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path, "canonical captured root file required")
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_uid == before.st_gid == 0
                and not before.st_mode & 0o022 and 0 < before.st_size <= maximum,
                "bounded root-owned immutable input required")
        raw = bytearray()
        while len(raw) <= maximum:
            chunk = os.read(fd, min(65536, maximum + 1 - len(raw)))
            if not chunk:
                break
            raw.extend(chunk)
        require(len(raw) == before.st_size
                and native9(before) == native9(os.fstat(fd)) == native9(path.lstat()),
                "captured root input changed")
        return bytes(raw), {"path": str(path), "bytes": len(raw), "sha256": digest(raw),
                            "native9": native9(before)}
    finally:
        os.close(fd)


def guest_identity(request):
    require(os.getuid() == os.geteuid() == os.getgid() == os.getegid() == 0,
            "explicit administrator execution required")
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
            and sys.platform == "linux" and os.uname().machine == "x86_64",
            "original Linux x86-64 guest and Python -I -S -B required")
    require(os.environ.get("SUDO_UID") == str(request["administrator_uid"])
            and os.environ.get("SUDO_GID") == str(request["administrator_gid"]),
            "original separate private guest administrator required")
    boot = kernel_text("/proc/sys/kernel/random/boot_id")
    machine, pin = capture("/etc/machine-id", 4096)
    require(boot == request["boot_id"] and digest(machine.strip()) == request["machine_identity_sha256"],
            "administrator route reached a different original guest")
    require(kernel_text("/sys/module/apparmor/parameters/enabled") == "Y"
            and kernel_text("/proc/sys/kernel/apparmor_restrict_unprivileged_userns") == "1",
            "original guest AppArmor policy changed")
    result = subprocess.run(["/usr/bin/systemd-detect-virt", "--vm"], stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=10, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
    require(result.returncode == 0 and not result.stderr and result.stdout == b"kvm\n",
            "selected actual KVM guest required")
    return {"boot_id": boot, "machine_identity_sha256": digest(machine.strip()), "machine_file": pin}


def source_admission(request):
    root = Path(request["runtime_source"])
    require(root.resolve(strict=True) == root and root.is_dir()
            and root.stat().st_uid == request["operator_uid"], "original operator source root required")
    prefix = ["/usr/bin/git", "--no-replace-objects", "-c", "safe.directory=" + str(root),
              "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-C", str(root)]
    environment = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C", "GIT_OPTIONAL_LOCKS": "0",
                   "GIT_CONFIG_SYSTEM": "/dev/null", "GIT_CONFIG_GLOBAL": "/dev/null"}
    def git(*args):
        result = subprocess.run(prefix + list(args), stdin=subprocess.DEVNULL, capture_output=True,
                                timeout=20, env=environment)
        require(result.returncode == 0 and not result.stderr and len(result.stdout) <= 65536,
                "original bounded source object admission failed")
        return result.stdout
    require(git("rev-parse", "HEAD") == (request["runtime_commit"] + "\n").encode()
            and git("rev-parse", "HEAD^{tree}") == (request["runtime_tree"] + "\n").encode(),
            "selected installed Runtime commit/tree differs")
    paths = ["deploy/worker-manager-gateway/" + name for name in FILES]
    entries = git("ls-tree", "-z", request["runtime_commit"], "--", *paths).split(b"\0")
    require(entries[-1] == b"" and len(entries) == 3, "both production Git source objects required")
    actual = {}
    for entry in entries[:-1]:
        attributes, path = entry.split(b"\t", 1)
        mode, kind, blob = attributes.decode("ascii").split(" ")
        require(mode == "100644" and kind == "blob", "ordinary production Git blob required")
        actual[path.decode("ascii")] = blob
    require(actual == {path: request["package"][name]["git_blob"] for name, path in zip(FILES, paths)},
            "reviewed package does not belong to the selected Runtime commit")
    return {"root": str(root), "commit": request["runtime_commit"],
            "tree": request["runtime_tree"], "production_blobs": actual}


def publish(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o644)
        position = 0
        while position < len(raw):
            count = os.write(fd, raw[position:])
            require(count > 0, "package write made no progress")
            position += count
        os.fsync(fd)
    finally:
        os.close(fd)
    observed, pin = capture(path, len(raw))
    require(observed == raw and pin["native9"][5] == 1, "published package bytes or link identity differ")
    return pin


def stage(request, package):
    identity = guest_identity(request)
    source = source_admission(request)
    root_info = ROOT.lstat()
    require(ROOT.resolve(strict=True) == ROOT and stat.S_ISDIR(root_info.st_mode)
            and root_info.st_uid == root_info.st_gid == 0 and not root_info.st_mode & 0o022,
            "original protected root package parent required")
    destination = ROOT / ("hepta-worker-manager-unified-" + request["runtime_commit"])
    os.umask(0o077)
    os.mkdir(destination, 0o700)
    pins = {name: publish(destination / name, package[name]) for name in FILES}
    directory_fd = os.open(destination, os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(directory_fd)
        directory = native9(os.fstat(directory_fd))
    finally:
        os.close(directory_fd)
    parent_fd = os.open(ROOT, os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(parent_fd)
    finally:
        os.close(parent_fd)
    require(guest_identity(request) == identity and source_admission(request) == source,
            "guest or selected source identity changed during staging")
    for name in FILES:
        require(capture(destination / name, len(package[name])) == (package[name], pins[name]),
                "staged production source changed")
    argv = ["/usr/bin/python3", "-I", "-S", "-B", str(destination / "install.py"), "install",
            "--operator-uid", str(request["operator_uid"]), "--operator-gid", str(request["operator_gid"]),
            "--runtime-commit", request["runtime_commit"], "--runtime-tree", request["runtime_tree"],
            "--core-commit", request["core_commit"], "--installer-sha256", pins["install.py"]["sha256"],
            "--policy-sha256", pins["gateway.py"]["sha256"], "--python", "/usr/bin/python3",
            "--active-jobs", "3", "--cpu-quota-percent", "100",
            "--memory-max-bytes", "1073741824", "--minimum-nice", "0"]
    return {"schema": RESULT, "status": "ROOT_PACKAGE_STAGED", "guest_identity": identity,
            "source": source, "package_directory": str(destination), "directory_native9": directory,
            "package": pins, "next_install_argv": argv, "manager_installation_performed": False,
            "worker_started": False, "apparmor_policy_changed": False, "global_sysctl_changed": False,
            "original_worker_execution_qualified": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--request-bytes", type=int, required=True)
    parser.add_argument("--request-sha256", required=True)
    args = parser.parse_args()
    require(0 < args.request_bytes <= 256 << 10, "bounded complete staging request required")
    raw = sys.stdin.buffer.read(args.request_bytes + 1)
    request, package = decode(raw, args.request_bytes, args.request_sha256)
    result = stage(request, package)
    sys.stdout.buffer.write((json.dumps(result, sort_keys=True, separators=(",", ":"), allow_nan=False)
                            + "\n").encode())


if __name__ == "__main__":
    main()
