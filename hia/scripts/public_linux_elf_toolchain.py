#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Bind the GNU hash-table contract of Linux/x86_64 shared ELF construction.

Historical authors keep their complete source and argument vectors. During one
public construction, their ordinary ld entry uses the admitted real linker and
adds the explicit GNU hash style required by the frozen ELF identities. Static
and relocatable links retain their original vectors. Each execution records both
vectors before replacing this process with the already-open real linker.
"""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import platform
import shlex
import shutil
import stat
import struct
import subprocess
import sys
import threading
import time

SELF = "scripts/public_linux_elf_toolchain.py"
BINDING = "native/runtime_mcp_sources.json"
FIELDS = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid",
          "st_size", "st_mtime_ns", "st_ctime_ns")
DIRECTORY_FIELDS = FIELDS[:6]
_ACTIVE = None


def require(ok, message):
    if not ok:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def unique(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value, "duplicate ELF toolchain JSON key")
        value[key] = item
    return value


def read_file(path, expected=None, *, hold=False):
    path = Path(path).absolute()
    require(path.resolve(strict=True) == path, "canonical ELF toolchain file required")
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
            "ordinary single-link ELF toolchain file required")
    identity = tuple(getattr(before, name) for name in FIELDS)
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    returned = False
    try:
        require(tuple(getattr(os.fstat(descriptor), name) for name in FIELDS) == identity,
                "ELF toolchain file changed before full read")
        remaining, chunks = before.st_size + 1, []
        while remaining:
            chunk = os.read(descriptor, min(remaining, 1 << 20))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        require(len(raw) == before.st_size
                and tuple(getattr(os.fstat(descriptor), name) for name in FIELDS) == identity
                and tuple(getattr(path.lstat(), name) for name in FIELDS) == identity,
                "ELF toolchain file changed during full read")
        record = {"path": str(path), **pin(raw), "physical": list(identity)}
        if expected is not None:
            require(type(expected) is dict and set(expected) == set(record)
                    and type(expected["path"]) is str and type(expected["bytes"]) is int
                    and type(expected["sha256"]) is str and type(expected["physical"]) is list
                    and len(expected["physical"]) == len(FIELDS)
                    and all(type(value) is int for value in expected["physical"])
                    and expected == record, "bound ELF toolchain file changed")
        if hold:
            returned = True
            return raw, record, descriptor
        return raw, record
    finally:
        if not returned:
            os.close(descriptor)


def directory(path, expected=None):
    path = Path(path).absolute()
    require(path.resolve(strict=True) == path, "canonical ELF toolchain directory required")
    before = path.lstat()
    require(stat.S_ISDIR(before.st_mode), "ordinary ELF toolchain directory required")
    physical = [getattr(before, name) for name in DIRECTORY_FIELDS]
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_DIRECTORY)
    try:
        require([getattr(os.fstat(descriptor), name) for name in DIRECTORY_FIELDS] == physical
                and [getattr(path.lstat(), name) for name in DIRECTORY_FIELDS] == physical,
                "ELF toolchain directory changed")
    finally:
        os.close(descriptor)
    record = {"path": str(path), "physical": physical}
    if expected is not None:
        require(type(expected) is dict and set(expected) == set(record)
                and type(expected["path"]) is str and type(expected["physical"]) is list
                and len(expected["physical"]) == len(DIRECTORY_FIELDS)
                and all(type(value) is int for value in expected["physical"])
                and expected == record, "bound ELF toolchain directory changed")
    return record


def write_new(path, raw, mode=0o644, *, parent=None):
    path = Path(path).absolute()
    parent = directory(path.parent, parent)
    directory_fd = os.open(path.parent, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_DIRECTORY)
    try:
        require([getattr(os.fstat(directory_fd), name) for name in DIRECTORY_FIELDS] == parent["physical"],
                "ELF evidence directory changed before write")
        descriptor = os.open(path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                             mode, dir_fd=directory_fd)
        try:
            at = 0
            while at < len(raw):
                size = os.write(descriptor, raw[at:])
                require(size > 0, "short ELF toolchain evidence write")
                at += size
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        directory(path.parent, parent)
    finally:
        os.close(directory_fd)


def owner_identity(pid):
    require(type(pid) is int and pid > 0, "ordinary ELF construction owner PID required")
    raw = Path("/proc", str(pid), "stat").read_bytes()
    tail = raw.rsplit(b") ", 1)[1].split()
    require(len(tail) >= 20 and tail[0] not in (b"Z", b"X"),
            "ELF construction owner is no longer running")
    return {"pid": pid, "start_ticks": int(tail[19])}


def active_directories(value):
    area = Path(value["output"])
    require(type(value["output"]) is str and area.is_absolute()
            and type(value["directories"]) is dict
            and set(value["directories"]) == {"area", "bin", "calls"},
            "complete ELF construction directory identities required")
    for name, path in (("area", area), ("bin", area / "bin"), ("calls", area / "calls")):
        directory(path, value["directories"][name])
    require(not os.path.lexists(area / "CLOSING.json")
            and not os.path.lexists(area / "CLOSED.json"),
            "ELF toolchain is outside its active construction")
    owner = value["owner"]
    require(type(owner) is dict and set(owner) == {"pid", "start_ticks"}
            and all(type(item) is int and item > 0 for item in owner.values())
            and owner_identity(owner["pid"]) == owner, "ELF construction owner identity changed")
    return area


def target():
    require(platform.system() == "Linux" and platform.machine() == "x86_64",
            "GNU ELF construction requires Linux/x86_64")
    require(os.execve in os.supports_fd, "descriptor-bound linker execution is unavailable")


def effective_arguments(arguments):
    require(type(arguments) is list and all(type(value) is str and "\0" not in value
                                            for value in arguments),
            "ordinary original linker arguments required")
    shared = "-shared" in arguments or "--shared" in arguments
    if not shared:
        return list(arguments), []
    require(arguments.count("-shared") + arguments.count("--shared") == 1,
            "one explicit shared ELF link required")
    styles = [value for value in arguments if value.startswith("--hash-style")]
    require(not styles or styles == ["--hash-style=gnu"],
            "conflicting or ambiguous shared ELF hash style")
    if styles:
        return list(arguments), []
    return ["--hash-style=gnu", *arguments], ["--hash-style=gnu"]


def linker_version(record):
    raw, _, descriptor = read_file(record["path"], record, hold=True)
    try:
        require(raw[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<H", raw, 18)[0] == 62,
                "native x86_64 ELF linker required")
        result = subprocess.run(["/proc/self/fd/" + str(descriptor), "--version"],
                                pass_fds=(descriptor,), capture_output=True, timeout=10)
    finally:
        os.close(descriptor)
    require(result.returncode == 0 and result.stderr == b"" and result.stdout.startswith(b"GNU ld "),
            "actual GNU linker version admission failed")
    read_file(record["path"], record)
    return {"argv": [record["path"], "--version"], "returncode": 0,
            "stdout": result.stdout.decode("utf-8"), "stdout_identity": pin(result.stdout),
            "stderr_identity": pin(result.stderr)}


def execute_linker(descriptor_path, descriptor_sha256, arguments):
    target()
    raw, descriptor_record = read_file(descriptor_path)
    require(pin(raw)["sha256"] == descriptor_sha256, "ELF toolchain descriptor changed")
    value = json.loads(raw, object_pairs_hook=unique)
    require(type(value) is dict and set(value) == {
                "schema", "target", "hash_style", "implementation", "binding", "linker",
                "linker_version", "output", "owner", "directories"}
            and value["schema"] == "hepta.runtime.linux-elf-toolchain.v1"
            and value["target"] == "linux-x86_64" and value["hash_style"] == "gnu",
            "complete bound ELF toolchain descriptor required")
    area = active_directories(value)
    require(Path(descriptor_path) == area / "descriptor.json",
            "ELF descriptor is outside its construction")
    implementation = Path(__file__).absolute()
    require(str(implementation) == value["implementation"]["path"],
            "unexpected ELF toolchain implementation")
    read_file(implementation, value["implementation"])
    read_file(value["binding"]["path"], value["binding"])
    effective, additions = effective_arguments(arguments)
    _, _, linker_fd = read_file(value["linker"]["path"], value["linker"], hold=True)
    try:
        call = {
            "schema": "hepta.runtime.linux-elf-link-invocation.v1",
            "toolchain": descriptor_record,
            "implementation": value["implementation"], "linker": value["linker"],
            "linker_version": value["linker_version"],
            "pid": os.getpid(), "parent_pid": os.getppid(),
            "original_argv": ["ld", *arguments], "effective_argv": ["ld", *effective],
            "added_arguments": additions, "remaining_arguments_unchanged": True,
            "execution_requested": True, "link_exit_status_in_original_author_receipt": True,
        }
        name = str(os.getpid()) + "-" + str(time.monotonic_ns()) + ".json"
        write_new(area / "calls" / name, encode(call), parent=value["directories"]["calls"])
        read_file(descriptor_path, descriptor_record)
        read_file(implementation, value["implementation"])
        read_file(value["binding"]["path"], value["binding"])
        active_directories(value)
        os.execve(linker_fd, ["ld", *effective], dict(os.environ))
    finally:
        os.close(linker_fd)


@contextmanager
def construction(root, folder, source_binding):
    """Own the real linker and complete invocation evidence of one public build."""
    global _ACTIVE
    target()
    require(_ACTIVE is None, "another ELF construction is active in this process")
    root, folder = Path(root).absolute(), Path(folder).absolute()
    require(root.resolve(strict=True) == root and folder.resolve(strict=True) == folder
            and not folder.is_relative_to(root), "separate canonical ELF construction output required")
    implementation_raw, implementation = read_file(root / SELF)
    require(Path(__file__).absolute() == root / SELF, "loaded ELF toolchain source is outside this build")
    binding_raw, binding_record = read_file(root / BINDING)
    binding = json.loads(binding_raw, object_pairs_hook=unique)
    require(type(source_binding) is dict
            and source_binding["manifest_sha256"] == pin(binding_raw)["sha256"]
            and type(binding) is dict and binding["schema"] == "hepta.runtime.public-source-closure.v2"
            and binding["sources"][SELF] == pin(implementation_raw)
            and source_binding["files"] == binding["sources"],
            "ELF toolchain is absent from the complete admitted source binding")
    selected = shutil.which("ld")
    require(selected is not None, "real GNU linker is unavailable")
    linker_raw, linker = read_file(Path(selected).resolve(strict=True))
    require(linker_raw[:6] == b"\x7fELF\x02\x01", "ELF construction cannot wrap another launcher")
    version = linker_version(linker)
    area = folder / "elf-toolchain"
    area.mkdir(mode=0o700)
    (area / "bin").mkdir(mode=0o700)
    (area / "calls").mkdir(mode=0o700)
    directories = {"area": directory(area), "bin": directory(area / "bin"),
                   "calls": directory(area / "calls")}
    descriptor = {
        "schema": "hepta.runtime.linux-elf-toolchain.v1",
        "target": "linux-x86_64", "hash_style": "gnu",
        "implementation": implementation, "binding": binding_record,
        "linker": linker, "linker_version": version, "output": str(area),
        "owner": owner_identity(os.getpid()), "directories": directories,
    }
    descriptor_raw = encode(descriptor)
    write_new(area / "descriptor.json", descriptor_raw)
    _, descriptor_record = read_file(area / "descriptor.json")
    command = [str(Path(sys.executable).resolve(strict=True)), "-I", "-S", "-B",
               str(root / SELF), "--execute-linker", str(area / "descriptor.json"),
               pin(descriptor_raw)["sha256"]]
    launcher_raw = ("#!/bin/sh\nexec " + shlex.join(command) + ' "$@"\n').encode()
    write_new(area / "bin/ld", launcher_raw, 0o755)
    _, launcher = read_file(area / "bin/ld")
    original_path = os.environ.get("PATH")
    active_path = str(area / "bin") + os.pathsep + (original_path if original_path is not None else os.defpath)
    identity = (os.getpid(), threading.get_ident(), str(area))
    _ACTIVE = identity
    os.environ["PATH"] = active_path
    primary = None
    report = {"schema": "hepta.runtime.linux-elf-toolchain-closure.v1", "status": "RUNNING",
              "scope": "linker-custody-only",
              "descriptor": descriptor_record, "launcher": launcher, "calls": [],
              "native_qualified": False, "product_qualified": False}
    try:
        yield area
    except BaseException as error:
        primary = error
        report["original_error"] = type(error).__name__ + ": " + str(error)
        raise
    finally:
        try:
            require(_ACTIVE is identity and (os.getpid(), threading.get_ident()) == identity[:2]
                    and os.environ.get("PATH") == active_path, "ELF construction owner or PATH changed")
            active_directories(descriptor)
            write_new(area / "CLOSING.json", encode({"owner": descriptor["owner"]}),
                      parent=directories["area"])
            _, closing = read_file(area / "CLOSING.json")
            read_file(root / SELF, implementation)
            read_file(root / BINDING, binding_record)
            read_file(area / "descriptor.json", descriptor_record)
            read_file(area / "bin/ld", launcher)
            require(linker_version(linker) == version, "actual linker version changed")
            require(sorted(path.name for path in area.iterdir()) == ["CLOSING.json", "bin", "calls", "descriptor.json"]
                    and sorted(path.name for path in (area / "bin").iterdir()) == ["ld"],
                    "ELF construction inventory changed")
            paths = sorted((area / "calls").iterdir())
            for path in paths:
                require(path.suffix == ".json", "unexpected ELF invocation artifact")
                raw, record = read_file(path)
                value = json.loads(raw, object_pairs_hook=unique)
                require(type(value) is dict and set(value) == {
                            "schema", "toolchain", "implementation", "linker", "linker_version",
                            "pid", "parent_pid", "original_argv", "effective_argv", "added_arguments",
                            "remaining_arguments_unchanged", "execution_requested",
                            "link_exit_status_in_original_author_receipt"}
                        and value["schema"] == "hepta.runtime.linux-elf-link-invocation.v1"
                        and type(value["pid"]) is int and value["pid"] > 0
                        and type(value["parent_pid"]) is int and value["parent_pid"] > 0
                        and path.name.split("-", 1)[0] == str(value["pid"])
                        and value["toolchain"] == descriptor_record
                        and value["implementation"] == implementation and value["linker"] == linker
                        and value["linker_version"] == version
                        and type(value["original_argv"]) is list and value["original_argv"][:1] == ["ld"]
                        and value["remaining_arguments_unchanged"] is True
                        and value["execution_requested"] is True
                        and value["link_exit_status_in_original_author_receipt"] is True,
                        "ELF invocation custody differs")
                effective, additions = effective_arguments(value["original_argv"][1:])
                require(value["effective_argv"] == ["ld", *effective]
                        and value["added_arguments"] == additions,
                        "ELF invocation changed an undeclared argument")
                report["calls"].append(record)
            require(sorted((area / "calls").iterdir()) == paths, "ELF invocation inventory changed")
            for record in report["calls"]:
                read_file(record["path"], record)
            read_file(area / "CLOSING.json", closing)
            for name, path in (("area", area), ("bin", area / "bin"), ("calls", area / "calls")):
                directory(path, directories[name])
            report["status"] = "PASS" if primary is None else "BUILD_FAILED"
        except BaseException as error:
            report["status"] = "FAIL"
            report["closure_error"] = type(error).__name__ + ": " + str(error)
            if primary is None:
                primary = error
                raise
            primary.add_note("ELF toolchain closure also refused: " + report["closure_error"])
        finally:
            if original_path is None:
                os.environ.pop("PATH", None)
            else:
                os.environ["PATH"] = original_path
            _ACTIVE = None
            try:
                write_new(area / "CLOSED.json", encode(report), parent=directories["area"])
            except BaseException as error:
                if primary is None:
                    raise
                primary.add_note("ELF toolchain closure evidence could not be written: "
                                 + type(error).__name__)


def main():
    require(len(sys.argv) >= 4 and sys.argv[1] == "--execute-linker",
            "the bound ELF construction launcher is required")
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
            "isolated linker admission without site or bytecode is required")
    execute_linker(Path(sys.argv[2]), sys.argv[3], sys.argv[4:])


if __name__ == "__main__":
    main()
