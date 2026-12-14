#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise native root effects; Python owns only explicit filesystem fixtures."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import select
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time

PIN = lambda path: dict(bytes=path.stat().st_size, sha256=hashlib.sha256(path.read_bytes()).hexdigest())
Q = lambda *values: struct.pack("<" + "Q" * len(values), *values)
U = lambda raw, offset=0: struct.unpack_from("<Q", raw, offset)[0]


def save(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")


def frame(path=None, operation=0):
    encoded = os.fsencode(path) if path else b""
    return b"HSMRQ001" + Q(operation, 7, 11, 13, os.geteuid(), len(encoded), 0, 0, 0, 0, 0, 0, 0, 0, 0) + encoded


def identity(path):
    value = path.lstat()
    return value.st_dev, value.st_ino


def original_remove(path, expected):
    assert identity(path) == expected
    path.rmdir()


def read_exact(stream, size):
    data = b""
    deadline = time.monotonic() + 5
    while len(data) < size:
        remaining = deadline - time.monotonic()
        assert remaining > 0 and select.select([stream], [], [], remaining)[0], "native boundary stalled"
        part = os.read(stream.fileno(), size - len(data))
        assert part, "native boundary ended before its framed result"
        data += part
    return data


def exchange(process, request):
    process.stdin.write(Q(len(request)) + request)
    process.stdin.flush()
    size = U(read_exact(process.stdout, 8))
    assert 128 <= size <= 4224
    raw = read_exact(process.stdout, size)
    assert raw[:8] == b"HSMRR001" and raw[16:48] == Q(7, 11, 13, os.geteuid())
    assert len(raw) == 128 + U(raw, 88) + U(raw, 96) and U(raw, 120) == 0
    return raw


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "build", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    root, build, out = args.runtime.resolve(strict=True), args.build.resolve(strict=True), args.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    metadata = json.loads((build / "BUILD.json").read_bytes())
    executable = build / "master-root"
    assert PIN(executable) == metadata["root_executable"]
    assert metadata["inputs"] == {name: PIN(root / name) for name in metadata["inputs"]}
    fixture = Path(tempfile.mkdtemp(prefix="hmr-", dir="/tmp"))
    parent = fixture / "p"
    parent.mkdir(mode=0o700)
    alias = fixture / "l"
    alias.symlink_to(parent, target_is_directory=True)
    long_parent = fixture / ("x" * 60)
    long_parent.mkdir(mode=0o700)
    report = dict(schema="hepta.runtime.ssh-master-root.actual.v1", status="RUNNING", build=metadata,
        qualifier=PIN(Path(__file__)), fixture_parent=str(fixture), cases=[],
        native_root_qualified=False, current_unix_master_transport_qualified=False,
        public_route_qualified=False, production_activated=False)
    save(out / "report.json", report)
    names = ("empty", "socket", "ordinary-control-entry", "unrecognized-publish-entry", "directory-mode",
             "directory-replaced", "symlink-control-entry", "canonical-parent", "publication-path-bound",
             "missing-parent", "creation-mode-and-cleanup-failure")
    for name in names:
        folder = out / name
        folder.mkdir()
        trace = folder / "native.trace"
        command = ["/usr/bin/strace", "-s", "200", "-o", str(trace), "-e",
                   "trace=openat,fstat,readlinkat,close,getrandom,mkdirat,newfstatat,unlinkat,read,write,execve",
                   str(executable)]
        process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, bufsize=0, umask=0o200 if name == "creation-mode-and-cleanup-failure" else 0o022)
        selected = (alias if name == "canonical-parent" else long_parent if name == "publication-path-bound"
                    else fixture / "absent" if name == "missing-parent" else parent)
        made = exchange(process, frame(selected))
        (folder / "created.bin").write_bytes(made)
        entry = dict(name=name, passed=False, created=PIN(folder / "created.bin"), fixture_recovery=False)
        prepared = name not in ("publication-path-bound", "missing-parent", "creation-mode-and-cleanup-failure")
        owned = U(made, 64)
        control, original, expected, socket_handle, changed, changed_identity = None, None, None, None, None, None
        if owned == 2:
            size, socket_size = U(made, 88), U(made, 96)
            original = Path(os.fsdecode(made[128:128+size]))
            control = Path(os.fsdecode(made[128+size:128+size+socket_size]))
            assert original.parent == parent.resolve() and re.fullmatch("hs-[0-9a-f]{16}", original.name)
            assert control == original / "c"
            expected = U(made, 72), U(made, 80)
            assert identity(original) == expected
            info = original.lstat()
            assert stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
            entry.update(root=str(original), device=expected[0], inode=expected[1])
        if prepared:
            assert U(made, 8) == 0 and owned == 2 and U(made, 48) == U(made, 104) == 0
            assert stat.S_IMODE(original.lstat().st_mode) == 0o700
            if name == "socket":
                socket_handle = socket.socket(socket.AF_UNIX)
                socket_handle.bind(str(control))
            elif name == "ordinary-control-entry":
                control.write_bytes(b"fixture control entry")
                changed, changed_identity = control, identity(control)
            elif name == "unrecognized-publish-entry":
                changed = original / "c.unrecognized-publication"
                changed.write_bytes(b"fixture publication entry")
                changed_identity = identity(changed)
            elif name == "directory-mode":
                original.chmod(0o705)
            elif name == "directory-replaced":
                changed = original.with_name(original.name + ".original")
                original.rename(changed)
                original.mkdir(mode=0o700)
                changed_identity = identity(original)
            elif name == "symlink-control-entry":
                victim = fixture / "fixture-victim"
                victim.write_bytes(b"untouched fixture victim")
                control.symlink_to(victim)
                changed, changed_identity = control, identity(control)
            removed = exchange(process, frame(operation=1))
            (folder / "removed.bin").write_bytes(removed)
            entry["removed"] = PIN(folder / "removed.bin")
            assert removed[16:104] == made[16:64] + Q(U(removed,64)) + made[72:104]
            if name in ("empty", "socket", "canonical-parent"):
                assert U(removed, 8) == 0 and U(removed, 64) == 3 and not original.exists()
                assert U(removed, 104) == U(removed, 112) == 0
            else:
                assert U(removed, 8) == 1 and U(removed, 64) == 2 and U(removed, 48) == 0
                expected_reason = 3 if name in ("ordinary-control-entry", "symlink-control-entry") else 5 if name == "unrecognized-publish-entry" else 1
                assert U(removed, 104) == expected_reason
                if name == "unrecognized-publish-entry":
                    assert U(removed, 112) == 39 and changed.read_bytes() == b"fixture publication entry"
                else:
                    assert U(removed, 112) == 0
                if name == "directory-replaced":
                    assert identity(changed) == expected and identity(original) == changed_identity
                else:
                    assert identity(original) == expected
                    if changed:
                        assert identity(changed) == changed_identity
                entry["fixture_recovery"] = True
        elif name == "creation-mode-and-cleanup-failure":
            assert U(made, 8) == 1 and owned == 2 and U(made, 48) == 6 and U(made, 104) == 1
            assert U(made, 56) == U(made, 112) == 0 and stat.S_IMODE(original.lstat().st_mode) == 0o500
            entry["fixture_recovery"] = True
        else:
            assert U(made, 8) == 1 and owned == 0 and U(made, 104) == 0
            assert U(made, 48) == (2 if name == "publication-path-bound" else 1)
            assert U(made, 56) == (0 if name == "publication-path-bound" else 2)
        process.stdin.close()
        assert process.wait(timeout=5) == 0
        assert process.stdout.read() == b"" and process.stderr.read() == b""
        process.stdout.close()
        process.stderr.close()
        if socket_handle:
            socket_handle.close()
        observed = trace.read_text()
        assert observed.count("execve(") == 1
        if owned == 2:
            assert "mkdirat(AT_FDCWD," in observed and ", 0700)" in observed
            assert "getrandom(" in observed and "readlinkat(AT_FDCWD, \"/proc/self/fd/" in observed
        if entry["fixture_recovery"]:
            if name == "directory-replaced":
                original_remove(original, changed_identity)
                original_remove(changed, expected)
            else:
                if changed:
                    assert identity(changed) == changed_identity
                    changed.unlink()
                if name in ("directory-mode", "creation-mode-and-cleanup-failure"):
                    assert identity(original) == expected
                    original.chmod(0o700)
                original_remove(original, expected)
            if name == "symlink-control-entry":
                assert victim.read_bytes() == b"untouched fixture victim"
                victim.unlink()
        entry.update(passed=True, trace=PIN(trace), native_exit_code=0, stderr_bytes=0)
        report["cases"].append(entry)
        save(out / "report.json", report)
        print("NATIVE_MASTER_ROOT_PASS", name, flush=True)
    alias.unlink()
    parent.rmdir()
    long_parent.rmdir()
    fixture.rmdir()
    assert PIN(executable) == metadata["root_executable"] and report["qualifier"] == PIN(Path(__file__))
    report.update(status="NATIVE_MASTER_ROOT_PASS", native_root_qualified=True, fixture_removed=True)
    save(out / "report.json", report)
    print(json.dumps(dict(status=report["status"], actual_root_cases=len(report["cases"]), report=PIN(out / "report.json"))))


if __name__ == "__main__":
    main()
