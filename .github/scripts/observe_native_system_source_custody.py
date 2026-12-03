"""Observe the unchanged failed system partition and its source directory events.

The completed original preparation is admitted by its complete original reader.
This diagnostic adds only read-only inotify observations. It never supplies a
qualification, repairs a changed source, or reclassifies the original failure.
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import time


HEAD = "bb357197685bf5fab1f1896342a104aac2f12a0d"
INVOCATION = "47143199766-1"
PREPARED = "9583e008c9e239401015e607d0c88a10973ea9277afc2444d959ffe72983d4a8"
FILES = ("scripts/qualify_hia_runtime_native.py", "scripts/hia_native_pipeline.py",
         "scripts/hia_native_build_source.py", "scripts/hia_native_build_lanes.py",
         ".github/scripts/hia_native_prepare.py")
DIRECTORIES = (".", "scripts", ".github", ".github/scripts")
EVENTS = {0x00000002: "MODIFY", 0x00000004: "ATTRIB", 0x00000008: "CLOSE_WRITE",
          0x00000040: "MOVED_FROM", 0x00000080: "MOVED_TO", 0x00000100: "CREATE",
          0x00000200: "DELETE", 0x00000400: "DELETE_SELF", 0x00000800: "MOVE_SELF",
          0x00002000: "UNMOUNT", 0x00004000: "Q_OVERFLOW", 0x00008000: "IGNORED"}


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def stamp(path):
    info = path.lstat()
    return {name: getattr(info, "st_" + name) for name in
            ("dev", "ino", "mode", "uid", "gid", "nlink", "size", "mtime_ns", "ctime_ns")}


def capture(source):
    result = {"files": {}, "directories": {}}
    for name in FILES:
        path = source / name
        before = stamp(path)
        raw = path.read_bytes()
        after = stamp(path)
        if before != after or len(raw) != before["size"]:
            raise ValueError("diagnostic source changed during its complete read: " + name)
        result["files"][name] = {**pin(raw), "physical": before}
    for name in DIRECTORIES:
        path = source / name
        before = stamp(path)
        names = sorted(os.fsencode(entry.name).hex() for entry in path.iterdir())
        if stamp(path) != before:
            raise ValueError("diagnostic parent changed during inventory: " + name)
        result["directories"][name] = {"physical": before, "names_hex": names}
    return result


def load(path, name):
    raw = path.read_bytes()
    module = type(sys)(name)
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    if path.read_bytes() != raw:
        raise ValueError("diagnostic dependency changed")
    return module


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "source", "compiler", "build", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    if not sys.flags.isolated or not sys.dont_write_bytecode or sys.flags.optimize:
        raise ValueError("read-only diagnostic requires -I -B and assertions")
    runtime, source, compiler, build, output = (getattr(args, name).absolute()
        for name in ("runtime", "source", "compiler", "build", "output"))
    if any(path.resolve(strict=True) != path for path in (runtime, source, compiler, build, output.parent)):
        raise ValueError("canonical diagnostic paths required")
    output.mkdir(mode=0o700)
    owner_source = runtime / ".github/scripts/hia_native_prepare.py"
    preparation = load(owner_source, "_system_custody_original_owner")
    command = [sys.executable, "-I", "-B", str(runtime / ".github/scripts/hia_native_partition.py"),
        "run", "--source", str(source), "--hepta", str(compiler), "--output", str(build),
        "--invocation", INVOCATION, "--prepared-sha256", PREPARED, "--group", "system",
        "--export", str(output / "shard"), "--evidence", str(output / "partition-owner")]
    libc = ctypes.CDLL(None, use_errno=True)
    descriptor = libc.inotify_init1(os.O_CLOEXEC | os.O_NONBLOCK)
    if descriptor < 0:
        raise OSError(ctypes.get_errno(), "inotify_init1")
    watches = {}
    mask = sum(flag for flag in EVENTS if flag <= 0x00000800)
    for name in DIRECTORIES:
        watch = libc.inotify_add_watch(descriptor, ctypes.c_char_p(os.fsencode(source / name)), mask)
        if watch < 0:
            raise OSError(ctypes.get_errno(), "inotify_add_watch")
        watches[watch] = name
    report = {"source_head": HEAD, "retained_invocation": INVOCATION, "prepared_sha256": PREPARED,
        "diagnostic_only": True, "fresh_cold_executed": False, "historical_pass_relabelled": False,
        "current_qualification_granted": False, "original_command": command,
        "before": capture(source), "events": [], "capture_errors": [], "child_returncode": None}
    def save():
        (output / "source-custody.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    def drain():
        while True:
            try:
                raw = os.read(descriptor, 1 << 20)
            except BlockingIOError:
                return
            if not raw:
                return
            at = 0
            while at < len(raw):
                watch, flags, cookie, size = struct.unpack_from("iIII", raw, at)
                name = raw[at + 16:at + 16 + size].split(b"\0", 1)[0]
                at += 16 + size
                row = {"monotonic_ns": time.monotonic_ns(), "directory": watches.get(watch),
                    "name_hex": name.hex(), "mask": flags, "cookie": cookie,
                    "events": [name for mask, name in EVENTS.items() if flags & mask]}
                report["events"].append(row)
                print("SOURCE_DIRECTORY_EVENT " + json.dumps(row, sort_keys=True), flush=True)
            try:
                report["last_event_capture"] = capture(source)
            except BaseException as error:
                report["capture_errors"].append(type(error).__name__ + ": " + str(error))
            save()
    owner, child = None, None
    save()
    try:
        owner = preparation.Owner()
        child = owner.launch("system", command, output)
        while child.returncode is None and owner.interrupted is None:
            owner.tick()
            drain()
            time.sleep(.02)
        owner.tick()
        drain()
    finally:
        if owner is not None:
            try:
                report["cleanup"] = owner.cleanup()
            finally:
                report["owner_events"] = owner.events
                report["child_returncode"] = child.returncode if child is not None else None
                report["interrupted_signal"] = owner.interrupted
                owner.close()
        drain()
        os.close(descriptor)
        try:
            report["after"] = capture(source)
        except BaseException as error:
            report["capture_errors"].append(type(error).__name__ + ": " + str(error))
        save()
    print(json.dumps({key: report[key] for key in ("child_returncode", "diagnostic_only",
        "fresh_cold_executed", "historical_pass_relabelled", "current_qualification_granted")}, sort_keys=True))
    return 0 if report["child_returncode"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
