#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Execute the HIA process-list owner against real Linux effects and its original.

This is a private component observer, not a public MCP route or a replacement
qualification. Python transports requested effect frames and executes the
unchanged original helper as a separate reference. HIA owns parsing, sorting,
pagination, identity checks, Unicode handling and JSON construction.
"""
from __future__ import annotations

import argparse
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import shutil
import struct
import sys
import time
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[3]
SOURCE = "native/host_processes_linux.hepta"
ORIGINAL = "src/mcp/runtime/process_ops.py"
U64 = (1 << 64) - 1
WAIT, SHORT, INVALID = 0xFFFFFFDF, 0xFFFFFFFE, 0xFFFFFFFF
OUTPUT_SIZE, WORK_SIZE = 1 << 20, 17 << 20
SHA = lambda raw: hashlib.sha256(raw).hexdigest()
PIN = lambda path: {"bytes": path.stat().st_size, "sha256": SHA(path.read_bytes())}


def require(value, message):
    if not value:
        raise AssertionError(message)


def save(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n")


def frame(after=0, limit=64):
    return struct.pack("<4Q", int.from_bytes(b"HPNQ0001", "little"), after, limit, 0)


class LinuxEffects:
    """Only the six declared Linux effects; no process-record interpretation."""
    def __init__(self, root=None, clock=None, chunk=None, interrupt=None, mutate=None):
        self.root, self.clock, self.chunk = root, clock, chunk
        self.interrupt, self.mutate = interrupt, mutate
        self.interrupted = False
        self.mutated = False
        self.opened = set()
        self.syscalls = 0
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.syscall.restype = ctypes.c_long

    def call(self, output):
        magic, operation, arg0, arg1, arg2, sequence = struct.unpack_from("<6Q", output)
        require(magic == int.from_bytes(b"HPNE0001", "little"), "effect magic differs")
        require(operation in range(1, 7), "unexpected effect operation")
        payload = b""
        if self.interrupt == operation and not self.interrupted:
            self.interrupted = True
            result = -errno.EINTR
        else:
            self.syscalls += 1
            try:
                if operation == 1:
                    path = output[128:output.index(0, 128)]
                    if path == b"/proc" and arg0 == U64 - 99 and self.root is not None:
                        path = os.fsencode(self.root)
                    result = os.open(path, arg1, dir_fd=ctypes.c_int64(arg0).value)
                    self.opened.add(result)
                elif operation == 2:
                    require(arg0 in self.opened and arg1 <= 32768, "read effect is not owned/bounded")
                    payload = os.read(arg0, min(arg1, self.chunk) if self.chunk else arg1)
                    result = len(payload)
                elif operation == 3:
                    require(arg0 in self.opened, "close effect is not owned")
                    os.close(arg0)
                    self.opened.remove(arg0)
                    result = 0
                elif operation in (4, 5):
                    require(arg0 in self.opened, "descriptor effect is not owned")
                    capacity = arg1 if operation == 4 else 144
                    require(0 < capacity <= 32768, "descriptor effect bound differs")
                    storage = ctypes.create_string_buffer(capacity)
                    result = self.libc.syscall(217 if operation == 4 else 5,
                                               ctypes.c_long(arg0), storage, ctypes.c_long(capacity))
                    if result == -1:
                        result = -ctypes.get_errno()
                    else:
                        payload = storage.raw[:result if operation == 4 else 144]
                else:
                    require(arg0 == 0, "clock must be CLOCK_REALTIME")
                    if self.clock is not None:
                        payload = struct.pack("<2Q", *(value & U64 for value in self.clock))
                        result = 0
                    else:
                        storage = ctypes.create_string_buffer(16)
                        result = self.libc.syscall(228, ctypes.c_long(arg0), storage)
                        if result == -1:
                            result = -ctypes.get_errno()
                        else:
                            payload = storage.raw
            except OSError as error:
                result = -error.errno
        ack = bytearray(struct.pack("<8Q", int.from_bytes(b"HPNA0001", "little"),
                                   operation, sequence, result & U64, 0, 0, 0, 0) + payload)
        if self.mutate is not None and not self.mutated:
            self.mutated = True
            self.mutate(ack)
        return bytes(ack)

    def cleanup(self):
        # Observer recovery is recorded separately and never credited to HIA.
        pending = sorted(self.opened)
        for descriptor in pending:
            os.close(descriptor)
        self.opened.clear()
        return pending


def execute(module, request, effects, folder, *, output_size=OUTPUT_SIZE, work_size=WORK_SIZE):
    folder.mkdir(parents=True, exist_ok=False)
    (folder / "request.bin").write_bytes(request)
    steps = 0
    code = None
    reply = b""
    try:
        with module.session(output_capacity=output_size, workspace_capacity=work_size) as session, \
                (folder / "effects.bin").open("xb") as trace:
            wire = request
            while True:
                source = ctypes.create_string_buffer(wire, max(1, len(wire)))
                ctypes.memset(ctypes.addressof(session._output) + output_size, 0xA5, 16)
                ctypes.memset(ctypes.addressof(session._workspace) + work_size, 0x5A, 16)
                code = module._entry(source, len(wire), session._output, output_size,
                                     session._workspace, work_size)
                require(source.raw == (wire or b"\0"), "HIA changed its borrowed input")
                require(ctypes.string_at(ctypes.addressof(session._output) + output_size, 16)
                        == b"\xa5" * 16, "HIA changed its output guard")
                require(ctypes.string_at(ctypes.addressof(session._workspace) + work_size, 16)
                        == b"\x5a" * 16, "HIA changed its workspace guard")
                if code != WAIT:
                    if code < 0xFFFF0000:
                        require(code <= output_size, "returned span exceeds output")
                        reply = ctypes.string_at(session._output, code)
                    trace.write(struct.pack("<3Q", code, len(wire), len(reply)) + wire + reply)
                    break
                output = ctypes.string_at(session._output, 512)
                ack = effects.call(output)
                trace.write(struct.pack("<3Q", code, len(wire), len(output)) + wire + output)
                steps += 1
                require(steps <= 100000, "effect step budget exhausted")
                wire = ack
    finally:
        pending = effects.cleanup()
        (folder / "response.bin").write_bytes(reply)
        save(folder / "execution.json", dict(code=code, steps=steps, syscalls=effects.syscalls,
            observer_cleanup_descriptors=pending, effects=PIN(folder / "effects.bin"),
            request=PIN(folder / "request.bin"), response=PIN(folder / "response.bin")))
    return code, reply, pending


def original(runtime, root, request, clock):
    source = (runtime / ORIGINAL).read_bytes()
    namespace = {"__name__": "original_process_list_reference"}
    exec(compile(source, str(runtime / ORIGINAL), "exec"), namespace)
    actual_path = Path

    def mapped(value):
        value = str(value)
        if value == "/proc" or value.startswith("/proc/"):
            return actual_path(root) / value.removeprefix("/proc").lstrip("/")
        return actual_path(value)

    namespace["pathlib"] = SimpleNamespace(Path=mapped)
    # Call the installed interpreter's actual time.time() conversion routine.
    # A Python division approximation can hide its whole-second branch and
    # a direct integer millisecond oracle misses the original's double rounding.
    seconds = ctypes.c_int64(clock[0]).value
    nanoseconds = seconds * 1000000000 + clock[1]
    require(-(1 << 63) <= nanoseconds < (1 << 63), "reference PyTime_t overflow")
    conversion = ctypes.pythonapi.PyTime_AsSecondsDouble
    conversion.argtypes = [ctypes.c_int64]
    conversion.restype = ctypes.c_double
    namespace["time"] = SimpleNamespace(time=lambda: conversion(nanoseconds))
    return namespace["list_processes"](request)


def fixture(root):
    root.mkdir()
    boot = root / "sys/kernel/random/boot_id"
    boot.parent.mkdir(parents=True)
    boot.write_text("b669ead4-f170-49e8-b99e-94a583b3f7a7\n")
    names = [b"ordinary\n", b"  spaced name\t\n", "\u2000名😀\u3000\n".encode(),
             b"name\r\nwith\rcarriage\n", b"quote\"\\\x00name\n",
             ("😀" * 300 + "\n").encode(), b"\xffinvalid\n", b"\n\t  \n"]
    for index in range(140):
        pid = 100 + index * 7
        folder = root / str(pid)
        folder.mkdir()
        fields = "S " + " ".join(["0"] * 18 + [str(100000 + index)] + ["0"] * 5)
        (folder / "stat").write_text(f"{pid} (name with ) parentheses) {fields}\n")
        (folder / "comm").write_bytes(names[index % len(names)])
    (root / "101").mkdir()  # A process disappearing before its first stat.
    (root / "123/stat").parent.mkdir()
    (root / "123/stat").write_text("missing fields")
    return root


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=ROOT)
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--bootstrap", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    require(platform.system() == "Linux" and platform.machine() == "x86_64", "Linux x86-64 required")
    source = args.source.resolve(strict=True)
    out = args.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    before = {path: PIN(source / path) for path in (SOURCE, ORIGINAL, "scripts/hia_native_build.py",
        "scripts/hia_native_loader.py", "native/finite_binary64.hepta",
        "native/host_processes_linux_composition.json", "native/host_processes_linux_clock_composition.json",
        "authoring/host_processes_linux/author.py", "authoring/host_processes_linux/clock.pseudo",
        "authoring/public_publication_v1/source_support.py")}
    before["observer"] = PIN(Path(__file__))
    report = dict(schema="hepta.runtime.host-processes-linux.private-execution.v1", status="RUNNING",
        source_pins=before, public_route_qualified=False, production_activated=False,
        whole_runtime_replaced=False, old_stack_removal_qualified=False,
        clock_reference={"api": "CPython.PyTime_AsSecondsDouble", "version": sys.version,
                         "executable": PIN(Path(sys.executable))}, cases=[])

    def record(name, **details):
        report["cases"].append(dict(name=name, passed=True, **details))
        save(out / "report.json", report)
        print("HOST_PROCESSES_NATIVE_PASS", name, flush=True)

    save(out / "report.json", report)
    try:
        sys.path.insert(0, str(source / "scripts"))
        from hia_native_build import NativeBuild
        from hia_native_loader import NativeModule
        (out / "build").mkdir()
        shutil.copytree(args.bootstrap, out / "build/bootstrap")
        builder = NativeBuild(args.hepta, out / "build")
        manifest = builder.compile("host-processes-linux", source / SOURCE, standalone=None)
        report["manifest"] = PIN(manifest)
        root = fixture(out / "proc-fixture")
        clock = (1796635800, 123456789)
        with NativeModule(manifest, manifest_sha256=SHA(manifest.read_bytes())) as module:
            for after in (0, 100, 123, 387, 1073, 0xFFFFFFFF):
                for limit in (0, 1, 7, 64, 128, 65535):
                    label = f"fixture-after-{after}-limit-{limit}"
                    code, raw, pending = execute(module, frame(after, limit), LinuxEffects(root, clock), out / label)
                    require(code < 0xFFFF0000 and not pending, (label, code, pending))
                    expected = original(source, root, dict(after_pid=after, limit=limit), clock)
                    save(out / label / "original.json", expected)
                    require(json.loads(raw) == expected, (label, json.loads(raw), expected))
                    record(label, process_count=len(expected["processes"]))
            for chunk in (1, 7, 31):
                label = f"partial-read-{chunk}"
                code, raw, pending = execute(module, frame(380, 7), LinuxEffects(root, clock, chunk), out / label)
                require(code < 0xFFFF0000 and not pending, (label, code, pending))
                require(json.loads(raw) == original(source, root, dict(after_pid=380, limit=7), clock), label)
                record(label)
            clocks = [(second, nano) for second in (0, 1, -1, -2, 9007199, 9007200,
                      1796635800, -1796635800, 2147483647, 2147483648, 9223372035, -9223372036)
                      for nano in (0, 1, 499999, 999899, 999900, 999999, 1000000,
                                   1000001, 1999999, 123999999, 500000000, 998999999, 999999999)]
            clocks += [(9223372036, 854775807), (-9223372037, 145224192)]
            random_clock = random.Random(0x48504E31)
            clocks += [divmod(random_clock.randrange(-(1 << 63), 1 << 63), 1000000000)
                       for _ in range(128)]
            for index, selected_clock in enumerate(clocks):
                label = f"clock-original-{index:03d}"
                code, raw, pending = execute(module, frame(0xFFFFFFFF, 1),
                    LinuxEffects(root, selected_clock), out / label)
                require(code < 0xFFFF0000 and not pending, (label, code, pending))
                expected = original(source, root, dict(after_pid=0xFFFFFFFF, limit=1), selected_clock)
                save(out / label / "original.json", expected)
                require(json.loads(raw) == expected, (label, selected_clock, json.loads(raw), expected))
                record(label, clock=list(selected_clock), milliseconds=expected["sampled_at_unix_ms"])
            for index, selected_clock in enumerate(((0, 1000000000), (9223372036, 854775808),
                    (9223372037, 0), (-9223372037, 145224191), (-9223372038, 999999999),
                    (1 << 63, 0), ((1 << 63)-1, 0))):
                label = f"clock-invalid-{index}"
                code, raw, pending = execute(module, frame(0xFFFFFFFF, 1),
                    LinuxEffects(root, selected_clock), out / label)
                require(code == INVALID and not pending and not raw, (label, code, pending))
                record(label, clock=list(selected_clock))
            for operation in (1, 2, 4, 5, 6):
                label = f"interrupted-effect-{operation}"
                effect = LinuxEffects(root, clock, interrupt=operation)
                code, raw, pending = execute(module, frame(100, 7), effect, out / label)
                require(effect.interrupted and code < 0xFFFF0000 and not pending, (label, code, pending))
                require(json.loads(raw) == original(source, root, dict(after_pid=100, limit=7), clock), label)
                record(label)
            for label, request in (("empty", b""), ("short", frame()[:-1]), ("trailing", frame() + b"\0"),
                                   ("magic", b"X" + frame()[1:]), ("after-overflow", frame(1 << 32)),
                                   ("reserved", frame()[:-8] + struct.pack("<Q", 1))):
                effect = LinuxEffects(root, clock)
                code, raw, pending = execute(module, request, effect, out / label)
                require(code == INVALID and effect.syscalls == 0 and not pending and not raw, label)
                record(label)
            for index in (0, 8, 16, 32, 40, 48, 56):
                label = f"ack-custody-{index}"
                def mutate(ack, at=index):
                    ack[at] ^= 1
                effect = LinuxEffects(root, clock, mutate=mutate)
                code, raw, pending = execute(module, frame(), effect, out / label)
                require(code == INVALID and effect.syscalls == 1 and len(pending) == 1, label)
                record(label, observer_cleanup=True)
            for label, output_size, work_size in (("short-output", OUTPUT_SIZE-1, WORK_SIZE),
                                                  ("short-workspace", OUTPUT_SIZE, WORK_SIZE-1)):
                effect = LinuxEffects(root, clock)
                code, raw, pending = execute(module, frame(), effect, out / label,
                    output_size=output_size, work_size=work_size)
                require(code == SHORT and effect.syscalls == 0 and not pending and not raw, label)
                record(label)
            # Live /proc: request only this observer, whose start identity stays
            # alive for both samples. Other process-table entries may race.
            pid = os.getpid()
            before_identity = original(source, Path('/proc'), dict(after_pid=pid-1, limit=1), clock)
            code, raw, pending = execute(module, frame(pid-1, 1), LinuxEffects(clock=clock), out / "live-current-process")
            value = json.loads(raw)
            require(code < 0xFFFF0000 and not pending and len(value["processes"]) == 1, value)
            require(value["processes"][0] == before_identity["processes"][0], value)
            require(value["processes"][0]["pid"] == pid, value)
            record("live-current-process", identity=value["processes"][0]["identity"])
        builder._recheck()
        require(before == {**{path: PIN(source / path) for path in before if path != "observer"},
                           "observer": PIN(Path(__file__))}, "source changed during execution")
        report["status"] = "PRIVATE_COMPONENT_PASS"
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        save(out / "report.json", report)
    print(json.dumps(dict(status=report["status"], passed=len(report["cases"]), output=str(out))))


if __name__ == "__main__":
    main()
