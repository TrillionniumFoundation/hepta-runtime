#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual HIA command, original native SSH owner and loopback helper controls.

Python is the independent qualification driver. Product execution consists of
the mapped native HIA/assembly, OpenSSH, fixed bootstrap and native helper.
Private shell fixture executables exercise raw streams, failure and cancellation.
"""
from __future__ import annotations

import argparse
import ast
import ctypes
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import re
import shlex
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

WAIT = 0xFFFFFFDF
DROP = 0xFFFFFFF7
INVALID = 0xFFFFFFFF
COUNTS = {"ssh_invocations": 0}
LIBC = ctypes.CDLL(None, use_errno=True)
LIBC.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int,
                      ctypes.c_int, ctypes.c_int, ctypes.c_long]
LIBC.mmap.restype = ctypes.c_void_p
LIBC.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
LIBC.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(raw):
    return dict(bytes=len(raw), sha256=sha(raw))


def word(address, offset=0):
    return ctypes.c_uint64.from_address(address + offset).value


def header(magic, *words):
    return magic + struct.pack("<" + "Q" * len(words), *words)


def request(target=b"hia-process-fixture", after=0, limit=16):
    return header(b"HPCPQ001", 0, len(target), 32, 20_000_000_000, 0, 0, 0) + target + header(
        b"HPNQ0001", after, limit, 0)


class Flat:
    def __init__(self, path, expected):
        raw = path.read_bytes()
        assert identity(raw) == expected
        self.raw = raw
        self.size = len(raw)
        fd = os.open(path, os.O_RDONLY)
        try:
            self.address = LIBC.mmap(None, self.size, 5, 2, fd, 0)
        finally:
            os.close(fd)
        assert self.address not in (None, ctypes.c_void_p(-1).value)
        self.entry = ctypes.CFUNCTYPE(ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint64,
            ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint64)(self.address)

    def call(self, wire, output=65536, work=65536):
        source = ctypes.create_string_buffer(wire)
        out = ctypes.create_string_buffer(output + 16)
        memory = ctypes.create_string_buffer(work + 16)
        ctypes.memset(ctypes.addressof(out) + output, 0xA5, 16)
        ctypes.memset(ctypes.addressof(memory) + work, 0x5A, 16)
        result = self.entry(source, len(wire), out, output, memory, work)
        assert source.raw == wire + b"\0"
        assert out.raw[output:] == b"\xA5" * 16 and memory.raw[work:] == b"\x5A" * 16
        return result, out.raw[:output]


class MappedELF:
    def __init__(self, path, expected, segments, origin, exports):
        raw = path.read_bytes()
        assert identity(raw) == expected
        self.extent = (max(row["address"] + row["memory_bytes"] for row in segments) - origin + 4095) & ~4095
        self.address = LIBC.mmap(None, self.extent + 4096, 3, 34, -1, 0)
        assert self.address not in (None, ctypes.c_void_p(-1).value)
        for row in segments:
            assert row["address"] >= origin and row["file_bytes"] <= row["memory_bytes"]
            ctypes.memmove(self.address + row["address"] - origin,
                raw[row["offset"]:row["offset"] + row["file_bytes"]], row["file_bytes"])
        assert LIBC.mprotect(self.address, self.extent + 4096, 0) == 0
        for row in segments:
            at = row["address"] - origin
            start = at & ~4095
            extent = ((at + row["memory_bytes"] + 4095) & ~4095) - start
            protection = ((row["flags"] & 4) >> 2) | (row["flags"] & 2) | ((row["flags"] & 1) << 2)
            assert LIBC.mprotect(self.address + start, extent, protection) == 0
        self.exports = exports

    def function(self, name, arguments):
        return ctypes.CFUNCTYPE(ctypes.c_uint64, *([ctypes.c_void_p] * arguments))(
            self.address + self.exports[name])


class Transport:
    def __init__(self, report):
        self.report = report
        self.elf = MappedELF(Path(report["transport_elf"]), report["transport"],
            report["transport_segments"], report["transport_origin"], report["transport_exports"])
        self.bootstrap = Flat(Path(report["members"]["public_read_bootstrap"]["image_path"]),
            report["members"]["public_read_bootstrap"]["image"])
        self.wire = Flat(Path(report["members"]["host_processes_wire"]["image_path"]),
            report["members"]["host_processes_wire"]["image"])
        self.actor_bytes = Path(report["actor_elf"]).read_bytes()
        self.helper_bytes = Path(report["fixed_helper_bundle"]).read_bytes()
        assert identity(self.actor_bytes) == report["actor"]
        assert identity(self.helper_bytes) == report["helper_bundle"]
        self.actor = ctypes.create_string_buffer(self.actor_bytes)
        self.helpers = ctypes.create_string_buffer(self.helper_bytes)
        self.create = self.elf.function("host_processes_hub_create", 5)
        self.step = self.elf.function("host_processes_capture_step", 6)
        self.reset = self.elf.function("host_processes_request_reset", 1)
        self.shutdown = self.elf.function("host_processes_hub_shutdown", 1)
        self.hubs = []

    def hub(self, environment):
        hub = Hub(self, environment)
        self.hubs.append(hub)
        return hub


class Hub:
    def __init__(self, transport, environment):
        self.transport = transport
        self.environ = [ctypes.create_string_buffer(value) for value in environment]
        self.envp = (ctypes.c_void_p * (len(environment) + 1))(
            *[ctypes.addressof(value) for value in self.environ], 0)
        self.address = transport.create(self.envp, transport.actor,
            transport.bootstrap.address, transport.wire.address, transport.helpers)
        assert 0 < self.address < (1 << 63), self.address
        self.actor = word(self.address, 24)
        self.requests = []
        self.closed = False

    def counts(self):
        return dict(zip(("allocated", "freed", "spawned", "reaped"),
                        (word(self.actor, offset) for offset in (200, 208, 216, 224))))

    def request(self, raw):
        value = Capture(self, raw)
        self.requests.append(value)
        return value

    def settle(self, timeout=5):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            result = self.counts()
            if result["allocated"] == result["freed"] and result["spawned"] == result["reaped"]:
                return result
            time.sleep(.002)
        raise AssertionError(("original owner did not settle", self.counts()))

    def close(self):
        if self.closed:
            return
        for value in self.requests:
            if value.phase == WAIT:
                assert value.call(3) == DROP
            assert self.transport.reset(value.context) == 0
        end = time.monotonic() + 5
        while True:
            result = self.transport.shutdown(self.address)
            if result == 0:
                break
            assert result == 1 and time.monotonic() < end, (result, self.counts())
            time.sleep(.002)
        self.settle()
        self.closed = True


class Capture:
    def __init__(self, hub, raw):
        self.hub = hub
        self.raw = raw
        self.source = ctypes.create_string_buffer(raw)
        self.context = ctypes.create_string_buffer(4096 + 16)
        self.descriptor = ctypes.create_string_buffer(32 + 16)
        ctypes.memset(ctypes.addressof(self.context) + 4096, 0xCA, 16)
        ctypes.memset(ctypes.addressof(self.descriptor) + 32, 0xDC, 16)
        self.phase = None
        self.started_ns = time.monotonic_ns()
        self.call(0)
        self.first_return_ns = time.monotonic_ns()

    def call(self, mode, source=None, extent=None):
        result = self.hub.transport.step(self.context, self.hub.address,
            self.source if source is None else source, len(self.raw) if extent is None else extent,
            mode, self.descriptor)
        desc = struct.unpack("<4Q", self.descriptor.raw[:32])
        assert result == desc[0]
        assert self.context.raw[4096:] == b"\xCA" * 16 and self.descriptor.raw[32:] == b"\xDC" * 16
        assert self.source.raw == self.raw + b"\0"
        if result == 64:
            _, pointer, size, capacity = desc
            assert 64 <= size <= capacity
            self.result = ctypes.string_at(pointer, size)
            magic, kind, reason, error, status, outlen, errlen, reserved = struct.unpack("<8Q", self.result[:64])
            assert magic == int.from_bytes(b"HPCPR001", "little") and kind in (0, 1) and reserved == 0
            assert size == 64 + outlen + errlen and outlen <= 8388608 and errlen <= 8388608
            self.fields = dict(kind=kind, reason=reason, errno=error, raw_wait_status=status)
            self.stdout = self.result[64:64 + outlen]
            self.stderr = self.result[64 + outlen:]
            if kind == 1:
                assert not self.stdout and not self.stderr and status == 0
        else:
            assert desc[1:] == (0, 0, 0)
        # A deliberately rejected resume does not change the live caller phase.
        if result != INVALID or mode == 0:
            self.phase = result
        return result

    def finish(self, seconds=26):
        end = time.monotonic() + seconds
        while self.phase == WAIT:
            assert time.monotonic() < end, ("capture did not complete", self.hub.counts())
            time.sleep(.001)
            self.call(2)
        assert self.phase == 64, self.phase
        return self

    def actor_pid(self):
        handle = word(ctypes.addressof(self.context), 24)
        return word(handle, 80) if handle else 0


def decode_command(raw):
    magic, pathlen, argc, envc, flags, size, r0, r1 = struct.unpack("<8Q", raw[:64])
    assert magic == int.from_bytes(b"HSDCMD01", "little") and size == len(raw) and flags == 7 and r0 == r1 == 0
    assert raw[64:64 + pathlen] == b"ssh" and raw[64 + pathlen] == 0
    cursor = 65 + pathlen
    arrays = []
    for count in (argc, envc):
        records = []
        for _ in range(count):
            length = struct.unpack_from("<Q", raw, cursor)[0]
            records.append(raw[cursor + 8:cursor + 8 + length])
            assert raw[cursor + 8 + length] == 0
            cursor += 9 + length
        arrays.append(records)
    assert cursor == len(raw)
    return arrays


def wire_controls(transport, original):
    source = (original / "src/mcp/runtime/ssh.rs").read_text()
    section = source[source.index("pub fn ssh_base("):source.index("async fn read_bounded(")]
    prefix = [b"ssh"] + [value.encode() for value in re.findall(r'\.arg\("([^"\\]*)"\)', section)]
    assert len(prefix) == 10
    size = transport.report["helper"]["bytes"]
    code, boot = transport.bootstrap.call(header(b"HSSBQ001", size, 0, 0, 0, 0, 0, 0))
    assert 64 <= code < 65536
    boot = boot[:code]
    assert boot[:8] == b"HSSBR001" and struct.unpack_from("<Q", boot, 56)[0] == len(boot) - 64
    environments = [[], [b"PATH=/usr/bin:/bin", b"RAW=\xff\xfe", b"EMPTY=", b"DUP=a", b"DUP=b"],
                    [b"LARGE=" + b"x" * 120000]]
    successes = []
    normal = None
    for env in environments:
        env_bytes = b"".join(struct.pack("<Q", len(row)) + row + b"\0" for row in env)
        for target in (b"rog-ts", "主机 alias 'quoted'".encode(), b"", b"x" * 9000):
            req = request(target, after=0xFFFFFFFF, limit=128)
            wire = header(b"HPWCQ001", 0, len(req), len(boot), len(env_bytes), len(env), size, 0) + req + boot + env_bytes
            result, out = transport.wire.call(wire, output=len(wire) + 4096)
            assert result == 64
            words = struct.unpack("<8Q", out[:64])
            assert words[:2] == (int.from_bytes(b"HPWCR001", "little"), 0) and words[3] == 32 and words[4:] == (0, 0, 0, 0)
            command = out[64:64 + words[2]]
            args, environment = decode_command(command)
            assert args == prefix + [target, boot[64:]] and environment == env
            assert out[64 + words[2]:96 + words[2]] == req[-32:]
            successes.append(dict(target_bytes=len(target), environment_bytes=len(env_bytes), packet_sha256=sha(req[-32:])))
            if target == b"rog-ts" and not env:
                normal = wire
                normal_total = 96 + words[2]
    assert normal is not None
    growth = []
    for capacity in (0, 1, 31, 63, 64, normal_total - 1, normal_total):
        result, out = transport.wire.call(normal, output=capacity, work=0)
        if capacity < 64:
            assert result == 0xFFFFFFFE
        elif capacity < normal_total:
            assert result == 0xFFFFFFD0 and out[:8] == b"HGRWS002"
            assert struct.unpack_from("<2Q", out, 8) == (2, normal_total)
        else:
            assert result == 64
        growth.append(dict(capacity=capacity, result=result))
    refusals = []
    request_length = struct.unpack_from("<Q", normal, 16)[0]
    helper_at = 128 + len(b"rog-ts")
    boot_at = 64 + request_length
    edits = [(0, 0), (8, 1), (16, 95), (24, 63), (32, 1), (40, 1), (48, 0), (56, 1),
        (64, 0), (72, 1), (80, 999), (88, 31), (96, 19_000_000_000), (104, 1), (112, 1), (120, 1),
        (helper_at, 0), (helper_at + 8, 0x100000000), (helper_at + 16, 0), (helper_at + 16, 129), (helper_at + 24, 1),
        (boot_at, 0), (boot_at + 8, size + 1), (boot_at + 16, 999), (boot_at + 24, 999),
        (boot_at + 32, 1), (boot_at + 40, 1), (boot_at + 48, 1), (boot_at + 56, 999)]
    for offset, value in edits:
        malformed = bytearray(normal)
        struct.pack_into("<Q", malformed, offset, value)
        result, _ = transport.wire.call(bytes(malformed))
        assert result == INVALID, (offset, value, result)
        refusals.append(dict(offset=offset, value=value))
    for malformed in (normal[:63], normal[:-1], normal + b"x", normal[:128] + b"\xff" + normal[129:]):
        assert transport.wire.call(malformed)[0] == INVALID
        refusals.append(dict(bytes=len(malformed), sha256=sha(malformed)))
    for env_count, env_bytes in ((1, struct.pack("<Q", (1 << 64) - 1) + b"X=a\0"),
            (1, struct.pack("<Q", 3) + b"X\0a\0"), (1, struct.pack("<Q", 3) + b"X=a!"),
            (1, struct.pack("<Q", 3) + b"X=a\0x"), (0, struct.pack("<Q", 3) + b"X=a\0"),
            (2, struct.pack("<Q", 3) + b"X=a\0")):
        malformed = bytearray(normal)
        struct.pack_into("<2Q", malformed, 32, len(env_bytes), env_count)
        malformed += env_bytes
        assert transport.wire.call(bytes(malformed))[0] == INVALID
        refusals.append(dict(environment_records=env_count, environment_sha256=sha(env_bytes)))
    nul = normal[:129] + b"\0" + normal[130:]
    result, out = transport.wire.call(nul)
    assert result == 64 and struct.unpack("<8Q", out[:64]) == (
        int.from_bytes(b"HPWCR001", "little"), 1, 205, 22, 0, 0, 0, 0)
    return dict(original_ssh_sha256=sha(source.encode()), successes=successes,
        capacity=growth, malformed=refusals, target_nul_spawn_error=True,
        original_argv_and_raw_environment_byte_equal=True)


def script_environment(folder, body):
    folder.mkdir()
    executable = folder / "ssh"
    executable.write_text("#!/bin/sh\nset -eu\n" + body + "\n")
    executable.chmod(0o700)
    return [b"PATH=" + os.fsencode(folder) + b":/usr/bin:/bin", b"LANG=C", b"HIA_RAW=\xff"]


def raw_capture_controls(transport, output):
    results = []
    stdout = b"native stdout\x00\xff" + b"a" * 513
    stderr = b"native stderr\x00\xfe" + b"b" * 769
    quoted = lambda raw: "'" + "".join("\\%03o" % ch for ch in raw) + "'"
    env = script_environment(output / "raw-stream-fixture", "/bin/cat >/dev/null\nprintf " + quoted(stdout)
        + "\nprintf " + quoted(stderr) + " >&2\nexit 7")
    hub = transport.hub(env)
    try:
        value = hub.request(request()).finish()
        assert value.fields == dict(kind=0, reason=0, errno=0, raw_wait_status=7 << 8)
        assert value.stdout == stdout and value.stderr == stderr
        results.append(dict(case="binary_stdout_stderr_nonzero", stdout=identity(stdout), stderr=identity(stderr),
            fields=value.fields, owner=hub.settle()))
    finally:
        hub.close()
    # The original native capture owner admits exactly8MiB per stream and
    # hides all partial bytes when the next read crosses that original bound.
    for name, amount, error_reason, redirect in (("stdout_limit", 8388608, 0, ""),
            ("stdout_over_limit", 8388609, 411, ""), ("stderr_over_limit", 8388609, 412, " >&2")):
        env = script_environment(output / name,
            "/bin/cat >/dev/null\nexec /usr/bin/head -c " + str(amount) + " /dev/zero" + redirect)
        hub = transport.hub(env)
        try:
            value = hub.request(request()).finish()
            if error_reason:
                assert value.fields == dict(kind=1, reason=error_reason, errno=0, raw_wait_status=0), value.fields
                assert not value.stdout and not value.stderr
            else:
                assert value.fields == dict(kind=0, reason=0, errno=0, raw_wait_status=0)
                assert value.stdout == bytes(amount) and not value.stderr
            results.append(dict(case=name, output_bytes=len(value.stdout), stderr_bytes=len(value.stderr),
                fields=value.fields, owner=hub.settle()))
        finally:
            hub.close()
    absent = output / "absent-path"
    absent.mkdir()
    hub = transport.hub([b"PATH=" + os.fsencode(absent)])
    try:
        value = hub.request(request(b"missing-spawn-target")).finish()
        assert value.fields == dict(kind=1, reason=105, errno=2, raw_wait_status=0), value.fields
        results.append(dict(case="execvp_enoent", fields=value.fields, owner=hub.settle()))
    finally:
        hub.close()
    hub = transport.hub([b"PATH=/usr/bin:/bin"])
    try:
        value = hub.request(request(b"nul\0target")).finish()
        assert value.fields == dict(kind=1, reason=205, errno=22, raw_wait_status=0), value.fields
        assert hub.counts() == dict(allocated=0, freed=0, spawned=0, reaped=0)
        results.append(dict(case="target_nul_before_spawn", fields=value.fields, owner=hub.counts()))
    finally:
        hub.close()
    return results


def fail_one_request_munmap(pointer):
    """Fail only munmap(pointer,8192+guard) on this qualification thread.

    The native owner already completed this request. No process is signalled,
    and the original owner thread is not filtered. The deliberately retained
    failed mapping is reclaimed when this short-lived qualification driver exits.
    """
    class Filter(ctypes.Structure):
        _fields_ = [("code", ctypes.c_ushort), ("jt", ctypes.c_ubyte),
                    ("jf", ctypes.c_ubyte), ("k", ctypes.c_uint32)]

    class Program(ctypes.Structure):
        _fields_ = [("length", ctypes.c_ushort), ("filter", ctypes.POINTER(Filter))]

    records = [(0x20, 0, 0, 0), (0x15, 0, 9, 11),
        (0x20, 0, 0, 16), (0x15, 0, 7, pointer & 0xFFFFFFFF),
        (0x20, 0, 0, 20), (0x15, 0, 5, pointer >> 32),
        (0x20, 0, 0, 24), (0x15, 0, 3, 12288),
        (0x20, 0, 0, 28), (0x15, 0, 1, 0),
        (0x06, 0, 0, 0x00050000 | 5), (0x06, 0, 0, 0x7FFF0000)]
    filters = (Filter * len(records))(*(Filter(*row) for row in records))
    program = Program(len(records), filters)
    LIBC.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    assert LIBC.prctl(38, 1, 0, 0, 0) == 0, ctypes.get_errno()
    assert LIBC.prctl(22, 2, ctypes.addressof(program), 0, 0) == 0, ctypes.get_errno()


def release_failure_control(transport, output, baseline=False):
    name = "baseline-final-release" if baseline else "candidate-final-release"
    env = script_environment(output / name, "/bin/cat >/dev/null\nexec /bin/sleep 0.1")
    hub = transport.hub(env)
    try:
        value = hub.request(request())
        assert value.phase == WAIT
        context = ctypes.addressof(value.context)
        handle = word(context, 24)
        assert handle
        end = time.monotonic() + 5
        while word(handle, 240) != 1 or word(handle, 24) != 1:
            assert time.monotonic() < end, ("original request did not complete unpolled", hub.counts())
            time.sleep(.002)
        before = hub.counts()
        assert before == dict(allocated=1, freed=0, spawned=1, reaped=1)
        fail_one_request_munmap(handle)
        assert value.call(3) == 0xFFFFFFFC
        assert word(handle, 24) == 0
        first_phase = word(context, 8)
        first_has_handle = bool(word(context, 24))
        first_error = word(context, 464)
        second = value.call(3)
        refs = word(handle, 24)
        if baseline:
            assert first_phase == 1 and first_has_handle and second == DROP and refs == (1 << 64) - 1
        else:
            assert first_phase == 3 and not first_has_handle and first_error == (1 << 64) - 5
            assert second == INVALID and refs == 0
        assert transport.reset(value.context) == 0
        assert word(handle, 24) == refs
        counts = hub.settle()
        assert counts == dict(allocated=1, freed=1, spawned=1, reaped=1)
        return dict(case=name, actual_kernel_munmap_errno=5,
            completed_original_request_unpolled=True, first_drop_code=0xFFFFFFFC,
            first_phase=first_phase, caller_handle_retained=first_has_handle,
            second_drop_code=second, request_reference_word_after_second_drop=refs,
            reset_did_not_consume_reference=True, owner=counts,
            negative_control_reproduced=baseline, candidate_closed=not baseline)
    finally:
        hub.close()


def original_module(path, name):
    raw = path.read_bytes()
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module, raw


def loopback_class(original):
    path = original / "tests/hia_native/test_native_read_bootstrap.py"
    raw = path.read_bytes()
    source = raw.decode()
    node = next(item for item in ast.parse(source).body if isinstance(item, ast.ClassDef) and item.name == "LoopbackSSH")
    fragment = ast.get_source_segment(source, node)
    namespace = dict(globals())
    exec(compile(fragment, str(path) + ":LoopbackSSH", "exec"), namespace)
    return namespace["LoopbackSSH"], identity(raw)


def process_birth(pid):
    try:
        raw = Path("/proc/%d/stat" % pid).read_bytes()
        return raw.rsplit(b") ", 1)[1].split()[19]
    except FileNotFoundError:
        return None


def wait_file(path, seconds=5):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if path.is_file() and path.stat().st_size:
            return path.read_text()
        time.sleep(.005)
    raise AssertionError("owned SSH delay fixture did not start")


def loopback_controls(transport, original, output):
    OriginalLoopback, fixture_pin = loopback_class(original)
    remote = OriginalLoopback(output)
    original_processes, process_source = original_module(original / "src/mcp/runtime/process_ops.py", "process_capture_original")
    witnesses = []
    hubs = []
    remote_fixture = []
    results = []
    readiness = []
    try:
        # A private forced-command gate belongs only to this owned sshd. Normal
        # requests execute the exact HIA-produced bootstrap. Delayed requests
        # establish real SSH before cancellation/deadline, then await cleanup.
        delay = remote.root / "delay-enabled"
        marker = remote.root / "delay-pid"
        force = remote.root / "force-command"
        force.write_text("#!/bin/sh\nset -eu\n"
            + "if [ \"$SSH_ORIGINAL_COMMAND\" = hia-process-fixture-ready ]; then\n"
            + "  printf 'HIA_PROCESS_FIXTURE_READY\\n'; exit 0\nfi\n"
            + "if [ -f " + shlex.quote(str(delay)) + " ]; then\n"
            + "  printf '%s\\n' \"$$\" > " + shlex.quote(str(marker)) + "\n"
            + "  /bin/sleep 120 & child=$!\n"
            + "  trap 'kill -TERM \"$child\" 2>/dev/null || :; wait \"$child\" 2>/dev/null || :' EXIT\n"
            + "  trap 'exit 143' HUP INT TERM\n  wait \"$child\"\nelse\n"
            + "  exec /bin/sh -c \"$SSH_ORIGINAL_COMMAND\"\nfi\n")
        force.chmod(0o700)
        with (remote.root / "sshd_config").open("a") as stream:
            stream.write("ForceCommand " + str(force) + "\n")
        subprocess.run([remote.sshd, "-t", "-f", str(remote.root / "sshd_config")],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
        os.kill(remote.process.pid, signal.SIGHUP)
        # The private daemon reload is asynchronous. Authenticate and exercise
        # its exact forced-command gate before starting any product request.
        # A pre-reload daemon cannot produce this sentinel through a shell.
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            probe = subprocess.run(remote.argv("hia-process-fixture-ready"), input=b"",
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=3)
            readiness.append(dict(exit=probe.returncode, stdout_sha256=sha(probe.stdout),
                                  stderr=probe.stderr.decode(errors="replace")[:2048]))
            if probe.returncode == 0 and probe.stdout == b"HIA_PROCESS_FIXTURE_READY\n" and not probe.stderr:
                break
            time.sleep(.05)
        else:
            raise AssertionError(("owned forced-command SSH fixture not ready", readiness))
        client = remote.root / "ssh_config"
        client.write_text("Host hia-process-fixture\n  HostName 127.0.0.1\n  Port " + str(remote.port)
            + "\n  User " + remote.user + "\n  IdentityFile " + str(remote.root / "client")
            + "\n  IdentitiesOnly yes\n  UserKnownHostsFile " + str(remote.known_hosts)
            + "\n  GlobalKnownHostsFile /dev/null\n")
        environment = script_environment(output / "loopback-client", "exec " + shlex.quote(remote.ssh)
            + " -F " + shlex.quote(str(client)) + " \"$@\"")
        for _ in range(2):
            witnesses.append(subprocess.Popen(["/bin/sleep", "120"], stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        after = min(value.pid for value in witnesses) - 1
        query = dict(after_pid=after, limit=1)
        before = original_processes.list_processes(query)
        hub = transport.hub(environment)
        hubs.append(hub)
        value = hub.request(request(after=after, limit=1)).finish()
        after_result = original_processes.list_processes(query)
        assert value.fields == dict(kind=0, reason=0, errno=0, raw_wait_status=0), (value.fields, value.stderr[:200])
        assert not value.stderr, value.stderr[:200]
        result = json.loads(value.stdout)
        stamp = result.pop("sampled_at_unix_ms")
        before_stamp = before.pop("sampled_at_unix_ms")
        after_stamp = after_result.pop("sampled_at_unix_ms")
        assert before == result == after_result
        assert before_stamp <= stamp <= after_stamp and result["processes"][0]["pid"] == after + 1
        assert result["has_more"] and result["next_after_pid"] == after + 1 and not result["snapshot_atomic"]
        # Inspect the actual owned copy: exactly the admitted native ELF and
        # 32-byte request, with no legacy source appended to SSH stdin.
        ctx = ctypes.addressof(value.context)
        copied = ctypes.string_at(word(ctx, 120), word(ctx, 136))
        assert copied == transport.helper_bytes[64:] + value.raw[-32:]
        results.append(dict(case="actual_loopback_native_helper", original_before_after_equal=True,
            record_count=len(result["processes"]), sampled_between_originals=True,
            stdin=identity(copied), helper_request=identity(value.raw[-32:]), owner=hub.settle()))
        hub.close()
        for label in ("caller_drop", "original_twenty_second_deadline"):
            delay.write_text("controlled fixture delay\n")
            marker.unlink(missing_ok=True)
            hub = transport.hub(environment)
            hubs.append(hub)
            value = hub.request(request())
            assert value.phase == WAIT
            # A different pointer or extent cannot resume or destroy custody.
            other = ctypes.create_string_buffer(value.raw)
            assert value.call(2, source=other) == INVALID
            assert value.call(3, extent=len(value.raw) - 1) == INVALID
            assert value.phase == WAIT
            remote_pid = int(wait_file(marker))
            birth = process_birth(remote_pid)
            assert birth is not None
            remote_fixture.append((remote_pid, birth))
            local_pid = value.actor_pid()
            assert local_pid > 0 and process_birth(local_pid) is not None
            counts_before = hub.counts()
            assert counts_before["allocated"] == counts_before["spawned"] == 1
            ctx = ctypes.addressof(value.context)
            assert word(ctx, 40) == 0
            clock_ns = word(ctx, 576) * 1_000_000_000 + word(ctx, 584)
            assert value.started_ns <= clock_ns <= value.first_return_ns
            assert word(ctx, 32) == clock_ns + 20_000_000_000
            if label == "caller_drop":
                assert value.call(3) == DROP
                assert value.call(3) == INVALID
                elapsed = (time.monotonic_ns() - value.started_ns) / 1e9
                fields = None
            else:
                value.finish()
                elapsed = (time.monotonic_ns() - value.started_ns) / 1e9
                assert value.fields["kind"] == 1 and value.fields["reason"] in (403, 703)
                assert value.fields["errno"] == value.fields["raw_wait_status"] == 0
                assert 19.5 <= elapsed < 24
                fields = value.fields
            counts = hub.settle()
            assert counts == dict(allocated=1, freed=1, spawned=1, reaped=1)
            assert process_birth(local_pid) is None
            results.append(dict(case=label, real_ssh_established=True, seconds=elapsed, fields=fields,
                owner=counts, original_local_child_absent=True, automatic_retry=False,
                fixed_original_deadline_ns=word(ctx, 32) - clock_ns,
                preparation_ns=value.first_return_ns - clock_ns,
                wrong_resume_pointer_and_extent_refused=True))
            # The original API promises custody of the local SSH child. This
            # independently owned remote delay is test infrastructure; clean
            # it by its frozen birth identity if SSH disconnection left it live.
            if process_birth(remote_pid) == birth:
                os.kill(remote_pid, signal.SIGTERM)
            delay.unlink()
            hub.close()
        return dict(original_fixture=fixture_pin, original_processes=identity(process_source),
                    cases=results, fixture_authenticated_readiness=readiness,
                    fixture_key_material_in_receipt=False)
    except BaseException as error:
        # Keep public daemon diagnostics before the key-owning temporary
        # fixture is removed. Never retain private or public key file bytes.
        log = remote.root / "sshd.log"
        diagnostic = dict(error_type=type(error).__name__, error=str(error),
            readiness=readiness, sshd_log_tail=log.read_text(errors="replace")[-12000:] if log.is_file() else "",
            fixture_key_material_in_receipt=False)
        (output / "loopback-failure.json").write_text(json.dumps(diagnostic, sort_keys=True, indent=2) + "\n")
        raise
    finally:
        for hub in hubs:
            hub.close()
        for pid, birth in remote_fixture:
            if process_birth(pid) == birth:
                os.kill(pid, signal.SIGTERM)
        for process in witnesses:
            if process.poll() is None:
                process.terminate()
            process.wait(timeout=5)
        remote.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("build", "original-runtime", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    build_path = args.build.resolve(strict=True)
    raw = build_path.read_bytes()
    build = json.loads(raw)
    assert build["status"] == "PASS" and build["captured_inputs_rechecked"]
    own_source = Path(__file__).read_bytes()
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    transport = Transport(build)
    results = dict(schema="hepta.runtime.host-processes-transport.qualification.v1", build=identity(raw),
                   test_source=identity(own_source), actual_native_execution=True,
                   public_registered=False, darwin_implemented=False)
    try:
        results["wire"] = wire_controls(transport, args.original_runtime)
        (output / "wire.json").write_text(json.dumps(results["wire"], sort_keys=True, indent=2) + "\n")
        print(json.dumps({"stage": "wire", "successes": len(results["wire"]["successes"]),
            "capacity": len(results["wire"]["capacity"]), "malformed": len(results["wire"]["malformed"])}), flush=True)
        results["capture"] = raw_capture_controls(transport, output)
        (output / "capture.json").write_text(json.dumps(results["capture"], sort_keys=True, indent=2) + "\n")
        print(json.dumps({"stage": "raw_capture", "cases": len(results["capture"])}), flush=True)
        results["loopback"] = loopback_controls(transport, args.original_runtime, output)
        (output / "loopback.json").write_text(json.dumps(results["loopback"], sort_keys=True, indent=2) + "\n")
        baseline = Transport({**build, **build["release_baseline_control"]})
        results["release_failure"] = [release_failure_control(baseline, output, baseline=True),
                                      release_failure_control(transport, output)]
        for hub in baseline.hubs:
            hub.close()
        (output / "release_failure.json").write_text(json.dumps(results["release_failure"], sort_keys=True, indent=2) + "\n")
        assert build_path.read_bytes() == raw and Path(__file__).read_bytes() == own_source
        results["status"] = "PASS"
        (output / "RESULT.json").write_text(json.dumps(results, sort_keys=True, indent=2) + "\n")
        print(json.dumps({"status": "PASS", "wire": len(results["wire"]["successes"]),
            "capture": len(results["capture"]), "loopback": len(results["loopback"]["cases"]),
            "result_sha256": sha((output / "RESULT.json").read_bytes())}), flush=True)
    finally:
        for hub in transport.hubs:
            hub.close()


if __name__ == "__main__":
    main()
