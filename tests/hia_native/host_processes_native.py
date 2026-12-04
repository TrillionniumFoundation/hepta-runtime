#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Run actual compiled HIA against frozen original inputs and real Linux /proc.

The simulated kernel is only a qualification fixture. The shipped helper uses
the syscall-only ELF adapter and does not import Python or this file.
"""
from __future__ import annotations

import argparse
import copy
import ctypes
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import random
import re
import struct
import subprocess
import time
from types import SimpleNamespace

U64 = (1 << 64) - 1
REQUEST = int.from_bytes(b"HPNQ0001", "little")
ACK = int.from_bytes(b"HPNA0001", "little")
EFFECT = int.from_bytes(b"HPNE0001", "little")
WAIT = 0xFFFFFFDF
STAMP = 1700000000125


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def stat_line(pid, ticks, name=b"test ) embedded"):
    return str(pid).encode() + b" (" + name + b") " + b" ".join(
        [b"R"] + [b"0"] * 18 + [str(ticks).encode()] + [b"0"] * 6) + b"\n"


class Native:
    def __init__(self, image, expected):
        raw = image.read_bytes()
        assert sha(raw) == expected
        self.library = ctypes.CDLL(None, use_errno=True)
        self.library.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int,
                                     ctypes.c_int, ctypes.c_int, ctypes.c_long]
        self.library.mmap.restype = ctypes.c_void_p
        self.library.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        descriptor = os.open(image, os.O_RDONLY)
        try:
            self.address = self.library.mmap(None, len(raw), 5, 2, descriptor, 0)
        finally:
            os.close(descriptor)
        assert self.address not in (None, ctypes.c_void_p(-1).value)
        self.size = len(raw)
        self.entry = ctypes.CFUNCTYPE(ctypes.c_uint64,
            ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint64,
            ctypes.c_void_p, ctypes.c_uint64)(self.address)

    def close(self):
        assert self.library.munmap(self.address, self.size) == 0

    def session(self):
        return Session(self)


class Session:
    def __init__(self, native):
        self.native = native
        self.out = ctypes.create_string_buffer(1048576 + 16)
        self.work = ctypes.create_string_buffer(18874368 + 16)
        ctypes.memset(ctypes.addressof(self.out) + 1048576, 0xA5, 16)
        ctypes.memset(ctypes.addressof(self.work) + 18874368, 0x5A, 16)

    def call(self, wire):
        source = ctypes.create_string_buffer(wire)
        result = self.native.entry(source, len(wire), self.out, 1048576,
                                   self.work, 18874368)
        assert source.raw == wire + b"\0"
        assert ctypes.string_at(ctypes.addressof(self.out) + 1048576, 16) == b"\xA5" * 16
        assert ctypes.string_at(ctypes.addressof(self.work) + 18874368, 16) == b"\x5A" * 16
        if result == WAIT:
            header = struct.unpack("<6Q", self.out.raw[:48])
            assert header[0] == EFFECT
            path = self.out.raw[128:256].split(b"\0", 1)[0]
            return result, (header, path)
        assert result <= 1048576 or result in (0xFFFFFFFF, 0xFFFFFFFE)
        return result, ctypes.string_at(self.out, result) if result <= 1048576 else b""


def dent(name, inode):
    size = (19 + len(name) + 1 + 7) // 8 * 8
    return struct.pack("<QQHB", inode, 0, size, 4) + name + b"\0" * (size - 19 - len(name))


class Kernel:
    def __init__(self, records, *, chunk=32768, interrupt=(), boot=b"a1b2c3d4-e5f6-1234-5678-90abcdef1234\n", boot_close_error=0):
        self.records = copy.deepcopy(records)
        self.chunk = chunk
        self.interrupt = set(interrupt)
        self.boot = boot
        self.boot_close_error = boot_close_error
        self.fds = {}
        self.close_errors = {}
        self.next_fd = 10
        self.reads = {}
        names = list(self.records)
        random.Random(143).shuffle(names)
        self.directory = b"".join(dent(str(pid).encode(), pid) for pid in names)
        self.directory += dent(b"self", 1) + dent(b"thread-self", 2) + dent(b".", 3)
        self.trace = []

    def allocate(self, kind, value=None, close_error=0):
        fd = self.next_fd
        self.next_fd += 1
        self.fds[fd] = [kind, value, 0]
        if close_error:
            self.close_errors[fd] = close_error
        return fd

    def effect(self, request):
        header, path = request
        _, op, a, b, c, sequence = header
        payload = b""
        if op in self.interrupt:
            self.interrupt.remove(op)
            result = -4
        elif op == 1:
            if a == U64 - 99 and path == b"/proc":
                result = self.allocate("proc")
            elif self.fds[a][0] == "proc" and path == b"sys/kernel/random/boot_id":
                result = self.allocate("file", self.boot, self.boot_close_error) if self.boot is not None else -13
            elif self.fds[a][0] == "proc" and path.isdigit():
                pid = int(path)
                record = self.records.get(pid)
                result = self.allocate("pid", pid) if record and not record.get("gone") else -2
            elif self.fds[a][0] == "pid":
                pid = self.fds[a][1]
                record = self.records[pid]
                if path == b"stat":
                    count = self.reads.get(pid, 0)
                    self.reads[pid] = count + 1
                    raw = record.get("second", record["stat"]) if count else record["stat"]
                elif path == b"comm":
                    raw = record["comm"]
                else:
                    raise AssertionError(path)
                error_key = path.decode() + ("_second" if path == b"stat" and count else "")
                close_error = record.get("close_errors", {}).get(error_key, 0)
                result = self.allocate("file", raw, close_error) if raw is not None else -13
            else:
                raise AssertionError((op, a, path))
        elif op == 2:
            kind, raw, offset = self.fds[a]
            assert kind == "file" and 0 < b <= 4096
            payload = raw[offset:offset + min(b, self.chunk)]
            result = len(payload)
            self.fds[a][2] += result
        elif op == 3:
            del self.fds[a]
            result = -self.close_errors.pop(a, 0)
        elif op == 4:
            kind, _, offset = self.fds[a]
            assert kind == "proc" and b == 32768
            # Preserve whole directory records, like the actual syscall.
            payload = self.directory[offset:offset + b]
            result = len(payload)
            self.fds[a][2] += result
        elif op == 5:
            kind, pid, _ = self.fds[a]
            assert kind == "pid"
            record = self.records[pid]
            if record.get("stat_error"):
                result = -13
            else:
                payload = bytearray(144)
                struct.pack_into("<I", payload, 28, record["uid"])
                result = 0
        elif op == 6:
            result = 0
            payload = struct.pack("<2Q", STAMP // 1000, (STAMP % 1000) * 1000000)
        else:
            raise AssertionError(op)
        self.trace.append(dict(op=op, result=result, bytes=len(payload)))
        return struct.pack("<8Q", ACK, op, sequence, result & U64, 0, 0, 0, 0) + payload


class FaultyCloseBytes(io.BytesIO):
    def __init__(self, raw, number):
        super().__init__(raw)
        self.number = number

    def close(self):
        if not self.closed:
            super().close()
            if self.number:
                raise OSError(self.number, "frozen original read_text close failure")


class FrozenPath:
    def __init__(self, fixture, text):
        self.fixture = fixture
        self.text = str(text)

    def __truediv__(self, value):
        return FrozenPath(self.fixture, self.text + "/" + str(value))

    @property
    def name(self):
        return self.text.rsplit("/", 1)[-1]

    def iterdir(self):
        return [FrozenPath(self.fixture, "/proc/" + str(pid)) for pid in self.fixture.records]

    def stat(self):
        record = self.fixture.records[int(self.name)]
        if record.get("stat_error") or record.get("gone"):
            raise PermissionError()
        return SimpleNamespace(st_uid=record["uid"])

    def read_text(self):
        if self.text == "/proc/sys/kernel/random/boot_id":
            raw = self.fixture.boot
            close_error = self.fixture.boot_close_error
        else:
            _, _, pid_text, name = self.text.split("/", 3)
            pid = int(pid_text)
            record = self.fixture.records[pid]
            if record.get("gone"):
                raise FileNotFoundError()
            if name == "stat":
                count = self.fixture.reads.get(pid, 0)
                self.fixture.reads[pid] = count + 1
                raw = record.get("second", record["stat"]) if count else record["stat"]
            else:
                assert name == "comm"
                raw = record["comm"]
            error_key = name + ("_second" if name == "stat" and count else "")
            close_error = record.get("close_errors", {}).get(error_key, 0)
        if raw is None:
            raise PermissionError()
        with io.TextIOWrapper(FaultyCloseBytes(raw, close_error), encoding="utf-8") as stream:
            return stream.read()


def original_result(original_path, fixture, after, limit):
    spec = importlib.util.spec_from_file_location("original_process_ops_reference", original_path)
    original = importlib.util.module_from_spec(spec)
    exec(compile(original_path.read_bytes(), str(original_path), "exec"), original.__dict__)
    original.pathlib = SimpleNamespace(Path=lambda value: FrozenPath(fixture, value))
    original.time = SimpleNamespace(time=lambda: STAMP / 1000)
    value = original.list_processes(dict(after_pid=after, limit=limit))
    return (json.dumps(value, ensure_ascii=True) + "\n").encode()


def run_case(native, original_path, records, after, limit, **options):
    fixture = Kernel(records, **options)
    expected = original_result(original_path, Kernel(records, **options), after, limit)
    session = native.session()
    wire = struct.pack("<4Q", REQUEST, after, limit, 0)
    for step in range(250000):
        result, value = session.call(wire)
        if result != WAIT:
            assert result == len(expected), (result, expected[:300], value[:300])
            assert value == expected, (value, expected)
            assert fixture.fds == {}, fixture.fds
            return dict(after=after, limit=limit, calls=step + 1, effects=len(fixture.trace),
                        output_sha256=sha(value), output_bytes=len(value))
        wire = fixture.effect(value)
    raise AssertionError("effect loop failed to terminate")


def frozen_controls(native, original_path):
    records = {pid: dict(uid=pid * 3, comm=("name" + str(pid) + "\n").encode(),
                        stat=stat_line(pid, pid * 123)) for pid in range(1, 225)}
    records[3]["comm"] = ' \t中文🙂 "quote"\\slash\r\n '.encode()
    records[5]["comm"] = ("\u3000" + "🙂" * 300 + "\u202f\n").encode()
    records[7]["comm"] = b"a\rb\r\nc\0d\x7f\n"
    records[8]["comm"] = b"bad\xffname\n"
    records[9]["second"] = stat_line(9, 99999)
    records[11]["gone"] = True
    records[13]["stat_error"] = True
    records[15]["comm"] = None
    records[17]["stat"] = b"malformed) no starttime\n"
    records[19]["comm"] = "\u001c\u0085\u00a0\u1680\u2000\u200a\u2028\u2029\u202f\u205f\u3000".encode()
    rows = []
    for after, limit in [(0, 0), (0, 1), (0, 8), (0, 64), (0, 128),
                         (0, 129), (0, 65535), (8, 16), (128, 128),
                         (223, 1), (224, 128), (4294967295, 128)]:
        rows.append(run_case(native, original_path, records, after, limit))
    rows.append(run_case(native, original_path, {}, 42, 64))
    small = {pid: records[pid] for pid in range(1, 22)}
    rows.append(run_case(native, original_path, small, 0, 64, chunk=7))
    rows.append(run_case(native, original_path, small, 0, 64, interrupt=(1, 2, 4, 5, 6)))
    rows.append(run_case(native, original_path, small, 0, 64, boot=None))
    rows.append(run_case(native, original_path, small, 0, 64, boot=b""))
    for number in (4, 5):
        rows.append(run_case(native, original_path, small, 0, 64, boot_close_error=number))
        for name in ("stat", "comm", "stat_second"):
            failures = copy.deepcopy(small)
            failures[1]["close_errors"] = {name: number}
            rows.append(run_case(native, original_path, failures, 0, 64))
    # Original strict decoding skips invalid Unicode, including invalid stat text.
    for raw in (b"\xc0\xaf", b"\xed\xa0\x80", b"\xf4\x90\x80\x80", b"\xf0\x9f"):
        bad = {1: dict(uid=0, comm=raw, stat=stat_line(1, 1))}
        rows.append(run_case(native, original_path, bad, 0, 128))
    for raw in (b"", struct.pack("<4Q", REQUEST, 4294967296, 64, 0),
                struct.pack("<4Q", REQUEST, 0, 64, 1)):
        status, _ = native.session().call(raw)
        assert status == 0xFFFFFFFF
    state = native.session()
    status, pending = state.call(struct.pack("<4Q", REQUEST, 0, 64, 0))
    assert status == WAIT
    op, sequence = pending[0][1], pending[0][5]
    wrong = struct.pack("<8Q", ACK, op, sequence + 1, 10, 0, 0, 0, 0)
    assert state.call(wrong)[0] == 0xFFFFFFFF
    for seconds, nanos in [(18446744073709551, 616000000),
                           (18446744073709552, 0), (1, 1000000000)]:
        fixture, state = Kernel({}), native.session()
        wire = struct.pack("<4Q", REQUEST, 0, 64, 0)
        while True:
            status, pending = state.call(wire)
            assert status == WAIT
            wire = fixture.effect(pending)
            if pending[0][1] == 6:
                wire = wire[:64] + struct.pack("<2Q", seconds, nanos)
                assert state.call(wire)[0] == 0xFFFFFFFF
                break
    fixture, state = Kernel({}), native.session()
    wire = struct.pack("<4Q", REQUEST, 0, 64, 0)
    while True:
        status, pending = state.call(wire)
        assert status == WAIT
        wire = fixture.effect(pending)
        if pending[0][1] == 6:
            wire = wire[:64] + struct.pack("<2Q", 18446744073709551, 615999999)
            status, value = state.call(wire)
            assert status == len(value)
            assert json.loads(value)["sampled_at_unix_ms"] == U64
            break
    # Physically impossible Linux start_ticks still get an explicit bounded
    # refusal, rather than allowing the JSON write to cross its declared span.
    huge = {pid: dict(uid=0, comm=b"name\n", stat=stat_line(pid, 1).replace(
        b" 1 0 0 0 0 0 0\n", b" " + b"\x01" * 3500 + b" 0 0 0 0 0 0\n"))
        for pid in range(1, 129)}
    fixture, state = Kernel(huge), native.session()
    wire = struct.pack("<4Q", REQUEST, 0, 128, 0)
    for _ in range(10000):
        status, pending = state.call(wire)
        if status != WAIT:
            assert status == 0xFFFFFFFE
            break
        wire = fixture.effect(pending)
    else:
        raise AssertionError("oversized output failed to reach the capacity refusal")
    # This shape passes each record's preflight and leaves only 102 bytes.
    # The footer needs its own guard, independent of record escape slack.
    footer = {pid: dict(uid=0, comm=b"\x01" * 256, stat=stat_line(pid, 1).replace(
        b" 1 0 0 0 0 0 0\n", b" " + b"\x01" * (3283 if pid == 46 else 3500)
        + b" 0 0 0 0 0 0\n")) for pid in range(1, 47)}
    fixture, state = Kernel(footer, boot=b"\x01" * 36), native.session()
    wire = struct.pack("<4Q", REQUEST, 0, 128, 0)
    for _ in range(10000):
        status, pending = state.call(wire)
        if status != WAIT:
            assert status == 0xFFFFFFFE
            assert fixture.trace[-1]["op"] == 6
            break
        wire = fixture.effect(pending)
    else:
        raise AssertionError("oversized footer failed to reach the capacity refusal")
    return rows


def real_controls(executable, original_path, output):
    spec = importlib.util.spec_from_file_location("live_process_ops_reference", original_path)
    original = importlib.util.module_from_spec(spec)
    exec(compile(original_path.read_bytes(), str(original_path), "exec"), original.__dict__)
    rows = []
    for index, (after, limit) in enumerate([(0, 16), (1, 1), (0, 128), (4294967295, 128)]):
        before = original.list_processes(dict(after_pid=after, limit=limit))
        start = int(time.time() * 1000)
        command = [str(executable)]
        if index == 0:
            command = ["strace", "-f", "-qq", "-e", "trace=execve,execveat,openat,read,getdents64,fstat,close,clock_gettime",
                       "-o", str(output / "real-proc.trace"), *command]
        result = subprocess.run(command, input=struct.pack("<4Q", REQUEST, after, limit, 0),
                                capture_output=True, timeout=20)
        end = int(time.time() * 1000)
        (output / f"real-{index}.stdout").write_bytes(result.stdout)
        (output / f"real-{index}.stderr").write_bytes(result.stderr)
        assert result.returncode == 0 and not result.stderr, (result.returncode, result.stderr)
        value = json.loads(result.stdout)
        after_value = original.list_processes(dict(after_pid=after, limit=limit))
        assert start <= value["sampled_at_unix_ms"] <= end
        assert value["snapshot_atomic"] is False
        assert len(value["processes"]) <= limit
        assert [r["pid"] for r in value["processes"]] == sorted(r["pid"] for r in value["processes"])
        stable_before = {r["pid"]: r for r in before["processes"]}
        stable_after = {r["pid"]: r for r in after_value["processes"]}
        stable = {pid: row for pid, row in stable_before.items() if stable_after.get(pid) == row}
        compared = 0
        for row in value["processes"]:
            if row["pid"] in stable:
                assert row == stable[row["pid"]], (row, stable[row["pid"]])
                compared += 1
        if index < 2:
            assert compared == len(value["processes"])
        rows.append(dict(after=after, limit=limit, count=len(value["processes"]),
                         stable_original_rows_compared=compared, has_more=value["has_more"],
                         stdout_sha256=sha(result.stdout), returncode=result.returncode))
    trace = (output / "real-proc.trace").read_text()
    executions = [line for line in trace.splitlines() if re.search(r"\bexecve(?:at)?\(", line)]
    assert len(executions) == 1 and str(executable) in executions[0], executions
    assert "getdents64(" in trace and "/proc" in trace and "clock_gettime(" in trace
    for index, frame in enumerate((b"", struct.pack("<4Q", REQUEST, 0, 64, 1),
                                   struct.pack("<4Q", REQUEST, 0, 64, 0) + b"x")):
        result = subprocess.run([str(executable)], input=frame, capture_output=True, timeout=20)
        assert result.returncode == 65 and not result.stdout
    return rows


def actual_close_faults(executable, original_path, output):
    spec = importlib.util.spec_from_file_location("close_fault_original_reference", original_path)
    original = importlib.util.module_from_spec(spec)
    exec(compile(original_path.read_bytes(), str(original_path), "exec"), original.__dict__)
    records = original.list_processes(dict(after_pid=0, limit=2))["processes"]
    assert len(records) == 2
    expected_next = records[1]
    rows = []
    for error in ("EIO", "EINTR"):
        for when in (1, 2, 3, 4):
            trace = output / f"close-{error}-{when}.trace"
            command = ["strace", "-f", "-qq", "-e", "trace=close,openat",
                       "-e", f"inject=close:error={error}:when={when}",
                       "-o", str(trace), str(executable)]
            result = subprocess.run(command, input=struct.pack("<4Q", REQUEST, 0, 1, 0),
                                    capture_output=True, timeout=20)
            assert result.returncode == 0 and not result.stderr
            value = json.loads(result.stdout)
            if when == 1:
                assert value["processes"] == [] and value["next_after_pid"] == 0
            else:
                assert value["processes"] == [expected_next]
            text = trace.read_text()
            injected = [line for line in text.splitlines() if "INJECTED" in line]
            assert len(injected) == 1 and error in injected[0]
            descriptor = re.search(r"close\((\d+)\)", injected[0])[1]
            after_injection = text[text.index(injected[0]) + len(injected[0]):]
            # The same number may name an earlier successfully closed file.
            # Only the failed close's still-open descriptor must not be retried.
            assert not re.search(r"close\(" + descriptor + r"\)", after_injection)
            rows.append(dict(error=error, close_ordinal=when, returncode=result.returncode,
                skipped_record=when != 1, trace_sha256=sha(trace.read_bytes()),
                stdout_sha256=sha(result.stdout), close_retried=False))
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--original", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    build = json.loads((args.build / "build.json").read_bytes())
    composition = json.loads((Path(__file__).resolve().parents[2] /
        "native/host_processes_linux_composition.json").read_bytes())
    assert build["source_sha256"] == composition["source"]["sha256"]
    assert sha(args.original.read_bytes()) == composition["original"]["sha256"]
    manifest_path = Path(build["manifest"])
    manifest = json.loads(manifest_path.read_bytes())
    assert sha(manifest_path.read_bytes()) == build["manifest_sha256"]
    executable = Path(build["executable"])
    assert sha(executable.read_bytes()) == build["executable_sha256"]
    args.output.mkdir(parents=True, exist_ok=False)
    native = Native(manifest_path.parent / manifest["image"], manifest["image_sha256"])
    try:
        frozen = frozen_controls(native, args.original)
    finally:
        native.close()
    real = real_controls(executable, args.original, args.output)
    close_faults = actual_close_faults(executable, args.original, args.output)
    assert sha(args.original.read_bytes()) == composition["original"]["sha256"]
    report = dict(schema="hepta.runtime.host-processes-linux.qualification.v1",
        source_sha256=build["source_sha256"], executable_sha256=build["executable_sha256"],
        image_sha256=build["image_sha256"], original_sha256=sha(args.original.read_bytes()),
        frozen_original_byte_equal_cases=frozen, real_proc_cases=real,
        actual_close_faults=close_faults, hostile_capacity_and_clock_cases=6,
        negative_wire_and_sequence_cases=7, runtime_python_exec_count=0,
        runtime_rust_exec_count=0, public_registered=False, darwin_implemented=False,
        status="PASS_LINUX_HELPER_COMPONENT")
    (args.output / "RESULT.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(dict(status=report["status"], frozen_cases=len(frozen),
                         real_cases=len(real), executable_sha256=build["executable_sha256"])))


if __name__ == "__main__":
    main()
