#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Exercise the admitted Linux HIA collector through its actual syscalls.

The test traces only children it creates. It binds the actual executed ELF at
the first exec stop, retains whole input/output bytes, and preserves failures.
The binary facts are an intermediate component, not a public hardware response.
"""
from __future__ import annotations
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import struct
import sys
import time

LIBC = ctypes.CDLL(None, use_errno=True)
LIBC.ptrace.restype = ctypes.c_long

class Registers(ctypes.Structure):
    _fields_ = [(name, ctypes.c_ulonglong) for name in (
        "r15 r14 r13 r12 rbp rbx r11 r10 r9 r8 rax rcx rdx rsi rdi orig_rax "
        "rip cs eflags rsp ss fs_base gs_base ds es fs gs").split()]

def trace(request, pid, address=0, data=0):
    ctypes.set_errno(0)
    value = ctypes.c_void_p(data) if isinstance(data, int) else data
    result = LIBC.ptrace(ctypes.c_uint(request), ctypes.c_uint(pid), ctypes.c_void_p(address), value)
    if result == -1 and ctypes.get_errno():
        raise OSError(ctypes.get_errno(), "ptrace " + str(request))
    return result

def stamp(value):
    return tuple(getattr(value, name) for name in (
        "st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns"))

def ordinary(path):
    path = Path(path)
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
        raise ValueError("single-link ordinary input required: " + str(path))
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        if stamp(os.fstat(stream.fileno())) != stamp(before):
            raise ValueError("input changed while opening")
        raw = stream.read()
        if stamp(os.fstat(stream.fileno())) != stamp(before):
            raise ValueError("input changed during full descriptor read")
    if stamp(path.lstat()) != stamp(before) or len(raw) != before.st_size:
        raise ValueError("input path changed during full descriptor read")
    return raw

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def pin(path):
    return identity(ordinary(path))

def admit(args):
    inventory = {}
    def read(path, expected):
        path = Path(path).absolute()
        raw = ordinary(path)
        if identity(raw) != expected:
            raise ValueError("producer identity differs: " + str(path))
        if str(path) in inventory and inventory[str(path)] != expected:
            raise ValueError("conflicting producer binding")
        inventory[str(path)] = expected
        return raw
    raw = ordinary(args.build_receipt)
    if hashlib.sha256(raw).hexdigest() != args.build_sha256:
        raise ValueError("whole original build receipt differs")
    inventory[str(args.build_receipt.absolute())] = identity(raw)
    build = json.loads(raw)
    if (build.get("schema") != "hepta.runtime.host-hardware-linux.component-build.v1"
            or build.get("new_cold_executed") is not False
            or build.get("source_before_after_equal") is not True
            or build.get("source_head") != "2c5b3f5dce7a574dfe31ee892c8f4cf87fb205b7"
            or build.get("source_tree") != "8f854cd421a2159e9a73a0b6938bbedeaa67712c"):
        raise ValueError("requires the original admitted D2c component build")
    for path, expected in {**build["source_inputs"], **build["existing_compiler"]}.items():
        read(path, expected)
    area = args.build_receipt.parent
    author = json.loads(read(area / "authored/AUTHOR.json", build["author"]))
    if author["schema"] != "hepta.runtime.host-hardware-linux.collector-author.v1":
        raise ValueError("author schema differs")
    for path, expected in author["source_inputs"].items():
        read(args.source_root / path, expected)
    source = read(area / "authored/host_hardware_linux_collect.hepta", build["source"])
    if author["source"] != identity(source):
        raise ValueError("author source binding differs")
    manifest_info = build["compiler_manifest"]
    manifest_path = Path(manifest_info["path"])
    manifest = json.loads(read(manifest_path, {k: manifest_info[k] for k in ("bytes", "sha256")}))
    expected = ("hepta.runtime.native-module.v1", "hepta.runtime.borrowed-bytes.linux-x86_64.v1",
                "history.v1", "original_native_cold_admission", "linux-x86_64", "module.image.bin", None)
    if tuple(manifest.get(k) for k in ("schema", "abi", "buffer_profile", "qualification", "target", "image", "standalone")) != expected:
        raise ValueError("original native module admission differs")
    if manifest["source_sha256"] != identity(source)["sha256"]:
        raise ValueError("compiler source differs from the whole authored source")
    source_name = manifest["source"]
    if not isinstance(source_name, str) or Path(source_name).name != source_name:
        raise ValueError("compiler source must be an ordinary sibling")
    read(manifest_path.parent / source_name, identity(source))
    image = build["image"]
    if Path(image["path"]) != manifest_path.parent / manifest["image"] or image["sha256"] != manifest["image_sha256"]:
        raise ValueError("compiler image differs from component image")
    read(image["path"], {k: image[k] for k in ("bytes", "sha256")})
    read(area / "compiler/COMPILER_ADMISSION.json", build["compiler_admission"])
    binary = Path(build["binary"]["path"])
    expected_elf = {k: build["binary"][k] for k in ("bytes", "sha256")}
    if expected_elf["sha256"] != args.elf_sha256:
        raise ValueError("supplied ELF identity differs from the original producer")
    elf = read(binary, expected_elf)
    if elf[:7] != b"\x7fELF\x02\x01\x01" or struct.unpack_from("<HH", elf, 16) != (2, 62):
        raise ValueError("Linux x86-64 executable required")
    off = struct.unpack_from("<Q", elf, 32)[0]
    step, count = struct.unpack_from("<HH", elf, 54)
    if step != 56 or not count or off + step * count > len(elf):
        raise ValueError("invalid ELF program table")
    for i in range(count):
        kind, flags = struct.unpack_from("<II", elf, off + i * step)
        if kind in (2, 3) or (kind == 1 and flags & 3 == 3):
            raise ValueError("interpreter, dynamic loader or writable executable mapping refused")
    return binary, expected_elf, inventory

def facts(raw):
    if len(raw) < 64 or raw[:8] != b"HHSF0001":
        raise ValueError("facts header missing")
    head = struct.unpack_from("<8Q", raw)
    if head[1] != len(raw) or any(head[5:]) or head[4] >= 1000000000:
        raise ValueError("facts header extent or reserved values differ")
    at, result = 64, []
    while at < len(raw):
        if len(raw) - at < 48:
            raise ValueError("partial facts record")
        size, kind, status, pn, dn, reserved = struct.unpack_from("<6Q", raw, at)
        if reserved or status > 1 or pn > 4095 or size != 48 + pn + dn or size > len(raw) - at:
            raise ValueError("facts record extent differs")
        if status == 1 and dn:
            raise ValueError("failed observation contains fabricated content")
        path = raw[at + 48:at + 48 + pn]
        data = raw[at + 48 + pn:at + size]
        result.append({"kind": kind, "status": status, "path": path, "data": data})
        at += size
    if len(result) != head[2] or not result or result[0]["kind"] != 1 or len(result[0]["data"]) != 390:
        raise ValueError("facts record count or uname payload differs")
    if [row["kind"] for row in result[1:7]] != list(range(10, 16)):
        raise ValueError("original fixed observation coverage differs")
    if [row["kind"] for row in result if 501 <= row["kind"] <= 505] != list(range(501, 506)):
        raise ValueError("original legacy power observation coverage differs")
    return head, result

def read_cstring(pid, address):
    chunks = []
    for offset in range(0, 4096, 8):
        value = trace(2, pid, address + offset, 0) & ((1 << 64) - 1)
        chunk = value.to_bytes(8, "little")
        if b"\0" in chunk:
            return b"".join(chunks) + chunk.split(b"\0", 1)[0]
        chunks.append(chunk)
    raise ValueError("unterminated actual syscall path")

def proc_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        record = ctypes.create_string_buffer(256)
        if LIBC.fstatfs(fd, ctypes.byref(record)) != 0 or struct.unpack_from("<q", record.raw)[0] != 0x9fa0:
            raise ValueError("actual procfs descriptor required for executed-image binding")
        if os.readlink("self", dir_fd=fd) != str(os.getpid()):
            raise ValueError("procfs must use the tracer's actual PID namespace")
        st = os.fstat(fd)
        return fd, {"path": str(path), "filesystem_type": 0x9fa0, "device": st.st_dev,
                    "inode": st.st_ino, "self_pid": os.getpid()}
    except BaseException:
        os.close(fd)
        raise

def invoke(binary, expected, request, output, label, proc_root=Path("/proc")):
    if pin(binary) != expected:
        raise ValueError("admitted executable changed before invocation")
    proc_fd, proc_identity = proc_directory(proc_root)
    request_path, stdout_path, stderr_path = [output / (label + suffix) for suffix in (".request", ".stdout", ".stderr")]
    request_path.write_bytes(request)
    inputs = os.open(request_path, os.O_RDONLY | os.O_CLOEXEC)
    outputs = os.open(stdout_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
    errors = os.open(stderr_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
    pid = os.fork()
    if pid == 0:
        try:
            os.setsid()
            os.dup2(inputs, 0); os.dup2(outputs, 1); os.dup2(errors, 2)
            os.closerange(3, 65536)
            trace(0, 0)
            os.execve(binary, [str(binary)], {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"})
        except BaseException as exc:
            os.write(2, (type(exc).__name__ + ": " + str(exc)).encode())
            os._exit(125)
    for fd in (inputs, outputs, errors):
        os.close(fd)
    start = time.monotonic()
    deadline = start + 20
    finished = False
    events = []
    previous_handler = signal.getsignal(signal.SIGALRM)
    if signal.getitimer(signal.ITIMER_REAL) != (0.0, 0.0):
        os.kill(pid, signal.SIGKILL); os.waitpid(pid, 0); os.close(proc_fd)
        raise ValueError("standalone native observer requires an unused alarm timer")
    def alarm(_signum, _frame):
        raise TimeoutError("original 20 second hardware boundary exceeded")
    signal.signal(signal.SIGALRM, alarm)
    signal.setitimer(signal.ITIMER_REAL, 20)
    def wait():
        if time.monotonic() >= deadline:
            raise TimeoutError("original 20 second hardware boundary exceeded")
        got, status = os.waitpid(pid, 0)
        if got != pid:
            raise ValueError("wait returned a different child")
        return status
    try:
        status = wait()
        if not os.WIFSTOPPED(status) or os.WSTOPSIG(status) != signal.SIGTRAP:
            raise ValueError("owned child did not reach its initial native exec trap")
        trace(0x4200, pid, 0, 1 | 0x00100000)
        fd = os.open(str(pid) + "/exe", os.O_RDONLY | os.O_CLOEXEC, dir_fd=proc_fd)
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(stream.fileno()); actual = stream.read(); after = os.fstat(stream.fileno())
        if stamp(before) != stamp(after) or not stat.S_ISREG(before.st_mode) or identity(actual) != expected:
            raise ValueError("actual executed file differs from the original complete producer ELF")
        actual_executed_elf = {**identity(actual), "pid": pid, "device": before.st_dev, "inode": before.st_ino,
                               "observation": "own child initial TRACEME exec SIGTRAP", "matches_producer": True,
                               "procfs": proc_identity}
        entry = True
        pending = None
        trace(24, pid)
        while True:
            status = wait()
            if os.WIFEXITED(status) or os.WIFSIGNALED(status):
                finished = True
                code = os.waitstatus_to_exitcode(status)
                break
            stop = os.WSTOPSIG(status)
            delivered = 0
            if stop == signal.SIGTRAP | 128:
                regs = Registers(); trace(12, pid, 0, ctypes.byref(regs))
                if entry:
                    number = regs.orig_rax
                    if number not in (0, 1, 3, 60, 63, 217, 228, 257, 262):
                        raise ValueError("unexpected actual syscall: " + str(number))
                    pending = {"syscall": number, "args": [regs.rdi, regs.rsi, regs.rdx, regs.r10]}
                    if number in (257, 262):
                        pending["path_hex"] = read_cstring(pid, regs.rsi).hex()
                    if number == 1 and regs.rdi not in (1, 2):
                        raise ValueError("collector attempted a non-output write")
                    if number == 257 and (regs.rdi != ((1 << 64) - 100) or regs.rdx not in (524288, 589824) or regs.r10):
                        raise ValueError("collector attempted non-read-only open flags")
                else:
                    pending["result"] = ctypes.c_longlong(regs.rax).value
                    events.append(pending)
                    pending = None
                entry = not entry
            elif stop != signal.SIGTRAP:
                delivered = stop
            trace(24, pid, 0, delivered)
        raw = ordinary(stdout_path)
        if pin(binary) != expected:
            raise ValueError("native image changed after invocation")
        return raw, {"label": label, "returncode": code, "seconds": time.monotonic() - start,
            "actual_executed_elf": actual_executed_elf, "syscalls": events,
            "request": pin(request_path), "stdout": pin(stdout_path), "stderr": pin(stderr_path),
            "native_executed": True, "source_interpreter_used": False}
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous_handler)
        if not finished:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                os.waitpid(pid, 0)
            except ChildProcessError:
                pass
        os.close(proc_fd)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-receipt", type=Path, required=True)
    parser.add_argument("--build-sha256", required=True)
    parser.add_argument("--source-root", type=Path, required=True)
    parser.add_argument("--elf-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if sys.flags.optimize or sys.platform != "linux" or os.uname().machine != "x86_64":
        raise ValueError("requires Linux x86-64 with assertions enabled")
    binary, expected, inventory = admit(args)
    os.umask(0o077)
    args.output.mkdir(mode=0o700, parents=False, exist_ok=False)
    request = b"HHSQ0001" + struct.pack("<3Q", 56, 0, 0)
    rows = []
    raw, row = invoke(binary, expected, request, args.output, "live-hardware")
    try:
        header, records = facts(raw)
        row["facts_records"] = len(records)
        row["record_kinds"] = {str(kind): sum(item["kind"] == kind for item in records) for kind in sorted({item["kind"] for item in records})}
        row["complete_fact_framing"] = True
        row["passed"] = row["returncode"] == 0 and row["stderr"]["bytes"] == 0
    except Exception as exc:
        row["passed"] = False
        row["failure"] = type(exc).__name__ + ": " + str(exc)
    rows.append(row)
    bad = {"empty": b"", "short": request[:-1], "overlong": request + b"\0",
           "wrong-magic": b"X" + request[1:], "other-selector": request[:8] + struct.pack("<3Q", 57, 0, 0),
           "reserved-first": request[:16] + struct.pack("<2Q", 1, 0),
           "reserved-last": request[:24] + struct.pack("<Q", 1)}
    for label, body in bad.items():
        raw, row = invoke(binary, expected, body, args.output, label)
        row["passed"] = row["returncode"] == 65 and not raw and row["stderr"]["bytes"] == 0 and not any(e["syscall"] in (63, 217, 228, 257, 262) for e in row["syscalls"])
        rows.append(row)
    for name, value in inventory.items():
        if pin(name) != value:
            raise ValueError("producer input changed during native controls: " + name)
    report = {"schema": "hepta.runtime.host-hardware-linux.native-acquisition-controls.v1",
        "driver": {"path": str(Path(__file__).absolute()), **pin(Path(__file__))},
        "inventory": inventory, "source_terminal_readback": True,
        "controls": rows, "total": len(rows), "passed": sum(row["passed"] for row in rows),
        "actual_native_execution": True, "source_interpreter_qualification": False,
        "public_json_renderer_qualified": False, "public_route_qualified": False, "whole_qualified": False}
    (args.output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({key: report[key] for key in ("passed", "total", "actual_native_execution", "public_route_qualified")}, sort_keys=True))
    return 0 if report["passed"] == report["total"] else 1

if __name__ == "__main__":
    raise SystemExit(main())
