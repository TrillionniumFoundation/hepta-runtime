#!/usr/bin/env python3
"""Qualify original-token capture and the fixed registry's native pair borrow.

Real lock files exercise OFD identity and lifetime. The three-buffer checks
replay complete state recorded from an actual public configuration startup;
they do not represent a second configuration installation or Worker campaign.
"""
from __future__ import annotations
import argparse
import ctypes
import fcntl
import hashlib
import json
import mmap
from pathlib import Path
import os
import struct
import subprocess
import sys
sys.dont_write_bytecode = True

WORD = lambda raw: int.from_bytes(raw, "little")
PIN = lambda raw: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
ENCODE = lambda value: (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()
U64 = ctypes.c_uint64
PTR = ctypes.c_void_p


def need(value, message):
    if not value:
        raise AssertionError(message)


def put(buffer, offset, value):
    U64.from_address(ctypes.addressof(buffer) + offset).value = value


def get(raw, offset):
    return struct.unpack_from("<Q", raw, offset)[0]


def snapshot(buffers):
    return [bytes(buffer) for buffer in buffers]


def native_borrow(runtime, output):
    source = runtime / "scripts/runtime_mcp_configuration_borrow.S"
    original = source.read_bytes()
    # The local alias lets GNU as resolve the test caller without relocations.
    wrapper = b""".intel_syntax noprefix
.section .text
.global native_borrow_test
native_borrow_test:
    push rbx
    mov rbx,rcx
    call .Lborrow_test_local
    mov [rbx],rdx
    mov [rbx+8],rcx
    pop rbx
    ret
.Lborrow_test_local:
"""
    assembled = output / "borrow.S"
    assembled.write_bytes(wrapper + original)
    subprocess.run(["as", "--64", "-o", str(output / "borrow.o"), str(assembled)], check=True)
    rel = subprocess.check_output(["readelf", "-r", str(output / "borrow.o")])
    need(b"R_X86_64" not in rel, "The fixed helper has an unresolved relocation.")
    subprocess.run(["objcopy", "-O", "binary", "-j", ".text", str(output / "borrow.o"),
                    str(output / "borrow.flat")], check=True)
    image = (output / "borrow.flat").read_bytes()
    fd = os.memfd_create("config-token-borrow-test", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        need(os.write(fd, image) == len(image), "Incomplete native helper image.")
        fcntl.fcntl(fd, 1033, 15)
        need(fcntl.fcntl(fd, 1034) == 15, "The actual helper image is not sealed.")
        libc = ctypes.CDLL(None, use_errno=True)
        libc.mmap.argtypes = [PTR, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
        libc.mmap.restype = PTR
        libc.munmap.argtypes = [PTR, ctypes.c_size_t]
        address = libc.mmap(None, len(image), mmap.PROT_READ | mmap.PROT_EXEC, mmap.MAP_PRIVATE, fd, 0)
        need(address not in (None, PTR(-1).value), "Native helper mapping failed.")
    finally:
        os.close(fd)
    invoke = ctypes.CFUNCTYPE(ctypes.c_int64, PTR, U64, U64, PTR)(address)
    control, owner = ctypes.create_string_buffer(4096), ctypes.create_string_buffer(4096)
    nodes = [ctypes.create_string_buffer(4096) for _ in range(3)]
    buffers = [control, owner, *nodes]
    guard = [os.open("/dev/null", os.O_RDONLY | os.O_CLOEXEC) for _ in range(12)]
    state = output / "real-lock-state"
    state.mkdir(mode=0o700)
    locked = []
    try:
        for name in ("controller.owner.lock", "controller.lock"):
            handle = os.open(state / name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            locked.append(handle)

        def reset():
            for buffer in buffers:
                ctypes.memset(ctypes.addressof(buffer), 0, len(buffer))
            put(control, 0, ctypes.addressof(nodes[0]))
            put(control, 8, 4)
            put(control, 1024, ctypes.addressof(owner))
            put(control, 1032, len(owner))
            put(owner, 0, WORD(b"HRCFGO01"))
            put(owner, 24, 1)
            put(owner, 48, 2)
            put(owner, 56, 3)
            for index, (token, descriptor) in enumerate(((4, guard[0]), (3, locked[1]), (2, locked[0]))):
                put(nodes[index], 0, ctypes.addressof(nodes[index + 1]) if index < 2 else 0)
                put(nodes[index], 8, token)
                put(nodes[index], 16, descriptor)

        def check(label, expected, change=None, owner_token=2, legacy_token=3, null_control=False):
            reset()
            if change:
                change()
            before = snapshot(buffers)
            result = (U64 * 2)()
            code = invoke(None if null_control else ctypes.addressof(control),
                          owner_token, legacy_token, ctypes.addressof(result))
            need(snapshot(buffers) == before, "The native borrow changed original owned registry bytes: " + label)
            need(code == expected, ("Native borrow result differs", label, code, expected))
            if expected == 0:
                need(tuple(result) == (get(before[4], 16), get(before[3], 16)),
                     ("The pair did not resolve the complete original registry", label, tuple(result)))
            return {"case": label, "return": code, "raw_pair": list(result) if code == 0 else None,
                    "complete_registry_unchanged": True}

        rows = [check("actual-live-lock-pair", 0)]
        need(locked[0] != 2 and locked[1] != 3 and locked[0] != 3,
             "Real FD fixture accidentally permits token arithmetic.")
        negative = [
            ("null-control", None, 2, 3, True),
            ("zero-owner", None, 0, 3, False),
            ("zero-legacy", None, 2, 0, False),
            ("same-token", None, 2, 2, False),
            ("swapped-pair", None, 3, 2, False),
            ("other-live-token", None, 4, 3, False),
            ("uninstalled", lambda: put(owner, 24, 0), 2, 3, False),
            ("wrong-owner-magic", lambda: put(owner, 0, 0), 2, 3, False),
            ("short-owner-borrow", lambda: put(control, 1032, 63), 2, 3, False),
            ("missing-owner", lambda: put(control, 1024, 0), 2, 3, False),
            ("missing-registry", lambda: put(control, 0, 0), 2, 3, False),
            ("short-token-sequence", lambda: put(control, 8, 1), 2, 3, False),
            ("zero-node-token", lambda: put(nodes[0], 8, 0), 2, 3, False),
            ("non-descending-registry", lambda: put(nodes[1], 8, 4), 2, 3, False),
            ("registry-cycle", lambda: put(nodes[2], 0, ctypes.addressof(nodes[0])), 2, 3, False),
            ("missing-held-token", lambda: put(nodes[1], 0, 0), 2, 3, False),
            ("negative-raw-owner", lambda: put(nodes[2], 16, (1 << 64) - 1), 2, 3, False),
            ("unrepresentable-raw-legacy", lambda: put(nodes[1], 16, 1 << 31), 2, 3, False),
            ("same-raw-descriptor", lambda: put(nodes[1], 16, locked[0]), 2, 3, False),
        ]
        for label, change, first, second, null in negative:
            rows.append(check(label, -22, change, first, second, null))

        def largest_tokens():
            put(control, 8, (1 << 64) - 1)
            put(control, 0, ctypes.addressof(nodes[1]))
            put(nodes[1], 8, (1 << 64) - 1)
            put(nodes[2], 8, (1 << 64) - 2)
            put(owner, 48, (1 << 64) - 2)
            put(owner, 56, (1 << 64) - 1)
        rows.append(check("complete-u64-token-domain", 0, largest_tokens, (1 << 64) - 2, (1 << 64) - 1))
        rows.append(check("raw-fd-zero-representable", 0, lambda: put(nodes[2], 16, 0)))
        rows.append(check("raw-fd-intmax-representable", 0, lambda: put(nodes[2], 16, (1 << 31) - 1)))

        for name, descriptor in zip(("controller.owner.lock", "controller.lock"), locked, strict=True):
            info = os.fstat(descriptor)
            named = (state / name).stat()
            need((info.st_dev, info.st_ino) == (named.st_dev, named.st_ino), "Resolved lock inode differs.")
            duplicate = fcntl.fcntl(descriptor, fcntl.F_DUPFD_CLOEXEC, 3)
            try:
                need(os.fstat(duplicate).st_ino == info.st_ino, "The lease duplicate has a different inode.")
            finally:
                os.close(duplicate)
            other = os.open(state / name, os.O_RDWR | os.O_CLOEXEC)
            try:
                try:
                    fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    pass
                else:
                    raise AssertionError("The original OFD lost its retained lock.")
            finally:
                os.close(other)
        need(source.read_bytes() == original, "The native helper source changed during qualification.")
        return {"source": PIN(original), "native_image": PIN(image), "cases": rows,
                "actual_named_lock_inodes_preserved": True, "original_ofd_locks_still_held": True,
                "no_original_descriptor_closed_or_reopened": True}
    finally:
        for fd in locked + guard:
            os.close(fd)
        need(libc.munmap(address, len(image)) == 0, "Native helper map release failed.")


def replay_owner(runtime, output, original_manifest, current_manifest, capture):
    sys.path.insert(0, str(runtime / "scripts"))
    from hia_native_loader import NativeModule
    old = NativeModule(original_manifest, manifest_sha256=PIN(original_manifest.read_bytes())["sha256"])
    current = NativeModule(current_manifest, manifest_sha256=PIN(current_manifest.read_bytes())["sha256"])
    state = (capture / "config.workspace.bin").read_bytes()
    request = (capture / "config.request.bin").read_bytes()
    configuration = (capture / "runtime-config.json").read_bytes()
    need(request == struct.pack("<3Q", WORD(b"HRCFGQ01"), 17, 0), "Recorded failing request differs.")
    need(get(state, 24) == 1 and get(state, 48) == 2 and get(state, 56) == 3
         and get(state, 65096) == len(configuration) and get(state, 65104) == 1,
         "The complete actual recorded state or raw configuration differs.")
    (output / "recorded-workspace.bin").write_bytes(state)
    records = []

    def session(module, capacity):
        value = module.session(output_capacity=capacity, workspace_capacity=len(state))
        ctypes.memmove(value._workspace, state, len(state))
        ctypes.memset(value._output, 0xA5, capacity)
        return value

    try:
        with session(old, 4096) as before:
            code, _, _ = before.invoke_raw(request)
            need(code == 0xFFFFFFFF, "The previous actual token/FD confusion no longer reproduces.")
        expected = struct.pack("<4Q", WORD(b"HRCFGM01"), 0, 0, 48 + len(configuration))
        expected += struct.pack("<6Q", WORD(b"HRCFLT01"), 1, len(configuration), 2, 3, 0) + configuration
        for capacity in (32, 64, 80, len(expected) - 1, len(expected), 4096):
            active = session(current, capacity)
            steps = []
            try:
                for turn in range(8):
                    prior_output = ctypes.string_at(active._output, active.output_capacity)
                    code, out, work = active.invoke_raw(request)
                    steps.append({"return": code, "output": PIN(out), "workspace": PIN(work)})
                    if code not in (0xFFFFFFD0, 0xFFFFFFFE):
                        break
                    needed = get(out, 16) if code == 0xFFFFFFD0 else active.output_capacity + 1
                    if code == 0xFFFFFFD0:
                        need(out[:8] == b"HGRWS002" and get(out, 8) == 2,
                             "The read-only query requested an unexpected kind of growth.")
                    size = active.output_capacity
                    while size < needed:
                        size = max(4096, size * 2)
                    next_session = current.session(output_capacity=size, workspace_capacity=len(work))
                    ctypes.memmove(next_session._workspace, work, len(work))
                    ctypes.memmove(next_session._output, out, len(out))
                    active.close()
                    active = next_session
                need(code == len(expected) and out == expected + prior_output[len(expected):],
                     ("The complete token snapshot reply differs", capacity, code, len(expected)))
                need(get(work, 48) == 2 and get(work, 56) == 3 and get(work, 24) == 1,
                     "The retained installed generation or original tokens changed.")
                (output / ("snapshot-" + str(capacity) + ".output.bin")).write_bytes(out)
                (output / ("snapshot-" + str(capacity) + ".workspace.bin")).write_bytes(work)
                records.append({"initial_capacity": capacity, "turns": steps})
            finally:
                active.close()
        preserved = []
        for operation in range(1, 17):
            for payload in (b"", b"unused-native-startup-fixture", b"missing-host", b"\x00"):
                query = struct.pack("<3Q", WORD(b"HRCFGQ01"), operation, len(payload)) + payload
                with session(old, 8192) as a, session(current, 8192) as b:
                    old_value = a.invoke_raw(query)
                    new_value = b.invoke_raw(query)
                need(old_value == new_value, ("Original complete single-invocation buffers changed", operation, payload))
                preserved.append({"operation": operation, "payload": PIN(payload), "return": old_value[0],
                                  "whole_output": PIN(old_value[1]), "whole_workspace": PIN(old_value[2])})
        return {"recorded_state": PIN(state), "configuration": PIN(configuration), "request": PIN(request),
                "old_invalid_reproduced": True, "snapshots": records, "original_single_invocations": preserved,
                "all_64_original_single_invocation_buffers_equal": True, "actual_kernel_fd_not_encoded_as_token": True}
    finally:
        old.close()
        current.close()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for key in ("runtime", "output", "original-manifest", "current-manifest", "recorded-state"):
        p.add_argument("--" + key, type=Path, required=True)
    args = p.parse_args()
    root = args.runtime.resolve(strict=True)
    args.output.mkdir(parents=True, exist_ok=False)
    report = {"schema": "hepta.runtime.configuration-original-token-borrow.v1"}
    try:
        report["mechanical_pair"] = native_borrow(root, args.output)
        report["recorded_owner"] = replay_owner(root, args.output, args.original_manifest,
                                                args.current_manifest, args.recorded_state)
        report.update(status="ACTUAL_NATIVE_TOKEN_BORROW_PASS", public_stdio_qualified=False,
                      actual_worker_qualified=False, qualifier=PIN(Path(__file__).read_bytes()))
        (args.output / "report.json").write_bytes(ENCODE(report))
        print(json.dumps({"status": report["status"], "mechanical_cases": len(report["mechanical_pair"]["cases"]),
                          "original_whole_buffer_comparisons": 64, "recorded_snapshot_cases": 6}), flush=True)
    except BaseException as error:
        report.update(status="FAILED", error=repr(error))
        (args.output / "failure.json").write_bytes(ENCODE(report))
        raise


if __name__ == "__main__":
    main()
