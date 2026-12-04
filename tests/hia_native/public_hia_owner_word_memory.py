#!/usr/bin/env python3
"""Exercise the byte lowering through the original pinned native compiler."""
from __future__ import annotations
import argparse
import ctypes
import hashlib
import importlib.util
import json
import mmap
import os
import resource
import signal
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path
sys.dont_write_bytecode = True

FIXTURE = r'''
def entry(s:readbuf, o:mutbuf, w:mutbuf) -> u32:
    if length(s) < 24:
        return 4294967295
    kind = eight(s, 0)
    at = eight(s, 8)
    value = eight(s, 16)
    if kind == 0:
        value = word_load(s, at)
    elif kind == 1:
        value = word_load(w, at)
    elif kind == 2:
        word_store(w, at, value)
        return 0
    else:
        return 4294967295
    index = 0
    while index < 8:
        store(o, index, (value >> (index * 8)) & 255)
        index = index + 1
    return 8

def eight(s:readbuf, at:u64) -> u64:
    value = 0
    index = 0
    while index < 8:
        value = value | (byte(s, at + index) << (index * 8))
        index = index + 1
    return value
'''
SHA = lambda raw: hashlib.sha256(raw).hexdigest()


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


def run(runtime, hepta, compiler, output, bootstrap):
    output.mkdir(parents=True, exist_ok=False)
    sys.path.insert(0, str(runtime / "scripts"))
    from hia_native_build import NativeBuild
    from hia_native_loader import NativeModule
    source_path = output / "word_memory.hepta"
    # The author and pinned compiler intentionally execute in separate Python
    # processes. NativeBuild must admit only its original d3 compiler package.
    child = r'''
from pathlib import Path
import sys, importlib.util, json
runtime, hepta, output = map(Path, sys.argv[1:])
sys.path.insert(0, str(hepta))
from tools.generate_hia_mcp_service import document
from hepta.hia_agent_assembly import render_assembly
spec = importlib.util.spec_from_file_location("relay_word_author", runtime / "authoring/public_hia_owner/author_relay.py")
author = importlib.util.module_from_spec(spec)
spec.loader.exec_module(author)
doc, lowering = author.byte_document(document, sys.stdin.read(), "runtime_public_hia_word_memory_fixture")
(output / "word_memory.hepta").write_bytes(render_assembly(doc).encode())
(output / "lowering.json").write_text(json.dumps(lowering, sort_keys=True) + "\n")
'''
    subprocess.run([sys.executable, "-I", "-B", "-c", child, str(runtime), str(hepta), str(output)],
                   input=FIXTURE, text=True, check=True, timeout=60)
    source = source_path.read_bytes()
    lowering = json.loads((output / "lowering.json").read_bytes())
    build_root = output / "native"
    shutil.copytree(bootstrap, build_root / "bootstrap", copy_function=shutil.copy2)
    build = NativeBuild(compiler, build_root)
    manifest = build.compile("word-memory", source_path)
    observations = []
    with NativeModule(manifest, manifest_sha256=SHA(manifest.read_bytes())) as module:
        for kind in range(3):
            for capacity in (0, 1, 2, 7, 8, 9, 15, 16, 17, 31, 32, 33, 64):
                workspace = bytes((index * 71 + capacity * 13) & 255 for index in range(capacity))
                positions = sorted(set(range(capacity + 2)) | {
                    (1 << 64) - 1, (1 << 64) - 7, (1 << 64) - 8, (1 << 63)})
                values = (0, 1, 0x0123456789ABCDEF, 1 << 63, (1 << 64) - 1) if kind == 2 else (0x0123456789ABCDEF,)
                for at in positions:
                    for value in values:
                        tail = bytes((index * 37 + capacity) & 255 for index in range(capacity))
                        wire = struct.pack("<3Q", kind, at, value) + tail
                        domain = wire if kind == 0 else workspace
                        admitted = at <= len(domain) and len(domain) - at >= 8
                        expected_output = bytearray(b"\xc3" * 16)
                        expected_workspace = bytearray(workspace)
                        code = None
                        if admitted:
                            if kind == 2:
                                expected_workspace[at:at + 8] = value.to_bytes(8, "little")
                                code = 0
                            else:
                                expected_output[:8] = domain[at:at + 8]
                                code = 8
                            with module.session(output_capacity=16, workspace_capacity=capacity) as session:
                                ctypes.memset(session._output, 0xC3, 16)
                                if capacity:
                                    ctypes.memmove(session._workspace, workspace, capacity)
                                actual = session.invoke_raw(wire)
                        else:
                            # Native HIA memory traps execute UD2. An owned child
                            # isolates that terminal signal; shared buffers prove
                            # that the store's error path made no partial writes.
                            shared = mmap.mmap(-1, 4096, flags=mmap.MAP_SHARED | mmap.MAP_ANONYMOUS,
                                               prot=mmap.PROT_READ | mmap.PROT_WRITE)
                            out_buffer = (ctypes.c_char * 32).from_buffer(shared, 0)
                            work_buffer = (ctypes.c_char * (capacity + 16)).from_buffer(shared, 64)
                            ctypes.memset(out_buffer, 0xC3, 16)
                            ctypes.memset(ctypes.addressof(out_buffer) + 16, 0xA5, 16)
                            if capacity:
                                ctypes.memmove(work_buffer, workspace, capacity)
                            ctypes.memset(ctypes.addressof(work_buffer) + capacity, 0x5A, 16)
                            source_buffer = (ctypes.c_char * len(wire)).from_buffer(shared, 512)
                            ctypes.memmove(source_buffer, wire, len(wire))
                            child = os.fork()
                            if child == 0:
                                resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
                                # Disable dump handling only in this owned negative-case child.
                                # A piped system core handler otherwise delays every UD2.
                                libc = ctypes.CDLL(None, use_errno=True)
                                if libc.prctl(4, 0, 0, 0, 0) != 0:
                                    os._exit(110)
                                try:
                                    module._entry(source_buffer, len(wire), out_buffer, 16, work_buffer, capacity)
                                except BaseException:
                                    os._exit(111)
                                os._exit(112)
                            deadline = time.monotonic() + 2
                            while True:
                                observed, status = os.waitpid(child, os.WNOHANG)
                                if observed == child:
                                    break
                                if time.monotonic() >= deadline:
                                    os.kill(child, signal.SIGKILL)
                                    os.waitpid(child, 0)
                                    raise AssertionError(("Owned native trap child did not terminate.", kind, capacity, at))
                                time.sleep(0.002)
                            if not os.WIFSIGNALED(status) or os.WTERMSIG(status) != signal.SIGILL:
                                raise AssertionError(("Native memory trap did not terminate its original child.", status))
                            if bytes(out_buffer)[16:] != b"\xa5" * 16 or bytes(work_buffer)[capacity:] != b"\x5a" * 16:
                                raise AssertionError("Native trap crossed an admitted buffer boundary.")
                            if bytes(source_buffer) != wire:
                                raise AssertionError("Native trap changed the exact input span.")
                            actual = (None, bytes(out_buffer)[:16], bytes(work_buffer)[:capacity])
                            del source_buffer, out_buffer, work_buffer
                            shared.close()
                        expected = (code, bytes(expected_output), bytes(expected_workspace))
                        if actual != expected:
                            raise AssertionError({
                                "kind": kind, "capacity": capacity, "at": at, "value": value,
                                "expected": (expected[0], expected[1].hex(), expected[2].hex()),
                                "actual": (actual[0], actual[1].hex(), actual[2].hex())})
                        if len(observations) % 100 == 0:
                            print("NATIVE_WORD_CASES", len(observations), kind, capacity, at, flush=True)
                        observations.append({"kind": kind, "capacity": capacity, "at": at,
                                             "value": value, "admitted": admitted, "return": code,
                                             "output": SHA(actual[1]), "workspace": SHA(actual[2])})
        for length in range(24):
            actual = module.invoke_raw(b"x" * length, output_capacity=16, workspace_capacity=16,
                                       output_fill=0xC3, workspace_fill=0xA7)
            if actual != (0xFFFFFFFF, b"\xc3" * 16, b"\xa7" * 16):
                raise AssertionError("Truncated control header changed native buffers.")
            observations.append({"truncated_header": length, "return": actual[0]})
    report = {"schema": "hepta.runtime.public-hia-word-memory.native-controls.v1",
              "status": "PASS", "cases": len(observations), "source_sha256": SHA(source),
              "manifest_sha256": SHA(manifest.read_bytes()), "lowering": lowering,
              "complete_mutable_buffers_compared": True, "invalid_store_no_partial_write": True, "invalid_memory_terminates_with_sigill": True,
              "native_original_compiler_used": True, "observations": observations}
    (output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({key: report[key] for key in ("status", "cases", "source_sha256",
                                                "manifest_sha256")}, sort_keys=True), flush=True)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "compiler", "output", "bootstrap"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    run(args.runtime.resolve(strict=True), args.hepta.resolve(strict=True),
        args.compiler.resolve(strict=True), args.output.absolute(), args.bootstrap.resolve(strict=True))


if __name__ == "__main__":
    main()
