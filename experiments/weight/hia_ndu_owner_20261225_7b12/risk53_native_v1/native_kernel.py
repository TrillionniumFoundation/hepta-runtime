# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Pinned HIA source compilation and bounded native byte-buffer invocation."""
from pathlib import Path
import ctypes
import hashlib
import json
import mmap
import os
import sys
import time

from generate_risk_hia import TARGET, source_text


def pin(raw):
    return {"bytes":len(raw), "sha256":hashlib.sha256(raw).hexdigest()}


class NativeKernel:
    def __init__(self, compiler, compiler_identity, output):
        self.compiler = Path(compiler).resolve()
        self.identity_path = Path(compiler_identity).resolve()
        self.identity = json.loads(self.identity_path.read_bytes())
        self.output = Path(output).resolve()
        self.output.mkdir(parents=True, exist_ok=False)
        self.calls = 0
        self.native_cpu_ns = 0
        self.native_wall_ns = 0
        self.verify_sources()
        sys.path.insert(0, str(self.compiler))
        from hepta.hia_agent_assembly import assemble_program
        from hepta.hia_program_native import emit_program_machine, compile_program_machine
        self.source = source_text().encode()
        (self.output / "risk53_interval_transform.hia").write_bytes(self.source)
        program = assemble_program(self.source)
        (self.output / "CORE.json").write_bytes(program.canonical_bytes)
        image = emit_program_machine(program, foreign_buffer_exports=((TARGET, 1 << 20),))
        (self.output / "MACHINE.o").write_bytes(image.object_bytes)
        commands = []
        built = compile_program_machine(image, program=program, output=self.output / "risk53_interval_transform.so",
                                        linker="/usr/bin/ld", timeout_seconds=30,
                                        parent_death_guard=True, command_log=commands)
        (self.output / "BUILD.json").write_text(json.dumps(built, sort_keys=True, indent=2) + "\n")
        (self.output / "COMMANDS.json").write_text(json.dumps(commands, sort_keys=True, indent=2) + "\n")
        self.fd = os.open(self.output / "risk53_interval_transform.so", os.O_RDONLY | os.O_NOFOLLOW)
        self.library = ctypes.CDLL("/proc/self/fd/" + str(self.fd), mode=os.RTLD_NOW | os.RTLD_LOCAL)
        self.function = getattr(self.library, TARGET)
        self.function.argtypes = [ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint64]
        self.function.restype = ctypes.c_uint64
        self.libc = ctypes.CDLL(None)
        self.libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
        self.libc.mprotect.restype = ctypes.c_int
        self.build_identity = {"source":pin(self.source), "object":pin(image.object_bytes),
                               "elf":pin((self.output / "risk53_interval_transform.so").read_bytes()),
                               "implementation_sha256":image.implementation_sha256,
                               "compiler":self.identity["provenance"],
                               "compiler_manifest":pin(self.identity_path.read_bytes())}

    def verify_sources(self):
        for relative, expected in self.identity["files"].items():
            observed = pin((self.compiler / relative).read_bytes())
            if any(observed[key] != expected[key] for key in observed):
                raise RuntimeError("frozen HIA compiler input changed: " + relative)

    def invoke(self, raw, extent):
        if type(raw) is not bytes or type(extent) is not int or not 0 <= extent <= 1 << 20:
            raise ValueError("bounded immutable input and output length required")
        maps, addresses, originals = [], [], []
        try:
            for body in (raw, b"\xa5" * extent):
                size = ((len(body) + 64 + 4095) // 4096) * 4096
                memory = mmap.mmap(-1, size, prot=mmap.PROT_READ | mmap.PROT_WRITE)
                memory[:] = b"\xcc" * size
                memory[32:32 + len(body)] = body
                maps.append(memory)
                addresses.append(ctypes.addressof(ctypes.c_ubyte.from_buffer(memory)))
                originals.append(memory[:])
            if self.libc.mprotect(addresses[0], len(maps[0]), mmap.PROT_READ) != 0:
                raise RuntimeError("cannot protect native input bytes")
            t, cpu = time.monotonic_ns(), time.process_time_ns()
            result = int(self.function(addresses[0] + 32, len(raw), addresses[1] + 32, extent))
            self.native_cpu_ns += time.process_time_ns() - cpu
            self.native_wall_ns += time.monotonic_ns() - t
            self.calls += 1
            output = maps[1][32:32 + extent]
            if maps[0][:] != originals[0]:
                raise RuntimeError("read-only native input changed")
            if maps[1][:32] + maps[1][32 + extent:] != originals[1][:32] + originals[1][32 + extent:]:
                raise RuntimeError("native output canary changed")
            return result, output
        finally:
            for memory in maps:
                memory.close()

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None
