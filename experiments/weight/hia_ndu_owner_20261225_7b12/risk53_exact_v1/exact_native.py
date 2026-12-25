# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Reuse the qualified ABI protector; compile the new exact HIA program."""
import ctypes
import json
import os
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"risk53_native_v1"))
from native_kernel import NativeKernel as ProtectedABI
from exact_contract import pin
from generate_exact_hia import TARGET,source_text


class NativeKernel(ProtectedABI):
    def __init__(self,compiler,compiler_identity,output):
        self.compiler = Path(compiler).resolve()
        self.identity_path = Path(compiler_identity).resolve()
        self.identity = json.loads(self.identity_path.read_bytes())
        self.output = Path(output).resolve()
        self.output.mkdir(parents=True,exist_ok=False)
        self.calls = self.native_cpu_ns = self.native_wall_ns = 0
        self.fd = None
        self.verify_sources()
        sys.path.insert(0,str(self.compiler))
        from hepta.hia_agent_assembly import assemble_program
        from hepta.hia_program_native import emit_program_machine,compile_program_machine
        self.source = source_text().encode()
        (self.output/"risk53_exact512.hia").write_bytes(self.source)
        program = assemble_program(self.source)
        (self.output/"CORE.json").write_bytes(program.canonical_bytes)
        image = emit_program_machine(program,foreign_buffer_exports=((TARGET,1 << 20),))
        (self.output/"MACHINE.o").write_bytes(image.object_bytes)
        commands = []
        target = self.output/"risk53_exact512.so"
        built = compile_program_machine(image,program=program,output=target,linker="/usr/bin/ld",
            timeout_seconds=30,parent_death_guard=True,command_log=commands)
        (self.output/"BUILD.json").write_bytes(json.dumps(built,sort_keys=True).encode())
        (self.output/"COMMANDS.json").write_bytes(json.dumps(commands,sort_keys=True).encode())
        self.fd = os.open(target,os.O_RDONLY|os.O_NOFOLLOW)
        self.library = ctypes.CDLL("/proc/self/fd/"+str(self.fd),mode=os.RTLD_NOW|os.RTLD_LOCAL)
        self.function = getattr(self.library,TARGET)
        self.function.argtypes = [ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64]
        self.function.restype = ctypes.c_uint64
        self.libc = ctypes.CDLL(None)
        self.libc.mprotect.argtypes = [ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int]
        self.libc.mprotect.restype = ctypes.c_int
        self.build_identity = dict(source=pin(self.source),object=pin(image.object_bytes),elf=pin(target.read_bytes()),
            implementation_sha256=image.implementation_sha256,compiler=self.identity["provenance"],
            compiler_manifest=pin(self.identity_path.read_bytes()))
