# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Pinned direct HIA build and protected three-buffer native invocation."""
import ctypes
import json
import mmap
import os
from pathlib import Path
import sys
import time
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"risk53_native_v1"))
from native_kernel import NativeKernel as ProtectedABI
from dot_contract import TARGET,pin
from generate_dot_hia import source_text


class NativeKernel(ProtectedABI):
    def __init__(self,compiler,compiler_identity,output):
        self.compiler=Path(compiler).resolve()
        self.identity_path=Path(compiler_identity).resolve()
        self.identity=json.loads(self.identity_path.read_bytes())
        self.output=Path(output).resolve();self.output.mkdir(parents=True,exist_ok=False)
        self.calls=self.native_cpu_ns=self.native_wall_ns=0
        self.fd=None;self.verify_sources()
        sys.path.insert(0,str(self.compiler))
        from hepta.hia_agent_assembly import assemble_program
        from hepta.hia_program_native import emit_program_machine,compile_program_machine
        self.source=source_text().encode()
        (self.output/"alpha33_q48_maxdot.hia").write_bytes(self.source)
        program=assemble_program(self.source)
        (self.output/"CORE.json").write_bytes(program.canonical_bytes)
        image=emit_program_machine(program,foreign_buffer_exports=((TARGET,65536),))
        (self.output/"MACHINE.o").write_bytes(image.object_bytes)
        commands=[];target=self.output/"alpha33_q48_maxdot.so"
        built=compile_program_machine(image,program=program,output=target,linker="/usr/bin/ld",
            timeout_seconds=30,parent_death_guard=True,command_log=commands)
        (self.output/"BUILD.json").write_text(json.dumps(built,sort_keys=True)+"\n")
        (self.output/"COMMANDS.json").write_text(json.dumps(commands,sort_keys=True)+"\n")
        self.fd=os.open(target,os.O_RDONLY|os.O_NOFOLLOW)
        self.library=ctypes.CDLL("/proc/self/fd/"+str(self.fd),mode=os.RTLD_NOW|os.RTLD_LOCAL)
        self.function=getattr(self.library,TARGET)
        self.function.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3
        self.function.restype=ctypes.c_uint64
        self.libc=ctypes.CDLL(None)
        self.libc.mprotect.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int]
        self.libc.mprotect.restype=ctypes.c_int
        self.build_identity=dict(source=pin(self.source),object=pin(image.object_bytes),elf=pin(target.read_bytes()),
            implementation_sha256=image.implementation_sha256,compiler=self.identity["provenance"],
            compiler_manifest=pin(self.identity_path.read_bytes()))

    def invoke(self,descriptor,weights,extent):
        if (type(descriptor) is not bytes or type(weights) is not bytes or type(extent) is not int
                or max(len(descriptor),len(weights),extent)>65536 or extent<0):
            raise ValueError("bounded immutable inputs and exact output extent required")
        maps,addresses,originals=[],[],[]
        try:
            for body in (descriptor,weights,b"\xa5"*extent):
                size=((len(body)+64+4095)//4096)*4096
                memory=mmap.mmap(-1,size,prot=mmap.PROT_READ|mmap.PROT_WRITE)
                memory[:]=b"\xcc"*size;memory[32:32+len(body)]=body
                maps.append(memory);addresses.append(ctypes.addressof(ctypes.c_ubyte.from_buffer(memory)))
                originals.append(memory[:])
            for index in (0,1):
                if self.libc.mprotect(addresses[index],len(maps[index]),mmap.PROT_READ)!=0:
                    raise RuntimeError("could not protect native read buffer")
            started,cpu=time.monotonic_ns(),time.process_time_ns()
            status=int(self.function(addresses[0]+32,len(descriptor),addresses[1]+32,len(weights),addresses[2]+32,extent))
            self.native_cpu_ns+=time.process_time_ns()-cpu
            self.native_wall_ns+=time.monotonic_ns()-started
            self.calls+=1
            if any(maps[index][:]!=originals[index] for index in (0,1)):
                raise RuntimeError("native read-only input changed")
            if maps[2][:32]+maps[2][32+extent:]!=originals[2][:32]+originals[2][32+extent:]:
                raise RuntimeError("native output canary changed")
            output=maps[2][32:32+extent]
            if status and output!=b"\xa5"*extent:
                raise RuntimeError("native rejection changed output")
            return status,output
        finally:
            for memory in maps:memory.close()
