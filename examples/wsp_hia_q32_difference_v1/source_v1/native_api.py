# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Borrowed-buffer ABI, exact u64 status, create-only qualification records by caller."""
import ctypes
import json
from pathlib import Path
import contract as c
from durable import identity

ABI_ALIAS = 4 << 32

class Guarded:
    def __init__(self,raw,unaligned=False):
        self.offset=17 if unaligned else 16
        self.length=len(raw)
        self.memory=ctypes.create_string_buffer(b"\x6d"*self.offset+raw+b"\xb6"*16,
                                                self.offset+len(raw)+16)
        self.pointer=ctypes.addressof(self.memory)+self.offset
        self.before=self.memory.raw
    def bytes(self):
        return self.memory.raw[self.offset:self.offset+self.length]
    def canaries(self):
        return self.memory.raw[:self.offset]==self.before[:self.offset] and self.memory.raw[-16:]==self.before[-16:]

class NativePlanner:
    def __init__(self,target,binding_sha256,source_seal):
        target=Path(target).resolve(strict=True)
        raw=(target/"BUILD_BINDING.json").read_bytes()
        if c.sha(raw)!=binding_sha256:raise ValueError("exact root-approved build binding required")
        binding=json.loads(raw)
        if (binding.get("schema")!="wsp-hia-q32-difference-build-binding-v1"
            or binding.get("source_seal")!=source_seal or binding.get("compiler_commit")!=c.COMPILER_COMMIT
            or binding.get("entry")!="wspdcq32_f15"):
            raise ValueError("build scope/source/entry mismatch")
        for name,key in (("difference_plan.so","image"),("difference_plan.hepta","core"),("BUILD.json","build_result")):
            if identity((target/name).read_bytes())!=binding[key]:raise ValueError("built artifact differs")
        result=json.loads((target/"BUILD.json").read_bytes())
        if (result["status"]!="BUILT_NOT_QUALIFIED" or result["source_seal"]!=source_seal
            or result["native_calls"]!=0 or not result["namespace_inverse_exact"]
            or not result["build"]["claims"]["direct_machine_code"]
            or result["build"]["claims"]["fallback_used"]
            or result["image"]!=binding["image"]):
            raise ValueError("full retained build chain differs")
        self.binding=binding
        self.library=ctypes.CDLL(str(target/"difference_plan.so"))
        self.entry=getattr(self.library,binding["entry"])
        self.entry.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3
        self.entry.restype=ctypes.c_uint64
        self.calls=0
    def invoke(self,base,request,output_length=512,unaligned=False,alias=None):
        a,b=Guarded(base,unaligned),Guarded(request,unaligned)
        out=Guarded(b"\xa5"*output_length,unaligned)
        output_pointer=a.pointer if alias=="graph" else b.pointer if alias=="box" else out.pointer
        before_a,before_b=a.memory.raw,b.memory.raw
        self.calls+=1
        status=int(self.entry(a.pointer,len(base),b.pointer,len(request),output_pointer,output_length))
        return {"status":status,"output":out.bytes(),"call":self.calls,
                "inputs_unchanged":a.memory.raw==before_a and b.memory.raw==before_b,
                "canaries_unchanged":a.canaries() and b.canaries() and out.canaries()}
