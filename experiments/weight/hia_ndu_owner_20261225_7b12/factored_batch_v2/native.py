# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Eight bounded foreign ranges; qualification only, not a production lease."""
import ctypes
import mmap
import os
from pathlib import Path
import time
from contract import TARGET,STATE_BYTES,TRACE_BYTES,pin

class Kernel:
    def __init__(self,elf,expected):
        path=Path(elf);self.fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
        assert pin(os.pread(self.fd,os.fstat(self.fd).st_size,0))==expected
        self.lib=ctypes.CDLL('/proc/self/fd/'+str(self.fd),mode=os.RTLD_NOW|os.RTLD_LOCAL)
        self.fn=getattr(self.lib,TARGET);self.fn.argtypes=[x for _ in range(8) for x in (ctypes.c_void_p,ctypes.c_uint64)];self.fn.restype=ctypes.c_uint32
        self.libc=ctypes.CDLL(None);self.libc.mprotect.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int];self.libc.mprotect.restype=ctypes.c_int
        self.calls=0;self.attempts=0;self.cpu_ns=0;self.wall_ns=0
    def invoke(self,p,chunks,s):
        raw=(p,*chunks,s,b'\xa5'*STATE_BYTES,b'\xa5'*TRACE_BYTES)
        if len(raw)!=8 or any(type(x) is not bytes or len(x)>65536 for x in raw):raise ValueError('eight bounded immutable byte bodies')
        maps=[];original=[];addresses=[];args=[]
        try:
            for k,body in enumerate(raw):
                size=((len(body)+64+4095)//4096)*4096
                m=mmap.mmap(-1,size,prot=mmap.PROT_READ|mmap.PROT_WRITE);m[:]=b'\xcc'*size;m[32:32+len(body)]=body
                addr=ctypes.addressof(ctypes.c_ubyte.from_buffer(m));maps.append(m);addresses.append(addr);original.append(m[:]);args.extend((addr+32,len(body)))
                if k<6 and self.libc.mprotect(addr,size,mmap.PROT_READ)!=0:raise RuntimeError('input protection failed')
            self.attempts+=1
            wall,cpu=time.monotonic_ns(),time.process_time_ns();rc=int(self.fn(*args));self.cpu_ns+=time.process_time_ns()-cpu;self.wall_ns+=time.monotonic_ns()-wall;self.calls+=1
            for k,m in enumerate(maps):
                if k<6 and m[:]!=original[k]:raise RuntimeError('read-only input modified')
                if m[:32]+m[32+len(raw[k]):]!=original[k][:32]+original[k][32+len(raw[k]):]:raise RuntimeError('range canary modified')
            return rc,bytes(maps[6][32:32+STATE_BYTES]),bytes(maps[7][32:32+TRACE_BYTES])
        finally:
            for m in maps:m.close()
    def close(self):
        if self.fd is not None:os.close(self.fd);self.fd=None
