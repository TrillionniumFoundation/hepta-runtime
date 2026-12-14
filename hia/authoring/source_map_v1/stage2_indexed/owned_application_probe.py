#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Observe one development HIA owned-buffer application through its closed ELF ABI.

The helper seals checked ELF bytes, owns three guarded external buffers and
records the call. HIA owns application logic and internal buffer lifetimes.
The ELF retains its explicit closed calloc/free dependency. This observer does
not compile HIA, alter compiler limits or grant production qualification.
"""

if not __debug__:
    raise SystemExit('optimized Python disables required development checks; run without -O/-OO')
import ctypes
import fcntl
import hashlib
import json
import mmap
import os
from pathlib import Path
import resource
import sys
import time
import struct

SHA = lambda raw: hashlib.sha256(raw).hexdigest()
LIBC = ctypes.CDLL(None, use_errno=True)
LIBC.mprotect.argtypes = (ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int)
LIBC.mprotect.restype = ctypes.c_int
LIBC.mmap.argtypes = (ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long)
LIBC.mmap.restype = ctypes.c_void_p
LIBC.munmap.argtypes = (ctypes.c_void_p, ctypes.c_size_t)
LIBC.munmap.restype = ctypes.c_int



def checked_elf(raw):
    def need(ok, message):
        if not ok:
            raise ValueError(message)
    need(len(raw) >= 64 and raw[:7] == b"\x7fELF\x02\x01\x01", "ELF64 little-endian image required")
    kind, machine, version, entry, phoff, shoff, flags, ehsize, phsize, phnum, shsize, shnum, shstr = struct.unpack_from("<HHIQQQIHHHHHH", raw, 16)
    need((kind, machine, version, entry, flags, ehsize, phsize, shsize) == (3,62,1,0,0,64,56,64), "closed linked ELF header differs")
    need(1 <= phnum <= 32 and 1 <= shnum <= 128 and shstr < shnum, "ELF table counts differ")
    need(phoff <= len(raw) and phnum * phsize <= len(raw)-phoff and shoff <= len(raw) and shnum * shsize <= len(raw)-shoff, "ELF tables exceed image")
    loads, dynamic, stack, relro = [], [], [], []
    for i in range(phnum):
        p = struct.unpack_from("<IIQQQQQQ", raw, phoff+i*phsize)
        typ, bits, offset, address, physical, filesz, memsz, align = p
        need(offset <= len(raw) and filesz <= len(raw)-offset and filesz <= memsz, "ELF segment extent differs")
        need(typ != 3 and not (typ == 1 and bits & 2 and bits & 1), "interpreter or writable executable load refused")
        if typ == 1: loads.append(p)
        if typ == 2: dynamic.append(p)
        if typ == 0x6474e551: stack.append(p)
        if typ == 0x6474e552: relro.append(p)
    need(loads and len(dynamic)==1 and len(stack)==1 and not stack[0][1]&1 and len(relro)==1, "ELF segment protections differ")
    def virtual(address, length):
        hits=[p[2]+address-p[3] for p in loads if p[3]<=address and address-p[3]<=p[5] and length<=p[5]-(address-p[3])]
        need(len(hits)==1, "ELF virtual range must name one file-backed load")
        return hits[0]
    tags={};p=dynamic[0];ended=False
    need(p[5]%16==0, "unaligned dynamic table")
    for i in range(p[5]//16):
        tag,value=struct.unpack_from("<qQ",raw,p[2]+i*16)
        if tag==0:
            ended=True
            break
        tags.setdefault(tag,[]).append(value)
    need(ended and all(tag not in tags for tag in (12,13,15,25,26,29,32,35,36,37)), "initializers, search paths or unsupported relocations refused")
    need(all(len(tags.get(tag,[]))==1 for tag in (5,6,10,11)), "exact symbol/string tables required")
    size=tags[10][0]
    need(size<=65536 and tags[11][0]==24,"dynamic table bounds")
    start=virtual(tags[5][0],size);strings=raw[start:start+size]
    def name(offset):
        need(offset<len(strings),"dynamic name exceeds string table")
        end=strings.find(b"\0",offset)
        need(end>=0,"unterminated dynamic name")
        return strings[offset:end].decode("ascii")
    needed=[name(v) for v in tags.get(1,[])]
    need(needed in ([],["libc.so.6"]),"only the closed allocator dependency is allowed")
    need(22 not in tags and (24 in tags or any(v&8 for v in tags.get(30,[])) or any(v&1 for v in tags.get(0x6ffffffb,[]))),"text relocation or lazy binding refused")
    sections=[struct.unpack_from("<IIQQQQIIQQ",raw,shoff+i*shsize) for i in range(shnum)]
    dynsym=[s for s in sections if s[1]==11]
    need(len(dynsym)==1,"one dynamic symbol table required")
    s=dynsym[0]
    need(s[3]==tags[6][0] and s[4]==virtual(s[3],s[5]) and s[5]%24==0 and s[9]==24 and s[5]//24<=128,"dynamic symbol table differs")
    imports=[];exports=[]
    for i in range(s[5]//24):
        sym=struct.unpack_from("<IBBHQQ",raw,s[4]+i*24)
        if i==0:
            need(sym==(0,0,0,0,0,0),"null symbol differs")
            continue
        text=name(sym[0])
        (imports if sym[3]==0 else exports).append(text)
    need(set(imports)<={"calloc","free"} and len(imports)==len(set(imports)) and exports==["f0"],"dynamic symbols leave the closed allocator ABI")
    need(bool(imports)==bool(needed),"allocator dependency accounting differs")
    return {"format":"ELF64-x86-64-ET_DYN","needed":needed,"undefined_symbols":sorted(imports),"exported_symbols":exports,
            "no_interpreter":True,"no_writable_executable_load":True,"nonexecutable_stack":True,
            "bind_now":True,"relro_segment":True,"no_initializers_or_search_path":True}


class Buffer:
    def __init__(self, size, fill=0):
        assert type(size) is int and 0 <= size <= 64 << 20
        self.size = size
        page = mmap.PAGESIZE
        self.usable = (size + page - 1) // page * page
        self.mapping = mmap.mmap(-1, self.usable + 2 * page, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
        self.base = ctypes.addressof(ctypes.c_char.from_buffer(self.mapping))
        assert LIBC.mprotect(self.base, page, 0) == 0
        assert LIBC.mprotect(self.base + page + self.usable, page, 0) == 0
        self.address = self.base + page + self.usable - size
        if size:
            ctypes.memset(self.address, fill, size)

    def read(self):
        return ctypes.string_at(self.address, self.size)

    def readonly(self):
        if self.usable:
            assert LIBC.mprotect(self.base + mmap.PAGESIZE, self.usable, mmap.PROT_READ) == 0

    def close(self):
        self.mapping.close()


def main():
    assert sys.flags.isolated and sys.dont_write_bytecode
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    LIBC.prctl.argtypes = (ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong)
    LIBC.prctl.restype = ctypes.c_int
    assert LIBC.prctl(4, 0, 0, 0, 0) == 0 and LIBC.prctl(3, 0, 0, 0, 0) == 0
    resource.setrlimit(resource.RLIMIT_AS, (384 << 20, 384 << 20))
    resource.setrlimit(resource.RLIMIT_STACK, (8 << 20, 8 << 20))
    resource.setrlimit(resource.RLIMIT_CPU, (10, 10))
    request = json.loads(Path(sys.argv[1]).read_bytes())
    assert request['format'] == 'linked-x86-64-owned-application-v1'
    source_path, image_path = Path(request['source']), Path(request['image'])
    source, image = source_path.read_bytes(), image_path.read_bytes()
    assert SHA(source) == request['source_sha256'] and SHA(image) == request['image_sha256']
    assert len(source) <= 64 << 20 and 0 < len(image) <= 4 << 20
    capacity, workspace_size = request['capacity'], request['workspace_size']
    assert type(capacity) is int and 0 <= capacity <= (1 << 20) + 32
    assert type(workspace_size) is int and 0 <= workspace_size <= 256
    closed_contract = checked_elf(image)
    source_buffer = Buffer(len(source))
    output_buffer = Buffer(capacity, 0xa5)
    work_buffer = Buffer(workspace_size, 0x5a)
    if source:
        ctypes.memmove(source_buffer.address, source, len(source))
    source_buffer.readonly()
    descriptor = os.memfd_create('hia-source-map-indexed-stage2-development', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    image_address = None
    entry = None
    library = None
    try:
        cursor = 0
        while cursor < len(image):
            count = os.write(descriptor, image[cursor:])
            assert count > 0
            cursor += count
        seals = 0x0008 | 0x0004 | 0x0002 | 0x0001
        fcntl.fcntl(descriptor, 1033, seals)
        assert fcntl.fcntl(descriptor, 1034) & seals == seals
        library = ctypes.CDLL('/proc/self/fd/' + str(descriptor), mode=os.RTLD_LOCAL | os.RTLD_NOW)
        entry = library.f0
        entry.argtypes = [ctypes.c_void_p, ctypes.c_uint64] * 3
        entry.restype = ctypes.c_uint64
        started = time.monotonic_ns()
        code = entry(source_buffer.address, len(source), output_buffer.address, capacity, work_buffer.address, workspace_size)
        elapsed = time.monotonic_ns() - started
        assert 0 <= code <= 0xffffffff
        output, workspace = output_buffer.read(), work_buffer.read()
        assert source_buffer.read() == source
        assert source_path.read_bytes() == source and image_path.read_bytes() == image
        assert os.pread(descriptor, len(image), 0) == image
        Path(request['output']).write_bytes(output)
        Path(request['workspace']).write_bytes(workspace)
        result = {'schema': 'hepta.runtime.owned-application-observation.v1', 'status': 'returned',
                  'abi_status': 0, 'core_u32': code, 'result_u64': code, 'input_bytes': len(source),
                  'input_sha256': SHA(source), 'artifact_sha256': SHA(image),
                  'output_sha256': SHA(output), 'workspace_sha256': SHA(workspace),
                  'native_elapsed_ns': elapsed, 'source_unchanged': True,
                  'forbidden_compiler_modules_loaded': [], 'runner_sha256': SHA(Path(__file__).read_bytes()),
                  'sealed_elf_bytes': True, 'elf': closed_contract, 'readonly_source': True,
                  'libc_allocator_dependency': bool(closed_contract['needed']),
                  'allocation_implementation': 'HIA-emitted closed calloc/free imports',
                  'inaccessible_buffer_boundary_pages': True,
                  'profile': {'kind': 'owned-application-development-observer', 'maximum_source_bytes': 64 << 20,
                              'maximum_output_bytes': (1 << 20) + 32, 'maximum_workspace_bytes': 256,
                              'address_bytes': 384 << 20, 'cpu_seconds': 10},
                  'compiler_qualification_granted': False, 'production_loader_admitted': False}
        assert not any(name == 'hepta' or name.startswith('hepta.') or name.startswith('tools.') for name in sys.modules)
        print(json.dumps(result, sort_keys=True), flush=True)
    finally:
        entry = None
        if image_address not in (None, ctypes.c_void_p(-1).value):
            assert LIBC.munmap(image_address, len(image)) == 0
        os.close(descriptor)
        source_buffer.close()
        output_buffer.close()
        work_buffer.close()


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()

