#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Execute one compiled HIA application image with guarded application buffers.

This is a development observer for application data up to sixty-four MiB. It does
not compile HIA, admit a compiler, alter the one-MiB compiler profile, install a
runtime or execute an operating-system operation on behalf of a tool request.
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

SHA = lambda raw: hashlib.sha256(raw).hexdigest()
LIBC = ctypes.CDLL(None, use_errno=True)
LIBC.mprotect.argtypes = (ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int)
LIBC.mprotect.restype = ctypes.c_int
LIBC.mmap.argtypes = (ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long)
LIBC.mmap.restype = ctypes.c_void_p
LIBC.munmap.argtypes = (ctypes.c_void_p, ctypes.c_size_t)
LIBC.munmap.restype = ctypes.c_int


class Buffer:
    def __init__(self, size, fill=0):
        assert 0 <= size <= (64 << 20) + 512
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
    resource.setrlimit(resource.RLIMIT_AS, (768 << 20, 768 << 20))
    resource.setrlimit(resource.RLIMIT_STACK, (8 << 20, 8 << 20))
    resource.setrlimit(resource.RLIMIT_CPU, (10, 10))
    request = json.loads(Path(sys.argv[1]).read_bytes())
    assert request['format'] == 'flat-x86-64-worker-json-v1'
    source_path, image_path = Path(request['source']), Path(request['image'])
    source, image = source_path.read_bytes(), image_path.read_bytes()
    assert SHA(source) == request['source_sha256'] and SHA(image) == request['image_sha256']
    assert len(source) <= 64 << 20 and 0 < len(image) <= 4 << 20
    capacity, workspace_size = request['capacity'], request['workspace_size']
    assert 0 <= capacity <= (64 << 20) + 128 and 0 <= workspace_size <= (64 << 20) + 512
    source_buffer = Buffer(len(source))
    output_buffer = Buffer(capacity, 0xa5)
    work_buffer = Buffer(workspace_size, 0x5a)
    if source:
        ctypes.memmove(source_buffer.address, source, len(source))
    source_buffer.readonly()
    descriptor = os.memfd_create('hia-worker-request-json-development', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    image_address = None
    entry = None
    try:
        cursor = 0
        while cursor < len(image):
            count = os.write(descriptor, image[cursor:])
            assert count > 0
            cursor += count
        seals = 0x0008 | 0x0004 | 0x0002 | 0x0001
        fcntl.fcntl(descriptor, 1033, seals)
        assert fcntl.fcntl(descriptor, 1034) & seals == seals
        image_address = LIBC.mmap(None, len(image), mmap.PROT_READ | mmap.PROT_EXEC, mmap.MAP_PRIVATE, descriptor, 0)
        assert image_address not in (None, ctypes.c_void_p(-1).value)
        entry = ctypes.CFUNCTYPE(ctypes.c_uint64, *([ctypes.c_void_p, ctypes.c_uint64] * 3))(image_address)
        started = time.monotonic_ns()
        code = entry(source_buffer.address, len(source), output_buffer.address, capacity, work_buffer.address, workspace_size)
        elapsed = time.monotonic_ns() - started
        assert 0 <= code <= 0xffffffff
        output, workspace = output_buffer.read(), work_buffer.read()
        assert source_buffer.read() == source
        assert source_path.read_bytes() == source and image_path.read_bytes() == image
        Path(request['output']).write_bytes(output)
        Path(request['workspace']).write_bytes(workspace)
        result = {'schema': 'hepta.runtime.application-guarded-observation.v1', 'status': 'returned',
                  'abi_status': 0, 'core_u32': code, 'result_u64': code, 'input_bytes': len(source),
                  'input_sha256': SHA(source), 'artifact_sha256': SHA(image),
                  'output_sha256': SHA(output), 'workspace_sha256': SHA(workspace),
                  'native_elapsed_ns': elapsed, 'source_unchanged': True,
                  'forbidden_compiler_modules_loaded': [], 'runner_sha256': SHA(Path(__file__).read_bytes()),
                  'sealed_read_execute_image': True, 'readonly_source': True,
                  'inaccessible_buffer_boundary_pages': True,
                  'profile': {'kind': 'worker-request-json-diagnostic', 'maximum_source_bytes': 64 << 20,
                              'maximum_output_bytes': (64 << 20) + 128, 'maximum_workspace_bytes': (64 << 20) + 512,
                              'address_bytes': 768 << 20, 'cpu_seconds': 10},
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
