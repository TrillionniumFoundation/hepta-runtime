# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read-only disjoint native input, complete output and canary comparison."""
import ctypes
import hashlib
import mmap
import time


class Native:
    def __init__(self, path, symbol):
        self.library = ctypes.CDLL(str(path))
        self.fn = getattr(self.library, symbol)
        self.fn.argtypes = [ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint64]
        self.fn.restype = ctypes.c_uint64
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
        self.libc.mprotect.restype = ctypes.c_int

    def call(self, wire, expected):
        regions, addresses, originals = [], [], []
        try:
            for body in (wire, b"\xa5"*len(expected)):
                size = ((len(body)+64+mmap.PAGESIZE-1)//mmap.PAGESIZE)*mmap.PAGESIZE
                region = mmap.mmap(-1, size, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS,
                                   prot=mmap.PROT_READ | mmap.PROT_WRITE)
                region[:] = b"\xcc"*size
                region[32:32+len(body)] = body
                regions.append(region)
                addresses.append(ctypes.addressof(ctypes.c_ubyte.from_buffer(region)))
                originals.append(region[:])
            if not (addresses[0]+len(regions[0]) <= addresses[1] or addresses[1]+len(regions[1]) <= addresses[0]):
                raise RuntimeError("overlapping buffers")
            if self.libc.mprotect(addresses[0], len(regions[0]), mmap.PROT_READ) != 0:
                raise RuntimeError("read-only memory protection failed")
            start = time.monotonic_ns()
            status = int(self.fn(addresses[0]+32, len(wire), addresses[1]+32, len(expected)))
            wall = time.monotonic_ns()-start
            expected_region = originals[1][:32]+expected+originals[1][32+len(expected):]
            actual = regions[1][32:32+len(expected)]
            return {"return_u64": status, "abi_high_word": status >> 32,
                    "input_unchanged": regions[0][:] == originals[0],
                    "complete_output_and_canaries_match": regions[1][:] == expected_region,
                    "call_wall_ns": wall, "output_sha256": hashlib.sha256(actual).hexdigest()}
        finally:
            for region in reversed(regions):
                region.close()
