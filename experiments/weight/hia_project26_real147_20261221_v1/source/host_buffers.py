"""Three independent live pages for one synchronous borrowed-byte call.

No allocations, mprotect calls, fixture construction, or target calls at import.
Complete pages, including every byte outside the declared bodies, are retained.
"""
from __future__ import annotations
import ctypes
import mmap
import os
import struct

PAGE = 4096
OFFSET = 32
FRAME_MAGIC = 0x0031463632504648  # b'HFP26F1\0'
FRAME_BYTES = 64 + 3 * PAGE


class HostBuffers:
    def __init__(self, need):
        self.need = need
        need(mmap.PAGESIZE == PAGE, "frozen page size")
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.protect = self.libc.mprotect
        self.protect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
        self.protect.restype = ctypes.c_int
        self.allocations = 0
        self.readonly_intents = 0
        self.readonly_returns = 0
        self.closed_mappings = 0
        self.close_errors = []

    def case(self, ordinal, wire, output_bytes, work_bytes):
        return BufferCase(self, ordinal, wire, output_bytes, work_bytes)

    def counts(self):
        return {"allocations": self.allocations,
                "readonly_intents": self.readonly_intents,
                "readonly_returns": self.readonly_returns,
                "closed_mappings": self.closed_mappings,
                "close_errors": list(self.close_errors)}


class BufferCase:
    def __init__(self, owner, ordinal, wire, output_bytes, work_bytes):
        self.owner = owner
        self.need = owner.need
        self.need(type(wire) is bytes and type(ordinal) is int and 0 <= ordinal < 9093,
                  "one fixed real projection and raw input")
        self.lengths = (len(wire), output_bytes, work_bytes)
        self.need(all(type(v) is int and 0 <= v <= 1040 for v in self.lengths),
                  "bounded live body lengths")
        self.ordinal = ordinal
        self.maps = []
        self.addresses = []
        self.closed = False
        try:
            for body in (wire, b"\xa5" * output_bytes, b"\x5a" * work_bytes):
                mm = mmap.mmap(-1, PAGE, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS,
                               prot=mmap.PROT_READ | mmap.PROT_WRITE)
                self.maps.append(mm)
                owner.allocations += 1
                mm[:] = b"\xcc" * PAGE
                mm[OFFSET:OFFSET + len(body)] = body
                address = ctypes.addressof(ctypes.c_ubyte.from_buffer(mm))
                self.addresses.append(address)
            self.need(all(a + PAGE <= b or b + PAGE <= a
                          for i, a in enumerate(self.addresses)
                          for b in self.addresses[i + 1:]), "disjoint live mappings")
            self.original_pages = tuple(mm[:] for mm in self.maps)
            owner.readonly_intents += 1
            result = owner.protect(self.addresses[0], PAGE, mmap.PROT_READ)
            owner.readonly_returns += 1
            self.need(result == 0, "read-only input mprotect: errno=" + str(ctypes.get_errno()))
            self.argv = tuple(v for a, n in zip(self.addresses, self.lengths)
                              for v in (a + OFFSET, n))
        except BaseException:
            self.close(raise_errors=False)
            raise

    def frame(self, pages):
        self.need(len(pages) == 3 and all(type(p) is bytes and len(p) == PAGE for p in pages),
                  "three complete raw pages")
        header = struct.pack("<8Q", FRAME_MAGIC, self.ordinal, *self.lengths, PAGE, OFFSET, 0)
        return header + b"".join(pages)

    def original_frame(self):
        return self.frame(self.original_pages)

    def expected_frame(self, reference):
        pages = [bytearray(p) for p in self.original_pages]
        for index, key in ((1, "output"), (2, "workspace")):
            value = reference[key]
            if value is not None:
                self.need(type(value) is bytes and len(value) == self.lengths[index],
                          "complete reference body length")
                pages[index][OFFSET:OFFSET + len(value)] = value
        return self.frame(tuple(bytes(p) for p in pages))

    def actual_frame(self):
        self.need(not self.closed, "live pages before readback")
        return self.frame(tuple(mm[:] for mm in self.maps))

    def close(self, *, raise_errors=True):
        if self.closed:
            return
        errors = []
        for mm in reversed(self.maps):
            try:
                mm.close()
                self.owner.closed_mappings += 1
            except BaseException as exc:
                errors.append({"case_ordinal": self.ordinal,
                               "type": type(exc).__name__, "message": str(exc)[:1000]})
        self.closed = True
        self.owner.close_errors.extend(errors)
        if raise_errors:
            self.need(not errors, "all own mappings closed")

    def __enter__(self):
        return self

    def __exit__(self, kind, value, tb):
        self.close(raise_errors=kind is None)
        return False
