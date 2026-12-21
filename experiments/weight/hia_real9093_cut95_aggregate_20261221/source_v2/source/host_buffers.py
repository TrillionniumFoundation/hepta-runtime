"""Owned complete mappings; no allocation, protection or target call at import."""
import ctypes
import mmap
import struct

PAGE = 4096
OFFSET = 64
FRAME_MAGIC = 0x3146343041474D48
FRAME_HEADER = 128
MAX_FRAME = 28800


class HostBuffers:
    def __init__(self, need, libc):
        self.need = need
        need(mmap.PAGESIZE == PAGE, "frozen page size")
        self.protect = libc.mprotect
        self.protect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
        self.protect.restype = ctypes.c_int
        self.allocations = self.readonly_intents = self.readonly_returns = 0
        self.closed_mappings = 0
        self.close_errors = []

    def case(self, ordinal, entry, wire, output_bytes, work_bytes):
        return BufferCase(self, ordinal, entry, wire, output_bytes, work_bytes)

    def counts(self):
        return {"allocations": self.allocations,
                "readonly_intents": self.readonly_intents,
                "readonly_returns": self.readonly_returns,
                "closed_mappings": self.closed_mappings,
                "close_errors": list(self.close_errors)}


class BufferCase:
    def __init__(self, owner, ordinal, entry, wire, output_bytes, work_bytes):
        self.owner = owner
        self.need = owner.need
        self.need(type(ordinal) is int and 0 <= ordinal < 9188 and
                  entry in ("cut", "aggregate") and type(wire) is bytes,
                  "one fixed case axis")
        self.entry_id = 0 if entry == "cut" else 1
        self.ordinal = ordinal
        self.lengths = (len(wire), output_bytes, work_bytes)
        caps = (64, 544, 1040) if entry == "cut" else (10272, 10400, 128)
        self.need(all(type(n) is int and 0 <= n <= cap
                      for n, cap in zip(self.lengths, caps)), "bounded live body lengths")
        self.map_lengths = tuple(((n + 2 * OFFSET + PAGE - 1) // PAGE) * PAGE
                                 for n in self.lengths)
        self.need(FRAME_HEADER + sum(self.map_lengths) <= MAX_FRAME, "full frame bound")
        self.maps = []
        self.addresses = []
        self.closed = False
        try:
            for n, body in zip(self.map_lengths,
                               (wire, b"\xa5" * output_bytes, b"\x5a" * work_bytes)):
                mm = mmap.mmap(-1, n, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS,
                               prot=mmap.PROT_READ | mmap.PROT_WRITE)
                self.maps.append(mm)
                owner.allocations += 1
                mm[:] = b"\xcc" * n
                mm[OFFSET:OFFSET + len(body)] = body
                self.addresses.append(ctypes.addressof(ctypes.c_ubyte.from_buffer(mm)))
            self.need(all(a + na <= b or b + nb <= a
                          for i, (a, na) in enumerate(zip(self.addresses, self.map_lengths))
                          for b, nb in list(zip(self.addresses, self.map_lengths))[i + 1:]),
                      "independently owned nonaliasing live ranges")
            self.original_pages = tuple(mm[:] for mm in self.maps)
            owner.readonly_intents += 1
            status = owner.protect(self.addresses[0], self.map_lengths[0], mmap.PROT_READ)
            owner.readonly_returns += 1
            self.need(status == 0, "readonly input; errno=" + str(ctypes.get_errno()))
            self.argv = tuple(v for a, n in zip(self.addresses, self.lengths)
                              for v in (a + OFFSET, n))
        except BaseException:
            self.close(raise_errors=False)
            raise

    def frame(self, pages):
        self.need(len(pages) == 3 and
                  all(type(p) is bytes and len(p) == n
                      for p, n in zip(pages, self.map_lengths)), "complete live mapping bytes")
        header = struct.pack("<16Q", FRAME_MAGIC, 1, self.ordinal, self.entry_id,
                             *self.lengths, *self.map_lengths, OFFSET, 0, 0, 0, 0, 0)
        return header + b"".join(pages)

    def original_frame(self):
        return self.frame(self.original_pages)

    def expected_frame(self, output, workspace):
        pages = [bytearray(p) for p in self.original_pages]
        for index, body in ((1, output), (2, workspace)):
            self.need(type(body) is bytes and len(body) == self.lengths[index],
                      "complete reference output and workspace")
            pages[index][OFFSET:OFFSET + len(body)] = body
        return self.frame(tuple(bytes(p) for p in pages))

    def actual_frame(self):
        self.need(not self.closed, "live pages before close")
        return self.frame(tuple(mm[:] for mm in self.maps))

    def close(self, *, raise_errors=True):
        if self.closed:
            return
        errors = []
        for mm in reversed(self.maps):
            try:
                mm.close()
                self.owner.closed_mappings += 1
            except BaseException as error:
                errors.append({"ordinal": self.ordinal, "error": repr(error)[:1000]})
        self.closed = True
        self.owner.close_errors.extend(errors)
        if raise_errors:
            self.need(not errors, "all owned mappings closed")

    def __enter__(self):
        return self

    def __exit__(self, kind, value, tb):
        self.close(raise_errors=kind is None)
        return False
