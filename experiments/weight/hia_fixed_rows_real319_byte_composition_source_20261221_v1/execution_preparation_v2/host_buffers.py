"""Three disjoint complete mappings: two immutable inputs and one output."""
import ctypes
import mmap
import struct

PAGE = 4096
OFFSET = 32
FRAME_MAGIC = 0x3146525746494148
MAX_BODY = 1 << 20


class HostBuffers:
    def __init__(self, need, libc):
        self.need = need
        need(mmap.PAGESIZE == PAGE, "fixed4096 platform pages")
        self.protect = libc.mprotect
        self.protect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
        self.protect.restype = ctypes.c_int
        self.allocations = self.readonly_intents = self.readonly_returns = 0
        self.closed = 0
        self.close_errors = []

    def case(self, ordinal, wire, trusted, output_bytes):
        return Case(self, ordinal, wire, trusted, output_bytes)

    def counts(self):
        return {"allocations":self.allocations, "readonly_intents":self.readonly_intents,
                "readonly_returns":self.readonly_returns, "closed":self.closed,
                "close_errors":list(self.close_errors)}


class Case:
    def __init__(self, owner, ordinal, wire, trusted, output_bytes):
        self.owner, self.need = owner, owner.need
        self.need(0 <= ordinal < 36 and type(wire) is bytes and type(trusted) is bytes,
                  "one fixed case")
        self.ordinal = ordinal
        self.lengths = (len(wire), len(trusted), output_bytes)
        self.need(all(type(n) is int and 0 <= n <= MAX_BODY for n in self.lengths),
                  "bounded declared lengths")
        self.sizes = tuple(((n + 2 * OFFSET + PAGE - 1) // PAGE) * PAGE for n in self.lengths)
        self.maps, self.addresses = [], []
        self.is_closed = False
        try:
            for body, size in zip((wire, trusted, b"\xa5" * output_bytes), self.sizes):
                mm = mmap.mmap(-1, size, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS,
                               prot=mmap.PROT_READ | mmap.PROT_WRITE)
                self.maps.append(mm)
                owner.allocations += 1
                mm[:] = b"\xcc" * size
                mm[OFFSET:OFFSET + len(body)] = body
                self.addresses.append(ctypes.addressof(ctypes.c_ubyte.from_buffer(mm)))
            ranges = list(zip(self.addresses, self.sizes))
            self.need(all(a + n <= b or b + m <= a
                          for i, (a, n) in enumerate(ranges)
                          for b, m in ranges[i + 1:]), "three independent live mappings")
            self.original = tuple(mm[:] for mm in self.maps)
            for index in (0, 1):
                owner.readonly_intents += 1
                status = owner.protect(self.addresses[index], self.sizes[index], mmap.PROT_READ)
                owner.readonly_returns += 1
                self.need(status == 0, "normal read-only input protection")
            self.argv = tuple(x for address, n in zip(self.addresses, self.lengths)
                              for x in (address + OFFSET, n))
        except BaseException:
            self.close(False)
            raise

    def frame(self, pages):
        self.need(len(pages) == 3 and all(type(p) is bytes and len(p) == n
                                       for p, n in zip(pages, self.sizes)), "complete mappings")
        return struct.pack("<8Q", FRAME_MAGIC, self.ordinal, *self.lengths, *self.sizes) + b"".join(pages)

    def initial_frame(self):
        return self.frame(self.original)

    def expected_frame(self, output):
        self.need(type(output) is bytes and len(output) == self.lengths[2], "complete reference output")
        pages = list(self.original)
        changed = bytearray(pages[2])
        changed[OFFSET:OFFSET + len(output)] = output
        pages[2] = bytes(changed)
        return self.frame(tuple(pages))

    def actual_frame(self):
        self.need(not self.is_closed, "read current complete native pages")
        return self.frame(tuple(mm[:] for mm in self.maps))

    def close(self, raise_errors=True):
        if self.is_closed:
            return
        errors = []
        for mm in reversed(self.maps):
            try:
                mm.close()
                self.owner.closed += 1
            except BaseException as exc:
                errors.append({"ordinal":self.ordinal, "error":repr(exc)})
        self.is_closed = True
        self.owner.close_errors.extend(errors)
        if raise_errors:
            self.need(not errors, "every private mapping closed")

    def __enter__(self):
        return self

    def __exit__(self, kind, value, tb):
        self.close(kind is None)
        return False
