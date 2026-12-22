"""Reviewed v9 borrowed-byte ABI caller; expected bytes are frozen external input."""
import ctypes
import mmap
import os
import struct
import time

from qualification_io import encode, identity, need, sha

TARGET = "hia_b49_scalar_interval_v1"


class NativeIntervals:
    def __init__(self, artifact, authority, io, counts):
        need(authority == {"native_load_authorized": True,
                           "basis": "explicit_reviewed_operator_event", "max_calls": 37},
             "explicit reviewed native-load authority")
        need(ctypes.sizeof(ctypes.c_void_p) == ctypes.sizeof(ctypes.c_long) ==
             ctypes.sizeof(ctypes.c_size_t) == 8 and mmap.PAGESIZE == 4096, "LP64/page ABI")
        self.io, self.counts, self.fd, self.calls, self.pending = io, counts, -1, 0, None
        io.read(artifact)
        self.fd = os.open(artifact["path"], os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            raw, before = io.read_fd(self.fd, artifact)
            io.event("before_native_load", artifact=artifact, authority=authority)
            counts["load_intents"] += 1
            self.library = ctypes.CDLL("/proc/self/fd/%d" % self.fd, mode=os.RTLD_NOW | os.RTLD_LOCAL)
            counts["load_returns"] += 1
            need(identity(os.fstat(self.fd)) == identity(before), "stable loaded artifact fd")
            self.function = getattr(self.library, TARGET)
            self.function.argtypes = [ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint64]
            # Observe the whole return register, including its required zero high half.
            self.function.restype = ctypes.c_uint64
            self.libc = ctypes.CDLL(None)
            self.libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
            self.libc.mprotect.restype = ctypes.c_int
            io.put("NATIVE_LOAD.json", encode({"artifact": artifact, "loaded_bytes_sha256": sha(raw),
                "entrypoint": TARGET, "ABI": "SysV AMD64 (read_ptr,u64,write_ptr,u64)->u32",
                "observed_return_register_bits": 64, "authority": authority,
                "backend_refinement_proved": False, "live_v8_export": False}))
        except BaseException:
            os.close(self.fd)
            self.fd = -1
            raise

    def call(self, case, input_pin, expected_pin):
        need(case["ordinal"] == self.calls < 37, "fixed case order and call cap")
        wire, expected = self.io.read(input_pin), self.io.read(expected_pin)
        need(0 < len(wire) <= 1 << 20 and 64 <= len(expected) <= 1 << 20 and
             len(expected) == case["output_bytes"], "bounded frozen borrowed buffers")
        maps, addresses, before_pages = [], [], []
        ordinal = self.calls
        try:
            for body in (wire, b"\xa5" * len(expected)):
                size = ((len(body) + 64 + 4095)//4096)*4096
                mm = mmap.mmap(-1, size, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS,
                               prot=mmap.PROT_READ | mmap.PROT_WRITE)
                maps.append(mm)
                self.counts["mmap_created"] += 1
                mm[:] = b"\xcc" * size
                mm[32:32+len(body)] = body
                addresses.append(ctypes.addressof(ctypes.c_ubyte.from_buffer(mm)))
                before_pages.append(mm[:])
            need(addresses[0]+len(maps[0]) <= addresses[1] or
                 addresses[1]+len(maps[1]) <= addresses[0], "nonoverlapping live mappings")
            need(self.libc.mprotect(addresses[0], len(maps[0]), mmap.PROT_READ) == 0,
                 "read-only input mapping")
            self.counts["input_readonly"] += 1
            self.io.put("%02d.INPUT_BEFORE.page" % ordinal, before_pages[0])
            self.io.put("%02d.OUTPUT_BEFORE.page" % ordinal, before_pages[1])
            self.pending = {"ordinal": ordinal, "name": case["name"], "returned": False}
            self.io.event("before_native", case=case, input=input_pin, expected=expected_pin)
            self.counts["native_intents"] += 1
            self.calls += 1
            cpu0, wall0 = time.process_time_ns(), time.monotonic_ns()
            returned = int(self.function(addresses[0]+32, len(wire), addresses[1]+32, len(expected)))
            cpu_ns, wall_ns = time.process_time_ns()-cpu0, time.monotonic_ns()-wall0
            self.counts["native_returns"] += 1
            self.pending["returned"] = True
            after_in, after_out = maps[0][:], maps[1][:]
            self.io.put("%02d.INPUT_AFTER.page" % ordinal, after_in)
            self.io.put("%02d.OUTPUT_AFTER.page" % ordinal, after_out)
            desired = before_pages[1][:32] + expected + before_pages[1][32+len(expected):]
            record = {"ordinal": ordinal, "name": case["name"], "kind": case["kind"],
                      "expected_status": case["status"], "returned_u64": returned,
                      "return_high32": returned >> 32, "input_bytes": len(wire),
                      "output_bytes": len(expected), "whole_input_unchanged": after_in == before_pages[0],
                      "whole_output_equals_expected": after_out == desired,
                      "output_body_sha256": sha(after_out[32:32+len(expected)]),
                      "native_CPU_ns": cpu_ns, "native_wall_ns": wall_ns}
            if returned == 0:
                h = struct.unpack_from("<8Q", after_out, 32)
                record["header"] = {"magic_hex": h[0].to_bytes(8, "little").hex(), "version": h[1],
                    "records": h[2], "nonempty": h[3], "empty": h[4],
                    "first_empty": None if h[5] == (1 << 64)-1 else h[5],
                    "record_bytes": h[6], "complete": h[7]}
                if case["kind"] == "actual":
                    record["native_intervals"] = self.io.put("%02d.NATIVE_INTERVALS.words" % ordinal,
                                                            after_out[96:32+len(expected)])
            record["passed"] = (returned == case["status"] and record["return_high32"] == 0 and
                                record["whole_input_unchanged"] and record["whole_output_equals_expected"])
            self.io.put("%02d.CALL.json" % ordinal, encode(record))
            self.io.event("after_native", ordinal_in_cases=ordinal, passed=record["passed"])
            need(record["passed"], "exact native/frozen-reference/canary comparison " + case["name"])
            self.pending = None
            return record
        finally:
            for mm in reversed(maps):
                mm.close()
                self.counts["mmap_closed"] += 1

    def close(self):
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1
