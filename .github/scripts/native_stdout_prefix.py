"""Read at most 24 original stdout bytes after the full original RUN admission.

This adds observations only.  The caller must separately bind the actual image
before interpreting HIAOBR02 as the native byte-ABI observer's timing header.
"""
import struct


def instrument(module):
    original = module.ResultCapture

    class ResultCaptureWithStdoutPrefix(original):
        def __init__(self, node, result_size):
            super().__init__(node, result_size)
            self.stdout_prefix = bytearray()

        def feed(self, raw):
            before = self.seen
            super().feed(raw)
            if self.header is None:
                return
            begin = 64 + self.header[3]
            end = begin + min(24, self.header[1])
            lo = max(before, begin)
            hi = min(before + len(raw), end)
            if lo < hi:
                self.stdout_prefix.extend(raw[lo - before:hi - before])

        def run(self, driver_pid, outer_deadline):
            details, q, passed = super().run(driver_pid, outer_deadline)
            raw = bytes(self.stdout_prefix)
            observation = {
                "bytes": str(len(raw)), "hex": raw.hex(),
                "full_stdout_pin": details["parts"]["stdout"],
                "full_original_RUN_admission_completed": True,
                "native_image_identity_proved_by_this_extension": False,
            }
            if len(raw) == 24 and raw[:8] == b"HIAOBR02":
                result, elapsed = struct.unpack_from("<2Q", raw, 8)
                observation["HIAOBR02"] = {
                    "native_return_u64": str(result),
                    "reported_native_interval_ns_u64": str(elapsed),
                    "cpu_time_claimed": False,
                    "whole_child_or_phase_time_claimed": False,
                }
            details["stdout_prefix_observation"] = observation
            return details, q, passed

    module.ResultCapture = ResultCaptureWithStdoutPrefix
    return original
