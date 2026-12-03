"""Actual streaming controls for the observational stdout-prefix extension."""
import copy
import struct
import unittest
from unittest import mock

import hia_cold_journal_diagnostic as d
import test_hia_cold_journal_diagnostic as original_tests
import native_stdout_prefix as extension


class NativeStdoutPrefixControls(unittest.TestCase):
    def instrumented(self, fixture, **kwargs):
        previous = extension.instrument(d)
        try:
            return fixture.parse(**kwargs)
        finally:
            d.ResultCapture = previous

    def test_every_boundary_preserves_complete_original_report_projection(self):
        outputs = [b"", b"HIAOBR02" + bytes(15), b"wronghead" + bytes(128),
                   b"HIAOBR02" + struct.pack("<2Q", (1 << 64) - 1, (1 << 63) + 19),
                   b"HIAOBR02" + struct.pack("<2Q", 42, 735) + bytes(range(256))*9]
        for mode in (0, 1):
            for split in (1, 7, 63, 64, 127, 65504):
                for stdout in outputs:
                    with self.subTest(mode=mode, split=split, stdout_bytes=len(stdout)):
                        f = original_tests.Fixture().base().run(
                            args=(1, 2, 20, 0, mode), stdout=stdout, stderr=b"stderr boundary")
                        old = f.parse(split=split, mode=2)
                        new = self.instrumented(f, split=split, mode=2)
                        projected = copy.deepcopy(new)
                        obs = projected["run_custody"][0].pop("stdout_prefix_observation")
                        self.assertEqual(old, projected)
                        self.assertEqual(bytes.fromhex(obs["hex"]), stdout[:24])
                        self.assertEqual(obs["bytes"], str(min(len(stdout), 24)))
                        self.assertEqual(obs["full_stdout_pin"], old["run_custody"][0]["parts"]["stdout"])
                        if len(stdout) >= 24 and stdout[:8] == b"HIAOBR02":
                            value, elapsed = struct.unpack_from("<2Q", stdout, 8)
                            self.assertEqual(obs["HIAOBR02"]["native_return_u64"], str(value))
                            self.assertEqual(obs["HIAOBR02"]["reported_native_interval_ns_u64"], str(elapsed))
                        else:
                            self.assertNotIn("HIAOBR02", obs)

    def test_bad_request_retains_original_refusal_and_never_emits_observation(self):
        f = original_tests.Fixture().base().run(
            stdout=b"HIAOBR02" + struct.pack("<2Q", 1, 2), request_override=b"invalid")
        with self.assertRaises(d.InvalidJournal):
            f.parse()
        with self.assertRaises(d.InvalidJournal):
            self.instrumented(f)

    def test_partial_complete_header_does_not_publish_a_complete_RUN(self):
        f = original_tests.Fixture().base().run(stdout=b"HIAOBR02"+struct.pack("<2Q", 1, 2)+bytes(30))
        raw = original_tests.encode(f.logical[:-19], split=7, mode=1)
        old = f.parse(raw=raw)
        new = self.instrumented(f, raw=raw)
        self.assertEqual(old, new)
        self.assertFalse(new["all_plan_records_and_physical_frames_complete"])
        self.assertEqual(new["run_custody"], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
