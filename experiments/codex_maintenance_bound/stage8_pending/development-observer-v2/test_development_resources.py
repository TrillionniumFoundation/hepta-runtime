#!/usr/bin/env python3
"""Strict address-space line controls, including the actual padded kernel line."""
from __future__ import annotations
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location(
    "tested_development_resources", Path(__file__).with_name("development_resources.py"))
resources = importlib.util.module_from_spec(spec)
spec.loader.exec_module(resources)

class KernelLimitsLine(unittest.TestCase):
    def test_actual_kernel_padding_retained(self):
        line = "Max address space         unlimited            unlimited            bytes     "
        self.assertEqual(resources.parse_address_space_line(line),
                         {"soft": -1, "hard": -1, "raw_line": line})

    def test_finite_zero_and_inherited_unlimited(self):
        cases = [
            ("Max address space 17179869184 17179869184 bytes", 17179869184, 17179869184),
            ("Max address space 0 unlimited bytes", 0, -1),
            ("Max address space\t1024\t2048\tbytes\t", 1024, 2048),
            ("Max address space 18446744073709551615 unlimited bytes", (1 << 64) - 1, -1),
        ]
        for line, soft, hard in cases:
            with self.subTest(line=line):
                self.assertEqual(resources.parse_address_space_line(line),
                                 {"soft": soft, "hard": hard, "raw_line": line})

    def test_changed_authority_or_numeric_interpretation_is_refused(self):
        rejected = [
            "Max data size unlimited unlimited bytes",
            " Max address space unlimited unlimited bytes",
            "Max address space unlimited bytes",
            "Max address space unlimited unlimited",
            "Max address space unlimited unlimited kB",
            "Max address space unlimited unlimited bytes extra",
            "Max address space unlimited unlimited bytes\n",
            "Max address space unlimited unlimited bytes\r",
            "Max address space unlimited\nunlimited bytes",
            "Max address space -1 unlimited bytes",
            "Max address space 1.0 unlimited bytes",
            "Max address space True unlimited bytes",
            "Max address space inf unlimited bytes",
            "Max address space NaN unlimited bytes",
            "Max address space 0001 unlimited bytes",
            "Max address space 18446744073709551616 unlimited bytes",
            "Max address space unlimited 17179869184 bytes",
            "Max address space 2048 1024 bytes",
            "Max address space 1 2 Bytes",
            b"Max address space unlimited unlimited bytes",
            True, None, 17179869184, {},
        ]
        for line in rejected:
            with self.subTest(line=line):
                with self.assertRaises(ValueError):
                    resources.parse_address_space_line(line)

if __name__ == "__main__":
    unittest.main()
