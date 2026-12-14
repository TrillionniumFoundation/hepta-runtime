#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Regression checks for owned build tools and executable ELF mapping custody."""
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("ssh_builder_under_test", ROOT / "scripts/hia_native_ssh_proxy_build.py")
BUILDER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BUILDER)


def elf_fixture(extra_load=None):
    """Exact synthetic ELF bytes; none of these fixtures are executed."""
    raw = bytearray(0x4000)
    raw[:7] = b"\x7fELF\x02\x01\x01"
    loads = [(1, 5, 0x1000, 0x400000, 0, 0x200, 0x200, 4096)]
    if extra_load is not None:
        loads.append(extra_load)
    loads.append((0x6474E551, 6, 0, 0, 0, 0, 0, 16))
    struct.pack_into("<HHIQQQIHHHHHH", raw, 16, 2, 62, 1, 0x400100, 64,
                     0, 0, 64, 56, len(loads), 0, 0, 0)
    for index, load in enumerate(loads):
        struct.pack_into("<IIQQQQQQ", raw, 64 + index * 56, *load)
    images = {name: b"\x48\x31\xc0\xc3" for name in ("policy", "inventory", "diagnostics")}
    symbols = []
    for index, (name, data) in enumerate(images.items()):
        address = 0x400100 + index * 16
        offset = 0x1100 + index * 16
        raw[offset:offset + len(data)] = data
        symbols.append(f"{index}: {address:016x} {len(data)} FUNC GLOBAL HIDDEN 1 hepta_ssh_proxy_{name}")
    return bytes(raw), "\n".join(symbols), images


class SshProxyBuildTests(unittest.TestCase):
    def test_nonoverlapping_load_and_exact_page_boundary(self):
        for load in (None, (1, 6, 0x2000, 0x401000, 0, 0x100, 0x800, 4096)):
            with self.subTest(load=load):
                self.assertEqual(set(BUILDER.check_elf(*elf_fixture(load))),
                                 {"policy", "inventory", "diagnostics"})

    def test_conflicting_file_mapping_is_rejected(self):
        for flags in (4, 5, 6):
            with self.subTest(flags=flags), self.assertRaisesRegex(ValueError, "conflicting load"):
                BUILDER.check_elf(*elf_fixture((1, flags, 0x2000, 0x400000, 0, 0x200, 0x200, 4096)))

    def test_page_overlap_without_byte_overlap_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "conflicting load"):
            BUILDER.check_elf(*elf_fixture((1, 6, 0x2800, 0x400800, 0, 0x100, 0x100, 4096)))

    def test_zero_fill_overlap_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "conflicting load"):
            BUILDER.check_elf(*elf_fixture((1, 6, 0x2000, 0x3ff000, 0, 0x100, 0x2000, 4096)))

    def test_invalid_nonexecuting_load_bounds_are_rejected(self):
        for load in ((1, 6, 0x2000, 0x401000, 0, 0x200, 0x100, 4096),
                     (1, 6, 0x2001, 0x401000, 0, 0x100, 0x100, 4096),
                     (1, 6, 0x2000, (1 << 64) - 4096, 0, 0x100, 8192, 4096)):
            with self.subTest(load=load), self.assertRaisesRegex(ValueError, "invalid memory bounds or page alignment"):
                BUILDER.check_elf(*elf_fixture(load))

    def test_real_owned_process_groups(self):
        result = subprocess.run([sys.executable, "-I", "-S", "-B",
                                 str(Path(__file__).with_name("qualify_ssh_proxy_build_ownership.py")),
                                 "--builder", str(ROOT / "scripts/hia_native_ssh_proxy_build.py")],
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assertTrue(report["passed"])
        self.assertEqual(len(report["cases"]), 10)
        self.assertTrue(all(row["passed"] and row["probe_cleanup_complete"] for row in report["cases"]))


if __name__ == "__main__":
    unittest.main()
