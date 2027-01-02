#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Complete-byte packaging regressions; no Cargo, compiler or native execution."""
from pathlib import Path
import hashlib
import re
import runpy
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
AUTHOR = "scripts/sync_hia_request_history_v2_package.py"
API = runpy.run_path(str(ROOT / AUTHOR))
CANONICAL = "hia/native/request_history_page_v2.hepta"
PACKAGED = "src/mcp/runtime/fixtures/hia_request_history_page_v2/request_history_page_v2.hepta"
EIGHT = frozenset((CANONICAL, "src/mcp/runtime/request_history_native_v2.rs",
    "src/mcp/runtime/request_history_native_v2_pins.rs", "src/mcp/runtime/request_history_native_tests.rs",
    "src/mcp/runtime/request_history_consumer_tests.rs", "src/mcp/runtime/request_history_page_v2_x86_64.bin",
    "src/mcp/runtime/request_history_native_v2_tests.rs", "src/mcp/runtime/request_history_reference.rs"))


class HistoryPackageTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="hia-history-package-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        for name in sorted(EIGHT | {AUTHOR}):
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes((ROOT / name).read_bytes())
        API["synchronize"](self.root, write=True)
        self.members = sorted((EIGHT - {CANONICAL}) | {PACKAGED})
        self.inventory = ("\n".join(self.members) + "\n").encode()

    def test_complete_repository_source_and_image_match_original_pins(self):
        result = API["synchronize"](ROOT)
        self.assertEqual(result["changed"], [])
        self.assertFalse(result["native_executed"])
        self.assertFalse(result["whole_runtime_qualified"])
        source = (ROOT / CANONICAL).read_bytes()
        self.assertEqual(source, (ROOT / PACKAGED).read_bytes())
        pins = (ROOT / "src/mcp/runtime/request_history_native_v2_pins.rs").read_text()
        for prefix, raw in (("SOURCE", source), ("IMAGE", (ROOT / "src/mcp/runtime/request_history_page_v2_x86_64.bin").read_bytes())):
            length, = re.findall(r"const " + prefix + r"_LEN: usize = ([0-9]+);", pins)
            array, = re.findall(r"const " + prefix + r"_PIN: \[u8; 32\] = \[(.*?)\];", pins, re.DOTALL)
            digest = bytes(int(x, 16) for x in re.findall(r"0x([0-9a-f]{2})", array))
            self.assertEqual(int(length), len(raw))
            self.assertEqual(digest, hashlib.sha256(raw).digest())
        text = (ROOT / "src/mcp/runtime/request_history_native_v2.rs").read_text()
        include, = re.findall(r'const SOURCE: &\[u8\] =\s*include_bytes!\("([^"]+)"\);', text)
        self.assertEqual((ROOT / "src/mcp/runtime" / include).resolve(), ROOT / PACKAGED)

    def test_explicit_write_is_idempotent_and_preserves_all_original_inputs(self):
        originals = {name: (self.root / name).read_bytes() for name in EIGHT}
        copy = self.root / PACKAGED
        copy.write_bytes(b"stale")
        self.assertEqual(API["synchronize"](self.root, write=True)["changed"], [PACKAGED])
        self.assertEqual(copy.read_bytes(), originals[CANONICAL])
        stamp = copy.stat().st_mtime_ns
        self.assertEqual(API["synchronize"](self.root, write=True)["changed"], [])
        self.assertEqual(stamp, copy.stat().st_mtime_ns)
        self.assertEqual(originals, {name: (self.root / name).read_bytes() for name in EIGHT})

    def test_missing_canonical_never_uses_or_overwrites_the_packaged_copy(self):
        before = (self.root / PACKAGED).read_bytes()
        (self.root / CANONICAL).unlink()
        for write in (False, True):
            with self.assertRaises(FileNotFoundError): API["synchronize"](self.root, write=write)
            self.assertEqual(before, (self.root / PACKAGED).read_bytes())

    def test_inventory_names_cannot_hide_missing_truncated_or_changed_bytes(self):
        for name in (CANONICAL, PACKAGED):
            path = self.root / name
            original = path.read_bytes()
            try:
                path.unlink()
                with self.assertRaises((OSError, ValueError)): API["verify_inventory"](self.root, self.inventory)
                self.assertFalse(path.exists())
                for bad in (original[:-1], original + b"\n", bytes([original[0] ^ 1]) + original[1:]):
                    path.write_bytes(bad)
                    with self.assertRaisesRegex(ValueError, "drift"): API["verify_inventory"](self.root, self.inventory)
                    self.assertEqual(path.read_bytes(), bad)
            finally:
                path.write_bytes(original)

    def test_symlink_inputs_and_destinations_including_dangling_are_refused(self):
        for name in (CANONICAL, PACKAGED):
            path = self.root / name
            original = path.read_bytes()
            target = self.root / "same-bytes"
            target.write_bytes(original)
            path.unlink(); path.symlink_to(target)
            try:
                for write in (False, True):
                    with self.assertRaisesRegex(ValueError, "canonical"): API["synchronize"](self.root, write=write)
                    self.assertTrue(path.is_symlink())
                    self.assertEqual(target.read_bytes(), original)
            finally:
                path.unlink(); path.write_bytes(original); target.unlink()
        path = self.root / PACKAGED
        path.unlink(); path.symlink_to(self.root / "absent")
        with self.assertRaisesRegex(ValueError, "canonical"): API["synchronize"](self.root, write=True)
        self.assertTrue(path.is_symlink())

    def test_complete_eight_bindings_and_each_missing_inventory_member(self):
        self.assertEqual(API["HISTORY_REQUIRED"], EIGHT)
        self.assertEqual(API["packaged_history_paths"](EIGHT), set(self.members))
        report = API["verify_inventory"](self.root, self.inventory)
        self.assertEqual(report["history_component"], sorted(EIGHT))
        self.assertEqual(report["packaged_history_component"], self.members)
        for name, binding in report["history_bindings"].items():
            raw = (self.root / name).read_bytes()
            self.assertEqual(binding["bytes"], len(raw))
            self.assertEqual(binding["sha256"], hashlib.sha256(raw).hexdigest())
        for missing in self.members:
            raw = ("\n".join(n for n in self.members if n != missing) + "\n").encode()
            with self.assertRaisesRegex(ValueError, "source package differs"): API["verify_inventory"](self.root, raw)
        for missing in EIGHT:
            with self.assertRaises(ValueError): API["packaged_history_paths"](EIGHT - {missing})
        with self.assertRaises(ValueError): API["packaged_history_paths"]([*EIGHT, CANONICAL])

    def test_malformed_inventory_refuses_every_original_path_shape(self):
        raw = self.inventory
        for bad in (b"", raw[:-1], raw+b"\n", raw+self.members[0].encode()+b"\n", raw.replace(b"\n", b"\r\n"),
                    raw+b"bad\0path\n", raw+b"/absolute\n", raw+b"../parent\n", raw+b"dot/./path\n", raw+b"bad//path\n", raw+b"\xff\n"):
            with self.subTest(tail=bad[-50:]):
                with self.assertRaises(ValueError): API["verify_inventory"](self.root, bad)

    def test_cli_check_never_repairs_and_write_cannot_claim_inventory_validation(self):
        inventory = self.root / "package.list"
        inventory.write_bytes(self.inventory)
        copy = self.root / PACKAGED
        copy.write_bytes(b"drift")
        for mode in ("--check", "--write"):
            result = subprocess.run([sys.executable, "-I", "-B", str(self.root/AUTHOR), mode,
                                     "--package-list", str(inventory)],
                                    capture_output=True, text=True, timeout=5, cwd=self.root)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(copy.read_bytes(), b"drift")


if __name__ == "__main__":
    unittest.main()
