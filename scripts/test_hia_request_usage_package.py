#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Source-package controls; synthetic inventories do not run Cargo or native HIA."""
from __future__ import annotations

import ast
import hashlib
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]
AUTHOR = "scripts/sync_hia_request_usage_package.py"
WORKFLOW = ".github/workflows/hia-pending-native-v2.yml"
# The isolated CLI admits only this checkout's original qualification modules.
sys.path.insert(0, str(ROOT / "scripts"))
API = runpy.run_path(str(ROOT / AUTHOR))
ORIGINAL_SIX = frozenset((
    "src/mcp/runtime/request_usage_native.rs",
    "src/mcp/runtime/request_usage_projection_v1_x86_64.bin",
    "src/mcp/runtime/request_usage_native_tests.rs",
    "hia/scripts/generate_hia_request_usage_projection_v1.py",
    "src/mcp/runtime/request_usage_native_pins.rs",
    "hia/native/request_usage_projection_v1.hepta",
))
PENDING = {
    "src/mcp/runtime/fixtures/hia_pending_transition_v1/" + name
    for name in ("README.txt", "oracle-input.bin", "oracle-output.bin")
}


def inventory_code():
    source = (ROOT / WORKFLOW).read_text(encoding="utf-8")
    match = re.search(
        r"          /usr/bin/python3 -I -B - \"\$RUNNER_TEMP/hia-pending-source-package.list\" <<'PY'\n"
        r"(.*?)          PY\n", source, re.DOTALL,
    )
    if match is None:
        raise AssertionError("original inventory entry is missing")
    return textwrap.dedent(match.group(1))


class UsagePackageSourceTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="hia-usage-package-controls-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        for relative in sorted(ORIGINAL_SIX | PENDING | {AUTHOR}):
            destination = self.root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes((ROOT / relative).read_bytes())
        API["synchronize"](self.root, write=True)
        self.members = sorted(PENDING | API["packaged_usage_paths"](ORIGINAL_SIX))

    def inventory(self, raw=None):
        path = self.root / "inventory.list"
        path.write_bytes(raw if raw is not None else ("\n".join(self.members) + "\n").encode())
        return subprocess.run(
            [sys.executable, "-I", "-B", "-", str(path)],
            input=inventory_code(), cwd=self.root, text=True,
            capture_output=True, timeout=5,
        )

    def test_repository_copies_are_complete_and_match_the_original_native_source_pin(self):
        result = API["synchronize"](ROOT)
        self.assertEqual(result["changed"], [])
        self.assertFalse(result["native_executed"])
        for canonical, packaged in API["PACKAGE_INPUTS"].items():
            self.assertEqual((ROOT / canonical).read_bytes(), (ROOT / packaged).read_bytes())
        pins = (ROOT / "src/mcp/runtime/request_usage_native_pins.rs").read_text()
        length = int(re.search(r"const SOURCE_LEN: usize = ([0-9]+);", pins).group(1))
        array = re.search(r"const SOURCE_PIN: \[u8; 32\] = \[(.*?)\];", pins, re.DOTALL).group(1)
        digest = bytes(int(value, 16) for value in re.findall(r"0x([0-9a-f]{2})", array))
        raw = (ROOT / "hia/native/request_usage_projection_v1.hepta").read_bytes()
        self.assertEqual(len(raw), length)
        self.assertEqual(hashlib.sha256(raw).digest(), digest)
        module = (ROOT / "src/mcp/runtime/request_usage_native.rs").read_text()
        include = re.search(r'const SOURCE: &\[u8\] =\s*include_bytes!\("([^"]+)"\);', module).group(1)
        self.assertEqual(
            (ROOT / "src/mcp/runtime" / include).resolve(),
            ROOT / API["PACKAGE_INPUTS"]["hia/native/request_usage_projection_v1.hepta"],
        )

    def test_write_uses_full_canonical_bytes_and_is_idempotent(self):
        before = {name: (self.root / name).read_bytes() for name in ORIGINAL_SIX}
        for canonical, packaged in API["PACKAGE_INPUTS"].items():
            (self.root / packaged).write_bytes(b"stale")
        result = API["synchronize"](self.root, write=True)
        self.assertEqual(set(result["changed"]), set(API["PACKAGE_INPUTS"].values()))
        for canonical, packaged in API["PACKAGE_INPUTS"].items():
            self.assertEqual((self.root / packaged).read_bytes(), before[canonical])
        stamps = {name: (self.root / name).stat().st_mtime_ns for name in API["PACKAGE_INPUTS"].values()}
        self.assertEqual(API["synchronize"](self.root, write=True)["changed"], [])
        self.assertEqual(stamps, {name: (self.root / name).stat().st_mtime_ns for name in stamps})
        self.assertEqual(before, {name: (self.root / name).read_bytes() for name in ORIGINAL_SIX})

    def test_each_missing_canonical_input_is_refused_before_writing(self):
        for canonical in API["PACKAGE_INPUTS"]:
            path = self.root / canonical
            raw = path.read_bytes()
            packages = {name: (self.root / name).read_bytes() for name in API["PACKAGE_INPUTS"].values()}
            path.unlink()
            try:
                with self.assertRaises(FileNotFoundError):
                    API["synchronize"](self.root, write=True)
                self.assertEqual(packages, {name: (self.root / name).read_bytes() for name in packages})
            finally:
                path.write_bytes(raw)

    def test_check_refuses_each_missing_truncated_or_stale_package_input(self):
        for packaged in API["PACKAGE_INPUTS"].values():
            path = self.root / packaged
            raw = path.read_bytes()
            try:
                path.unlink()
                with self.assertRaisesRegex(ValueError, "drift"):
                    API["synchronize"](self.root)
                for changed in (raw[:-1], raw + b"\n", bytes([raw[0] ^ 1]) + raw[1:]):
                    path.write_bytes(changed)
                    with self.assertRaisesRegex(ValueError, "drift"):
                        API["synchronize"](self.root)
                    self.assertEqual(path.read_bytes(), changed)
            finally:
                path.write_bytes(raw)

    def test_changed_canonical_requires_reviewed_regeneration(self):
        for canonical in API["PACKAGE_INPUTS"]:
            path = self.root / canonical
            raw = path.read_bytes()
            try:
                path.write_bytes(raw + b"\n")
                with self.assertRaisesRegex(ValueError, "drift"):
                    API["synchronize"](self.root)
            finally:
                path.write_bytes(raw)

    def test_symlink_inputs_and_destinations_are_refused(self):
        for relative in (*API["PACKAGE_INPUTS"], *API["PACKAGE_INPUTS"].values()):
            path = self.root / relative
            raw = path.read_bytes()
            target = self.root / "same-bytes"
            target.write_bytes(raw)
            path.unlink()
            path.symlink_to(target)
            try:
                with self.assertRaisesRegex(ValueError, "canonical"):
                    API["synchronize"](self.root, write=True)
                self.assertTrue(path.is_symlink())
                self.assertEqual(target.read_bytes(), raw)
            finally:
                path.unlink()
                path.write_bytes(raw)
                target.unlink()

    def test_check_cli_does_not_repair_drift(self):
        packaged = next(iter(API["PACKAGE_INPUTS"].values()))
        path = self.root / packaged
        path.write_bytes(b"drift")
        result = subprocess.run(
            [sys.executable, "-I", "-B", str(self.root / AUTHOR), "--check"],
            cwd=self.root, capture_output=True, text=True, timeout=5,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(path.read_bytes(), b"drift")

    def test_all_six_original_paths_are_retained_with_only_two_relocations(self):
        self.assertEqual(API["USAGE_REQUIRED"], ORIGINAL_SIX)
        tree = ast.parse(inventory_code())
        original = next(node.value for node in tree.body
                        if isinstance(node, ast.Assign)
                        and any(isinstance(target, ast.Name) and target.id == "usage_required"
                                for target in node.targets))
        self.assertEqual(ast.literal_eval(original), set(ORIGINAL_SIX))
        mapped = API["packaged_usage_paths"](ORIGINAL_SIX)
        self.assertEqual(len(mapped), 6)
        self.assertEqual(ORIGINAL_SIX - mapped, set(API["PACKAGE_INPUTS"]))
        for missing in ORIGINAL_SIX:
            with self.assertRaises(ValueError):
                API["packaged_usage_paths"](ORIGINAL_SIX - {missing})
        with self.assertRaises(ValueError):
            API["packaged_usage_paths"]([*sorted(ORIGINAL_SIX), sorted(ORIGINAL_SIX)[0]])

    def test_actual_inventory_program_binds_all_six_complete_inputs(self):
        result = self.inventory()
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["usage_component"], sorted(ORIGINAL_SIX))
        self.assertEqual(report["packaged_usage_component"], sorted(API["packaged_usage_paths"](ORIGINAL_SIX)))
        self.assertEqual(set(report["usage_bindings"]), ORIGINAL_SIX)
        for canonical, binding in report["usage_bindings"].items():
            raw = (self.root / canonical).read_bytes()
            self.assertEqual(binding["bytes"], len(raw))
            self.assertEqual(binding["sha256"], hashlib.sha256(raw).hexdigest())
            self.assertEqual((self.root / binding["packaged_path"]).read_bytes(), raw)

    def test_actual_inventory_program_rejects_each_of_nine_missing_files(self):
        for missing in self.members:
            with self.subTest(missing=missing):
                result = self.inventory(("\n".join(name for name in self.members if name != missing) + "\n").encode())
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("source package differs", result.stderr)

    def test_actual_inventory_program_preserves_original_shape_refusals(self):
        valid = ("\n".join(self.members) + "\n").encode()
        variants = (
            b"", valid[:-1], valid + b"\n", valid + self.members[0].encode() + b"\n",
            valid.replace(b"\n", b"\r\n"), valid + b"bad\0path\n", valid + b"/absolute\n",
            valid + b"../parent\n", valid + b"dot/./path\n",
            valid + b"src/mcp/runtime/fixtures/hia_pending_transition_v1/README.md\n",
        )
        for raw in variants:
            with self.subTest(raw=raw[-100:]):
                self.assertNotEqual(self.inventory(raw).returncode, 0)

    def test_inventory_names_alone_cannot_hide_changed_or_missing_canonical_bytes(self):
        for canonical, packaged in API["PACKAGE_INPUTS"].items():
            for relative in (canonical, packaged):
                path = self.root / relative
                raw = path.read_bytes()
                try:
                    path.write_bytes(raw + b"\n")
                    self.assertNotEqual(self.inventory().returncode, 0)
                    path.unlink()
                    self.assertNotEqual(self.inventory().returncode, 0)
                finally:
                    path.write_bytes(raw)

    def test_new_source_checks_are_mandatory_before_original_rust_gates(self):
        source = (ROOT / WORKFLOW).read_text()
        commands = (
            "/usr/bin/python3 -I -B scripts/sync_hia_request_usage_package.py --check",
            "/usr/bin/python3 -I -B scripts/test_hia_request_usage_package.py -v",
        )
        blocks = re.findall(r"^      - name: [^\n]+\n(.*?)(?=^      - name:|\Z)",
                            source, re.MULTILINE | re.DOTALL)
        for command in commands:
            self.assertEqual(source.count("          " + command + "\n"), 1)
            selected = [block for block in blocks if command in block]
            self.assertEqual(len(selected), 1)
            self.assertNotRegex(selected[0], r"(?m)^\s+(?:if|continue-on-error):")
            self.assertIn("          set -euo pipefail\n", selected[0])
            self.assertLess(source.index(command), source.index("- name: Format"))
        inventory = [block for block in blocks if "cargo +1.95.0 package --list" in block]
        self.assertEqual(len(inventory), 1)
        self.assertIn("        timeout-minutes: 2\n", inventory[0])
        self.assertIn("cargo +1.95.0 package --list --locked --offline", inventory[0])
        self.assertIn("    timeout-minutes: 150\n", source)
        local = runpy.run_path(str(ROOT / "scripts/local_qualification.py"))
        for name in (*API["PACKAGE_INPUTS"].values(), AUTHOR, "scripts/test_hia_request_usage_package.py"):
            self.assertEqual(local["REQUIRED_QUALIFICATION_FILES"].count(name), 1)
        listed = [command for _name, command in local["CHECKS"]]
        for name, argument in ((AUTHOR, "--check"), ("scripts/test_hia_request_usage_package.py", "-v")):
            command = (sys.executable, "-I", "-B", name, argument)
            self.assertEqual(listed.count(command), 1)
            self.assertLess(listed.index(command), listed.index(("cargo", "fmt", "--all", "--", "--check")))


if __name__ == "__main__":
    unittest.main()
