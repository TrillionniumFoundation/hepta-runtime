#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Offline checks of the independent object observer. No Worker or SSH calls."""

from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest


ENTRY = Path(__file__).resolve().with_name("hia_arm64_u32_pair.py")


class U32Pair(unittest.TestCase):
    def command(self, *args):
        return subprocess.run([sys.executable, "-IB", str(ENTRY), *args], stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=8)

    def test_dedicated_cli(self):
        result = self.command("--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("{android-u32,macos-u32}", result.stdout)
        self.assertIn("--mode {arm64}", result.stdout)
        self.assertNotIn("--resume", result.stdout)
        self.assertNotIn("small", result.stdout)

    def test_no_recovery_or_older_campaigns(self):
        for word in ("--resume-after-scene", "--resume-publication", "--resume"):
            result = self.command(word, "--help")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("new independent campaign only", result.stderr)
        for group in ("small", "large", "six"):
            result = self.command("--group", group)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("invalid choice", result.stderr)

    def test_owner_review_has_no_scene_or_recovery_options(self):
        path = ENTRY.with_name("hia_arm64_u32_owners.py")
        driver = runpy.run_path(str(path))
        gate, arm = driver["lifecycle"]()
        self.assertTrue(callable(gate["run"]))
        self.assertIs(gate["arm_args"], arm["arguments"])
        result = subprocess.run([sys.executable, "-IB", str(path), "--help"],
                                capture_output=True, text=True, timeout=8)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--offline-only", result.stdout)
        self.assertIn("--owners-sha256", result.stdout)
        for option in ("--mode", "--group", "--resume"):
            self.assertNotIn(option, result.stdout)
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            original = directory / "report.json"
            original.write_bytes(b"unreviewed")
            with self.assertRaises(ValueError):
                driver["capture"](original, "0" * 64)
            alias = directory / "alias"
            alias.symlink_to(original)
            with self.assertRaises(ValueError):
                driver["capture"](alias, driver["digest"](original.read_bytes()))
            from types import SimpleNamespace
            for name in ("resume-after-scene", "resume-publication"):
                existing = directory / name
                existing.mkdir()
                with self.assertRaises(ValueError):
                    driver["completed"](SimpleNamespace(output=directory), gate, arm)
                existing.rmdir()

    def test_pinned_inputs(self):
        driver = runpy.run_path(str(ENTRY))
        body, stdout = driver["driver"]()
        program = dict(__name__="offline_test", __file__=str(ENTRY), stdio=stdout)
        exec(body, program)
        self.assertEqual(program["GROUPS"], {"android-u32": (3, 4), "macos-u32": (4,)})
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / ENTRY.name
            path.write_bytes(ENTRY.read_bytes())
            changed = runpy.run_path(str(path))
            for name in ("hia_cross_host_lifecycle.py", "hia_arm64_host_pair.py", "hia_cross_host_stdout.py"):
                source = ENTRY.with_name(name)
                target = path.with_name(name)
                target.write_bytes(source.read_bytes() + b"\n")
                with self.assertRaisesRegex(ValueError, "observer source changed"):
                    changed["driver"]()
                target.write_bytes(source.read_bytes())
            changed["driver"]()


if __name__ == "__main__":
    unittest.main()
