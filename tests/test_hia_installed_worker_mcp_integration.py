#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Admission controls for the additive installed-Worker integration client.

These controls do not execute a native installation or stand in for its real
MCP lifecycle. They check the client's captured-source and proof-scope fences.
"""
from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import py_compile
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
HARNESS = ROOT / "tests/hia_installed_worker_mcp_integration.py"
LEGACY = ROOT / "tests/hia_native_helper_mcp_integration.py"
subject = types.ModuleType("installed_worker_integration_under_test")
subject.__file__ = str(HARNESS)
exec(compile(HARNESS.read_bytes(), str(HARNESS), "exec"), subject.__dict__)


class NativeCheckerScopeTests(unittest.TestCase):
    def proof(self, status="proved"):
        proof = json.loads((ROOT / "src/mcp/hia_scoped_proof_fixture.json").read_bytes())["result"]
        check = proof["checks"][0]
        checker = check["checker"]
        del checker["python"]
        checker["native"] = {"profile": "fixture-native-checker", "image_sha256": "a" * 64}
        checker["installation"]["native_helpers_sha256"] = "b" * 64
        check["status"] = status
        return proof

    def test_real_scoped_fixture_layout_checks_every_result_not_a_top_level_checker(self):
        actual = self.proof()
        self.assertNotIn("checker", actual)
        subject.require_native_checker(actual, "b" * 64)
        counterfeit = {"checker": actual["checks"][0]["checker"],
                       "checks": [{"claim": "core_admission", "status": "proved"}]}
        with self.assertRaises(RuntimeError):
            subject.require_native_checker(counterfeit, "b" * 64)
        second = deepcopy(actual["checks"][0])
        second["checker"]["installation"]["native_helpers_sha256"] = "c" * 64
        actual["checks"].append(second)
        with self.assertRaises(RuntimeError):
            subject.require_native_checker(actual, "b" * 64)

    def test_unsupported_is_accepted_only_when_explicitly_requested_as_a_refusal(self):
        subject.require_native_checker(self.proof(), "b" * 64)
        refused = self.proof("unsupported")
        with self.assertRaises(RuntimeError):
            subject.require_native_checker(refused, "b" * 64)
        subject.require_native_checker(refused, "b" * 64, expected_status="unsupported")
        with self.assertRaises(RuntimeError):
            subject.require_native_checker(self.proof(), "b" * 64, expected_status="unsupported")

    def test_missing_mixed_or_unbound_native_checker_is_refused(self):
        original = self.proof()
        mutations = []
        missing = deepcopy(original)
        del missing["checks"][0]["checker"]["native"]
        mutations.append(missing)
        mixed = deepcopy(original)
        mixed["checks"][0]["checker"]["python"] = {"version": "fixture"}
        mutations.append(mixed)
        unbound = deepcopy(original)
        unbound["checks"][0]["checker"]["installation"]["native_helpers_sha256"] = "c" * 64
        mutations.append(unbound)
        wrong_image = deepcopy(original)
        wrong_image["checks"][0]["checker"]["native"]["image_sha256"] = "A" * 64
        mutations.append(wrong_image)
        empty = deepcopy(original)
        empty["checks"] = []
        mutations.append(empty)
        for value in mutations:
            with self.subTest(value=value), self.assertRaises(RuntimeError):
                subject.require_native_checker(value, "b" * 64)

    def test_failed_or_incomplete_obligations_cannot_become_a_proved_scalar_gate(self):
        for status in ("refuted", "unknown", "unsupported", "not_run"):
            with self.subTest(status=status), self.assertRaises(RuntimeError):
                subject.require_native_checker(self.proof(status), "b" * 64)


class CapturedSharedHarnessTests(unittest.TestCase):
    def test_same_size_changed_source_is_rejected_before_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            original = LEGACY.read_bytes()
            changed = bytes([original[0] ^ 1]) + original[1:]
            path = root / LEGACY.name
            path.write_bytes(changed)
            self.assertEqual(path.stat().st_size, len(original))
            self.assertNotEqual(sha256(changed).digest(), sha256(original).digest())
            with patch.object(subject, "__file__", str(root / HARNESS.name)):
                with self.assertRaisesRegex(RuntimeError, "differs from the reviewed source"):
                    subject._shared_helpers()

    def test_timestamp_valid_bytecode_cannot_replace_captured_source(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / LEGACY.name
            path.write_bytes(LEGACY.read_bytes())
            marker = root / "cache-executed"
            executable = ("from pathlib import Path\nPath(" + repr(str(marker))
                          + ").write_text('unexpected cached code')\n").encode()
            self.assertLess(len(executable), path.stat().st_size)
            counterfeit = root / "counterfeit.py"
            counterfeit.write_bytes(executable + b"#" * (path.stat().st_size - len(executable)))
            original_stat = path.stat()
            os.utime(counterfeit, ns=(original_stat.st_atime_ns, original_stat.st_mtime_ns))
            cache = root / "__pycache__" / (path.stem + "." + sys.implementation.cache_tag + ".pyc")
            cache.parent.mkdir()
            py_compile.compile(str(counterfeit), cfile=str(cache), dfile=str(path), doraise=True,
                               invalidation_mode=py_compile.PycInvalidationMode.TIMESTAMP)
            header = cache.read_bytes()[:16]
            self.assertEqual(int.from_bytes(header[8:12], "little"), int(original_stat.st_mtime) & 0xffffffff)
            self.assertEqual(int.from_bytes(header[12:16], "little"), original_stat.st_size)
            with patch.object(subject, "__file__", str(root / HARNESS.name)):
                actual = subject._shared_helpers()
            self.assertEqual(actual.encoded({"captured": True}), b'{"captured":true}')
            self.assertFalse(marker.exists())

    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFO admission is a POSIX control")
    def test_real_fifo_is_refused_before_any_blocking_read(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            os.mkfifo(root / LEGACY.name, 0o600)
            child = (
                "import types\nfrom pathlib import Path\n"
                "m=types.ModuleType('bounded_source_control')\n"
                "m.__file__=" + repr(str(HARNESS)) + "\n"
                "exec(compile(Path(m.__file__).read_bytes(),m.__file__,'exec'),m.__dict__)\n"
                "m.__file__=" + repr(str(root / HARNESS.name)) + "\n"
                "try:\n m._shared_helpers()\n"
                "except RuntimeError as e:\n"
                " assert str(e)=='original harness must be an ordinary bounded source file'\n"
                "else:\n raise AssertionError('FIFO was accepted')\n"
            )
            completed = subprocess.run([sys.executable, "-I", "-B", "-c", child],
                                       stdin=subprocess.DEVNULL, capture_output=True, timeout=3)
            self.assertEqual(completed.returncode, 0, completed.stderr.decode())
            self.assertEqual(completed.stdout, b"")
            self.assertEqual(completed.stderr, b"")


if __name__ == "__main__":
    unittest.main()
