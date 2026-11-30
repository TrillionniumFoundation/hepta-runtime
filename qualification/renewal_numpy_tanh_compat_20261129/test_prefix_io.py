# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Manufactured subprocess-error observations; no subprocess or unary call."""
import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest
from prefix_io import retain_timeout


class TimeoutPrefixControls(unittest.TestCase):
    def writer(self, root):
        def save(name, raw):
            with (root / name).open("xb") as stream:
                stream.write(raw)
            return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
        return save

    def test_later_unobserved_output_keeps_the_first_received_prefix(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            observed = []
            save = self.writer(root)
            first = subprocess.TimeoutExpired(["manufactured"], 10, output=b"partial", stderr=b"warning")
            stdout, stderr = retain_timeout(first, "FIRST", observed, save, b"", b"")
            later = subprocess.TimeoutExpired(["manufactured"], 5)
            stdout, stderr = retain_timeout(later, "LATER", observed, save, stdout, stderr)
            self.assertEqual((stdout, stderr), (b"partial", b"warning"))
            self.assertEqual((root / "FIRST_STDOUT.bin").read_bytes(), b"partial")
            self.assertFalse((root / "LATER_STDOUT.bin").exists())
            self.assertFalse(observed[1]["stdout_observed"])

    def test_each_cumulative_observation_is_retained_without_concatenation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            observed = []
            save = self.writer(root)
            first = subprocess.TimeoutExpired(["manufactured"], 10, output=b"first", stderr=b"")
            stdout, stderr = retain_timeout(first, "FIRST", observed, save, b"", b"")
            later = subprocess.TimeoutExpired(["manufactured"], 5, output=b"first+second", stderr=b"")
            stdout, stderr = retain_timeout(later, "LATER", observed, save, stdout, stderr)
            self.assertEqual(stdout, b"first+second")
            self.assertEqual((root / "FIRST_STDOUT.bin").read_bytes(), b"first")
            self.assertEqual((root / "LATER_STDOUT.bin").read_bytes(), b"first+second")
            self.assertEqual(observed[1]["stdout"]["sha256"], hashlib.sha256(stdout).hexdigest())
            self.assertEqual(stderr, b"")


if __name__ == "__main__":
    unittest.main()
