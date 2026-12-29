#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Check the two wheel profiles offline. No SSH or Worker process is needed."""

from hashlib import sha256
from pathlib import Path
import runpy
import stat
import tempfile
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
API = runpy.run_path(str(HERE / "hia_collection_a1cba58.py"))


class CollectionProfileTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.output = self.root / "programs"

    def test_checked_programs_only(self):
        with patch("subprocess.run", side_effect=AssertionError("unexpected launch")), \
             patch("subprocess.Popen", side_effect=AssertionError("unexpected launch")):
            pins = API["materialize"](HERE, self.output)
        self.assertEqual(pins, API["REVIEWED"])
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o700)
        self.assertEqual({p.name: sha256(p.read_bytes()).hexdigest() for p in self.output.iterdir()}, pins)
        for path in self.output.iterdir():
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o400)
        changed = {k for k in pins if pins[k] != API["ORIGINAL"][k]}
        self.assertEqual(changed, {API["PREPARE"], API["INSTALL"]})
        with self.assertRaises(ValueError):
            API["materialize"](HERE, self.output)

    def test_profiles_are_disjoint(self):
        API["materialize"](HERE, self.output)
        old, new = (runpy.run_path(str(p / API["PREPARE"])) for p in (HERE, self.output))
        self.assertNotEqual(old["COLLECTION"], new["COLLECTION"])
        self.assertEqual(old["INVENTORY"].keys(), new["INVENTORY"].keys())
        self.assertEqual([k for k in old["INVENTORY"] if old["INVENTORY"][k] != new["INVENTORY"][k]],
                         ["hia_core-0.3.0-py3-none-any.whl"])
        self.assertEqual([k for k in old["IDENTITY"] if old["IDENTITY"][k] != new["IDENTITY"][k]],
                         ["worker_sha256"])
        gate = self.output / "hia_cross_host_lifecycle.py"
        template = runpy.run_path(str(HERE / "test_hia_collection_prepare.py"))["template"]
        for profile, stale in ((new, old), (old, new)):
            doc = template()
            doc["hia_worker"].update(stale["IDENTITY"])
            with self.assertRaisesRegex(ValueError, "template does not bind"):
                profile["prepare"](doc, "/collection", "/session", self.root / "trial", gate)
            self.assertFalse((self.root / "trial").exists())

    def test_changed_input_or_output_pin_refused_before_creation(self):
        for name in API["ORIGINAL"]:
            (self.root / name).write_bytes((HERE / name).read_bytes())
        for name in API["ORIGINAL"]:
            path = self.root / name
            data = path.read_bytes()
            path.write_bytes(data + b"\n")
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "original digest"):
                API["materialize"](self.root, self.output)
            self.assertFalse(self.output.exists())
            path.write_bytes(data)
        with patch.dict(API["REVIEWED"], {API["INSTALL"]: "0" * 64}), \
             self.assertRaisesRegex(ValueError, "reviewed digest"):
            API["materialize"](self.root, self.output)
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
