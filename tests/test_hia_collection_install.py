#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Offline controls for the pinned HIASET01 installer."""

from hashlib import sha256
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch


API = runpy.run_path(str(Path(__file__).resolve().with_name("hia_collection_install.py")))


class InstallationTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.data = b"HIASET01"
        self.pin = sha256(self.data).hexdigest()
        self.source = self.root / "original"
        API["put"](self.source, self.data)

    def test_link_count_and_mode(self):
        read = API["checked"]
        self.assertEqual(read(self.source, self.pin, installed=True), self.data)
        self.source.chmod(0o600)
        with self.assertRaisesRegex(ValueError, "installed mode"):
            read(self.source, self.pin, installed=True)
        self.source.chmod(0o400)
        os.link(self.source, self.root / "alias")
        with self.assertRaisesRegex(ValueError, "link count"):
            read(self.source, self.pin)

    def test_symlink_and_digest(self):
        link = self.root / "link"
        link.symlink_to(self.source)
        with self.assertRaisesRegex(ValueError, "original file"):
            API["checked"](link, self.pin)
        with self.assertRaisesRegex(ValueError, "identity"):
            API["checked"](self.source, "0" * 64)

    def test_extent_and_exclusive_create(self):
        with self.assertRaises(FileExistsError):
            API["put"](self.source, b"changed")
        self.assertEqual(self.source.read_bytes(), self.data)
        empty = self.root / "empty"
        empty.touch()
        with self.assertRaisesRegex(ValueError, "extent"):
            API["checked"](empty, sha256(b"").hexdigest())

    def test_wheel_members(self):
        path = API["relative"]
        self.assertEqual(path("hepta/module.py").as_posix(), "hepta/module.py")
        for name in ("", "/", "a//b", ".", "../file", "/absolute", "./file", "a/../file"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                path(name)

    def test_refuse_before_native_launch(self):
        output = self.root / "new"
        with patch("subprocess.run", side_effect=AssertionError("unexpected native launch")), \
             patch("platform.machine", return_value="x86_64"), patch("sys.platform", "linux"):
            for dest, error in ((self.root, "new private output"), (output, "identity")):
                with self.assertRaisesRegex(ValueError, error):
                    API["install"](self.source, self.source, self.source, dest)
        self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
