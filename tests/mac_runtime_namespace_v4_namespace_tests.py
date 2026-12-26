#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Read-only directory proof controls, using actual local Unix descriptors."""
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[1]
path = ROOT / "src/mcp/runtime/operator_namespace_identity_v4.py"
spec = importlib.util.spec_from_file_location("namespace_v4_readonly_identity", path)
P = importlib.util.module_from_spec(spec)
spec.loader.exec_module(P)


class NamespaceControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="namespace-identity-v4-", dir=ROOT / "tests")
        self.root = Path(self.temp.name)
        self.jobs = self.root / "jobs"
        self.jobs.mkdir(mode=0o700)

    def tearDown(self):
        self.temp.cleanup()

    def test_actual_boot_and_each_directory_descriptor_are_bound_without_writes(self):
        before = self.jobs.stat()
        result = P.identity(str(self.jobs))
        self.assertEqual(str(uuid.UUID(result["boot_session"])), result["boot_session"])
        self.assertEqual((before.st_dev,before.st_ino,os.geteuid(),0o700),
                         tuple(result[k] for k in ("device","inode","uid","mode")))
        parents = [Path("/")]
        for component in self.jobs.parts[1:]: parents.append(parents[-1] / component)
        self.assertEqual([{"device":p.stat().st_dev,"inode":p.stat().st_ino} for p in parents], result["ancestors"])
        self.assertEqual([],list(self.jobs.iterdir()))
        self.assertEqual(before.st_mtime_ns,self.jobs.stat().st_mtime_ns)

    def test_missing_root_is_refused_without_creating_it(self):
        missing = self.root / "absent"
        with self.assertRaises(FileNotFoundError): P.identity(str(missing))
        self.assertFalse(missing.exists())

    def test_alias_and_nonprivate_root_are_refused(self):
        alias = self.root / "alias"
        alias.symlink_to(self.jobs, target_is_directory=True)
        with self.assertRaises(OSError): P.identity(str(alias))
        self.jobs.chmod(0o755)
        with self.assertRaisesRegex(ValueError,"private owned"): P.identity(str(self.jobs))

    def test_writable_ancestor_and_noncanonical_spelling_are_refused(self):
        for value in (str(self.jobs)+"/",str(self.root)+"/./jobs",str(self.root)+"/x/../jobs",str(self.root)+"//jobs"):
            with self.subTest(path=value),self.assertRaises(ValueError): P.identity(value)
        self.root.chmod(0o777)
        with self.assertRaisesRegex(ValueError,"untrusted namespace ancestor"): P.identity(str(self.jobs))


if __name__ == "__main__":
    unittest.main()
