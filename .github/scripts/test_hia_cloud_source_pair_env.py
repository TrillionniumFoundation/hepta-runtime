#!/usr/bin/env python3
"""Finite environment admission checks; no generator or native product."""
from __future__ import annotations
import importlib.util, json, os, pathlib, sys, tempfile, time, unittest
from unittest import mock
ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import local_qualification as qualification
spec = importlib.util.spec_from_file_location("cloud_pair", ROOT / ".github/scripts/hia_cloud_source_pair.py")
driver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(driver)
BASE = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}
class CloudEnvironmentTests(unittest.TestCase):
    def test_exact_observed_key_projection(self):
        given = {**BASE, "LD_LIBRARY_PATH": "/observed/library", "PKG_CONFIG_PATH": "/observed/pkg",
                 "UNRELATED_LITERAL": "preserved", "LD_PRELOAD": "/unexpected/preload"}
        with mock.patch.dict(os.environ, given, clear=True):
            actual, removed = driver.command_environment()
            self.assertEqual(dict(os.environ), given)
        self.assertEqual(removed, ["LD_LIBRARY_PATH", "PKG_CONFIG_PATH"])
        self.assertEqual(actual, {k:v for k,v in given.items() if k not in removed})
    def test_original_guard_rejects_observed_environment(self):
        with mock.patch.dict(os.environ, {**BASE, "LD_LIBRARY_PATH": "/observed/library",
                                         "PKG_CONFIG_PATH": "/observed/pkg"}, clear=True):
            with self.assertRaisesRegex(qualification.QualificationError, "LD_LIBRARY_PATH, PKG_CONFIG_PATH"):
                qualification.safe_env(ROOT)
    def test_projected_environment_passes_original_guard(self):
        with mock.patch.dict(os.environ, {**BASE, "LD_LIBRARY_PATH": "/observed/library",
                                         "PKG_CONFIG_PATH": "/observed/pkg"}, clear=True):
            actual, removed = driver.command_environment()
        with mock.patch.dict(os.environ, actual, clear=True):
            admitted = qualification.safe_env(ROOT)
        self.assertEqual(removed, ["LD_LIBRARY_PATH", "PKG_CONFIG_PATH"])
        self.assertNotIn("LD_LIBRARY_PATH", admitted)
        self.assertNotIn("PKG_CONFIG_PATH", admitted)
    def test_other_override_remains_refused(self):
        with mock.patch.dict(os.environ, {**BASE, "LD_PRELOAD": "/unexpected/preload"}, clear=True):
            actual, removed = driver.command_environment()
        self.assertEqual(removed, [])
        with mock.patch.dict(os.environ, actual, clear=True):
            with self.assertRaisesRegex(qualification.QualificationError, "LD_PRELOAD"):
                qualification.safe_env(ROOT)
    def test_actual_child_receives_projected_environment(self):
        code = "import json,os;print(json.dumps({k:os.environ.get(k) for k in ('LD_LIBRARY_PATH','PKG_CONFIG_PATH','UNRELATED_LITERAL')}))"
        with tempfile.TemporaryDirectory() as directory:
            destination = pathlib.Path(directory)
            with mock.patch.dict(os.environ, {**BASE, "LD_LIBRARY_PATH": "/observed/library",
                    "PKG_CONFIG_PATH": "/observed/pkg", "UNRELATED_LITERAL": "preserved"}, clear=True):
                raw = driver.run_command([sys.executable, "-I", "-B", "-c", code],
                                         ROOT, destination, "environment-child", time.monotonic()+10, 5)
            self.assertEqual(json.loads(raw), {"LD_LIBRARY_PATH": None,
                             "PKG_CONFIG_PATH": None, "UNRELATED_LITERAL": "preserved"})
            report = json.loads((destination/"commands/environment-child/COMMAND.json").read_bytes())
            self.assertEqual(report["removed_setup_python_environment_keys"], ["LD_LIBRARY_PATH", "PKG_CONFIG_PATH"])
            self.assertEqual(report["returncode"], 0)
            self.assertFalse(report["timed_out"])
if __name__ == "__main__":
    unittest.main(verbosity=2)
