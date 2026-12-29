#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Offline controls for the private HIASET01 wheel observer."""

from hashlib import sha256
import json
from pathlib import Path
import runpy
import stat
import tempfile
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
API = runpy.run_path(str(HERE / "hia_collection_prepare.py"))
GATE = HERE / "hia_cross_host_lifecycle.py"


def template():
    return {"hosts": {"only": {"execution_mode": "operator", "platform": "linux", "allow_execute": True,
                               "allow_write": True, "allow_job_network": True, "allow_detached_fallback": False}},
            "hia_worker": dict(API["IDENTITY"], host="only", working_directory="/source",
                               python_executable="/bin/python3")}


class CollectionTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.out = Path(directory.name).resolve() / "trial"

    def issue(self, doc=None, base="/collection", session="/session"):
        return API["prepare"](template() if doc is None else doc, base, session, self.out, GATE)

    def test_exact_observer_and_config(self):
        doc = template()
        with patch("subprocess.run", side_effect=AssertionError("unexpected launch")), \
             patch("subprocess.Popen", side_effect=AssertionError("unexpected launch")):
            report = self.issue(doc)
        self.assertEqual(doc, template())
        self.assertFalse(report["worker_started"])
        self.assertEqual(report["members"], 29)
        program = self.out / "observe.py"
        self.assertEqual(sha256(program.read_bytes()).hexdigest(), report["gate_sha256"])
        self.assertEqual(stat.S_IMODE(self.out.stat().st_mode), 0o700)
        for p in (program, self.out / "qa.json"):
            self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o400)
        module = runpy.run_path(str(program))
        probe = module["remote_probe_source"]()
        compile(probe, "<probe>", "exec")
        self.assertIn("len(entries)==535", probe)
        self.assertIn("len(pins)==29", probe)
        self.assertIn("root=pathlib.Path('/source')", probe)
        self.assertIn('and observed.get("native_helpers_sha256") == worker["native_helpers_sha256"]',
                      program.read_text())
        config = json.loads((self.out / "qa.json").read_bytes())
        _, host, worker = module["validate_config"](config, self.out / "qualified", Path("/session"))
        self.assertEqual(worker["working_directory"], "/collection/installed")
        self.assertEqual(host["allowed_write_path_prefixes"], ["/session"])
        self.assertEqual(worker["native_helpers_manifest"],
                         "/collection/depot/" + API["COLLECTION"] + "/worker-bundle.json")
        self.assertEqual(worker["native_helpers_sha256"], API["INVENTORY"]["worker-bundle.json"])
        with self.assertRaises(ValueError):
            self.issue()

    def test_session_next_to_installation(self):
        self.issue(session="/collection/session")
        self.assertFalse((self.out / "qualified").exists())

    def test_trial_directory_separation(self):
        for base, session in (("/collection", "/collection"), ("/collection", "/collection/installed"),
                              ("/collection", "/collection/depot/data"), ("/source/trial", "/session"),
                              ("/collection", "/source"), ("/session/data", "/session")):
            with self.subTest(base=base, session=session), self.assertRaises(ValueError):
                self.issue(base=base, session=session)
        self.assertFalse(self.out.exists())

    def test_remote_literals(self):
        for invalid in ("relative", "/", "//data", "/data/../other", "/data/./extra", "/data/", "/two words",
                        "/quote'", '/quote"', "/newline\n", "/slash\\", "/data/@WHEEL@"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                self.issue(base=invalid)
        self.assertFalse(self.out.exists())

    def test_template_pins(self):
        for name in ("backend_sha256", "catalog_sha256", "worker_sha256"):
            doc = template()
            doc["hia_worker"][name] = "0" * 64
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.issue(doc)
        self.assertFalse(self.out.exists())

    def test_original_config_checks(self):
        doc = template()
        doc["hosts"]["only"]["allow_execute"] = False
        with self.assertRaises(ValueError):
            self.issue(doc)
        self.assertFalse(self.out.exists())

    def test_changed_gate(self):
        gate = self.out.with_name("changed.py")
        gate.write_bytes(GATE.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "expected Runtime"):
            API["prepare"](template(), "/collection", "/session", self.out, gate)
        self.assertFalse(self.out.exists())


if __name__ == "__main__":
    unittest.main()
