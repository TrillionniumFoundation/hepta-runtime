#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Private source controls only. No Worker, transport or device is launched."""

import contextlib
from hashlib import sha256
import io
import json
from pathlib import Path
import runpy
import sys
import tempfile
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
API = runpy.run_path(str(HERE / "hia_arm64_pair_inputs.py"))
OBSERVER = runpy.run_path(str(HERE / "hia_arm64_host_pair.py"))
ORIGINAL = HERE / "hia_cross_host_lifecycle.py"


def inputs():
    fields = {"hosted_scalar_object_owner_profile": OBSERVER["PROFILE"]}
    for role, pin in API["MANIFESTS"].items():
        key = "hosted_scalar_object_" + role + "_manifest"
        fields[key] = "/components/" + role + "/manifest.json"
        fields[key + "_sha256"] = pin
    row = {"worker_sha256": API["WORKER"], "catalog_sha256": API["CATALOG"], "backend_sha256": "1" * 64}
    installation = {"fields": fields, "pins": {}, "selections": []}
    for n, key in enumerate(("android", "macos")):
        installation["pins"][key] = dict(row, backend_sha256=str(n + 2) * 64)
        installation["selections"].append(dict(label=key, profile=OBSERVER["TARGETS"][key]["profile"]))
    template = {"hia_worker": dict(row, host="worker", python_executable="/usr/bin/python3"),
                "hosts": {"worker": dict(platform="linux", execution_mode="operator", allow_execute=True,
                                         allow_write=True, allow_job_network=True, allow_detached_fallback=False)}}
    return installation, template


class Inputs(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.trial = self.root / "trial"
        self.previous, self.template = inputs()

    def issue(self, *, target="android", pin=None, session="/session"):
        old, data = (self.root / "template", self.root / "calibration")
        old.write_bytes(API["encoded"](self.template))
        data.write_bytes(API["encoded"](self.previous))
        observed = pin or sha256(data.read_bytes()).hexdigest()
        return API["prepare"](old, data, observed, Path("/source"), Path(session), target, self.trial)

    def test_checked_observer_help_and_groups(self):
        self.assertEqual(sha256(ORIGINAL.read_bytes()).hexdigest(), API["GATE"])
        self.assertEqual(sorted(i for g in OBSERVER["GROUPS"].values() for i in g), list(range(11)))
        for target in OBSERVER["TARGETS"].values():
            self.assertEqual(len(set(target["objects"])), 11)
        with patch.object(sys, "argv", ["program", "--help"]), contextlib.redirect_stdout(io.StringIO()) as log, \
             self.assertRaises(SystemExit) as caught:
            OBSERVER["launch"]()
        self.assertEqual(caught.exception.code, 0)
        self.assertIn("--group {six,small,large}", log.getvalue())

    def test_fresh_controlled_paths_and_flags(self):
        with patch("subprocess.run", side_effect=AssertionError("unexpected launch")), \
             patch("subprocess.Popen", side_effect=AssertionError("unexpected launch")):
            self.assertFalse(self.issue()["launched"])
        doc = json.loads((self.trial / "qa.json").read_bytes())
        worker = doc["hia_worker"]
        self.assertEqual(doc["hosts"]["worker"]["allowed_write_path_prefixes"], ["/session"])
        self.assertEqual(worker["working_directory"], "/source")
        self.assertEqual(worker["backend_sha256"], self.previous["pins"]["android"]["backend_sha256"])
        flags = OBSERVER["arguments"](worker)
        self.assertEqual(len(flags), 28)
        self.assertEqual(flags[0::2], ["--hosted-scalar-object-profile", "--hosted-scalar-object-owner-profile"]
            + ["--hosted-scalar-object-" + role + "-manifest" + suffix
               for role in ("lowering", "container", "core-admission", "json-decode", "json-canonical", "packet")
               for suffix in ("", "-sha256")])
        with self.assertRaises(FileExistsError):
            self.issue()

    def test_stale_pins_and_extra_selectors(self):
        with self.assertRaisesRegex(ValueError, "digest differs"):
            self.issue(pin="0" * 64)
        for k in API["MANIFESTS"]:
            self.previous, self.template = inputs()
            self.previous["fields"]["hosted_scalar_object_" + k + "_manifest_sha256"] = "0" * 64
            with self.subTest(field=k), self.assertRaisesRegex(ValueError, "owner differs"):
                self.issue()
        for k in ("selfhost_compiler_manifest", "hosted_scalar_object_proof_profile",
                  "worker_release_manifest", "typed_scalar_workspace_profile"):
            self.previous, self.template = inputs()
            self.template["hia_worker"][k] = "unexpected"
            with self.subTest(field=k), self.assertRaisesRegex(ValueError, "six-owner"):
                self.issue()
        self.assertFalse(self.trial.exists())

    def test_foreign_fields_and_remote_overlap(self):
        for k in ("host", "python_executable", "state_root"):
            self.previous, self.template = inputs()
            self.previous["fields"][k] = "/other"
            with self.subTest(field=k), self.assertRaisesRegex(ValueError, "owner fields"):
                self.issue()
        self.previous, self.template = inputs()
        for path in ("/", "local", "/source", "/components/fresh", "/source/../session"):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "overlap"):
                self.issue(session=path)
        self.assertFalse(self.trial.exists())

    def test_changed_component_and_driver(self):
        with self.assertRaisesRegex(ValueError, "manifest digest"):
            API["validate"]({"container/manifest.json": b"changed"})
        with self.assertRaisesRegex(ValueError, "input digest"):
            API["module"]("hia_cross_host_lifecycle.py", "0" * 64)


if __name__ == "__main__":
    unittest.main()
