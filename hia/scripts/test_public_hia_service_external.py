#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Controls for the original service-author source admission boundary."""
from __future__ import annotations

import hashlib
import importlib._bootstrap_external
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
UPSTREAM = "authoring/public_hia_service_upstream"
MANIFEST = "native/public_hia_service_external_sources.json"
BUILDER = "scripts/public_hia_service_external.py"


class OriginalServiceSourceAdmissionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.storage = tempfile.TemporaryDirectory(prefix="hia-service-authors-")
        cls.base = Path(cls.storage.name) / "base"
        manifest = json.loads((ROOT / MANIFEST).read_bytes())
        names = {MANIFEST, BUILDER, *manifest["runtime_files"]}
        names.update(UPSTREAM + "/" + name for name in manifest["files"])
        for name in sorted(names):
            target = cls.base / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, target)
        cls.manifest = manifest

    @classmethod
    def tearDownClass(cls):
        cls.storage.cleanup()

    def setUp(self):
        self.root = Path(self.storage.name) / self.id().rsplit(".", 1)[-1]
        shutil.copytree(self.base, self.root)

    def invoke(self, success=False, reason=None, prefix=""):
        target = self.root.parent / (self.root.name + "-authors")
        if prefix:
            code = (prefix + "\nimport runpy,sys\n"
                    "sys.argv=" + repr([str(self.root / BUILDER), "--admit-authors",
                                        str(self.root), str(target)]) +
                    "\nrunpy.run_path(sys.argv[0],run_name='__main__')\n")
            command = [sys.executable, "-I", "-B", "-c", code]
        else:
            command = [sys.executable, "-I", "-B", str(self.root / BUILDER),
                       "--admit-authors", str(self.root), str(target)]
        actual = subprocess.run(command, capture_output=True, timeout=120, check=False)
        if not success:
            self.assertNotEqual(actual.returncode, 0)
            self.assertIn(reason.encode(), actual.stderr)
            self.assertFalse((target / "authors.json").exists())
            return
        self.assertEqual((actual.returncode, actual.stderr), (0, b""), actual.stderr.decode())
        raw = (target / "authors.json").read_bytes()
        report = json.loads(raw)
        self.assertEqual(json.loads(actual.stdout),
                         {"status": "COMPLETE_ORIGINAL_AUTHORS_REPRODUCED",
                          "report": {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}})
        self.assertTrue(report["all_64_original_component_authors_exact"])
        self.assertTrue(report["source_bytes_executed_directly"])
        self.assertEqual(len(report["original_component_roles"]), 64)
        self.assertEqual(len(report["original_components"]), 62)
        self.assertEqual(report["absent_author_inputs"], self.manifest["absent_inputs"])

    def write_manifest(self, value):
        (self.root / MANIFEST).write_text(json.dumps(value, sort_keys=True) + "\n")

    def test_all_original_component_authors_reproduce(self):
        self.invoke(success=True)

    def test_timestamp_valid_poisoned_bytecode_cannot_replace_source(self):
        source = self.root / UPSTREAM / "tools/generate_hia_mcp_service.py"
        cache = Path(importlib.util.cache_from_source(str(source)))
        cache.parent.mkdir(parents=True, exist_ok=True)
        code = compile("raise RuntimeError('POISONED_AUTHOR_BYTECODE')\n", str(source), "exec")
        stat = source.stat()
        cache.write_bytes(importlib._bootstrap_external._code_to_timestamp_pyc(
            code, int(stat.st_mtime), stat.st_size))
        control = subprocess.run(
            [sys.executable, "-I", "-B", "-c",
             "import sys;sys.path.insert(0," + repr(str(self.root / UPSTREAM)) +
             ");import tools.generate_hia_mcp_service"],
            capture_output=True, timeout=120, check=False)
        self.assertNotEqual(control.returncode, 0)
        self.assertIn(b"POISONED_AUTHOR_BYTECODE", control.stderr)
        self.invoke(success=True)

    def test_changed_bound_source_is_rejected(self):
        path = self.root / UPSTREAM / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json"
        path.write_bytes(path.read_bytes() + b" ")
        self.invoke(reason="complete retained upstream source differs")

    def test_optional_input_must_remain_absent(self):
        self.assertEqual(self.manifest["absent_inputs"],
                         ["hepta/_data/native/default/full_cost/pin.json"])
        path = self.root / UPSTREAM / self.manifest["absent_inputs"][0]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{}\n")
        self.invoke(reason="an author input required to be absent exists")

    def test_absent_input_cannot_be_a_dangling_symlink(self):
        path = self.root / UPSTREAM / self.manifest["absent_inputs"][0]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.symlink_to("missing-pin-target.json")
        self.invoke(reason="absent author input traverses a symlink")

    def test_python_file_outside_manifest_cannot_load(self):
        manifest = json.loads((self.root / MANIFEST).read_bytes())
        del manifest["files"]["tools/generate_hia_mcp_service.py"]
        self.write_manifest(manifest)
        self.invoke(reason="unbound original author import: tools.generate_hia_mcp_service")

    def test_opened_data_outside_manifest_is_rejected(self):
        manifest = json.loads((self.root / MANIFEST).read_bytes())
        del manifest["files"]["tools/hia_request_history_debug_ranges.json"]
        self.write_manifest(manifest)
        self.invoke(reason="an author opened unbound source data: tools/hia_request_history_debug_ranges.json")

    def test_preloaded_author_package_is_rejected(self):
        self.invoke(reason="original author package was loaded before source admission",
                    prefix="import sys;sys.path.insert(0," + repr(str(self.root / UPSTREAM)) +
                           ");import tools.generate_hia_mcp_service")


if __name__ == "__main__":
    unittest.main()
