#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Controls for the original service-author source admission boundary."""
from __future__ import annotations

import copy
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


class PairedAuthorOutputDomainTests(unittest.TestCase):
    """The original authority declares four outputs for the two HIA roles."""

    @classmethod
    def setUpClass(cls):
        def load(name, relative):
            path = ROOT / relative
            spec = importlib.util.spec_from_file_location(name, path)
            module = importlib.util.module_from_spec(spec)
            exec(compile(path.read_bytes(), str(path), "exec"), module.__dict__)
            return module
        cls.builder = load("paired_output_builder", BUILDER)
        cls.helper = load("paired_output_authority", "scripts/hia_native_audit_intent.py")
        cls.profile_raw = (ROOT / cls.builder.PAIR_PROFILE).read_bytes()
        cls.profile = json.loads(cls.profile_raw)

    def setUp(self):
        self.storage = tempfile.TemporaryDirectory(prefix="hia-paired-outputs-")
        self.addCleanup(self.storage.cleanup)
        self.root = Path(self.storage.name)
        self.profile_path = self.root / self.builder.PAIR_PROFILE
        self.profile_path.parent.mkdir(parents=True)
        self.profile_path.write_bytes(self.profile_raw)
        self.profile_path.chmod(0o644)
        self.receipt = {
            "original_profile": self.builder.pin(self.profile_raw),
            "historical_hepta_source": {
                "commit": self.profile["hepta_commit"], "tree": self.profile["hepta_tree"]},
            "outputs": copy.deepcopy(self.profile["hepta_output"]),
        }

    def check(self):
        return self.builder.paired_output_pins(self.root, self.helper, self.receipt)

    def test_all_four_original_outputs_are_required_and_accepted(self):
        actual = self.check()
        self.assertEqual(actual, self.profile["hepta_output"])
        self.assertEqual(len(actual), 4)
        self.assertEqual(sum(name.endswith(".hepta") for name in actual), 2)

    def test_two_hia_outputs_alone_are_not_the_original_author_domain(self):
        self.receipt["outputs"] = {name: value for name, value in self.receipt["outputs"].items()
                                   if name.endswith(".hepta")}
        with self.assertRaisesRegex(ValueError, "complete paired role output domain differs"):
            self.check()

    def test_each_missing_output_is_rejected(self):
        for name in self.profile["hepta_output"]:
            with self.subTest(name=name):
                self.receipt["outputs"] = copy.deepcopy(self.profile["hepta_output"])
                del self.receipt["outputs"][name]
                with self.assertRaisesRegex(ValueError, "complete paired role output domain differs"):
                    self.check()

    def test_extra_or_aliased_output_is_rejected(self):
        for name in ("extra.py", "../mcp_job_bridge_audit.hepta", "./mcp_job_bridge_audit.hepta"):
            with self.subTest(name=name):
                self.receipt["outputs"] = copy.deepcopy(self.profile["hepta_output"])
                self.receipt["outputs"][name] = self.helper.INNER_PINS["audit"]
                with self.assertRaisesRegex(ValueError, "complete paired role output domain differs"):
                    self.check()

    def test_every_output_size_and_digest_remain_pinned(self):
        for name in self.profile["hepta_output"]:
            for field, changed in (("bytes", 0), ("sha256", "0" * 64)):
                with self.subTest(name=name, field=field):
                    self.receipt["outputs"] = copy.deepcopy(self.profile["hepta_output"])
                    self.receipt["outputs"][name][field] = changed
                    with self.assertRaisesRegex(ValueError, "complete paired role output domain differs"):
                        self.check()

    def test_receipt_cannot_substitute_another_original_profile(self):
        self.receipt["original_profile"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "paired output profile authority differs"):
            self.check()

    def test_receipt_cannot_substitute_either_historical_source_identity(self):
        for field in ("commit", "tree"):
            with self.subTest(field=field):
                original = self.receipt["historical_hepta_source"][field]
                self.receipt["historical_hepta_source"][field] = "0" * 40
                with self.assertRaisesRegex(ValueError, "paired output profile authority differs"):
                    self.check()
                self.receipt["historical_hepta_source"][field] = original

    def test_rehashed_replacement_profile_cannot_change_authority(self):
        changed = copy.deepcopy(self.profile)
        changed["hepta_output"]["mcp_job_bridge_audit.hepta"]["sha256"] = "0" * 64
        raw = (json.dumps(changed, sort_keys=True, indent=2) + "\n").encode()
        self.profile_path.write_bytes(raw)
        self.receipt["original_profile"] = self.builder.pin(raw)
        self.receipt["outputs"] = changed["hepta_output"]
        with self.assertRaisesRegex(ValueError, "complete original paired author profile differs"):
            self.check()

    def test_original_profile_mode_is_required(self):
        self.profile_path.chmod(0o600)
        with self.assertRaisesRegex(ValueError, "source file custody differs"):
            self.check()

    def test_original_profile_cannot_be_a_symlink(self):
        original = self.root / "original-profile.json"
        self.profile_path.rename(original)
        self.profile_path.symlink_to(original)
        with self.assertRaisesRegex(ValueError, "source file custody differs"):
            self.check()

    def test_duplicate_receipt_output_is_rejected_before_domain_admission(self):
        name = "mcp_job_bridge_audit.hepta"
        raw = '{"outputs":{' + json.dumps(name) + ':{} ,' + json.dumps(name) + ':{}}}'
        with self.assertRaisesRegex(ValueError, "duplicate source manifest key"):
            json.loads(raw, object_pairs_hook=self.builder.unique)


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
