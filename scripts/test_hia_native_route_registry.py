#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Negative controls for selected source dispatch and catalog admission."""
from __future__ import annotations

import copy
import importlib.util
import json
import os
import re
from pathlib import Path
import py_compile
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_native_route_registry as registry
import hia_native_public_source as public_source

ROOT = Path(__file__).resolve().parents[1]


class CurrentSourceRegistrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.expected = registry.source_registry(ROOT)
        cls.files = {
            registry.BUILDER, registry.ENTRYPOINT, registry.BINDING,
            registry.MIGRATION, registry.README, registry.DECLARATION,
            registry.CATALOG_COMPOSITION, registry.FRONTEND_COMPOSITION,
            registry.ENGINE, *registry.INTEGRATIONS,
            registry.CURRENT_CATALOG, registry.PRIOR_CATALOG,
            registry.PRIOR_VALIDATOR, registry.PRIOR_COMPOSITION,
            registry.CURRENT_VALIDATOR, registry.CURRENT_COMPOSITION,
            cls.expected["frontend"], "native/bellman_port_component.json",
            ".github/workflows/ci.yml",
        }
        cls.files.update(row["owner_source"] for row in cls.expected["routes"] if row["owner_source"])
        cls.typed = registry._typed_catalog_module(ROOT)
        cls.files.update(cls.typed["SOURCE_FILES"])
        cls.files.update(cls.typed[key] for key in ("RELATION", "BUILDER", "PRIOR_VALIDATOR",
                                                   "PRIOR_COMPOSITION", "VALIDATOR", "COMPOSITION"))
        cls.files.add(registry.TYPED_CATALOG_HELPER)

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-source-registration-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        for name in sorted(self.files):
            destination = self.root / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, destination)

    def json(self, name):
        return json.loads((self.root / name).read_bytes())

    def put_json(self, name, value):
        (self.root / name).write_bytes(registry.encoded(value))

    def replace(self, name, old, new):
        path = self.root / name
        text = path.read_text()
        self.assertEqual(text.count(old), 1)
        path.write_text(text.replace(old, new, 1))

    def rebind_frontend(self):
        proof = self.json(registry.FRONTEND_COMPOSITION)
        proof["source"] = registry.identity((self.root / self.expected["frontend"]).read_bytes())
        self.put_json(registry.FRONTEND_COMPOSITION, proof)

    def test_actual_hia_selection_covers_complete_declaration_domain(self):
        result = registry.verify_registry_documents(self.root)
        self.assertEqual(result["source_registered_route_count"], 36)
        self.assertEqual(result["source_unregistered_route_count"], 100)
        self.assertEqual(result["declaration_count"], 136)
        self.assertIn("process_list", result["registered_tools"])
        self.assertIn("process_start", result["unregistered_tools"])
        self.assertIn("shell", result["unregistered_tools"])
        self.assertEqual(result["direct_hia_members"], 165)
        self.assertEqual(result["descriptor_slots"], 142)
        self.assertTrue(all(result[flag] is False for flag in registry.FALSE_FLAGS))
        self.assertTrue(all(row["public_qualified"] is False for row in result["routes"]))

    def test_canonical_parameter_continuation_preserves_distinct_owner_routes(self):
        rows = {row["name"]: row for row in registry.source_registry(self.root)["routes"]}
        for name, expected in {
            "host_list": (1, 6, 11), "effective_config": (2, 6, 11),
            "execution_shadow_admit": (3, 7, 20), "view": (4, 4, 2),
            "binary_write": (17, 17, 73), "hia_adopt": (32, 32, 98),
            "service_status": (40, 40, 120), "process_list": (41, 41, 128),
            "host_processes": (44, 44, 126),
        }.items():
            self.assertEqual(tuple(rows[name][key] for key in
                                   ("tool_selector", "child_selector", "owner_slot")), expected)

    def test_hia_selector_removal_is_detected_even_after_composition_rebind(self):
        path = self.root / self.expected["frontend"]
        source = path.read_text()
        start = source.index("fn f29(")
        end = source.index("\nfn ", start)
        body = source[start:end]
        matches = re.findall(r'^  v\d+:u64 = const\(\) \{"value":41\}$', body, re.M)
        self.assertEqual(len(matches), 1)
        old = matches[0]
        self.assertEqual(body.count(old), 1)
        path.write_text(source[:start] + body.replace(old, old.replace('"value":41', '"value":0')) + source[end:])
        self.rebind_frontend()
        with self.assertRaisesRegex(ValueError, "actual HIA selectors differ"):
            registry.source_registry(self.root)

    def test_frontend_integration_extent_is_checked(self):
        self.replace(registry.INTEGRATIONS[-1],
                     "    .byte 128 /* selector41: process_list */",
                     "    .byte 128, 0 /* selector41: process_list */")
        with self.assertRaisesRegex(ValueError, "selector extent"):
            registry.source_registry(self.root)

    def test_builder_cannot_self_declare_an_unimplemented_route(self):
        path = self.root / registry.BUILDER
        text = path.read_text()
        anchor = "'source_registered_tools': ['batch_edit'"
        self.assertEqual(text.count(anchor), 1)
        path.write_text(text.replace(anchor, "'source_registered_tools': ['shell', 'batch_edit'", 1))
        with self.assertRaisesRegex(ValueError, "actual HIA selectors differ"):
            registry.source_registry(self.root)

    def test_registered_owner_requires_actual_selected_source(self):
        row = next(row for row in self.expected["routes"] if row["name"] == "process_list")
        (self.root / row["owner_source"]).unlink()
        with self.assertRaisesRegex(ValueError, "missing regular source"):
            registry.source_registry(self.root)

    def test_unknown_hia_operation_cannot_be_assumed_successful(self):
        raw = (self.root / self.expected["frontend"]).read_bytes()
        start = raw.index(b"fn f29(")
        raw = raw[:start] + raw[start:].replace(b" = const()", b" = host.execute()", 1)
        program = registry.HiaSelector(raw, "f12")
        with self.assertRaisesRegex(ValueError, "unsupported selector operation"):
            program.run("f29", [bytearray(4096), 0, 4])

    def test_manifest_drift_is_rejected(self):
        manifest = self.json(registry.BINDING)
        manifest["source_registration"]["source_registered_route_count"] = 22
        self.put_json(registry.BINDING, manifest)
        with self.assertRaisesRegex(ValueError, "registration manifest differs"):
            registry.verify_registry_documents(self.root)

    def test_readme_and_migration_drift_are_rejected_independently(self):
        path = self.root / registry.README
        original = path.read_bytes()
        self.replace(registry.README, "36 source-registered routes", "22 source-registered routes")
        with self.assertRaisesRegex(ValueError, "README registration differs"):
            registry.verify_registry_documents(self.root)
        path.write_bytes(original)
        document = self.json(registry.MIGRATION)
        row = next(row for row in document["legacy_tool_handlers"] if row["name"] == "hia_adopt")
        row["source_registered"] = False
        self.put_json(registry.MIGRATION, document)
        with self.assertRaisesRegex(ValueError, "migration registration differs"):
            registry.verify_registry_documents(self.root)

    def test_registration_cannot_promote_production_qualification(self):
        document = self.json(registry.MIGRATION)
        document["production_activated"] = True
        self.put_json(registry.MIGRATION, document)
        with self.assertRaisesRegex(ValueError, "production qualification"):
            registry.verify_registry_documents(self.root)

    def test_current_validator_preserves_the_whole_prior_program(self):
        report = registry.verify_current_validator(self.root)
        self.assertTrue(report["whole_prior_program_inverse_exact"])
        raw, proof = registry.derive_current_validator(self.root)
        self.assertEqual(proof["changed_functions"], ["f57"])
        self.assertEqual(len(proof["catalog_constant_changes"]), 9)
        self.assertEqual(raw, (self.root / self.typed["VALIDATOR"]).read_bytes())
        self.assertEqual(proof["source"]["sha256"],
                         "9e757c053d4c7410576b1ea1e025c9bfaa024c26b7afd4f946b6098aae2603be")
        self.assertFalse(report["native_executed"])

    def test_schema_change_needs_more_than_a_catalog_digest_update(self):
        catalog = self.json(registry.CURRENT_CATALOG)
        catalog["tools"][0]["description"] += " changed"
        self.put_json(registry.CURRENT_CATALOG, catalog)
        with self.assertRaisesRegex(ValueError, "tool schema changed"):
            registry.derive_current_validator(self.root)

    def test_current_validator_tamper_and_stale_selected_member_are_rejected(self):
        path = self.root / self.typed["VALIDATOR"]
        original = path.read_bytes()
        path.write_bytes(original + b"\n")
        with self.assertRaisesRegex(ValueError, "typed catalog complete source identity differs"):
            registry.verify_current_validator(self.root)
        path.write_bytes(original)
        self.replace(registry.BUILDER,
                     "'config_validation_span_native_jobs_current_catalog_v3'",
                     "'config_validation_span_native_jobs_current_catalog_v2'")
        with self.assertRaisesRegex(ValueError, "typed catalog complete source identity differs"):
            registry.verify_current_validator(self.root)

    def test_original_source_author_replays_the_complete_current_binding(self):
        import subprocess
        original_mapping = json.loads((ROOT / public_source.MAP).read_bytes())
        original_binding = (ROOT / registry.BINDING).read_bytes()
        binding = json.loads(original_binding)
        overlay = self.root / "complete-overlay"
        overlay.mkdir()
        names = set(binding["sources"]) | {public_source.INODE_PROFILE}
        for name in sorted(names):
            destination = overlay / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, destination)
        (overlay / public_source.MAP).unlink()
        prior = ROOT / (public_source.PRIOR_ROOT + registry.BINDING)
        shutil.copy2(prior, overlay / registry.BINDING)
        builder_path = self.root / "reviewed-builder.json"
        builder_path.write_bytes(registry.encoded({
            "schema": "hepta.runtime.public-hia-service.default-builder-author.v1",
            "whole_original_builder_inverse_exact": True, "prior_sources": 1554,
            "prior_builder": original_mapping["prior_builder"],
            "current_builder": original_mapping["current_builder"],
            "builder_changes": original_mapping["builder_changes"],
        }))
        additions_path = self.root / "reviewed-additions.json"
        additions_path.write_bytes(registry.encoded({"files": original_mapping["additions"]}))
        author = "authoring/public_hia_worker_v1/author_source_relation.py"
        command = [sys.executable, "-I", "-B", str(overlay / author),
                   "--source", str(overlay), "--builder-composition", str(builder_path),
                   "--additions", str(additions_path)]
        for index, (name, replacement) in enumerate(sorted(original_mapping["replacement_files"].items())):
            path = self.root / ("reviewed-replacement-" + str(index) + ".json")
            path.write_bytes(registry.encoded({
                "schema": "hepta.runtime.public-hia-service.entrypoint-author.v1",
                "whole_original_entrypoint_inverse_exact": True, "path": name,
                **{key: replacement[key] for key in ("prior", "current", "changes")},
            }))
            command.extend(["--replacement-composition", str(path)])
        result = subprocess.run(command, capture_output=True, text=True, timeout=90, check=False)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual((overlay / public_source.MAP).read_bytes(), (ROOT / public_source.MAP).read_bytes())
        self.assertEqual((overlay / public_source.SELF).read_bytes(), (ROOT / public_source.SELF).read_bytes())
        self.assertEqual((overlay / registry.BINDING).read_bytes(), original_binding)
        self.assertEqual((ROOT / registry.BINDING).read_bytes(), original_binding)

    def test_both_ci_lanes_run_checks_and_source_bytes_ignore_stale_pyc(self):
        workflow = (self.root / ".github/workflows/ci.yml").read_text()
        self.assertEqual(workflow.count("- name: Current HIA source registration consistency"), 2)
        self.assertEqual(workflow.count(
            "/usr/bin/python3 -I -B scripts/hia_native_route_registry.py --source ."), 2)
        self.assertEqual(workflow.count(
            "/usr/bin/python3 -B -m unittest discover -s scripts -p 'test_hia_native_route_registry.py' -v"), 2)
        path = self.root / public_source.REGISTRY_CHECK
        path.parent.mkdir(parents=True, exist_ok=True)
        admitted = b"PROOF = 'source'\n"
        cached = b"PROOF = 'cached'\n"
        self.assertEqual(len(admitted), len(cached))
        path.write_bytes(cached)
        path.chmod(0o644)
        stamp = path.stat()
        py_compile.compile(str(path), doraise=True)
        path.write_bytes(admitted)
        os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        mapping = {"additions": {public_source.REGISTRY_CHECK: public_source.pin(admitted, 0o644)}}
        module = public_source.registry_module(self.root, mapping)
        self.assertEqual(module.PROOF, "source")


if __name__ == "__main__":
    unittest.main()
