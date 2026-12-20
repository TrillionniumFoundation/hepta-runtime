#!/usr/bin/env python3
# Copyright 2026 Trillionnium Foundation
# SPDX-License-Identifier: Apache-2.0
"""Configuration consistency controls; these do not execute a native route."""
from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "hia_source_pair_generator", ROOT / "scripts/generate_hia_source_pair.py")
generator = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(generator)


class SourcePairGenerationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-source-pair-config-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        paths = {generator.SELECTION, generator.CATALOG, *generator.DOCS, *generator.CATALOG_DRIVERS,
                 *(path for path, _ in generator.SELECTORS),
                 "scripts/generate_hia_source_pair.py",
                 ".github/workflows/hia-worker-terminal-native.yml"}
        for path in paths:
            destination = self.root / path
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / path, destination)

    def configured_source(self, source: str) -> None:
        path = self.root / generator.SELECTION
        selection = json.loads(path.read_text())
        selection["hepta_source_sha"] = source
        path.write_text(json.dumps(selection) + "\n")

    def test_checked_in_current_selection_and_catalog_are_consistent(self) -> None:
        report = generator.synchronize(ROOT)
        self.assertEqual(report["status"], "PASS", report)
        self.assertFalse(report["qualification_performed"])
        catalog = (ROOT / generator.CATALOG).read_bytes()
        self.assertEqual(report["selection"]["catalog_sha256"], hashlib.sha256(catalog).hexdigest())
        self.assertEqual(report["selection"]["tool_count"], len(json.loads(catalog)["tools"]))

    def test_one_source_choice_updates_all_active_defaults_and_preserves_history(self) -> None:
        historical = self.root / ".github/workflows/hia-worker-terminal-native.yml"
        original_history = historical.read_bytes()
        source = "0123456789abcdef0123456789abcdef01234567"
        self.configured_source(source)
        report = generator.synchronize(self.root, write=True)
        self.assertEqual(report["status"], "UPDATED")
        self.assertEqual(set(report["changed_files"]),
                         {*generator.DOCS, *(path for path, _ in generator.SELECTORS)})
        for path, pattern in generator.SELECTORS:
            text = (self.root / path).read_text()
            self.assertEqual(len(re.findall(pattern, text, re.MULTILINE)), 1)
            self.assertIn(source, text)
        audited = (self.root / generator.SELECTORS[0][0]).read_text()
        self.assertIn("${{ inputs.hepta_source_sha || '" + source + "' }}", audited)
        self.assertEqual(historical.read_bytes(), original_history)
        self.assertEqual(generator.synchronize(self.root)["status"], "PASS")

    def test_common_native_candidate_drift_is_checked_without_changing_historical_worker(self) -> None:
        common = self.root / ".github/workflows/hia-common-native-integration.yml"
        historical = self.root / ".github/workflows/hia-worker-terminal-native.yml"
        original_history = historical.read_bytes()
        current = common.read_text()
        selected = generator.selection(self.root)["hepta_source_sha"]
        stale = current.replace(selected, "21328c9acefd6edc105cf92106026b15758ca11c")
        self.assertNotEqual(stale, current)
        common.write_text(stale)
        report = generator.synchronize(self.root)
        self.assertEqual(report["status"], "DRIFT")
        self.assertEqual(report["changed_files"], [".github/workflows/hia-common-native-integration.yml"])
        self.assertEqual(common.read_text(), stale)
        self.assertFalse(report["qualification_performed"])
        generator.synchronize(self.root, write=True)
        self.assertEqual(common.read_text(), current)
        self.assertEqual(historical.read_bytes(), original_history)

    def test_leaf_reuse_lane_drift_is_detected_and_repaired_from_the_active_pair(self) -> None:
        relative = ".github/workflows/hia-scalar-leaf-reuse-integration.yml"
        lane = self.root / relative
        current = lane.read_bytes()
        selected = generator.selection(self.root)["hepta_source_sha"].encode()
        stale = current.replace(selected, b"21328c9acefd6edc105cf92106026b15758ca11c")
        self.assertNotEqual(stale, current)
        lane.write_bytes(stale)
        report = generator.synchronize(self.root)
        self.assertEqual(report["status"], "DRIFT")
        self.assertEqual(report["changed_files"], [relative])
        self.assertEqual(lane.read_bytes(), stale)
        generator.synchronize(self.root, write=True)
        self.assertEqual(lane.read_bytes(), current)
        self.assertFalse(report["qualification_performed"])

    def test_document_drift_check_is_read_only_and_write_is_idempotent(self) -> None:
        path = self.root / generator.DOCS[0]
        current = path.read_text()
        stale = current.replace(generator.BEGIN + "\n", generator.BEGIN + "\nStale value.\n")
        path.write_text(stale)
        report = generator.synchronize(self.root)
        self.assertEqual(report["status"], "DRIFT")
        self.assertEqual(report["changed_files"], [generator.DOCS[0]])
        self.assertEqual(path.read_text(), stale)
        self.assertEqual(generator.synchronize(self.root, write=True)["status"], "UPDATED")
        self.assertEqual(path.read_text(), current)
        self.assertEqual(generator.synchronize(self.root, write=True)["changed_files"], [])

    def test_catalog_identity_and_tool_count_come_from_actual_bytes(self) -> None:
        path = self.root / generator.CATALOG
        catalog = json.loads(path.read_text())
        catalog["tools"].append({"name": "fixture_extra_tool"})
        path.write_text(json.dumps(catalog, indent=2) + "\n")
        generator.synchronize(self.root, write=True)
        selection = generator.selection(self.root)
        self.assertEqual(selection["tool_count"], len(catalog["tools"]))
        self.assertEqual(selection["catalog_bytes"], len(path.read_bytes()))
        expected = hashlib.sha256(path.read_bytes()).hexdigest()
        for relative in generator.CATALOG_DRIVERS:
            driver = ast.parse((self.root / relative).read_text())
            assignments = {node.targets[0].id: ast.literal_eval(node.value)
                           for node in driver.body if isinstance(node, ast.Assign)
                           and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
                           and node.targets[0].id in {"HEPTA_SOURCE", "CATALOG_SHA256"}}
            self.assertEqual(assignments["CATALOG_SHA256"], expected, relative)
        for relative in generator.DOCS:
            document = (self.root / relative).read_text()
            self.assertIn(expected, document)
            self.assertIn(f"contains {len(catalog['tools'])} tools", document)
        self.assertFalse(generator.synchronize(self.root)["qualification_performed"])

    def test_invalid_or_duplicate_source_configuration_is_an_error(self) -> None:
        self.configured_source("main")
        with self.assertRaisesRegex(generator.SourcePairError, "exact lowercase"):
            generator.generated_files(self.root)
        path = self.root / generator.SELECTION
        path.write_text('{"schema": "a", "schema": "b"}')
        with self.assertRaisesRegex(generator.SourcePairError, "duplicate JSON key"):
            generator.generated_files(self.root)

    def test_missing_owned_surface_aborts_before_any_write(self) -> None:
        self.configured_source("0123456789abcdef0123456789abcdef01234567")
        damaged = self.root / generator.DOCS[-1]
        damaged.write_text(damaged.read_text().replace(generator.END, ""))
        snapshot = {str(path): path.read_bytes() for path in self.root.rglob("*") if path.is_file()}
        with self.assertRaisesRegex(generator.SourcePairError, "generated source-pair block"):
            generator.synchronize(self.root, write=True)
        self.assertEqual(snapshot,
                         {str(path): path.read_bytes() for path in self.root.rglob("*") if path.is_file()})

    def test_ci_checks_all_owned_configuration_surfaces(self) -> None:
        workflow = (ROOT / ".github/workflows/repository-hygiene.yml").read_text()
        self.assertIn("scripts/generate_hia_source_pair.py --check", workflow)
        self.assertIn("tests/test_generate_hia_source_pair.py -v", workflow)
        for path in (generator.SELECTION, generator.CATALOG, "scripts/generate_hia_source_pair.py",
                     *generator.DOCS, *(path for path, _ in generator.SELECTORS[:-1])):
            self.assertEqual(workflow.count("      - '" + path + "'"), 2, path)

    def test_changed_inputs_during_render_do_not_write_or_report_another_pair(self) -> None:
        pair = generator.selection(self.root)
        changed = {**pair, "hepta_source_sha": "0123456789abcdef0123456789abcdef01234567"}
        original = (self.root / generator.DOCS[0]).read_bytes()
        with mock.patch.object(generator, "selection", side_effect=[pair, changed]):
            with self.assertRaisesRegex(generator.SourcePairError, "changed during rendering"):
                generator.synchronize(self.root, write=True)
        self.assertEqual((self.root / generator.DOCS[0]).read_bytes(), original)

    def test_cli_status_exit_codes_and_output_streams(self) -> None:
        def run(mode):
            return subprocess.run(
                [sys.executable, "-I", "-B", str(self.root / "scripts/generate_hia_source_pair.py"), mode],
                capture_output=True, text=True, timeout=15, check=False)

        checked = run("--check")
        self.assertEqual(checked.returncode, 0, checked.stderr)
        self.assertEqual(json.loads(checked.stdout)["status"], "PASS")
        self.assertEqual(checked.stderr, "")
        self.configured_source("0123456789abcdef0123456789abcdef01234567")
        stale = run("--check")
        self.assertEqual(stale.returncode, 1, stale.stderr)
        self.assertEqual(json.loads(stale.stdout)["status"], "DRIFT")
        self.assertEqual(stale.stderr, "")
        written = run("--write")
        self.assertEqual(written.returncode, 0, written.stderr)
        self.assertEqual(json.loads(written.stdout)["status"], "UPDATED")
        self.assertEqual(run("--check").returncode, 0)
        self.configured_source("main")
        invalid = run("--check")
        self.assertEqual(invalid.returncode, 2)
        self.assertEqual(invalid.stdout, "")
        self.assertEqual(json.loads(invalid.stderr)["status"], "ERROR")


if __name__ == "__main__":
    unittest.main()
