#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Refuse mixed main Rust tuples and preserve the whole original test domain."""
from pathlib import Path
import ast
import json
import shutil
import tempfile
import types
import unittest

ROOT = Path(__file__).resolve(strict=True).parents[2]
HERE = "authoring/main_runtime_composition/"


def load(path):
    result = types.ModuleType("main_source_test_" + path.stem)
    result.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True), result.__dict__)
    return result


class MainSourceControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compose = load(ROOT / HERE / "compose.py")
        cls.reader, cls.relation = cls.compose.reader(ROOT)
        cls.original = load(ROOT / HERE / "retained/.github/scripts/hia_native_prepare.py")

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-main-source-control-")
        self.root = Path(self.temporary.name)
        names = {HERE + "rust_inputs.json", HERE + "read_relation.py"}
        for group in self.relation["groups"].values():
            names.update(group["files"])
            names.update(row["fixture"] for row in group["files"].values())
            names.update(group["auxiliary"])
        for name in names:
            target = self.root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, target)

    def tearDown(self):
        self.temporary.cleanup()

    def selected(self, kind):
        preceding = (self.original.historical_products if kind == "production"
                     else self.original.historical_runtime_references)
        return self.reader.historical(self.root, kind, self.compose.RELATION_PIN, preceding)

    def test_new_complete_production_and_reference_tuples_restore_original_bytes(self):
        for kind in self.relation["groups"]:
            restored, receipt = self.selected(kind)
            self.assertEqual(len(restored), 3)
            key = "source_pair" if kind == "production" else "source_profile"
            self.assertEqual(receipt[key], self.compose.PROFILE)
            self.assertEqual(receipt["preceding_source_relation"][key],
                             self.relation["groups"][kind]["prior_profile"])
            self.assertEqual(set(receipt["current_files"]), set(self.relation["groups"][kind]["files"]))
            for name, raw in restored.items():
                self.assertEqual(self.reader.pin(raw, 0o644), receipt["historical_input_files"][name])
            self.assertIsNone(receipt["current_product_source_commit"])
            for flag in ("current_product_qualified", "historical_pass_relabelled", "production_activated"):
                self.assertFalse(receipt[flag])

    def test_complete_preceding_profiles_are_still_selected_without_relabelling(self):
        for kind, group in self.relation["groups"].items():
            for name, row in group["files"].items():
                shutil.copy2(self.root / row["fixture"], self.root / name)
            _, receipt = self.selected(kind)
            key = "source_pair" if kind == "production" else "source_profile"
            self.assertEqual(receipt[key], group["prior_profile"])
            self.assertNotIn("complete_main_rust_source_relation", receipt)

    def test_every_complete_member_byte_change_is_refused(self):
        for kind, group in self.relation["groups"].items():
            for name in group["files"]:
                path = self.root / name
                original = path.read_bytes()
                try:
                    path.write_bytes(original + b"\n")
                    with self.subTest(kind=kind, name=name), self.assertRaises(ValueError):
                        self.selected(kind)
                finally:
                    path.write_bytes(original)

    def test_every_complete_member_mode_change_is_refused(self):
        for kind, group in self.relation["groups"].items():
            for name in group["files"]:
                path = self.root / name
                try:
                    path.chmod(0o600)
                    with self.subTest(kind=kind, name=name), self.assertRaises(ValueError):
                        self.selected(kind)
                finally:
                    path.chmod(0o644)

    def test_mixed_old_jobs_and_new_server_is_refused(self):
        row = self.relation["groups"]["production"]["files"]["src/mcp/runtime/jobs.rs"]
        shutil.copy2(self.root / row["fixture"], self.root / "src/mcp/runtime/jobs.rs")
        with self.assertRaisesRegex(ValueError, "production source tuple differs"):
            self.selected("production")

    def test_mixed_historical_reference_member_is_refused(self):
        name = "src/mcp/runtime/config_tests.rs"
        shutil.copy2(self.root / (self.original.RUNTIME_REFERENCE_ROOT + name), self.root / name)
        with self.assertRaisesRegex(ValueError, "runtime reference source tuple differs"):
            self.selected("reference")

    def test_a_relation_cannot_self_authorize_a_new_member(self):
        path = self.root / HERE / "rust_inputs.json"
        value = json.loads(path.read_bytes())
        name = "src/mcp/runtime/config.rs"
        changed = (self.root / name).read_bytes() + b"\n"
        (self.root / name).write_bytes(changed)
        value["groups"]["reference"]["files"][name]["current"] = self.reader.pin(changed, 0o644)
        path.write_bytes(self.compose.encoded(value))
        with self.assertRaisesRegex(ValueError, "fixed main Rust relation differs"):
            self.selected("reference")

    def test_changed_retained_complete_preimage_is_refused(self):
        for kind, group in self.relation["groups"].items():
            name = next(iter(group["files"].values()))["fixture"]
            path = self.root / name
            raw = path.read_bytes()
            try:
                path.write_bytes(raw + b"\n")
                with self.subTest(kind=kind), self.assertRaises(ValueError):
                    self.selected(kind)
            finally:
                path.write_bytes(raw)

    def test_each_preceding_authority_is_still_fixed(self):
        for kind, group in self.relation["groups"].items():
            for name in group["auxiliary"]:
                path = self.root / name
                raw = path.read_bytes()
                try:
                    path.write_bytes(raw + b"\n")
                    with self.subTest(kind=kind, name=name), self.assertRaises(ValueError):
                        self.selected(kind)
                finally:
                    path.write_bytes(raw)

    def test_whole_preparation_program_inverse_and_original_bodies_are_exact(self):
        raw = (ROOT / HERE / "retained/.github/scripts/hia_native_prepare.py").read_bytes()
        current, relation = self.compose.prepare(raw, ROOT)
        reverse = current.decode()
        for change in reversed(relation["changes"]):
            self.assertEqual(reverse.count(change["after"]), 1)
            reverse = reverse.replace(change["after"], change["before"], 1)
        self.assertEqual(reverse.encode(), raw)
        old = [node for node in ast.parse(raw).body if isinstance(node, (ast.FunctionDef, ast.ClassDef))]
        new = ast.parse(current).body
        for node in old:
            found = [item for item in new if type(item) is type(node) and item.name == node.name]
            self.assertEqual(ast.dump(node, include_attributes=False), ast.dump(found[0], include_attributes=False))

    def test_all_seventy_original_preparation_test_methods_are_unchanged(self):
        original = (ROOT / HERE / "retained/.github/scripts/test_hia_native_prepare.py").read_bytes()
        changed, proof = self.compose.controls(original)
        def tests(raw):
            return {(group.name, case.name): ast.dump(case, include_attributes=False)
                for group in ast.parse(raw).body if isinstance(group, ast.ClassDef)
                for case in group.body if isinstance(case, ast.FunctionDef) and case.name.startswith("test_")}
        self.assertEqual(len(tests(original)), 70)
        self.assertEqual(tests(original), tests(changed))
        self.assertTrue(proof["all_original_test_method_asts_unchanged"])

    def test_original_configuration_author_bodies_and_hia_bytes_are_retained(self):
        current = load(ROOT / self.compose.CONFIG)
        original = load(ROOT / HERE / "retained" / self.compose.CONFIG)
        self.assertEqual(current.PINS, original.PINS)
        raw, proof = current.verify_selected(ROOT)
        self.assertEqual(proof["schema"], "hepta.runtime.public-observation-current-config-main69.v1")
        self.assertTrue(proof["whole_current_rust_configuration_inverse_exact"])
        self.assertTrue(proof["actual_current_operator_predicate_unchanged"])
        self.assertFalse(proof["whole_current_rust_crate_qualified"])
        self.assertEqual(current.pin(raw), proof["preceding_complete_configuration_composition"]["source"])

    def test_both_original_ci_backpressure_blocks_are_preserved(self):
        raw = (ROOT / HERE / "retained/.github/workflows/ci.yml").read_bytes()
        current, proof = self.compose.ci(raw, ROOT)
        self.assertEqual(self.reader.pin(current, 0o644), json.loads(
            (ROOT / HERE / "ci_inputs.json").read_bytes())["current"])
        self.assertEqual(current.count(b"tests/check_mcp_diagnostic_backpressure.py"), 2)
        self.assertTrue(proof["whole_prior_ci_inverse_exact"])

    def test_original_fixture_selection_requires_the_whole_current_reference_tuple(self):
        self.assertEqual(self.reader.fixture_root(self.root, "reference", self.compose.RELATION_PIN),
                         self.root / HERE / "retained")
        path = self.root / "src/mcp/runtime/config.rs"
        path.write_bytes(path.read_bytes() + b"\n")
        self.assertEqual(self.reader.fixture_root(self.root, "reference", self.compose.RELATION_PIN), self.root)


if __name__ == "__main__":
    unittest.main()
