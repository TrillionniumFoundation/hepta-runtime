# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Source and dispatch refusals; synthetic child returns grant no native qualification."""
from __future__ import annotations
import ast
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tests"))
import public_hia_service_compiler as compiler
import public_hia_service_external as frozen
import public_hia_service_external_1419 as current
import test_hia_current_public_build_entry as original

PROOF = "authoring/current_service_1419_v1/SOURCE_ADAPTERS.json"
OLD_MANIFEST = "native/public_hia_service_current_sources.json"


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def inverse(row, raw):
    if pin(raw) != {key: row["current"][key] for key in ("bytes", "sha256")}:
        raise ValueError("complete current source differs")
    text = raw.decode()
    for before, after in reversed(row["changes"]):
        if text.count(after) != 1:
            raise ValueError("complete inverse anchor differs")
        text = text.replace(after, before, 1)
    if pin(text.encode()) != {key: row["original"][key] for key in ("bytes", "sha256")}:
        raise ValueError("complete original source differs")
    return text.encode()


class Current1419SourceControls(unittest.TestCase):
    def fixture(self, temporary):
        root, folder = original.ServicePropagationControls().prepare(temporary)
        original.put(root / compiler.CURRENT_1419_BUILDER, b"synthetic selected builder\n")
        original.put(root / compiler.CURRENT_1419_EXTERNAL,
                     (ROOT / compiler.CURRENT_1419_EXTERNAL).read_bytes())
        return root, folder

    def build(self, root, folder):
        return compiler.build_fresh_service(root, root, root / "cold.json", folder,
            compiler_profile=original.PROFILE, external_sources=compiler.CURRENT_1419_EXTERNAL)

    def test_entire_derived_authors_and_dispatch_restore_complete_originals(self):
        proof = json.loads((ROOT / PROOF).read_bytes())
        self.assertEqual(proof["parent_commit"], "a76a64883fcec6dc6a56a5081caaa4ac464647ba")
        self.assertTrue(proof["original_domains_and_native_budgets_unchanged"])
        for row in [*proof["derived_sources"], proof["compiler_dispatch"]]:
            with self.subTest(path=row["current_path"]):
                self.assertTrue(row["whole_original_source_inverse_exact"])
                raw = (ROOT / row["current_path"]).read_bytes()
                self.assertEqual(inverse(row, raw), (ROOT / row["original_path"]).read_bytes())
                with self.assertRaises(ValueError):
                    inverse(row, raw + b"\n")
        for name in ("native_execution_qualified", "production_activated", "whole_runtime_replaced"):
            self.assertFalse(proof[name])
        self.assertFalse(proof["compiler_dispatch"]["native_failure_fallback_allowed"])

    def test_complete_builder_functions_roles_and_original_checks_are_unchanged(self):
        def functions(path):
            return {node.name: ast.dump(node, include_attributes=False)
                    for node in ast.parse(path.read_bytes()).body
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}
        self.assertEqual(functions(ROOT / compiler.CURRENT_1419_BUILDER),
                         functions(ROOT / "scripts/public_hia_service_external.py"))
        for name in ("SERVICE_ROLES", "BRIDGE_ROLES", "AUDIT_ROLES", "UPSTREAM_ADAPTERS",
                     "CURRENT_SCHEMA", "CURRENT_PROFILE"):
            self.assertEqual(getattr(current, name), getattr(frozen, name))

    def test_real_current_contract_and_every_source_member_are_read_and_admitted(self):
        value = json.loads((ROOT / compiler.CURRENT_1419_EXTERNAL).read_bytes())
        before = current.admit(ROOT, value)
        contract = current.current_author_contract(value, before)
        self.assertEqual(value["source_file_count"], len(value["files"]))
        self.assertEqual(set(value["files"]),
                         set(contract["files"]) | current.UPSTREAM_ADAPTERS | {current.CURRENT_CONTRACT})
        for key, expected in compiler.CURRENT_1419_SOURCE.items():
            self.assertEqual(value[key], expected)
        self.assertEqual(value["pending_upstream_correction"], {})
        self.assertEqual(value["absent_inputs"], contract["absent_inputs"])

    def test_frozen_03b2_and_1419_domains_refuse_cross_selection(self):
        old = json.loads((ROOT / OLD_MANIFEST).read_bytes())
        new = json.loads((ROOT / compiler.CURRENT_1419_EXTERNAL).read_bytes())
        self.assertEqual(old["reviewed_source"], "03b2e88c5c4b512d72331cc9870909ef59ea5556")
        self.assertEqual(old["reviewed_source_tree"], "fba47fd1fb257411a68c8f3f0ae3f29716151ae4")
        frozen.source_profile(old)
        current.source_profile(new)
        with self.assertRaisesRegex(ValueError, "source profile differs"):
            frozen.source_profile(new)
        with self.assertRaisesRegex(ValueError, "source profile differs"):
            current.source_profile(old)
        self.assertEqual(compiler.selected_service_builder(ROOT, OLD_MANIFEST), compiler.BUILDER)
        self.assertEqual(compiler.selected_service_builder(ROOT, compiler.CURRENT_1419_EXTERNAL),
                         compiler.CURRENT_1419_BUILDER)

    def test_all_five_wrong_identity_fields_refuse_before_child_execution(self):
        for field in compiler.CURRENT_1419_SOURCE:
            with self.subTest(field=field), tempfile.TemporaryDirectory() as temporary:
                root, folder = self.fixture(temporary)
                path = root / compiler.CURRENT_1419_EXTERNAL
                value = json.loads(path.read_bytes())
                value[field] = "wrong explicit domain"
                path.write_text(json.dumps(value))
                with mock.patch.object(compiler.subprocess, "run") as run:
                    with self.assertRaisesRegex(ValueError, "1419 service source domain differs"):
                        self.build(root, folder)
                    run.assert_not_called()

    def test_direct_construction_rejects_domain_before_compiler_admission(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, folder = self.fixture(temporary)
            path = root / compiler.CURRENT_1419_EXTERNAL
            value = json.loads(path.read_bytes())
            value["reviewed_source"] = "0" * 40
            path.write_text(json.dumps(value))
            with mock.patch.object(compiler, "current_g3_module") as g3, \
                    mock.patch.object(compiler, "CurrentServiceCompiler") as single:
                with self.assertRaisesRegex(ValueError, "1419 service source domain differs"):
                    compiler.construct(root, root, root / "cold.json", folder / "direct",
                        compiler_profile=original.PROFILE,
                        external_sources=compiler.CURRENT_1419_EXTERNAL)
                g3.assert_not_called()
                single.assert_not_called()

    def test_duplicate_identity_and_physical_alias_are_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, _ = self.fixture(temporary)
            path = root / compiler.CURRENT_1419_EXTERNAL
            raw = path.read_bytes()
            path.write_bytes(raw.replace(b"{", b'{"reviewed_source":"duplicate",', 1))
            with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
                compiler.selected_service_builder(root, compiler.CURRENT_1419_EXTERNAL)
            path.unlink()
            target = original.put(root / "native/alias_target.json", raw)
            path.symlink_to(target)
            with self.assertRaises(ValueError):
                compiler.selected_service_builder(root, compiler.CURRENT_1419_EXTERNAL)

    def test_selected_builder_is_captured_and_failed_child_does_not_fallback(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, folder = self.fixture(temporary)
            with mock.patch.object(compiler.subprocess, "run",
                                   return_value=types.SimpleNamespace(returncode=13)) as run:
                with self.assertRaisesRegex(ValueError, "construction failed"):
                    self.build(root, folder)
                self.assertEqual(run.call_count, 1)
            process = json.loads((folder / "public-hia-current-compiler/PROCESS.json").read_bytes())
            self.assertEqual((process["returncode"], process["status"]), (13, "FAIL"))
            for name in (compiler.CURRENT_1419_EXTERNAL, compiler.CURRENT_1419_BUILDER):
                self.assertEqual(process["source_inputs"][name], pin((root / name).read_bytes()))

    def test_late_manifest_and_builder_mutations_refuse_without_fallback(self):
        for name in (compiler.CURRENT_1419_EXTERNAL, compiler.CURRENT_1419_BUILDER):
            with self.subTest(path=name), tempfile.TemporaryDirectory() as temporary:
                root, folder = self.fixture(temporary)
                def mutate(command, **kwargs):
                    path = root / name
                    path.write_bytes(path.read_bytes() + b"\n")
                    return types.SimpleNamespace(returncode=0)
                with mock.patch.object(compiler.subprocess, "run", side_effect=mutate) as run:
                    with self.assertRaisesRegex(ValueError, "adapter sources changed"):
                        self.build(root, folder)
                    self.assertEqual(run.call_count, 1)


if __name__ == "__main__":
    assert sys.flags.optimize == 0
    unittest.main(verbosity=2)
