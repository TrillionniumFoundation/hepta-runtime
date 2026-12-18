# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Original OS program and deadline preservation; no native executions."""
from __future__ import annotations

import ast
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
PATH = ROOT / "authoring/current_authority_g3/run_os.py"
spec = importlib.util.spec_from_file_location("current_os_replay_controls", PATH)
replay = importlib.util.module_from_spec(spec)
spec.loader.exec_module(replay)
ORIGINAL = (ROOT / "authoring/current_authority/qualify_os.py").read_bytes()


class OriginalOSReplayControls(unittest.TestCase):
    def function(self, raw, name):
        found = [node for node in ast.parse(raw).body
                 if isinstance(node, ast.FunctionDef) and node.name == name]
        self.assertEqual(len(found), 1)
        return found[0]

    def test_entire_original_program_is_reversibly_retained(self):
        raw, proof = replay.derive(ORIGINAL)
        inverse = raw.decode()
        for before, after in reversed(proof["edits"]):
            self.assertEqual(inverse.count(after), 1)
            inverse = inverse.replace(after, before, 1)
        self.assertEqual(inverse.encode(), ORIGINAL)
        self.assertIs(proof["whole_original_source_inverse_exact"], True)
        self.assertIs(proof["native_execution_inferred_from_source"], False)

    def test_original_executor_and_literal_test_deriver_are_whole_ast_exact(self):
        raw, _ = replay.derive(ORIGINAL)
        for name in ("execute", "rebase_test", "author_identity"):
            with self.subTest(function=name):
                self.assertEqual(ast.dump(self.function(raw, name), include_attributes=False),
                                 ast.dump(self.function(ORIGINAL, name), include_attributes=False))
        executor = self.function(raw, "execute")
        waits = [n for n in ast.walk(executor) if isinstance(n, ast.Call)
                 and isinstance(n.func, ast.Attribute) and n.func.attr == "wait"]
        self.assertTrue(any(any(k.arg == "timeout" and ast.literal_eval(k.value) == 120 for k in n.keywords)
                            for n in waits))

    def test_original_five_plus_six_strict_result_gate_is_unchanged(self):
        raw, _ = replay.derive(ORIGINAL)
        def result_loop(source):
            function = self.function(source, "qualify")
            loops = [n for n in ast.walk(function) if isinstance(n, ast.For)
                     and isinstance(n.target, ast.Tuple)
                     and [getattr(e, "id", None) for e in n.target.elts] == ["label", "count"]]
            self.assertEqual(len(loops), 1)
            return loops[0]
        self.assertEqual(ast.dump(result_loop(raw), include_attributes=False),
                         ast.dump(result_loop(ORIGINAL), include_attributes=False))
        self.assertEqual(ast.literal_eval(result_loop(raw).iter), (("loader", 5), ("transport", 6)))

    def test_complete_original_test_inventory_is_unchanged(self):
        raw, _ = replay.derive(ORIGINAL)
        def assigned(source):
            return next(n.value for n in ast.walk(self.function(source, "qualify"))
                        if isinstance(n, ast.Assign) and len(n.targets) == 1
                        and isinstance(n.targets[0], ast.Name) and n.targets[0].id == "test_names")
        self.assertEqual(ast.dump(assigned(raw), include_attributes=False),
                         ast.dump(assigned(ORIGINAL), include_attributes=False))
        self.assertEqual(len(ast.literal_eval(assigned(raw))), 7)

    def test_actual_owner_has_both_explicit_g3_directories(self):
        raw, _ = replay.derive(ORIGINAL)
        function = self.function(raw, "qualify")
        calls = [n for n in ast.walk(function) if isinstance(n, ast.Call)
                 and isinstance(n.func, ast.Name) and n.func.id == "CurrentPublicCompiler"]
        self.assertEqual(len(calls), 1)
        self.assertTrue({"g3_baseline", "g3_generations"} <= {k.arg for k in calls[0].keywords})
        single = [n for n in ast.walk(function) if isinstance(n, ast.Attribute)
                  and isinstance(n.value, ast.Name) and n.value.id == "compiler"
                  and n.attr in ("compiler", "compiler_sha256", "_core", "_loader")]
        self.assertEqual(single, [])

    def test_complete_packing_reader_replaces_only_old_producer_metadata_block(self):
        raw, proof = replay.derive(ORIGINAL)
        self.assertIs(proof["single_b3_metadata_admission_replaced_by_complete_multi_owner_producer_readback"], True)
        self.assertIn(b"admit_current_packing(compiler, prior, args)", raw)
        self.assertIn(b"admitted_packing.recheck()", raw)
        self.assertIn(b"complete_original_packing_buffers=admitted_packing.buffer_proof", raw)

    def test_probe_uses_fixed_registered_source_and_original_native_invoker(self):
        raw, _ = replay.derive(ORIGINAL)
        function = self.function(raw, "qualify")
        fixtures = [n for n in ast.walk(function) if isinstance(n, ast.Call)
                    and isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name)
                    and n.func.value.id == "registry" and n.func.attr == "fixture"]
        self.assertEqual(len(fixtures), 1)
        self.assertEqual([ast.literal_eval(a) for a in fixtures[0].args], ["os-loader-probe"])
        def invoke(source):
            return [ast.dump(n, include_attributes=False) for n in ast.walk(self.function(source, "qualify"))
                    if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "invoke"]
        self.assertEqual(invoke(raw), invoke(ORIGINAL))
        self.assertEqual(len(invoke(raw)), 1)

    def test_output_exclusive_claim_precedes_native_owner(self):
        raw, _ = replay.derive(ORIGINAL)
        calls = [n for n in ast.walk(self.function(raw, "qualify")) if isinstance(n, ast.Call)]
        mkdir = next(n for n in calls if isinstance(n.func, ast.Attribute)
                     and isinstance(n.func.value, ast.Name) and n.func.value.id == "output"
                     and n.func.attr == "mkdir")
        claim = next(n for n in calls if isinstance(n.func, ast.Name) and n.func.id == "current_driver_output_claimed")
        owner = next(n for n in calls if isinstance(n.func, ast.Name) and n.func.id == "CurrentPublicCompiler")
        self.assertLess(mkdir.lineno, claim.lineno)
        self.assertLess(claim.lineno, owner.lineno)
        self.assertNotIn("exist_ok", {k.arg for k in mkdir.keywords})

    def test_changed_original_source_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "original OS qualifier differs"):
            replay.derive(ORIGINAL + b"\n")

    def test_cached_module_refused_before_any_source_exec(self):
        name = "_current_os_cached_control"
        value = types.ModuleType(name)
        with mock.patch.dict(sys.modules, {name: value}):
            with self.assertRaisesRegex(ValueError, "already loaded"):
                replay.captured(name, PATH, b"raise AssertionError('not executed')")
            self.assertIs(sys.modules[name], value)

    def test_captured_bytes_execute_even_if_path_was_replaced(self):
        name = "_current_os_captured_control"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "selected.py"
            original = b"result = 17\n"
            path.write_bytes(b"raise AssertionError('substitute executed')\n")
            try:
                result = replay.captured(name, path, original)
                self.assertEqual(result.result, 17)
                self.assertEqual(result.__file__, str(path))
            finally:
                sys.modules.pop(name, None)

    def test_failed_captured_execution_discards_only_same_registration(self):
        name = "_current_os_failed_control"
        with self.assertRaisesRegex(RuntimeError, "controlled"):
            replay.captured(name, PATH, b"raise RuntimeError('controlled')\n")
        self.assertNotIn(name, sys.modules)

    def test_isolated_cli_requires_all_current_and_previous_receipt_selections(self):
        result = subprocess.run([sys.executable, "-I", "-B", str(PATH), "--help"],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        for option in ("--g3-baseline", "--g3-generations", "--packing-report-sha256",
                       "--packing-driver-report-sha256", "--packing-producer-commit"):
            self.assertIn(option, result.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
