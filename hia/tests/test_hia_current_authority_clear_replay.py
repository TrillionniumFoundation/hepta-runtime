# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Complete original clear admission and semantic guard preservation; no native calls."""
from __future__ import annotations

import ast
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
PATH = ROOT / "authoring/current_authority_g3/run_clear.py"
spec = importlib.util.spec_from_file_location("current_clear_replay_controls", PATH)
replay = importlib.util.module_from_spec(spec)
spec.loader.exec_module(replay)
ORIGINAL = (ROOT / "authoring/current_authority/qualify_clear.py").read_bytes()


class OriginalClearReplayControls(unittest.TestCase):
    def function(self, raw, name):
        return replay.complete_function(raw, name)

    def test_complete_original_qualifier_inverse(self):
        raw, proof = replay.derive(ORIGINAL)
        inverse = raw.decode()
        for before, after in reversed(proof["edits"]):
            self.assertEqual(inverse.count(after), 1)
            inverse = inverse.replace(after, before, 1)
        self.assertEqual(inverse.encode(), ORIGINAL)
        self.assertIs(proof["native_execution_inferred_from_source"], False)

    def test_all_original_source_and_reader_functions_are_exact(self):
        raw, _ = replay.derive(ORIGINAL)
        for name in ("identity", "derive", "original_tree_proof", "reader_changes"):
            with self.subTest(function=name):
                self.assertEqual(ast.dump(self.function(raw, name), include_attributes=False),
                                 ast.dump(self.function(ORIGINAL, name), include_attributes=False))

    def test_original_run_pairs_invocation_and_complete_final_gate_unchanged(self):
        raw, _ = replay.derive(ORIGINAL)
        def statements(source):
            function = self.function(source, "qualify")
            selected = []
            for node in ast.walk(function):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Subscript):
                    if isinstance(node.func.value, ast.Name) and node.func.value.id == "lane_namespace":
                        selected.append(ast.dump(node, include_attributes=False))
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "require":
                    if any(isinstance(arg, ast.Constant) and arg.value ==
                           "complete original current clear domain or reader controls differ" for arg in node.args):
                        selected.append(ast.dump(node, include_attributes=False))
            return selected
        self.assertEqual(statements(raw), statements(ORIGINAL))
        self.assertEqual(len(statements(raw)), 2)

    def test_original_readonly_activation_and_four_mutations_unchanged(self):
        raw, _ = replay.derive(ORIGINAL)
        def selected(source):
            return [ast.dump(n, include_attributes=False) for n in ast.walk(self.function(source, "qualify"))
                    if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                    and isinstance(n.func.value, ast.Name)
                    and n.func.value.id in ("guard_module", "controls")]
        self.assertEqual(selected(raw), selected(ORIGINAL))
        self.assertEqual(len(selected(raw)), 2)

    def test_output_claim_precedes_complete_compiler_and_packing_admission(self):
        raw, _ = replay.derive(ORIGINAL)
        calls = [node for node in ast.walk(self.function(raw, "qualify")) if isinstance(node, ast.Call)]
        claim = next(n for n in calls if isinstance(n.func, ast.Name) and n.func.id == "current_driver_output_claimed")
        owner = next(n for n in calls if isinstance(n.func, ast.Name) and n.func.id == "CurrentPublicCompiler")
        prepare = next(n for n in calls if isinstance(n.func, ast.Name) and n.func.id == "current_clear_prepare")
        mkdir = next(n for n in calls if isinstance(n.func, ast.Attribute) and n.func.attr == "mkdir"
                     and isinstance(n.func.value, ast.Name) and n.func.value.id == "out")
        self.assertNotIn("exist_ok", {k.arg for k in mkdir.keywords})
        self.assertLess(mkdir.lineno, claim.lineno)
        self.assertLess(claim.lineno, owner.lineno)
        self.assertLess(owner.lineno, prepare.lineno)
        self.assertTrue({"g3_baseline", "g3_generations"} <= {k.arg for k in owner.keywords})

    def test_no_single_compiler_property_is_used_by_derived_qualification(self):
        raw, _ = replay.derive(ORIGINAL)
        values = [n for n in ast.walk(ast.parse(raw)) if isinstance(n, ast.Attribute)
                  and isinstance(n.value, ast.Name) and n.value.id == "compiler"
                  and n.attr in ("compiler", "compiler_sha256")]
        self.assertEqual(values, [])
        self.assertIn(b'"single_image_pin_scope": "actual-four-cold-b3-member-producer-only"', raw)
        self.assertIn(b'"compiler_custody": compiler.bootstrap()', raw)

    def test_changed_original_qualifier_refused_before_execution(self):
        with self.assertRaisesRegex(ValueError, "original clear qualifier differs"):
            replay.derive(ORIGINAL + b"\n")

    def test_four_fixed_sources_keep_complete_non_entry_bodies(self):
        sys.path.insert(0, str(ROOT / "authoring/public_hia_service_current"))
        from hepta.hia_agent_assembly import assemble_program
        folder = ROOT / "authoring/current_authority/clear_original"
        originals = {name: (folder / name).read_bytes()
                     for name in ("before.hepta", "candidate.hepta", "probe_entry.txt")}
        values, proof = replay.fixed_sources(originals, assemble_program)
        self.assertEqual(set(values), set(replay.ROLES))
        self.assertEqual(values["before-owner"], originals["before.hepta"])
        self.assertEqual(values["after-owner"], originals["candidate.hepta"])
        for side in ("before", "after"):
            a = assemble_program(values[side + "-owner"]).as_dict()
            b = assemble_program(values[side + "-helper"]).as_dict()
            self.assertEqual(a["functions"][1:], b["functions"][1:])
            self.assertIs(proof[side]["all_non_entry_function_asts_exact"], True)

    def test_extra_source_and_ambiguous_entry_refused(self):
        values = {"before.hepta": b"fn f0()\nend\n", "candidate.hepta": b"fn f0()\nend\n",
                  "probe_entry.txt": b"fn f0()\nend\n"}
        with self.assertRaisesRegex(ValueError, "fixed clear source domain"):
            replay.fixed_sources({**values, "unselected.hepta": b"x"}, mock.Mock())
        values["before.hepta"] *= 2
        with self.assertRaisesRegex(ValueError, "one original clear entry"):
            replay.fixed_sources(values, mock.Mock())

    def test_unknown_role_and_wrong_path_rejected_before_compile(self):
        state = object.__new__(replay.ClearMembers)
        state.compiled = {}
        state.output = Path("/controlled")
        state.paths = {name: Path("/controlled") / (name + ".hepta") for name in replay.ROLES}
        state.owner = types.SimpleNamespace(_compile_admitted=mock.Mock())
        for name, path in (("foreign", "/controlled/before-owner.hepta"),
                           ("before-owner", "/foreign/source.hepta"),
                           ("after-owner", "/controlled/after-owner.hepta")):
            with self.subTest(name=name, path=path), self.assertRaisesRegex(ValueError, "ordered fixed clear"):
                state.compile(name, Path(path), Path("/controlled/capture"))
        state.owner._compile_admitted.assert_not_called()

    def test_actual_g3_result_is_not_relabelled_as_cold_receipt(self):
        state = object.__new__(replay.ClearMembers)
        state.compiled = {}
        state.output = Path("/controlled")
        state.paths = {"before-owner": Path("/controlled/before-owner.hepta")}
        state.expected = {"before-owner": b"complete selected source"}
        state.recheck = mock.Mock()
        source = state.expected["before-owner"]
        original = {"producer_path": "recursive-bool-g3"}
        state.capture = mock.Mock(side_effect=[source, json.dumps(original).encode()])
        manifest = Path("/controlled/manifest.json")
        registration = {"original_native_manifest": {"path": "/controlled/native/manifest.json"}}
        state.owner = types.SimpleNamespace(_compile_admitted=mock.Mock(return_value=manifest),
            admit_member=mock.Mock(return_value=original), manifests={str(manifest): registration})
        state.api = types.SimpleNamespace(unique=lambda pairs: dict(pairs))
        state.pair = types.SimpleNamespace(admit_inner=mock.Mock())
        with self.assertRaisesRegex(ValueError, "actual cold-B3 producer"):
            state.compile("before-owner", state.paths["before-owner"], state.output / "capture")
        state.pair.admit_inner.assert_not_called()

    def test_after_owner_requires_complete_same_tuple_packed_image(self):
        state = object.__new__(replay.ClearMembers)
        state.compiled = dict.fromkeys(replay.ROLES)
        state.expected = {"after-owner": b"actual source"}
        state.recheck = mock.Mock()
        source = replay.pin(state.expected["after-owner"])
        state.packing = types.SimpleNamespace(profile={"members": [{"source": "native/caller_authority.hepta",
            "source_sha256": source["sha256"], "image_bytes": 3, "image_sha256": replay.pin(b"abc")["sha256"]}]})
        image = {"source_pin": source, "pin": replay.pin(b"abc")}
        state.check_owner(image)
        for changed in ({**image, "pin": replay.pin(b"abd")},
                        {**image, "source_pin": replay.pin(b"other source")}):
            with self.assertRaisesRegex(ValueError, "packed owner and fresh clear owner"):
                state.check_owner(changed)
        state.packing.profile["members"] *= 2
        with self.assertRaisesRegex(ValueError, "packed owner and fresh clear owner"):
            state.check_owner(image)

    def test_cold_identity_requires_all_four_actual_producers(self):
        state = object.__new__(replay.ClearMembers)
        state.compiled = dict.fromkeys(replay.ROLES[:-1])
        state.recheck = mock.Mock()
        with self.assertRaisesRegex(ValueError, "four complete actual clear producers"):
            state.cold_identity()
        state.recheck.assert_not_called()

    def test_complete_copied_receipt_preserves_bytes_and_rejects_overwrite_or_escape(self):
        with tempfile.TemporaryDirectory() as directory:
            state = object.__new__(replay.ClearMembers)
            state.output = Path(directory)
            def write(path, raw):
                with path.open("xb") as stream:
                    stream.write(raw)
            state.api = types.SimpleNamespace(write=write)
            state.capture = lambda path, expected=None: self.assertEqual(path.read_bytes(), expected)
            target = state.output / "capture/receipts/before/complete.output.bin"
            raw = b"\0\xa5\xff" * 1000
            state.copy_output(target, raw)
            self.assertEqual(target.read_bytes(), raw)
            with self.assertRaises(FileExistsError):
                state.copy_output(target, raw)
            with self.assertRaisesRegex(ValueError, "escaped its output"):
                state.copy_output(state.output / "outside.bin", raw)

    def test_isolated_cli_names_all_current_and_packing_pins(self):
        result = subprocess.run([sys.executable, "-I", "-B", str(PATH), "--help"],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        for option in ("--g3-baseline", "--g3-generations", "--packing-report-sha256",
                       "--packing-driver-report-sha256", "--packing-producer-commit"):
            self.assertIn(option, result.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
