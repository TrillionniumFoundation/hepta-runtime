"""Finite source controls for fresh-origin orchestration; no native calls."""
from __future__ import annotations
import ast
import copy
import hashlib
import json
from pathlib import Path
import types
import unittest

HERE = Path(__file__).absolute().parent


def load(name):
    path = HERE.parent / name
    module = types.ModuleType("_origin_control_" + name)
    module.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True), module.__dict__)
    return module


packing = load("packing_readback.py")
serial = load("serial_readback.py")


class OriginInvocationTests(unittest.TestCase):
    def setUp(self):
        self.qualifier = (HERE.parent / "run_authority.py").read_bytes()
        self.driver_bytes = (HERE / "packing_driver.py").read_bytes()
        self.root = Path("/owned/packing")
        self.output = self.root / "packing"
        self.author = "a" * 40
        self.runtime = {"commit": "b" * 40, "tree": "c" * 40}
        self.compiler = {"commit": "d" * 40, "tree": "e" * 40}
        self.captured = {"path": "/owned/packing/author/hia/authoring/current_authority_g3/run_authority.py",
                         **packing.pin(self.qualifier)}
        self.driver = {"driver_source": packing.pin(self.driver_bytes),
                       "actual_captured_qualifier": self.captured}
        self.files = {self.root / "DRIVER_SOURCE.py": self.driver_bytes,
                      self.root / "CAPTURED_QUALIFIER.py": self.qualifier}
        bootstrap = ('import sys\np=' + repr(self.captured["path"]) + '\nr=' + repr(self.qualifier)
            + '\nsys.argv=[p,*sys.argv[1:]]\ng={"__name__":"__main__","__file__":p,"__package__":None,"__spec__":None}\n'
            + 'exec(compile(r,p,"exec",dont_inherit=True),g)\n')
        self.argv = ["/trusted/python", "-I", "-B", "-c", bootstrap, "--role", "packing",
            "--output", str(self.output), "--producer-commit", self.author,
            "--expected-runtime-commit", self.runtime["commit"], "--expected-runtime-tree", self.runtime["tree"],
            "--expected-hepta-commit", self.compiler["commit"], "--expected-hepta-tree", self.compiler["tree"]]

    def admit(self):
        return packing.admit_captured_packing_invocation(self.argv, self.driver, self.qualifier,
            self.files.__getitem__, self.root, self.output, self.author, self.runtime, self.compiler)

    def test_exact_captured_invocation_is_read_without_execution(self):
        result = self.admit()
        self.assertIs(result["captured_qualifier_execution"], True)
        self.assertIs(result["native_execution_inferred_from_source"], False)
        self.assertEqual(result["qualifier"], packing.pin(self.qualifier))

    def test_changed_complete_driver_is_rejected(self):
        self.files[self.root / "DRIVER_SOURCE.py"] = self.driver_bytes[:-1] + b"X"
        with self.assertRaisesRegex(ValueError, "driver differs"):
            self.admit()

    def test_rebound_driver_metadata_does_not_change_fixed_driver(self):
        changed = self.driver_bytes + b"# later source\n"
        self.driver["driver_source"] = packing.pin(changed)
        self.files[self.root / "DRIVER_SOURCE.py"] = changed
        with self.assertRaisesRegex(ValueError, "driver differs"):
            self.admit()

    def test_changed_actual_captured_qualifier_is_rejected(self):
        self.files[self.root / "CAPTURED_QUALIFIER.py"] = self.qualifier + b"# changed\n"
        with self.assertRaisesRegex(ValueError, "complete packing qualifier"):
            self.admit()

    def test_altered_literal_child_program_is_rejected(self):
        self.argv[4] += "\npass\n"
        with self.assertRaisesRegex(ValueError, "complete captured packing bytes"):
            self.admit()

    def test_each_selected_argument_change_or_duplicate_is_rejected(self):
        original = list(self.argv)
        for option in ("--role", "--output", "--producer-commit", "--expected-runtime-commit",
                       "--expected-runtime-tree", "--expected-hepta-commit", "--expected-hepta-tree"):
            with self.subTest(option=option, operation="change"):
                self.argv = list(original)
                self.argv[self.argv.index(option) + 1] += "x"
                with self.assertRaises(ValueError):
                    self.admit()
            with self.subTest(option=option, operation="duplicate"):
                self.argv = original + [option, original[original.index(option) + 1]]
                with self.assertRaises(ValueError):
                    self.admit()
        self.argv = original

    def test_captured_path_alias_and_metadata_extension_are_rejected(self):
        for path in ("relative/run_authority.py", "/owned/../packing/hia/authoring/current_authority_g3/run_authority.py",
                     "/owned//packing/hia/authoring/current_authority_g3/run_authority.py"):
            with self.subTest(path=path):
                self.driver["actual_captured_qualifier"] = {**self.captured, "path": path}
                with self.assertRaisesRegex(ValueError, "complete packing qualifier"):
                    self.admit()
        self.driver["actual_captured_qualifier"] = {**self.captured, "scope": "other"}
        with self.assertRaisesRegex(ValueError, "complete packing qualifier"):
            self.admit()

    def test_two_full_driver_inverse_relations_keep_original_functions_and_budgets(self):
        relations = json.loads((HERE / "DRIVER_RELATIONS.json").read_bytes())
        for role in ("serial", "packing"):
            with self.subTest(role=role):
                raw = (HERE / (role + "_driver.py")).read_bytes()
                row = relations[role]
                self.assertEqual(packing.pin(raw), row["current"])
                inverse = raw.decode()
                for previous, current in reversed(row["edits"]):
                    self.assertEqual(inverse.count(current), 1)
                    inverse = inverse.replace(current, previous, 1)
                self.assertEqual(packing.pin(inverse.encode()), row["original"])
                functions = lambda source: [ast.dump(n, include_attributes=False) for n in ast.parse(source).body
                    if isinstance(n, ast.FunctionDef)]
                self.assertEqual(functions(raw), functions(inverse))
                self.assertIn("command('actual-'+role, argv, 4800)", raw.decode())
                self.assertIn("'original_child_deadline_seconds': 60", raw.decode())
                self.assertIn("'original_compiler_owner_budgets': {'wall': 20, 'cpu': 10, 'cleanup': 3}", raw.decode())
        self.assertEqual(serial.NEW_ORIGIN_DRIVER_PIN, packing.pin((HERE / "serial_driver.py").read_bytes()))
        self.assertEqual(packing.ORIGIN_DRIVER_PIN, packing.pin((HERE / "packing_driver.py").read_bytes()))

    def test_two_complete_reader_inverse_relations_keep_every_previous_byte(self):
        relations = json.loads((HERE / "READBACK_SOURCE_RELATION.json").read_bytes())
        for key, name in (("serial_reader", "serial_readback.py"), ("packing_reader", "packing_readback.py")):
            with self.subTest(name=name):
                raw = (HERE.parent / name).read_bytes()
                row = relations[key]
                self.assertEqual(packing.pin(raw), row["current"])
                inverse = raw.decode()
                for previous, current in reversed(row["edits"]):
                    self.assertEqual(inverse.count(current), 1)
                    inverse = inverse.replace(current, previous, 1)
                self.assertEqual(packing.pin(inverse.encode()), row["original"])
        self.assertEqual(serial.DRIVER_PIN, {"bytes": 8600,
            "sha256": "6f04821e580c6a220a105798f24d59d0a23d493171aeda05b0428ddc0fe65040"})

    def test_malformed_argument_vectors_are_refused(self):
        original = self.argv
        for value in (None, "-I -B -c", [], original[:4], [1] + original[1:]):
            with self.subTest(value=type(value).__name__):
                self.argv = value
                with self.assertRaisesRegex(ValueError, "argument vector"):
                    self.admit()

    def test_explicit_reference_tuple_preserves_all_original_rust_bodies(self):
        relation = json.loads((HERE / "REFERENCE_SOURCE_RELATION.json").read_bytes())
        raw = (HERE.parent / "run_reference.py").read_bytes()
        self.assertEqual(packing.pin(raw), relation["current"])
        inverse = raw.decode()
        for previous, current in reversed(relation["edits"]):
            self.assertEqual(inverse.count(current), 1)
            inverse = inverse.replace(current, previous, 1)
        self.assertEqual(packing.pin(inverse.encode()), relation["previous"])
        functions = lambda source: [ast.dump(node, include_attributes=False)
            for node in ast.parse(source).body if isinstance(node, ast.FunctionDef)]
        self.assertEqual(functions(raw), functions(inverse))
        reference = load("run_reference.py")
        self.assertEqual(reference.RUNTIME, relation["new_runtime"])
        self.assertEqual(reference.CURRENT_MAIN["sha256"], relation["current_comparison_source"]["sha256"])
        self.assertEqual(relation["original_rows"], 243)
        self.assertEqual(relation["original_rust_build_seconds"], 300)
        self.assertEqual(relation["original_replay_seconds"], [60, 60, 60])


if __name__ == "__main__":
    unittest.main()
