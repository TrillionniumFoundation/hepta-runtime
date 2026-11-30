"""Independent source custody and refusal controls for Session routing."""
from pathlib import Path
import ast
import json
import shutil
import sys
import tempfile
import types
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
PREFIX = Path("tests/hia_native/historical_public58")
READER = ROOT / PREFIX / "session_routing_projection.py"
routing = types.ModuleType("session_projection_controls")
routing.__file__ = str(READER)
exec(compile(READER.read_bytes(), str(READER), "exec"), routing.__dict__)


def module(path):
    value = types.ModuleType("materializer_session_controls")
    value.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), "exec"), value.__dict__)
    return value


class SessionRoutingControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.profile = json.loads((ROOT / routing.PROFILE).read_bytes())

    def test_complete_fixed_authority_and_original_recipe(self):
        value, recipe = routing.authority(ROOT)
        self.assertEqual(value, self.profile)
        self.assertEqual(len(recipe["files"]), 22)
        self.assertEqual(recipe["physical_file_count"], 23)
        self.assertFalse(recipe["current_runtime_packer_replaced"])

    def test_current_and_historical_keep_all_217_functions_and_controls(self):
        current = historical = 0
        for name, row in self.profile["files"].items():
            current += routing.program_delta((ROOT / row["current_before_fixture"]).read_bytes(),
                (ROOT / name).read_bytes(), row["changed_functions"])
            historical += routing.program_delta((ROOT / row["historical_before_fixture"]).read_bytes(),
                (ROOT / row["historical_after_fixture"]).read_bytes(), row["changed_functions"])
        self.assertEqual((current, historical), (217, 217))
        name = "scripts/qualify_hia_runtime_native.py"
        self.assertEqual(self.profile["files"][name]["current_after"]["bytes"]
                         - self.profile["files"][name]["historical_after"]["bytes"], 270)

    def test_original_control_number_change_is_refused(self):
        before = b"def budget(x):\n    if x > 180:\n        raise ValueError('budget')\n    return x\n"
        after = before.replace(b"180", b"181")
        with self.assertRaisesRegex(ValueError, "control number"):
            routing.program_delta(before, after, ["budget"])

    def test_original_rejection_removal_is_refused(self):
        before = b"def admission(x):\n    if x:\n        raise ValueError('refused')\n    return x\n"
        after = b"def admission(x):\n    if x:\n        pass\n    return x\n"
        with self.assertRaisesRegex(ValueError, "rejection"):
            routing.program_delta(before, after, ["admission"])

    def test_original_predicate_change_is_refused(self):
        before = b"def admission(x):\n    if x:\n        raise ValueError('refused')\n    return x\n"
        after = before.replace(b"if x:", b"if not x:")
        with self.assertRaisesRegex(ValueError, "predicate"):
            routing.program_delta(before, after, ["admission"])

    def test_original_function_removal_is_refused(self):
        with self.assertRaisesRegex(ValueError, "inventory"):
            routing.program_delta(b"def one():\n    return True\n", b"", [])

    def test_all_21_materializer_function_asts_are_preserved(self):
        before = (ROOT / self.profile["materializer_before"]["fixture"]).read_bytes()
        after = (ROOT / routing.MATERIALIZER).read_bytes()
        functions = lambda raw: {node.name: ast.dump(node, include_attributes=False)
            for node in ast.parse(raw).body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
        original, current = functions(before), functions(after)
        self.assertEqual(len(original), 21)
        self.assertEqual({name: current[name] for name in original}, original)

    def test_ordinary_old_verification_needs_no_session_authority(self):
        old = module(ROOT / routing.MATERIALIZER)
        marker = object()
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(old, "verify_materialized_before_session", return_value=marker) as original:
                self.assertIs(old.verify_materialized_with_session(Path(directory)), marker)
                original.assert_called_once_with(Path(directory))

    def test_old_or_mixed_entry_delegates_without_new_authority(self):
        old = module(ROOT / routing.MATERIALIZER)
        marker = object()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            name = next(iter(old.SESSION_CURRENT_SOURCE_PINS))
            path = root / name
            path.parent.mkdir(parents=True)
            shutil.copyfile(ROOT / name, path)
            with patch.object(sys, "argv", ["materialize.py", "--source", str(root), "--check-only"]):
                with patch.object(old, "materializer_before_session", return_value=marker) as original:
                    self.assertIs(old.materializer_with_session_routing(), marker)
                    original.assert_called_once_with()

    def test_complete_current_direct_entry_routes_to_session(self):
        old = module(ROOT / routing.MATERIALIZER)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "source"
            root.mkdir()
            for name in old.SESSION_CURRENT_SOURCE_PINS:
                target = root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / name, target)
            target = root / routing.READER
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(READER, target)
            result = types.SimpleNamespace(returncode=0, stdout=b"{}\n", stderr=b"")
            output = Path(directory) / "historical"
            with patch.object(sys, "argv", ["materialize.py", "--source", str(root), "--output", str(output)]):
                with patch("subprocess.run", return_value=result) as child, patch("builtins.print"):
                    with patch.object(old, "materializer_before_session", side_effect=AssertionError("old entry used")):
                        old.materializer_with_session_routing()
            command = child.call_args.args[0]
            self.assertEqual(command, [sys.executable, "-I", "-B", str(target), "--source", str(root),
                                       "--output", str(output), "--target", "historical"])

    def test_physical_inverse_retains_the_complete_untouched_map(self):
        before, after = b"original source\n", b"routed source\n"
        rows = {"scripts/entry.py": dict(before=routing.pin(before), after=routing.pin(after), mode=0o644)}
        untouched = {"native/protected.hepta": {**routing.pin(b"fixed protected source"), "mode": 0o644}}
        actual = {**untouched, "scripts/entry.py": {**routing.pin(after), "mode": 0o644}}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / routing.PREIMAGES / "scripts/entry.py"
            target.parent.mkdir(parents=True)
            target.write_bytes(before)
            target.chmod(0o644)
            inverse = routing.inverse_map(root, actual, rows, routing.PREIMAGES)
            self.assertEqual(inverse, {**untouched, "scripts/entry.py": {**routing.pin(before), "mode": 0o644}})
            target.chmod(0o600)
            with self.assertRaisesRegex(ValueError, "physical preimage"):
                routing.inverse_map(root, actual, rows, routing.PREIMAGES)

    def test_extra_preimage_and_symbolic_link_are_refused(self):
        before, after = b"original source\n", b"routed source\n"
        rows = {"entry.py": dict(before=routing.pin(before), after=routing.pin(after), mode=0o644)}
        actual = {"entry.py": {**routing.pin(after), "mode": 0o644}}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            folder = root / routing.PREIMAGES
            folder.mkdir()
            (folder / "entry.py").write_bytes(before)
            extra = folder / "extra.py"
            extra.write_bytes(b"extra")
            with self.assertRaisesRegex(ValueError, "inventory"):
                routing.inverse_map(root, actual, rows, routing.PREIMAGES)
            extra.unlink()
            extra.symlink_to(folder / "entry.py")
            with self.assertRaisesRegex(ValueError, "symbolic links"):
                routing.inverse_map(root, actual, rows, routing.PREIMAGES)

    def test_receipt_execution_claim_is_refused(self):
        receipt = {name: False for name in routing.FALSE_FLAGS}
        receipt["current_production_sources_unchanged"] = True
        routing.flags(receipt)
        for name in routing.FALSE_FLAGS:
            candidate = {**receipt, name: True}
            with self.assertRaisesRegex(ValueError, "cannot qualify"):
                routing.flags(candidate)


if __name__ == "__main__":
    unittest.main()
