"""Current source derivation and real-worker receipt controls, not native qualification."""
from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "scripts"))


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SOURCE = load(ROOT / "scripts/hia_native_build_source.py", "_derived_source_controls")
LANES = load(ROOT / "tests/hia_native/test_native_build_lanes.py", "_actual_lane_controls")


class DerivationControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="native-build-source-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "source"
        self.root.mkdir()
        self.names = (SOURCE.QUALIFIER, SOURCE.HELPER, SOURCE.OWNER, SOURCE.SELF)
        self.before = {name: ((ROOT / name).read_bytes(), (ROOT / name).stat().st_mode & 0o777)
                       for name in self.names}
        for name, (raw, mode) in self.before.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
            path.chmod(mode)

    def tearDown(self):
        self.assertEqual({name: ((ROOT / name).read_bytes(), (ROOT / name).stat().st_mode & 0o777)
                          for name in self.names}, self.before)

    def test_both_complete_physical_inputs_have_distinct_reversible_execution_identities(self):
        legacy = ROOT / "tests/hia_native/historical_public58/batch_routing_projection_source/historical_after" / SOURCE.QUALIFIER
        for profile, raw in (("current_repository", self.before[SOURCE.QUALIFIER][0]),
                             ("historical_public58", legacy.read_bytes())):
            with self.subTest(profile=profile):
                (self.root / SOURCE.QUALIFIER).write_bytes(raw)
                generated, captured, value = SOURCE.derive(self.root)
                self.assertEqual(value["profile"], profile)
                self.assertEqual(value["executed"], SOURCE.SOURCE_PROFILES[profile]["executed"])
                self.assertNotEqual(value["input"]["sha256"], value["executed"]["sha256"])
                replay = generated
                for before, after in reversed(SOURCE.EDITS):
                    self.assertEqual(replay.count(after.encode()), 1)
                    replay = replay.replace(after.encode(), before.encode())
                self.assertEqual(replay, raw)
                self.assertEqual(captured[SOURCE.QUALIFIER][0], raw)
                self.assertEqual((self.root / SOURCE.QUALIFIER).read_bytes(), raw)
                self.assertTrue(all(value[name] is False for name in (
                    "physical_qualifiers_changed", "historical_pass_relabelled",
                    "current_qualifier_qualified", "current_workflow_qualified")))
                original_functions = [node.name for node in ast.parse(raw).body if isinstance(node, ast.FunctionDef)]
                current_functions = [node.name for node in ast.parse(generated).body if isinstance(node, ast.FunctionDef)]
                self.assertEqual(original_functions, current_functions)

    def test_actual_loaded_current_module_and_direct_serial_source_are_separate(self):
        original = (ROOT / SOURCE.QUALIFIER).read_bytes()
        module = SOURCE.load_qualifier(ROOT)
        self.assertEqual(SOURCE.identity(module)["profile"], "current_repository")
        self.assertEqual(module.prepare_native.__kwdefaults__, {"parallel_builds": None})
        self.assertIn("::<complete-derived-qualifier>", module.prepare_native.__code__.co_filename)
        self.assertEqual((ROOT / SOURCE.QUALIFIER).read_bytes(), original)
        functions = {node.name: node for node in ast.parse(original).body if isinstance(node, ast.FunctionDef)}
        self.assertEqual(functions["prepare_native"].args.kwonlyargs, [])
        self.assertTrue(set(module.build_lanes.BIND_FILES) <= set(module.sources()))

    def test_third_qualifier_input_is_refused(self):
        path = self.root / SOURCE.QUALIFIER
        path.write_bytes(path.read_bytes() + b"\n# undeclared qualifier\n")
        with self.assertRaisesRegex(ValueError, "both complete"):
            SOURCE.derive(self.root)

    def test_complete_execution_helper_is_fixed(self):
        path = self.root / SOURCE.HELPER
        path.write_bytes(path.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "helper or owner changed"):
            SOURCE.derive(self.root)

    def test_complete_original_process_owner_is_fixed(self):
        path = self.root / SOURCE.OWNER
        path.write_bytes(path.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "helper or owner changed"):
            SOURCE.derive(self.root)

    def test_initial_read_only_mode_is_bound_without_mutation(self):
        for name in self.names:
            (self.root / name).chmod(0o400)
        _, _, value = SOURCE.derive(self.root)
        self.assertEqual({value[name]["mode"] for name in ("input", "loader", "helper", "owner")}, {0o400})
        self.assertEqual({(self.root / name).stat().st_mode & 0o777 for name in self.names}, {0o400})

    def test_leaf_alias_is_refused(self):
        path = self.root / SOURCE.QUALIFIER
        other = path.with_suffix(".held")
        path.rename(other)
        path.symlink_to(other.name)
        with self.assertRaises((OSError, ValueError)):
            SOURCE.derive(self.root)

    def test_directory_alias_is_refused(self):
        folder = self.root / "scripts"
        folder.rename(self.root / "held")
        folder.symlink_to("held", target_is_directory=True)
        with self.assertRaises((OSError, ValueError)):
            SOURCE.derive(self.root)

    def test_mode_drift_after_capture_is_refused(self):
        reader = SOURCE._read
        changed = False
        def capture(root, name):
            nonlocal changed
            value = reader(root, name)
            if name == SOURCE.QUALIFIER and not changed:
                changed = True
                (self.root / name).chmod(0o400)
            return value
        with mock.patch.object(SOURCE, "_read", side_effect=capture):
            with self.assertRaisesRegex(ValueError, "terminal readback"):
                SOURCE.derive(self.root)
        self.assertTrue(changed)

    def test_same_bytes_rewrite_is_refused(self):
        reader = SOURCE._read
        changed = False
        def capture(root, name):
            nonlocal changed
            value = reader(root, name)
            if name == SOURCE.QUALIFIER and not changed:
                changed = True
                path = self.root / name
                prior = path.stat()
                path.write_bytes(value[0])
                os.utime(path, ns=(prior.st_atime_ns, prior.st_mtime_ns))
            return value
        with mock.patch.object(SOURCE, "_read", side_effect=capture):
            with self.assertRaisesRegex(ValueError, "terminal readback"):
                SOURCE.derive(self.root)
        self.assertTrue(changed)

    def test_same_file_inodes_under_replaced_parent_are_refused(self):
        reader = SOURCE._read
        changed = False
        def capture(root, name):
            nonlocal changed
            value = reader(root, name)
            if name == SOURCE.QUALIFIER and not changed:
                changed = True
                scripts = self.root / "scripts"
                held = self.root / "held-scripts"
                scripts.rename(held)
                scripts.mkdir()
                for child in held.iterdir():
                    child.rename(scripts / child.name)
            return value
        with mock.patch.object(SOURCE, "_read", side_effect=capture):
            with self.assertRaisesRegex(ValueError, "terminal readback"):
                SOURCE.derive(self.root)
        self.assertTrue(changed)

    def test_execution_pin_cannot_be_relabelled(self):
        profiles = copy.deepcopy(SOURCE.SOURCE_PROFILES)
        profiles["current_repository"]["executed"]["sha256"] = "0" * 64
        with mock.patch.object(SOURCE, "SOURCE_PROFILES", profiles):
            with self.assertRaisesRegex(ValueError, "execution bytes differ"):
                SOURCE.derive(self.root)

    def test_loaded_identity_rejects_later_loader_mode_change(self):
        generated, captured, value = SOURCE.derive(self.root)
        module = types.SimpleNamespace()
        SOURCE._LOADED[id(module)] = (module, self.root, generated, captured, value)
        self.addCleanup(SOURCE._LOADED.pop, id(module))
        (self.root / SOURCE.SELF).chmod(0o400)
        with self.assertRaisesRegex(ValueError, "actual execution source"):
            SOURCE.identity(module)

    def test_unregistered_module_cannot_claim_source_identity(self):
        with self.assertRaisesRegex(ValueError, "not loaded"):
            SOURCE.identity(types.SimpleNamespace())


class OwnerReadbackControls(unittest.TestCase):
    """Actual fixture workers test receipt consumption, not the HIA compiler."""

    def setUp(self):
        self.case = LANES.LaneControls()
        self.case.setUp()
        self.addCleanup(self.case.tearDown)
        self.descriptor = {"fixture_only": True, "executed": {"sha256": "e" * 64}}
        self.case.report["derived_qualifier_source"] = copy.deepcopy(self.descriptor)
        with self.case.start() as lanes:
            lanes.start(self.case.report, self.case.declarations)
            self.case.collect(lanes)
        self.module = types.SimpleNamespace(ROOT=self.case.source, MODULES=self.case.declarations,
                                            build_lanes=self.case.module)
        self.case.report["modules"] = {}
        for result in lanes.results.values():
            for row in result["value"]["records"]:
                self.case.report["modules"][row["key"]] = {
                    "manifest": row["manifest"], "sha256": row["identity"]["sha256"], "builder": row["key"]}

    def verify(self):
        with mock.patch.object(SOURCE, "identity", return_value=copy.deepcopy(self.descriptor)):
            return SOURCE.verify_owner(self.case.output, self.case.hepta, self.module, self.case.report)

    def change_owner(self, change):
        path = self.case.output / self.case.module.FOLDER / "owner.json"
        value = json.loads(path.read_bytes())
        change(value)
        path.write_text(json.dumps(value, sort_keys=True) + "\n")
        self.case.report["native_build_lanes"]["identity"] = self.case.module._read(
            path.parent, path.name)[1]

    def test_actual_normal_worker_receipt_is_independently_read(self):
        value = self.verify()
        self.assertEqual(value["source_ordered_collection"], list(LANES.ORDER))
        self.assertEqual(len(set(value["original_processes"])), 2)
        self.assertFalse(value["historical_pass_relabelled"])

    def test_resigned_owner_cannot_change_derived_execution_identity(self):
        self.change_owner(lambda value: value["derived_qualifier_source"].update(executed={"sha256": "0" * 64}))
        with self.assertRaisesRegex(ValueError, "complete normal ownership"):
            self.verify()

    def test_resigned_owner_cannot_omit_normal_echild(self):
        self.change_owner(lambda value: value.update(normal_echild_before_cleanup=False))
        with self.assertRaisesRegex(ValueError, "complete normal ownership"):
            self.verify()

    def test_resigned_owner_cannot_expand_cleanup_time(self):
        self.change_owner(lambda value: value["cleanup"].update(elapsed_seconds=3.01))
        with self.assertRaisesRegex(ValueError, "complete normal ownership"):
            self.verify()

    def test_resigned_owner_cannot_expand_original_job_budget(self):
        self.change_owner(lambda value: value.update(original_job_minutes=16))
        with self.assertRaisesRegex(ValueError, "original budget"):
            self.verify()

    def test_resigned_owner_cannot_relabel_actual_process(self):
        def change(value):
            next(row for row in value["events"] if row["kind"] == "started")["pid"] += 100000
        self.change_owner(change)
        with self.assertRaisesRegex(ValueError, "original process"):
            self.verify()

    def test_resigned_owner_cannot_change_actual_worker_command(self):
        def change(value):
            next(row for row in value["events"] if row["kind"] == "started")["command"][-1] = "9"
        self.change_owner(change)
        with self.assertRaisesRegex(ValueError, "original process"):
            self.verify()

    def test_resigned_owner_cannot_drop_a_lane_result(self):
        self.change_owner(lambda value: value["results"].pop("1"))
        with self.assertRaisesRegex(ValueError, "two actual"):
            self.verify()

    def test_prepared_module_manifest_cannot_differ_from_actual_output(self):
        self.case.report["modules"]["view_read"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "original complete lane output"):
            self.verify()

    def test_complete_manifest_mode_is_checked_again(self):
        path = self.case.output / self.case.report["modules"]["view_read"]["manifest"]
        path.chmod(0o400)
        with self.assertRaisesRegex(ValueError, "original complete lane output"):
            self.verify()

    def test_prepared_derived_source_cannot_be_relabelled(self):
        self.case.report["derived_qualifier_source"] = {"invented": True}
        with self.assertRaisesRegex(ValueError, "another derived execution"):
            self.verify()


if __name__ == "__main__":
    unittest.main(verbosity=2)
