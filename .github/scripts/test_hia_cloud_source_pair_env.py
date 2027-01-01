#!/usr/bin/env python3
"""Finite environment admission checks; no generator or native product."""
from __future__ import annotations
import importlib.util, json, os, pathlib, sys, tempfile, time, unittest
from unittest import mock
ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import local_qualification as qualification
# Run the original seven controls against their complete retained driver.
# The successor source projection has a separate current-source control below.
spec = importlib.util.spec_from_file_location("cloud_pair_current", ROOT / ".github/scripts/hia_cloud_source_pair.py")
current_driver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(current_driver)
HISTORICAL_DRIVER_BLOB = "b424929c1b3064c1813dd1ec1193807a76a15d97"
historical_raw = current_driver.git(ROOT, "cat-file", "blob", HISTORICAL_DRIVER_BLOB)
assert len(historical_raw) == 54438
assert current_driver.pin(historical_raw)["sha256"] == "88865fe02507d765b66f1e8076f9edef758b5ce5eb2261bd5349ad644820a1cf"
assert current_driver.blob(historical_raw) == HISTORICAL_DRIVER_BLOB
driver = type(sys)("cloud_pair_retained_b424929")
exec(compile(historical_raw, "git:" + HISTORICAL_DRIVER_BLOB, "exec", dont_inherit=True), driver.__dict__)
BASE = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}
# Complete pre-migration source retained by the full-history generation checkout.
MIGRATION_EXPORTER_BLOB = "7ac1cf4b0d2a9118ade8cf45f39931422ae0cac6"
class CloudEnvironmentTests(unittest.TestCase):
    def test_exact_observed_key_projection(self):
        given = {**BASE, "LD_LIBRARY_PATH": "/observed/library", "PKG_CONFIG_PATH": "/observed/pkg",
                 "UNRELATED_LITERAL": "preserved", "LD_PRELOAD": "/unexpected/preload"}
        with mock.patch.dict(os.environ, given, clear=True):
            actual, removed = driver.command_environment()
            self.assertEqual(dict(os.environ), given)
        self.assertEqual(removed, ["LD_LIBRARY_PATH", "PKG_CONFIG_PATH"])
        self.assertEqual(actual, {k:v for k,v in given.items() if k not in removed})
    def test_original_guard_rejects_observed_environment(self):
        with mock.patch.dict(os.environ, {**BASE, "LD_LIBRARY_PATH": "/observed/library",
                                         "PKG_CONFIG_PATH": "/observed/pkg"}, clear=True):
            with self.assertRaisesRegex(qualification.QualificationError, "LD_LIBRARY_PATH, PKG_CONFIG_PATH"):
                qualification.safe_env(ROOT)
    def test_projected_environment_passes_original_guard(self):
        with mock.patch.dict(os.environ, {**BASE, "LD_LIBRARY_PATH": "/observed/library",
                                         "PKG_CONFIG_PATH": "/observed/pkg"}, clear=True):
            actual, removed = driver.command_environment()
        with mock.patch.dict(os.environ, actual, clear=True):
            admitted = qualification.safe_env(ROOT)
        self.assertEqual(removed, ["LD_LIBRARY_PATH", "PKG_CONFIG_PATH"])
        self.assertNotIn("LD_LIBRARY_PATH", admitted)
        self.assertNotIn("PKG_CONFIG_PATH", admitted)
    def test_other_override_remains_refused(self):
        with mock.patch.dict(os.environ, {**BASE, "LD_PRELOAD": "/unexpected/preload"}, clear=True):
            actual, removed = driver.command_environment()
        self.assertEqual(removed, [])
        with mock.patch.dict(os.environ, actual, clear=True):
            with self.assertRaisesRegex(qualification.QualificationError, "LD_PRELOAD"):
                qualification.safe_env(ROOT)
    def test_actual_child_receives_projected_environment(self):
        code = "import json,os;print(json.dumps({k:os.environ.get(k) for k in ('LD_LIBRARY_PATH','PKG_CONFIG_PATH','UNRELATED_LITERAL')}))"
        with tempfile.TemporaryDirectory() as directory:
            destination = pathlib.Path(directory)
            with mock.patch.dict(os.environ, {**BASE, "LD_LIBRARY_PATH": "/observed/library",
                    "PKG_CONFIG_PATH": "/observed/pkg", "UNRELATED_LITERAL": "preserved"}, clear=True):
                raw = driver.run_command([sys.executable, "-I", "-B", "-c", code],
                                         ROOT, destination, "environment-child", time.monotonic()+10, 5)
            self.assertEqual(json.loads(raw), {"LD_LIBRARY_PATH": None,
                             "PKG_CONFIG_PATH": None, "UNRELATED_LITERAL": "preserved"})
            report = json.loads((destination/"commands/environment-child/COMMAND.json").read_bytes())
            self.assertEqual(report["removed_setup_python_environment_keys"], ["LD_LIBRARY_PATH", "PKG_CONFIG_PATH"])
            self.assertEqual(report["returncode"], 0)
            self.assertFalse(report["timed_out"])

    def test_arm_source_projection_preserves_complete_original_code(self):
        import ast
        raw = driver.git(ROOT, "cat-file", "blob", MIGRATION_EXPORTER_BLOB)
        after = driver.project_arm_sources(raw)
        before_tree, after_tree = ast.parse(raw), ast.parse(after)
        def choices(tree):
            return ast.literal_eval(next(n.value.args[0] for n in tree.body if isinstance(n, ast.Assign)
                and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name)
                and n.targets[0].id == "HEPTA_SOURCES"))
        self.assertEqual(choices(after_tree), choices(before_tree) | {driver.CORE})
        prefix = b"HEPTA_SOURCES = frozenset({\n"
        added = prefix + ('    "' + driver.CORE + '",\n').encode()
        self.assertEqual(after.replace(added, prefix, 1), raw)
    def test_arm_source_projection_refuses_mutated_preimages(self):
        raw = driver.git(ROOT, "cat-file", "blob", MIGRATION_EXPORTER_BLOB)
        cases = [raw + b"\n", raw.replace(driver.OLD_CORE.encode(), b"0"*40, 1),
                 driver.project_arm_sources(raw)]
        for changed in cases:
            with self.subTest(digest=driver.pin(changed)):
                with self.assertRaisesRegex(RuntimeError, "full preimage differs"):
                    driver.project_arm_sources(changed)


# Preserve both successor controls against their complete retained factory.
RETAINED_SUCCESSOR_DRIVER_BLOB = "df9523977bd82d6e90cca13b58ffcf8d1029464d"
retained_successor_raw = current_driver.git(ROOT, "cat-file", "blob", RETAINED_SUCCESSOR_DRIVER_BLOB)
assert len(retained_successor_raw) == 54411
assert current_driver.pin(retained_successor_raw)["sha256"] == "da3d99f6ea2704dda18b1846266c85fdec74de451cdbe0c7718f2783d87564be"
assert current_driver.blob(retained_successor_raw) == RETAINED_SUCCESSOR_DRIVER_BLOB
retained_successor_driver = type(sys)("cloud_pair_retained_df952397")
exec(compile(retained_successor_raw, "git:" + RETAINED_SUCCESSOR_DRIVER_BLOB, "exec", dont_inherit=True),
     retained_successor_driver.__dict__)

class SuccessorSourceIdentityTests(unittest.TestCase):
    def test_successor_projection_preserves_the_complete_current_sources(self):
        current_driver = retained_successor_driver
        import ast
        raw = current_driver.git(ROOT, "cat-file", "blob", "d57b2634fccb554db35361461cc5d3d35c075cb3")
        after = current_driver.project_arm_sources(raw)
        before_tree, after_tree = ast.parse(raw), ast.parse(after)
        def selection(tree):
            return next(n for n in tree.body if isinstance(n, ast.Assign)
                and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name)
                and n.targets[0].id == "HEPTA_SOURCES")
        old_node, new_node = selection(before_tree), selection(after_tree)
        self.assertEqual(ast.literal_eval(new_node.value.args[0]),
                         ast.literal_eval(old_node.value.args[0]) | {current_driver.CORE})
        after_tree.body[after_tree.body.index(new_node)] = old_node
        self.assertEqual(ast.dump(before_tree), ast.dump(after_tree))
        prefix = b"HEPTA_SOURCES = frozenset({\n"
        added = prefix + ('    "' + current_driver.CORE + '",\n').encode()
        self.assertEqual(after.replace(added, prefix, 1), raw)
        qualifier = current_driver.git(ROOT, "cat-file", "blob", "4522d105cde3c32794a908f43f87ec5825dc7b9a")
        qualified = current_driver.project_arm_qualification(qualifier, raw, after)
        old = ("        EXPORTER: " + repr(current_driver.pin(raw)["sha256"]) + ",\n").encode()
        new = ("        EXPORTER: " + repr(current_driver.pin(after)["sha256"]) + ",\n").encode()
        self.assertEqual(qualifier.count(old), 1)
        self.assertEqual(qualified, qualifier.replace(old, new, 1))
        self.assertEqual(qualified.replace(new, old, 1), qualifier)

    def test_successor_projection_refuses_modified_current_preimages(self):
        current_driver = retained_successor_driver
        raw = current_driver.git(ROOT, "cat-file", "blob", "d57b2634fccb554db35361461cc5d3d35c075cb3")
        self.assertIn(current_driver.OLD_CORE.encode(), raw)
        for changed in (raw + b"\n", raw.replace(current_driver.OLD_CORE.encode(), b"0" * 40, 1),
                        current_driver.project_arm_sources(raw)):
            with self.subTest(sha256=current_driver.pin(changed)["sha256"]):
                with self.assertRaisesRegex(RuntimeError, "full preimage differs"):
                    current_driver.project_arm_sources(changed)


class CurrentBaseSourceIdentityTests(unittest.TestCase):
    def current_sources(self):
        exporter = current_driver.git(ROOT, "show", current_driver.BASE + ":" + current_driver.ARM_EXPORTER)
        qualifier = current_driver.git(ROOT, "show", current_driver.BASE + ":" + current_driver.ARM_QUALIFICATION)
        self.assertEqual(current_driver.pin(exporter), current_driver.ARM_EXPORTER_PIN)
        self.assertEqual(current_driver.pin(qualifier), current_driver.ARM_QUALIFICATION_PIN)
        return exporter, qualifier

    def test_current_base_projection_preserves_complete_sources(self):
        import ast
        raw, qualifier = self.current_sources()
        after = current_driver.project_arm_sources(raw)
        before_tree, after_tree = ast.parse(raw), ast.parse(after)
        def selection(tree):
            return next(n for n in tree.body if isinstance(n, ast.Assign)
                and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name)
                and n.targets[0].id == "HEPTA_SOURCES")
        old_node, new_node = selection(before_tree), selection(after_tree)
        self.assertEqual(ast.literal_eval(new_node.value.args[0]),
                         ast.literal_eval(old_node.value.args[0]) | {current_driver.CORE})
        after_tree.body[after_tree.body.index(new_node)] = old_node
        self.assertEqual(ast.dump(before_tree), ast.dump(after_tree))
        prefix = b"HEPTA_SOURCES = frozenset({\n"
        added = prefix + ('    "' + current_driver.CORE + '",\n').encode()
        self.assertEqual(after.replace(added, prefix, 1), raw)
        qualified = current_driver.project_arm_qualification(qualifier, raw, after)
        old = ("        EXPORTER: " + repr(current_driver.pin(raw)["sha256"]) + ",\n").encode()
        new = ("        EXPORTER: " + repr(current_driver.pin(after)["sha256"]) + ",\n").encode()
        self.assertEqual(qualifier.count(old), 1)
        self.assertEqual(qualified, qualifier.replace(old, new, 1))
        self.assertEqual(qualified.replace(new, old, 1), qualifier)

    def test_current_base_exporter_mutations_are_refused(self):
        raw, qualifier = self.current_sources()
        self.assertIn(current_driver.OLD_CORE.encode(), raw)
        for changed in (raw + b"\n", raw.replace(current_driver.OLD_CORE.encode(), b"0" * 40, 1),
                        current_driver.project_arm_sources(raw)):
            with self.subTest(sha256=current_driver.pin(changed)["sha256"]):
                with self.assertRaisesRegex(RuntimeError, "ARM exporter full preimage differs"):
                    current_driver.project_arm_sources(changed)

    def test_current_base_qualification_mutations_are_refused(self):
        raw, qualifier = self.current_sources()
        after = current_driver.project_arm_sources(raw)
        qualified = current_driver.project_arm_qualification(qualifier, raw, after)
        for changed_qualifier, changed_exporter in (
                (qualifier + b"\n", raw), (qualified, raw),
                (qualifier, raw + b"\n"), (qualifier, after)):
            with self.subTest(qualifier=current_driver.pin(changed_qualifier),
                              exporter=current_driver.pin(changed_exporter)):
                with self.assertRaisesRegex(RuntimeError, "complete preimage differs"):
                    current_driver.project_arm_qualification(changed_qualifier, changed_exporter, after)

    def test_current_projection_refuses_retained_preimages(self):
        raw, qualifier = self.current_sources()
        after = current_driver.project_arm_sources(raw)
        for oid in (MIGRATION_EXPORTER_BLOB, "d57b2634fccb554db35361461cc5d3d35c075cb3"):
            historical = current_driver.git(ROOT, "cat-file", "blob", oid)
            with self.subTest(blob=oid):
                with self.assertRaisesRegex(RuntimeError, "ARM exporter full preimage differs"):
                    current_driver.project_arm_sources(historical)
                with self.assertRaisesRegex(RuntimeError, "complete preimage differs"):
                    current_driver.project_arm_qualification(qualifier, historical, after)
        historical_qualifier = current_driver.git(
            ROOT, "cat-file", "blob", "4522d105cde3c32794a908f43f87ec5825dc7b9a")
        with self.assertRaisesRegex(RuntimeError, "complete preimage differs"):
            current_driver.project_arm_qualification(historical_qualifier, raw, after)

if __name__ == "__main__":
    unittest.main(verbosity=2)
