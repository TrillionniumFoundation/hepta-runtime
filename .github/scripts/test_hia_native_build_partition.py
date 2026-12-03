"""Admit actual current build source separately from the intact old partition domains."""
from pathlib import Path
import copy
import importlib.util
import json
import os
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / ".github/scripts/hia_native_partition.py"
spec = importlib.util.spec_from_file_location("_build_partition_controls", MODULE)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class BuildSourceIdentityControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="native-build-partition-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "source"
        self.source.mkdir()
        self.names = (*m.HISTORICAL_PINS, *m.BUILD_EXECUTION_FILES)
        for name in self.names:
            path = self.source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            original = ROOT / name
            if name == "scripts/qualify_hia_runtime_native.py":
                original = ROOT / "tests/hia_native/historical_public58/batch_routing_projection_source/historical_after" / name
            path.write_bytes(original.read_bytes())
            path.chmod(0o644)
        self.before = {name: ((self.source / name).read_bytes(), (self.source / name).stat().st_mode & 0o777)
                       for name in self.names}

    def test_current_execution_includes_whole_derived_qualifier_and_physical_inputs(self):
        value = m.identity(self.source)
        self.assertEqual(value["schema"], "hepta.runtime.native-partition-source-identity.v4")
        self.assertEqual(set(value["executed"]), set(self.names))
        self.assertEqual(value["derived_qualifier_source"]["profile"], "historical_public58")
        self.assertEqual(value["derived_qualifier_source"]["input"]["sha256"],
                         "12c0841eff3743cb8b3a5527e1d5a7a3815fe894bbb21a587a5a36cb6cb3220f")
        self.assertEqual(value["derived_qualifier_source"]["executed"]["sha256"],
                         "51f096b37299edc4a81201f39953837ab6075e02b9633fcb1cd906e33d37c133")
        self.assertEqual(value["source_profile"]["pipeline_source_commit"],
                         "07fd25b654df0534d3a132de80f54bf7a49dd47a")
        self.assertTrue(all(value["source_profile"][name] is False for name in
                            ("current_pipeline_qualified", "current_workflow_qualified", "historical_pass_relabelled")))
        self.assertEqual({name: ((self.source / name).read_bytes(), (self.source / name).stat().st_mode & 0o777)
                          for name in self.names}, self.before)

    def test_new_pipeline_cannot_mix_current_repository_qualifier_with_historical_inputs(self):
        name = "scripts/qualify_hia_runtime_native.py"
        (self.source / name).write_bytes((ROOT / name).read_bytes())
        with self.assertRaisesRegex(ValueError, "execution input differs"):
            m.identity(self.source)

    def test_loader_must_match_complete_reviewed_bytes(self):
        path = self.source / "scripts/hia_native_build_source.py"
        path.write_bytes(path.read_bytes() + b"\n# different current loader\n")
        with self.assertRaisesRegex(ValueError, "execution helper differs"):
            m.identity(self.source)

    def test_scheduler_must_match_complete_reviewed_bytes(self):
        path = self.source / "scripts/hia_native_build_lanes.py"
        path.write_bytes(path.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "execution helper differs"):
            m.identity(self.source)

    def test_original_owner_must_match_complete_reviewed_bytes(self):
        path = self.source / ".github/scripts/hia_native_prepare.py"
        path.write_bytes(path.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "execution helper differs"):
            m.identity(self.source)

    def test_initial_read_only_transport_modes_are_preserved(self):
        for name in self.names:
            (self.source / name).chmod(0o400)
        value = m.identity(self.source)
        self.assertEqual({row["mode"] for row in value["executed"].values()}, {0o400})
        self.assertEqual(value["derived_qualifier_source"]["loader"]["mode"], 0o400)
        self.assertEqual({(self.source / name).stat().st_mode & 0o777 for name in self.names}, {0o400})

    def test_missing_execution_source_cannot_use_previous_identity(self):
        (self.source / "scripts/hia_native_build_lanes.py").unlink()
        with self.assertRaises((OSError, ValueError)):
            m.identity(self.source)

    def test_loader_leaf_symlink_is_refused(self):
        path = self.source / "scripts/hia_native_build_source.py"
        held = path.with_suffix(".held")
        path.rename(held)
        path.symlink_to(held.name)
        with self.assertRaises((OSError, ValueError)):
            m.identity(self.source)

    def test_execution_parent_symlink_is_refused(self):
        path = self.source / "scripts"
        path.rename(self.source / "held-scripts")
        path.symlink_to("held-scripts", target_is_directory=True)
        with self.assertRaises((OSError, ValueError)):
            m.identity(self.source)

    def test_complete_relation_cannot_self_describe_another_helper(self):
        coordinator = self.root / "coordinator"
        coordinator.mkdir()
        for name in ("hia_native_partition.py", "hia_native_prepare.py", m.BUILD_RELATION):
            (coordinator / name).write_bytes((MODULE.parent / name).read_bytes())
        path = self.source / "scripts/hia_native_build_lanes.py"
        path.write_bytes(path.read_bytes() + b"\n")
        relation = json.loads((coordinator / m.BUILD_RELATION).read_bytes())
        relation["execution_files"]["scripts/hia_native_build_lanes.py"] = m.preparation.pin(path.read_bytes())
        (coordinator / m.BUILD_RELATION).write_text(json.dumps(relation))
        with mock.patch.object(m, "__file__", str(coordinator / "hia_native_partition.py")):
            with self.assertRaisesRegex(ValueError, "complete current build source relation changed"):
                m.identity(self.source)

    def test_mode_drift_after_actual_capture_is_refused(self):
        reader = m._source_content
        changed = False
        def capture(root, name):
            nonlocal changed
            value = reader(root, name)
            if Path(root) == self.source and name == "scripts/hia_native_build_lanes.py" and not changed:
                changed = True
                (self.source / name).chmod(0o400)
            return value
        with mock.patch.object(m, "_source_content", side_effect=capture):
            with self.assertRaisesRegex(ValueError, "derived qualifier differs|terminal readback"):
                m.identity(self.source)
        self.assertTrue(changed)

    def test_same_bytes_rewrite_after_capture_is_refused(self):
        reader = m._source_content
        changed = False
        def capture(root, name):
            nonlocal changed
            value = reader(root, name)
            if Path(root) == self.source and name == "scripts/hia_native_build_lanes.py" and not changed:
                changed = True
                path = self.source / name
                before = path.stat()
                path.write_bytes(value[0])
                os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
            return value
        with mock.patch.object(m, "_source_content", side_effect=capture):
            with self.assertRaisesRegex(ValueError, "terminal readback"):
                m.identity(self.source)
        self.assertTrue(changed)

    def test_parent_replacement_preserving_file_inodes_is_refused(self):
        reader = m._source_content
        changed = False
        def capture(root, name):
            nonlocal changed
            value = reader(root, name)
            if Path(root) == self.source and name == "scripts/hia_native_pipeline.py" and not changed:
                changed = True
                folder = self.source / "scripts"
                held = self.source / "held-scripts"
                folder.rename(held)
                folder.mkdir()
                for child in held.iterdir():
                    child.rename(folder / child.name)
            return value
        with mock.patch.object(m, "_source_content", side_effect=capture):
            with self.assertRaisesRegex(ValueError, "terminal readback"):
                m.identity(self.source)
        self.assertTrue(changed)

    def test_retained_control_fixture_is_the_complete_old_pipeline(self):
        raw = m.retained_pipeline_for_controls(ROOT)
        relation = json.loads((MODULE.parent / m.PIPELINE_RELATION).read_bytes())
        self.assertEqual(m.preparation.pin(raw), relation["files"]["scripts/hia_native_pipeline.py"]["current"])
        self.assertEqual(m.preparation.pin(raw)["sha256"],
                         "c759996814155be4f5ed3aa8a28bf16feb677ac4e1cebe453563bfbe8d825ad0")
        self.assertNotEqual(raw, (ROOT / "scripts/hia_native_pipeline.py").read_bytes())

    def test_current_original_entry_and_both_whole_readers_are_bound(self):
        value = m.identity(self.source)
        expected = ("scripts/hia_native_original_current.py", "scripts/hia_native_rust_pipeline.py",
                    "scripts/compare_hia_runtime_rust.py")
        self.assertEqual(value["source_profile"]["current_original_reader_entry"], expected[0])
        self.assertIs(value["source_profile"]["original_reader_bodies_modified"], False)
        for name in expected:
            self.assertEqual(value["executed"][name]["sha256"], m.preparation.pin(self.before[name][0])["sha256"])

    def test_dispatcher_or_either_complete_old_reader_cannot_self_select_changed_bytes(self):
        for name in ("scripts/hia_native_original_current.py", "scripts/hia_native_rust_pipeline.py",
                     "scripts/compare_hia_runtime_rust.py"):
            with self.subTest(name=name):
                path = self.source / name
                path.write_bytes(self.before[name][0] + b"\n# unadmitted reader\n")
                with self.assertRaisesRegex(ValueError, "execution helper differs"):
                    m.identity(self.source)
                path.write_bytes(self.before[name][0])


class InfoFixtureEnvironmentControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="native-info-fixture-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source, self.output = self.root / "source", self.root / "output"
        self.source.mkdir(mode=0o755)
        self.output.mkdir(mode=0o700)
        self.pipeline = types.SimpleNamespace(_CURRENT_BUILD_SOURCE=object(),
                                              q=types.SimpleNamespace(ROOT=self.source))

    def test_original_private_acl_temporary_directory_leaves_source_custody_unchanged(self):
        before = m._source_stamp(self.source.lstat())
        env = {"UNCHANGED": "original-native-environment"}
        selected = m.info_fixture_environment(self.pipeline, self.output, env)
        self.assertEqual(env, {"UNCHANGED": "original-native-environment"})
        self.assertEqual(selected, {**env, "HIA_INFO_FIXTURE_ROOT": str(self.output)})
        with tempfile.TemporaryDirectory(prefix="hia-info-acl-",
                dir=selected["HIA_INFO_FIXTURE_ROOT"]) as directory:
            self.assertEqual(Path(directory).parent, self.output)
            self.assertEqual(Path(directory).stat().st_mode & 0o777, 0o700)
            self.assertEqual(Path(directory).stat().st_dev, self.source.stat().st_dev)
        self.assertEqual(m._source_stamp(self.source.lstat()), before)
        self.assertEqual(list(self.source.iterdir()), [])
        self.assertEqual(list(self.output.iterdir()), [])

    def test_unchanged_historical_pipeline_keeps_its_original_environment(self):
        env = {"HIA_INFO_FIXTURE_ROOT": "/original/explicit/fixture"}
        self.assertIs(m.info_fixture_environment(types.SimpleNamespace(),
                                                self.root / "not-created", env), env)

    def test_acl_fixture_cannot_be_placed_under_immutable_source(self):
        child = self.source / "output"
        child.mkdir()
        for source, output in ((self.source, child), (child, self.source), (self.source, self.source)):
            with self.subTest(source=source, output=output):
                self.pipeline.q.ROOT = source
                with self.assertRaisesRegex(ValueError, "independent canonical"):
                    m.info_fixture_environment(self.pipeline, output, {})

    def test_output_symlink_cannot_redirect_the_real_acl_fixture(self):
        redirected = self.root / "redirected-output"
        redirected.symlink_to(self.output, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "independent canonical"):
            m.info_fixture_environment(self.pipeline, redirected, {})

    def test_shared_writable_output_cannot_host_the_real_acl_fixture(self):
        self.output.chmod(0o777)
        with self.assertRaisesRegex(ValueError, "owned output"):
            m.info_fixture_environment(self.pipeline, self.output, {})


if __name__ == "__main__":
    unittest.main(verbosity=2)
