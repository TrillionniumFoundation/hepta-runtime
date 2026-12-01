"""Exercise the complete new source boundary and its physical refusal controls."""
import importlib.util
from pathlib import Path
import shutil
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
READER = Path("tests/hia_native/historical_public58/combined_source_projection.py")
spec = importlib.util.spec_from_file_location("combined_source_controls", ROOT / READER)
boundary = importlib.util.module_from_spec(spec)
spec.loader.exec_module(boundary)


class CombinedSourceControls(unittest.TestCase):
    def setUp(self):
        self.holder = tempfile.TemporaryDirectory(prefix="hia-combined-source-controls-")
        self.root = Path(self.holder.name)

    def tearDown(self):
        self.holder.cleanup()

    def test_complete_current_domain_restores_original_joined_authorities(self):
        output = self.root / "original-joined"
        receipt, original = boundary.project(ROOT, output)
        value = original.admit_joined(output)
        self.assertEqual(value["product_binding"]["sha256"],
                         "a890e50040e5101278cae6323cff43bb76f8a1d297459c5d3affb0efaa54745b")
        self.assertEqual(receipt["current_binding"], boundary.CURRENT_BINDING)
        self.assertTrue(all(receipt[name] is False for name in boundary.FALSE_FLAGS))
        self.assertEqual((output / boundary.JOINED).read_bytes(), (ROOT / boundary.JOINED).read_bytes())
        _, _, _, joined, inode = boundary.admit(ROOT)
        before, rows = receipt["input_files"], receipt["rows"]
        boundary.verify(ROOT, output, before, rows, inode, joined)
        # An ordinary current file, its restored predecessor and every saved
        # preimage remain separately owned. Altering any one must be detected.
        name = boundary.BINDING
        for path in (output / name, output / boundary.PREIMAGES / name):
            raw = path.read_bytes()
            path.write_bytes(raw + b"\n")
            with self.assertRaises(ValueError):
                boundary.verify(ROOT, output, before, rows, inode, joined)
            path.write_bytes(raw)
            mode = path.stat().st_mode & 0o777
            path.chmod(0o600)
            with self.assertRaises(ValueError):
                boundary.verify(ROOT, output, before, rows, inode, joined)
            path.chmod(mode)
        removed = [name for name, row in rows.items() if row["after"] is None]
        self.assertTrue(removed)
        path = output / removed[0]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes((ROOT / removed[0]).read_bytes())
        with self.assertRaises(ValueError):
            boundary.verify(ROOT, output, before, rows, inode, joined)
        path.unlink()
        boundary.verify(ROOT, output, before, rows, inode, joined)
        record = output.with_name(output.name + ".combined-projection.json")
        raw = record.read_bytes()
        record.write_bytes(raw.replace(b'"native_or_rust_executed": false',
                                       b'"native_or_rust_executed": true'))
        with self.assertRaisesRegex(ValueError, "receipt changed"):
            boundary.verify_receipt(output, receipt)
        record.write_bytes(raw)
        boundary.verify_receipt(output, receipt)

    def test_current_binding_cannot_be_replaced_or_reformatted(self):
        source = self.root / "source"
        path = source / boundary.BINDING
        path.parent.mkdir(parents=True)
        path.write_bytes((ROOT / boundary.BINDING).read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "binding changed"):
            boundary.admit(source)

    def test_combined_only_source_permissions_are_bound(self):
        name = "scripts/qualify_hia_combined259_health_v1.py"
        path = self.root / name
        path.parent.mkdir(parents=True)
        raw = (ROOT / name).read_bytes()
        path.write_bytes(raw)
        path.chmod(0o644)
        expected = boundary.pin(raw)
        boundary.admit_bound_source(self.root, name, expected, "100644")
        for mode in (0o600, 0o755):
            path.chmod(mode)
            with self.assertRaisesRegex(ValueError, "bytes or mode changed"):
                boundary.admit_bound_source(self.root, name, expected, "100644")

    def test_complete_native_roster_retains_and_binds_non_build_sources(self):
        source = self.root / "complete-native"
        inventory = boundary.native_inventory(ROOT)
        for name in list(inventory) + [boundary.NATIVE_PROFILE.as_posix()]:
            path = source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, path)
        boundary.admit_native_sources(source)
        self.assertEqual(len(inventory), 436)
        name = "native/durable_audit_hot.hepta"
        path = source / name
        raw = path.read_bytes()
        path.write_bytes(raw + b"\n")
        with self.assertRaisesRegex(ValueError, "bytes or mode changed"):
            boundary.admit_native_sources(source)
        path.write_bytes(raw)
        path.unlink()
        with self.assertRaisesRegex(ValueError, "membership changed"):
            boundary.admit_native_sources(source)
        shutil.copy2(ROOT / name, path)
        extra = source / "native/undeclared.hepta"
        extra.write_bytes(raw)
        with self.assertRaisesRegex(ValueError, "membership changed"):
            boundary.admit_native_sources(source)
        extra.unlink()
        profile = source / boundary.NATIVE_PROFILE
        profile.write_bytes(profile.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "native roster changed"):
            boundary.admit_native_sources(source)

    def test_complete_old_readers_remain_exact_inputs(self):
        for name in boundary.READERS:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes((ROOT / name).read_bytes() + b"\n")
            with self.assertRaisesRegex(ValueError, "original reader changed"):
                boundary.load_reader(self.root, name)

    def test_current_workflows_have_only_declared_source_entry_changes(self):
        for name in boundary.WORKFLOWS:
            raw = (ROOT / boundary.FIXTURES / name).read_bytes()
            actual = (ROOT / name).read_bytes()
            self.assertEqual(actual, boundary.workflow_bytes(name, raw))
            self.assertNotEqual(actual, raw)
            self.assertNotEqual(actual + b"# altered gate\n", boundary.workflow_bytes(name, raw))
            self.assertIn(b".combined-joined.combined-projection.json", actual)

    def test_relative_paths_symlinks_and_hardlinks_are_refused(self):
        path = self.root / "ordinary"
        path.write_bytes(b"complete source\n")
        link = self.root / "link"
        link.symlink_to(path)
        with self.assertRaises(ValueError):
            boundary.regular(self.root, "link")
        link.unlink()
        link.hardlink_to(path)
        with self.assertRaises(ValueError):
            boundary.regular(self.root, "ordinary")
        for name in ("../ordinary", "/ordinary", "x/../ordinary", "./ordinary", "x//ordinary"):
            with self.assertRaises(ValueError):
                boundary.regular(self.root, name)

    def test_existing_nested_and_symlink_outputs_are_refused(self):
        source = self.root / "source"
        source.mkdir()
        output = self.root / "output"
        output.mkdir()
        for path in (source / "nested", output, self.root):
            with self.assertRaises(ValueError):
                boundary.independent(source, path)
        alias = self.root / "alias"
        alias.symlink_to(source, target_is_directory=True)
        with self.assertRaises(ValueError):
            boundary.independent(source, alias / "child")

    def test_preimage_collision_cannot_replace_current_source(self):
        before = {"native/current.hepta": {"bytes": 4, "sha256": "a", "mode": 0o640}}
        saved = (boundary.PREIMAGES / "native/current.hepta").as_posix()
        before[saved] = {"bytes": 5, "sha256": "b", "mode": 0o600}
        with self.assertRaisesRegex(ValueError, "namespace already populated"):
            boundary.projected_snapshot(before, {"native/current.hepta": {"after": None}})


if __name__ == "__main__":
    unittest.main()
