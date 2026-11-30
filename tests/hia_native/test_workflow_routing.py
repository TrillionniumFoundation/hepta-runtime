"""Exercise actual source routing and refuse altered workflow/product custody."""
from pathlib import Path
import importlib.util
import json
import shutil
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
PATH = ROOT / "tests/hia_native/historical_public58/workflow_routing.py"
SPEC = importlib.util.spec_from_file_location("workflow_routing_controls", PATH)
routing = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(routing)


class WorkflowRoutingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="hia-workflow-routing-controls-")
        cls.base = Path(cls.temporary.name)
        cls.source, cls.output = cls.base / "current", cls.base / "retained"
        cls.routes, cls.writer, cls.stable, cls.profile = routing.authority(ROOT)
        before = cls.writer.snapshot(ROOT, cls.stable)
        cls.source.mkdir()
        for name, identity in before.items():
            target = cls.source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, target)
            target.chmod(identity["mode"])
        if cls.writer.snapshot(ROOT, cls.stable) != before:
            raise ValueError("qualification source changed during test capture")
        cls.receipt = routing.project(cls.source, cls.output)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def test_original_complete_public_admission_and_exact_inverse(self):
        self.assertTrue(routing.needs_projection(self.source))
        self.assertFalse(routing.needs_projection(self.output))
        self.routes.admit(self.output)
        self.assertEqual(routing.verify(self.source, self.output)["restored_workflows"], 3)
        changed = {name for name, identity in self.receipt["input_files"].items()
                   if self.receipt["projected_files"][name] != identity}
        self.assertEqual(changed, routing.WORKFLOWS)
        self.assertFalse(self.receipt["native_or_rust_executed"])

    def test_changed_workflows_and_mixed_generations_are_refused(self):
        for name, row in self.profile["restore"].items():
            path = self.source / name
            original = path.read_bytes()
            try:
                for changed in (original + b"\n", (self.source / row["fixture"]).read_bytes()):
                    with self.subTest(workflow=name):
                        path.write_bytes(changed)
                        with self.assertRaisesRegex(ValueError, "preimage changed|generations are mixed"):
                            routing.needs_projection(self.source)
            finally:
                path.write_bytes(original)

    def test_retained_workflow_and_authority_cannot_be_rebound(self):
        names = [routing.PROFILE, *(row["fixture"] for row in self.profile["restore"].values())]
        for name in names:
            path = self.source / name
            original = path.read_bytes()
            try:
                with self.subTest(source=str(name)):
                    path.write_bytes(original + b"\n")
                    with self.assertRaisesRegex(ValueError, "authority changed|bytes or mode changed"):
                        routing.authority(self.source)
            finally:
                path.write_bytes(original)

    def test_original_reader_and_fixture_inventory_are_required(self):
        path = self.source / routing.READER
        original = path.read_bytes()
        try:
            path.write_bytes(original + b"\n")
            with self.assertRaisesRegex(ValueError, "original public reader changed"):
                routing.authority(self.source)
        finally:
            path.write_bytes(original)
        extra = self.source / routing.PREFIX / "workflow_routing_source/undeclared"
        try:
            extra.write_bytes(b"unowned")
            with self.assertRaisesRegex(ValueError, "fixture inventory changed"):
                routing.authority(self.source)
        finally:
            extra.unlink()

    def test_product_drift_after_projection_is_refused(self):
        path = self.source / "native/session_workdir.hepta"
        original = path.read_bytes()
        try:
            path.write_bytes(original + b"\0")
            with self.assertRaisesRegex(ValueError, "source drifted"):
                routing.verify(self.source, self.output)
        finally:
            path.write_bytes(original)

    def test_projected_bytes_modes_and_scope_receipt_are_bound(self):
        path = self.output / "native/session_workdir.hepta"
        original, mode = path.read_bytes(), path.stat().st_mode & 0o777
        try:
            path.write_bytes(original + b"\0")
            with self.assertRaisesRegex(ValueError, "output bytes, modes or receipt changed"):
                routing.verify(self.source, self.output)
            path.write_bytes(original)
            path.chmod(mode ^ 0o100)
            with self.assertRaisesRegex(ValueError, "output bytes, modes or receipt changed"):
                routing.verify(self.source, self.output)
        finally:
            path.write_bytes(original)
            path.chmod(mode)
        path = self.output / routing.RECEIPT
        original = path.read_bytes()
        try:
            document = json.loads(original)
            document["native_or_rust_executed"] = True
            path.write_text(json.dumps(document))
            with self.assertRaisesRegex(ValueError, "cannot qualify execution"):
                routing.verify(self.source, self.output)
        finally:
            path.write_bytes(original)

    def test_source_and_retained_file_symlinks_are_refused(self):
        path = self.source / next(iter(self.profile["restore"].values()))["fixture"]
        held = self.base / "saved-workflow"
        path.rename(held)
        try:
            path.symlink_to(held)
            with self.assertRaisesRegex(ValueError, "symbolic links"):
                routing.authority(self.source)
        finally:
            path.unlink()
            held.rename(path)
        alias = self.base / "aliased-source"
        alias.symlink_to(self.source, target_is_directory=True)
        try:
            with self.assertRaisesRegex(ValueError, "ordinary workflow source root"):
                routing.project(alias, self.base / "outside")
        finally:
            alias.unlink()

    def test_existing_and_in_tree_outputs_are_refused(self):
        for output in (self.output, self.source / "child"):
            with self.subTest(output=output), self.assertRaisesRegex(ValueError, "fresh independent"):
                routing.project(self.source, output)


if __name__ == "__main__":
    unittest.main()
