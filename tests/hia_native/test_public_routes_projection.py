"""Keep current public routing and the original qualification sources separate."""
from pathlib import Path
import ast
import hashlib
import importlib.util
import json
import shutil
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
PREFIX = Path("tests/hia_native/historical_public58")


def imported(name):
    path = ROOT / PREFIX / (name + ".py")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


projection = imported("public_routes_projection")
batch = imported("batch_routing_projection")


class PublicRoutesProjectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="hia-public-routes-controls-")
        cls.folder = Path(cls.temporary.name)
        cls.source = cls.folder / "current"
        cls.source.mkdir()
        writer, reader, cls.profile, retained = projection.manifest(ROOT)
        previous = reader.manifest(ROOT)
        binding = json.loads((ROOT / "native/runtime_mcp_sources.json").read_bytes())
        names = set(binding["sources"]) | set(previous["current_native_sources"])
        names.update(retained["exclude_native_sources"])
        names.update(cls.profile["restore"])
        names.update(row["fixture"] for row in cls.profile["restore"].values())
        names.update(retained["restore"])
        names.update(row["fixture"] for row in retained["restore"].values())
        names.update(cls.profile["workflow_inputs"])
        names.update((str(projection.PROFILE), str(projection.READER), str(writer.PROFILE),
                      str(writer.READER), str(reader.PROFILE)))
        for name in sorted(names):
            source = ROOT / name
            destination = cls.source / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, destination)
            destination.chmod(source.stat().st_mode & 0o777)
        projection.admit(cls.source)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def test_all_new_native_and_displaced_source_preimages_are_required(self):
        for name in sorted(set(self.profile["restore"]) | set(self.profile["exclude_native_sources"])):
            path = self.source / name
            raw = path.read_bytes()
            try:
                with self.subTest(path=name):
                    path.write_bytes(raw + b"\0")
                    with self.assertRaisesRegex(ValueError, "preimage changed"):
                        projection.admit(self.source)
            finally:
                path.write_bytes(raw)

    def test_all_original_restoration_inputs_and_fixed_authority_are_required(self):
        for row in self.profile["restore"].values():
            path = self.source / row["fixture"]
            raw = path.read_bytes()
            try:
                with self.subTest(fixture=row["fixture"]):
                    path.write_bytes(raw + b"\0")
                    with self.assertRaisesRegex(ValueError, "preimage changed"):
                        projection.admit(self.source)
            finally:
                path.write_bytes(raw)
        path = self.source / projection.PROFILE
        raw = path.read_bytes()
        try:
            forged = json.loads(raw)
            forged["restore"].clear()
            path.write_text(json.dumps(forged))
            with self.assertRaisesRegex(ValueError, "authority changed"):
                projection.admit(self.source)
        finally:
            path.write_bytes(raw)

    def test_extra_native_and_nonrestored_source_changes_are_refused(self):
        extra = self.source / "native/undeclared_current_route.hepta"
        try:
            extra.write_bytes(b"undeclared\n")
            with self.assertRaisesRegex(ValueError, "native inventory changed"):
                projection.admit(self.source)
        finally:
            extra.unlink()
        binding = json.loads((self.source / "native/runtime_mcp_sources.json").read_bytes())
        name = next(name for name in binding["sources"] if name.startswith("tests/")
                    and name not in self.profile["restore"])
        path = self.source / name
        raw = path.read_bytes()
        try:
            path.write_bytes(raw + b"\0")
            with self.assertRaisesRegex(ValueError, "preimage changed"):
                projection.admit(self.source)
        finally:
            path.write_bytes(raw)

    def test_source_file_and_root_redirects_are_refused(self):
        path = self.source / "native/host_health_command.hepta"
        held = self.folder / "held-native"
        path.rename(held)
        try:
            path.symlink_to(held)
            with self.assertRaisesRegex(ValueError, "symbolic links"):
                projection.admit(self.source)
        finally:
            path.unlink()
            held.rename(path)
        alias = self.folder / "aliased-current"
        alias.symlink_to(self.source, target_is_directory=True)
        try:
            with self.assertRaisesRegex(ValueError, "ordinary public source root"):
                projection.admit(alias)
        finally:
            alias.unlink()

    def test_complete_projection_modes_receipts_and_original_reader(self):
        output = self.folder / "original-writer"
        writer, reader, _ = projection.admit(self.source)
        before = writer.snapshot(self.source, reader)
        receipt = projection.project(self.source, output)
        self.assertEqual(writer.snapshot(self.source, reader), before)
        self.assertEqual(projection.verify(self.source, output)["status"], "PUBLIC_ROUTES_SOURCE_PROJECTION_VERIFIED")
        writer.admit(output)
        self.assertEqual(len(receipt["restored_paths"]), 16)
        self.assertEqual(len(receipt["excluded_native_paths"]), 22)
        self.assertFalse((output / "native/public_rea_profiles_gateway.hepta").exists())
        self.assertTrue((self.source / "native/public_rea_profiles_gateway.hepta").is_file())
        path = output / "scripts/public_nine_build.py"
        raw = path.read_bytes()
        mode = path.stat().st_mode & 0o777
        try:
            path.write_bytes(raw + b"\0")
            with self.assertRaisesRegex(ValueError, "receipt or files changed"):
                projection.verify(self.source, output)
            path.write_bytes(raw)
            path.chmod(mode ^ 0o100)
            with self.assertRaisesRegex(ValueError, "receipt or files changed"):
                projection.verify(self.source, output)
        finally:
            path.write_bytes(raw)
            path.chmod(mode)
        path = output / projection.RECEIPT
        raw = path.read_bytes()
        try:
            forged = json.loads(raw)
            forged["native_or_rust_executed"] = True
            path.write_text(json.dumps(forged))
            with self.assertRaisesRegex(ValueError, "falsely qualifies"):
                projection.verify(self.source, output)
        finally:
            path.write_bytes(raw)
        self.assertEqual(writer.snapshot(self.source, reader), before)

    def test_the_complete_original_writer_reader_is_fixed(self):
        path = self.source / projection.READER
        raw = path.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), projection.READER_SHA256)
        try:
            path.write_bytes(raw + b"\n")
            with self.assertRaisesRegex(ValueError, "original writer projection reader changed"):
                projection.admit(self.source)
        finally:
            path.write_bytes(raw)

    def test_batch_route_preserves_all_original_function_predicates_and_numbers(self):
        profile = json.loads((ROOT / batch.PROFILE).read_bytes())
        functions = 0
        for name, row in profile["files"].items():
            before = (ROOT / row["historical_before_fixture"]).read_bytes()
            after = (ROOT / row["historical_after_fixture"]).read_bytes()
            functions += batch.program_delta(before, after, row["changed_functions"])
            tree = ast.parse(after)
            function = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                            and any(isinstance(item, ast.Constant) and type(item.value) is int
                                    for item in ast.walk(node)))
            literal = next(item for item in ast.walk(function)
                           if isinstance(item, ast.Constant) and type(item.value) is int)
            literal.value += 1
            with self.subTest(file=name), self.assertRaisesRegex(ValueError, "number changed"):
                batch.program_delta(before, ast.unparse(tree), row["changed_functions"])
        self.assertEqual(functions, 217)

    def test_batch_route_cannot_remove_an_original_rejection(self):
        profile = json.loads((ROOT / batch.PROFILE).read_bytes())
        row = profile["files"]["scripts/qualify_hia_runtime_native.py"]
        before = (ROOT / row["historical_before_fixture"]).read_bytes()
        tree = ast.parse((ROOT / row["historical_after_fixture"]).read_bytes())
        class RemoveOneRaise(ast.NodeTransformer):
            removed = False
            def visit_Raise(self, node):
                if self.removed:
                    return node
                self.removed = True
                return ast.copy_location(ast.Pass(), node)
        remove = RemoveOneRaise()
        after = remove.visit(tree)
        self.assertTrue(remove.removed)
        with self.assertRaisesRegex(ValueError, "rejection changed"):
            batch.program_delta(before, ast.unparse(after), row["changed_functions"])


if __name__ == "__main__":
    unittest.main()
