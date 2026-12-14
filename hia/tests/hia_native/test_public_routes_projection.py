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

# Supply the exact public207 source to every original public control.
if hashlib.sha256((ROOT / "native/runtime_mcp_sources.json").read_bytes()).hexdigest() == 'a890e50040e5101278cae6323cff43bb76f8a1d297459c5d3affb0efaa54745b':
    import atexit
    import subprocess
    import sys
    import types
    _inode_path = ROOT / PREFIX / "inode_source_projection.py"
    _inode_raw = _inode_path.read_bytes()
    if hashlib.sha256(_inode_raw).hexdigest() != 'ab9bcb80d18a9d6a9eba4da46ca26ecdd130ef451dfef2fbfd4a8d68de6c0bfc':
        raise ValueError("complete inode source projection changed")
    _inode = types.ModuleType("current_inode_public_control_source")
    _inode.__file__ = str(_inode_path)
    exec(compile(_inode_raw, str(_inode_path), "exec"), _inode.__dict__)
    _inode_controls = ROOT / PREFIX / "inode_projection_controls.py"
    if hashlib.sha256(_inode_controls.read_bytes()).hexdigest() != '31f769d4b03033bb40afea4c8cc3a6632493786a79716c30eda3c15063011eb4':
        raise ValueError("complete inode projection controls changed")
    subprocess.run([sys.executable, "-I", "-B", str(_inode_controls),
        "--source", str(ROOT), "--helper-sha256", 'ab9bcb80d18a9d6a9eba4da46ca26ecdd130ef451dfef2fbfd4a8d68de6c0bfc'], check=True)
    _inode_holder = tempfile.TemporaryDirectory(prefix="hia-current-inode-controls-")
    atexit.register(_inode_holder.cleanup)
    _inode_root = Path(_inode_holder.name) / "public207"
    _inode.project(ROOT, _inode_root)
    _inode.verify(ROOT, _inode_root)
    ROOT = _inode_root

# Preserve every original test and provide its exact public207 source first.
if hashlib.sha256((ROOT / "native/runtime_mcp_sources.json").read_bytes()).hexdigest() == "4de38951a2a0f70766ac8c65f147b26415db2e59744329031ce33ece01e1010c":
    import atexit
    import types
    _workflow_path = ROOT / PREFIX / "workflow_source_projection.py"
    _workflow_raw = _workflow_path.read_bytes()
    if hashlib.sha256(_workflow_raw).hexdigest() != '4200612d4a5c703f37f66d4aa398ac4cae653fe50909082d9d29f49d541bd75a':
        raise ValueError("complete workflow source boundary changed")
    _workflow = types.ModuleType("current_public_control_source_boundary")
    _workflow.__file__ = str(_workflow_path)
    exec(compile(_workflow_raw, str(_workflow_path), "exec"), _workflow.__dict__)
    _workflow_holder = tempfile.TemporaryDirectory(prefix="hia-current-public207-controls-")
    atexit.register(_workflow_holder.cleanup)
    _workflow_root = Path(_workflow_holder.name) / "qualified-public207"
    _workflow.normalize(ROOT, _workflow_root)
    _workflow.verify_normalized(ROOT, _workflow_root)
    ROOT = _workflow_root

# An actual outer projection supplies the unchanged original eight tests.
# The additional controls exercise that outer layer separately.
_upload_original_root = ROOT
if hashlib.sha256((ROOT / "native/runtime_mcp_sources.json").read_bytes()).hexdigest() == "4de38951a2a0f70766ac8c65f147b26415db2e59744329031ce33ece01e1010c":
    import atexit
    import types
    _upload_path = ROOT / PREFIX / "upload_projection.py"
    _upload_raw = _upload_path.read_bytes()
    if hashlib.sha256(_upload_raw).hexdigest() != '7659c2644f8601a3d72da08fc34095196fcd73343e09b34a5fe4ac910bc3d526':
        raise ValueError("complete upload projection reader changed")
    _upload = types.ModuleType("original_public_tests_upload_projection")
    _upload.__file__ = str(_upload_path)
    exec(compile(_upload_raw, str(_upload_path), "exec"), _upload.__dict__)
    _upload_holder = tempfile.TemporaryDirectory(prefix="hia-original-public190-controls-")
    atexit.register(_upload_holder.cleanup)
    _upload_root = Path(_upload_holder.name) / "public190"
    _upload.project(ROOT, _upload_root)
    _upload.verify(ROOT, _upload_root)
    _controls_path = ROOT / PREFIX / "upload_projection_controls.py"
    _controls_raw = _controls_path.read_bytes()
    if hashlib.sha256(_controls_raw).hexdigest() != 'd51d3c74ff37869d6617bc3cde15f4cf2fcee355a895fc63028bbedad4e91308':
        raise ValueError("complete upload projection controls changed")
    _upload_controls = types.ModuleType("current_upload_projection_controls")
    _upload_controls.__file__ = str(_controls_path)
    exec(compile(_controls_raw, str(_controls_path), "exec"), _upload_controls.__dict__)
    UploadSourceProjectionTests = _upload_controls.UploadSourceProjectionTests
    ROOT = _upload_root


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
