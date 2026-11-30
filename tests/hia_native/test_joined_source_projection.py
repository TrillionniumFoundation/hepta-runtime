"""Refuse mixed source generations without changing retained qualification tests."""
import importlib.util
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
PREFIX = Path("tests/hia_native/historical_public58")
READER = PREFIX / "joined_source_projection.py"
PROFILE = PREFIX / "JOINED_SOURCE_PROFILE.json"


def load(root):
    spec = importlib.util.spec_from_file_location("joined_source_controls_reader", root / READER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class JoinedSourceControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-joined-source-controls-")
        self.root = Path(self.temporary.name) / "source"
        self.root.mkdir()
        value = json.loads((ROOT / PROFILE).read_bytes())
        names = {str(PROFILE), str(READER), "native/runtime_mcp_sources.json"}
        names.update(value["original_inputs"])
        names.update(value["controls"])
        names.update(value["files"])
        names.update(value["current_only"])
        names.update(value["carried_inputs"])
        names.update(row["fixture"] for row in value["contribution_workflow_overrides"].values())
        for row in value["files"].values():
            names.update(row[g]["fixture"] for g in ("product249", "public190", "session190"))
        for name in names:
            target = self.root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, target)
            target.chmod(0o644)
        self.reader = load(self.root)
        self.value = self.reader.admit_joined(self.root)
        self.inode = self.reader.load_original(self.root, self.reader.INODE,
                    self.value["original_inputs"][str(self.reader.INODE)])

    def tearDown(self):
        self.temporary.cleanup()

    def refused(self, function, *args):
        with self.assertRaises((ValueError, FileNotFoundError)):
            function(*args)

    def bridge(self):
        """Exercise complete physical inverse bookkeeping on a small source universe.

        This unit fixture has no production admission or execution authority.
        The real entry separately admits all 1,214 product sources before this
        same copy/verification primitive can be called by the full chain.
        """
        source = Path(self.temporary.name) / "retained190"
        source.mkdir()
        for name, row in self.value["files"].items():
            target = source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(self.root / row["public190"]["fixture"], target)
            target.chmod(row["mode"])
        extra = source / "native/private-byte-fixture.hepta"
        extra.parent.mkdir(exist_ok=True)
        extra.write_bytes(b"complete opaque bytes\0\xff\n")
        extra.chmod(0o640)
        output = Path(self.temporary.name) / "session190"
        rows = self.reader.bridge_rows(self.value)
        proof = self.reader.copy_projection(self.root, source, output, "session190", self.value, rows, self.inode)
        return source, output, rows, proof

    def verify(self, source, output, rows):
        return self.reader.verify_projection(self.root, source, output, "session190",
                                             self.value, rows, self.inode)

    def test_exact_authority_preserves_both_commits(self):
        self.assertEqual(self.value["product_commit"], "6a4b29ab7cf21111b4dcf5769bdb73ace07c6e62")
        self.assertEqual(self.value["session_commit"], "1f067edf636061b5c54bebc5cde8be3d0342b1ab")
        self.assertEqual(len(self.value["files"]), 7)
        self.assertEqual(len(self.value["current_only"]), 16)
        self.assertEqual(len(self.value["carried_inputs"]), 24)
        self.assertTrue(all(self.value[name] is False for name in self.reader.FALSE_FLAGS))

    def test_changed_authority_is_refused(self):
        path = self.root / PROFILE
        path.write_bytes(path.read_bytes() + b"\n")
        self.refused(self.reader.admit_joined, self.root)

    def test_mixed_current_workflow_generation_is_refused(self):
        name = ".github/workflows/hia-runtime-native.yml"
        fixture = self.value["files"][name]["product249"]["fixture"]
        (self.root / name).write_bytes((self.root / fixture).read_bytes())
        self.refused(self.reader.admit_joined, self.root)

    def test_materializer_must_be_the_exact_append(self):
        path = self.root / self.reader.MATERIALIZER
        path.write_bytes(path.read_bytes() + b"# undeclared source change\n")
        self.refused(self.reader.admit_joined, self.root)

    def test_original_reader_must_remain_complete(self):
        path = self.root / self.reader.INODE
        path.write_bytes(path.read_bytes() + b"\n")
        self.refused(self.reader.admit_joined, self.root)

    def test_product_binding_must_remain_exact(self):
        path = self.root / self.reader.BINDING
        path.write_bytes(path.read_bytes() + b"\n")
        self.refused(self.reader.admit_joined, self.root)

    def test_missing_extra_and_symlink_fixtures_are_refused(self):
        name = next(iter(self.value["files"]))
        path = self.root / self.value["files"][name]["product249"]["fixture"]
        original = path.read_bytes()
        path.unlink()
        self.refused(self.reader.authority, self.root)
        path.write_bytes(original)
        path.chmod(0o644)
        extra = self.root / self.reader.FIXTURE / "undeclared"
        extra.write_bytes(b"undeclared")
        self.refused(self.reader.authority, self.root)
        extra.unlink()
        path.unlink()
        path.symlink_to(self.root / name)
        self.refused(self.reader.authority, self.root)

    def test_complete_bridge_and_seven_physical_preimages(self):
        source, output, rows, proof = self.bridge()
        result = self.verify(source, output, rows)
        self.assertEqual(proof["restored_paths"], sorted(self.reader.FILES))
        self.assertEqual(result["status"], "COMPLETE_SOURCE_INVERSE_VERIFIED")
        self.assertTrue(all(proof[name] is False for name in self.reader.FALSE_FLAGS))
        for name in rows:
            self.assertEqual((output / self.reader.PREIMAGES / "session190" / name).read_bytes(),
                             (source / name).read_bytes())

    def test_unrelated_bytes_and_modes_are_not_omitted(self):
        source, output, rows, _ = self.bridge()
        extra = output / "native/private-byte-fixture.hepta"
        original = extra.read_bytes()
        extra.write_bytes(original + b"changed")
        self.refused(self.verify, source, output, rows)
        extra.write_bytes(original)
        extra.chmod(0o600)
        self.refused(self.verify, source, output, rows)

    def test_physical_preimage_cannot_be_relabelled(self):
        source, output, rows, _ = self.bridge()
        name = next(iter(rows))
        saved = output / self.reader.PREIMAGES / "session190" / name
        saved.write_bytes(saved.read_bytes() + b"changed")
        self.refused(self.verify, source, output, rows)

    def test_execution_and_receipt_forgery_are_refused(self):
        source, output, rows, _ = self.bridge()
        path, _ = self.reader.paths(output, "session190")
        original = path.read_bytes()
        receipt = json.loads(original)
        receipt["native_or_rust_executed"] = True
        path.write_text(json.dumps(receipt))
        self.refused(self.verify, source, output, rows)
        receipt = json.loads(original)
        receipt["input_files"].pop(next(iter(receipt["input_files"])))
        path.write_text(json.dumps(receipt))
        self.refused(self.verify, source, output, rows)

    def test_existing_nested_and_symlink_outputs_are_refused(self):
        source, output, rows, _ = self.bridge()
        self.refused(self.reader.copy_projection, self.root, source, output,
                     "session190", self.value, rows, self.inode)
        self.refused(self.reader.independent_output, source, source / "nested")
        alias = Path(self.temporary.name) / "alias"
        alias.symlink_to(source, target_is_directory=True)
        self.refused(self.reader.independent_output, source, alias / "output")

    def product_inverse(self):
        """Only test the outer physical inverse, not complete product admission."""
        output = Path(self.temporary.name) / "product249"
        rows = self.reader.current_rows(self.root, self.value)
        proof = self.reader.copy_projection(self.root, self.root, output, "product249",
                                             self.value, rows, self.inode)
        return output, rows, proof

    def verify_product(self, output, rows):
        return self.reader.verify_projection(self.root, self.root, output, "product249",
                                               self.value, rows, self.inode)

    def test_current_only_bytes_mode_and_presence_are_bound(self):
        path = self.root / "native/namespace_metadata.hepta"
        original = path.read_bytes()
        path.write_bytes(original + b"\n")
        self.refused(self.reader.admit_joined, self.root)
        path.write_bytes(original)
        path.chmod(0o600)
        self.refused(self.reader.admit_joined, self.root)
        path.chmod(0o644)
        path.unlink()
        self.refused(self.reader.admit_joined, self.root)

    def test_undeclared_current_native_source_is_refused(self):
        (self.root / "native/undeclared_namespace.hepta").write_bytes(b"undeclared")
        self.refused(self.reader.admit_joined, self.root)

    def test_current_only_sources_have_complete_physical_preimages(self):
        before = self.inode.snapshot(self.root)
        output, rows, proof = self.product_inverse()
        self.assertEqual(proof["restored_paths"], sorted(self.reader.FILES))
        self.assertEqual(proof["removed_current_only_paths"], sorted(self.reader.CURRENT_ONLY))
        for name in self.reader.CURRENT_ONLY:
            self.assertFalse((output / name).exists())
            saved = self.reader.PREIMAGES / "product249" / name
            self.assertEqual(self.reader.regular(output, saved), self.reader.regular(self.root, name))
        self.assertEqual(self.inode.snapshot(self.root), before)
        self.assertEqual(self.verify_product(output, rows)["status"], "COMPLETE_SOURCE_INVERSE_VERIFIED")
        self.assertTrue(all(proof[name] is False for name in self.reader.FALSE_FLAGS))

    def test_current_only_physical_preimage_tampering_is_refused(self):
        output, rows, _ = self.product_inverse()
        saved = output / self.reader.PREIMAGES / "product249/native/namespace_metadata.hepta"
        saved.write_bytes(saved.read_bytes() + b"changed")
        self.refused(self.verify_product, output, rows)

    def test_current_only_source_cannot_return_to_old_native_inventory(self):
        output, rows, _ = self.product_inverse()
        (output / "native/namespace_metadata.hepta").write_bytes(
            (self.root / "native/namespace_metadata.hepta").read_bytes())
        self.refused(self.verify_product, output, rows)

    def test_current_only_receipt_scope_forgery_is_refused(self):
        output, rows, _ = self.product_inverse()
        receipt, _ = self.reader.paths(output, "product249")
        value = json.loads(receipt.read_bytes())
        value["removed_current_only_paths"].pop()
        receipt.write_text(json.dumps(value))
        self.refused(self.verify_product, output, rows)

    def test_carried_contribution_source_identity_is_bound(self):
        name = next(iter(self.value["carried_inputs"]))
        path = self.root / name
        path.write_bytes(path.read_bytes() + b"changed")
        self.refused(self.reader.admit_joined, self.root)

    def test_mixed_reusable_transport_generation_is_refused(self):
        name = ".github/workflows/hia-runtime-original-shard.yml"
        fixture = self.value["files"][name]["product249"]["fixture"]
        (self.root / name).write_bytes((self.root / fixture).read_bytes())
        self.refused(self.reader.admit_joined, self.root)


    def test_external_inputs_extend_the_original_snapshot_with_physical_preimages(self):
        before = self.inode.snapshot(self.root)
        for name in self.reader.EXTERNAL_INPUTS:
            self.assertNotIn(name, before)
        output, rows, proof = self.product_inverse()
        self.assertEqual(proof["preserved_external_paths"], sorted(self.reader.EXTERNAL_INPUTS))
        receipt, _ = self.reader.paths(output, "product249")
        saved_receipt = json.loads(receipt.read_bytes())
        for name in self.reader.EXTERNAL_INPUTS:
            saved = self.reader.PREIMAGES / "product249" / name
            self.assertFalse((output / name).exists())
            self.assertEqual(self.reader.regular(output, saved), self.reader.regular(self.root, name))
            self.assertEqual(saved_receipt["input_files"][name], self.reader.identity(self.root, name))
            self.assertIn(saved.as_posix(), self.inode.snapshot(output))
        self.assertEqual(self.inode.snapshot(self.root), before)
        self.assertEqual(self.verify_product(output, rows)["status"], "COMPLETE_SOURCE_INVERSE_VERIFIED")

    def test_external_preimage_or_receipt_scope_cannot_be_omitted(self):
        output, rows, _ = self.product_inverse()
        name = sorted(self.reader.EXTERNAL_INPUTS)[0]
        saved = output / self.reader.PREIMAGES / "product249" / name
        original = saved.read_bytes()
        saved.write_bytes(original + b"changed")
        self.refused(self.verify_product, output, rows)
        saved.write_bytes(original)
        receipt, _ = self.reader.paths(output, "product249")
        value = json.loads(receipt.read_bytes())
        value["preserved_external_paths"].pop()
        receipt.write_text(json.dumps(value))
        self.refused(self.verify_product, output, rows)

    def test_current_sparse_checkouts_cover_every_bound_authority_input(self):
        required = {str(PROFILE), str(READER), self.reader.BINDING}
        for section in ("original_inputs", "controls", "files", "current_only", "carried_inputs"):
            required.update(self.value[section])
        checked = 0
        for workflow in sorted(name for name in self.reader.FILES if name.endswith(".yml")):
            lines = (self.root / workflow).read_text().splitlines()
            for index, line in enumerate(lines):
                if line.strip() != "sparse-checkout: |":
                    continue
                indent = len(line) - len(line.lstrip())
                roots = []
                for row in lines[index + 1:]:
                    if row.strip() and len(row) - len(row.lstrip()) <= indent:
                        break
                    if row.strip():
                        roots.append(Path(row.strip()))
                if not {Path("native"), Path("scripts"), Path("tests")} <= set(roots):
                    continue
                checked += 1
                with self.subTest(workflow=workflow, checkout=index):
                    self.assertEqual([], sorted(name for name in required
                        if not any(Path(name).is_relative_to(folder) for folder in roots)))
        self.assertEqual(checked, 7)


    def test_custom_history_explanation_cannot_reenter_reserved_schema_directory(self):
        for old_name, current_name in self.reader.CONTRIBUTION_RELOCATIONS.items():
            self.assertFalse((self.root / old_name).exists())
            target = self.root / old_name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((self.root / current_name).read_bytes())
            self.refused(self.reader.authority, self.root)

    def test_original_namespace_workflow_preimage_is_independently_bound(self):
        name = ".github/workflows/hia-native-namespace-metadata.yml"
        row = self.value["contribution_workflow_overrides"][name]
        path = self.root / row["fixture"]
        self.assertEqual(self.reader.pin(path.read_bytes()), self.reader.CONTRIBUTION_WORKFLOW_ORIGINALS[name])
        path.write_bytes(path.read_bytes() + b"changed")
        self.refused(self.reader.authority, self.root)


if __name__ == "__main__":
    if not sys.flags.isolated or sys.flags.optimize or not sys.dont_write_bytecode:
        raise SystemExit("source controls require -I -B and assertions")
    unittest.main()
