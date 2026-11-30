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
        self.assertEqual(len(self.value["files"]), 6)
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

    def test_complete_bridge_and_six_physical_preimages(self):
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


if __name__ == "__main__":
    if not sys.flags.isolated or sys.flags.optimize or not sys.dont_write_bytecode:
        raise SystemExit("source controls require -I -B and assertions")
    unittest.main()
