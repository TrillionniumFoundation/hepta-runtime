"""Finite synthetic transport controls; no product or source qualification."""
import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import types
import unittest
import zipfile

P = Path(__file__).with_name("hia_common_public_input_parts.py")
M = types.ModuleType("original_public_input_parts_fixture")
M.__file__ = str(P)
exec(compile(P.read_bytes(), str(P), "exec"), M.__dict__)
SOURCES = {"runtime": ("1" * 40, "2" * 40), "hepta": ("3" * 40, "4" * 40)}


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


class OriginalZipControls(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name).resolve()
        self.path = self.root / "original.zip"

    def tearDown(self):
        self.tmp.cleanup()

    def fixture(self, *, changed_data=False, changed_mode=False, missing=False,
                extra=False, symlink=False, wrong_blob=False, extra_zip=False):
        original = {"runtime/source.py": b"ordinary public source\n",
                    "hepta/source.hepta": b"public source fixture\n"}
        dirs = {".": {"mode": 0o700}, "runtime": {"mode": 0o700}, "hepta": {"mode": 0o700}}
        files = {name: {**pin(raw), "mode": 0o644} for name, raw in original.items()}
        sources = {}
        for label, (commit, tree) in SOURCES.items():
            name = "source.py" if label == "runtime" else "source.hepta"
            raw = original[label + "/" + name]
            blob = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
            if wrong_blob and label == "runtime":
                blob = "0" * 40
            sources[label] = {"commit": commit, "tree": tree, "tracked": {
                name: {**files[label + "/" + name], "git_blob": blob}}}
        tar_raw = io.BytesIO()
        with tarfile.open(fileobj=tar_raw, mode="w:gz") as tar:
            for name in ("runtime", "hepta"):
                info = tarfile.TarInfo(name)
                info.type = tarfile.DIRTYPE
                info.mode = 0o700
                tar.addfile(info)
            for name, raw in original.items():
                if missing and name.startswith("runtime"):
                    continue
                if changed_data and name.startswith("runtime"):
                    raw = b"X" + raw[1:]
                info = tarfile.TarInfo(name)
                info.mode = 0o600 if changed_mode and name.startswith("runtime") else 0o644
                info.size = len(raw)
                if symlink and name.startswith("runtime"):
                    info.type = tarfile.SYMTYPE
                    info.linkname = "elsewhere"
                    info.size = 0
                    tar.addfile(info)
                else:
                    tar.addfile(info, io.BytesIO(raw))
            if extra:
                info = tarfile.TarInfo("extra")
                info.mode = 0o644
                info.size = 3
                tar.addfile(info, io.BytesIO(b"new"))
        metadata = {
            "SOURCE-MANIFEST.json": json.dumps(sources, sort_keys=True).encode(),
            "PAYLOAD-INVENTORY.json": json.dumps({"files": files, "directories": dirs}, sort_keys=True).encode(),
            "public-common-inputs.tar.gz": tar_raw.getvalue(),
        }
        report = {"passed": True, "native_product_calls": 0, "model_calls": 0,
                  "common_qualified": False, "installed_worker_qualified": False,
                  "owned_native_cleanup_qualified": False, "transported_files": 2,
                  "transported_directories": 2,
                  "source_manifest": pin(metadata["SOURCE-MANIFEST.json"]),
                  "payload_inventory": pin(metadata["PAYLOAD-INVENTORY.json"]),
                  "transport": pin(metadata["public-common-inputs.tar.gz"])}
        metadata["REPORT.json"] = json.dumps(report, sort_keys=True).encode()
        with zipfile.ZipFile(self.path, "w") as archive:
            for name, raw in metadata.items():
                archive.writestr(name, raw)
            if extra_zip:
                archive.writestr("unexpected", b"extra")
        raw = self.path.read_bytes()
        return {"expected_bytes": len(raw), "expected_sha256": hashlib.sha256(raw).hexdigest(),
                "expected_sources": SOURCES}

    def test_complete_original_zip_tar_and_git_blobs(self):
        result, original = M.inspect_original(self.path, **self.fixture())
        self.assertEqual(result["tracked_source_files"], 2)
        self.assertEqual(result["tar_members"], 4)
        self.assertTrue(result["all_zip_crc_and_tar_full_bytes_modes_and_git_blobs_verified"])
        self.assertEqual(set(original), {"REPORT.json", "SOURCE-MANIFEST.json", "PAYLOAD-INVENTORY.json"})

    def test_wrong_outer_identity_is_refused(self):
        args = self.fixture()
        args["expected_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "ZIP identity"):
            M.inspect_original(self.path, **args)

    def test_changed_internal_full_bytes_are_refused(self):
        with self.assertRaisesRegex(ValueError, "complete transported bytes"):
            M.inspect_original(self.path, **self.fixture(changed_data=True))

    def test_wrong_git_blob_is_refused(self):
        with self.assertRaisesRegex(ValueError, "Git blob"):
            M.inspect_original(self.path, **self.fixture(wrong_blob=True))

    def test_changed_mode_is_refused(self):
        with self.assertRaisesRegex(ValueError, "mode or length"):
            M.inspect_original(self.path, **self.fixture(changed_mode=True))

    def test_missing_member_is_refused(self):
        with self.assertRaisesRegex(ValueError, "member missing"):
            M.inspect_original(self.path, **self.fixture(missing=True))

    def test_extra_tar_member_is_refused(self):
        with self.assertRaisesRegex(ValueError, "unexpected"):
            M.inspect_original(self.path, **self.fixture(extra=True))

    def test_symlink_tar_member_is_refused(self):
        with self.assertRaisesRegex(ValueError, "file type"):
            M.inspect_original(self.path, **self.fixture(symlink=True))

    def test_extra_zip_member_is_refused(self):
        with self.assertRaisesRegex(ValueError, "ZIP member inventory"):
            M.inspect_original(self.path, **self.fixture(extra_zip=True))


if __name__ == "__main__":
    unittest.main(verbosity=2)
