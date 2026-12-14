"""Synthetic installer rejection and create-only checks; no configured host IO."""
from pathlib import Path
import base64
import copy
import gzip
import hashlib
import json
import os
import tempfile
import unittest
from unittest import mock
import stage_release as stage

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent

class FrozenStageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.request = json.loads((HERE / "package.json").read_text())
        cls.package, cls.manifest = stage.decode_package(cls.request)
        cls.dispatch = stage.load_dispatcher(cls.package["dispatcher_source"])

    def decode_changed_package(self, package):
        raw = json.dumps(package, sort_keys=True, separators=(",", ":")).encode()
        archive = gzip.compress(raw, mtime=0)
        digest = hashlib.sha256(archive).hexdigest()
        with mock.patch.object(stage, "EXPECTED_ARCHIVE_SHA256", digest):
            return stage.decode_package({"archive_base64": base64.b64encode(archive).decode(), "archive_sha256": digest})

    def test_frozen_complete_closure_compiles_and_proposals_bind(self):
        self.assertEqual(len(self.manifest["files"]), 44)
        old, staged, active = stage.validate_proposals(self.package, self.dispatch)
        self.assertEqual(staged["control"], old["control"])
        self.assertEqual(staged["job_registry"]["current"], old["job_registry"]["current"])
        self.assertEqual(active["job_registry"]["current"], "research-work-file-d5be5529-20261214")

    def test_envelope_unknown_field_and_changed_archive_rejected(self):
        with self.assertRaises(ValueError): stage.decode_package({**self.request, "path_override": "/tmp"})
        with self.assertRaises(ValueError): stage.decode_package({**self.request, "archive_sha256": "0" * 64})
        bad = bytearray(base64.b64decode(self.request["archive_base64"])); bad[-1] ^= 1
        with self.assertRaises(ValueError): stage.decode_package({**self.request, "archive_base64": base64.b64encode(bad).decode()})

    def test_inner_file_hash_cannot_be_ignored(self):
        package = copy.deepcopy(self.package)
        package["files"]["colab/remote_runner.py"] += "\n# changed\n"
        with self.assertRaisesRegex(ValueError, "bytes mismatch"):
            self.decode_changed_package(package)

    def test_missing_file_and_path_traversal_rejected(self):
        package = copy.deepcopy(self.package); package["files"].pop("colab/remote_runner.py")
        with self.assertRaises(ValueError): self.decode_changed_package(package)
        package = copy.deepcopy(self.package)
        manifest = json.loads(package["bundle_manifest"])
        package["files"]["colab/../outside.py"] = package["files"].pop("colab/remote_runner.py")
        manifest["files"]["colab/../outside.py"] = manifest["files"].pop("colab/remote_runner.py")
        package["bundle_manifest"] = json.dumps(manifest)
        with self.assertRaisesRegex(ValueError, "Invalid release path"):
            self.decode_changed_package(package)

    def test_historical_release_removal_rejected(self):
        package = copy.deepcopy(self.package)
        old = json.loads(package["baseline_registry"])
        prior = next(name for name in old["job_registry"]["releases"] if name != old["job_registry"]["current"])
        for name in ("stage-registry.json", "activate-registry.json", "rollback-registry.json"):
            mapping = json.loads(package["proposals"][name]); mapping["job_registry"]["releases"].pop(prior)
            package["proposals"][name] = json.dumps(mapping)
        with self.assertRaisesRegex(ValueError, "Historical release preservation"):
            stage.validate_proposals(package, self.dispatch)

    def test_current_control_binding_cannot_be_mixed(self):
        package = copy.deepcopy(self.package)
        active = json.loads(package["proposals"]["activate-registry.json"])
        active["control"] = json.loads(package["baseline_registry"])["control"]
        package["proposals"]["activate-registry.json"] = json.dumps(active)
        with self.assertRaisesRegex(self.dispatch.DispatchError, "DISPATCH_CONTROL_BINDING_INVALID"):
            stage.validate_proposals(package, self.dispatch)

    def test_real_create_only_operations_preserve_existing_bytes_and_inode(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as temporary:
            directory = Path(temporary) / "new-release"
            stage.create_private_directory(directory, self.dispatch)
            with self.assertRaises(FileExistsError): stage.create_private_directory(directory, self.dispatch)
            path = directory / "module.py"
            stage.create_file(path, b"old immutable bytes\n", self.dispatch)
            before = path.stat()
            with self.assertRaises(FileExistsError): stage.create_file(path, b"replacement\n", self.dispatch)
            self.assertEqual(path.read_bytes(), b"old immutable bytes\n")
            self.assertEqual(path.stat().st_ino, before.st_ino)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_real_symlink_parent_and_existing_hardlink_refused(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as temporary:
            root = Path(temporary); target = root / "target"; target.mkdir(mode=0o700)
            linked = root / "linked"; linked.symlink_to(target, target_is_directory=True)
            with self.assertRaises(OSError): stage.create_file(linked / "outside.py", b"forbidden", self.dispatch)
            self.assertFalse((target / "outside.py").exists())
            existing = target / "existing.py"; existing.write_bytes(b"retained")
            hard = target / "hard.py"; os.link(existing, hard)
            with self.assertRaises(FileExistsError): stage.create_file(hard, b"replacement", self.dispatch)
            self.assertEqual(existing.read_bytes(), b"retained")

if __name__ == "__main__":
    unittest.main()
