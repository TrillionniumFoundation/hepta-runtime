"""Actual Debian archive and source/invocation refusal controls; no apt mutation."""
from pathlib import Path
import copy
import importlib.util
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("native_toolchain", ROOT / ".github/scripts/hia_native_toolchain.py")
owner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(owner)


class ToolchainControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workspace = tempfile.TemporaryDirectory(prefix="hia-binutils-controls-")
        cls.base = Path(cls.workspace.name)
        cls.template = cls.base / "template"
        cls.template.mkdir()
        packages = {}
        for name in sorted(owner.REQUIRED):
            root = cls.base / (name + "-source")
            (root / "DEBIAN").mkdir(parents=True)
            (root / "DEBIAN/control").write_text(
                "Package: " + name + "\nVersion: 1.0-fixture\nArchitecture: all\n"
                "Maintainer: Qualification <fixture@example.invalid>\nDescription: never installed test archive\n")
            (root / "payload.txt").write_bytes(b"complete controlled package bytes\n")
            path = cls.template / (name + ".deb")
            subprocess.run(["dpkg-deb", "--build", "--root-owner-group", str(root), str(path)],
                           check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            packages[name] = {"version": "1.0-fixture", "architecture": "all", "file": path.name,
                              **owner.pin(path.read_bytes())}
        cls.original = {"schema": owner.SCHEMA, "invocation": "run-1", "source": owner.source_identity(ROOT),
                        "packages": packages, "tools": owner.tool_identities(), "source_or_behavior_qualified": False}

    @classmethod
    def tearDownClass(cls):
        cls.workspace.cleanup()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hia-binutils-case-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "packages"
        shutil.copytree(self.template, self.root)
        self.value = copy.deepcopy(self.original)
        self.seal()

    def seal(self):
        raw = owner.json_bytes(self.value)
        (self.root / "manifest.json").write_bytes(raw)
        self.digest = owner.pin(raw)["sha256"]

    def verify(self, **changes):
        args = dict(source=ROOT, output=self.root, invocation="run-1", expected_sha256=self.digest)
        args.update(changes)
        return owner.verify(**args)

    def test_real_complete_debian_archives_are_read_without_installing(self):
        self.assertEqual(self.verify(), self.value)
        for name, row in self.value["packages"].items():
            self.assertEqual(owner.package_fields(self.root / row["file"])["Package"], name)

    def test_different_invocation_or_producer_digest_is_refused(self):
        for changes in ({"invocation": "run-2"}, {"expected_sha256": "0" * 64}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.verify(**changes)

    def test_coherently_relabelled_source_and_qualification_claim_are_refused(self):
        for field in ("head", "owner"):
            self.value = copy.deepcopy(self.original)
            self.value["source"][field] = "0" * 40 if field == "head" else {"size": 1, "sha256": "0" * 64}
            self.seal()
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "source or invocation"):
                self.verify()
        self.value = copy.deepcopy(self.original)
        self.value["source_or_behavior_qualified"] = True
        self.seal()
        with self.assertRaises(ValueError):
            self.verify()

    def test_package_tamper_is_refused_before_any_privileged_process(self):
        row = next(iter(self.value["packages"].values()))
        path = self.root / row["file"]
        path.write_bytes(path.read_bytes() + b"altered")
        with mock.patch.object(owner, "ephemeral_runner"), mock.patch.object(owner.subprocess, "run", wraps=subprocess.run) as run:
            with self.assertRaises(ValueError):
                owner.install(ROOT, self.root, "run-1", self.digest)
            self.assertFalse(any(call.args and call.args[0][0] == "sudo" for call in run.call_args_list))

    def test_missing_extra_or_alias_member_is_refused(self):
        extra = self.root / "unbound.deb"
        extra.write_bytes(b"not in original producer")
        with self.assertRaisesRegex(ValueError, "file domain"):
            self.verify()
        extra.unlink()
        row = next(iter(self.value["packages"].values()))
        path = self.root / row["file"]
        raw = path.read_bytes()
        path.unlink()
        with self.assertRaises(FileNotFoundError):
            self.verify()
        path.write_bytes(raw)
        os.link(path, self.root.parent / "alias")
        with self.assertRaisesRegex(ValueError, "unaliased"):
            self.verify()

    def test_archive_metadata_is_independent_of_manifest_pin(self):
        self.value["packages"]["binutils"]["version"] = "2.0-unobserved"
        self.seal()
        with self.assertRaisesRegex(ValueError, "package metadata"):
            self.verify()

    def test_duplicate_keys_and_unknown_package_or_tool_are_refused(self):
        raw = (self.root / "manifest.json").read_bytes()
        changed = raw.replace(b'"schema": ', b'"schema": "extra", "schema": ', 1)
        (self.root / "manifest.json").write_bytes(changed)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.verify(expected_sha256=owner.pin(changed)["sha256"])
        self.value["packages"]["unrelated-service"] = self.value["packages"]["binutils"]
        self.seal()
        with self.assertRaisesRegex(ValueError, "domain"):
            self.verify()
        self.value = copy.deepcopy(self.original)
        self.value["tools"]["as"]["resolved_path"] = "/private/elsewhere/as"
        self.seal()
        with self.assertRaisesRegex(ValueError, "tool identity"):
            self.verify()

    def test_operator_host_cannot_install_even_a_valid_archive(self):
        with mock.patch.dict(os.environ, {}, clear=True), mock.patch.object(owner.subprocess, "run") as run:
            with self.assertRaisesRegex(ValueError, "ephemeral"):
                owner.install(ROOT, self.root, "run-1", self.digest)
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=2)
