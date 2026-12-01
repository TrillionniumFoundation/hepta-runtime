#!/usr/bin/env python3
"""Physical transport controls; never install a package or execute fixture tools."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch


MODULE = Path(__file__).with_name("hia_native_binutils_custody.py")
SPEC = importlib.util.spec_from_file_location("custody", MODULE)
custody = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(custody)
HEAD = "a" * 40
INVOCATION = "123456-1"
PREPARED = "b" * 64


def encode(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def pin(path):
    raw = path.read_bytes()
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "mode": path.stat().st_mode & 0o777}


class PackageCustodyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture_temp = tempfile.TemporaryDirectory(prefix="binutils-actual-deb-fixture-")
        base = Path(cls.fixture_temp.name)
        package = base / "source"
        (package / "DEBIAN").mkdir(parents=True)
        (package / "DEBIAN/control").write_text(
            "Package: binutils-custody-fixture\nVersion: 1.0\nArchitecture: amd64\n"
            "Source: binutils\nMaintainer: Fixture <fixture@example.invalid>\n"
            "Description: inert full-byte package custody fixture\n")
        (package / "usr/bin").mkdir(parents=True)
        for directory in (package, package / "DEBIAN", package / "usr", package / "usr/bin"):
            directory.chmod(0o755)
        (package / "DEBIAN/control").chmod(0o644)
        cls.tools = {}
        for index, name in enumerate(("as", "objcopy", "ld")):
            path = package / "usr/bin" / ("custody-fixture-" + name)
            path.write_bytes(b"\x7fELF" + bytes(range(256)) * (index + 1))
            path.chmod(0o755)
            cls.tools[name] = {"resolved_tool": "/usr/bin/" + path.name,
                               "package": "binutils-custody-fixture", **pin(path)}
        cls.deb = base / "fixture.deb"
        subprocess.run(["dpkg-deb", "--build", "--root-owner-group", str(package), str(cls.deb)],
                       check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        cls.deb.chmod(0o644)

    @classmethod
    def tearDownClass(cls):
        cls.fixture_temp.cleanup()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="binutils-custody-control-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "artifact"
        (self.root / "packages").mkdir(parents=True)
        (self.root / "metadata").mkdir()
        self.package = self.root / "packages/binutils-custody-fixture.deb"
        shutil.copyfile(self.deb, self.package)
        self.package.chmod(0o644)
        metadata = self.root / "metadata/binutils-custody-fixture.txt"
        metadata.write_text("Package: binutils-custody-fixture\nVersion: 1.0\n"
                            "Architecture: amd64\nSource: binutils\n"
                            "Size: " + str(pin(self.package)["bytes"]) + "\n"
                            "SHA256: " + pin(self.package)["sha256"] + "\n")
        metadata.chmod(0o644)
        files = {p.relative_to(self.root).as_posix(): pin(p)
                 for p in (self.package, metadata)}
        self.capture = {"schema": custody.SCHEMA, "source_head": HEAD,
                        "invocation": INVOCATION,
                        "packages": [{"name": "binutils-custody-fixture", "version": "1.0",
                                      "architecture": "amd64", "path": "packages/" + self.package.name,
                                      "metadata": "metadata/" + metadata.name, "pin": pin(self.package)}],
                        "tools": self.tools, "files": files,
                        "historical_evidence_requalified": False}
        (self.root / "capture.json").write_bytes(encode(self.capture))
        (self.root / "capture.json").chmod(0o644)
        self.reseal()

    def reseal(self):
        files = {p.relative_to(self.root).as_posix(): pin(p)
                 for p in self.root.rglob("*") if p.is_file() and p.name != "transport.json"}
        seal = {"schema": custody.SCHEMA + ".transport", "source_head": HEAD,
                "invocation": INVOCATION, "prepared_sha256": PREPARED, "files": files}
        raw = encode(seal)
        (self.root / "transport.json").write_bytes(raw)
        (self.root / "transport.json").chmod(0o644)
        self.expected = hashlib.sha256(raw).hexdigest()

    def verify(self, **overrides):
        arguments = dict(root=self.root, source_head=HEAD, invocation=INVOCATION,
                         expected_sha256=self.expected, prepared_sha256=PREPARED)
        arguments.update(overrides)
        return custody.verify(**arguments)

    def test_complete_real_debian_package_and_three_tool_payloads(self):
        result = self.verify()
        self.assertEqual(result["tools"], self.tools)
        self.assertFalse(result["historical_evidence_requalified"])

    def test_source_head_mismatch(self):
        with self.assertRaises(ValueError):
            self.verify(source_head="c" * 40)

    def test_prepared_build_mismatch(self):
        with self.assertRaises(ValueError):
            self.verify(prepared_sha256="c" * 64)

    def test_workflow_invocation_mismatch(self):
        with self.assertRaises(ValueError):
            self.verify(invocation="123456-2")

    def test_middle_package_byte_change_with_same_length(self):
        raw = bytearray(self.package.read_bytes())
        raw[len(raw) // 2] ^= 1
        self.package.write_bytes(raw)
        with self.assertRaises(ValueError):
            self.verify()

    def test_package_mode_change(self):
        self.package.chmod(0o755)
        with self.assertRaises(ValueError):
            self.verify()

    def test_unlisted_complete_member(self):
        (self.root / "unlisted.bin").write_bytes(b"unlisted")
        with self.assertRaises(ValueError):
            self.verify()

    def test_unlisted_empty_directory(self):
        (self.root / "unlisted-directory").mkdir()
        with self.assertRaises(ValueError):
            self.verify()

    def test_package_symlink_refused(self):
        self.package.unlink()
        self.package.symlink_to(self.deb)
        with self.assertRaises((ValueError, OSError)):
            self.verify()

    def test_equal_byte_hardlink_refused(self):
        self.package.unlink()
        os.link(self.deb, self.package)
        with self.assertRaises(ValueError):
            self.verify()

    def test_parent_symlink_refused(self):
        moved = self.root.with_name("moved")
        self.root.rename(moved)
        self.root.symlink_to(moved, target_is_directory=True)
        with self.assertRaises((ValueError, OSError)):
            self.verify()

    def test_held_file_equal_byte_replacement_refused(self):
        with custody.HeldPath(self.package, owned=True) as held:
            raw = self.package.read_bytes()
            self.package.unlink()
            self.package.write_bytes(raw)
            with self.assertRaises(ValueError):
                held.read(custody.MAX_PACKAGE)

    def test_held_parent_equal_tree_replacement_refused(self):
        with custody.HeldPath(self.package, owned=True) as held:
            directory = self.package.parent
            directory.rename(directory.with_name("former"))
            directory.mkdir()
            shutil.copyfile(self.deb, self.package)
            with self.assertRaises(ValueError):
                held.read(custody.MAX_PACKAGE)

    def test_tool_pin_not_present_in_actual_deb_refused(self):
        captured = json.loads((self.root / "capture.json").read_bytes())
        captured["tools"]["as"]["sha256"] = "0" * 64
        (self.root / "capture.json").write_bytes(encode(captured))
        self.reseal()
        with self.assertRaisesRegex(ValueError, "producer tool differs"):
            self.verify()

    def test_missing_tool_from_package_refused(self):
        captured = json.loads((self.root / "capture.json").read_bytes())
        captured["tools"]["ld"]["resolved_tool"] = "/usr/bin/absent-custody-tool"
        (self.root / "capture.json").write_bytes(encode(captured))
        self.reseal()
        with self.assertRaisesRegex(ValueError, "omitted"):
            self.verify()

    def test_package_declared_version_must_match_actual_control(self):
        captured = json.loads((self.root / "capture.json").read_bytes())
        captured["packages"][0]["version"] = "9.9"
        metadata = self.root / captured["packages"][0]["metadata"]
        metadata.write_text(metadata.read_text().replace("Version: 1.0", "Version: 9.9"))
        captured["files"]["metadata/" + metadata.name] = pin(metadata)
        (self.root / "capture.json").write_bytes(encode(captured))
        self.reseal()
        with self.assertRaisesRegex(ValueError, "Debian control"):
            self.verify()

    def test_duplicate_json_field_refused(self):
        with self.assertRaises(ValueError):
            custody.strict_json(b'{"schema":1,"schema":2}')

    def test_install_is_refused_on_an_operator_host(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(ValueError, "ephemeral GitHub-hosted"):
                custody.install(self.root, HEAD, INVOCATION, self.expected, PREPARED)


if __name__ == "__main__":
    unittest.main()
