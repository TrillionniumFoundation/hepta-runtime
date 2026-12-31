# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Execute the real HAR1 build selector with the original Rust control limits.

These controls qualify only compile-time selection and refusal. They do not
execute the linked HIA image or establish Runtime, platform or installed-service
qualification. The original pending and catalog selector tests remain unchanged.
"""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = "cargo:rustc-cfg=hia_archive_codec_native"
AUDIT = "cargo:rustc-cfg=hia_audit_codec_native"
PENDING = "cargo:rustc-cfg=hia_pending_view_native"
PENDING_V2 = "cargo:rustc-cfg=hia_pending_view_native_v2"
CONTRACT = "cargo:rustc-cfg=hia_c703_native_contract"


class ArchiveHAR1NativeBuildTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        rustc = shutil.which("rustc")
        if rustc is None:
            raise AssertionError("the pinned Rust compiler is required")
        version = subprocess.run([rustc, "--version"], check=True,
                                 capture_output=True, text=True, timeout=15)
        if not version.stdout.startswith("rustc 1.95.0 "):
            raise AssertionError("the build selector requires Rust 1.95.0")
        directory = tempfile.TemporaryDirectory(prefix="hia-har1-build-")
        cls.addClassCleanup(directory.cleanup)
        cls.binary = Path(directory.name) / "build-selector"
        result = subprocess.run(
            [rustc, "--edition=2021", str(ROOT / "build.rs"), "-o", str(cls.binary)],
            capture_output=True, text=True, timeout=30,
        )
        if result.returncode:
            raise AssertionError(result.stderr)

    def select(self, archive=None, *, audit=None, pending=None, contract=None,
               arch="x86_64", os_name="linux", width="64"):
        environment = {"PATH": os.defpath, "CARGO_CFG_TARGET_ARCH": arch,
                       "CARGO_CFG_TARGET_OS": os_name,
                       "CARGO_CFG_TARGET_POINTER_WIDTH": width}
        for name, value in (("HEPTA_HIA_ARCHIVE_CODEC_PROFILE", archive),
                            ("HEPTA_HIA_AUDIT_CODEC_PROFILE", audit),
                            ("HEPTA_HIA_PENDING_VIEW_PROFILE", pending),
                            ("HEPTA_HIA_BUILD_CONTRACT_PROFILE", contract)):
            if value is not None:
                environment[name] = value
        return subprocess.run([str(self.binary)], env=environment,
                              capture_output=True, text=True, timeout=5)

    def assert_existing_selection(self, result, pending, contract, audit=None):
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = result.stdout.splitlines()
        self.assertEqual(lines.count(AUDIT), int(audit == "native-record-json-v1"))
        self.assertEqual(lines.count(PENDING), int(pending == "native-pending-v1"))
        self.assertEqual(lines.count(PENDING_V2), int(pending == "native-pending-v2"))
        self.assertEqual(lines.count(CONTRACT), int(contract == "c703-native-v1"))

    def test_absent_and_reference_preserve_existing_profiles(self):
        for archive in (None, "reference"):
            for pending in (None, "reference", "native-pending-v1", "native-pending-v2"):
                for contract in (None, "default", "c703-native-v1"):
                    with self.subTest(archive=archive, pending=pending, contract=contract):
                        result = self.select(archive, pending=pending, contract=contract)
                        self.assert_existing_selection(result, pending, contract)
                        self.assertNotIn(ARCHIVE, result.stdout.splitlines())

    def test_exact_native_value_selects_one_source_bound_component(self):
        result = self.select("native-har1-v1")
        self.assert_existing_selection(result, None, None)
        self.assertEqual(result.stdout.splitlines().count(ARCHIVE), 1)
        self.assertIn("cargo:rerun-if-env-changed=HEPTA_HIA_ARCHIVE_CODEC_PROFILE",
                      result.stdout.splitlines())
        for path in ("src/mcp/runtime/request_archive_har1_v1_x86_64.bin",
                     "src/mcp/runtime/request_archive_native_codec_pins.rs",
                     "hia/native/request_archive_har1_v1.hepta"):
            self.assertIn("cargo:rerun-if-changed=" + path, result.stdout.splitlines())

    def test_native_selection_keeps_pending_and_catalog_independent(self):
        for pending in (None, "reference", "native-pending-v1", "native-pending-v2"):
            for contract in (None, "default", "c703-native-v1"):
                with self.subTest(pending=pending, contract=contract):
                    result = self.select("native-har1-v1",
                                         pending=pending, contract=contract)
                    self.assert_existing_selection(result, pending, contract)
                    self.assertEqual(result.stdout.splitlines().count(ARCHIVE), 1)

    def test_unqualified_abis_cannot_select_the_native_image(self):
        for target in ({"arch": "aarch64"}, {"arch": "x86"},
                       {"os_name": "macos"}, {"os_name": "windows"},
                       {"width": "32"}, {"width": ""}):
            with self.subTest(target=target):
                result = self.select("native-har1-v1", **target)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(ARCHIVE, result.stdout.splitlines())
                self.assertIn("HEPTA_HIA_ARCHIVE_CODEC_PROFILE", result.stderr)

    def test_unknown_profile_spellings_are_refused(self):
        for value in ("", "native-har1-v2", "NATIVE-HAR1-V1",
                      "native-har1-v1 ", "native-har1-v1\n",
                      "reference ", "default"):
            with self.subTest(value=value):
                result = self.select(value)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(ARCHIVE, result.stdout.splitlines())

    def test_nonunicode_profile_is_refused(self):
        result = self.select("native-har1-v1\udcff")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(ARCHIVE, result.stdout.splitlines())

    def test_native_selection_preserves_existing_refusals(self):
        for options, name in (({"pending": "native-pending-v3"},
                               "HEPTA_HIA_PENDING_VIEW_PROFILE"),
                              ({"contract": "c703-native-v2"},
                               "HEPTA_HIA_BUILD_CONTRACT_PROFILE")):
            with self.subTest(options=options):
                result = self.select("native-har1-v1", **options)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(name, result.stderr)

    def test_archive_and_record_profiles_are_independent(self):
        for archive in (None, "reference", "native-har1-v1"):
            for audit in (None, "reference", "native-record-json-v1"):
                for pending in (None, "native-pending-v2"):
                    for contract in (None, "c703-native-v1"):
                        with self.subTest(archive=archive, audit=audit, pending=pending,
                                          contract=contract):
                            result = self.select(archive, audit=audit, pending=pending,
                                                 contract=contract)
                            self.assert_existing_selection(result, pending, contract, audit)
                            self.assertEqual(result.stdout.splitlines().count(ARCHIVE),
                                             int(archive == "native-har1-v1"))
        result = self.select("native-har1-v1", audit="unknown-record-profile")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("HEPTA_HIA_AUDIT_CODEC_PROFILE", result.stderr)

    def test_reference_remains_portable(self):
        for archive in (None, "reference"):
            for target in ({"arch": "aarch64", "os_name": "macos"},
                           {"os_name": "windows"}, {"width": "32"}):
                with self.subTest(archive=archive, target=target):
                    result = self.select(archive, **target)
                    self.assert_existing_selection(result, None, None)
                    self.assertNotIn(ARCHIVE, result.stdout.splitlines())


if __name__ == "__main__":
    unittest.main()
