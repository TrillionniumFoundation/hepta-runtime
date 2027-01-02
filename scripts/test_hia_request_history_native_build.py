# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Execute the real History build selector with the original Rust control limits.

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
HISTORY = "cargo:rustc-cfg=hia_request_history_native"
HISTORY_V2 = "cargo:rustc-cfg=hia_request_history_native_v2"
PENDING = "cargo:rustc-cfg=hia_pending_view_native"
PENDING_V2 = "cargo:rustc-cfg=hia_pending_view_native_v2"
CONTRACT = "cargo:rustc-cfg=hia_c703_native_contract"


class HistoryNativeBuildTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        rustc = shutil.which("rustc")
        if rustc is None:
            raise AssertionError("the pinned Rust compiler is required")
        version = subprocess.run([rustc, "--version"], check=True,
                                 capture_output=True, text=True, timeout=15)
        if not version.stdout.startswith("rustc 1.95.0 "):
            raise AssertionError("the build selector requires Rust 1.95.0")
        directory = tempfile.TemporaryDirectory(prefix="hia-history-build-")
        cls.addClassCleanup(directory.cleanup)
        cls.binary = Path(directory.name) / "build-selector"
        result = subprocess.run(
            [rustc, "--edition=2021", str(ROOT / "build.rs"), "-o", str(cls.binary)],
            capture_output=True, text=True, timeout=30,
        )
        if result.returncode:
            raise AssertionError(result.stderr)

    def select(self, history=None, *, pending=None, contract=None,
               arch="x86_64", os_name="linux", width="64", record=None, archive=None):
        environment = {"PATH": os.defpath, "CARGO_CFG_TARGET_ARCH": arch,
                       "CARGO_CFG_TARGET_OS": os_name,
                       "CARGO_CFG_TARGET_POINTER_WIDTH": width}
        for name, value in (("HEPTA_HIA_REQUEST_HISTORY_PROFILE", history),
                            ("HEPTA_HIA_PENDING_VIEW_PROFILE", pending),
                            ("HEPTA_HIA_BUILD_CONTRACT_PROFILE", contract),
                            ("HEPTA_HIA_AUDIT_CODEC_PROFILE", record),
                            ("HEPTA_HIA_ARCHIVE_CODEC_PROFILE", archive)):
            if value is not None:
                environment[name] = value
        return subprocess.run([str(self.binary)], env=environment,
                              capture_output=True, text=True, timeout=5)

    def assert_existing_selection(self, result, pending, contract):
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = result.stdout.splitlines()
        self.assertEqual(lines.count(PENDING), int(pending == "native-pending-v1"))
        self.assertEqual(lines.count(PENDING_V2), int(pending == "native-pending-v2"))
        self.assertEqual(lines.count(CONTRACT), int(contract == "c703-native-v1"))

    def test_absent_and_reference_preserve_existing_profiles(self):
        for history in (None, "reference"):
            for pending in (None, "reference", "native-pending-v1", "native-pending-v2"):
                for contract in (None, "default", "c703-native-v1"):
                    with self.subTest(history=history, pending=pending, contract=contract):
                        result = self.select(history, pending=pending, contract=contract)
                        self.assert_existing_selection(result, pending, contract)
                        self.assertNotIn(HISTORY, result.stdout.splitlines())
                        self.assertNotIn(HISTORY_V2, result.stdout.splitlines())

    def test_exact_native_value_selects_one_source_bound_component(self):
        result = self.select("native-history-v1")
        self.assert_existing_selection(result, None, None)
        self.assertEqual(result.stdout.splitlines().count(HISTORY), 1)
        self.assertIn("cargo:rerun-if-env-changed=HEPTA_HIA_REQUEST_HISTORY_PROFILE",
                      result.stdout.splitlines())
        for path in ("src/mcp/runtime/request_history_page_v1_x86_64.bin",
                     "src/mcp/runtime/request_history_native_pins.rs",
                     "hia/native/request_history_page_v1.hepta",
                     "src/mcp/runtime/fixtures/hia_request_history_page_v1/request_history_page_v1.hepta"):
            self.assertIn("cargo:rerun-if-changed=" + path, result.stdout.splitlines())

    def test_native_selection_keeps_pending_and_catalog_independent(self):
        for pending in (None, "reference", "native-pending-v1", "native-pending-v2"):
            for contract in (None, "default", "c703-native-v1"):
                with self.subTest(pending=pending, contract=contract):
                    result = self.select("native-history-v1",
                                         pending=pending, contract=contract)
                    self.assert_existing_selection(result, pending, contract)
                    self.assertEqual(result.stdout.splitlines().count(HISTORY), 1)

    def test_unqualified_abis_cannot_select_the_native_image(self):
        for target in ({"arch": "aarch64"}, {"arch": "x86"},
                       {"os_name": "macos"}, {"os_name": "windows"},
                       {"width": "32"}, {"width": ""}):
            with self.subTest(target=target):
                result = self.select("native-history-v1", **target)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(HISTORY, result.stdout.splitlines())
                self.assertNotIn(HISTORY_V2, result.stdout.splitlines())
                self.assertIn("HEPTA_HIA_REQUEST_HISTORY_PROFILE", result.stderr)

    def test_unknown_profile_spellings_are_refused(self):
        for value in ("", "native-history-v3", "NATIVE-HISTORY-V1",
                      "native-history-v1 ", "native-history-v1\n",
                      "reference ", "default"):
            with self.subTest(value=value):
                result = self.select(value)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(HISTORY, result.stdout.splitlines())
                self.assertNotIn(HISTORY_V2, result.stdout.splitlines())

    def test_nonunicode_profile_is_refused(self):
        result = self.select("native-history-v1\udcff")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(HISTORY, result.stdout.splitlines())
        self.assertNotIn(HISTORY_V2, result.stdout.splitlines())

    def test_native_selection_preserves_existing_refusals(self):
        for options, name in (({"pending": "native-pending-v3"},
                               "HEPTA_HIA_PENDING_VIEW_PROFILE"),
                              ({"contract": "c703-native-v2"},
                               "HEPTA_HIA_BUILD_CONTRACT_PROFILE")):
            with self.subTest(options=options):
                result = self.select("native-history-v1", **options)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(name, result.stderr)

    def test_history_preserves_record_and_archive_selection_and_refusal(self):
        result = self.select("native-history-v1", record="native-record-json-v1", archive="native-har1-v1")
        self.assertEqual(result.returncode, 0, result.stderr)
        for line in (HISTORY, "cargo:rustc-cfg=hia_audit_codec_native", "cargo:rustc-cfg=hia_archive_codec_native"):
            self.assertEqual(result.stdout.splitlines().count(line), 1)
        for options, name in (({"record":"invalid"}, "HEPTA_HIA_AUDIT_CODEC_PROFILE"),
                              ({"archive":"invalid"}, "HEPTA_HIA_ARCHIVE_CODEC_PROFILE")):
            result = self.select("native-history-v1", **options)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(name, result.stderr)

    def test_reference_remains_portable(self):
        for history in (None, "reference"):
            for target in ({"arch": "aarch64", "os_name": "macos"},
                           {"os_name": "windows"}, {"width": "32"}):
                with self.subTest(history=history, target=target):
                    result = self.select(history, **target)
                    self.assert_existing_selection(result, None, None)
                    self.assertNotIn(HISTORY, result.stdout.splitlines())
                    self.assertNotIn(HISTORY_V2, result.stdout.splitlines())


    def test_scoped_native_value_selects_the_distinct_complete_component(self):
        result = self.select("native-history-v2")
        self.assert_existing_selection(result, None, None)
        lines = result.stdout.splitlines()
        self.assertEqual(lines.count(HISTORY), 1)
        self.assertEqual(lines.count(HISTORY_V2), 1)
        for path in ("src/mcp/runtime/request_history_page_v2_x86_64.bin",
                     "src/mcp/runtime/request_history_native_v2_pins.rs",
                     "hia/native/request_history_page_v2.hepta",
                     "src/mcp/runtime/fixtures/hia_request_history_page_v2/request_history_page_v2.hepta"):
            self.assertIn("cargo:rerun-if-changed=" + path, lines)
        original = self.select("native-history-v1")
        self.assertEqual(original.returncode, 0, original.stderr)
        self.assertEqual(original.stdout.splitlines().count(HISTORY), 1)
        self.assertNotIn(HISTORY_V2, original.stdout.splitlines())

    def test_scoped_selection_keeps_pending_catalog_and_codecs_independent(self):
        for pending in (None, "reference", "native-pending-v1", "native-pending-v2"):
            for contract in (None, "default", "c703-native-v1"):
                with self.subTest(pending=pending, contract=contract):
                    result = self.select("native-history-v2", pending=pending, contract=contract)
                    self.assert_existing_selection(result, pending, contract)
                    self.assertEqual(result.stdout.splitlines().count(HISTORY), 1)
                    self.assertEqual(result.stdout.splitlines().count(HISTORY_V2), 1)
        result = self.select("native-history-v2", record="native-record-json-v1", archive="native-har1-v1")
        self.assertEqual(result.returncode, 0, result.stderr)
        for value in (HISTORY, HISTORY_V2, "cargo:rustc-cfg=hia_audit_codec_native", "cargo:rustc-cfg=hia_archive_codec_native"):
            self.assertEqual(result.stdout.splitlines().count(value), 1)

    def test_scoped_image_cannot_be_selected_for_unqualified_abis(self):
        for target in ({"arch": "aarch64"}, {"arch": "x86"},
                       {"os_name": "macos"}, {"os_name": "windows"},
                       {"width": "32"}, {"width": ""}):
            with self.subTest(target=target):
                result = self.select("native-history-v2", **target)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(HISTORY, result.stdout.splitlines())
                self.assertNotIn(HISTORY_V2, result.stdout.splitlines())
                self.assertIn("HEPTA_HIA_REQUEST_HISTORY_PROFILE", result.stderr)

    def test_scoped_selection_preserves_all_other_profile_refusals(self):
        for options, name in (({"pending": "native-pending-v3"}, "HEPTA_HIA_PENDING_VIEW_PROFILE"),
                              ({"contract": "c703-native-v2"}, "HEPTA_HIA_BUILD_CONTRACT_PROFILE"),
                              ({"record": "invalid"}, "HEPTA_HIA_AUDIT_CODEC_PROFILE"),
                              ({"archive": "invalid"}, "HEPTA_HIA_ARCHIVE_CODEC_PROFILE")):
            with self.subTest(options=options):
                result = self.select("native-history-v2", **options)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(name, result.stderr)

    def test_scoped_spelling_variants_and_nonunicode_are_refused(self):
        for value in ("NATIVE-HISTORY-V2", "native-history-v2 ",
                      "native-history-v2\n", "native-history-v2\udcff"):
            with self.subTest(value=value):
                result = self.select(value)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(HISTORY, result.stdout.splitlines())
                self.assertNotIn(HISTORY_V2, result.stdout.splitlines())



if __name__ == "__main__":
    unittest.main()
