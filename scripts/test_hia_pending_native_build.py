# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Execute the real build selector; component qualification remains separate.

The original reference/v1 cases remain. The new exact v2 value selects only its
own cfg and is rejected outside Linux x86_64 LP64. These selector controls do not establish native component, linked-consumer
or whole-runtime qualification; those remain separate exact-source gates.
"""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
CFG = "cargo:rustc-cfg=hia_pending_view_native"
V2_CFG = "cargo:rustc-cfg=hia_pending_view_native_v2"
CONTRACT_CFG = "cargo:rustc-cfg=hia_c703_native_contract"


class PendingNativeBuildTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        rustc = shutil.which("rustc")
        if rustc is None:
            raise AssertionError("the pinned Rust compiler is required")
        version = subprocess.run([rustc, "--version"], check=True,
                                 capture_output=True, text=True, timeout=15)
        if not version.stdout.startswith("rustc 1.95.0 "):
            raise AssertionError("the build selector requires Rust 1.95.0")
        directory = tempfile.TemporaryDirectory(prefix="hia-pending-build-")
        cls.addClassCleanup(directory.cleanup)
        cls.binary = Path(directory.name) / "build-selector"
        compiled = subprocess.run(
            [rustc, "--edition=2021", str(ROOT / "build.rs"), "-o", str(cls.binary)],
            capture_output=True, text=True, timeout=30,
        )
        if compiled.returncode:
            raise AssertionError(compiled.stderr)

    def select(self, profile=None, *, arch="x86_64", os_name="linux",
               width="64", contract=None):
        environment = {"PATH": os.defpath, "CARGO_CFG_TARGET_ARCH": arch,
                       "CARGO_CFG_TARGET_OS": os_name,
                       "CARGO_CFG_TARGET_POINTER_WIDTH": width}
        if profile is not None:
            environment["HEPTA_HIA_PENDING_VIEW_PROFILE"] = profile
        if contract is not None:
            environment["HEPTA_HIA_BUILD_CONTRACT_PROFILE"] = contract
        return subprocess.run([str(self.binary)], env=environment,
                              capture_output=True, text=True, timeout=5)

    def test_absent_and_reference_keep_the_original_selection(self):
        for profile in (None, "reference"):
            with self.subTest(profile=profile):
                result = self.select(profile)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertNotIn(CFG, result.stdout.splitlines())
                self.assertNotIn(V2_CFG, result.stdout.splitlines())

    def test_exact_native_profile_selects_the_linked_component(self):
        result = self.select("native-pending-v1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines().count(CFG), 1)
        self.assertNotIn(V2_CFG, result.stdout.splitlines())
        self.assertIn("cargo:rerun-if-env-changed=HEPTA_HIA_PENDING_VIEW_PROFILE",
                      result.stdout.splitlines())
        self.assertIn("cargo:rerun-if-changed=src/mcp/runtime/request_pending_transition_x86_64.bin",
                      result.stdout.splitlines())

    def test_exact_v2_profile_selects_only_its_separate_component(self):
        result = self.select("native-pending-v2")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines().count(V2_CFG), 1)
        self.assertNotIn(CFG, result.stdout.splitlines())
        for path in ("request_pending_transition_v2_x86_64.bin",
                     "request_pending_native_v2_pins.rs"):
            self.assertIn("cargo:rerun-if-changed=src/mcp/runtime/" + path,
                          result.stdout.splitlines())

    def test_unqualified_target_abis_are_refused(self):
        for profile in ("native-pending-v1", "native-pending-v2"):
            for target in ({"arch": "aarch64"}, {"os_name": "macos"},
                           {"width": "32"}, {"width": ""}):
                with self.subTest(profile=profile, target=target):
                    result = self.select(profile, **target)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertNotIn(CFG, result.stdout.splitlines())
                    self.assertNotIn(V2_CFG, result.stdout.splitlines())
                    self.assertIn("HEPTA_HIA_PENDING_VIEW_PROFILE", result.stderr)

    def test_unknown_profile_values_are_refused(self):
        for profile in ("", "native-pending-v3", "NATIVE-PENDING-V1",
                        "NATIVE-PENDING-V2", "native-pending-v1 ",
                        "native-pending-v1\n", "native-pending-v2 ",
                        "native-pending-v2\n"):
            with self.subTest(profile=profile):
                result = self.select(profile)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(CFG, result.stdout.splitlines())
                self.assertNotIn(V2_CFG, result.stdout.splitlines())

    def test_nonunicode_profile_is_refused(self):
        for profile in ("native-pending-v1\udcff", "native-pending-v2\udcff"):
            with self.subTest(profile=profile):
                result = self.select(profile)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(CFG, result.stdout.splitlines())
                self.assertNotIn(V2_CFG, result.stdout.splitlines())

    def test_existing_catalog_contract_remains_independent(self):
        for profile in (None, "reference", "native-pending-v1", "native-pending-v2"):
            for contract in (None, "default", "c703-native-v1"):
                with self.subTest(profile=profile, contract=contract):
                    result = self.select(profile, contract=contract)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(CFG in result.stdout.splitlines(),
                                     profile == "native-pending-v1")
                    self.assertEqual(V2_CFG in result.stdout.splitlines(),
                                     profile == "native-pending-v2")
                    self.assertEqual(CONTRACT_CFG in result.stdout.splitlines(),
                                     contract == "c703-native-v1")

    def test_native_profile_preserves_the_existing_contract_refusal(self):
        for profile in ("native-pending-v1", "native-pending-v2"):
            with self.subTest(profile=profile):
                result = self.select(profile, contract="c703-native-v2")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("HEPTA_HIA_BUILD_CONTRACT_PROFILE", result.stderr)


if __name__ == "__main__":
    unittest.main()
