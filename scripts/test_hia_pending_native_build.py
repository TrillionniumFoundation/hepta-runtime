# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Execute the real build selector without compiling or changing the runtime.

These controls establish the build-time profile boundary. They do not qualify
the selected native instructions, which run in the complete Rust test matrix.
"""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
CFG = "cargo:rustc-cfg=hia_pending_view_native"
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

    def test_exact_native_profile_selects_the_linked_component(self):
        result = self.select("native-pending-v1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines().count(CFG), 1)
        self.assertIn("cargo:rerun-if-env-changed=HEPTA_HIA_PENDING_VIEW_PROFILE",
                      result.stdout.splitlines())
        self.assertIn("cargo:rerun-if-changed=src/mcp/runtime/request_pending_transition_x86_64.bin",
                      result.stdout.splitlines())

    def test_unqualified_target_abis_are_refused(self):
        for target in ({"arch": "aarch64"}, {"os_name": "macos"},
                       {"width": "32"}, {"width": ""}):
            with self.subTest(target=target):
                result = self.select("native-pending-v1", **target)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(CFG, result.stdout.splitlines())
                self.assertIn("HEPTA_HIA_PENDING_VIEW_PROFILE", result.stderr)

    def test_unknown_profile_values_are_refused(self):
        for profile in ("", "native-pending-v2", "NATIVE-PENDING-V1",
                        "native-pending-v1 ", "native-pending-v1\n"):
            with self.subTest(profile=profile):
                result = self.select(profile)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(CFG, result.stdout.splitlines())

    def test_nonunicode_profile_is_refused(self):
        result = self.select("native-pending-v1\udcff")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(CFG, result.stdout.splitlines())

    def test_existing_catalog_contract_remains_independent(self):
        for profile in (None, "reference", "native-pending-v1"):
            for contract in (None, "default", "c703-native-v1"):
                with self.subTest(profile=profile, contract=contract):
                    result = self.select(profile, contract=contract)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(CFG in result.stdout.splitlines(),
                                     profile == "native-pending-v1")
                    self.assertEqual(CONTRACT_CFG in result.stdout.splitlines(),
                                     contract == "c703-native-v1")

    def test_native_profile_preserves_the_existing_contract_refusal(self):
        result = self.select("native-pending-v1", contract="c703-native-v2")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("HEPTA_HIA_BUILD_CONTRACT_PROFILE", result.stderr)


if __name__ == "__main__":
    unittest.main()
