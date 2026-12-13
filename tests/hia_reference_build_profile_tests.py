#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Execute the closed build selector independently of Cargo's feature choice."""
from __future__ import annotations

import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class BuildProfileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory(prefix="hia-build-profile-")
        cls.binary = Path(cls.directory.name) / "selector"
        subprocess.run(
            [os.environ.get("RUSTC", "rustc"), "--edition=2021",
             str(ROOT / "build.rs"), "-o", str(cls.binary)],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=60,
        )

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    def run_selector(self, profile, *, feature=False):
        env = os.environ.copy()
        env.pop("HEPTA_HIA_BUILD_CONTRACT_PROFILE", None)
        if profile is not None:
            env["HEPTA_HIA_BUILD_CONTRACT_PROFILE"] = profile
        if feature:
            env["CARGO_FEATURE_C703_NATIVE_V1"] = "1"
            env["CARGO_FEATURE_DEFAULT"] = "1"
        return subprocess.run(
            [str(self.binary)], env=env, capture_output=True, timeout=10
        )

    def test_absent_and_explicit_default_preserve_the_original_catalog(self):
        for profile in (None, "default"):
            with self.subTest(profile=profile):
                result = self.run_selector(profile, feature=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertNotIn(b"cargo:rustc-cfg=hia_c703_native_contract\n", result.stdout)
                self.assertIn(b"cargo:rustc-check-cfg=cfg(hia_c703_native_contract)\n", result.stdout)

    def test_only_the_explicit_c703_profile_selects_its_compiled_catalog(self):
        result = self.run_selector("c703-native-v1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.count(b"cargo:rustc-cfg=hia_c703_native_contract\n"), 1)

    def test_empty_unknown_and_case_changed_profiles_fail_closed(self):
        for profile in ("", "automatic", "C703-native-v1", "/tmp/catalog.json", "default,c703-native-v1"):
            with self.subTest(profile=profile):
                result = self.run_selector(profile)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(b"cargo:rustc-cfg=hia_c703_native_contract\n", result.stdout)

    @unittest.skipUnless(os.name == "posix", "non-Unicode environment is a POSIX boundary")
    def test_non_unicode_profile_is_not_treated_as_absent(self):
        env = dict(os.environb)
        env[b"HEPTA_HIA_BUILD_CONTRACT_PROFILE"] = b"\xff"
        result = subprocess.run([os.fsencode(self.binary)], env=env, capture_output=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(b"cargo:rustc-cfg=hia_c703_native_contract\n", result.stdout)


if __name__ == "__main__":
    unittest.main()
