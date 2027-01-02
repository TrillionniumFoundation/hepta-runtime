# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Execute the real build script and sibling cfg guards in small Rust programs.

No full Runtime crate or linked HIA image runs here. The independent CI lanes
still run both complete feature configurations and all original product gates.
"""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SELECTORS = (
    "HEPTA_HIA_ARCHIVE_CODEC_PROFILE", "HEPTA_HIA_AUDIT_CODEC_PROFILE",
    "HEPTA_HIA_REQUEST_HISTORY_PROFILE", "HEPTA_HIA_PENDING_VIEW_PROFILE",
    "HEPTA_HIA_BUILD_CONTRACT_PROFILE",
)
LANES = {
    "archive-har1-v1": ("native-har1-v1", "reference", "reference", "reference", "default"),
    "audit-record-json-v1": ("reference", "native-record-json-v1", "reference", "reference", "default"),
    "request-history-v1": ("reference", "reference", "native-history-v1", "reference", "default"),
    "storage-and-pending-v2": ("native-har1-v1", "native-record-json-v1", "native-history-v1", "native-pending-v2", "default"),
}
CFG_TESTS = {
    "hia_archive_codec_native": "archive_selector_matches_compiled_cfg",
    "hia_audit_codec_native": "audit_selector_matches_compiled_cfg",
    "hia_request_history_native": "history_selector_matches_compiled_cfg",
    "hia_pending_view_native": "pending_selector_matches_both_compiled_versions",
    "hia_pending_view_native_v2": "pending_selector_matches_both_compiled_versions",
    "hia_c703_native_contract": "build_contract_selector_matches_compiled_cfg",
}
GUARDS = ROOT / "src/mcp/runtime/native_storage_selector_tests.rs"


class NativeStorageSelectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rustc = shutil.which("rustc")
        if cls.rustc is None:
            raise AssertionError("the pinned Rust compiler is required")
        version = subprocess.run([cls.rustc, "--version"], capture_output=True,
                                 text=True, check=True, timeout=15)
        if not version.stdout.startswith("rustc 1.95.0 "):
            raise AssertionError("the compiled selector controls require Rust 1.95.0")
        cls.directory = tempfile.TemporaryDirectory(prefix="hia-storage-selectors-")
        cls.addClassCleanup(cls.directory.cleanup)
        cls.build = Path(cls.directory.name) / "build-selector"
        compiled = subprocess.run([cls.rustc, "--edition=2021", str(ROOT / "build.rs"),
                                   "-o", str(cls.build)], capture_output=True, text=True, timeout=30)
        if compiled.returncode:
            raise AssertionError(compiled.stderr)

    def selected_environment(self, values, lane=None):
        environment = {key: value for key, value in os.environ.items()
                       if key not in SELECTORS and key != "HIA_NATIVE_STORAGE_PROFILE"}
        environment.update(CARGO_CFG_TARGET_ARCH="x86_64", CARGO_CFG_TARGET_OS="linux",
                           CARGO_CFG_TARGET_POINTER_WIDTH="64")
        for name, value in zip(SELECTORS, values):
            if value is not None:
                environment[name] = value
        if lane is not None:
            environment["HIA_NATIVE_STORAGE_PROFILE"] = lane
        return environment

    def actual_flags(self, environment):
        selected = subprocess.run([str(self.build)], env=environment,
                                  capture_output=True, text=True, timeout=5)
        self.assertEqual(selected.returncode, 0, selected.stderr)
        flags = [line.removeprefix("cargo:rustc-cfg=") for line in selected.stdout.splitlines()
                 if line.startswith("cargo:rustc-cfg=")]
        declared = [line.removeprefix("cargo:rustc-check-cfg=cfg(").removesuffix(")")
                    for line in selected.stdout.splitlines()
                    if line.startswith("cargo:rustc-check-cfg=cfg(")]
        self.assertEqual(set(declared), set(CFG_TESTS))
        self.assertEqual(len(declared), len(CFG_TESTS))
        self.assertEqual(len(flags), len(set(flags)))
        self.assertLessEqual(set(flags), set(CFG_TESTS))
        return flags

    def compile_and_run(self, environment, flags, *, failed_test=None, run_environment=None):
        # Each small binary is private and removed after its observed terminal result.
        with tempfile.TemporaryDirectory(prefix="case-", dir=self.directory.name) as directory:
            binary = Path(directory) / "selector-guards"
            argv = [self.rustc, "--edition=2021", "--test", str(GUARDS), "-D", "warnings",
                    "--check-cfg", "cfg(test)", "-o", str(binary)]
            for flag in sorted(CFG_TESTS):
                argv.extend(["--check-cfg", "cfg(" + flag + ")"])
            for flag in flags:
                argv.extend(["--cfg", flag])
            compiled = subprocess.run(argv, env=environment, capture_output=True, text=True, timeout=30)
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            executed = subprocess.run([str(binary), "--test-threads", "1", "--nocapture"],
                                      env=run_environment or environment,
                                      capture_output=True, text=True, timeout=5)
            self.assertIn("running 6 tests", executed.stdout)
            if failed_test is None:
                self.assertEqual(executed.returncode, 0, executed.stdout + executed.stderr)
                self.assertIn("6 passed; 0 failed; 0 ignored", executed.stdout)
            else:
                self.assertEqual(executed.returncode, 101, executed.stdout + executed.stderr)
                self.assertIn("test " + failed_test + " ... FAILED", executed.stdout)
                self.assertIn("5 passed; 1 failed; 0 ignored", executed.stdout)

    def test_all_four_lanes_use_actual_build_flags_and_compile_time_values(self):
        for lane, values in LANES.items():
            with self.subTest(lane=lane):
                environment = self.selected_environment(values, lane)
                flags = self.actual_flags(environment)
                # Relabeling the process after compilation must not relabel compiled code.
                runtime_only = self.selected_environment(("reference",) * 4 + ("default",))
                self.compile_and_run(environment, flags, run_environment=runtime_only)

    def test_original_defaults_pending_versions_and_catalog_selection_remain_supported(self):
        for values in ((None,) * 5, ("reference",) * 4 + ("default",),
                       ("reference",) * 3 + ("native-pending-v1", "default"),
                       ("reference",) * 3 + ("native-pending-v2", "c703-native-v1")):
            with self.subTest(values=values):
                environment = self.selected_environment(values)
                self.compile_and_run(environment, self.actual_flags(environment))

    def test_missing_selected_cfg_is_rejected_by_real_compiled_guards(self):
        values = LANES["storage-and-pending-v2"]
        environment = self.selected_environment(values, "storage-and-pending-v2")
        flags = self.actual_flags(environment)
        for missing in flags:
            with self.subTest(missing=missing):
                self.compile_and_run(environment, [flag for flag in flags if flag != missing],
                                     failed_test=CFG_TESTS[missing])
        environment = self.selected_environment(("reference",) * 4 + ("c703-native-v1",))
        self.assertEqual(self.actual_flags(environment), ["hia_c703_native_contract"])
        self.compile_and_run(environment, [], failed_test=CFG_TESTS["hia_c703_native_contract"])

    def test_spurious_native_cfg_cannot_pass_as_reference(self):
        environment = self.selected_environment(("reference",) * 4 + ("default",))
        self.assertEqual(self.actual_flags(environment), [])
        for flag, failed_test in CFG_TESTS.items():
            with self.subTest(flag=flag):
                self.compile_and_run(environment, [flag], failed_test=failed_test)

    def test_unknown_compile_time_selector_cannot_pass_without_native_cfg(self):
        failures = ("archive_selector_matches_compiled_cfg", "audit_selector_matches_compiled_cfg",
                    "history_selector_matches_compiled_cfg", "pending_selector_matches_both_compiled_versions",
                    "build_contract_selector_matches_compiled_cfg")
        for index, failed_test in enumerate(failures):
            with self.subTest(selector=SELECTORS[index]):
                values = ["reference"] * 4 + ["default"]
                values[index] = "unreviewed-profile"
                environment = self.selected_environment(values)
                rejected = subprocess.run([str(self.build)], env=environment,
                                          capture_output=True, text=True, timeout=5)
                self.assertNotEqual(rejected.returncode, 0)
                self.assertIn(SELECTORS[index], rejected.stderr)
                self.compile_and_run(environment, [], failed_test=failed_test)

    def test_ci_lane_cannot_drop_an_explicit_selector_and_silently_use_reference(self):
        for index, name in enumerate(SELECTORS):
            with self.subTest(missing=name):
                values = list(LANES["storage-and-pending-v2"])
                values[index] = None
                environment = self.selected_environment(values, "storage-and-pending-v2")
                # The real build accepts its ordinary default; the CI-lane guard must refuse it.
                self.compile_and_run(environment, self.actual_flags(environment),
                                     failed_test="declared_ci_lane_requires_all_five_compile_time_selectors")


if __name__ == "__main__":
    unittest.main()
