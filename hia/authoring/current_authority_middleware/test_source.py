#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Source and dependency refusal controls for current middleware qualification."""
import importlib.util
from pathlib import Path
import tomllib
import unittest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SPEC = importlib.util.spec_from_file_location("current_middleware_source", HERE / "source.py")
source = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(source)


class CurrentMiddlewareSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.driver = (ROOT / source.DRIVER).read_bytes()
        cls.actual_lock = (HERE / "Cargo.lock").read_bytes()
        cls.current_lock = (ROOT / "Cargo.lock").read_bytes()

    def test_complete_driver_inverse_preserves_all_original_case_and_expected_bytes(self):
        generated, relation = source.driver(self.driver)
        self.assertEqual(len(relation["changes"]), 7)
        source.inverse(generated.decode(), self.driver.decode(), relation["changes"])
        for boundary in (b'for line in std::io::stdin().lock().lines()',
                         b'let expected_code = number(&row, "code")?',
                         b'let expected_bytes = unhex(field(&row, "output_hex")?)?',
                         b'if result.0 as u64 != expected_code || result.1 != expected_bytes'):
            self.assertIn(boundary, generated)

    def test_driver_inverse_refuses_an_unlisted_expected_output_guard_change(self):
        generated, relation = source.driver(self.driver)
        changed = generated.decode().replace(
            'if result.0 as u64 != expected_code || result.1 != expected_bytes',
            'if result.0 as u64 != expected_code && result.1 != expected_bytes')
        with self.assertRaisesRegex(ValueError, "whole original driver inverse"):
            source.inverse(changed, self.driver.decode(), relation["changes"])

    def test_driver_refuses_ambiguous_current_resolver_context(self):
        context = b'\t\t\t.resolve(&context, state.fallback.as_deref())\n\t\t\t.map(|owner| {'
        self.assertEqual(self.driver.count(context), 1)
        with self.assertRaisesRegex(ValueError, "unique complete driver context"):
            source.driver(self.driver + b"\n" + context)

    def test_original_registry_and_process_guards_only_rename_the_actual_local_package(self):
        original = (ROOT / source.EXECUTION).read_bytes()
        generated, relation = source.execution_source(original)
        self.assertEqual(len(relation["changes"]), 1)
        self.assertTrue(relation["all_registry_source_and_process_deadline_guards_preserved"])
        source.inverse(generated.decode(), original.decode(), relation["changes"])
        self.assertIn(b'"cargo-build": 300', generated)
        self.assertIn(b'"original-replay": 60', generated)
        self.assertIn(b'read(source / relative) == raw', generated)

    def test_registry_inverse_refuses_changed_build_deadline(self):
        original = (ROOT / source.EXECUTION).read_bytes()
        generated, relation = source.execution_source(original)
        changed = generated.decode().replace('"cargo-build": 300', '"cargo-build": 600')
        with self.assertRaisesRegex(ValueError, "whole original driver inverse"):
            source.inverse(changed, original.decode(), relation["changes"])

    def test_all_locked_versions_checksums_and_edges_match_current_target(self):
        result = source.dependencies(self.current_lock, self.actual_lock)
        self.assertEqual(result["complete_registry_packages"], 143)
        self.assertEqual(len(result["packages"]), 143)

    def test_dependency_refuses_changed_locked_registry_checksum(self):
        checksum = tomllib.loads(self.actual_lock.decode())["package"][0]["checksum"]
        changed = self.actual_lock.replace(checksum.encode(), b"0" * 64, 1)
        with self.assertRaisesRegex(ValueError, "version or checksum"):
            source.dependencies(self.current_lock, changed)

    def test_dependency_refuses_unqualified_tokio_version(self):
        before = b'name = "tokio"\nversion = "1.53.3"'
        self.assertEqual(self.actual_lock.count(before), 1)
        changed = self.actual_lock.replace(before, b'name = "tokio"\nversion = "1.53.4"')
        with self.assertRaises(ValueError):
            source.dependencies(self.current_lock, changed)

    def test_dependency_refuses_an_extra_feature_dependency_edge(self):
        before = b'name = "anyhow"\nversion = "1.0.104"'
        self.assertEqual(self.actual_lock.count(before), 1)
        changed = self.actual_lock.replace(before, before + b'\ndependencies = ["libc"]')
        with self.assertRaisesRegex(ValueError, "feature edge"):
            source.dependencies(self.current_lock, changed)

    def test_complete_current_owners_and_original_network_body_are_preserved(self):
        captured = {name: (ROOT / name).read_bytes() for name in source.INPUTS}
        files, relation = source.compose(captured, (HERE / "probes.rs").read_bytes())
        for name in source.MODULES:
            self.assertTrue(files[name.removeprefix("src/")].startswith(captured[name]), name)
        expected = source.segment(captured["src/main_http_tests.rs"],
            b"#[cfg(unix)]\n#[tokio::test]\nasync fn http_middleware_requires_token_denies_origin_and_preserves_scope()",
            b'#[cfg(all(target_os = "linux", target_arch = "x86_64"))]\nstruct NativeWireFixture')
        self.assertTrue(files["current_probes.rs"].endswith(expected.replace(b"#[tokio::test]\n", b"")))
        self.assertTrue(relation["complete_current_function_bodies_unchanged"])


if __name__ == "__main__":
    unittest.main()
