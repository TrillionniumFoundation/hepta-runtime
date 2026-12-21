#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Physical source refusal controls; no native or installed execution."""
from __future__ import annotations
import ast
from contextlib import contextmanager
import copy
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
HERE = "authoring/current_protocol_source_v1/"


def module(name, path):
    raw = path.read_bytes()
    result = types.ModuleType(name)
    result.__file__ = str(path)
    sys.modules[name] = result
    try:
        exec(compile(raw, str(path), "exec", dont_inherit=True), result.__dict__)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return result


class CurrentProtocolSourceControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="current-protocol-source-",
                                                     dir=ROOT.parent.parent)
        cls.base = Path(cls.temporary.name)
        cls.source = cls.base / "source"
        shutil.copytree(ROOT, cls.source, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        cls.author = module("current_protocol_source_under_test", cls.source / HERE / "integrate_source.py")
        cls.api = cls.author.api_at(cls.source)
        cls.original = cls.api.decode((cls.source / HERE / "retained/native/runtime_mcp_sources.json").read_bytes())
        cls.reviewed = cls.api.decode((cls.source / HERE / "INPUTS.json").read_bytes())
        cls.verified = cls.author.generate(cls.source)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    @contextmanager
    def changed(self, name, body=None, mode=None):
        path = self.source / name
        before, old_mode = path.read_bytes(), stat.S_IMODE(path.stat().st_mode)
        try:
            if body is not None:
                path.write_bytes(body)
            if mode is not None:
                path.chmod(mode)
            yield path
        finally:
            path.write_bytes(before)
            path.chmod(old_mode)

    def rejects(self):
        with self.assertRaises((ValueError, FileNotFoundError, KeyError, TypeError)):
            self.author.generate(self.source)

    def test_complete_replay_keeps_registration_source_origins_and_false_qualification(self):
        result = self.author.generate(self.source)
        current = self.api.decode((self.source / self.author.BINDING).read_bytes())
        self.assertEqual(result, self.verified)
        self.assertEqual(result["predecessor_source_count"], 3296)
        self.assertEqual(result["current_source_count"], 3336)
        self.assertEqual(result["reviewed_source_inputs"], 8)
        self.assertEqual(result["new_framework_sources"], 40)
        self.assertEqual(result["reviewed_added_source_inputs"], 6)
        self.assertEqual(set(self.reviewed["added_protocol_files"]), set(self.author.NEW_PROTOCOL))
        self.assertEqual(set(self.reviewed["added_protocol_paths"]), set(self.author.NEW_PROTOCOL))
        self.assertTrue(set(self.author.NEW_PROTOCOL).isdisjoint(self.original["sources"]))
        self.assertTrue(set(self.author.NEW_PROTOCOL).isdisjoint(self.author.CHANGED))
        self.assertEqual(result["predecessor_commit"], self.author.PRIOR_COMMIT)
        self.assertEqual(result["runtime_source"]["commit"], self.author.RUNTIME_COMMIT)
        self.assertNotEqual(result["predecessor_commit"], result["runtime_source"]["commit"])
        self.assertEqual(set(self.reviewed["reviewed_protocol_paths"]), set(self.author.PROTOCOL))
        self.assertEqual(set(self.reviewed["published_runtime_drift_paths"]), set(self.author.PUBLISHED_DRIFT))
        for name in ("source_registration", "current_layout", "current_catalog_validator"):
            self.assertEqual(current[name], self.original[name])
        for name in self.author.FALSE_FLAGS:
            self.assertIs(result[name], False)

    def test_complete_current_service_domain_and_all_old_service_bytes_are_bound(self):
        relation = self.api.decode((self.source / self.author.RELATION).read_bytes())
        domain = relation["current_service_sources"]
        manifest = self.api.decode((self.source / self.author.SERVICE_MANIFEST).read_bytes())
        self.assertEqual(self.verified["reviewed_service_source_inputs"], 12)
        self.assertEqual(self.verified["reviewed_service_profile_inputs"], 2)
        self.assertEqual(set(self.reviewed["service_source_files"]), set(self.author.SERVICE_REPLACED))
        self.assertEqual(set(self.reviewed["service_profile_files"]), set(self.author.SERVICE_ADDED))
        self.assertEqual(domain["source_identity"], self.author.SERVICE_SOURCE)
        self.assertEqual(domain["source_file_count"], 221)
        self.assertEqual(domain["runtime_adapter_source_count"], 7)
        self.assertEqual(len(domain["checked_sources"]), 228)
        self.assertEqual(set(domain["replacements"]), set(self.author.SERVICE_REPLACED))
        self.assertTrue(set(self.author.SERVICE_REPLACED).isdisjoint(self.author.CHANGED))
        self.assertTrue(set(self.author.SERVICE_ADDED).isdisjoint(self.original["sources"]))
        for name, row in domain["replacements"].items():
            prior = (self.source / row["retained_path"]).read_bytes()
            self.assertEqual(self.author.pin(prior), self.original["sources"][name])
            self.assertEqual(self.api.record(prior), row["prior"])
            self.assertEqual(self.api.record((self.source / name).read_bytes()), row["current"])
            self.assertTrue(row["whole_original_source_retained"])
        for prefix, rows in ((self.author.SERVICE_PREFIX + "/", manifest["files"]),
                             ("", manifest["runtime_files"])):
            for relative, expected in rows.items():
                name = prefix + relative
                path = self.source / name
                self.assertEqual({**self.author.pin(path.read_bytes()),
                                  "mode": stat.S_IMODE(path.stat().st_mode)}, expected)
                self.assertIn(name, self.original["sources"])
        self.assertIs(domain["compiler_producer_admission_performed"], False)
        self.assertIs(domain["source_reproduction_requires_explicit_full_hepta_tree"], True)
        for name in ("native_execution_qualified", "ordinary_dispatch_qualified",
                     "installed_qualified", "production_activated"):
            self.assertIs(domain[name], False)

    def test_original_service_profiles_and_whole_current_source_replay_entry_are_retained(self):
        for name in ("native/public_hia_service_compiler.json",
                     "native/public_hia_service_current_sources.json",
                     "native/public_hia_service_external_sources.json"):
            self.assertEqual(self.author.pin((self.source / name).read_bytes()),
                             self.original["sources"][name])
        entry = self.author.HERE + "replay_service_sources.py"
        current = self.api.decode((self.source / self.author.BINDING).read_bytes())
        self.assertEqual(self.author.pin((self.source / entry).read_bytes()), current["sources"][entry])
        with self.changed(entry, (self.source / entry).read_bytes() + b"\n"):
            self.rejects()
        for name in (self.author.SERVICE_MANIFEST, self.author.SERVICE_COMPILER_PROFILE):
            with self.changed(name, mode=0o600):
                self.rejects()

    def test_all_retained_bodies_and_original_executable_mode_are_required(self):
        for name in self.author.RETAINED:
            selected = HERE + "retained/" + name
            with self.subTest(name=name), self.changed(selected, (self.source / selected).read_bytes() + b"\n"):
                self.rejects()
        qualifier = "authoring/worker_terminal_failure_v1/qualify_worker.py"
        for selected, expected in ((qualifier, 0o644), (HERE + "retained/" + qualifier, 0o755)):
            self.assertEqual(stat.S_IMODE((self.source / selected).stat().st_mode), expected)
            with self.changed(selected, mode=0o755 if expected == 0o644 else 0o644):
                self.rejects()

    def test_manifests_and_duplicate_json_are_not_blindly_rehashed(self):
        for name in (self.author.INPUTS, self.author.BASELINE):
            raw = (self.source / name).read_bytes()
            for changed in (raw + b"\n", b'{"files":{},"files":{}}\n'):
                with self.subTest(name=name, body=changed[:50]), self.changed(name, changed):
                    self.rejects()
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.api.decode(b'{"one":1,"one":2}')

    def test_all_reviewed_bytes_modes_and_symlink_are_required(self):
        for name in (*self.author.REPLACED, *self.author.NEW_PROTOCOL, *self.author.SERVICE_ADDED):
            with self.subTest(name=name), self.changed(name, (self.source / name).read_bytes() + b"\n"):
                self.rejects()
        for name in (self.author.PROTOCOL[1], *self.author.NEW_PROTOCOL,
                     *self.author.SERVICE_REPLACED, *self.author.SERVICE_ADDED):
            for mode in (0o600, 0o755):
                with self.subTest(name=name, mode=mode), self.changed(name, mode=mode):
                    self.rejects()
        name = self.author.PROTOCOL[1]
        path = self.source / name
        raw = path.read_bytes()
        replacement = self.base / "original-protocol.py"
        replacement.write_bytes(raw)
        path.unlink()
        try:
            path.symlink_to(replacement)
            self.rejects()
        finally:
            path.unlink()
            path.write_bytes(raw)
            path.chmod(0o644)

        for name in (*self.author.NEW_PROTOCOL, *self.author.SERVICE_ADDED):
            path = self.source / name
            raw = path.read_bytes()
            replacement = self.base / ("added-" + path.name)
            replacement.write_bytes(raw)
            replacement.chmod(0o644)
            path.unlink()
            try:
                with self.subTest(name=name, condition="missing"):
                    self.rejects()
                path.symlink_to(replacement)
                with self.subTest(name=name, condition="symlink"):
                    self.rejects()
                path.unlink()
                os.link(replacement, path)
                with self.subTest(name=name, condition="hardlink"):
                    self.rejects()
            finally:
                if path.exists() or path.is_symlink():
                    path.unlink()
                replacement.unlink()
                path.write_bytes(raw)
                path.chmod(0o644)

    def test_unchanged_predecessor_author_and_unrelated_source_are_required(self):
        for name in (self.author.PRIOR_AUTHOR, "scripts/public_hia_service_g3.py",
                     "native/atomic_write_packer.hepta", "native/ssh_proxy_policy.hepta"):
            with self.subTest(name=name), self.changed(name, (self.source / name).read_bytes() + b"\n"):
                self.rejects()
            with self.subTest(name=name, mode=0o755), self.changed(name, mode=0o755):
                self.rejects()

    def test_all_whole_program_inverses_preserve_bytes_modes_and_origins(self):
        relation = self.api.decode((self.source / self.author.RELATION).read_bytes())
        self.assertEqual(set(relation["programs"]), set(self.author.CHANGED))
        self.assertTrue(set(self.author.NEW_PROTOCOL).isdisjoint(relation["programs"]))
        self.assertEqual(relation["reviewed_added_protocol_inputs"], self.reviewed["added_protocol_files"])
        self.assertEqual(set(relation["reviewed_added_protocol_paths"]), set(self.author.NEW_PROTOCOL))
        self.assertIs(relation["added_protocol_sources_have_no_predecessor"], True)
        for name, row in relation["programs"].items():
            old = (self.source / HERE / "retained" / name).read_bytes()
            current = (self.source / name).read_bytes()
            rebuilt, proof = self.author.replace(old, row["changes"])
            self.assertEqual(rebuilt, current)
            self.assertEqual({key: row[key] for key in proof}, proof)
            self.assertEqual(row["changes"], [[old.decode(), current.decode()]])
            self.assertEqual(row["prior_mode"], stat.S_IMODE((self.source / HERE / "retained" / name).stat().st_mode))
            self.assertEqual(row["current_mode"], stat.S_IMODE((self.source / name).stat().st_mode))
            self.assertEqual(row["current_origin"], "reviewed_protocol" if name in self.author.PROTOCOL
                             else "published_runtime_935_source")
            with self.assertRaises(ValueError):
                self.author.replace(old[:-1], row["changes"])

    def test_extra_missing_binding_and_qualification_tampering_are_refused(self):
        raw = (self.source / self.author.BINDING).read_bytes()
        original = self.api.decode(raw)
        for mutation in ("extra", "missing"):
            current = copy.deepcopy(original)
            if mutation == "extra":
                current["sources"]["unreviewed.py"] = {"bytes": 0, "sha256": "0" * 64}
            else:
                del current["sources"][self.author.PROTOCOL[1]]
            with self.subTest(mutation=mutation), self.changed(self.author.BINDING, self.api.encode(current)):
                self.rejects()
        original = self.api.decode((self.source / self.author.MAP).read_bytes())
        for mutation in ("new_hash", "qualification", "missing_native"):
            current = copy.deepcopy(original)
            if mutation == "new_hash":
                current["additions"][self.author.PROTOCOL[1]]["sha256"] = "0" * 64
            elif mutation == "qualification":
                current["production_activated"] = True
            else:
                current["native_implementation_additions"].pop()
            with self.subTest(mutation=mutation), self.changed(self.author.MAP, self.api.encode(current)):
                self.rejects()

    def test_whole_map_and_binding_inverses_refuse_unrelated_changes(self):
        capture = self.author.Capture(self.source, self.api)
        old = self.author.retained(self.source, self.api, capture)
        relation = self.api.decode((self.source / self.author.RELATION).read_bytes())
        mapping = self.api.decode((self.source / self.author.MAP).read_bytes())
        binding = self.api.decode((self.source / self.author.BINDING).read_bytes())
        self.assertEqual(self.author.inverse_mapping(self.api, old, mapping, relation), old[self.author.MAP])
        self.assertEqual(self.author.inverse_binding(self.api, old, binding, relation), old[self.author.BINDING])
        self.assertEqual(mapping["current_service_source_successor"],
                         self.api.decode(old[self.author.MAP])["current_service_source_successor"])
        mapping["additions"]["scripts/public_hia_service_g3.py"]["sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            self.author.inverse_mapping(self.api, old, mapping, relation)
        binding["sources"]["scripts/public_hia_service_g3.py"]["sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            self.author.inverse_binding(self.api, old, binding, relation)
        capture.recheck()

    def test_owner_and_preparation_keep_all_original_bodies_and_profiles(self):
        old = (self.source / HERE / "retained" / self.author.OWNER).read_bytes()
        mapping = (self.source / self.author.MAP).read_bytes()
        before = "MAP_PIN = " + repr(self.author.pin((self.source / HERE / "retained" / self.author.MAP).read_bytes())) + "\n"
        after = "MAP_PIN = " + repr(self.author.pin(mapping)) + "\n"
        expected, _ = self.author.replace(old, [[before, after]])
        self.assertEqual((self.source / self.author.OWNER).read_bytes(), expected)
        with self.changed(self.author.OWNER, expected + b"\n"):
            self.rejects()
        old = (self.source / HERE / "retained" / self.author.PREPARE).read_bytes()
        new = (self.source / self.author.PREPARE).read_bytes()
        functions = lambda raw: {node.name: ast.dump(node, include_attributes=False)
            for node in ast.parse(raw).body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}
        self.assertEqual(functions(old), functions(new))
        def profiles(raw):
            node, = [node for node in ast.parse(raw).body if isinstance(node, ast.Assign)
                and any(isinstance(target, ast.Name) and target.id == "NATIVE_PUBLIC_PROFILES"
                        for target in node.targets)]
            self.assertIsInstance(node.value, ast.Dict)
            names = [key.value for key in node.value.keys]
            self.assertEqual(len(names), len(set(names)))
            return {key.value: ast.dump(value, include_attributes=False)
                    for key, value in zip(node.value.keys, node.value.values, strict=True)}
        before_profiles, after_profiles = profiles(old), profiles(new)
        self.assertEqual(set(after_profiles) - set(before_profiles), {self.author.PROFILE})
        self.assertEqual({name: after_profiles[name] for name in before_profiles}, before_profiles)

    def test_original_physical_readers_keep_1554_1539_and_296_domains(self):
        prepare = module("current_protocol_original_preparation", self.source / self.author.PREPARE)
        restored, excluded, report = prepare.historical_native_graph(self.source)
        self.assertEqual(report["public_extension_prior_source_count"], 1554)
        self.assertEqual(report["complete_prior_bound_sources"], 1539)
        self.assertEqual(report["historical_input_native_sources"], 296)
        self.assertIs(report["complete_prior_source_bytes_and_modes_checked"], True)
        self.assertIs(report["historical_admission_only"], True)
        self.assertIs(report["current_product_qualified"], False)
        self.assertTrue(restored)
        self.assertTrue(excluded)
        unknown = self.source / "native/unreviewed-current-protocol-control.S"
        unknown.write_bytes(b"unreviewed current native source\n")
        unknown.chmod(0o644)
        try:
            with self.assertRaisesRegex(ValueError, "unknown or mixed members"):
                prepare.historical_native_graph(self.source)
        finally:
            unknown.unlink()

    def test_path_replacement_after_actual_owner_admission_is_refused(self):
        api = self.author.api_at(self.source)
        original_module = api.module
        path = self.source / self.author.PROTOCOL[1]
        raw = path.read_bytes()
        changed = False
        def loader(root, name, captured=None):
            nonlocal changed
            value = original_module(root, name, captured)
            if name == self.author.OWNER:
                verify = value.verify_current
                def observe_then_replace(candidate):
                    nonlocal changed
                    report = verify(candidate)
                    replacement = self.base / "changed-after-owner.py"
                    replacement.write_bytes(raw + b"# changed after actual admission\n")
                    replacement.chmod(0o644)
                    os.replace(replacement, path)
                    changed = True
                    return report
                value.verify_current = observe_then_replace
            return value
        try:
            with patch.object(self.author, "api_at", return_value=api), patch.object(api, "module", side_effect=loader):
                with self.assertRaisesRegex(ValueError, "captured source changed after admission"):
                    self.author.generate(self.source)
            self.assertTrue(changed)
        finally:
            path.write_bytes(raw)
            path.chmod(0o644)

    def test_complete_3296_predecessor_runs_unchanged_v3_author_and_controls(self):
        previous = self.base / "complete-predecessor-3296"
        report = self.author.materialize_predecessor(self.source, previous)
        self.assertEqual(report["source_count"], 3296)
        self.assertEqual(report["native_physical_extra_count"], 111)
        self.assertEqual(report["materialized_files"], 3412)
        self.assertEqual(report["source_commit"], self.author.PRIOR_COMMIT)
        prior = module("unchanged_3296_source_predecessor", previous / self.author.PRIOR_AUTHOR)
        result = prior.generate(previous)
        self.assertEqual(result["predecessor_source_count"], 3199)
        self.assertEqual(result["current_source_count"], 3296)
        for name in (self.author.BINDING, self.author.MAP, self.author.PREPARE,
                     self.author.OWNER, self.author.README):
            self.assertEqual((previous / name).read_bytes(),
                             (self.source / HERE / "retained" / name).read_bytes())
        for name in prior.FALSE_FLAGS:
            self.assertIs(result[name], False)
        command = [sys.executable, "-I", "-S", "-B", str(previous / self.author.PRIOR_CONTROLS)]
        completed = subprocess.run(command, cwd=previous, capture_output=True, timeout=300)
        sys.stdout.buffer.write(completed.stdout)
        sys.stderr.buffer.write(completed.stderr)
        sys.stdout.flush()
        sys.stderr.flush()
        self.assertEqual(completed.returncode, 0, "unchanged original v3 strict 15-control suite failed")
        self.assertEqual(prior.generate(previous), result)


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(CurrentProtocolSourceControls)
    expected = suite.countTestCases()
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    complete = expected == 14 and result.testsRun == expected
    clean = not (result.errors or result.failures or result.skipped
                 or result.expectedFailures or result.unexpectedSuccesses)
    raise SystemExit(0 if complete and clean and result.wasSuccessful() else 1)
