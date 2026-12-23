#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Physical source refusal controls, with no native or installed execution."""
from __future__ import annotations

import ast
from contextlib import contextmanager
import copy
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
HERE = "authoring/current_registry_source_v2/"
# These three ordinary files existed in the retained physical reader domain,
# outside its public binding. Their newly reviewed current entries must not
# erase them when reconstructing that same 4532-file physical input.
PHYSICAL_PREDECESSOR = {
    "authoring/worker_terminal_failure_v1/failure_evidence.py":
        "97fe446df77beff11894b925e5316d35e7f18a6b94ed7dca2c886c9565786429",
    "authoring/worker_terminal_failure_v1/kernel_audit_tests.py":
        "e78b67ca83609934f37b807ffa4b64e9846f7d3760c94cbcc6569f268b61b27d",
    "authoring/worker_terminal_failure_v1/observe_kernel_audit.py":
        "048693a521c545974e2a74b320dd3ee123e8fe14b307bbb3838da4dbe4547863",
}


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


class CurrentServiceSourceControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Put the physical fixture on the source filesystem, not a RAM-backed
        # system temporary directory. Every file is an independent ordinary copy.
        cls.temporary = tempfile.TemporaryDirectory(prefix="current-service-source-",
                                                     dir=ROOT.parent.parent)
        cls.base = Path(cls.temporary.name)
        cls.source = cls.base / "source"
        shutil.copytree(ROOT, cls.source, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        cls.author = module("current_service_source_under_test", cls.source / HERE / "integrate_source.py")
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

    def test_complete_replay_keeps_original_registration_and_false_qualification(self):
        result = self.author.generate(self.source)
        current = self.api.decode((self.source / self.author.BINDING).read_bytes())
        self.assertEqual(result, self.verified)
        self.assertEqual(result["predecessor_source_count"], 3321)
        self.assertEqual(result["current_source_count"], self.reviewed["current_source_count"])
        for name in ("source_registration", "current_layout", "current_catalog_validator"):
            self.assertEqual(current[name], self.original[name])
        for name in self.author.FALSE_FLAGS:
            self.assertIs(result[name], False)

    def test_author_function_bodies_preserve_original_checks(self):
        original = (self.source / "authoring/current_registry_source_v1/integrate_source.py").read_text()
        current = (self.source / self.author.SELF).read_text()
        # The only new author behavior is one complete preparation transform.
        # Verify the exact reviewed body and historical tuple before reversing it;
        # the final comparison still includes every original top-level function.
        original_preparation = 'def preparation(api, old, binding, mapping, owner):\n    full = lambda raw: {key: value for key, value in api.record(raw).items() if key != "mode"}\n    profile = {"binding": full(binding), "map": full(mapping), "helper": full(owner)}\n    anchor = "NATIVE_PUBLIC_PROFILES = {\\n"\n    added = \'    "\' + PROFILE + \'": \' + json.dumps(profile, indent=4).replace("\\n", "\\n    ") + ",\\n"\n    return replace(old[PREPARE], [[anchor, anchor + added]])[0]'
        current_preparation = 'def preparation(api, old, binding, mapping, owner):\n    full = lambda raw: {key: value for key, value in api.record(raw).items() if key != "mode"}\n    profile = {"binding": full(binding), "map": full(mapping), "helper": full(owner)}\n    anchor = "NATIVE_PUBLIC_PROFILES = {\\n"\n    profiles = {PROFILE: profile, **RETAINED_SOURCE_PROFILES}\n    require(PROFILE not in RETAINED_SOURCE_PROFILES,\n            "current and historical preparation domains overlap")\n    added = "".join(\'    "\' + name + \'": \' +\n                    json.dumps(value, indent=4).replace("\\n", "\\n    ") + ",\\n"\n                    for name, value in profiles.items())\n    return replace(old[PREPARE], [[anchor, anchor + added]])[0]'
        expected_history = {'public-current-source-closure-v1': {'binding': {'bytes': 690561, 'sha256': '3399f570e61ad80d33a62a271d2c4770d7b02ba8198bed0490acb07b8dded1cc', 'git_blob': '8952270adbf4e9765d9ac652f550ac35681b9215'}, 'map': {'bytes': 973986, 'sha256': 'e22d4ebd6a874ef9423207dd599430da4e9fd964d4f15e92244a0ccd23aeb464', 'git_blob': '76ec431008de201ccbf597478d430b797c55f445'}, 'helper': {'bytes': 21519, 'sha256': '81ecea236b7450ebb33763812d059f290fe4ebaed087b0c94d3b03f64382a284', 'git_blob': 'fe6426315abfdda90fc22547450916b845de9fbe'}}}
        original_node, = [node for node in ast.parse(original).body
                          if isinstance(node, ast.FunctionDef) and node.name == "preparation"]
        self.assertEqual(ast.get_source_segment(original, original_node), original_preparation)
        def inverse_preparation(source):
            tree = ast.parse(source)
            def literal(name):
                assignments = []
                for node in tree.body:
                    targets = node.targets if isinstance(node, ast.Assign) else (
                        [node.target] if isinstance(node, (ast.AnnAssign, ast.AugAssign)) else [])
                    if any(isinstance(target, ast.Name) and target.id == name for target in targets):
                        assignments.append(node)
                self.assertEqual(len(assignments), 1)
                node = assignments[0]
                self.assertIsInstance(node, ast.Assign)
                self.assertEqual(len(node.targets), 1)
                self.assertIsInstance(node.targets[0], ast.Name)
                for item in ast.walk(node.value):
                    if isinstance(item, ast.Dict):
                        self.assertTrue(all(isinstance(key, ast.Constant) and type(key.value) is str
                                            for key in item.keys))
                        keys = [key.value for key in item.keys]
                        self.assertEqual(len(keys), len(set(keys)))
                return ast.literal_eval(node.value)
            self.assertEqual(literal("PROFILE"), "public-current-registry-source-v2")
            self.assertEqual(literal("RETAINED_SOURCE_PROFILES"), expected_history)
            nodes = [node for node in tree.body
                     if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                     and node.name == "preparation"]
            self.assertEqual(len(nodes), 1)
            self.assertEqual(ast.get_source_segment(source, nodes[0]), current_preparation)
            self.assertEqual(source.count(current_preparation), 1)
            return source.replace(current_preparation, original_preparation, 1)
        admitted = current
        current = inverse_preparation(admitted)
        declaration, = [line for line in admitted.splitlines()
                         if line.startswith("RETAINED_SOURCE_PROFILES = ")]
        refusal = ('    require(PROFILE not in RETAINED_SOURCE_PROFILES,\n'
                   '            "current and historical preparation domains overlap")\n')
        self.assertEqual(admitted.count(refusal), 1)
        mutations = {
            "removed overlap refusal": admitted.replace(refusal, "", 1),
            "omitted historical tuple": admitted.replace(
                "profiles = {PROFILE: profile, **RETAINED_SOURCE_PROFILES}",
                "profiles = {PROFILE: profile}", 1),
            "mixed historical binding": admitted.replace(
                expected_history["public-current-source-closure-v1"]["binding"]["sha256"], "0" * 64, 1),
            "duplicate declaration": admitted.replace(declaration, declaration + "\n" + declaration, 1),
            "duplicate profile key": admitted.replace("RETAINED_SOURCE_PROFILES = {",
                "RETAINED_SOURCE_PROFILES = {'public-current-source-closure-v1': {}, ", 1),
            "unknown profile key": admitted.replace("RETAINED_SOURCE_PROFILES = {",
                "RETAINED_SOURCE_PROFILES = {'unreviewed-profile': {}, ", 1),
            "current historical collision": admitted.replace(
                'PROFILE = "public-current-registry-source-v2"',
                'PROFILE = "public-current-source-closure-v1"', 1),
        }
        for name, mutated in mutations.items():
            with self.subTest(preparation_mutation=name):
                self.assertNotEqual(mutated, admitted)
                with self.assertRaises((AssertionError, ValueError, SyntaxError)):
                    inverse_preparation(mutated)
        for before, after in (
            ("hepta.runtime.current-registry-retained-source.v1", "hepta.runtime.current-registry-retained-source.v2"),
            ("hepta.runtime.current-registry-reviewed-source-inputs.v1", "hepta.runtime.current-registry-reviewed-source-inputs.v2"),
            ("hepta.runtime.current-registry-source-successor.v1", "hepta.runtime.current-registry-source-successor.v2"),
            ("whole 3296-source binding inverse differs", "whole 3321-source binding inverse differs"),
        ):
            self.assertEqual(current.count(after), 1)
            current = current.replace(after, before, 1)
        functions = lambda text: {node.name: ast.dump(node, include_attributes=False)
                                  for node in ast.parse(text).body
                                  if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}
        self.assertEqual(functions(current), functions(original))

    def test_all_complete_retained_bodies_are_required(self):
        for name in self.author.RETAINED:
            selected = HERE + "retained/" + name
            with self.subTest(name=name), self.changed(selected, (self.source / selected).read_bytes() + b"\n"):
                self.rejects()

    def test_current_compiler_and_worker_inputs_are_not_replaced_by_new_hashes(self):
        for name in ("scripts/public_hia_service_g3.py",
                     "authoring/worker_terminal_failure_v1/qualify_worker.py",
                     "native/public_hia_service_current_sources.json"):
            with self.subTest(name=name), self.changed(name, (self.source / name).read_bytes() + b"\n"):
                self.rejects()

    def test_actual_input_modes_and_symlink_are_refused(self):
        name = "scripts/public_hia_service_g3.py"
        for mode in (0o600, 0o755):
            with self.subTest(mode=mode), self.changed(name, mode=mode):
                self.rejects()
        path = self.source / name
        raw = path.read_bytes()
        replacement = self.base / "original-g3.py"
        replacement.write_bytes(raw)
        path.unlink()
        try:
            path.symlink_to(replacement)
            self.rejects()
        finally:
            path.unlink()
            path.write_bytes(raw)
            path.chmod(0o644)

    def test_reviewed_manifest_is_complete_and_duplicate_json_is_refused(self):
        path = self.source / self.author.INPUTS
        original = path.read_bytes()
        for mutated in (original + b"\n", b'{"files":{},"files":{}}\n'):
            with self.subTest(raw=mutated[:60]), self.changed(self.author.INPUTS, mutated):
                self.rejects()
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.api.decode(b'{"one":1,"one":2}')

    def test_all_whole_program_inverses_preserve_every_old_byte(self):
        relation = self.api.decode((self.source / self.author.RELATION).read_bytes())
        self.assertEqual(set(relation["programs"]), set(self.author.CHANGED))
        for name, row in relation["programs"].items():
            old = (self.source / HERE / "retained" / name).read_bytes()
            current = (self.source / name).read_bytes()
            rebuilt, proof = self.author.replace(old, row["changes"])
            self.assertEqual(rebuilt, current)
            self.assertEqual(proof, row)
            self.assertEqual(row["changes"], [[old.decode(), current.decode()]])

    def test_extra_and_missing_binding_member_are_rejected(self):
        path = self.source / self.author.BINDING
        original = self.api.decode(path.read_bytes())
        for mutation in ("extra", "missing"):
            current = copy.deepcopy(original)
            if mutation == "extra":
                current["sources"]["unreviewed.py"] = {"bytes": 0, "sha256": "0" * 64}
            else:
                del current["sources"]["scripts/public_hia_service_g3.py"]
            with self.subTest(mutation=mutation), self.changed(self.author.BINDING, self.api.encode(current)):
                self.rejects()

    def test_map_additions_and_qualification_flags_are_not_blindly_rehashed(self):
        path = self.source / self.author.MAP
        original = self.api.decode(path.read_bytes())
        for mutation in ("new_hash", "qualification", "missing_native"):
            current = copy.deepcopy(original)
            if mutation == "new_hash":
                current["additions"]["scripts/public_hia_service_g3.py"]["sha256"] = "0" * 64
            elif mutation == "qualification":
                current["production_activated"] = True
            else:
                current["native_implementation_additions"].pop()
            with self.subTest(mutation=mutation), self.changed(self.author.MAP, self.api.encode(current)):
                self.rejects()

    def test_original_source_owner_is_changed_only_at_its_explicit_map_pin(self):
        path = self.source / self.author.OWNER
        old = (self.source / HERE / "retained" / self.author.OWNER).read_bytes()
        mapping = (self.source / self.author.MAP).read_bytes()
        before = "MAP_PIN = " + repr(self.author.pin((self.source / HERE / "retained" / self.author.MAP).read_bytes())) + "\n"
        after = "MAP_PIN = " + repr(self.author.pin(mapping)) + "\n"
        expected, _ = self.author.replace(old, [[before, after]])
        self.assertEqual(path.read_bytes(), expected)
        with self.changed(self.author.OWNER, expected + b"\n"):
            self.rejects()

    def test_preparation_keeps_all_original_profiles_and_function_bodies(self):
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
            self.assertTrue(all(isinstance(key, ast.Constant) and isinstance(key.value, str)
                                for key in node.value.keys))
            names = [key.value for key in node.value.keys]
            self.assertEqual(len(names), len(set(names)))
            # Original profiles contain named constants as well as literals.
            # Compare their complete expression trees without evaluating or
            # rewriting the original source, including each constant reference.
            return {key.value: ast.dump(value, include_attributes=False)
                    for key, value in zip(node.value.keys, node.value.values, strict=True)}
        before, after = profiles(old), profiles(new)
        self.assertEqual(set(after) - set(before),
                         {self.author.PROFILE, *self.author.RETAINED_SOURCE_PROFILES})
        for name, expected in self.author.RETAINED_SOURCE_PROFILES.items():
            self.assertEqual(after[name],
                             ast.dump(ast.parse(repr(expected), mode="eval").body,
                                      include_attributes=False))
        self.assertEqual({name: after[name] for name in before}, before)
        self.assertEqual((self.source / self.author.MIGRATION).read_bytes(),
                         (self.source / HERE / "retained" / self.author.MIGRATION).read_bytes())

    def test_original_physical_readers_keep_1554_1539_and_296_domains(self):
        prepare = module("current_service_original_preparation", self.source / self.author.PREPARE)
        restored, excluded, report = prepare.historical_native_graph(self.source)
        self.assertEqual(report["public_extension_prior_source_count"], 1554)
        self.assertEqual(report["complete_prior_bound_sources"], 1539)
        self.assertEqual(report["historical_input_native_sources"], 296)
        self.assertIs(report["complete_prior_source_bytes_and_modes_checked"], True)
        self.assertIs(report["historical_admission_only"], True)
        self.assertIs(report["current_product_qualified"], False)
        self.assertTrue(restored)
        self.assertTrue(excluded)
        unknown = self.source / "native/unreviewed-current-service-control.S"
        unknown.write_bytes(b"unreviewed current native source\n")
        try:
            with self.assertRaisesRegex(ValueError, "unknown or mixed members"):
                prepare.historical_native_graph(self.source)
        finally:
            unknown.unlink()

    def test_whole_predecessor_binding_and_map_inverses_are_byte_identical(self):
        capture = self.author.Capture(self.source, self.api)
        old = self.author.retained(self.source, self.api, capture)
        relation = self.api.decode((self.source / self.author.RELATION).read_bytes())
        mapping = self.api.decode((self.source / self.author.MAP).read_bytes())
        binding = self.api.decode((self.source / self.author.BINDING).read_bytes())
        self.assertEqual(self.author.inverse_mapping(self.api, old, mapping, relation), old[self.author.MAP])
        self.assertEqual(self.author.inverse_binding(self.api, old, binding, relation), old[self.author.BINDING])
        capture.recheck()

    def test_path_replacement_after_actual_owner_admission_is_refused(self):
        api = self.author.api_at(self.source)
        original_module = api.module
        selected = "native/request_pending_transition_v2.hepta"
        path = self.source / selected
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
                    replacement = self.base / "changed-after-owner.md"
                    replacement.write_bytes(raw + b"changed after actual admission\n")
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


    def test_complete_3321_source_predecessor_replays_unchanged_v1_author(self):
        previous = self.base / "complete-predecessor-3321"
        previous.mkdir()
        capture = self.author.Capture(self.source, self.api)
        retained = self.author.retained(self.source, self.api, capture)
        names = set(self.original["sources"]) | set(self.author.RETAINED)
        for name in sorted(names):
            if name in retained:
                raw = retained[name]
                mode = stat.S_IMODE((self.source / HERE / "retained" / name).stat().st_mode)
            else:
                source = self.source / name
                raw = source.read_bytes()
                mode = stat.S_IMODE(source.stat().st_mode)
            if name in self.original["sources"]:
                self.assertEqual(self.author.pin(raw), self.original["sources"][name])
            destination = previous / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(raw)
            destination.chmod(mode)
        original_author = "authoring/current_registry_source_v1/integrate_source.py"
        prior = module("unchanged_3321_source_predecessor", previous / original_author)
        result = prior.generate(previous)
        self.assertEqual(result["predecessor_source_count"], 3296)
        self.assertEqual(result["current_source_count"], 3321)
        self.assertEqual((previous / prior.BINDING).read_bytes(), retained[self.author.BINDING])
        self.assertEqual((previous / prior.MAP).read_bytes(), retained[self.author.MAP])
        self.assertEqual((previous / prior.PREPARE).read_bytes(), retained[self.author.PREPARE])
        for name in prior.FALSE_FLAGS:
            self.assertIs(result[name], False)
        capture.recheck()


    def test_original_executable_qualifier_modes_are_preserved(self):
        name = "authoring/worker_terminal_failure_v1/qualify_worker.py"
        for selected in (name, "authoring/current_registry_source_v1/retained/" + name):
            with self.subTest(path=selected):
                self.assertEqual(stat.S_IMODE((self.source / selected).stat().st_mode), 0o755)
                with self.changed(selected, mode=0o644):
                    self.rejects()


    def test_original_predecessor_source_controls_execute_unchanged(self):
        previous = self.base / "predecessor-original-controls-3321"
        previous.mkdir()
        capture = self.author.Capture(self.source, self.api)
        retained = self.author.retained(self.source, self.api, capture)
        relation = self.api.decode((self.source / self.author.RELATION).read_bytes())
        additions = set(relation["new_source_paths"])
        present = {path.relative_to(self.source).as_posix()
                   for path in self.source.rglob("*") if path.is_file()}
        self.assertTrue(additions <= present)
        prior_paths = (present - additions) | set(PHYSICAL_PREDECESSOR)
        physical_retained = {}
        for name, expected_sha256 in PHYSICAL_PREDECESSOR.items():
            selected = HERE + "retained_physical_92d/" + Path(name).name
            self.assertIn(name, additions)
            self.assertIn(selected, additions)
            self.assertEqual(self.author.pin(capture.take(selected))["sha256"], expected_sha256)
            self.assertEqual(capture.record(selected), self.reviewed["files"][selected])
            physical_retained[name] = selected
        # The original inode reader also owns native attachments outside the
        # 3321-member public binding. Its complete physical predecessor has
        # 4532 files; a binding-only copy cannot exercise the original reader.
        self.assertEqual(len(prior_paths), 4532)
        self.assertTrue(set(self.original["sources"]) <= prior_paths)
        identities = {}
        for name in sorted(prior_paths):
            selected = physical_retained.get(name, HERE + "retained/" + name if name in retained else name)
            source = self.source / selected
            raw, before = self.api.physical(source)
            if name in self.original["sources"]:
                self.assertEqual(self.author.pin(raw), self.original["sources"][name])
            target = previous / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
            target.chmod(stat.S_IMODE(source.stat().st_mode))
            copied, after = self.api.physical(target)
            self.assertEqual(copied, raw)
            identities[name] = (selected, before, after)
        # Keep the complete bytes in independent owned files while the original
        # controls allocate their own snapshots. Recheck both physical identities
        # and every copied byte afterward without a second in-memory source tree.
        del raw, copied
        original = module("unchanged_registry_v1_controls",
                          previous / "authoring/current_registry_source_v1/source_controls.py")
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(original.CurrentServiceSourceControls)
        self.assertEqual(suite.countTestCases(), 16)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        self.assertEqual(result.testsRun, 16)
        self.assertTrue(result.wasSuccessful())
        self.assertFalse(result.skipped or result.expectedFailures or result.unexpectedSuccesses)
        for name, (selected, before, after) in identities.items():
            current, current_identity = self.api.physical(self.source / selected)
            copied, copy_identity = self.api.physical(previous / name)
            self.assertEqual(current_identity, before)
            self.assertEqual(copy_identity, after)
            self.assertEqual(current, copied)
        capture.recheck()

    def test_each_added_component_input_retains_its_complete_reviewed_bytes(self):
        for name in self.reviewed["files"]:
            with self.subTest(path=name), self.changed(name, (self.source / name).read_bytes() + b"\n"):
                self.rejects()


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(CurrentServiceSourceControls)
    expected = suite.countTestCases()
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    complete = expected == 18 and result.testsRun == expected
    clean = not (result.errors or result.failures or result.skipped
                 or result.expectedFailures or result.unexpectedSuccesses)
    raise SystemExit(0 if complete and clean and result.wasSuccessful() else 1)
