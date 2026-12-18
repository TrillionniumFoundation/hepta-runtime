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
HERE = "authoring/current_service_source_a205_v11/"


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
        # Every file is an independent ordinary copy. An explicit temporary
        # parent permits the complete fixture and predecessor to fit available
        # storage without an additional outer duplicate of the whole source.
        parent = Path(os.environ.get("HIA_SOURCE_CONTROL_TEMP_ROOT", str(ROOT.parent.parent)))
        assert parent.is_absolute() and parent.resolve(strict=True) == parent and parent.is_dir()
        cls.temporary = tempfile.TemporaryDirectory(prefix="current-service-source-", dir=parent)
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
        self.assertEqual(result["predecessor_source_count"], 3562)
        self.assertEqual(result["current_source_count"], self.reviewed["current_source_count"])
        for name in ("source_registration", "current_layout", "current_catalog_validator"):
            self.assertEqual(current[name], self.original[name])
        for name in self.author.FALSE_FLAGS:
            self.assertIs(result[name], False)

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

    def test_actual_helper_profile_keeps_original_qualification_subject(self):
        name = "native/current_service_helper_03b2e88c_g3.json"
        profile = self.api.decode((self.source / name).read_bytes())
        binding = self.api.decode((self.source / self.author.BINDING).read_bytes())
        self.assertIn(name, binding["sources"])
        self.assertEqual(profile["qualification_runtime_source"], {
            "commit": "bac6140772c2ac66360c20d4833d329631808400",
            "tree": "d04c96a61cb7d55b09ce5aad879c8be7311e2b61"})
        self.assertEqual(profile["compiler"]["source"], {
            "commit": "03b2e88c5c4b512d72331cc9870909ef59ea5556",
            "tree": "fba47fd1fb257411a68c8f3f0ae3f29716151ae4"})
        self.assertEqual(profile["qualification_evidence"], {
            "bytes": 113181,
            "sha256": "81ca3ff8200962195787c3711626e3f99a6227faee99a7112c14cb3bcb065174"})
        self.assertEqual(len(profile["construction_inputs"]), 38)
        drift = {}
        for path, expected in profile["construction_inputs"].items():
            candidates = [self.source / path, self.source / HERE / "retained" / path,
                self.source / "authoring/current_service_source_a205_v8/retained" / path,
                self.source / "authoring/current_service_source_a205_v7/retained" / path]
            originals = [candidate for candidate in candidates if candidate.is_file()
                         and self.author.pin(candidate.read_bytes()) == expected]
            self.assertTrue(originals, path)
            current = self.author.pin((self.source / path).read_bytes())
            if current != expected:
                drift[path] = current
        self.assertEqual(drift, {'scripts/public_current_build_custody.py': {'bytes': 11559, 'sha256': '5987520108b25ec3aa80da9f7ace2e3d60b15f98d8628d9ae6d0c25e4bb06e4f'}, 'scripts/public_current_service_helper_images_g3.py': {'bytes': 30178, 'sha256': 'e48bfaf6908fda5d2fb836d7d27ff11a9ab5b7de945dd8012af9be1dcf31bf05'}})
        original_image = self.source / "authoring/current_service_source_a205_v8/retained/scripts/public_current_service_helper_images_g3.py"
        self.assertEqual(profile["image_admission_source"], self.author.pin(original_image.read_bytes()))
        self.assertNotEqual(profile["image_admission_source"],
            self.author.pin((self.source / "scripts/public_current_service_helper_images_g3.py").read_bytes()))
        self.assertEqual(profile["qualification"]["policy_cases"], 328)
        self.assertEqual(profile["qualification"]["observation_cases"], 490)
        self.assertEqual(profile["qualification"]["admission_controls"], 36)
        self.assertEqual(profile["qualification"]["original_differentials"], 12)
        self.assertEqual(profile["qualification"]["invalid_requests"], 4)
        self.assertEqual(profile["qualification"]["original_stage_deadlines_seconds"], [600, 600])
        self.assertEqual(set(profile["original"]["images"]), set(profile["current"]["images"]))
        self.assertEqual(len(profile["current"]["images"]), 8)
        self.assertEqual(profile["scope"]["component"], "linux-service-status-helper")
        for key in ("public_route_qualified", "generic_ssh_transport_qualified", "darwin_qualified", "whole_public_graph_current"):
            self.assertIs(profile["scope"][key], False)

    def test_original_profile_reader_refuses_new_custody_before_requalification(self):
        # This is the complete original v2 reader, with only compiler lineage
        # synthetic. Restore its original source before exercising its unchanged
        # construction-input refusal and original-byte positive control.
        selected = "native/current_service_helper_03b2e88c_g3.json"
        custody_name = "scripts/public_current_build_custody.py"
        image_name = "scripts/public_current_service_helper_images_g3.py"
        profile = self.api.decode((self.source / selected).read_bytes())
        binding = self.api.decode((self.source / self.author.BINDING).read_bytes())
        owner = types.SimpleNamespace(binding=copy.deepcopy(binding), _recheck=lambda: None)
        image = (self.source / "authoring/current_service_source_a205_v8/retained" / image_name).read_bytes()
        custody = (self.source / "authoring/current_service_source_a205_v7/retained" / custody_name).read_bytes()
        self.assertEqual(self.author.pin(image), profile["image_admission_source"])
        self.assertEqual(self.author.pin(custody), profile["construction_inputs"][custody_name])
        self.assertNotEqual(binding["sources"][custody_name], profile["construction_inputs"][custody_name])
        with self.changed(image_name, image):
            owner.binding["sources"][image_name] = self.author.pin(image)
            with patch.object(sys, "path", [str(self.source / "scripts"), *sys.path]):
                images = module("actual_historical_helper_profile_reader", self.source / image_name)
            with patch.object(images, "compiler_identity", return_value=profile["compiler"]):
                with self.assertRaisesRegex(ValueError, "current helper original construction input differs"):
                    images.load_profile(self.source, owner, selected)
                with self.changed(custody_name, custody):
                    owner.binding["sources"][custody_name] = self.author.pin(custody)
                    admitted, identity = images.load_profile(self.source, owner, selected)
                    self.assertEqual(admitted, profile)
                    self.assertEqual(identity, {"path": selected,
                        **self.author.pin((self.source / selected).read_bytes())})

    def test_new_helper_profile_schema_requires_fresh_qualification(self):
        selected = "native/current_service_helper_03b2e88c_g3.json"
        profile = self.api.decode((self.source / selected).read_bytes())
        self.assertEqual(profile["schema"], "hepta.runtime.current-service-helper-image-profile.v2")
        binding = self.api.decode((self.source / self.author.BINDING).read_bytes())
        owner = types.SimpleNamespace(binding=binding, _recheck=lambda: None)
        with patch.object(sys, "path", [str(self.source / "scripts"), *sys.path]):
            images = module("actual_current_helper_profile_reader",
                self.source / "scripts/public_current_service_helper_images_g3.py")
        self.assertEqual(images.PROFILE_SCHEMA, "hepta.runtime.current-service-helper-image-profile.v3")
        with self.assertRaisesRegex(ValueError, "qualified current helper compiler or scope differs"):
            images.load_profile(self.source, owner, selected)


    def test_new_profile_preserves_actual_66_subject_and_all_construction_inputs(self):
        name = "native/current_service_helper_03b2e88c_g3_content_v3.json"
        raw = (self.source / name).read_bytes()
        profile = self.api.decode(raw)
        binding = self.api.decode((self.source / self.author.BINDING).read_bytes())
        expected = {"bytes": 17685, "sha256": "db333b3da403530f274c4b94ab846591933715b6291c31cd01d660c793dfeab2"}
        self.assertEqual(self.author.pin(raw), expected)
        self.assertEqual(binding["sources"][name], expected)
        self.assertEqual(profile["schema"], "hepta.runtime.current-service-helper-image-profile.v3")
        self.assertEqual(profile["compiler"]["schema"], "hepta.runtime.current-helper-compiler-lineage.v3")
        self.assertEqual(profile["qualification_runtime_source"], {
            "commit": "66dfd91b9447e1a858a914790bc7e2389d76ecd0",
            "tree": "996e2ff8097421c20ffd885817b0035605c4b7b5"})
        self.assertEqual(profile["qualification_evidence"], {
            "bytes": 114828, "sha256": "f49fdb1cdb62a64120f1face8123f561f39dc37549e38b7bf8821fbfcde42c60"})
        self.assertEqual(len(profile["construction_inputs"]), 38)
        for path, expected in profile["construction_inputs"].items():
            self.assertEqual(self.author.pin((self.source / path).read_bytes()), expected, path)
            self.assertEqual(binding["sources"][path], expected, path)
        self.assertEqual(profile["image_admission_source"],
            self.author.pin((self.source / "scripts/public_current_service_helper_images_g3.py").read_bytes()))
        self.assertEqual(profile["qualification"], {
            "policy_cases": 328, "observation_cases": 490, "admission_controls": 36,
            "original_differentials": 12, "invalid_requests": 4,
            "cancellation_and_output_owner_close_reap": True,
            "original_native_qualification_bodies_executed": True,
            "original_stage_deadlines_seconds": [600, 600]})
        self.assertEqual(len(profile["current"]["images"]), 8)
        for key in ("public_route_qualified", "generic_ssh_transport_qualified", "darwin_qualified", "whole_public_graph_current"):
            self.assertIs(profile["scope"][key], False)

    def test_actual_v3_reader_admits_exact_bound_profile_and_refuses_unbound_or_changed_bytes(self):
        selected = "native/current_service_helper_03b2e88c_g3_content_v3.json"
        raw = (self.source / selected).read_bytes()
        profile = self.api.decode(raw)
        binding = self.api.decode((self.source / self.author.BINDING).read_bytes())
        owner = types.SimpleNamespace(binding=copy.deepcopy(binding), _recheck=lambda: None)
        with patch.object(sys, "path", [str(self.source / "scripts"), *sys.path]):
            images = module("actual_v3_source_bound_profile_reader",
                self.source / "scripts/public_current_service_helper_images_g3.py")
        # The compiler lineage is synthetic here. All original profile source,
        # construction input, lifecycle and qualification guards execute.
        with patch.object(images, "compiler_identity", return_value=profile["compiler"]):
            self.assertEqual(images.load_profile(self.source, owner, selected),
                (profile, {"path": selected, **self.author.pin(raw)}))
            del owner.binding["sources"][selected]
            with self.assertRaisesRegex(ValueError, "not source-bound"):
                images.load_profile(self.source, owner, selected)
            owner.binding = copy.deepcopy(binding)
            with self.changed(selected, raw + b"\n"):
                with self.assertRaisesRegex(ValueError, "profile source differs"):
                    images.load_profile(self.source, owner, selected)

    def test_v3_semantic_mutations_are_refused_after_rehashed_profile_selection(self):
        selected = "native/current_service_helper_03b2e88c_g3_content_v3.json"
        profile = self.api.decode((self.source / selected).read_bytes())
        binding = self.api.decode((self.source / self.author.BINDING).read_bytes())
        with patch.object(sys, "path", [str(self.source / "scripts"), *sys.path]):
            images = module("actual_v3_profile_semantic_refusals",
                self.source / "scripts/public_current_service_helper_images_g3.py")
        for case in ("policy_count", "missing_original_observation", "cancelled_child_live", "scope"):
            value = copy.deepcopy(profile)
            if case == "policy_count":
                value["qualification_results"]["policy"]["cases"] = 327
            elif case == "missing_original_observation":
                value["qualification_results"]["observation"]["exact_original_observations"] = 489
            elif case == "cancelled_child_live":
                value["qualification_results"]["actual"]["cancellation"]["original_child_gone"] = False
            else:
                value["scope"]["public_route_qualified"] = True
            mutated = self.api.encode(value)
            owner = types.SimpleNamespace(binding=copy.deepcopy(binding), _recheck=lambda: None)
            owner.binding["sources"][selected] = self.author.pin(mutated)
            with self.subTest(case=case), self.changed(selected, mutated), \
                 patch.object(images, "compiler_identity", return_value=profile["compiler"]):
                with self.assertRaises(ValueError):
                    images.load_profile(self.source, owner, selected)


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
        self.assertEqual(set(after) - set(before), {self.author.PROFILE})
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
        selected = "scripts/public_current_full_catalog_g3.py"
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


    def test_same_byte_inode_replacement_after_actual_owner_admission_is_refused(self):
        api = self.author.api_at(self.source)
        original_module = api.module
        selected = "scripts/public_current_full_catalog_g3.py"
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
                    replacement = self.base / "same-byte-inode-after-owner.md"
                    replacement.write_bytes(raw)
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


    def test_complete_3562_source_predecessor_replays_unchanged_v10_author(self):
        previous = self.base / "complete-predecessor-3562"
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
        original_author = "authoring/current_service_source_a205_v10/integrate_source.py"
        prior = module("unchanged_3562_source_predecessor", previous / original_author)
        result = prior.generate(previous)
        self.assertEqual(result["predecessor_source_count"], 3528)
        self.assertEqual(result["current_source_count"], 3562)
        self.assertEqual((previous / prior.BINDING).read_bytes(), retained[self.author.BINDING])
        self.assertEqual((previous / prior.MAP).read_bytes(), retained[self.author.MAP])
        self.assertEqual((previous / prior.PREPARE).read_bytes(), retained[self.author.PREPARE])
        for name in prior.FALSE_FLAGS:
            self.assertIs(result[name], False)
        capture.recheck()


    def test_original_executable_qualifier_modes_are_preserved(self):
        name = "authoring/worker_terminal_failure_v1/qualify_worker.py"
        for selected in (name, "authoring/current_service_source_a205_v3/retained/" + name):
            with self.subTest(path=selected):
                self.assertEqual(stat.S_IMODE((self.source / selected).stat().st_mode), 0o755)
                with self.changed(selected, mode=0o644):
                    self.rejects()


    def test_explicit_requalified_origin_preserves_old_profile_and_binds_new_full_profile(self):
        old_name = "native/public_hia_service_compiler_03b2_v2.json"
        new_name = "native/public_hia_service_compiler_03b2_requalified_origin_v2.json"
        old_raw, new_raw = (self.source / old_name).read_bytes(), (self.source / new_name).read_bytes()
        self.assertEqual(self.author.pin(old_raw), {
            "bytes": 1480, "sha256": "316d7803f674be7a330d831b19d40eb9dacb317b3e3e2d26e178f789b7aa4a84"})
        self.assertEqual(self.author.pin(new_raw), {
            "bytes": 1524, "sha256": "9e438906cb4ac934b1682824da88c109f4a00cbb8835b0ba61d0c542a91c2cf2"})
        binding = self.api.decode((self.source / self.author.BINDING).read_bytes())
        self.assertEqual(binding["sources"][old_name], self.author.pin(old_raw))
        self.assertEqual(binding["sources"][new_name], self.author.pin(new_raw))
        old, new = self.api.decode(old_raw), self.api.decode(new_raw)
        for field in ("source_commit", "source_tree", "schema", "mode", "compiler",
                      "source_capacity", "workspace_capacity", "output_capacity", "compile_entry"):
            self.assertEqual(new[field], old[field], field)
        self.assertEqual(new["cold"]["budgets"], {"wall_seconds": 180, "cleanup_seconds": 3})
        self.assertNotEqual(new["cold"]["report"], old["cold"]["report"])
        self.assertNotEqual(new["cold"]["qualification"], old["cold"]["qualification"])
        self.assertNotEqual(new["baseline"], old["baseline"])
        self.assertNotEqual(new["generations"], old["generations"])
        origin = "/home/qq/hia-root-a205-cold/requalified-origin-03b2-a205-v2/"
        self.assertEqual(new["cold"]["report"]["path"], origin + "cold.json")
        self.assertEqual(new["baseline"]["path"], origin + "modular-chain/chain.json")
        self.assertEqual(new["generations"]["path"], origin + "recursive-bool-generations/chain.json")
        self.assertEqual(new["cold"]["report"]["sha256"],
                         "6a6f8609798e4ce2c7947dbc93a3412bb5890e1107ca22c85b44ec5cf93f7408")
        self.assertEqual(new["baseline"]["sha256"],
                         "4528d8ec64d832ccc69429c3d070055f752820bc28baf738c14e613b80f45caf")
        self.assertEqual(new["generations"]["sha256"],
                         "2dd7e2b5ea29bafb2dd2367d5901bf8006b2b94c8c471c0d7434155093f546ff")
        for flag in self.author.FALSE_FLAGS:
            self.assertIs(self.verified[flag], False)

    def test_requalified_origin_cannot_be_relabelled_as_the_old_cold_origin(self):
        name = "native/public_hia_service_compiler_03b2_requalified_origin_v2.json"
        old = self.api.decode((self.source / "native/public_hia_service_compiler_03b2_v2.json").read_bytes())
        current = self.api.decode((self.source / name).read_bytes())
        for field in ("cold", "baseline", "generations"):
            value = copy.deepcopy(current)
            value[field] = old[field]
            self.assertNotEqual(value, current)
            with self.subTest(field=field), self.changed(name, self.api.encode(value)):
                self.rejects()


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(CurrentServiceSourceControls)
    expected = suite.countTestCases()
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    complete = expected == 24 and result.testsRun == expected
    clean = not (result.errors or result.failures or result.skipped
                 or result.expectedFailures or result.unexpectedSuccesses)
    raise SystemExit(0 if complete and clean and result.wasSuccessful() else 1)
