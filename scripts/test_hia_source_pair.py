#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Source-pair refusal controls; synthetic observations grant no qualification."""
from copy import deepcopy
import json
import re
from pathlib import Path
import sys
import tempfile
import types
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_hia_source_pair import ROOT, PAIR, read_pair, validate_worker_identity


class SourcePairControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-source-pair-")
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name) / "pair.json"
        self.pair = json.loads((ROOT / PAIR).read_bytes())

    def write(self, value):
        self.path.write_text(json.dumps(value))
        return self.path

    def test_current_manifest_keeps_exact_source_and_default_owner_scope(self):
        selected = read_pair(ROOT / PAIR)
        self.assertEqual(selected, self.pair)
        self.assertEqual(validate_worker_identity(json.dumps(selected["default_worker_installation"]),
                                                 selected), selected["default_worker_installation"])

    def test_missing_or_cross_catalog_worker_identity_is_refused(self):
        for field in ("worker_sha256", "backend_sha256", "catalog_sha256"):
            value = deepcopy(self.pair["default_worker_installation"])
            value.pop(field)
            with self.subTest(missing=field), self.assertRaises(ValueError):
                validate_worker_identity(json.dumps(value), self.pair)
            value[field] = "0" * 64
            with self.subTest(changed=field), self.assertRaises(ValueError):
                validate_worker_identity(json.dumps(value), self.pair)
        optional = {**self.pair["default_worker_installation"], "native_helpers_sha256": "f" * 64}
        with self.assertRaises(ValueError):
            validate_worker_identity(json.dumps(optional), self.pair)

    def test_ambiguous_or_relaxed_source_and_scope_are_refused(self):
        mutations = (("hepta_source_sha", "main"), ("hepta_source_sha", "A" * 40),
                     ("hepta_repository", "another/repository"), ("tool_count", True),
                     ("catalog_bytes", True), ("catalog_bytes", 0),
                     ("production_activated", True), ("production_activated", 0),
                     ("selfhost_support_sha256", None), ("language_registry_sha256", "f" * 63))
        for field, wrong in mutations:
            value = deepcopy(self.pair)
            value[field] = wrong
            with self.subTest(field=field, wrong=wrong), self.assertRaises(ValueError):
                read_pair(self.write(value))
        value = deepcopy(self.pair)
        value["default_worker_installation"]["catalog_sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            read_pair(self.write(value))

    def test_duplicate_members_and_non_json_constants_are_refused(self):
        self.path.write_text('{"schema":"one","schema":"two"}')
        with self.assertRaisesRegex(ValueError, "duplicate"):
            read_pair(self.path)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            validate_worker_identity('{"worker_sha256":"a","worker_sha256":"b"}', self.pair)
        with self.assertRaisesRegex(ValueError, "non-JSON"):
            validate_worker_identity('{"worker_sha256":NaN}', self.pair)

    def assert_worker_source_bindings(self, runtime_root):
        pair = read_pair(runtime_root / PAIR)
        core = pair["hepta_source_sha"]
        release = json.loads((runtime_root / "deploy/contracts/hia-release-pair.json").read_bytes())
        self.assertEqual(release["core"]["repository"], pair["hepta_repository"])
        self.assertEqual(release["core"]["commit"], core)
        profile_path = runtime_root / "hia/authoring/worker_terminal_failure_v1/source_profiles.py"
        profiles = types.ModuleType("_worker_source_pair_controls")
        profiles.__file__ = str(profile_path)
        exec(compile(profile_path.read_bytes(), str(profile_path), "exec"), profiles.__dict__)
        for name in (profiles.CURRENT, profiles.SYSTEM_MANAGER,
                     profiles.SYSTEM_MANAGER_SUDO_N, profiles.SYSTEM_MANAGER_INSTALLED):
            self.assertEqual(profiles.selected(name)["core"], core, name)
        for name, count in (("hia-worker-terminal-native.yml", 2),
                            ("hia-worker-installed-manager.yml", 1)):
            workflow = (runtime_root / ".github/workflows" / name).read_text()
            refs = re.findall(
                r"(?m)^[ \t]+repository: TrillionniumFoundation/Hepta\n"
                r"[ \t]+ref: ([0-9a-f]{40})[ \t]*$", workflow)
            self.assertEqual(refs, [core] * count, name)
            if name == "hia-worker-installed-manager.yml":
                expected = re.findall(r"(?m)^[ \t]+EXPECTED_CORE: ([0-9a-f]{40})[ \t]*$", workflow)
                self.assertEqual(expected, [core], name + " installation input")

    def test_worker_profiles_and_both_original_workflows_share_the_selected_pair(self):
        self.assert_worker_source_bindings(ROOT)

    def test_worker_binding_drift_cannot_relabel_a_different_source_as_current(self):
        names = (
            PAIR.as_posix(),
            "deploy/contracts/hia-release-pair.json",
            "hia/authoring/worker_terminal_failure_v1/source_profiles.py",
            ".github/workflows/hia-worker-terminal-native.yml",
            ".github/workflows/hia-worker-installed-manager.yml",
        )
        originals = {name: (ROOT / name).read_bytes() for name in names}
        core = self.pair["hepta_source_sha"]
        for mutation in ("pair", "release", "current-profile", "installed-profile",
                         "ordinary-workflow", "installed-workflow", "installed-environment",
                         "self-repinned-dependents"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory(
                    prefix="hia-worker-pair-drift-") as directory:
                root = Path(directory)
                changed = dict(originals)
                if mutation == "pair":
                    value = json.loads(changed[names[0]])
                    value["hepta_source_sha"] = "0" * 40
                    changed[names[0]] = json.dumps(value).encode()
                if mutation in ("release", "self-repinned-dependents"):
                    value = json.loads(changed[names[1]])
                    value["core"]["commit"] = "0" * 40
                    changed[names[1]] = json.dumps(value).encode()
                if mutation in ("current-profile", "self-repinned-dependents"):
                    self.assertEqual(changed[names[2]].count(core.encode()), 1)
                    changed[names[2]] = changed[names[2]].replace(core.encode(), b"0" * 40)
                if mutation == "installed-profile":
                    changed[names[2]] += (
                        '\nSOURCE_PROFILES[SYSTEM_MANAGER_INSTALLED]["core"] = "' +
                        "0" * 40 + '"\n').encode()
                for name, selected in ((names[3], "ordinary-workflow"),
                                       (names[4], "installed-workflow")):
                    if mutation in (selected, "self-repinned-dependents"):
                        changed[name] = changed[name].replace(
                            ("ref: " + core).encode(), ("ref: " + "0" * 40).encode(), 1)
                if mutation == "installed-environment":
                    changed[names[4]] = changed[names[4]].replace(
                        ("EXPECTED_CORE: " + core).encode(), ("EXPECTED_CORE: " + "0" * 40).encode(), 1)
                for name, raw in changed.items():
                    path = root / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(raw)
                with self.assertRaises(AssertionError):
                    self.assert_worker_source_bindings(root)

    def assert_all_current_product_workflow_sources(self, runtime_root):
        core = read_pair(runtime_root / PAIR)["hepta_source_sha"]
        workflows = runtime_root / ".github/workflows"
        for name in ("hia-common-native-integration.yml",
                     "hia-explicit-product-integration.yml",
                     "hia-arm64-retained-subjects.yml"):
            raw = (workflows / name).read_text()
            self.assertEqual(re.findall(
                r"(?m)^  HEPTA_SOURCE_SHA: '([0-9a-f]{40})'$", raw), [core], name)
        audited = (workflows / "hia-audited-candidate-integration.yml").read_text()
        self.assertEqual(re.findall(
            r"(?m)^  HEPTA_SOURCE_SHA: \$\{\{ inputs\.hepta_source_sha \|\| '([0-9a-f]{40})' \}\}$",
            audited), [core], "audited current fallback")
        self.assertIn("      hepta_source_sha:\n", audited)
        self.assertIn("        required: true\n        type: string\n", audited)
        for name in ("hia-source-pair-integration.yml", "hia-ubuntu2204-source-pair.yml"):
            raw = (workflows / name).read_text()
            self.assertEqual(re.findall(
                r"(?m)^      hepta_source_sha: '([0-9a-f]{40})'$", raw), [core], name)
        for name, count in (("hia-worker-connected-v2.yml", 1),
                            ("hia-worker-terminal-native.yml", 2),
                            ("hia-worker-installed-manager.yml", 1)):
            raw = (workflows / name).read_text()
            self.assertEqual(re.findall(
                r"(?m)^[ \t]+repository: TrillionniumFoundation/Hepta\n"
                r"[ \t]+ref: ([0-9a-f]{40})[ \t]*$", raw), [core] * count, name)
            if name == "hia-worker-installed-manager.yml":
                self.assertEqual(re.findall(
                    r"(?m)^[ \t]+EXPECTED_CORE: ([0-9a-f]{40})[ \t]*$", raw),
                    [core], name + " expected input")

    def test_all_current_product_workflows_select_the_tracked_source_pair(self):
        self.assert_worker_source_bindings(ROOT)
        self.assert_all_current_product_workflow_sources(ROOT)

    def test_current_product_workflow_drift_cannot_select_another_core(self):
        workflows = (
            "hia-audited-candidate-integration.yml", "hia-common-native-integration.yml",
            "hia-explicit-product-integration.yml", "hia-source-pair-integration.yml",
            "hia-ubuntu2204-source-pair.yml", "hia-arm64-retained-subjects.yml",
            "hia-worker-connected-v2.yml", "hia-worker-installed-manager.yml",
            "hia-worker-terminal-native.yml",
        )
        names = [PAIR.as_posix()] + [".github/workflows/" + name for name in workflows]
        originals = {name: (ROOT / name).read_bytes() for name in names}
        core = self.pair["hepta_source_sha"]
        cases = [(name, "core") for name in names]
        cases += [(".github/workflows/hia-audited-candidate-integration.yml", "bypass"),
                  (".github/workflows/hia-worker-connected-v2.yml", "duplicate")]
        for name, mutation in cases:
            with self.subTest(path=name, mutation=mutation), tempfile.TemporaryDirectory(
                    prefix="hia-current-workflow-pair-drift-") as directory:
                root = Path(directory)
                changed = dict(originals)
                if mutation == "core":
                    self.assertIn(core.encode(), changed[name])
                    changed[name] = changed[name].replace(core.encode(), b"0" * 40, 1)
                elif mutation == "bypass":
                    before = ("inputs.hepta_source_sha || '" + core + "'").encode()
                    self.assertEqual(changed[name].count(before), 1)
                    changed[name] = changed[name].replace(before, b"inputs.unreviewed_core", 1)
                else:
                    binding = ("          repository: TrillionniumFoundation/Hepta\n"
                               "          ref: " + core + "\n").encode()
                    self.assertEqual(changed[name].count(binding), 1)
                    changed[name] += b"\n" + binding
                for relative, raw in changed.items():
                    target = root / relative
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(raw)
                with self.assertRaises(AssertionError):
                    self.assert_all_current_product_workflow_sources(root)



if __name__ == "__main__":
    unittest.main()
