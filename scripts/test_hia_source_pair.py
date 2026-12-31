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

    def _current_workflow_job(self, raw, name):
        bodies = raw.split("\njobs:\n")
        self.assertEqual(len(bodies), 2, "one workflow jobs mapping")
        matches = re.findall(
            r"(?ms)^  " + re.escape(name) + r":\n.*?(?=^  [A-Za-z0-9_-]+:\n|\Z)",
            bodies[1])
        self.assertEqual(len(matches), 1, "one workflow job: " + name)
        return matches[0]

    def _current_workflow_step(self, job, name):
        matches = re.findall(
            r"(?ms)^      - name: " + re.escape(name) + r"\n.*?(?=^      - |\Z)", job)
        self.assertEqual(len(matches), 1, "one workflow step: " + name)
        return matches[0]

    def assert_manifest_workflow_source(self, raw, job_name, stage, *, explicit=False):
        import shlex

        job = self._current_workflow_job(raw, job_name)
        selector = self._current_workflow_step(
            job, "Select exact Hepta commit from the Runtime manifest")
        checkout = self._current_workflow_step(job, "Checkout the frozen Hepta candidate")
        runtime_checkout = self._current_workflow_step(job, "Checkout exact Runtime candidate")
        self.assertLess(job.index(runtime_checkout), job.index(selector))
        self.assertLess(job.index(selector), job.index(checkout))
        self.assertEqual(re.findall(r"(?m)^        id: pair$", job), ["        id: pair"])
        self.assertIn("        id: pair\n", selector)
        run = selector.split("        run: |\n")
        self.assertEqual(len(run), 2)
        commands = [line.strip() for line in run[1].replace("\\\n", "").splitlines()
                    if line.strip()]
        self.assertEqual(commands[0], "set -euo pipefail")
        self.assertEqual(len(commands), 2, "the selector has one original source command")
        expected = ["python3", "-I", "-B", "scripts/hia_current_module_core_ci.py", "source",
                    "--pair", "config/hia-source-pair.json", "--github-env"]
        if explicit:
            expected += ["--hepta-source-sha", "$HIA_REQUESTED_HEPTA_SOURCE"]
            self.assertIn('--hepta-source-sha "$HIA_REQUESTED_HEPTA_SOURCE"', commands[1])
            self.assertEqual(re.findall(
                r"(?m)^          HIA_REQUESTED_HEPTA_SOURCE: (.*)$", selector),
                ["$" + "{{ inputs.hepta_source_sha }}"])
        else:
            self.assertNotIn("HIA_REQUESTED_HEPTA_SOURCE", selector)
        expected += ["--output", "$RUNNER_TEMP/" + stage + "/source-pair-selection.json"]
        self.assertEqual(shlex.split(commands[1]), expected)
        self.assertIn('"$RUNNER_TEMP/' + stage + '/source-pair-selection.json"', commands[1])
        selected_ref = "$" + "{{ steps.pair.outputs.hepta_source_sha }}"
        self.assertEqual(re.findall(
            r"(?m)^          repository: TrillionniumFoundation/Hepta\n"
            r"          ref: (.+)$", job), [selected_ref])
        self.assertIn("          ref: " + selected_ref + "\n", checkout)
        self.assertNotRegex(raw, r"(?m)^  HEPTA_SOURCE_SHA:")
        self.assertNotRegex(job, r"(?m)^[ \t]+HEPTA_SOURCE_SHA:")
        return job

    def assert_all_current_product_workflow_sources(self, runtime_root):
        core = read_pair(runtime_root / PAIR)["hepta_source_sha"]
        workflows = runtime_root / ".github/workflows"
        for name, job, stage in (
                ("hia-common-native-integration.yml", "common-native", "hia-common-stage"),
                ("hia-explicit-product-integration.yml", "product-integration", "hia-consumer-stage")):
            self.assert_manifest_workflow_source((workflows / name).read_text(), job, stage)
        audited = (workflows / "hia-audited-candidate-integration.yml").read_text()
        common = self.assert_manifest_workflow_source(
            audited, "common-native", "hia-common-stage", explicit=True)
        self.assertIn("      hepta_source_sha:\n", audited)
        self.assertIn("        required: false\n        type: string\n", audited)
        selected_ref = "$" + "{{ steps.pair.outputs.hepta_source_sha }}"
        self.assertIn("    outputs:\n      hepta_source_sha: " + selected_ref + "\n", common,
                      "audited selection must cross the job output boundary")
        self.assertEqual(re.findall(r"(?m)^      hepta_source_sha: (.*)$", common), [selected_ref])
        aggregate = self._current_workflow_job(audited, "both-original-routes")
        self.assertEqual(re.findall(r"(?m)^    needs: (.*)$", aggregate), ["common-native"])
        verify = self._current_workflow_step(
            aggregate, "Admit the complete same-source profile inventory")
        self.assertEqual(re.findall(r"(?m)^          HEPTA_SOURCE_SHA: (.*)$", verify),
                         ["$" + "{{ needs.common-native.outputs.hepta_source_sha }}"],
                         "the aggregate must consume the actual producing job output")
        self.assertIn("scripts/hia_audited_group_gate.py verify", verify)
        self.assertIn('--runtime-sha "$RUNTIME_SOURCE_SHA" --hepta-sha "$HEPTA_SOURCE_SHA"', verify)
        self.assertIn('--run-id "$GITHUB_RUN_ID" --attempt "$GITHUB_RUN_ATTEMPT"', verify)
        wrapper = self._current_workflow_job(
            (workflows / "hia-source-pair-integration.yml").read_text(), "source-pair")
        self.assertEqual(re.findall(r"(?m)^    uses: (.*)$", wrapper),
                         ["./.github/workflows/hia-audited-candidate-integration.yml"])
        self.assertNotRegex(wrapper, r"(?m)^    with:")
        self.assertNotIn("hepta_source_sha", wrapper)
        retained = (workflows / "hia-arm64-retained-subjects.yml").read_text()
        self.assertEqual(re.findall(
            r"(?m)^  HEPTA_SOURCE_SHA: '([0-9a-f]{40})'$", retained), [core])
        ubuntu = (workflows / "hia-ubuntu2204-source-pair.yml").read_text()
        self.assertEqual(re.findall(
            r"(?m)^      hepta_source_sha: '([0-9a-f]{40})'$", ubuntu), [core])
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

    def _current_source_selector(self):
        path = ROOT / "scripts/hia_current_module_core_ci.py"
        module = types.ModuleType("_current_source_selection_controls")
        module.__file__ = str(path)
        exec(compile(path.read_bytes(), str(path), "exec"), module.__dict__)
        return module

    def test_all_current_product_workflows_select_the_tracked_source_pair(self):
        from contextlib import redirect_stdout
        import io
        import os
        from unittest.mock import patch

        selector = self._current_source_selector()
        core = self.pair["hepta_source_sha"]
        other = ("0" if core != "0" * 40 else "1") * 40
        for index, supplied in enumerate((None, "", core, other)):
            with self.subTest(supplied=supplied):
                explicit = supplied not in (None, "")
                selected = supplied if explicit else core
                result = selector.select_source(ROOT / PAIR, hepta_source_sha=supplied)
                self.assertEqual(result["hepta_source_sha"], selected)
                self.assertEqual(result["manifest_hepta_source_sha"], core)
                self.assertEqual(result["selection_source"],
                                 "explicit_argument" if explicit else "runtime_manifest")
                self.assertIs(result["default_source_pair_selected"], not explicit)
                self.assertIs(result["qualification_inherited"], False)
                directory = Path(self.temporary.name) / ("export-" + str(index))
                directory.mkdir()
                environment = directory / "github-env"
                outputs = directory / "github-output"
                report = directory / "selection.json"
                argv = ["source", "--pair", str(ROOT / PAIR), "--github-env",
                        "--output", str(report)]
                if supplied is not None:
                    argv += ["--hepta-source-sha", supplied]
                with patch.dict(os.environ, {"GITHUB_ENV": str(environment),
                                             "GITHUB_OUTPUT": str(outputs)}), redirect_stdout(io.StringIO()) as stdout:
                    self.assertEqual(selector.main(argv), 0)
                self.assertEqual(json.loads(stdout.getvalue()), result)
                self.assertEqual(json.loads(report.read_bytes()), result)
                self.assertEqual(environment.read_text(), "HEPTA_SOURCE_SHA=" + selected + "\n")
                self.assertEqual(outputs.read_text(), "hepta_source_sha=" + selected + "\n")
        self.assert_worker_source_bindings(ROOT)
        self.assert_all_current_product_workflow_sources(ROOT)

    def test_current_product_workflow_drift_cannot_select_another_core(self):
        from contextlib import redirect_stdout
        import io
        import os
        from unittest.mock import patch

        selector = self._current_source_selector()
        for supplied in ("main", "A" * 40, " " + "0" * 40, "0" * 39, True, 0, []):
            with self.subTest(invalid_selector=supplied), self.assertRaises(ValueError):
                selector.select_source(ROOT / PAIR, hepta_source_sha=supplied)
        environment = Path(self.temporary.name) / "refused-env"
        outputs = Path(self.temporary.name) / "refused-output"
        result = Path(self.temporary.name) / "refused-selection.json"
        environment.write_text("unchanged-env\n")
        outputs.write_text("unchanged-output\n")
        with patch.dict(os.environ, {"GITHUB_ENV": str(environment),
                                     "GITHUB_OUTPUT": str(outputs)}), redirect_stdout(io.StringIO()):
            with self.assertRaises(ValueError):
                selector.main(["source", "--pair", str(ROOT / PAIR), "--github-env",
                               "--hepta-source-sha", "main", "--output", str(result)])
        self.assertFalse(result.exists())
        self.assertEqual(environment.read_text(), "unchanged-env\n")
        self.assertEqual(outputs.read_text(), "unchanged-output\n")
        invalid_pair = deepcopy(self.pair)
        invalid_pair["hepta_source_sha"] = "main"
        with self.assertRaises(ValueError):
            selector.select_source(self.write(invalid_pair), hepta_source_sha="0" * 40)

        # A passing baseline makes each rejection prove its own mutation.
        self.assert_all_current_product_workflow_sources(ROOT)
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
        mutations = []
        def changed(name, label, before, after):
            before, after = before.encode(), after.encode()
            self.assertEqual(originals[name].count(before), 1, label)
            mutations.append((name, label, originals[name].replace(before, after, 1)))

        for name in [names[0], *names[5:]]:
            self.assertIn(core.encode(), originals[name])
            mutations.append((name, "wrong fixed source",
                              originals[name].replace(core.encode(), b"0" * 40, 1)))
        audited = names[1]
        selected_ref = "$" + "{{ steps.pair.outputs.hepta_source_sha }}"
        for name in names[1:4]:
            changed(name, "wrong checkout output", "          ref: " + selected_ref + "\n",
                    "          ref: " + "$" + "{{ steps.unreviewed.outputs.hepta_source_sha }}\n")
            changed(name, "missing environment export", "--pair config/hia-source-pair.json --github-env",
                    "--pair config/hia-source-pair.json")
            changed(name, "foreign manifest", "--pair config/hia-source-pair.json",
                    "--pair config/another-pair.json")
            changed(name, "missing selector identity", "        id: pair\n", "        id: unreviewed\n")
        output = "    outputs:\n      hepta_source_sha: " + selected_ref + "\n"
        changed(audited, "missing job output", output, "")
        changed(audited, "wrong job output", output,
                output.replace("steps.pair.", "steps.unreviewed."))
        bridge = "          HEPTA_SOURCE_SHA: " + "$" + "{{ needs.common-native.outputs.hepta_source_sha }}\n"
        changed(audited, "missing aggregate environment", bridge, "")
        changed(audited, "wrong needs output", bridge, bridge.replace("needs.common-native.", "needs.unreviewed."))
        changed(audited, "wrong aggregate dependency", "    needs: common-native\n",
                "    needs: unreviewed\n")
        changed(audited, "input bypass", "          HIA_REQUESTED_HEPTA_SOURCE: " +
                "$" + "{{ inputs.hepta_source_sha }}\n",
                "          HIA_REQUESTED_HEPTA_SOURCE: " + "$" + "{{ inputs.unreviewed_core }}\n")
        changed(audited, "default input made mandatory", "        required: false\n        type: string\n",
                "        required: true\n        type: string\n")
        wrapper = names[4]
        uses = "    uses: ./.github/workflows/hia-audited-candidate-integration.yml\n"
        changed(wrapper, "manual replay overrides manifest", uses,
                uses + "    with:\n      hepta_source_sha: '" + "0" * 40 + "'\n")
        connected = ".github/workflows/hia-worker-connected-v2.yml"
        binding = ("          repository: TrillionniumFoundation/Hepta\n"
                   "          ref: " + core + "\n").encode()
        self.assertEqual(originals[connected].count(binding), 1)
        mutations.append((connected, "duplicate fixed checkout",
                          originals[connected] + b"\n" + binding))
        for name, mutation, replacement in mutations:
            with self.subTest(path=name, mutation=mutation), tempfile.TemporaryDirectory(
                    prefix="hia-current-workflow-pair-drift-") as directory:
                root = Path(directory)
                for relative, raw in originals.items():
                    target = root / relative
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(replacement if relative == name else raw)
                with self.assertRaises(AssertionError):
                    self.assert_all_current_product_workflow_sources(root)


if __name__ == "__main__":
    unittest.main()
