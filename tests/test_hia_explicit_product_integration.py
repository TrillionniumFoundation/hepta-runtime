#!/usr/bin/env python3
"""Source-only controls for the additive explicit product workflow.

The Git fixtures exercise the actual source byte checker selected by the
workflow. Outcome fixtures test reporting only; they are not native/MCP passes.
No build, SSH server, production installation or remote worker is launched.
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import runpy
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/workflows/hia-explicit-product-integration.yml"


def inline_programs() -> list[str]:
    lines = WORKFLOW.read_text().splitlines()
    result = []
    index = 0
    while index < len(lines):
        line = lines[index]
        if line.lstrip().startswith("python -I -B - <<'PY'"):
            prefix = line[:len(line) - len(line.lstrip())]
            block = []
            index += 1
            while index < len(lines) and lines[index] != prefix + "PY":
                if not lines[index].startswith(prefix):
                    raise AssertionError("inline Python indentation differs")
                block.append(lines[index][len(prefix):])
                index += 1
            if index == len(lines):
                raise AssertionError("unterminated inline Python")
            result.append("\n".join(block) + "\n")
        index += 1
    return result


def selected_program(marker: str) -> str:
    programs = [text for text in inline_programs() if marker in text]
    if not programs or any(text != programs[0] for text in programs):
        raise AssertionError("missing or differing copies of selected inline program")
    return programs[0]


def git(root: Path, *args: str) -> str:
    environment = {"PATH": os.defpath, "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
                   "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    return subprocess.check_output(
        ["git", "-c", "core.hooksPath=/dev/null", "-C", str(root), *args],
        env=environment, text=True, stderr=subprocess.PIPE, timeout=15,
    ).strip()


def selected_arm_source(runtime: Path, expected: str, *, source: str | None = None) -> str:
    """Check the closed source selector, then execute the same captured bridge bytes."""
    path = runtime / "tests/hia_arm64_github_qualification.py"
    captured = path.read_text() if source is None else source
    tree = ast.parse(captured, filename=str(path))
    assignments = {
        "ROOT": "ROOT = Path(__file__).resolve().parents[1]",
        "SOURCE_PAIR": 'SOURCE_PAIR = "config/hia-source-pair.json"',
        "HEPTA_SOURCE": "HEPTA_SOURCE = selected_hepta_source(ROOT)",
    }
    for name, expression in assignments.items():
        definitions = [node for node in tree.body
                       if isinstance(node, ast.Assign) and len(node.targets) == 1
                       and isinstance(node.targets[0], ast.Name)
                       and node.targets[0].id == name]
        stores = [node for node in ast.walk(tree)
                  if isinstance(node, ast.Name) and node.id == name
                  and isinstance(node.ctx, (ast.Store, ast.Del))]
        if (len(definitions) != 1 or len(stores) != 1
                or ast.dump(definitions[0]) != ast.dump(ast.parse(expression).body[0])):
            raise ValueError("ARM source selection binding differs: " + name)
    selectors = [node for node in ast.walk(tree)
                 if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                 and node.name == "selected_hepta_source"]
    if len(selectors) != 1 or not isinstance(selectors[0], ast.FunctionDef):
        raise ValueError("one original ARM source selector is required")
    for node in ast.walk(tree):
        if (isinstance(node, ast.Name) and node.id == "selected_hepta_source"
                and isinstance(node.ctx, (ast.Store, ast.Del))):
            raise ValueError("ARM source selector was rebound")
        if isinstance(node, ast.alias) and (node.asname or node.name.split(".")[0]) in {
                *assignments, "selected_hepta_source"}:
            raise ValueError("ARM source selection import was rebound")
    namespace = {"__name__": "_hia_arm_source_selection_control", "__file__": str(path)}
    exec(compile(tree, str(path), "exec"), namespace)
    chosen = namespace["HEPTA_SOURCE"]
    if (namespace["ROOT"] != runtime.resolve(strict=True)
            or type(expected) is not str or re.fullmatch("[0-9a-f]{40}", expected) is None
            or type(chosen) is not str or chosen != expected
            or namespace["selected_hepta_source"](runtime) != expected):
        raise ValueError("ARM source selection differs from the independent active pair")
    return chosen


def selected_scalar_pair(runtime: Path, expected_core: str, expected_catalog: str,
                         *, source: str | None = None) -> dict:
    """Check both current selections before executing the captured scalar module."""
    path = runtime / "tests/hia_scalar_call_mcp_integration.py"
    captured = path.read_text() if source is None else source
    tree = ast.parse(captured, filename=str(path))
    assignments = {
        "ROOT": "ROOT = Path(__file__).resolve().parents[1]",
        "SOURCE_PAIR_PATH": 'SOURCE_PAIR_PATH = "config/hia-source-pair.json"',
        "SELECTED_SOURCE_PAIR": "SELECTED_SOURCE_PAIR = selected_source_pair(ROOT)",
        "HEPTA_SOURCE": 'HEPTA_SOURCE = SELECTED_SOURCE_PAIR["hepta_source_sha"]',
        "CATALOG_SHA256": 'CATALOG_SHA256 = SELECTED_SOURCE_PAIR["catalog_sha256"]',
    }
    for name, expression in assignments.items():
        definitions = [node for node in tree.body
                       if isinstance(node, ast.Assign) and len(node.targets) == 1
                       and isinstance(node.targets[0], ast.Name)
                       and node.targets[0].id == name]
        stores = [node for node in ast.walk(tree)
                  if isinstance(node, ast.Name) and node.id == name
                  and isinstance(node.ctx, (ast.Store, ast.Del))]
        if (len(definitions) != 1 or len(stores) != 1
                or ast.dump(definitions[0]) != ast.dump(ast.parse(expression).body[0])):
            raise ValueError("scalar source selection binding differs: " + name)
    for selector in ("selected_source_pair", "require_source_pair"):
        definitions = [node for node in ast.walk(tree)
                       if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                       and node.name == selector]
        if len(definitions) != 1 or not isinstance(definitions[0], ast.FunctionDef):
            raise ValueError("one original scalar source selector is required: " + selector)
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and node.id == selector and isinstance(node.ctx, (ast.Store, ast.Del)):
                raise ValueError("scalar source selector was rebound")
            if isinstance(node, ast.alias) and (node.asname or node.name.split(".")[0]) in {
                    *assignments, "selected_source_pair", "require_source_pair"}:
                raise ValueError("scalar source selection import was rebound")
    namespace = {"__name__": "_hia_scalar_source_selection_control", "__file__": str(path)}
    exec(compile(tree, str(path), "exec"), namespace)
    chosen = namespace["SELECTED_SOURCE_PAIR"]
    if (namespace["ROOT"] != runtime.resolve(strict=True)
            or type(expected_core) is not str or re.fullmatch("[0-9a-f]{40}", expected_core) is None
            or type(expected_catalog) is not str or re.fullmatch("[0-9a-f]{64}", expected_catalog) is None
            or namespace["HEPTA_SOURCE"] != expected_core
            or namespace["CATALOG_SHA256"] != expected_catalog
            or chosen != namespace["selected_source_pair"](runtime)):
        raise ValueError("scalar source selection differs from the independent active pair")
    namespace["require_source_pair"](runtime, expected_core)
    return chosen


def assert_manifest_source_bindings(root):
    """Keep current workflows on one manifest; old retained routes are separate."""
    root = Path(root)
    for name in ("hia-common-native-integration.yml", "hia-audited-candidate-integration.yml",
                 "hia-explicit-product-integration.yml"):
        source = (root / ".github/workflows" / name).read_text()
        checkouts = re.findall(r"^      - name: Checkout the frozen Hepta candidate\n"
                               r"(?:(?!^      - ).)*", source, re.M | re.S)
        assert len(checkouts) == 1, (name, "one Hepta checkout required")
        assert "repository: TrillionniumFoundation/Hepta" in checkouts[0], name
        assert re.findall(r"^          ref: (.+)$", checkouts[0], re.M) == [
            "${{ steps.pair.outputs.hepta_source_sha }}"], (name, "checkout must use the admitted selector")
        selectors = re.findall(r"^      - name: Select exact Hepta commit from the Runtime manifest\n"
                              r"(?:(?!^      - ).)*", source, re.M | re.S)
        assert len(selectors) == 1, (name, "one manifest selector required")
        selected = selectors[0]
        assert "        id: pair\n" in selected, name
        assert "python3 -I -B scripts/hia_current_module_core_ci.py source" in selected, name
        assert "--pair config/hia-source-pair.json --github-env" in selected, name
        assert not re.search(r"^  HEPTA_SOURCE_SHA:", source, re.M), (name, "no competing global source")
        if name == "hia-audited-candidate-integration.yml":
            assert source.count("${{ inputs.hepta_source_sha }}") == 1, name
            assert "HIA_REQUESTED_HEPTA_SOURCE: ${{ inputs.hepta_source_sha }}" in selected, name
            assert '--hepta-source-sha "$HIA_REQUESTED_HEPTA_SOURCE"' in selected, name
            declaration = source.split("  workflow_call:\n", 1)[1].split("permissions:", 1)[0]
            assert "required: false" in declaration and "required: true" not in declaration, name
    wrapper = (root / ".github/workflows/hia-source-pair-integration.yml").read_text()
    assert wrapper.count("uses: ./.github/workflows/hia-audited-candidate-integration.yml") == 1
    assert "hepta_source_sha:" not in wrapper, "wrapper cannot own another source pin"
    driver = ast.parse((root / "tests/hia_scalar_call_mcp_integration.py").read_text())
    constants = {node.targets[0].id: node.value for node in driver.body
                 if isinstance(node, ast.Assign) and len(node.targets) == 1
                 and isinstance(node.targets[0], ast.Name)}
    assert ast.literal_eval(constants["SOURCE_PAIR_PATH"]) == "config/hia-source-pair.json"
    for name, expression in (
        ("SELECTED_SOURCE_PAIR", "selected_source_pair(ROOT)"),
        ("HEPTA_SOURCE", 'SELECTED_SOURCE_PAIR["hepta_source_sha"]'),
        ("CATALOG_SHA256", 'SELECTED_SOURCE_PAIR["catalog_sha256"]'),
    ):
        assert ast.dump(constants[name]) == ast.dump(ast.parse(expression, mode="eval").body), (
            name, "scalar selections must derive from the admitted manifest")


class ActivePairControls(unittest.TestCase):
    def test_current_worker_profile_matches_the_active_pair_and_keeps_historical_selection(self):
        profiles = runpy.run_path(str(
            ROOT / "hia/authoring/worker_terminal_failure_v1/source_profiles.py"))
        selected = profiles["selected"](profiles["CURRENT"])
        historical = profiles["selected"](profiles["HISTORICAL"])
        manager = profiles["selected"](profiles["SYSTEM_MANAGER_SUDO_N"])
        declared = json.loads((ROOT / "config/hia-source-pair.json").read_bytes())
        scalar = selected_scalar_pair(ROOT, declared["hepta_source_sha"], declared["catalog_sha256"])
        self.assertEqual(selected["core"], scalar["hepta_source_sha"])
        self.assertNotEqual(selected["core"], historical["core"])
        self.assertEqual(manager["core"], selected["core"])
        for name, owners in (
            ("hia-worker-terminal-native.yml", (
                ("original-worker-custody", selected, "current"),
                ("owned-parent-system-manager", manager, profiles["SYSTEM_MANAGER_SUDO_N"]),
            )),
            ("hia-worker-hosted-comparison.yml", (
                ("original-worker-hosted-comparison", historical, "historical-e813"),
            )),
        ):
            source = (ROOT / ".github/workflows" / name).read_text()
            jobs = dict(re.findall(
                r"^  ([A-Za-z0-9_-]+):\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                source.split("\njobs:\n", 1)[1], re.MULTILINE | re.DOTALL))
            self.assertEqual(set(jobs), {job for job, _, _ in owners})
            self.assertEqual(re.findall(r"^          ref: ([0-9a-f]{40})$", source, re.MULTILINE),
                             [profile["core"] for _, profile, _ in owners])
            for job, profile, flag in owners:
                self.assertEqual(re.findall(r"^          ref: ([0-9a-f]{40})$", jobs[job], re.MULTILINE),
                                 [profile["core"]])
                self.assertIn("--source-profile " + flag + " ", jobs[job])

    def test_ubuntu22_calls_original_bodies_with_an_independent_arm_dependency(self):
        source = (ROOT / ".github/workflows/hia-ubuntu2204-source-pair.yml").read_text()
        workflows = ("hia-common-native-integration.yml", "hia-audited-candidate-integration.yml",
                     "hia-explicit-product-integration.yml", "hia-arm64-retained-subjects.yml")
        self.assertNotIn("    needs:", source)
        self.assertEqual(source.count("      ubuntu_22_04: true"), len(workflows))
        self.assertIn("cancel-in-progress: false", source)
        for name in workflows:
            self.assertEqual(source.count("    uses: ./.github/workflows/" + name), 1)
            body = (ROOT / ".github/workflows" / name).read_text()
            self.assertIn("      ubuntu_22_04:\n", body)
            self.assertIn("        type: boolean\n        required: false\n        default: false", body)
            self.assertIn("runs-on: ${{ inputs.ubuntu_22_04 && 'ubuntu-22.04' || 'ubuntu-24.04' }}", body)
            self.assertIn("HIA_LLVM_CODENAME: ${{ inputs.ubuntu_22_04 && 'jammy' || 'noble' }}", body)
            self.assertIn('test "$VERSION_CODENAME" = "$HIA_LLVM_CODENAME"', body)
            self.assertIn("hosted-platform.txt", body)
            self.assertIn("6084F3CF814B57C1CF12EFD515CF4D18AF4F7421", body)
        arm = (ROOT / ".github/workflows/hia-arm64-retained-subjects.yml").read_text()
        producer = arm.split("  linux-producer:\n", 1)[1].split("  macos-consumer:\n", 1)[0]
        consumer = arm.split("  macos-consumer:\n", 1)[1]
        self.assertNotIn("    strategy:", producer)
        self.assertIn("    needs: linux-producer\n", consumer)
        self.assertIn("    runs-on: macos-15\n", consumer)
        self.assertIn("artifact-ids: ${{ needs.linux-producer.outputs.artifact_id }}", consumer)

    def test_profile_sources_and_examples_are_checked_inside_the_existing_source_gate(self):
        source = WORKFLOW.read_text()
        for event in ("push", "pull_request"):
            block = re.search(rf"^  {event}:\n(.*?)(?=^  [a-zA-Z0-9_-]+:|^\S|\Z)",
                              source, re.MULTILINE | re.DOTALL)
            self.assertIsNotNone(block)
            for dependency in ("config/hia-worker*.example.json", "deploy/hia_mcp_catalog.py",
                               "deploy/mcp_tool_contract.py", "tests/hia_mcp_catalog_tests.py"):
                self.assertIn("      - '" + dependency + "'\n", block.group(1))
        self.assertLess(source.index("id: source_before"), source.index("id: source_controls"))
        controls = re.search(r"^        id: source_controls\n(.*?)(?=^      - name:)",
                             source, re.MULTILINE | re.DOTALL).group(1)
        self.assertIn("python -I -B tests/hia_mcp_catalog_tests.py -v", controls)
        self.assertIn("python -B -E -s deploy/hia_mcp_catalog.py", controls)
        self.assertIn('--profile-core-source "$GITHUB_WORKSPACE/hepta-source"', controls)
        self.assertIn("--worker-config config/hia-worker*.example.json", controls)

    def test_current_agent_documentation_uses_the_active_source(self):
        declared = json.loads((ROOT / "config/hia-source-pair.json").read_bytes())
        selected = selected_scalar_pair(ROOT, declared["hepta_source_sha"],
                                        declared["catalog_sha256"])
        self.assertEqual(selected, declared, "complete current manifest and scalar selection differ")

        def current_selection(document, relative):
            matches = list(re.finditer(r"^#{2,3} Current source selection\n(.*?)(?=^#{1,3} |\Z)",
                                       document, re.MULTILINE | re.DOTALL))
            if len(matches) != 1:
                raise ValueError("one current selection section is required")
            section = matches[0].group(1)
            if re.search(r"(?<![0-9a-f])[0-9a-f]{40}(?![0-9a-f])", section):
                raise ValueError("current selection must not duplicate a historical or changing SHA")
            links = re.findall(r"\[[^\]\n]+\]\(([^)\n]+)\)", section)
            target = "../config/hia-source-pair.json"
            if links.count(target) != 1:
                raise ValueError("one exact current source-pair manifest link is required")
            actual = (ROOT / relative).parent / target
            if actual.resolve(strict=True) != ROOT / "config/hia-source-pair.json":
                raise ValueError("current manifest link resolves to a different source")
            observed = selected_scalar_pair(ROOT, declared["hepta_source_sha"], declared["catalog_sha256"])
            if observed != declared:
                raise ValueError("complete current manifest and scalar selection differ")
            return observed

        for path in ("docs/HIA_SOURCE_PAIR_INTEGRATION.md", "docs/HIA_AGENT_NATIVE_MCP.md",
                     "docs/ARM64_SIX_OWNER_SUBJECT_EXPORT.md", "docs/HIA_ARM64_GITHUB_QUALIFICATION.md"):
            with self.subTest(path=path):
                document = (ROOT / path).read_text()
                self.assertEqual(current_selection(document, path), selected)
                heading = re.search(r"^#{2,3} Current source selection\n", document, re.MULTILINE).group()
                target = "../config/hia-source-pair.json"
                mutations = (
                    (document.replace(heading, "## Historical source selection\n", 1), "one current selection"),
                    (document + "\n## Current source selection\n[manifest](" + target + ")\n", "one current selection"),
                    (document.replace(target, "../config/other-source-pair.json"), "one exact current"),
                    (document.replace(target + ")", target + ") [duplicate](" + target + ")"), "one exact current"),
                    (document.replace(heading, heading + "\n" + declared["hepta_source_sha"] + "\n", 1),
                     "must not duplicate"))
                for changed, reason in mutations:
                    with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                        current_selection(changed, path)

    def test_common_gate_runs_on_main_and_shared_product_inputs(self):
        source = (ROOT / ".github/workflows/hia-common-native-integration.yml").read_text()
        events = {}
        for event in ("push", "pull_request"):
            match = re.search(rf"^  {event}:\n(.*?)(?=^  [a-zA-Z0-9_-]+:|^\S|\Z)",
                              source, re.MULTILINE | re.DOTALL)
            self.assertIsNotNone(match, event)
            events[event] = match.group(1)
        self.assertIn("      - main\n", events["push"])
        # Keep the original unfiltered pushes for both development families.
        self.assertNotIn("    paths:", events["push"])
        self.assertIn("      - 'codex/hia-native-helper-runtime-*'\n", events["push"])
        self.assertIn("      - 'codex/hia-three-loop-*'\n", events["push"])
        for dependency in (
            "src/**", "Cargo.toml", "Cargo.lock", "vendor/**",
            "deploy/hia_mcp_catalog.py", "deploy/mcp_tool_contract.py",
            "deploy/contracts/hepta-hia-agent-native-v1.json",
            "tests/hia_native_helper_mcp_integration.py",
            "tests/hia_complete_pipeline_mcp_integration.py",
            "tests/test_hia_existing_dev_ssh.py",
            "tests/hia_scalar_call_mcp_integration.py",
            "tests/hia_arm64_github_qualification.py", "tests/hia_arm64_subject_export.py",
            "tests/test_hia_explicit_product_integration.py",
            ".github/workflows/hia-common-native-integration.yml",
            ".github/workflows/hia-audited-candidate-integration.yml",
            ".github/workflows/hia-explicit-product-integration.yml",
            ".github/workflows/hia-source-pair-integration.yml",
            ".github/workflows/hia-arm64-retained-subjects.yml",
        ):
            with self.subTest(dependency=dependency):
                self.assertIn("      - '" + dependency + "'\n", events["pull_request"])

    def test_active_workflows_and_scalar_driver_select_one_exact_source_and_catalog(self):
        assert_manifest_source_bindings(ROOT)
        declared = json.loads((ROOT / "config/hia-source-pair.json").read_bytes())
        scalar = selected_scalar_pair(ROOT, declared["hepta_source_sha"], declared["catalog_sha256"])
        selected = scalar["hepta_source_sha"]
        pair = json.loads((ROOT / "config/hia-source-pair.json").read_bytes())
        catalog = ROOT / "src/mcp/hia_tool_catalog.json"
        self.assertRegex(pair["hepta_source_sha"], r"^[0-9a-f]{40}$")
        self.assertEqual(pair["catalog_sha256"], hashlib.sha256(catalog.read_bytes()).hexdigest())
        self.assertEqual(pair["catalog_bytes"], catalog.stat().st_size)
        self.assertEqual(pair["default_worker_installation"]["catalog_sha256"], pair["catalog_sha256"])
        self.assertIs(pair["production_activated"], False)

        self.assertEqual(selected_arm_source(ROOT, selected), selected)
        workflow = ROOT / ".github/workflows/hia-arm64-retained-subjects.yml"
        arm_pins = [pin for line in workflow.read_text().splitlines() if "HEPTA_SOURCE_SHA:" in line
                    for pin in re.findall(r"'([0-9a-f]{40})'", line)]
        self.assertEqual(arm_pins, [selected])
        exporter = ROOT / "tests/hia_arm64_subject_export.py"
        source_sets = [node.value for node in ast.parse(exporter.read_text()).body
                       if isinstance(node, ast.Assign) and len(node.targets) == 1
                       and isinstance(node.targets[0], ast.Name)
                       and node.targets[0].id == "HEPTA_SOURCES"]
        self.assertEqual(len(source_sets), 1)
        expression = source_sets[0]
        self.assertIsInstance(expression, ast.Call)
        self.assertIsInstance(expression.func, ast.Name)
        self.assertEqual(expression.func.id, "frozenset")
        self.assertEqual(len(expression.args), 1)
        self.assertFalse(expression.keywords)
        self.assertIn(selected, ast.literal_eval(expression.args[0]))


    def test_different_source_wrong_selector_or_duplicate_checkout_is_refused(self):
        names = ("hia-common-native-integration.yml", "hia-audited-candidate-integration.yml",
                 "hia-explicit-product-integration.yml", "hia-source-pair-integration.yml")
        with tempfile.TemporaryDirectory(prefix="hia-pair-binding-") as directory:
            root = Path(directory)
            for relative in ("tests/hia_scalar_call_mcp_integration.py", *(
                    ".github/workflows/" + name for name in names)):
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes((ROOT / relative).read_bytes())
            for name in names[:3]:
                path = root / ".github/workflows" / name
                original = path.read_text()
                checkout = re.search(r"^      - name: Checkout the frozen Hepta candidate\n"
                                     r"(?:(?!^      - ).)*", original, re.M | re.S).group()
                for label, changed in (
                    ("other_commit", original.replace("${{ steps.pair.outputs.hepta_source_sha }}", "'" + "0" * 40 + "'")),
                    ("wrong_selector", original.replace("${{ steps.pair.outputs.hepta_source_sha }}", "${{ inputs.unreviewed_core }}")),
                    ("duplicate_checkout", original.replace(checkout, checkout + checkout)),
                    ("other_manifest", original.replace("--pair config/hia-source-pair.json", "--pair config/other.json")),
                ):
                    path.write_text(changed)
                    with self.subTest(name=name, case=label), self.assertRaises(AssertionError):
                        assert_manifest_source_bindings(root)
                    path.write_text(original)
            wrapper = root / ".github/workflows/hia-source-pair-integration.yml"
            wrapper.write_text(wrapper.read_text() + "    with:\n      hepta_source_sha: '" + "0" * 40 + "'\n")
            with self.assertRaises(AssertionError):
                assert_manifest_source_bindings(root)


class SourcePairControls(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-consumer-slice-source-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.workspace = self.root / "workspace"
        self.workspace.mkdir()
        self.evidence = self.root / "runner"
        self.evidence.mkdir()
        self.runtime = self.workspace / "runtime-source"
        self.hepta = self.workspace / "hepta-source"
        for repo in (self.runtime, self.hepta):
            repo.mkdir()
            git(repo, "init", "--initial-branch=main")
            git(repo, "config", "user.name", "Source fixture")
            git(repo, "config", "user.email", "source-fixture@example.invalid")
            (repo / ".gitignore").write_text("target/\n")
            (repo / "payload.py").write_text("VALUE = 7\n")
        (self.runtime / "scripts").mkdir()
        for name in ("source_byte_boundary", "qualification_path_fence", "local_qualification"):
            shutil.copyfile(ROOT / "scripts" / (name + ".py"),
                            self.runtime / "scripts" / (name + ".py"))
        (self.runtime / "src/mcp").mkdir(parents=True)
        (self.runtime / "src/mcp/hia_tool_catalog.json").write_text("{}\n")
        (self.hepta / "docs").mkdir()
        (self.hepta / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json").write_text("{}\n")
        self.expected = {}
        for name, repo in (("runtime", self.runtime), ("hepta", self.hepta)):
            git(repo, "add", ".")
            git(repo, "commit", "-m", "Exact source fixture")
            self.expected[name] = git(repo, "rev-parse", "HEAD")

    def inspect(self, phase: str = "before") -> tuple[subprocess.CompletedProcess, dict]:
        environment = dict(os.environ,
            GITHUB_WORKSPACE=str(self.workspace), RUNNER_TEMP=str(self.evidence),
            SOURCE_ATTESTATION_PHASE=phase,
            RUNTIME_SOURCE_SHA=self.expected["runtime"], HEPTA_SOURCE_SHA=self.expected["hepta"],
            CARGO_INCREMENTAL="0", CARGO_PROFILE_DEV_DEBUG="0", CARGO_PROFILE_TEST_DEBUG="0")
        completed = subprocess.run(
            [sys.executable, "-I", "-B", "-c",
             selected_program("hepta.runtime.consumer-lane-source-pair.v1")],
            env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20,
        )
        record = json.loads((self.evidence / "hia-consumer-stage" /
                             ("source-" + phase + ".json")).read_text())
        return completed, record

    def rejected(self, reason: str, phase: str = "before") -> dict:
        completed, record = self.inspect(phase)
        self.assertNotEqual(completed.returncode, 0)
        self.assertEqual(record["status"], "HOLD")
        self.assertFalse(record["fresh_complete_Git_blob_and_mode_check"])
        self.assertIn(reason, record["error"]["message"])
        return record

    def test_clean_pair_binds_both_heads_trees_complete_inventory_and_catalog(self) -> None:
        completed, record = self.inspect()
        self.assertEqual(completed.returncode, 0, completed.stderr.decode())
        self.assertEqual(record["status"], "PASS")
        self.assertTrue(record["fresh_complete_Git_blob_and_mode_check"])
        self.assertEqual(record["sources"]["runtime"]["commit"], self.expected["runtime"])
        self.assertEqual(record["sources"]["hepta"]["commit"], self.expected["hepta"])
        self.assertEqual(record["sources"]["runtime"]["tree"], git(self.runtime, "rev-parse", "HEAD^{tree}"))
        self.assertEqual(record["sources"]["runtime"]["complete_file_count"], 6)
        self.assertEqual(record["sources"]["hepta"]["complete_file_count"], 3)
        self.assertEqual(len(record["implementations"]), 3)
        self.assertEqual(record["catalog_sha256"], hashlib.sha256(b"{}\n").hexdigest())
        self.assertIn("not execution-environment qualification", record["scope"])

    def test_inspection_environment_does_not_mutate_calling_process(self) -> None:
        before = dict(os.environ)
        completed, record = self.inspect()
        self.assertEqual(completed.returncode, 0, completed.stderr.decode())
        self.assertEqual(dict(os.environ), before)
        self.assertEqual(record["inspection_environment"],
                         {"PATH": os.defpath, "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"})

    def test_changed_tracked_bytes_are_refused(self) -> None:
        (self.hepta / "payload.py").write_text("VALUE = 8\n")
        self.rejected("source bytes differ from Git index")

    def test_staged_bytes_do_not_replace_selected_head(self) -> None:
        (self.hepta / "payload.py").write_text("VALUE = 9\n")
        git(self.hepta, "add", "payload.py")
        self.rejected("source index differs from HEAD tree")

    def test_assume_unchanged_does_not_hide_source_drift(self) -> None:
        git(self.hepta, "update-index", "--assume-unchanged", "payload.py")
        (self.hepta / "payload.py").write_text("VALUE = 10\n")
        self.rejected("skip-worktree/assume-unchanged")

    def test_mode_drift_is_refused(self) -> None:
        (self.hepta / "payload.py").chmod(0o755)
        self.rejected("source executable bit differs")

    def test_untracked_source_is_refused(self) -> None:
        (self.hepta / "new_source.py").write_text("VALUE = 11\n")
        self.rejected("untracked source files")

    def test_ignored_build_output_is_not_mislabeled_source(self) -> None:
        (self.runtime / "target").mkdir()
        (self.runtime / "target" / "build-output").write_bytes(b"generated")
        completed, record = self.inspect()
        self.assertEqual(completed.returncode, 0, completed.stderr.decode())
        self.assertEqual(record["sources"]["runtime"]["complete_file_count"], 6)

    def test_hardlink_source_is_refused(self) -> None:
        original = self.hepta / "payload.py"
        outside = self.root / "linked-original.py"
        original.rename(outside)
        os.link(outside, original)
        self.rejected("unreviewed hard links")

    def test_symlink_source_is_refused(self) -> None:
        original = self.hepta / "payload.py"
        outside = self.root / "linked-original.py"
        original.rename(outside)
        original.symlink_to(outside)
        self.rejected("no-follow descriptor admission failed")

    def test_noncanonical_checkout_root_is_refused(self) -> None:
        outside = self.workspace / "hepta-real"
        self.hepta.rename(outside)
        self.hepta.symlink_to(outside, target_is_directory=True)
        self.rejected("source identity or canonical checkout path differs")

    def test_wrong_head_is_rejected_before_importing_its_checker(self) -> None:
        marker = self.root / "unselected-checker-ran"
        path = self.runtime / "scripts/local_qualification.py"
        with path.open("a") as stream:
            stream.write("\nPath(" + repr(str(marker)) + ").write_text('must not run')\n")
        git(self.runtime, "add", ".")
        git(self.runtime, "commit", "-m", "Unselected checker")
        self.rejected("source identity or canonical checkout path differs")
        self.assertFalse(marker.exists())

    def test_checker_local_bytes_are_bound_before_execution(self) -> None:
        path = self.runtime / "scripts/local_qualification.py"
        with path.open("a") as stream:
            stream.write("\nraise RuntimeError('unreviewed checker executed')\n")
        self.rejected("implementation differs from selected Git bytes")

    def test_imported_checker_dependency_is_also_bound(self) -> None:
        path = self.runtime / "scripts/source_byte_boundary.py"
        with path.open("a") as stream:
            stream.write("\nraise RuntimeError('unreviewed dependency executed')\n")
        self.rejected("implementation differs from selected Git bytes: scripts/source_byte_boundary.py")

    def test_valid_individual_sources_with_different_catalogs_are_refused(self) -> None:
        (self.hepta / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json").write_text('{"different": true}\n')
        git(self.hepta, "add", ".")
        git(self.hepta, "commit", "-m", "Different valid catalog")
        self.expected["hepta"] = git(self.hepta, "rev-parse", "HEAD")
        self.rejected("different complete catalog bytes")

    def test_after_repeats_actual_source_read_instead_of_reusing_before(self) -> None:
        completed, first = self.inspect("before")
        self.assertEqual(completed.returncode, 0, completed.stderr.decode())
        (self.hepta / "payload.py").write_text("VALUE = 12\n")
        second = self.rejected("source bytes differ from Git index", "after")
        self.assertEqual(first["status"], "PASS")
        self.assertEqual(second["phase"], "after")
        self.assertEqual(json.loads((self.evidence / "hia-consumer-stage/source-before.json").read_text()),
                         first)


class OutcomeControls(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-consumer-slice-outcome-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.outcomes = {name: "success" for name in (
            "DEPENDENCIES", "SOURCE_BEFORE", "SOURCE_CONTROLS", "COMPLETE_PIPELINE_CONTROLS",
            "BUILD", "COLD", "COMPLETE_PIPELINE_MCP", "COMPLETE_PIPELINE_OBJECT_CONSUMER",
            "SOURCE_AFTER", "SCALAR_CALL_CONTROLS", "SCALAR_CALL_MCP")}
        self.route = "complete-pipeline"
        self.outcomes["SCALAR_CALL_CONTROLS"] = "skipped"
        self.outcomes["SCALAR_CALL_MCP"] = "skipped"
        self.source = {"status": "PASS", "scope": {
            "generated_object_executed": False,
            "producer_profile": "hepta.hia.agent.complete-pipeline-source-object.v1"}}
        self.consumer = {"status": "PASS", "external_object_consumer": {
            "status": "PASS", "generated_object_executed": True}}
        self.scalar = {"schema": "hepta.runtime.scalar-call-mcp-qualification.v1",
            "status": "PASS", "runtime_mcp_qualified": True,
            "cases": [{"case": name, "complete": True} for name in ("repeated", "depth4")],
            "scope": {"execution_profile": "scalar-call-loaded-execution-v1",
                "transport": "actual_Rust_stdio_MCP_and_configured_SSH",
                "production_deployed": False, "whole_language_soundness_proved": False}}

    def scalar_route(self) -> None:
        self.route = "scalar-call"
        for name in ("COMPLETE_PIPELINE_CONTROLS", "COMPLETE_PIPELINE_MCP",
                     "COMPLETE_PIPELINE_OBJECT_CONSUMER"):
            self.outcomes[name] = "skipped"
        self.outcomes["SCALAR_CALL_CONTROLS"] = "success"
        self.outcomes["SCALAR_CALL_MCP"] = "success"

    def summarize(self, *, source_raw: bytes | None = None,
                  omit_consumer: bool = False, omit_scalar: bool = False) -> tuple[subprocess.CompletedProcess, dict]:
        for name, record in (("hia-complete-pipeline-mcp", self.source),
                             ("hia-complete-pipeline-object-consumer", self.consumer),
                             ("hia-scalar-call-mcp", self.scalar)):
            folder = self.root / name
            folder.mkdir()
            if (omit_consumer and name.endswith("object-consumer")) or (omit_scalar and name == "hia-scalar-call-mcp"):
                continue
            raw = source_raw if source_raw is not None and name == "hia-complete-pipeline-mcp" else json.dumps(record).encode()
            (folder / "report.json").write_bytes(raw)
        environment = dict(os.environ, RUNNER_TEMP=str(self.root), PRODUCT_ROUTE=self.route,
                           RUNTIME_SOURCE_SHA="a" * 40, HEPTA_SOURCE_SHA="b" * 40)
        environment.update({name + "_OUTCOME": value for name, value in self.outcomes.items()})
        completed = subprocess.run(
            [sys.executable, "-I", "-B", "-c",
             selected_program("hepta.runtime.product-slice-stages.v1")],
            env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10,
        )
        record = json.loads((self.root / "hia-consumer-stage/slice-outcomes.json").read_text())
        self.assertEqual(record["original_stage_outcomes"],
                         {key.lower(): value for key, value in self.outcomes.items()})
        self.assertIs(record["original_common_gate_qualified"], False)
        self.assertIs(record["replaces_original_common_gate"], False)
        self.assertIs(record["source_producer_generated_object_executed"], False)
        self.assertIs(record["cold_is_scalar_execution_backend"], False)
        self.assertEqual(record["route"], self.route)
        self.assertEqual(record["fresh_cold_wall_seconds"], 180)
        self.assertEqual(record["cold_cleanup_seconds"], 3)
        return completed, record

    def hold(self, **kwargs) -> dict:
        completed, record = self.summarize(**kwargs)
        self.assertNotEqual(completed.returncode, 0)
        self.assertEqual(record["status"], "HOLD")
        return record

    def test_complete_slice_is_distinct_from_original_common_qualification(self) -> None:
        completed, record = self.summarize()
        self.assertEqual(completed.returncode, 0, completed.stderr.decode())
        self.assertEqual(record["status"], "PASS")
        self.assertIs(record["reports"]["object_consumer"]["generated_object_executed"], True)

    def test_cancelled_stage_cannot_be_replaced_by_present_pass_reports(self) -> None:
        self.outcomes["COMPLETE_PIPELINE_OBJECT_CONSUMER"] = "cancelled"
        self.hold()

    def test_missing_original_consumer_report_is_hold(self) -> None:
        record = self.hold(omit_consumer=True)
        self.assertIs(record["reports"]["object_consumer"]["available"], False)

    def test_malformed_report_retains_original_outcomes_and_complete_digest(self) -> None:
        raw = b"{not complete JSON"
        record = self.hold(source_raw=raw)
        self.assertEqual(record["reports"]["source_mcp"]["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(record["reports"]["source_mcp"]["bytes"], len(raw))
        self.assertIn("read_error", record["reports"]["source_mcp"])

    def test_non_object_report_is_hold(self) -> None:
        record = self.hold(source_raw=b"[]")
        self.assertIn("read_error", record["reports"]["source_mcp"])

    def test_source_profile_mismatch_is_hold(self) -> None:
        self.source["scope"]["producer_profile"] = "another-profile"
        self.hold()

    def test_source_execution_claim_is_not_promoted(self) -> None:
        self.source["scope"]["generated_object_executed"] = True
        self.hold()

    def test_consumer_integer_truthiness_is_not_native_execution_evidence(self) -> None:
        self.consumer["external_object_consumer"]["generated_object_executed"] = 1
        self.hold()

    def test_started_consumer_is_not_a_pass(self) -> None:
        self.consumer["status"] = "STARTED"
        self.hold()


    def test_scalar_route_requires_its_report_and_both_complete_original_cases(self) -> None:
        self.scalar_route()
        completed, record = self.summarize()
        self.assertEqual(completed.returncode, 0, completed.stderr.decode())
        self.assertEqual(record["status"], "PASS")
        self.assertEqual(record["reports"]["scalar_call"]["complete_scalar_cases"], ["repeated", "depth4"])
        self.assertIn("scalar_call_mcp", record["required_stage_names"])
        self.assertNotIn("complete_pipeline_mcp", record["required_stage_names"])

    def test_scalar_route_does_not_inherit_complete_pipeline_pass(self) -> None:
        self.scalar_route()
        record = self.hold(omit_scalar=True)
        self.assertEqual(record["reports"]["source_mcp"]["status"], "PASS")
        self.assertIs(record["reports"]["scalar_call"]["available"], False)

    def test_worker_only_report_is_not_scalar_mcp_qualification(self) -> None:
        self.scalar_route()
        self.scalar["runtime_mcp_qualified"] = False
        self.hold()

    def test_scalar_integer_truthiness_is_not_a_qualification(self) -> None:
        self.scalar_route()
        self.scalar["runtime_mcp_qualified"] = 1
        self.hold()

    def test_one_scalar_case_does_not_stand_for_both(self) -> None:
        self.scalar_route()
        self.scalar["cases"] = self.scalar["cases"][:1]
        self.hold()

    def test_other_scalar_profile_is_not_this_execution_profile(self) -> None:
        self.scalar_route()
        self.scalar["scope"]["execution_profile"] = "another-profile"
        self.hold()

    def test_scalar_cancelled_stage_cannot_inherit_present_reports(self) -> None:
        self.scalar_route()
        self.outcomes["SCALAR_CALL_MCP"] = "cancelled"
        self.hold()

    def test_unknown_route_is_hold_even_with_all_pass_reports(self) -> None:
        self.route = "unknown-route"
        self.hold()


class DeclaredArmSourceSelectionControls(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-arm-selection-")
        self.addCleanup(self.temporary.cleanup)
        self.runtime = Path(self.temporary.name).resolve()
        (self.runtime / "config").mkdir()
        (self.runtime / "tests").mkdir()
        self.source = (ROOT / "tests/hia_arm64_github_qualification.py").read_text()
        self.pair = json.loads((ROOT / "config/hia-source-pair.json").read_bytes())
        self.expected = self.pair["hepta_source_sha"]
        self.write_pair(self.pair)

    def write_pair(self, value: dict, *, raw: bytes | None = None) -> None:
        path = self.runtime / "config/hia-source-pair.json"
        path.write_bytes(raw if raw is not None else
                         (json.dumps(value, sort_keys=True) + "\n").encode())
        path.chmod(0o600)

    def test_original_selector_reads_each_declared_source_without_a_hardcoded_head(self):
        for selected in (self.expected, "a" * 40, "b" * 40):
            with self.subTest(selected=selected):
                value = dict(self.pair, hepta_source_sha=selected)
                self.write_pair(value)
                self.assertEqual(
                    selected_arm_source(self.runtime, selected, source=self.source), selected)

    def test_unknown_calls_and_rebinding_are_refused_before_module_execution(self):
        original = "HEPTA_SOURCE = selected_hepta_source(ROOT)"
        replacements = (
            "HEPTA_SOURCE = " + repr(self.expected),
            "HEPTA_SOURCE = another_selector(ROOT)",
            'HEPTA_SOURCE = selected_hepta_source(Path("/"))',
            "HEPTA_SOURCE = selected_hepta_source(runtime=ROOT)",
            "HEPTA_SOURCE = selected_hepta_source(ROOT, ROOT)",
            "HEPTA_SOURCE: str = selected_hepta_source(ROOT)",
        )
        variants = [self.source.replace(original, item) for item in replacements]
        variants.extend((
            self.source + "\n" + original + "\n",
            self.source + "\nselected_hepta_source = lambda runtime: " + repr(self.expected) + "\n",
            self.source.replace('SOURCE_PAIR = "config/hia-source-pair.json"',
                                'SOURCE_PAIR = "config/another-pair.json"'),
            self.source.replace("ROOT = Path(__file__).resolve().parents[1]",
                                'ROOT = Path("/tmp")'),
            self.source + "\nfrom pathlib import Path as selected_hepta_source\n",
        ))
        for index, source in enumerate(variants):
            with self.subTest(index=index):
                source += '\nraise AssertionError("unreviewed source was executed")\n'
                with self.assertRaises(ValueError):
                    selected_arm_source(self.runtime, self.expected, source=source)

    def test_original_source_pair_refusals_are_preserved(self):
        changes = (
            {"schema": "unknown.source-pair"},
            {"hepta_repository": "another/repository"},
            {"hepta_source_sha": "a" * 64},
            {"hepta_source_sha": "A" * 40},
            {"hepta_source_sha": None},
            {"production_activated": True},
            {"production_activated": 0},
        )
        for change in changes:
            with self.subTest(change=change):
                self.write_pair(dict(self.pair, **change))
                with self.assertRaises(RuntimeError):
                    selected_arm_source(self.runtime, self.expected, source=self.source)
        raw = (json.dumps(self.pair)[:-1] + ',"hepta_source_sha":"' + self.expected + '"}').encode()
        self.write_pair(self.pair, raw=raw)
        with self.assertRaisesRegex(RuntimeError, "duplicate JSON key"):
            selected_arm_source(self.runtime, self.expected, source=self.source)

    def test_a_valid_other_pair_cannot_replace_the_independent_expected_source(self):
        other = "b" * 40 if self.expected != "b" * 40 else "a" * 40
        self.write_pair(dict(self.pair, hepta_source_sha=other))
        with self.assertRaisesRegex(ValueError, "independent active pair"):
            selected_arm_source(self.runtime, self.expected, source=self.source)


class DeclaredScalarSourceSelectionControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="hia-scalar-current-pair-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        (self.root / "tests").mkdir()
        (self.root / "config").mkdir()
        self.path = self.root / "tests/hia_scalar_call_mcp_integration.py"
        self.source = (ROOT / "tests/hia_scalar_call_mcp_integration.py").read_text()
        self.path.write_text(self.source)
        self.value = json.loads((ROOT / "config/hia-source-pair.json").read_bytes())
        self.pair_path = self.root / "config/hia-source-pair.json"
        self.write_pair(self.value)

    def write_pair(self, value):
        self.pair_path.write_text(json.dumps(value))

    def module(self):
        namespace = {"__name__": "_hia_scalar_current_pair_case", "__file__": str(self.path)}
        exec(compile(self.source, str(self.path), "exec"), namespace)
        return namespace

    def test_current_core_and_catalog_come_from_the_same_complete_declaration(self):
        actual = selected_scalar_pair(self.root, self.value["hepta_source_sha"], self.value["catalog_sha256"])
        self.assertEqual(actual, self.value)
        namespace = self.module()
        self.assertEqual(namespace["SELECTED_SOURCE_PAIR"], self.value)
        self.assertEqual(namespace["HEPTA_SOURCE"], self.value["hepta_source_sha"])
        self.assertEqual(namespace["CATALOG_SHA256"], self.value["catalog_sha256"])

    def test_independent_valid_source_and_catalog_are_read_without_hardcoded_heads(self):
        for core, catalog in (("1" * 40, "2" * 64), ("3" * 40, "4" * 64)):
            value = json.loads(json.dumps(self.value))
            value.update(hepta_source_sha=core, catalog_sha256=catalog)
            value["default_worker_installation"]["catalog_sha256"] = catalog
            self.write_pair(value)
            self.assertEqual(selected_scalar_pair(self.root, core, catalog), value)
            with self.assertRaisesRegex(ValueError, "independent active pair"):
                selected_scalar_pair(self.root, self.value["hepta_source_sha"], self.value["catalog_sha256"])

    def test_missing_and_invalid_core_catalog_and_scope_fields_are_refused(self):
        mutations = (("schema", "unknown"), ("hepta_repository", "other/Core"),
            ("hepta_source_sha", "main"), ("hepta_source_sha", "A" * 40),
            ("hepta_source_sha", True), ("catalog_sha256", "short"),
            ("catalog_sha256", "A" * 64), ("catalog_sha256", False),
            ("catalog_bytes", True), ("catalog_bytes", 0), ("catalog_bytes", (8 << 20) + 1),
            ("tool_count", True), ("tool_count", 11), ("production_activated", True),
            ("production_activated", 0))
        for field, value in mutations:
            changed = dict(self.value, **{field: value})
            self.write_pair(changed)
            with self.subTest(field=field, value=value), self.assertRaises(RuntimeError):
                self.module()
        for field in ("schema", "hepta_repository", "hepta_source_sha", "catalog_sha256",
                      "catalog_bytes", "tool_count", "production_activated", "default_worker_installation"):
            changed = dict(self.value)
            changed.pop(field)
            self.write_pair(changed)
            with self.subTest(missing=field), self.assertRaises(RuntimeError):
                self.module()

    def test_default_installation_keeps_the_exact_three_pins_and_catalog(self):
        original = self.value["default_worker_installation"]
        variants = (None, {}, dict(original, extra="0" * 64),
            dict(original, catalog_sha256="0" * 64), dict(original, worker_sha256=True),
            dict(original, backend_sha256="A" * 64),
            {key: value for key, value in original.items() if key != "worker_sha256"})
        for installation in variants:
            self.write_pair(dict(self.value, default_worker_installation=installation))
            with self.subTest(installation=installation), self.assertRaises(RuntimeError):
                self.module()

    def test_duplicate_nonfinite_and_unsafe_pair_files_are_refused(self):
        for raw in (b'{"schema":"one","schema":"two"}', b'{"value":NaN}', b" " * 65537, b""):
            self.pair_path.write_bytes(raw)
            with self.subTest(raw=raw[:40]), self.assertRaises((RuntimeError, ValueError)):
                self.module()
        self.write_pair(self.value)
        self.pair_path.chmod(0o666)
        with self.assertRaisesRegex(RuntimeError, "bounded owned"):
            self.module()
        self.pair_path.chmod(0o600)
        held = self.root / "held-pair.json"
        self.pair_path.rename(held)
        self.pair_path.symlink_to(held)
        with self.assertRaisesRegex(RuntimeError, "canonical nonsymlink"):
            self.module()
        self.pair_path.unlink()
        os.link(held, self.pair_path)
        with self.assertRaisesRegex(RuntimeError, "bounded owned"):
            self.module()

    def test_declaration_drift_is_refused_before_git_or_support_import(self):
        namespace = self.module()
        changed = dict(self.value, qualification="another complete declaration")
        self.write_pair(changed)
        with patch.object(namespace["subprocess"], "check_output") as command:
            with self.assertRaisesRegex(RuntimeError, "unchanged exact paired"):
                namespace["load_reviewed_support"](self.root, "a" * 40)
            command.assert_not_called()

    def test_main_and_consumer_refuse_drift_or_wrong_core_before_project_import(self):
        namespace = self.module()
        main_args = ["--runtime", str(self.root / "unused-runtime"),
            "--runtime-source", str(self.root), "--hepta", str(self.root),
            "--output", str(self.root / "unused-output"), "--expected-runtime-source", "a" * 40,
            "--expected-runtime-binary-sha256", "b" * 64]
        consumer_args = ["--runtime-source", str(self.root), "--hepta", str(self.root),
            "--state-root", str(self.root), "--artifact-root", str(self.root),
            "--import-cache", str(self.root / "unused-cache"), "--expected-runtime-source", "a" * 40]
        original_flags = namespace["sys"].flags
        class IsolatedFlags:
            isolated = 1
            def __getattr__(self, name):
                return getattr(original_flags, name)
        for expected, changed in (("0" * 40, self.value),
                (self.value["hepta_source_sha"], dict(self.value, qualification="changed after module capture"))):
            self.write_pair(changed)
            with patch.dict(namespace, {"load_reviewed_support": unittest.mock.Mock()}):
                with patch.object(namespace["sys"], "flags", IsolatedFlags()), \
                     patch.object(namespace["sys"], "dont_write_bytecode", True), \
                     patch.object(namespace["sys"], "platform", "linux"), \
                     patch.object(namespace["os"], "uname", return_value=SimpleNamespace(machine="x86_64")), \
                     patch.dict(os.environ, {"HEPTA_RUNTIME_JOB_ID": "scalar-current-pair-control"}):
                    with self.subTest(entry="main", expected=expected), self.assertRaisesRegex(
                            RuntimeError, "unchanged exact paired"):
                        namespace["main"](main_args + ["--expected-hepta-source", expected])
                    with self.subTest(entry="consumer", expected=expected), self.assertRaisesRegex(
                            RuntimeError, "unchanged exact paired"):
                        namespace["consumer_main"](consumer_args + ["--expected-hepta-source", expected])
                namespace["load_reviewed_support"].assert_not_called()

    def test_scalar_binding_mutations_are_refused_before_module_execution(self):
        marker = self.root / "must-not-exist"
        changes = (
            ('HEPTA_SOURCE = SELECTED_SOURCE_PAIR["hepta_source_sha"]', 'HEPTA_SOURCE = "0" * 40'),
            ('CATALOG_SHA256 = SELECTED_SOURCE_PAIR["catalog_sha256"]', 'CATALOG_SHA256 = "0" * 64'),
            ("SELECTED_SOURCE_PAIR = selected_source_pair(ROOT)",
             "SELECTED_SOURCE_PAIR = unknown_source_selector(ROOT)"),
            ("def selected_source_pair(runtime_source):", "def replaced_source_pair(runtime_source):"),
        )
        for before, after in changes:
            self.assertEqual(self.source.count(before), 1)
            source = self.source.replace(before, after) + "\nPath(" + repr(str(marker)) + ").write_text('executed')\n"
            with self.subTest(before=before), self.assertRaises(ValueError):
                selected_scalar_pair(self.root, self.value["hepta_source_sha"],
                                     self.value["catalog_sha256"], source=source)
            self.assertFalse(marker.exists())
        for suffix in ("\nHEPTA_SOURCE = '0' * 40\n", "\nselected_source_pair = None\n",
                       "\nfrom pathlib import Path as CATALOG_SHA256\n"):
            with self.subTest(suffix=suffix), self.assertRaises(ValueError):
                selected_scalar_pair(self.root, self.value["hepta_source_sha"],
                                     self.value["catalog_sha256"], source=self.source + suffix)

    def test_actual_complete_catalog_bytes_and_twelve_tools_remain_mandatory(self):
        raw = json.dumps({"tools": [{"name": "inert-" + str(index)} for index in range(12)]}).encode()
        selected = json.loads(json.dumps(self.value))
        selected.update(catalog_sha256=hashlib.sha256(raw).hexdigest(), catalog_bytes=len(raw))
        selected["default_worker_installation"]["catalog_sha256"] = selected["catalog_sha256"]
        self.write_pair(selected)
        namespace = self.module()
        core = self.root / "core"
        runtime = self.root / "runtime"
        (core / "docs").mkdir(parents=True)
        (runtime / "src/mcp").mkdir(parents=True)
        left = core / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json"
        right = runtime / "src/mcp/hia_tool_catalog.json"
        left.write_bytes(raw)
        right.write_bytes(raw)
        pins = dict(selected["default_worker_installation"])
        namespace["validate_pins"](pins, core, runtime, namespace["SELECTED_SOURCE_PAIR"])
        right.write_bytes(raw + b" ")
        with self.assertRaises(RuntimeError):
            namespace["validate_pins"](pins, core, runtime, namespace["SELECTED_SOURCE_PAIR"])
        right.write_bytes(raw)
        for change in (dict(pins, catalog_sha256="0" * 64), dict(pins, worker_sha256=True)):
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                namespace["validate_pins"](change, core, runtime, namespace["SELECTED_SOURCE_PAIR"])
        namespace["SELECTED_SOURCE_PAIR"]["catalog_bytes"] += 1
        with self.assertRaises(RuntimeError):
            namespace["validate_pins"](pins, core, runtime, namespace["SELECTED_SOURCE_PAIR"])
        eleven = json.dumps({"tools": list(range(11))}).encode()
        left.write_bytes(eleven)
        right.write_bytes(eleven)
        namespace["CATALOG_SHA256"] = hashlib.sha256(eleven).hexdigest()
        namespace["SELECTED_SOURCE_PAIR"]["catalog_bytes"] = len(eleven)
        pins["catalog_sha256"] = namespace["CATALOG_SHA256"]
        with self.assertRaises(RuntimeError):
            namespace["validate_pins"](pins, core, runtime, namespace["SELECTED_SOURCE_PAIR"])


if __name__ == "__main__":
    unittest.main()
