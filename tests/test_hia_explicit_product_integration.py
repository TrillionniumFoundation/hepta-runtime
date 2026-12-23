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


class ActivePairControls(unittest.TestCase):
    def test_current_worker_profile_matches_the_active_pair_and_keeps_historical_selection(self):
        profiles = runpy.run_path(str(
            ROOT / "hia/authoring/worker_terminal_failure_v1/source_profiles.py"))
        selected = profiles["selected"](profiles["CURRENT"])
        historical = profiles["selected"](profiles["HISTORICAL"])
        manager = profiles["selected"](profiles["SYSTEM_MANAGER_SUDO_N"])
        assignments = [node for node in ast.parse(
            (ROOT / "tests/hia_scalar_call_mcp_integration.py").read_text()).body
            if isinstance(node, ast.Assign) and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "HEPTA_SOURCE"]
        self.assertEqual(selected["core"], ast.literal_eval(assignments[0].value))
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
        assignments = [node for node in ast.parse(
            (ROOT / "tests/hia_scalar_call_mcp_integration.py").read_text()).body
            if isinstance(node, ast.Assign) and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "HEPTA_SOURCE"]
        self.assertEqual(len(assignments), 1)
        selected = ast.literal_eval(assignments[0].value)
        for path in ("docs/HIA_SOURCE_PAIR_INTEGRATION.md", "docs/HIA_AGENT_NATIVE_MCP.md",
                     "docs/ARM64_SIX_OWNER_SUBJECT_EXPORT.md", "docs/HIA_ARM64_GITHUB_QUALIFICATION.md"):
            with self.subTest(path=path):
                match = re.search(r"^#{2,3} Current source selection\n(.*?)(?=^#{1,3} |\Z)",
                                  (ROOT / path).read_text(), re.MULTILINE | re.DOTALL)
                self.assertIsNotNone(match, "current selection must be separate from historical evidence")
                pins = set(re.findall(r"(?<![0-9a-f])[0-9a-f]{40}(?![0-9a-f])", match.group(1)))
                self.assertEqual(pins, {selected}, "Agent entry and actual product selection differ")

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
        driver = ROOT / "tests/hia_scalar_call_mcp_integration.py"
        assignments = {}
        for node in ast.parse(driver.read_text()).body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                if node.targets[0].id in {"HEPTA_SOURCE", "CATALOG_SHA256"}:
                    assignments[node.targets[0].id] = ast.literal_eval(node.value)
        selected = assignments["HEPTA_SOURCE"]
        self.assertRegex(selected, r"^[0-9a-f]{40}$")
        for name, marker in (
            ("hia-common-native-integration.yml", "HEPTA_SOURCE_SHA:"),
            ("hia-audited-candidate-integration.yml", "HEPTA_SOURCE_SHA:"),
            ("hia-source-pair-integration.yml", "hepta_source_sha:"),
            ("hia-ubuntu2204-source-pair.yml", "hepta_source_sha:"),
            ("hia-explicit-product-integration.yml", "HEPTA_SOURCE_SHA:"),
        ):
            lines = (ROOT / ".github/workflows" / name).read_text().splitlines()
            pins = [pin for line in lines if marker in line
                    for pin in re.findall(r"'([0-9a-f]{40})'", line)]
            self.assertEqual(pins, [selected], name)
        catalog = ROOT / "src/mcp/hia_tool_catalog.json"
        self.assertEqual(assignments["CATALOG_SHA256"], hashlib.sha256(catalog.read_bytes()).hexdigest())
        pair = json.loads((ROOT / "config/hia-source-pair.json").read_bytes())
        self.assertEqual(pair["hepta_source_sha"], selected)
        self.assertEqual(pair["catalog_sha256"], assignments["CATALOG_SHA256"])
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


if __name__ == "__main__":
    unittest.main()
