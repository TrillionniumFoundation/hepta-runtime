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
    assert ast.literal_eval(constants["PAIR"]) == "config/hia-source-pair.json"
    assert not {"HEPTA_SOURCE", "CATALOG_SHA256"} & constants.keys(), "scalar driver must use the admitted manifest"


class ActivePairControls(unittest.TestCase):
    def test_active_workflows_and_scalar_driver_select_one_exact_source_and_catalog(self):
        assert_manifest_source_bindings(ROOT)
        pair = json.loads((ROOT / "config/hia-source-pair.json").read_bytes())
        catalog = ROOT / "src/mcp/hia_tool_catalog.json"
        self.assertRegex(pair["hepta_source_sha"], r"^[0-9a-f]{40}$")
        self.assertEqual(pair["catalog_sha256"], hashlib.sha256(catalog.read_bytes()).hexdigest())
        self.assertEqual(pair["catalog_bytes"], catalog.stat().st_size)
        self.assertEqual(pair["default_worker_installation"]["catalog_sha256"], pair["catalog_sha256"])
        self.assertIs(pair["production_activated"], False)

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


if __name__ == "__main__":
    unittest.main()
