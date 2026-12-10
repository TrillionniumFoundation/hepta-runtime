#!/usr/bin/env python3
"""Exercise outer workspace propagation and original terminal refusal boundaries.

The child processes and unrelated source/release admission are controlled here.
The original workspace reader and require_completed run on actual fixture files;
the four retained synthetic owner observations never execute an ELF or MCP tool.
These controls do not qualify a Rust release, native product or installation.
"""
from contextlib import ExitStack, redirect_stdout
import copy
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import types
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]


def load(path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(path.read_bytes(), str(path), "exec"), module.__dict__)
    return module


outer_controls = load(ROOT / "tests/test_hia_current_rust_native_campaign.py")
workspace_controls = load(ROOT / "tests/test_hia_current_native_workspace.py")
original_native = load(ROOT / "tests/hia_current_native_campaign.py")
workspace = workspace_controls.workspace


def encoded(value):
    return workspace.exact(value).encode() + b"\n"


class CurrentRustNativeWorkspaceTests(unittest.TestCase):
    def setUp(self):
        previous_umask = os.umask(0o022)
        self.addCleanup(os.umask, previous_umask)
        # The real ordinary-file reader admits the caller's owned files. Keep
        # that UID on hosted runners, whose account need not be UID 1000.
        self.operator_uid = os.geteuid() or 1000
        self.fixture = workspace_controls.CurrentNativeWorkspaceTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.parent = self.fixture.parent_fixture()
        self.runtime, self.source = self.fixture.runtime, self.fixture.source
        self.frozen = self.fixture.frozen
        self.subject_path = self.runtime / "tests/hia_current_rust_native_campaign.py"
        self.subject_path.write_bytes((ROOT / "tests/hia_current_rust_native_campaign.py").read_bytes())
        self.subject = load(self.subject_path)
        self.sources = {"runtime": {"commit": "a" * 40, "tree": "c" * 40},
                        "hepta": {"commit": "b" * 40, "tree": "d" * 40}}
        self.release = outer_controls.CompleteArchive()
        self.release.setUp()
        self.addCleanup(self.release.doCleanups)
        self.release.manifest = encoded({"files": self.release.files,
            "source_commit": self.sources["runtime"]["commit"],
            "source_tree": self.sources["runtime"]["tree"]})
        self.manifest_path = self.release.root / "manifest.json"
        self.archive_path = self.release.root / "release.tar.gz"
        self.manifest_path.write_bytes(self.release.manifest)
        self.archive_path.write_bytes(self.release.archive())
        for name, raw in self.release.payloads.items():
            if name.startswith("deploy/"):
                path = self.runtime / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(raw)
        for root, name in ((self.runtime, original_native.PIN_PATH),
                           (self.source, "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json"),
                           (self.runtime, "src/mcp/hia_tool_catalog.json"),
                           (self.runtime, "deploy/contracts/hepta-hia-agent-native-v1.json")):
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b'{"unexecuted_control":true}\n')
        (self.runtime / "Cargo.lock").write_bytes(b"unexecuted source admission control\n")
        self.children = outer_controls.CompleteChildReports()
        self.children.setUp()
        self.admission = self.children.rust["worker_installation_admission"]
        self.profile = self.children.rust["current_installed_profile"]
        self.parent["worker_installation_admission"] = self.admission
        self.runs = 0

    def run_outer(self, *, selected=True, receipt_change=None, parent_change=None,
                  during_rust=None, manifest=None):
        self.runs += 1
        output = self.fixture.root / ("outer-" + str(self.runs))
        events, commands, validations = [], [], []
        parent = copy.deepcopy(self.parent)
        if parent_change is not None:
            parent_change(parent)
        original_require_completed = workspace.require_completed

        def validate(actual, frozen):
            events.append("workspace")
            validations.append((copy.deepcopy(actual), copy.deepcopy(frozen)))
            return original_require_completed(actual, frozen)

        def capture(argv, owner_output, label, *, cwd, env, timeout):
            events.append(label)
            commands.append({"label": label, "argv": list(argv), "timeout": timeout})
            child = owner_output / label
            child.mkdir()
            if label == "native":
                (child / "acceptance").mkdir()
                (child / "acceptance/report.json").write_bytes(encoded(parent))
                value = copy.deepcopy(self.children.native)
                value.update(sources=self.sources, profile=original_native.PROFILE,
                    ssh={"target": "localhost", "disposable_owned_by_campaign": False})
                if selected:
                    value["workspace_inputs"] = json.loads(encoded(self.frozen))
                if receipt_change is not None:
                    receipt_change(value)
            else:
                self.assertEqual(label, "rust")
                value = copy.deepcopy(self.children.rust)
                value["sources"] = self.sources
                value["parent"] = self.subject.pin((owner_output / "native/acceptance/report.json").read_bytes())
                value["private_rust_release"]["manifest"] = self.subject.pin(self.release.manifest)
                if during_rust is not None:
                    during_rust()
            (child / "report.json").write_bytes(encoded(value))

        # Only unrelated expensive prerequisites are controlled. The outer's
        # native_result, rust_result, archive reader and physical release readback
        # stay real, as do all original workspace input and completion checks.
        modules = {
            "hia_current_rust_native_acceptance.py": types.SimpleNamespace(
                checkout_inventory=lambda root, head, ordinary: {"deploy/contract.json": {"control": True}},
                encoded=encoded, strict_json=workspace.document,
                private_rust_release=lambda *args: self.release.files),
            "hia_native_helper_mcp_integration.py": types.SimpleNamespace(
                source_identity=lambda root, head: self.sources["runtime" if root == self.runtime else "hepta"],
                clean_environment=lambda: {"PATH": ""}),
            "hia_current_native_campaign.py": types.SimpleNamespace(
                PIN_PATH=original_native.PIN_PATH, PROFILE=original_native.PROFILE,
                ACCEPTANCE_OBSERVER_SECONDS=original_native.ACCEPTANCE_OBSERVER_SECONDS,
                LIFECYCLE_OBSERVER_SECONDS=original_native.LIFECYCLE_OBSERVER_SECONDS,
                candidate=lambda value: {**self.sources["hepta"], "catalog_sha256": "e" * 64},
                catalogs=lambda *args: {"unexecuted_control": True},
                acceptance_parent=lambda *args: None),
            "hia_current_native_acceptance.py": types.SimpleNamespace(capture_owned=capture),
            "hia_installed_public_jobs_integration.py": outer_controls.public,
            "hia_current_native_installation.py": types.SimpleNamespace(
                admit_installation=lambda **kwargs: self.admission,
                bind_runtime_config=lambda **kwargs: self.profile),
            "hia_current_native_workspace.py": workspace,
        }

        def dependency(root, name, expected):
            self.assertEqual((root, expected), (self.runtime, self.sources["runtime"]["commit"]))
            return modules[name]

        def source_bytes(argv):
            self.assertEqual(argv, ["git", "--no-replace-objects", "-C", str(self.runtime),
                "show", self.sources["runtime"]["commit"] + ":" + self.subject.SELF])
            return self.subject_path.read_bytes()

        args = ["--runtime-source", str(self.runtime), "--hepta", str(self.source),
            "--runtime-release-archive", str(self.archive_path),
            "--runtime-release-manifest", str(self.manifest_path), "--output", str(output),
            "--expected-runtime-source", self.sources["runtime"]["commit"],
            "--expected-hepta-source", self.sources["hepta"]["commit"],
            "--runtime-release-archive-sha256", self.subject.pin(self.archive_path.read_bytes())["sha256"],
            "--runtime-release-manifest-sha256", self.subject.pin(self.release.manifest)["sha256"],
            "--ssh-target", "localhost"]
        if selected:
            args += ["--workspace-inputs", str(manifest or self.fixture.manifest)]
        with ExitStack() as stack:
            stack.enter_context(mock.patch.object(self.subject, "load", side_effect=dependency))
            stack.enter_context(mock.patch.object(self.subject.subprocess, "check_output", side_effect=source_bytes))
            stack.enter_context(mock.patch.object(self.subject.os, "geteuid", return_value=self.operator_uid))
            stack.enter_context(mock.patch.object(workspace, "require_completed", side_effect=validate))
            stack.enter_context(redirect_stdout(io.StringIO()))
            code = self.subject.main(args)
        report = workspace.document((output / "report.json").read_bytes())
        return code, report, events, commands, validations

    def test_explicit_cli_keeps_six_inputs_and_original_validation_before_and_after_rust(self):
        code, report, events, commands, validations = self.run_outer()
        self.assertEqual(code, 0, report.get("error"))
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(events, ["native", "workspace", "rust", "workspace"])
        self.assertEqual(len(report["workspace_inputs"]), 6)
        self.assertEqual(workspace.exact(report["workspace_inputs"]), workspace.exact(self.frozen))
        self.assertEqual(len(validations), 2)
        for parent, frozen in validations:
            self.assertEqual(workspace.exact(frozen), workspace.exact(self.frozen))
            self.assertEqual(workspace.exact(parent), workspace.exact(self.parent))
        native, rust = commands
        self.assertEqual(native["argv"].count("--workspace-inputs"), 1)
        self.assertEqual(native["argv"][native["argv"].index("--workspace-inputs") + 1], self.fixture.manifest)
        self.assertEqual(native["timeout"], 43200 + 8100)
        self.assertEqual(rust["timeout"], 3600)
        self.assertNotIn("--workspace-inputs", rust["argv"])
        for row in commands:
            self.assertEqual(row["argv"][1:3], ["-I", "-B"])
        for claim in ("real_fresh_agent", "general_runtime_host_replacement", "NDU_advantage_qualified",
                      "historical_F_D_qualified", "production_activated"):
            self.assertIs(report["claims"][claim], False)

    def test_omitted_optional_workspace_preserves_original_outer_route(self):
        code, report, events, commands, validations = self.run_outer(selected=False)
        self.assertEqual(code, 0, report.get("error"))
        self.assertEqual(events, ["native", "rust"])
        self.assertNotIn("workspace_inputs", report)
        self.assertEqual(validations, [])
        self.assertTrue(all("--workspace-inputs" not in row["argv"] for row in commands))

    def test_missing_partial_changed_or_type_coerced_child_inputs_stop_before_rust(self):
        name = workspace.MANIFEST
        def missing(value):
            del value["workspace_inputs"]
        def partial(value):
            del value["workspace_inputs"][name]
        def digest(value):
            value["workspace_inputs"][name]["sha256"] = "0" * 64
        def physical(value):
            value["workspace_inputs"][name]["physical"][1] += 1
        def type_change(value):
            value["workspace_inputs"][name]["bytes"] = float(value["workspace_inputs"][name]["bytes"])
        for change in (missing, partial, digest, physical, type_change):
            with self.subTest(change=change.__name__):
                code, report, events, _, validations = self.run_outer(receipt_change=change)
                self.assertEqual(code, 1)
                self.assertEqual(events, ["native"])
                self.assertEqual(validations, [])
                self.assertIn("same complete workspace inputs", report["error"]["message"])

    def test_original_cases_budget_tools_and_rollback_are_required_before_rust(self):
        def case(value):
            value["workspace_build"]["commands"].pop()
        def budget(value):
            value["workspace_build"]["commands"][0]["command"]["timeout_seconds"] = 21
        def tool(value):
            value["workspace_scenario"]["calls"] = [row for row in value["workspace_scenario"]["calls"]
                if row["tool"] != "hia_rollback"]
        def rollback(value):
            value["workspace_scenario"]["scenario"]["rollback"]["active_artifact"] = {"sha256": "b" * 64}
        for change in (case, budget, tool, rollback):
            with self.subTest(change=change.__name__):
                code, report, events, _, validations = self.run_outer(parent_change=change)
                self.assertEqual(code, 1)
                self.assertEqual(events, ["native", "workspace"])
                self.assertEqual(len(validations), 1)
                self.assertTrue(report["error"]["message"].startswith("installed workspace:"))

    def test_same_bytes_on_new_inode_during_rust_fail_original_terminal_readback(self):
        path = Path(self.parent["workspace_build"]["commands"][0]["stdout"]["path"])
        original = path.read_bytes()
        def replace():
            mode = path.stat().st_mode & 0o777
            path.rename(path.with_name("retained-original-stdout"))
            path.write_bytes(original)
            path.chmod(mode)
        code, report, events, _, validations = self.run_outer(during_rust=replace)
        self.assertEqual(path.read_bytes(), original)
        self.assertEqual(code, 1)
        self.assertEqual(report["status"], "HOLD")
        self.assertEqual(events, ["native", "workspace", "rust", "workspace"])
        self.assertEqual(len(validations), 2)
        self.assertIn("workspace native stream changed", report["error"]["message"])
        self.assertIs(report["claims"]["same_source_installed_rust_native_mcp_recovery"], False)

    def test_other_manifest_is_rejected_before_any_child(self):
        path = self.fixture.root / "same-bytes-other-manifest.json"
        path.write_bytes(self.fixture.manifest.read_bytes())
        code, report, events, _, _ = self.run_outer(manifest=path)
        self.assertEqual(code, 1)
        self.assertEqual(events, [])
        self.assertIn("complete committed workspace fixture", report["error"]["message"])

    def test_changed_frozen_payload_is_rejected_before_any_child(self):
        path = self.runtime / "tests/fixtures/hia_current_native_workspace/candidate.json"
        path.write_bytes(path.read_bytes() + b" ")
        code, report, events, _, _ = self.run_outer()
        self.assertEqual(code, 1)
        self.assertEqual(events, [])
        self.assertIn("complete frozen workspace input differs", report["error"]["message"])

    def test_selected_workflow_passes_explicit_workspace_and_runs_all_original_controls(self):
        workflow = (ROOT / ".github/workflows/hia-current-rust-native-campaign.yml").read_text()
        native = workflow.split("\n  installed-rust-native:\n", 1)[1]
        self.assertIn('--workspace-inputs "$GITHUB_WORKSPACE/' + workspace.MANIFEST + '"', native)
        self.assertIn("test_hia_current_native_workspace", native)
        self.assertIn("test_hia_current_rust_native_workspace", native)
        result = subprocess.run([sys.executable, "-I", "-B", str(self.subject_path), "--help"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertIn(b"--workspace-inputs", result.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
