"""Finite source/hostile-evidence controls; no HIA image is mapped or invoked."""
from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("slot_result_outcome_under_test",
    ROOT / "tests/hia_slot_result_mcp_outcome.py")
OWNER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(OWNER)
WORKFLOW = ROOT / ".github/workflows/hia-slot-result-native-mcp.yml"
ORIGINAL_WORKFLOW = ROOT / "docs/qualification/slot-result-mcp-v2/original/hia-explicit-product-integration.yml"


def fixture():
    runtime, hepta = "1" * 40, "2" * 40
    cold = b'{"synthetic_source_control":true}\n'
    sources = {name: {"commit": commit, "tree": "3" * 40, "object_format": "sha1", "complete_file_count": 17}
               for name, commit in (("runtime", runtime), ("hepta", hepta))}
    before = {"schema": "hepta.runtime.consumer-lane-source-pair.v1", "status": "PASS", "phase": "before",
        "fresh_complete_Git_blob_and_mode_check": True, "sources": sources, "catalog_sha256": "4" * 64,
        "implementations": {"scripts/" + name + ".py": {"bytes": 10, "sha256": "5" * 64}
            for name in ("source_byte_boundary", "qualification_path_fence", "local_qualification")}}
    after = copy.deepcopy(before)
    after["phase"] = "after"
    identities = {role: {"selector": selector, "schema": schema, "compiler_sha256": "6" * 64,
        "manifest_sha256": "7" * 64, "image_sha256": "8" * 64, "source_sha256": "9" * 64}
        for role, (selector, schema) in OWNER.ROLES.items()}
    files = {role + "/" + kind: {"path": "/synthetic/" + role + "/" + kind,
        "bytes": 1, "sha256": "a" * 64}
        for role in OWNER.ROLES for kind in ("manifest", "image", "build")}
    prepared = {"schema": "hepta.runtime.native-slot-result-preparation.v1", "status": "PASS",
        "wall_budget_seconds": 60, "elapsed_seconds": 1.0,
        "slot_result_decision_and_serialization_built": True, "slot_result_native_invocation_qualified": False,
        "production_activated": False, "whole_worker_native": False,
        "compiler_sha256": "6" * 64, "cold_report_sha256": hashlib.sha256(cold).hexdigest(),
        "identities": identities, "files": files}
    scope = {"result_owner": OWNER.ROLES["slot_result"][0],
        "decision_and_result_JSON_owner": "source_selected_HIA_slot_result",
        "original_identity_only_scene_preserved": True, "original_eleven_tool_loop_preserved": True,
        "worker_report_and_SQLite_adapters_hosted": True,
        "exact_result_native_entry_count_measured": False, "whole_worker_native": False,
        "production_deployed": False, "formal_proof": False, "execution_authority_granted": False}
    slot = {"status": "PASS", "scope": scope, "preparation": prepared,
        "components_after": copy.deepcopy({"identities": identities, "files": files}),
        "observations": {name: {} for name in OWNER.OBSERVATIONS},
        "original_workers": {name: {} for name in OWNER.OBSERVATIONS}, "bundle_sha256": "b" * 64,
        "installation": {"catalog_sha256": "4" * 64, "native_helpers_sha256": "b" * 64}}
    pair = {name: {key: item[key] for key in ("commit", "tree")} for name, item in sources.items()}
    report = {"schema": "hepta.runtime.hia-native-helper-integration.v1", "status": "PASS",
        "cleanup_errors": [], "sources": pair, "sources_after": copy.deepcopy(pair),
        "checks": {name: True for name in OWNER.REQUIRED_CHECKS}, "native_slot_status": slot}
    return dict(outcomes={name: "success" for name in OWNER.STAGES}, before=before, after=after,
                report=report, cold_raw=cold, expected_runtime=runtime, expected_hepta=hepta)


class OutcomeControls(unittest.TestCase):
    def test_complete_finite_fixture_is_admitted(self):
        value = fixture()
        self.assertIs(OWNER.assess(**value), value["report"]["native_slot_status"]["preparation"])

    def test_each_original_stage_requires_actual_success(self):
        for name in OWNER.STAGES:
            for result in ("", "queued", "cancelled", "failure", "skipped", True, 1):
                with self.subTest(stage=name, result=result):
                    value = fixture(); value["outcomes"][name] = result
                    with self.assertRaises(ValueError): OWNER.assess(**value)

    def test_extra_or_missing_stage_is_refused(self):
        for extra in (True, False):
            value = fixture()
            if extra: value["outcomes"]["replacement"] = "success"
            else: del value["outcomes"]["native_mcp"]
            with self.assertRaises(ValueError): OWNER.assess(**value)

    def test_source_tuple_count_and_terminal_attestation_are_bound(self):
        for action in (
            lambda v: v["before"]["sources"]["runtime"].update(commit="f" * 40),
            lambda v: v["before"]["sources"]["hepta"].update(complete_file_count=True),
            lambda v: v["after"]["sources"]["hepta"].update(tree="e" * 40),
            lambda v: v["after"].update(fresh_complete_Git_blob_and_mode_check=1),
            lambda v: v["after"].update(status="HOLD"),
            lambda v: v["after"]["implementations"].pop("scripts/source_byte_boundary.py"),
        ):
            value = fixture(); action(value)
            with self.assertRaises(ValueError): OWNER.assess(**value)

    def test_every_original_behavior_check_is_required_and_typed(self):
        for name in OWNER.REQUIRED_CHECKS:
            for replacement in (None, 1, False):
                value = fixture()
                if replacement is None: del value["report"]["checks"][name]
                else: value["report"]["checks"][name] = replacement
                with self.assertRaises(ValueError): OWNER.assess(**value)

    def test_failed_or_unclean_original_scene_cannot_pass(self):
        for change in ({"status": "HOLD"}, {"cleanup_errors": ["original owner unknown"]},
                       {"cleanup_errors": None}, {"schema": "different"}):
            value = fixture(); value["report"].update(change)
            with self.assertRaises(ValueError): OWNER.assess(**value)

    def test_mcp_cannot_borrow_another_source_tuple(self):
        value = fixture(); value["report"]["sources_after"]["runtime"]["commit"] = "c" * 40
        with self.assertRaises(ValueError): OWNER.assess(**value)

    def test_result_owner_and_scope_do_not_become_whole_worker_authority(self):
        for key, replacement in (("result_owner", "other"), ("whole_worker_native", True),
            ("production_deployed", 0), ("execution_authority_granted", True),
            ("exact_result_native_entry_count_measured", True),
            ("worker_report_and_SQLite_adapters_hosted", False)):
            value = fixture(); value["report"]["native_slot_status"]["scope"][key] = replacement
            with self.assertRaises(ValueError): OWNER.assess(**value)

    def test_three_owner_builder_budget_and_original_qualification_are_preserved(self):
        for change in ({"wall_budget_seconds": 600}, {"wall_budget_seconds": True},
                       {"elapsed_seconds": 60.0}, {"elapsed_seconds": float("nan")},
                       {"elapsed_seconds": True}, {"slot_result_native_invocation_qualified": True}):
            value = fixture(); value["report"]["native_slot_status"]["preparation"].update(change)
            with self.assertRaises(ValueError): OWNER.assess(**value)

    def test_cold_report_cannot_be_replaced_by_an_old_origin(self):
        value = fixture(); value["cold_raw"] += b" "
        with self.assertRaises(ValueError): OWNER.assess(**value)

    def test_all_three_roles_and_all_nine_original_files_are_required(self):
        for role in OWNER.ROLES:
            value = fixture(); del value["report"]["native_slot_status"]["preparation"]["identities"][role]
            with self.assertRaises(ValueError): OWNER.assess(**value)
        for name in fixture()["report"]["native_slot_status"]["preparation"]["files"]:
            value = fixture(); del value["report"]["native_slot_status"]["preparation"]["files"][name]
            with self.assertRaises(ValueError): OWNER.assess(**value)

    def test_selected_image_compiler_and_final_readback_cannot_drift(self):
        for action in (
            lambda s: s["preparation"]["identities"]["slot_result"].update(compiler_sha256="c" * 64),
            lambda s: s["components_after"]["files"]["slot_result/image"].update(bytes=True),
            lambda s: s["installation"].update(catalog_sha256="d" * 64),
            lambda s: s["installation"].update(native_helpers_sha256="e" * 64),
        ):
            value = fixture(); action(value["report"]["native_slot_status"])
            with self.assertRaises(ValueError): OWNER.assess(**value)

    def test_each_original_state_and_durable_owner_is_required(self):
        for kind in ("observations", "original_workers"):
            for name in OWNER.OBSERVATIONS:
                value = fixture(); del value["report"]["native_slot_status"][kind][name]
                with self.assertRaises(ValueError): OWNER.assess(**value)


class CaptureControls(unittest.TestCase):
    def test_regular_capture_is_exact_and_rechecked(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "original"; path.write_bytes(b"original")
            capture = OWNER.Captures(); self.assertEqual(capture.take(path), b"original")
            capture.recheck(); self.assertEqual(capture.pins()[str(path)]["bytes"], 8)

    def test_same_bytes_replaced_inode_is_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "original"; path.write_bytes(b"same")
            capture = OWNER.Captures(); capture.take(path)
            other = Path(folder) / "other"; other.write_bytes(b"same"); other.replace(path)
            with self.assertRaises(ValueError): capture.recheck()

    def test_changed_original_capture_cannot_be_refreshed(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "original"; path.write_bytes(b"first")
            capture = OWNER.Captures(); capture.take(path); path.write_bytes(b"second")
            with self.assertRaises(ValueError): capture.take(path)

    def test_symlink_hardlink_and_fifo_are_refused_without_blocking_open(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder); path = root / "original"; path.write_bytes(b"original")
            link = root / "link"; link.symlink_to(path)
            with self.assertRaises(ValueError): OWNER.Captures().take(link)
            link.unlink(); os.link(path, link)
            with self.assertRaises(ValueError): OWNER.Captures().take(link)
            fifo = root / "fifo"; os.mkfifo(fifo)
            with self.assertRaises(ValueError): OWNER.Captures().take(fifo)

    def test_duplicate_json_keys_and_nonfinite_values_are_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "evidence"
            for raw in (b'{"status":"HOLD","status":"PASS"}', b'{"count":NaN}'):
                path.write_bytes(raw)
                with self.assertRaises(ValueError): OWNER.Captures().json(path)


def workflow_body(text, identifier):
    marker = "        id: " + identifier + "\n"
    position = text.index(marker)
    start = text.index("        run: |\n", position) + len("        run: |\n")
    end = text.find("\n      - name:", start)
    return text[start:end if end >= 0 else len(text)].rstrip()


class WorkflowControls(unittest.TestCase):
    def test_exact_fixed_pair_and_ephemeral_runner_are_explicit(self):
        text = WORKFLOW.read_text()
        self.assertIn("HEPTA_SOURCE_SHA: 'a4a87186313f4fbc180702b8977ea5827d979536'", text)
        self.assertIn("RUNTIME_SOURCE_SHA: ${{ github.event.pull_request.head.sha || github.sha }}", text)
        self.assertIn("runs-on: ubuntu-24.04", text)
        self.assertIn("timeout-minutes: 60", text)
        self.assertIn("contents: read", text)
        self.assertIn("persist-credentials: false", text)

    def test_both_original_complete_source_inspector_bodies_are_unchanged(self):
        original, current = ORIGINAL_WORKFLOW.read_text(), WORKFLOW.read_text()
        for identifier in ("source_before", "source_after"):
            self.assertEqual(workflow_body(current, identifier), workflow_body(original, identifier))

    def test_fresh_original_cold_command_has_no_budget_override(self):
        body = workflow_body(WORKFLOW.read_text(), "cold")
        self.assertEqual(body, workflow_body(ORIGINAL_WORKFLOW.read_text(), "cold"))
        self.assertIn("tools/replay_hia_selfhost_cold.py", body)

    def test_exact_locked_runtime_build_is_not_a_full_rust_qualification_claim(self):
        self.assertEqual(workflow_body(WORKFLOW.read_text(), "build"),
                         workflow_body(ORIGINAL_WORKFLOW.read_text(), "build"))
        self.assertNotIn("nextest", WORKFLOW.read_text())

    def test_native_scene_has_only_the_explicit_slot_flags_and_original_fixture(self):
        body = workflow_body(WORKFLOW.read_text(), "native_mcp")
        self.assertIn("--native-slot-status --native-slot-result", body)
        self.assertIn("--allow-disposable-sshd", body)
        self.assertIn('--expected-runtime-source "$RUNTIME_SOURCE_SHA"', body)
        self.assertIn('--expected-hepta-source "$HEPTA_SOURCE_SHA"', body)
        self.assertNotIn("--existing-dev-ssh-target", body)
        self.assertNotIn("--selfhost", body)

    def test_all_original_actual_stage_outcomes_are_collected(self):
        text = WORKFLOW.read_text()
        for stage in OWNER.STAGES:
            self.assertIn(stage.upper() + "_OUTCOME: ${{ steps." + stage + ".outcome }}", text)
        self.assertIn("if: always()", text)
        self.assertIn("tests/hia_slot_result_mcp_outcome.py", text)

    def test_disposable_private_authentication_files_are_not_uploaded(self):
        text = WORKFLOW.read_text()
        block = text[text.index("      - name: Retain actual cold source and public MCP evidence"):]
        paths = block.split("          path: |\n", 1)[1].split("          if-no-files-found:", 1)[0]
        self.assertEqual([line.strip() for line in paths.splitlines()], [
            "${{ runner.temp }}/hia-consumer-stage/", "${{ runner.temp }}/hia-consumer-cold.json",
            "${{ runner.temp }}/hia-consumer-cold.cold/", "${{ runner.temp }}/hia-slot-result-mcp/"])
        self.assertNotIn(".private", paths)

    def test_component_protocol_is_the_actual_original_consumer_definition(self):
        tree = ast.parse((ROOT / "tests/hia_native_helper_mcp_integration.py").read_bytes())
        constants = {}
        for node in tree.body:
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id in {
                            "NATIVE_SLOT_STATUS_COMPONENTS", "NATIVE_SLOT_RESULT_COMPONENT"}:
                        constants[target.id] = ast.literal_eval(node.value)
        roles = {item["role"]: (item["selector"], item["schema"]) for item in
            (*constants["NATIVE_SLOT_STATUS_COMPONENTS"], constants["NATIVE_SLOT_RESULT_COMPONENT"])}
        self.assertEqual(roles, OWNER.ROLES)


if __name__ == "__main__":
    unittest.main()
