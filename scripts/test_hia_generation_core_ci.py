#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Fourth-profile record boundary controls; fixtures never execute native code."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(path.read_bytes(), str(path), "exec"), module.__dict__)
    return module


ci = load("generation_core_ci_controls", ROOT / "scripts/hia_generation_core_ci.py")
old = load("previous_ci_control_fixtures", ROOT / "scripts/test_hia_current_module_core_ci.py")

INSTALLATION_SCHEMA = "hepta.audit.current-v9-generation-native-core-installation.v1"
PACKAGE_REFUSALS = ("release-claim", "old-M0-Core-profile", "extra-file", "foreign-checkout",
    "missing-nine-field-custody", "whole-worker-claim", "current-source", "wrong-helper",
    "cold-substitution", "unknown-owner", "native-window", "full-output-tail")


def original(path, expected):
    actual = ci.previous.original_pin(path)
    ci.previous.require(ci.previous.same_bound_value(actual, expected), "original nine-field custody changed")
    return ci.previous.snapshot(path)[0]



class CoreRecordControls(unittest.TestCase):
    write = old.SelectionControls.write
    owner = staticmethod(old.SelectionControls.owner)
    generation_records = old.SelectionControls.generation_records
    installation_records = old.SelectionControls.installation_records

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-generation-core-records-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.fixture = old.SelectionControls("runTest")
        self.fixture.root = self.root
        self.selection = self.fixture.m3_for_core()
        selected, _, _manifest, lineage, _generation = old.ci.generation_manifest_selection_from_file(self.selection)
        self.m3 = Path(selected["manifest"]["path"])
        self.checkout = lineage["baseline"]

    @staticmethod
    def pin(path):
        return ci.previous.original_pin(path)

    @staticmethod
    def scope():
        return {**{name: False for name in (
            "default_selected", "release_qualified", "execution_authority", "whole_worker_self_hosted",
            "general_refinement_proved", "full_cold_qualification_inherited",
            "retained_observation_restores_physical_custody", "original_generation_records_rewritten")},
            "core_native_compile_calls": 1, "core_native_compile_wall_seconds": 20,
            "core_native_compile_cpu_seconds": 10, "core_native_compile_address_bytes": 256 << 20,
            "core_native_compile_stack_bytes": 8 << 20, "cleanup_seconds": 3,
            "worker_complete_compiler_object_executions": 0}

    def core(self, interrupted):
        # Reuse the complete main fixture and its stronger M3/Core consumer.
        return self.fixture.core_records(self.selection, interrupted)

    def selected_core(self):
        interrupted = self.core(True)
        interruption = self.write("core-interruption-selection.json",
            ci.select_interruption(interrupted, self.selection, 1))
        root = self.core(False)
        manifest = root / "installation-files/module-generation-core-manifest.json"
        selected = self.write("core-manifest-selection.json", ci.select_manifest(manifest, self.selection, interruption))
        return root, manifest, interruption, selected

    def test_complete_original_core_interruption_and_separate_recovery_are_selected(self):
        root, manifest, interruption, selection = self.selected_core()
        observed, _ = ci.checked_manifest(selection)
        self.assertEqual(observed["manifest"]["sha256"], sha256(manifest.read_bytes()).hexdigest())
        self.assertNotEqual(str(Path(observed["build_report"]["path"]).parent), json.loads(interruption.read_bytes())["root"])
        self.assertFalse(observed["mcp_qualification_inherited"])
        self.assertTrue(observed["selection_only"])

    def test_equal_bytes_in_new_inode_do_not_restore_original_custody(self):
        root = self.core(True)
        path = root / "native/owner.json"
        copy = self.write("replacement.json", path.read_bytes())
        os.replace(copy, path)
        with self.assertRaises(ValueError):
            ci.select_interruption(root, self.selection, 1)

    def test_adapter_retains_main_original_m3_candidate_custody(self):
        _root, _manifest, _interruption, selection = self.selected_core()
        path = self.root / "generations/m3-modules/compiled.elf"
        replacement = self.write("replacement-m3.bin", path.read_bytes())
        os.replace(replacement, path)
        with self.assertRaisesRegex(ValueError, "original admitted M3 candidate"):
            ci.checked_manifest(selection)

    def test_original_fifo_is_rejected_without_waiting_for_a_writer(self):
        fifo = self.root / "not-an-original-file"
        os.mkfifo(fifo, 0o600)
        actual_open = os.open
        def nonblocking_open(path, flags, *args, **kwargs):
            self.assertTrue(flags & os.O_NONBLOCK)
            return actual_open(path, flags, *args, **kwargs)
        with patch.object(ci.previous.os, "open", side_effect=nonblocking_open):
            with self.assertRaisesRegex(ValueError, "custody"):
                ci.previous.original_pin(fifo)

    def test_build_and_interruption_require_original_process_request_bytes(self):
        for interrupted in (True, False):
            root = self.core(interrupted)
            path = root / "native/owner.json.request.json"
            raw = path.read_bytes()
            self.write(path, {**json.loads(raw), "wrong_request_bytes": True})
            with self.subTest(interrupted=interrupted, changed="hash"), self.assertRaisesRegex(ValueError, "process request"):
                ci.previous.generation_core_records(root, self.selection, interrupted)
            path.unlink()
            with self.subTest(interrupted=interrupted, changed="missing"), self.assertRaises(OSError):
                ci.previous.generation_core_records(root, self.selection, interrupted)

    def test_builder_process_contract_refuses_repinning_another_command_or_bound(self):
        root = self.core(True)
        folder = root / "native"
        path = folder / "owner.json.request.json"
        request = json.loads(path.read_bytes())
        owner = json.loads((folder / "owner.json").read_bytes())
        for name, value in (("command", ["/inert-fixture/python", "-c", "another process"]),
                            ("cwd", str(root)), ("qualification_seconds", 21),
                            ("cleanup_seconds", 4), ("deadline_ns", request["deadline_ns"] + 1),
                            ("env", {"PATH": "/untrusted"}), ("implementation_sha256", "0" * 64)):
            self.write(path, {**request, name: value})
            changed_owner = {**owner, "request_sha256": sha256(path.read_bytes()).hexdigest()}
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "process request"):
                ci.previous.require_generation_core_process(changed_owner, folder, Path(self.checkout["root"]),
                    request["command"][1:], cwd=folder, child_prefix="child.")

    def test_symlink_hardlink_and_same_size_changed_bytes_are_rejected(self):
        path = self.write("ordinary.bin", b"ordinary source")
        pin = self.pin(path)
        self.assertEqual(original(path, pin), b"ordinary source")
        link = self.root / "symbolic.bin"
        link.symlink_to(path)
        with self.assertRaisesRegex(ValueError, "canonical"):
            original(link, pin)
        hard = self.root / "hard.bin"
        os.link(path, hard)
        with self.assertRaisesRegex(ValueError, "custody"):
            original(path, pin)
        hard.unlink()
        path.write_bytes(b"modified source")
        with self.assertRaises(ValueError):
            original(path, pin)

    def test_interruption_requires_exact_exit_one_and_no_publication(self):
        root = self.core(True)
        for value in (0, -15, 2, True):
            with self.subTest(value=value), self.assertRaises(ValueError):
                ci.select_interruption(root, self.selection, value)
        (root / "installation-files").mkdir()
        with self.assertRaises(ValueError):
            ci.select_interruption(root, self.selection, 1)

    def test_core_counts_boolean_aliases_and_missed_cleanup_never_pass(self):
        root = self.core(True)
        path = root / "installation-result.json"
        saved = json.loads(path.read_bytes())
        for key, value in (("core_native_calls_reconciled", 0), ("core_native_calls_reconciled", True),
                           ("original_generation_native_calls_reconciled", 174),
                           ("original_installation_native_calls_reconciled", 15),
                           ("actual_m3_core_compiler_executed", False),
                           ("worker_complete_compiler_object_executions", False)):
            self.write(path, {**saved, key: value})
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                ci.select_interruption(root, self.selection, 1)
        for key, value in (("timed_out", True), ("returncode", 0), ("qualification_seconds", 21),
                           ("cleanup_seconds", 4), ("cleanup", {"complete": False})):
            changed = deepcopy(saved)
            changed["owner"][key] = value
            self.write(path, changed)
            with self.subTest(owner=key), self.assertRaises(ValueError):
                ci.select_interruption(root, self.selection, 1)

    def test_original_source_and_original_m3_are_rechecked(self):
        root = self.core(True)
        after = root / "source-after.json"
        before = after.read_bytes()
        after.write_bytes(b"changed current source")
        with self.assertRaises(ValueError):
            ci.select_interruption(root, self.selection, 1)
        after.write_bytes(before)
        self.m3.write_bytes(self.m3.read_bytes() + b" ")
        with self.assertRaises(ValueError):
            ci.select_interruption(root, self.selection, 1)

    def test_recovery_selection_rechecks_interruption_and_all_retained_members(self):
        root, manifest, interruption, selected = self.selected_core()
        (root / "installation-files/core-admission.image.bin").write_bytes(b"changed")
        with self.assertRaises(ValueError):
            ci.checked_manifest(selected)
        (self.root / "core-interrupted/native/interrupted-core.json").write_bytes(b"changed")
        with self.assertRaises(ValueError):
            ci.select_manifest(manifest, self.selection, interruption)

    def controls(self):
        source, _manifest, _interrupt, selection = self.selected_core()
        selected = json.loads(selection.read_bytes())
        proof = json.loads((source / "core-build.json").read_bytes())
        root = self.root / "core-controls"
        source_root = Path(self.checkout["root"])
        implementation = source_root / "tools/hia_selfhost_process_owner.py"
        self.assertTrue(implementation.is_file())
        implementation_pin = sha256(implementation.read_bytes()).hexdigest()
        for name in ("source-before.json", "source-after.json"):
            self.write(root / name, (source / name).read_bytes())
        report = {"schema": "hepta.audit.current-v9-generation-native-core-controls.v1",
            "status": "ACTUAL_CURRENT_M3_NATIVE_CORE_CONTROLS_PASS", "head": self.checkout["head"],
            "manifest_sha256": selected["manifest"]["sha256"], "source_unchanged": True,
            "source_checkout": self.checkout, "source_checkout_after": self.checkout,
            "package_positives": [{"name": name} for name in (
                "original-M3-Core-builder-package", "same-bytes-original-custody-retained")],
            "package_rejections": [{"name": name} for name in PACKAGE_REFUSALS],
            "native_cases": [], "scope": {"native_case_wall_seconds": 20, "cleanup_seconds": 3,
                "host_declaration_and_body_functions_forbidden_in_native_cases": True,
                "rust_mcp_exercised": False, "ordinary_worker_exercised": False,
                "copied_package_restores_physical_custody": False, "all_input_refinement_proved": False,
                "generated_object_invocations": 0, "input_bytes_limit": 8388608, "nodes_limit": 262144,
                "depth_limit": 64, "functions_limit": 1024, "blocks_per_function_limit": 4096}}
        for name in ("words", "complete", "borrowed-export"):
            directory = root / ("native-" + name)
            process = self.write(directory / "owner.json.request.json", {
                "schema": "hepta.hia.selfhost-process-owner.v1", "cwd": str(source_root),
                "command": ["/inert-fixture/python", "-I", "-S", "-B",
                    str(source_root / "experiments/hia_compiler_modules_v9_generations/run_core_controls.py"),
                    "--manifest", selected["manifest"]["path"], "--manifest-sha256", selected["manifest"]["sha256"],
                    "--expected-head", self.checkout["head"], "--output", str(directory), "--native-case", name],
                "qualification_seconds": 20, "cleanup_seconds": 3, "parent_pid": 123,
                "started_ns": 10, "deadline_ns": 20_000_000_010, "implementation_sha256": implementation_pin,
                "stdout_path": str(directory / "stdout.raw"), "stderr_path": str(directory / "stderr.raw"),
                "receipt_path": str(directory / "owner.json"), "env": {"PATH": "/usr/bin:/bin",
                    "LANG": "C", "LC_ALL": "C", "TZ": "UTC", "PYTHONDONTWRITEBYTECODE": "1"}})
            owner = {**self.owner(0, 20), "subreaper_enabled": True, "parent_pid": 123,
                "implementation_sha256": implementation_pin, "request_sha256": sha256(process.read_bytes()).hexdigest()}
            raw_owner = self.write(directory / "owner.json", owner)
            value = {"status": "ACTUAL_M3_NATIVE_CORE_CASE_PASS", "case": name,
                "head": self.checkout["head"], "source_map_sha256": proof["source_map_sha256"],
                "manifest_sha256": selected["manifest"]["sha256"], "source_unchanged": True}
            result = self.write(directory / "result.json", value)
            report["native_cases"].append({"case": name, "directory": directory.name, "result": value,
                "result_sha256": sha256(result.read_bytes()).hexdigest(),
                "owner": {**owner, "receipt_sha256": sha256(raw_owner.read_bytes()).hexdigest(), "supervisor_returncode": 0}})
        self.write(root / "report.json", report)
        return root, selection, report

    def test_all_twelve_package_refusals_and_three_case_owners_are_mandatory(self):
        root, selection, saved = self.controls()
        observed = ci.select_controls(root, selection)
        self.assertEqual((observed["package_positives"], observed["package_refusals"], observed["native_cases"]), (2, 12, 3))
        self.assertFalse(observed["mcp_qualification_inherited"])
        for key in ("package_positives", "package_rejections", "native_cases"):
            for index in range(len(saved[key])):
                changed = deepcopy(saved)
                del changed[key][index]
                self.write(root / "report.json", changed)
                with self.subTest(key=key, index=index), self.assertRaises(ValueError):
                    ci.select_controls(root, selection)

    def test_controls_may_not_expand_limits_change_source_or_replace_raw_case(self):
        root, selection, saved = self.controls()
        for key in ("native_case_wall_seconds", "cleanup_seconds", "input_bytes_limit", "nodes_limit",
                    "depth_limit", "functions_limit", "blocks_per_function_limit"):
            changed = deepcopy(saved)
            changed["scope"][key] += 1
            self.write(root / "report.json", changed)
            with self.subTest(key=key), self.assertRaises(ValueError):
                ci.select_controls(root, selection)
        changed = deepcopy(saved)
        changed["source_checkout"] = changed["source_checkout_after"] = {**self.checkout, "head": "d" * 40}
        self.write(root / "report.json", changed)
        with self.assertRaises(ValueError):
            ci.select_controls(root, selection)
        self.write(root / "report.json", saved)
        self.write(root / "native-complete/result.json", {"status": "ACTUAL_M3_NATIVE_CORE_CASE_PASS"})
        with self.assertRaisesRegex(ValueError, "case result differs"):
            ci.select_controls(root, selection)

    def test_controls_retain_and_require_each_original_process_request(self):
        root, selection, _saved = self.controls()
        observed = ci.select_controls(root, selection)
        self.assertEqual(len(observed["native_originals"]), 3)
        path = root / "native-complete/owner.json.request.json"
        raw = path.read_bytes()
        self.assertEqual(observed["native_originals"][1]["process_request"]["sha256"], sha256(raw).hexdigest())
        self.write(path, {**json.loads(raw), "changed_request_bytes": True})
        with self.assertRaisesRegex(ValueError, "process request"):
            ci.select_controls(root, selection)
        path.write_bytes(raw)
        path.unlink()
        with self.assertRaises(OSError):
            ci.select_controls(root, selection)

    def test_controls_reject_wrong_process_even_when_owner_is_repinned(self):
        root, selection, saved = self.controls()
        directory = root / "native-words"
        path = directory / "owner.json.request.json"
        original_process = json.loads(path.read_bytes())
        original_owner = json.loads((directory / "owner.json").read_bytes())
        for name, value in (("command", ["/inert-fixture/python", "-c", "different owner"]),
                            ("cwd", str(root)), ("qualification_seconds", 21),
                            ("cleanup_seconds", 4), ("implementation_sha256", "0" * 64)):
            self.write(path, {**original_process, name: value})
            owner = {**original_owner, "request_sha256": sha256(path.read_bytes()).hexdigest()}
            owner_path = self.write(directory / "owner.json", owner)
            changed = deepcopy(saved)
            changed["native_cases"][0]["owner"] = {**owner,
                "receipt_sha256": sha256(owner_path.read_bytes()).hexdigest(), "supervisor_returncode": 0}
            self.write(root / "report.json", changed)
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "process request"):
                ci.select_controls(root, selection)

    def worker(self):
        manifest = self.write("worker-install/manifest.json", {"schema": INSTALLATION_SCHEMA,
            "profile": ci.INSTALLATION_PROFILE, "qualification": "development"})
        composition = {"schema": INSTALLATION_SCHEMA, "profile": ci.INSTALLATION_PROFILE,
                       "manifest_sha256": sha256(manifest.read_bytes()).hexdigest()}
        root = self.root / "worker"
        value = {"schema": "hepta.audit.current-v9-generation-native-core-installed-worker-local.v1",
            "status": "ACTUAL_INSTALLED_CURRENT_V9_GENERATION_NATIVE_CORE_WORKER_TOOL_PATH_PASS",
            "manifest_sha256": composition["manifest_sha256"], "checks": {"inert_fixture": True},
            "native_core_installation": composition, "scope": {"object_only": True,
                "generated_object_invocations": 0, "rust_mcp_exercised": False},
            "complete_compiler": {"native_target_executions": 0, "compiler_entry_f0_exported": False}}
        self.write(root / "report.json", value)
        for filename, receipt in (("candidate.o", "build-receipt.json"),
                                  ("complete-compiler.o", "complete-compiler-build.json")):
            raw = ("inert data only: " + filename).encode()
            self.write(root / filename, raw)
            self.write(root / receipt, {"output_kind": "object", "native_artifact": {"sha256": sha256(raw).hexdigest()},
                "native_build": {"producer_receipt": {"artifact_sha256": sha256(raw).hexdigest(),
                    "artifact_bytes": len(raw), "native_core_installation": composition}}})
        return root, manifest, value

    def test_both_original_worker_objects_require_fourth_profile(self):
        root, manifest, _value = self.worker()
        selected = ci.select_objects(manifest, root)
        self.assertEqual(set(selected["objects"]), {"word", "complete"})
        self.assertTrue(selected["object_pins_are_not_mcp_qualification"])
        for kind, profile in old.ci.BUILD_STATUSES.items():
            if kind == "generation_core":
                continue
            changed = json.loads(manifest.read_bytes())
            changed["profile"] = profile[1]
            self.write(manifest, changed)
            with self.subTest(profile=profile), self.assertRaises(ValueError):
                ci.select_objects(manifest, root)

    def test_worker_failure_stale_identity_or_object_execution_never_supply_pins(self):
        root, manifest, saved = self.worker()
        for key, value in (("status", "HOLD"), ("checks", {}), ("checks", {"inert_fixture": False}),
                           ("manifest_sha256", "0" * 64), ("complete_compiler", {
                               "native_target_executions": 1, "compiler_entry_f0_exported": True})):
            self.write(root / "report.json", {**saved, key: value})
            with self.subTest(key=key), self.assertRaises(ValueError):
                ci.select_objects(manifest, root)
        self.write(root / "report.json", saved)
        (root / "complete-compiler.o").write_bytes(b"changed object")
        with self.assertRaises(ValueError):
            ci.select_objects(manifest, root)

    def summary(self):
        report = {"schema": "hepta.runtime.current-v9-module-mcp.v1", "status": "PASS",
            "checks": {"inert_record_fixture": True}, "cleanup_errors": [],
            "scope": {"selected_profile": ci.PROFILE, "generational_native_core_composition_selected": True,
                "previous_generation_qualification_inherited": False, "object_only": True,
                "generated_object_invocations": 0, "production_deployed": False},
            "sources": {"runtime": {"commit": "a" * 40}, "hepta": {"commit": "b" * 40}}}
        path = self.write("mcp-fixture.json", report)
        steps = {name: {"outcome": "success"} for name in ci.STAGES}
        return path, report, steps

    def test_summary_requires_every_independent_stage_and_exact_fourth_profile(self):
        path, report, steps = self.summary()
        observed = ci.outcomes(steps, path, "a" * 40, "b" * 40)
        self.assertEqual(observed["status"], "PASS")
        self.assertTrue(observed["new_profile_independent_job"])
        self.assertFalse(observed["existing_main_gate_limits_changed"])
        for stage in ci.STAGES:
            changed = deepcopy(steps)
            changed[stage]["outcome"] = "skipped"
            with self.subTest(stage=stage):
                self.assertEqual(ci.outcomes(changed, path, "a" * 40, "b" * 40)["status"], "HOLD")
        for kind, profile in old.ci.PROFILES.items():
            if kind == "generation_core":
                continue
            changed = deepcopy(report)
            changed["scope"]["selected_profile"] = profile
            self.write(path, changed)
            with self.subTest(profile=profile):
                self.assertFalse(ci.outcomes(steps, path, "a" * 40, "b" * 40)["runtime_mcp_qualified"])

    def test_missing_or_invalid_json_report_retains_hold_and_read_error(self):
        path, _report, steps = self.summary()
        for raw in (b'{"status":"PASS","status":"PASS"}', b'{"value":NaN}', b'not JSON'):
            path.write_bytes(raw)
            observed = ci.outcomes(steps, path, "a" * 40, "b" * 40)
            self.assertEqual(observed["status"], "HOLD")
            self.assertIsNotNone(observed["profile_outcome"]["mcp_report_read_error"])
        path.unlink()
        self.assertEqual(ci.outcomes(steps, path, "a" * 40, "b" * 40)["status"], "HOLD")

    def test_fourth_scope_requires_explicit_selection_no_inheritance_and_integer_zero(self):
        path, report, steps = self.summary()
        invalid = {
            "generational_native_core_composition_selected": (False, 1, "true", None),
            "previous_generation_qualification_inherited": (True, 0, "false", None),
            "generated_object_invocations": (False, True, 1, 0.0, "0", None),
        }
        for field, values in invalid.items():
            for value in ("missing",) + values:
                changed = deepcopy(report)
                if value == "missing":
                    del changed["scope"][field]
                else:
                    changed["scope"][field] = value
                self.write(path, changed)
                with self.subTest(field=field, value=value):
                    shared = ci.previous.generation_core_stage_outcomes(
                        steps, path, "a" * 40, "b" * 40)
                    independent = ci.outcomes(steps, path, "a" * 40, "b" * 40)
                    for observed in (shared, independent):
                        self.assertEqual(observed["status"], "HOLD")
                        self.assertFalse(observed["runtime_mcp_qualified"])
                        self.assertFalse(observed["profile_outcome"]["mcp_report_passed"])


class IndependentWorkflowControls(unittest.TestCase):
    def workflow(self):
        return (ROOT / ".github/workflows/hia-current-generation-core.yml").read_text()

    def test_independent_job_has_every_original_prerequisite_without_extending_previous_job(self):
        workflow = self.workflow()
        self.assertEqual(re.findall(r"^        id: (\w+)$", workflow, re.M), list(ci.STAGES))
        self.assertIn("timeout-minutes: 60", workflow)
        self.assertIn("python-version: '3.14'", workflow)
        self.assertIn("rustup toolchain install 1.95.0 --profile minimal", workflow)
        self.assertNotIn("download-artifact", workflow)
        self.assertNotIn("--timeout", workflow)
        self.assertEqual(workflow.count("--environment-profile github-disposable-ssh-v1 --allow-disposable-sshd"), 1)
        self.assertEqual(workflow.count("if: always()"), 2)
        self.assertIn("include-hidden-files: true", workflow)
        # The shared workflow now owns three original MCP commands in paired
        # launchers. Reuse its exact two-layer inverse for the unchanged original
        # prerequisite assertions; the controls below inspect its actual layout.
        previous = old.WorkflowControls().workflow()
        self.assertIn(ci.PROFILE, previous)
        self.assertEqual(previous.count("--environment-profile github-disposable-ssh-v1 --allow-disposable-sshd"), 4)
        self.assertIn("timeout-minutes: 60", previous)

    def test_interruption_recovery_controls_and_mcp_use_the_explicit_original_entries(self):
        workflow = self.workflow()
        blocks = {}
        for block in workflow.split("      - name: "):
            match = re.search(r"^        id: (\w+)$", block, re.M)
            if match:
                blocks[match[1]] = block
        for name in ("generation_core_interrupt", "generation_core_build", "generation_core_controls"):
            self.assertIn("env -i PATH=", blocks[name])
            self.assertIn("python -I -S -B experiments/hia_compiler_modules_v9_generations/", blocks[name])
        self.assertIn("--interrupt-after-native", blocks["generation_core_interrupt"])
        self.assertIn('statuses=("${PIPESTATUS[@]}")', blocks["generation_core_interrupt"])
        self.assertIn('--observed-exit-code "${statuses[0]}"', blocks["generation_core_interrupt"])
        self.assertNotIn("--interrupt-after-native", blocks["generation_core_build"])
        self.assertIn("--interruption-selection", blocks["generation_core_manifest"])
        self.assertIn("--manifest-selection", blocks["generation_core_controls_pin"])
        self.assertIn("python -I -B experiments/hia_compiler_modules_v9_generations/run_core_worker_qualification.py",
                      blocks["generation_core_worker"])
        self.assertNotIn("-I -S", blocks["generation_core_worker"])
        self.assertIn("--worker-profile " + ci.PROFILE, blocks["generation_core_mcp"])
        for subject in ("word", "complete"):
            for field in ("sha256", "bytes"):
                self.assertIn("steps.generation_core_objects.outputs." + subject + "_object_" + field,
                              blocks["generation_core_mcp"])


class SharedOwnedWorkflowControls(unittest.TestCase):
    def actual_workflow(self):
        return (ROOT / ".github/workflows/hia-current-module-core.yml").read_text()

    def blocks(self, workflow):
        blocks = {}
        for block in re.split(r"(?=^      - name:)", workflow, flags=re.M)[1:]:
            match = re.search(r"^        id: (\w+)$", block, re.M)
            if match:
                self.assertNotIn(match[1], blocks)
                blocks[match[1]] = block
        return blocks

    def check_original_prerequisites(self, actual):
        # Exercise this file's original gate with a changed shared workflow,
        # while every independent-workflow read still uses its actual source.
        target = ROOT / ".github/workflows/hia-current-module-core.yml"
        original_read = Path.read_text

        def read_text(path, *args, **kwargs):
            if path == target:
                return actual
            return original_read(path, *args, **kwargs)

        name = "test_independent_job_has_every_original_prerequisite_without_extending_previous_job"
        control = IndependentWorkflowControls(name)
        with patch.object(Path, "read_text", read_text):
            getattr(control, name)()

    def test_actual_three_owned_mcp_admissions_and_fourth_direct_command_keep_original_projection(self):
        actual = self.actual_workflow()
        self.check_original_prerequisites(actual)
        previous = old.WorkflowControls().workflow()
        self.assertEqual(sha256(previous.encode()).hexdigest(),
                         "8fe5ea582cb36306fcb97e1f81cd2a1ac6496c07958f232db3712a15a3a1118c")
        literal = "--environment-profile github-disposable-ssh-v1 --allow-disposable-sshd"
        self.assertEqual(previous.count(literal), 4)
        blocks = self.blocks(actual)
        pairs = (
            ("owned_module_core", "module_core", "module_mcp", "core_worker"),
            ("owned_core_generation", "core_generation", "core_mcp", "generation_worker"),
            ("owned_generation_generation_core", "generation_generation_core",
             "generation_mcp", "generation_core_worker"),
        )
        self.assertEqual({name for name in blocks if name.startswith("owned_")},
                         {row[0] for row in pairs})
        self.assertEqual({name for name in blocks if name.endswith("_mcp")},
                         {"module_mcp", "core_mcp", "generation_mcp", "generation_core_mcp"})
        self.assertEqual(actual.count('" pair-run \\'), 3)
        self.assertEqual(actual.count('py pair-admit \\'), 6)
        for launcher, pair, mcp, worker in pairs:
            with self.subTest(pair=pair):
                owner = blocks[launcher]
                self.assertIn('" pair-run \\', owner)
                self.assertIn("--pair " + pair + " --root ", owner)
                self.assertIn('--runtime-sha "${{ github.sha }}"', owner)
                self.assertIn('--hepta-sha "${{ steps.pair.outputs.hepta_source_sha }}"', owner)
                for role in (mcp, worker):
                    self.assertLess(list(blocks).index(launcher), list(blocks).index(role))
                    self.assertIn("py pair-admit \\", blocks[role])
                    self.assertIn("--pair " + pair + " --role " + role + " --root ", blocks[role])
                    self.assertNotIn("run_mcp_qualification.py", blocks[role])
        direct = blocks["generation_core_mcp"]
        self.assertIn('" run \\', direct)
        self.assertIn("experiments/hia_compiler_modules_v9_worker/run_mcp_qualification.py", direct)
        self.assertIn("--worker-profile " + ci.PROFILE, direct)
        self.assertEqual(direct.count(literal), 1)
        self.assertNotIn("pair-admit", direct)
        self.assertIn("timeout-minutes: 60", actual)

    def test_shared_gate_refuses_topology_drift_even_when_four_old_literals_are_restored(self):
        actual = self.actual_workflow()
        blocks = self.blocks(actual)
        literal = "--environment-profile github-disposable-ssh-v1 --allow-disposable-sshd"
        self.assertEqual(actual.count(literal), 1)
        decoys = ("\n# Inert count-only decoy: " + literal) * 3 + "\n"
        changes = {
            "wrong-launcher": actual.replace("id: owned_module_core", "id: foreign_owner", 1),
            "wrong-pair": actual.replace("--pair module_core --root", "--pair core_generation --root", 1),
            "wrong-mcp-admission": actual.replace("--role module_mcp", "--role core_mcp", 1),
            "missing-paired-worker": actual.replace(blocks["core_worker"], "", 1),
            "duplicated-launcher": actual + blocks["owned_module_core"],
            "changed-prerequisite": actual.replace("steps.core_controls.outcome == 'success'",
                                                    "steps.core_controls.outcome != 'failure'", 1),
            "wrong-fourth-profile": actual.replace("--worker-profile " + ci.PROFILE,
                                                    "--worker-profile foreign-profile", 1),
            "larger-job-budget": actual.replace("timeout-minutes: 60", "timeout-minutes: 61", 1),
        }
        for label, changed in changes.items():
            with self.subTest(mutation=label):
                self.assertNotEqual(changed, actual)
                self.assertEqual((changed + decoys).count(literal), 4)
                with self.assertRaises(AssertionError):
                    self.check_original_prerequisites(changed + decoys)


if __name__ == "__main__":
    unittest.main()
