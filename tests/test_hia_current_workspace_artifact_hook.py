#!/usr/bin/env python3
"""Finite successor-scope and live-object wiring controls, with zero native work.

The Scope fixtures read complete declared source files and use explicitly
synthetic Git metadata. Hook tests use labelled test doubles instead of an
installed parent, native package, executable, or process owner. Executing the
real child terminal statements does not confer a product qualification.
"""
from __future__ import annotations

import ast
import builtins
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent


def captured(relative, name):
    path = HERE / relative
    raw = path.read_bytes()
    module = types.ModuleType(name)
    module.__file__ = str(path)
    module.__package__ = ""
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module, raw


fixture_module, _ = captured("test_hia_current_runtime_source_scope.py",
                             "workspace_artifact_scope_fixture_author")
q, OBSERVER_RAW = captured("hia_current_installed_workspace_toolchain.py",
                           "workspace_artifact_hook_control_subject")
scope = fixture_module.scope
NAMESPACE = "_hia_workspace_native_artifact_observer"
ADDITIONAL = (
    "hia_workspace_artifact_namespace.py",
    "hia_workspace_artifact_transport.py",
    "hia_workspace_artifact_profile.py",
)
CORE = (
    "hia_current_runtime_source_scope.py",
    "hia_native_helper_mcp_integration.py",
    "hia_installed_public_jobs_integration.py",
    "hia_current_native_campaign.py",
    "hia_current_native_acceptance.py",
    "hia_current_native_lifecycle.py",
    "hia_current_rust_native_campaign.py",
    "hia_current_rust_native_acceptance.py",
    "hia_current_bootstrap_distribution.py",
)


class ActualAdditionalScopeControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="workspace-artifact-source-control-")
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name).resolve()
        self.fixture = fixture_module.Fixture(self.base)
        self.hepta = self.fixture.root / "hia-source"
        self.hepta.mkdir()
        self.hepta_commit = "3" * 40
        self.metadata = mock.patch.object(scope, "metadata", self.fixture.metadata)
        self.metadata.start()
        self.addCleanup(self.metadata.stop)

    def capture(self):
        return scope.SourceScope.capture(self.fixture.root, fixture_module.HEAD)

    def test_exact_original_core_plus_three_selected_bodies(self):
        self.assertEqual(scope.CORE_MODULES, CORE)
        self.assertEqual(scope.WORKSPACE_MODULES, ADDITIONAL)
        self.assertEqual(scope.MODULES, CORE + ADDITIONAL)
        self.assertEqual(len(scope.SELECTED_PATHS), 130)
        self.assertEqual(set(scope.WORKSPACE_MODULE_SHA256), set(ADDITIONAL))
        for name in ADDITIONAL:
            raw = (HERE / name).read_bytes()
            self.assertEqual(hashlib.sha256(raw).hexdigest(), scope.WORKSPACE_MODULE_SHA256[name])
            scope.validate_program(name, raw)
        self.assertNotIn("tests/hia_current_native_agent_loaded.py", scope.SELECTED_PATHS)

    def test_real_capture_loads_private_namespace_in_valid_nested_layout(self):
        value = self.capture()
        source_binding = value.binding
        captures = q.Captures()
        namespace = value.load(ADDITIONAL[0])
        before_tools = sys.modules.get("tools")
        with mock.patch.object(sys, "path", [str(self.hepta), *sys.path]):
            path_before = tuple(sys.path)
            with mock.patch.object(subprocess, "Popen", side_effect=AssertionError("zero native commands")), \
                    mock.patch.object(subprocess, "run", side_effect=AssertionError("zero native commands")):
                with namespace.load_workspace_profile(value, captures, value.identity,
                        hepta_source=self.hepta, hepta_commit=self.hepta_commit) as capability:
                    binding = capability.check_files()
                    self.assertEqual(binding["hepta_source"], str(self.hepta))
                    self.assertEqual(binding["hepta_commit"], self.hepta_commit)
                    self.assertEqual(set(binding["sources"]), {"tests/" + name for name in ADDITIONAL})
                    self.assertFalse(binding["same_parent_qualification_issued"])
                    self.assertEqual(sys.modules[NAMESPACE].__path__, [])
                self.assertFalse(any(name == NAMESPACE or name.startswith(NAMESPACE + ".")
                                     for name in sys.modules))
            self.assertEqual(tuple(sys.path), path_before)
            self.assertIs(sys.modules.get("tools"), before_tools)
        self.assertEqual(value.verify(), source_binding)
        captures.unchanged()

    def test_both_raw_helpers_refuse_the_generic_loader_before_metadata(self):
        value = self.capture()
        with mock.patch.object(scope, "metadata", side_effect=AssertionError("no generic helper lookup")):
            for name in ADDITIONAL[1:]:
                with self.subTest(name=name), self.assertRaisesRegex(scope.ScopeError, "namespace"):
                    value.load(name)
                with self.subTest(private=name), self.assertRaises(scope.ScopeError):
                    value._load_file("tests/" + name, name[:-3])

    def test_matching_git_metadata_cannot_authorize_changed_helper_code(self):
        path = "tests/hia_workspace_artifact_transport.py"
        self.fixture.change_authorized(path, self.fixture.source_bytes[path] +
            b"\n__import__('unselected_private_sentinel')\n")
        with self.assertRaisesRegex(scope.ScopeError, "complete reviewed source"):
            self.capture()

    def test_missing_helper_is_refused_before_any_selected_physical_read(self):
        self.fixture.entries.pop("tests/hia_workspace_artifact_profile.py")
        with mock.patch.object(scope, "read_selected", side_effect=AssertionError("no partial admission")):
            with self.assertRaisesRegex(scope.ScopeError, "missing"):
                self.capture()

    def test_unselected_fixture_is_not_read_by_the_new_namespace(self):
        attempted = []
        sentinel = Path(self.fixture.sentinel).name
        def wrapped(real):
            def opened(path, *args, **kwargs):
                if isinstance(path, (str, bytes, os.PathLike)) and Path(os.fsdecode(path)).name == sentinel:
                    attempted.append(os.fsdecode(path))
                    raise AssertionError("unselected file was opened")
                return real(path, *args, **kwargs)
            return opened
        with mock.patch.object(builtins, "open", wrapped(builtins.open)), \
                mock.patch.object(io, "open", wrapped(io.open)), \
                mock.patch.object(os, "open", wrapped(os.open)):
            value = self.capture()
            namespace = value.load(ADDITIONAL[0])
            with mock.patch.object(sys, "path", [str(self.hepta), *sys.path]):
                with namespace.load_workspace_profile(value, q.Captures(), value.identity,
                        hepta_source=self.hepta, hepta_commit=self.hepta_commit):
                    pass
            value.verify()
        self.assertEqual(attempted, [])

    def test_same_bytes_helper_replacement_blocks_terminal_scope(self):
        value = self.capture()
        target = self.fixture.root / "tests/hia_workspace_artifact_profile.py"
        replacement = self.base / "profile-replacement.py"
        replacement.write_bytes(target.read_bytes())
        replacement.chmod(0o644)
        os.replace(replacement, target)
        with self.assertRaisesRegex(scope.ScopeError, "changed"):
            value.verify()


class SyntheticCapability:
    """Interface double only: it launches nothing and supplies no authority."""
    def __init__(self, outcome):
        self.outcome = outcome
        self.arguments = None
        self.checked = 0
        self.closed = False
        self.binding = {"fixture_only": True, "same_parent_qualification_issued": False}

    def __enter__(self):
        return self

    def __exit__(self, kind, error, traceback):
        self.closed = True
        return False

    def check_files(self):
        self.checked += 1
        return dict(self.binding)

    def run(self, **arguments):
        if self.arguments is not None:
            raise AssertionError("fixture entry repeated")
        self.arguments = arguments
        if self.outcome == "completed":
            return {"status": "CASE_COMPLETED_AWAITING_CALLER_TERMINAL_READBACK",
                    "original_45_pass_required": True, "original_45_rerun": False,
                    "native_calls": [{"status": "CLOSED", "fixture_only": True} for _ in range(26)],
                    "same_parent_qualification_issued_by_this_helper": False,
                    "whole_native_delivery_qualified": False}
        if self.outcome in ("FAILED", "UNKNOWN"):
            output = arguments["output"]
            output.mkdir()
            body = {"schema": "hepta.hia.workspace-native-artifact-case.v1",
                    "profile": "installed-workspace-native-artifact-byte-custody-v1",
                    "status": self.outcome, "whole_native_delivery_qualified": False,
                    "native_calls": ([] if self.outcome == "FAILED" else [{"status": "UNKNOWN"}])}
            path = output / "FAILURE.json"
            path.write_bytes(q.encoded(body))
            path.chmod(0o600)
        raise RuntimeError("synthetic additional case " + self.outcome)


class SyntheticNamespace:
    def __init__(self, capability):
        self.capability = capability
        self.arguments = None

    def load_workspace_profile(self, *arguments, **keywords):
        self.arguments = (arguments, keywords)
        return self.capability


class SyntheticScope:
    def __init__(self, namespace):
        self.namespace = namespace
        self.loaded = []

    def load(self, name):
        self.loaded.append(name)
        if name != ADDITIONAL[0]:
            raise AssertionError("wrong selected module")
        return self.namespace


class OwnerAndLiveObjectWiringControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="workspace-artifact-hook-control-")
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name).resolve()
        self.outer = self.base / "original-owner-domain"
        self.outer.mkdir()
        self.output = self.outer / "qualification"
        self.output.mkdir()
        self.invocation_path = self.outer / "INVOCATION.json"
        self.invocation_raw = b'{"fixture_only":true,"qualification_granted":false}\n'
        self.invocation_path.write_bytes(self.invocation_raw)
        self.invocation_path.chmod(0o600)
        self.observer = Path(q.__file__)
        self.now = time.monotonic_ns()
        self.owner = {
            "schema": "hepta.hia.selfhost-process-owner.v1",
            "command": [sys.executable, "-I", "-B", str(self.observer), "--child",
                        str(self.invocation_path), "--invocation-sha256", q.pin(self.invocation_raw)["sha256"]],
            "cwd": str(self.outer), "env": {"PATH": ""},
            "stdout_path": str(self.outer / "stdout"), "stderr_path": str(self.outer / "stderr"),
            "receipt_path": str(self.outer / "owner.json"), "parent_pid": os.getpid(),
            "started_ns": self.now - 1_000_000,
            "deadline_ns": self.now - 1_000_000 + 1800_000_000_000,
            "qualification_seconds": 1800, "cleanup_seconds": 3,
            "implementation_sha256": q.OWNER_SHA256,
        }
        self.write_owner()
        self.captures = q.Captures()
        self.hepta = self.base / "D"
        self.hepta.mkdir()
        self.installed = self.base / "installed-depot"
        self.installed.mkdir()
        self.members = {"synthetic_live_members": object()}
        self.bindings = [{"synthetic_live_binding": object()}]
        self.original_module = types.SimpleNamespace(fixture_only=True)
        self.original_result = unittest.TestResult()
        self.original_result.testsRun = 45
        self.pair = {"runtime": {"commit": "5" * 40, "tree": "6" * 40},
                     "distribution": {"commit": "3" * 40, "tree": "4" * 40}}
        self.record = {}

    def write_owner(self):
        path = self.outer / "owner.json.request.json"
        path.write_bytes(q.encoded(self.owner))
        path.chmod(0o600)

    def arguments(self, scope_value):
        return dict(runtime_scope=scope_value, hepta=self.hepta, pair=self.pair,
                    installed_depot=self.installed, members=self.members, captures=self.captures,
                    bindings=self.bindings, original_result=self.original_result,
                    original_module=self.original_module, invocation_path=self.invocation_path,
                    invocation_raw=self.invocation_raw, observer=self.observer,
                    output=self.output, record=self.record)

    def test_original_owner_interval_and_child_command_are_preserved(self):
        path, raw, value = q.original_workspace_owner_request(
            self.captures, self.output, self.invocation_path, self.invocation_raw, self.observer)
        self.assertEqual(path, self.outer / "owner.json.request.json")
        self.assertEqual(raw, q.encoded(self.owner))
        self.assertEqual(value, self.owner)
        self.assertEqual(value["deadline_ns"] - value["started_ns"], 1800_000_000_000)

    def test_expired_or_renewed_owner_and_wrong_child_cannot_enter_case(self):
        original = dict(self.owner)
        changes = (
            {"deadline_ns": original["started_ns"] + 1801_000_000_000},
            {"qualification_seconds": True},
            {"cleanup_seconds": 4},
            {"command": [*original["command"][:-1], "0" * 64]},
            {"implementation_sha256": "0" * 64},
            {"started_ns": self.now - 1801_000_000_000,
             "deadline_ns": self.now - 1_000_000_000},
        )
        for change in changes:
            with self.subTest(change=tuple(change)):
                self.owner = {**original, **change}
                self.write_owner()
                with mock.patch.object(q.time, "monotonic_ns", return_value=self.now), \
                        self.assertRaises(ValueError):
                    q.original_workspace_owner_request(q.Captures(), self.output,
                        self.invocation_path, self.invocation_raw, self.observer)

    def test_actual_live_objects_and_original_deadline_reach_one_entry(self):
        cap = SyntheticCapability("completed")
        namespace = SyntheticNamespace(cap)
        scoped = SyntheticScope(namespace)
        with mock.patch.object(subprocess, "Popen", side_effect=AssertionError("zero native work")):
            case = q.run_native_artifact_case(**self.arguments(scoped))
        self.assertEqual(scoped.loaded, [ADDITIONAL[0]])
        self.assertIs(namespace.arguments[0][0], scoped)
        self.assertIs(namespace.arguments[0][1], self.captures)
        self.assertEqual(namespace.arguments[0][2], self.pair["runtime"])
        self.assertEqual(namespace.arguments[1],
                         {"hepta_source": self.hepta, "hepta_commit": self.pair["distribution"]["commit"]})
        for key, expected in (("members", self.members), ("captures", self.captures),
                              ("bindings", self.bindings), ("original_result", self.original_result),
                              ("original_module", self.original_module)):
            self.assertIs(cap.arguments[key], expected, key)
        self.assertEqual(cap.arguments["owner_path"], self.hepta / q.OWNER_PATH)
        self.assertEqual(cap.arguments["outer_request_path"], self.outer / "owner.json.request.json")
        self.assertEqual(cap.arguments["outer_request_sha256"], q.pin(q.encoded(self.owner))["sha256"])
        self.assertEqual(self.record["original_owner_request"]["deadline_ns"], self.owner["deadline_ns"])
        self.assertEqual(self.record["status"], "CASE_COMPLETED_AWAITING_CALLER_TERMINAL_READBACK")
        self.assertIs(self.record["case"], case)
        self.assertTrue(cap.closed)
        self.assertEqual(cap.checked, 1)
        self.assertNotIn("qualification_seconds", cap.arguments)
        with self.assertRaisesRegex(ValueError, "already used"):
            q.run_native_artifact_case(**self.arguments(scoped))
        self.assertEqual(scoped.loaded, [ADDITIONAL[0]])

    def test_incomplete_original_45_refuses_before_namespace_or_owner_read(self):
        self.original_result.testsRun = 44
        scoped = SyntheticScope(SyntheticNamespace(SyntheticCapability("completed")))
        with mock.patch.object(self.captures, "file", side_effect=AssertionError("no owner read")), \
                self.assertRaisesRegex(ValueError, "original 45"):
            q.run_native_artifact_case(**self.arguments(scoped))
        self.assertEqual(scoped.loaded, [])

    def test_unknown_original_prefix_is_not_reclassified_as_a_settled_failure(self):
        cap = SyntheticCapability("UNKNOWN")
        with self.assertRaisesRegex(RuntimeError, "synthetic"):
            q.run_native_artifact_case(**self.arguments(SyntheticScope(SyntheticNamespace(cap))))
        self.assertEqual(self.record["status"], "UNKNOWN")
        self.assertEqual(self.record["failure"]["native_calls"], [{"status": "UNKNOWN"}])
        self.assertTrue(cap.closed)
        self.assertIn("failure_original", self.record)

    def test_known_failed_prefix_is_preserved_for_the_caller_terminal_gate(self):
        cap = SyntheticCapability("FAILED")
        with self.assertRaisesRegex(RuntimeError, "synthetic"):
            q.run_native_artifact_case(**self.arguments(SyntheticScope(SyntheticNamespace(cap))))
        self.assertEqual(self.record["status"], "FAILED")
        self.assertFalse(self.record.get("post_case_terminal_readback_complete", False))
        self.assertTrue(cap.closed)

    def test_absent_effect_receipt_after_entry_stays_unknown(self):
        cap = SyntheticCapability("no-original-receipt")
        with self.assertRaises(RuntimeError):
            q.run_native_artifact_case(**self.arguments(SyntheticScope(SyntheticNamespace(cap))))
        self.assertEqual(self.record["status"], "UNKNOWN")
        self.assertNotIn("failure_original", self.record)


class ActualTerminalStatementControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tree = ast.parse(OBSERVER_RAW)
        child = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "child")
        original_try = next(node for node in child.body if isinstance(node, ast.Try))
        start = next(index for index, node in enumerate(original_try.body)
                     if isinstance(node, ast.Assign) and ast.unparse(node.targets[0]) == "artifact_error")
        cls.terminal_code = compile(ast.Module(body=original_try.body[start:], type_ignores=[]),
                                    "<exact current child terminal statements>", "exec")
        cls.exception_code = compile(ast.Module(body=original_try.handlers[0].body, type_ignores=[]),
                                     "<exact current child exception statements>", "exec")
        launch = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "launch")
        statuses = [node for node in ast.walk(launch)
                    if isinstance(node, ast.Assign) and ast.unparse(node.targets[0]) == "report['status']"
                    and isinstance(node.value, ast.IfExp)]
        if len(statuses) != 1:
            raise AssertionError("original outer status statement changed")
        cls.outer_status = compile(ast.Module(body=statuses, type_ignores=[]),
                                   "<exact current outer status statement>", "exec")

    def environment(self, case_state, terminal_failure=False):
        log = []
        def marked(name, value):
            def call(*args, **kwargs):
                log.append(name)
                return value
            return call
        def extra(**kwargs):
            log.append("additional_case")
            kwargs["record"].update(status=case_state)
            if case_state != "CASE_COMPLETED_AWAITING_CALLER_TERMINAL_READBACK":
                raise RuntimeError("synthetic settled-or-unknown case")
        def cold():
            log.append("cold")
            if terminal_failure:
                raise OSError("synthetic actual terminal refusal")
        scoped = types.SimpleNamespace(
            admit_hepta=lambda path, commit: "F-boundary" if path == "F" else "D-boundary",
            verify=marked("runtime_scope", "runtime-before"))
        captures = types.SimpleNamespace(
            files={}, directories={}, unchanged=marked("captures", {"fixture_only": True}))
        report = {"hepta_source_imports": ["import-before"]}
        env = dict(q.__dict__)
        env.update(report=report, runtime_scope=scoped, runtime="R", source="F", hepta="D",
                   pair={"source": {"commit": "1"}, "distribution": {"commit": "2"}},
                   hepta_boundaries={"source": "F-boundary", "distribution": "D-boundary"},
                   source_before={"runtime": "runtime-before", "hepta": "D-before", "hepta_source": "F-before"},
                   selected_hepta=("2", "tree"), selected_runtime=("3", "tree"),
                   installed_depot="depot", members={}, captures=captures, bindings=[],
                   result=object(), module=object(), invocation_path="invocation", original_raw=b"fixture",
                   own="observer", output=Path("/explicit-nonwriting-fixture"),
                   inputs=types.SimpleNamespace(unchanged=cold),
                   root_boundary="root-before",
                   checked_source_roots=marked("roots", "root-before"),
                   source_inventory=lambda path, *args: (log.append("inventory-" + path) or path + "-before"),
                   distribution_reader=object(), pair_binding="pair-before", pair_sources={"source": "before"},
                   admitted_pair=marked("distribution", ("pair-before", {"source": "before"})),
                   common=types.SimpleNamespace(source_import_inventory=marked("imports", "import-before")),
                   write_new=marked("write-inputs", None), run_native_artifact_case=extra)
        return env, log

    def execute(self, env):
        try:
            exec(self.terminal_code, env)
        except BaseException as error:
            env["error"] = error
            exec(self.exception_code, env)
        return env["report"]

    def test_settled_case_failure_still_runs_all_original_terminal_reads(self):
        env, log = self.environment("FAILED")
        report = self.execute(env)
        self.assertEqual(log, ["additional_case", "cold", "roots", "runtime_scope",
                               "inventory-D", "inventory-F", "distribution", "imports",
                               "captures", "write-inputs"])
        self.assertTrue(report["post_case_terminal_readback_complete"])
        self.assertEqual(report["status"], "FAILED")
        self.assertNotIn("native_artifact_case_terminal_readback_completed", report)

    def test_unknown_case_survives_complete_caller_and_outer_cleanup(self):
        env, _ = self.environment("UNKNOWN")
        report = self.execute(env)
        self.assertEqual(report["status"], "UNKNOWN")
        self.assertTrue(report["post_case_terminal_readback_complete"])
        outer = {"report": {}, "owner_ok": False, "terminal": report,
                 "owner_result": {"fixture_only": True}, "owner_cleanup_closed": lambda value: True}
        exec(self.outer_status, outer)
        self.assertEqual(outer["report"]["status"], "UNKNOWN")

    def test_terminal_refusal_after_completed_case_cannot_award_pass(self):
        env, log = self.environment("CASE_COMPLETED_AWAITING_CALLER_TERMINAL_READBACK", terminal_failure=True)
        report = self.execute(env)
        self.assertEqual(report["status"], "UNKNOWN")
        self.assertEqual(log, ["additional_case", "cold"])
        self.assertNotIn("post_case_terminal_readback_complete", report)

    def test_all_case_and_original_terminal_statements_are_needed_for_pass(self):
        env, log = self.environment("CASE_COMPLETED_AWAITING_CALLER_TERMINAL_READBACK")
        report = self.execute(env)
        self.assertEqual(report["status"], "PASS")
        self.assertTrue(report["native_artifact_case_terminal_readback_completed"])
        self.assertEqual(log[-3:], ["imports", "captures", "write-inputs"])
        outer = {"report": {}, "owner_ok": False, "terminal": report,
                 "owner_result": {"fixture_only": True}, "owner_cleanup_closed": lambda value: True}
        exec(self.outer_status, outer)
        self.assertEqual(outer["report"]["status"], "FAILED")


if __name__ == "__main__":
    unittest.main(verbosity=2)
