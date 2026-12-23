#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Source-only refusal controls: synthetic records do not qualify native code."""
from __future__ import annotations
from copy import deepcopy
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import re
import tempfile
import unittest
from unittest import mock

_spec = importlib.util.spec_from_file_location("sixth_ci", Path(__file__).with_name("hia_current_object_compiler_ci.py"))
ci = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ci)

def save(path, value):
    raw = value if type(value) is bytes else ci.wire(value)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    return {"path": str(path), "bytes": len(raw), "sha256": sha256(raw).hexdigest()}

def scope():
    return {"default_selected": False, "release_qualified": False, "execution_authority": False,
        "object_only_runtime": True, "primitive_schemas": ["hepta.hia.program.v8", "hepta.hia.program.v9"],
        "complete_compiler_functions": 126, "complete_compiler_blocks": 1520,
        "complete_compiler_operations": 8057, "construction_native_calls": 34,
        "installation_native_calls": 3, "compiler_origin": "ordinary-worker-complete-object",
        "public_resource_exports_enabled": False, "arbitrary_object_loading": False,
        "host_services_self_hosted": False, "all_input_refinement_proved": False,
        "physical_custody_restored_by_copy": False, "operator_pin_is_correctness_proof": False}

def subject():
    return {"functions": 126, "blocks": 1520, "operations": 8057,
        "all_original_function_bodies_retained": True, "explicit_exports_added_to_positive_input": False,
        "implicit_scalar_exports": list(ci.EXPORTS), "complete_compiler_object_emitted": True,
        "fresh_worker_request_replay_equal": True, "native_target_executions": 0,
        "full_compiler_execution_claimed": False, "compiler_entry_f0_exported": False}

class ExactRecordControls(unittest.TestCase):
    def test_original_closed_scope_retains_finite_object_only_authority(self):
        ci.require_scope(scope())
        for key, value in scope().items():
            changed = scope()
            changed[key] = not value if type(value) is bool else ("unreviewed" if type(value) is str else [])
            with self.subTest(field=key), self.assertRaises(ValueError):
                ci.require_scope(changed)
        changed = scope()
        changed["unknown_execution_route"] = False
        with self.assertRaises(ValueError):
            ci.require_scope(changed)

    def test_full_compiler_cannot_be_replaced_by_scalar_subset_or_boolean_counts(self):
        ci.full_subject(subject())
        for key, replacement in (("functions", 8), ("blocks", 1), ("operations", 8057.0),
                ("native_target_executions", False), ("compiler_entry_f0_exported", True),
                ("implicit_scalar_exports", ["f0"]), ("fresh_worker_request_replay_equal", False)):
            with self.subTest(field=key), self.assertRaises(ValueError):
                ci.full_subject({**subject(), key: replacement})

    def test_single_true_check_cannot_stand_for_the_original_named_workload(self):
        ci.checks({name: True for name in ci.NEW_WORKER_CHECKS}, ci.NEW_WORKER_CHECKS)
        for value in ({next(iter(ci.NEW_WORKER_CHECKS)): True},
                {name: 1 for name in ci.NEW_WORKER_CHECKS},
                {**{name: True for name in ci.NEW_WORKER_CHECKS}, "unreviewed": True}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                ci.checks(value, ci.NEW_WORKER_CHECKS)

    def test_original_worker_requires_49_owners_before_any_source_read(self):
        worker = {"worker_calls": [{"name": name} for name in ci.OLD_WORKER_SEQUENCE],
                  "tool_calls": [{} for _ in range(47)]}
        for mutation in ("dropped", "reordered", "lost_tool_pair"):
            current = deepcopy(worker)
            if mutation == "dropped":
                current["worker_calls"].pop()
            elif mutation == "reordered":
                current["worker_calls"][0], current["worker_calls"][1] = current["worker_calls"][1], current["worker_calls"][0]
            else:
                current["tool_calls"].pop()
            with self.subTest(mutation=mutation), mock.patch.object(ci, "snapshot",
                    side_effect=AssertionError("artifact read before original transcript shape")):
                with self.assertRaisesRegex(ValueError, "49 owners"):
                    ci.worker_records(Path("/unused"), current, hepta_root="/unused",
                        manifest={"sha256": "a" * 64}, profile=ci.base.PROFILES["module"], original=True)

    def test_snapshot_refuses_links_and_unbounded_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            original = root / "original"
            original.write_bytes(b"original")
            raw, pin = ci.snapshot(original)
            self.assertEqual(raw, b"original")
            self.assertEqual(pin["sha256"], sha256(raw).hexdigest())
            symlink = root / "symlink"
            symlink.symlink_to(original)
            with self.assertRaises(ValueError):
                ci.snapshot(symlink)
            hardlink = root / "hardlink"
            os.link(original, hardlink)
            with self.assertRaises(ValueError):
                ci.snapshot(hardlink)
            hardlink.unlink()
            with self.assertRaises(ValueError):
                ci.snapshot(original, 2)

    def test_duplicate_fields_nonfinite_json_and_type_aliases_are_refused(self):
        for raw in (b'{"a":1,"a":2}', b'{"a":NaN}', b'[]'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                ci.decode(raw)
        self.assertFalse(ci.same({"value": True}, {"value": 1}))
        self.assertFalse(ci.same({"value": 1.0}, {"value": 1}))


class OwnerFixture:
    """Serialize protocol shapes; never launch or manufacture a real owner."""
    def __init__(self, root, seconds=45, returncode=0):
        self.root, self.hepta, self.folder = root, root / "source", root / "call"
        self.folder.mkdir(parents=True)
        implementation = save(self.hepta / "tools/hia_selfhost_process_owner.py", b"source-only owner fixture\n")
        self.tail = ["-I", "-B", str(self.hepta / "observer.py"), "--selected", "original"]
        self.request = {
            "schema": "hepta.hia.selfhost-process-owner.v1", "command": ["/usr/bin/python3"] + self.tail,
            "cwd": str(self.folder), "env": ci.CLEAN_ENV,
            "stdout_path": str(self.folder / "child.stdout.raw"),
            "stderr_path": str(self.folder / "child.stderr.raw"),
            "receipt_path": str(self.folder / "owner.json"), "parent_pid": 991,
            "started_ns": 10_000_000_000, "deadline_ns": 10_000_000_000 + seconds * 1_000_000_000,
            "qualification_seconds": seconds, "cleanup_seconds": 3,
            "implementation_sha256": implementation["sha256"]}
        self.owner = {
            "schema": "hepta.hia.selfhost-process-owner.v1",
            "returncode": returncode, "qualification_started": True, "timed_out": False,
            "exit_observed_before_deadline": True, "qualification_seconds": seconds, "cleanup_seconds": 3,
            "status": "QUALIFICATION_FAILED" if returncode else "OWNED_PROCESS_COMPLETED",
            "event_overflow": False, "interrupted_signals": [], "subreaper_enabled": True,
            "qualification_pid": 992, "parent_pid": 991,
            "implementation_sha256": implementation["sha256"],
            "cleanup": {"observed_echild": True, "complete": True, "leader_reaped": True,
                        "errors": [], "remaining_direct_children": []}}
        self.seconds, self.returncode = seconds, returncode
        save(self.folder / "child.stdout.raw", b"original output\n")
        save(self.folder / "child.stderr.raw", b"")
        self.rebind()

    def rebind(self):
        self.owner["request_sha256"] = save(self.folder / "owner.json.request.json", self.request)["sha256"]
        receipt = save(self.folder / "owner.json", self.owner)
        self.captured = {**self.owner, "receipt_sha256": receipt["sha256"],
                         "supervisor_returncode": 1 if self.returncode else 0}

    def consume(self):
        return ci.owner_record(self.folder, self.captured, receipt_name="owner.json", stdio_prefix="child",
            seconds=self.seconds, returncode=self.returncode, hepta_root=self.hepta, command_tail=self.tail)

class OwnerBindingControls(unittest.TestCase):
    def test_original_owner_bytes_request_and_deadline_are_consumed(self):
        with tempfile.TemporaryDirectory() as temporary:
            fixture = OwnerFixture(Path(temporary))
            request, captured = fixture.consume()
            self.assertEqual(request, fixture.request)
            self.assertEqual(captured["receipt"]["sha256"], fixture.captured["receipt_sha256"])

    def test_self_consistent_rebinding_cannot_change_caller_command_budget_or_source(self):
        for mutation in ("bool_parent", "float_parent", "command", "cwd", "environment",
                         "budget", "deadline", "implementation", "return_bool", "return_float",
                         "supervisor", "unknown", "timeout", "unreaped", "leftover"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temporary:
                f = OwnerFixture(Path(temporary))
                if mutation in ("bool_parent", "float_parent"):
                    f.owner["parent_pid"] = f.request["parent_pid"] = True if mutation == "bool_parent" else 991.0
                elif mutation == "command":
                    f.request["command"][-1] = "foreign"
                elif mutation == "cwd":
                    f.request["cwd"] = str(f.root)
                elif mutation == "environment":
                    f.request["env"] = {**ci.CLEAN_ENV, "HIA_UNREVIEWED": "1"}
                elif mutation == "budget":
                    f.owner["qualification_seconds"] = f.request["qualification_seconds"] = 46
                    f.request["deadline_ns"] += 1_000_000_000
                elif mutation == "deadline":
                    f.request["deadline_ns"] += 1
                elif mutation == "implementation":
                    f.owner["implementation_sha256"] = f.request["implementation_sha256"] = "f" * 64
                elif mutation.startswith("return"):
                    f.owner["returncode"] = False if mutation == "return_bool" else 0.0
                elif mutation == "unknown":
                    f.owner["status"] = "UNKNOWN"
                elif mutation == "timeout":
                    f.owner["timed_out"] = True
                elif mutation == "unreaped":
                    f.owner["cleanup"]["observed_echild"] = False
                elif mutation == "leftover":
                    f.owner["cleanup"]["remaining_direct_children"] = [993]
                f.rebind()
                if mutation == "supervisor":
                    f.captured["supervisor_returncode"] = False
                with self.assertRaises(ValueError):
                    f.consume()

    def test_expected_sigterm_is_not_a_successful_owner_or_timeout(self):
        with tempfile.TemporaryDirectory() as temporary:
            f = OwnerFixture(Path(temporary), seconds=20, returncode=-15)
            f.consume()
            f.captured["timed_out"] = True
            with self.assertRaises(ValueError):
                f.consume()


class StageOutcomeControls(unittest.TestCase):
    """The bound native consumer is isolated here; no native PASS is manufactured."""
    def steps(self):
        return {name: {"outcome": "success", "conclusion": "success"} for name in ci.STAGES}

    def consume(self, steps):
        return ci.stage_outcomes(steps, Path("/unused/mcp.json"), Path("/unused/objects.json"), "a" * 40, "b" * 40)

    def test_all_29_original_stages_are_required_even_with_valid_bound_result(self):
        self.assertEqual(len(ci.STAGES), 29)
        with mock.patch.object(ci, "mcp_binding", return_value=({"path": "objects"}, {"path": "mcp"})):
            self.assertTrue(self.consume(self.steps())["runtime_mcp_qualified"])
            for name in ci.STAGES:
                for state in ("failure", "cancelled", "skipped", "missing", "unknown"):
                    steps = self.steps()
                    if state == "missing":
                        del steps[name]
                    else:
                        steps[name]["outcome"] = state
                    with self.subTest(stage=name, state=state):
                        value = self.consume(steps)
                        self.assertEqual(value["status"], "HOLD")
                        self.assertIs(value["runtime_mcp_qualified"], False)
                        self.assertEqual(value["required_stage_outcomes"][name], state)

    def test_failed_original_binding_cannot_be_replaced_by_successful_step_labels(self):
        with mock.patch.object(ci, "mcp_binding", side_effect=ValueError("missing original receipt")):
            value = self.consume(self.steps())
        self.assertEqual(value["status"], "HOLD")
        self.assertIs(value["runtime_mcp_qualified"], False)
        self.assertIn("missing original receipt", value["binding_error"]["message"])
        self.assertIs(value["historical_qualification_inherited"], False)

    def test_invalid_source_identity_is_refused_before_binding(self):
        with mock.patch.object(ci, "mcp_binding", side_effect=AssertionError("binding attempted")) as consume:
            value = ci.stage_outcomes(self.steps(), Path("unused"), Path("unused"), "main", "b" * 40)
        consume.assert_not_called()
        self.assertEqual(value["status"], "HOLD")

    def test_both_interruption_exit_contracts_are_distinct_and_preserved(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for kind, wrong in (("native", 1), ("controller", 0), ("published", 1)):
                with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, "exit status"):
                    ci.installation_records(root, {}, kind, wrong)


class TranscriptControls(unittest.TestCase):
    def test_original_observer_timing_does_not_replace_complete_request_response_binding(self):
        pairs = [{"tool": "hia_verify", "arguments": {"candidate": "original"},
                  "response": {"status": "completed", "result": {"checks": [{"status": "proved"}]}}},
                 {"tool": "hia_emit", "arguments": {"candidate": "original"},
                  "response": {"status": "completed", "result": {"object_only": True}}}]
        rows = [{**deepcopy(pair), "elapsed_ns": "123"} for pair in pairs]
        ci.tool_transcript(pairs, rows)
        for mutation in ("drop", "reorder", "argument", "response", "unknown_field", "timing_alias"):
            changed = deepcopy(rows)
            if mutation == "drop":
                changed.pop()
            elif mutation == "reorder":
                changed.reverse()
            elif mutation == "argument":
                changed[0]["arguments"]["candidate"] = "foreign"
            elif mutation == "response":
                changed[0]["response"]["result"]["checks"][0]["status"] = "UNKNOWN"
            elif mutation == "unknown_field":
                changed[0]["native_authority"] = True
            else:
                changed[0]["elapsed_ns"] = 123
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                ci.tool_transcript(pairs, changed)


class MCPRecordFixture:
    """Only serialized protocol fixtures: no SSH, owner, compiler or MCP process."""
    def __init__(self, root):
        self.root, self.label, self.ident = root, "word-emission-original", "fixture-owner-1"
        self.config = {"selfhost_module_profile": ci.WORKER_PROFILE, "timeout_seconds": 120}
        self.pins = {key: letter * 64 for key, letter in
                     (("worker_sha256", "a"), ("backend_sha256", "b"), ("catalog_sha256", "c"))}
        self.call = {"tool": "hia_emit", "arguments": {"request_key": "fixture-original", "output_kind": "object"},
                     "response": {"status": "completed", "result": {"object_only": True}}, "elapsed_ns": "100"}
        body = {"schema": "hia-agent-worker-request-v1", "tool": self.call["tool"],
                "arguments": self.call["arguments"], "profile_sha256": ci.digest(ci.wire(self.config)),
                "catalog_sha256": self.pins["catalog_sha256"]}
        self.worker = {"schema": "hia-agent-worker-report-v1", "complete": True,
            "tool": self.call["tool"], "request_sha256": ci.digest(ci.wire(body)),
            "profile_sha256": body["profile_sha256"], "response": self.call["response"], **self.pins}
        self.capture = {"job_id": self.ident, "host": "loopback", "status": "COMPLETE",
                        "limit_per_stream": 512 * 1024, "read_calls": 1, "streams": {}}
        self.observation = {"owner": {"id": self.ident, "idempotency_key": "hia-agent-" +
            ci.digest(ci.wire({"tool": "hia_emit", "key": "fixture-original"}))},
            "status": {"job_id": self.ident, "state": "succeeded", "exit_code": 0,
                       "terminal_publication_confirmed": True, "timed_out": False, "cancelled": False},
            "worker": self.worker, "capture": self.capture}
        self.rebind()

    def rebind(self):
        folder = self.root / ("owner-" + self.label)
        for name, raw in (("stdout", ci.wire(self.worker)), ("stderr", b"")):
            pin = save(folder / (self.ident + "." + name), raw)
            self.capture["streams"][name] = {"path": self.ident + "." + name,
                "retained_bytes": pin["bytes"], "sha256": pin["sha256"],
                "observation": {"next_offset": pin["bytes"], "size": pin["bytes"], "eof": True}}
        self.persist_capture()

    def persist_capture(self):
        save(self.root / ("owner-" + self.label) / (self.ident + ".json"), self.capture)

    def consume(self):
        return ci.mcp_owner(self.root, self.label, self.observation, self.pins, self.config, [self.call])

class MCPOwnerControls(unittest.TestCase):
    def test_original_complete_owner_capture_and_request_are_read_from_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            f = MCPRecordFixture(Path(temporary))
            self.assertEqual(f.consume(), f.worker)

    def test_rebound_capture_cannot_hide_owner_terminal_request_or_stream_failure(self):
        for mutation in ("unknown", "cancelled", "timeout", "unpublished", "bool_exit", "float_exit",
                         "wrong_job", "wrong_key", "prefix", "non_eof", "bool_size", "worker_hash",
                         "profile_hash", "foreign_response", "lost_call"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temporary:
                f = MCPRecordFixture(Path(temporary))
                status = f.observation["status"]
                if mutation == "unknown":
                    status["state"] = "unknown"
                elif mutation in ("cancelled", "timeout"):
                    status["cancelled" if mutation == "cancelled" else "timed_out"] = True
                elif mutation == "unpublished":
                    status["terminal_publication_confirmed"] = False
                elif mutation in ("bool_exit", "float_exit"):
                    status["exit_code"] = False if mutation == "bool_exit" else 0.0
                elif mutation == "wrong_job":
                    status["job_id"] = "foreign-owner"
                elif mutation == "wrong_key":
                    f.observation["owner"]["idempotency_key"] = "hia-agent-" + "0" * 64
                elif mutation == "prefix":
                    f.capture["status"] = "BOUNDED_PREFIX"
                elif mutation == "non_eof":
                    f.capture["streams"]["stdout"]["observation"]["eof"] = False
                elif mutation == "bool_size":
                    f.capture["streams"]["stderr"]["observation"]["size"] = False
                elif mutation == "worker_hash":
                    f.worker["request_sha256"] = "0" * 64
                    f.rebind()
                elif mutation == "profile_hash":
                    f.worker["profile_sha256"] = "0" * 64
                    f.rebind()
                elif mutation == "foreign_response":
                    f.worker["response"] = {"status": "rejected", "error": {"code": "UNKNOWN"}}
                    f.rebind()
                else:
                    f.call = {**f.call, "arguments": {"request_key": "foreign-request"}}
                f.persist_capture()
                with self.assertRaises(ValueError):
                    f.consume()

    def test_published_capture_hash_cannot_hide_changed_original_stdout(self):
        with tempfile.TemporaryDirectory() as temporary:
            f = MCPRecordFixture(Path(temporary))
            target = f.root / ("owner-" + f.label) / (f.ident + ".stdout")
            target.write_bytes(target.read_bytes() + b" ")
            with self.assertRaisesRegex(ValueError, "digest"):
                f.consume()

class MCPBindingFixture:
    """Isolate upstream native qualification; exercise only the MCP consumer."""
    def __init__(self, root):
        self.root, self.mcp_root = root, root / "mcp"
        self.runtime_sha, self.hepta_sha = "a" * 40, "b" * 40
        self.hepta = root / "source"
        observer = save(self.hepta / ci.MCP_OBSERVER, b"source-only original MCP observer fixture\n")
        closure = save(root / "closure.json", {"hepta_root": str(self.hepta)})
        manifest_selection = save(root / "manifest-selection.json", {"closure_selection": closure})
        worker = save(root / "worker.json", {"source_only_fixture": True})
        self.identity = {"schema": ci.MANIFEST_SCHEMA, "profile": ci.PROFILE, "scope": scope(),
                         "manifest_sha256": "d" * 64}
        self.selected = {"schema": "hepta.runtime.current-object-compiler-object-selection.v1",
            "manifest_selection": manifest_selection, "worker_report": worker,
            "manifest": {"path": str(root / ci.MANIFEST_NAME), "sha256": "d" * 64},
            "identity": self.identity, "objects": {}}
        objects = {name: save(root / (name + ".o"), raw) for name, raw in
                   (("word", b"synthetic word object"), ("complete", b"synthetic complete object"))}
        self.selected["objects"] = objects
        self.object_selection = root / "objects.json"
        save(self.object_selection, self.selected)
        self.config = {"state_dir": str(root / "controller"), "hia_worker": {
            "selfhost_module_profile": ci.WORKER_PROFILE,
            "selfhost_compiler_manifest": self.selected["manifest"]["path"],
            "selfhost_compiler_sha256": "d" * 64, "working_directory": str(self.hepta),
            "timeout_seconds": 120, "memory_max_bytes": 1073741824}}
        save(self.mcp_root / "runtime-config.json", self.config)
        save(self.mcp_root / "runtime-config-restart.json", self.config)
        save(self.mcp_root / "runtime-config-fresh-worker.json", {**self.config, "state_dir": str(root / "fresh")})
        self.report = {"schema": "hepta.runtime.current-v9-module-mcp.v1", "status": "PASS",
            "environment_profile": "github-disposable-ssh-v1", "cleanup_errors": [],
            "complete_object_compiler_selection": self.identity,
            "expected_objects_must_come_from_new_local_gate": True,
            "expected_object_pins_are_not_mcp_qualification": True,
            "checks": {name: True for name in ci.MCP_CHECKS},
            "sources": {"runtime": {"commit": self.runtime_sha}, "hepta": {"commit": self.hepta_sha}},
            "client_sha256": observer["sha256"],
            "expected_object_observations": {k: {f: v[f] for f in ("sha256", "bytes")} for k, v in objects.items()},
            "installation": {k: v * 64 for k, v in
                (("worker_sha256", "a"), ("backend_sha256", "b"), ("catalog_sha256", "c"))},
            "owner_observations": {}, "transport_sessions": [{"returncode": 0} for _ in range(3)],
            "calls": [], "subjects": {}, "scope": {
                "selected_profile": ci.WORKER_PROFILE, "development_only": True, "object_only": True,
                "cold_report_sha256": None, "full_cold_qualification_passed": False,
                "generated_object_invocations": 0, "independent_refinement_proved": False,
                "default_profile_changed": False, "production_deployed": False,
                "copied_state_grants_execution_authority": False, "complete_object_compiler_selected": True,
                "complete_object_construction_native_calls": 34, "compiler_installation_native_calls": 3,
                "previous_profile_qualification_inherited": False,
                "fresh_refusal_preparation_is_retained_replay": False,
                "fresh_refusal_preparation_performed_new_object_codegen": True}}
        self.report["sources_after"] = deepcopy(self.report["sources"])
        for label in ("word", "complete", "word-fresh-refusals"):
            object_pin = objects["word" if label.startswith("word") else "complete"]
            save(self.mcp_root / (label + ".o"), Path(object_pin["path"]).read_bytes())
            receipt = {"native_build": {"producer_receipt": {"artifact_sha256": object_pin["sha256"],
                "artifact_bytes": object_pin["bytes"], "module_installation": self.identity}}}
            save(self.mcp_root / (label + "-build-receipt.json"), receipt)
            original = label + "-original"
            admission = {"checks": [{"status": "proved"}]}
            encoding = {"result": {"checks": [{"status": "proved"}]}, "evidence": {
                "method": "complete_native_rederivation", "bytes_equal": True, "object_identity_equal": True}}
            emission = {"object": label, "object_only": True}
            subject = {"object_sha256": object_pin["sha256"], "object_bytes": object_pin["bytes"],
                "generated_object_invocations": 0, "original_worker_id": original,
                "context_budget": {"max_total_wall_ms": 600000, "max_native_wall_ms": 10000},
                "admission": admission, "encoding": encoding, "emission": emission}
            self.report["subjects"][label] = subject
            for phase, result in (("source-capture", {}), ("import", {}), ("core-admission", admission),
                                  ("emission-original", emission), ("encoding", encoding["result"])):
                self.report["owner_observations"][label + "-" + phase] = {
                    "owner": {"id": original if phase == "emission-original" else label + "-" + phase},
                    "worker": {"response": {"result": deepcopy(result)}}}
            if label != "word-fresh-refusals":
                for phase in ("controller-restart", "fresh-worker"):
                    ident = original if phase == "controller-restart" else label + "-fresh"
                    subject[phase.replace("-", "_")] = {"owner_id": ident, "original_owner_id": original,
                        "exact_worker_receipt_equal": True, "exact_response_equal": True,
                        "new_codegen_claimed": False, "retained_build_receipt_bytes_equal": True}
                    self.report["owner_observations"][label + "-emission-" + phase] = {
                        "owner": {"id": ident}, "worker": {"response": {"result": deepcopy(emission)}}}
        self.report_path = self.mcp_root / "report.json"
        self.persist()

    def persist(self):
        save(self.report_path, self.report)

    def consume(self):
        # Native selection and raw-owner decoding have separate tests and real
        # evidence replays. These mocks isolate the outer MCP binding decisions.
        with mock.patch.object(ci, "select_objects", return_value=deepcopy(self.selected)), mock.patch.object(
                ci, "mcp_owner", side_effect=lambda _root, _label, value, *_: value["worker"]):
            return ci.mcp_binding(self.object_selection, self.report_path, self.runtime_sha, self.hepta_sha)


class MCPBindingControls(unittest.TestCase):
    def test_source_objects_and_three_complete_controller_phases_are_bound(self):
        with tempfile.TemporaryDirectory() as temporary:
            f = MCPBindingFixture(Path(temporary))
            selection, report = f.consume()
            self.assertEqual(selection["path"], str(f.object_selection))
            self.assertEqual(report["sha256"], ci.digest(f.report_path.read_bytes()))

    def test_unknown_missing_owner_false_replay_and_self_consistent_summary_do_not_qualify(self):
        mutations = ("unknown_core", "unsupported_encoding", "wrong_pair", "changed_source",
            "copied_cold_claim", "wrong_compiler", "wrong_object", "bool_object_bytes", "missing_subject",
            "missing_owner", "changed_worker_bytes", "same_fresh_owner", "changed_restart_owner",
            "new_codegen", "unsettled_controller", "wrong_budget", "missing_named_check")
        for mutation in mutations:
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temporary:
                f = MCPBindingFixture(Path(temporary))
                value, word = f.report, f.report["subjects"]["word"]
                if mutation == "unknown_core":
                    word["admission"]["checks"][0]["status"] = "UNKNOWN"
                elif mutation == "unsupported_encoding":
                    word["encoding"]["result"]["checks"][0]["status"] = "unsupported"
                elif mutation == "wrong_pair":
                    value["sources"]["hepta"]["commit"] = "c" * 40
                    value["sources_after"] = deepcopy(value["sources"])
                elif mutation == "changed_source":
                    value["sources_after"]["runtime"]["commit"] = "c" * 40
                elif mutation == "copied_cold_claim":
                    value["scope"]["full_cold_qualification_passed"] = True
                elif mutation == "wrong_compiler":
                    value["complete_object_compiler_selection"] = {"profile": "foreign"}
                elif mutation == "wrong_object":
                    word["object_sha256"] = "f" * 64
                elif mutation == "bool_object_bytes":
                    word["object_bytes"] = True
                elif mutation == "missing_subject":
                    del value["subjects"]["complete"]
                elif mutation == "missing_owner":
                    del value["owner_observations"]["word-emission-fresh-worker"]
                elif mutation == "changed_worker_bytes":
                    value["owner_observations"]["word-emission-fresh-worker"]["worker"]["response"] = {"result": "foreign"}
                elif mutation == "same_fresh_owner":
                    word["fresh_worker"]["owner_id"] = word["original_worker_id"]
                elif mutation == "changed_restart_owner":
                    word["controller_restart"]["owner_id"] = "foreign-owner"
                elif mutation == "new_codegen":
                    word["fresh_worker"]["new_codegen_claimed"] = True
                elif mutation == "unsettled_controller":
                    value["transport_sessions"][-1]["returncode"] = None
                elif mutation == "wrong_budget":
                    word["context_budget"]["max_native_wall_ms"] += 1
                else:
                    value["checks"].pop(next(iter(value["checks"])))
                f.persist()
                with self.assertRaises((ValueError, KeyError, TypeError)):
                    f.consume()

    def test_changed_original_object_bytes_are_not_hidden_by_summary_hash(self):
        with tempfile.TemporaryDirectory() as temporary:
            f = MCPBindingFixture(Path(temporary))
            (f.mcp_root / "complete.o").write_bytes(b"substituted object")
            with self.assertRaises(ValueError):
                f.consume()

class WorkflowControls(unittest.TestCase):
    def test_sixth_workflow_preserves_original_stages_budgets_and_interruption_paths(self):
        text = (Path(__file__).resolve().parents[1] / ".github/workflows/hia-current-object-compiler.yml").read_text()
        ids = re.findall(r"^\s+id: (\S+)\s*$", text, re.MULTILINE)
        self.assertEqual(ids, list(ci.STAGES))
        self.assertIn("runs-on: ubuntu-24.04", text)
        self.assertEqual(text.count("timeout-minutes: 60"), 1)
        self.assertNotIn("continue-on-error", text)
        self.assertIn("contents: read", text)
        self.assertIn("ref: \x24{{ github.sha }}", text)
        self.assertIn("config/hia-source-pair.json", text)
        self.assertIn("python-version: '3.14'", text)
        self.assertIn("rustup default 1.95.0", text)
        self.assertIn("cargo build --locked --all-features --bin hepta-runtime", text)
        self.assertIn("tools/replay_hia_selfhost_cold.py", text)
        self.assertIn("experiments/hia_compiler_modules_v9_worker/run_worker_qualification.py", text)
        self.assertEqual(text.count("experiments/hia_compiler_object_closure/build_worker_installation.py"), 3)
        self.assertEqual(text.count("--interrupt-after-native"), 1)
        self.assertEqual(text.count("--interrupt-controller-after-prepare"), 1)
        self.assertIn('test "${statuses[0]}" -eq 1', text)
        self.assertIn("--worker-profile " + ci.WORKER_PROFILE, text)
        self.assertIn("--environment-profile github-disposable-ssh-v1 --allow-disposable-sshd", text)
        self.assertIn("tests.test_hia_complete_compiler_object_closure", text)
        self.assertIn("tests.test_hia_complete_object_worker", text)
        self.assertEqual(text.count("if: always()"), 2)
        self.assertIn("include-hidden-files: true", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
