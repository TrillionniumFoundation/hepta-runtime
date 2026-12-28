#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Controls for cross-host identity, complete logs and private namespaces."""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

path = Path(__file__).with_name("hia_cross_host_lifecycle.py")
spec = importlib.util.spec_from_file_location("cross_host_lifecycle_controls", path)
gate = importlib.util.module_from_spec(spec)
exec(compile(path.read_bytes(), str(path), "exec"), gate.__dict__)


class LifecycleControls(unittest.TestCase):
    def test_prerequisite_keeps_exact_streams_and_failure_without_retry(self):
        for exit_code in (0, 7):
            with self.subTest(exit_code=exit_code), tempfile.TemporaryDirectory() as temporary:
                output, events = Path(temporary), []
                command = [sys.executable, "-I", "-B", "-c",
                    "import os,sys; os.write(1,sys.stdin.buffer.read()); "
                    "os.write(2,b'diagnostic\\x00\\xff'); raise SystemExit(" + str(exit_code) + ")"]
                result = gate.retained_command(output, "original", command, events.append,
                                               data=b"request\x00\xff", timeout=5)
                self.assertEqual(result.returncode, exit_code)
                self.assertEqual(result.stdout, b"request\x00\xff")
                self.assertEqual(result.stderr, b"diagnostic\x00\xff")
                self.assertEqual([row["phase"] for row in events], ["command_intent", "command_result"])
                for name in ("stdout", "stderr"):
                    raw = (output / ("original." + name)).read_bytes()
                    self.assertEqual(raw, getattr(result, name))
                    self.assertEqual(events[-1]["streams"][name], {
                        "path": "original." + name, "bytes": len(raw), "sha256": gate.sha256(raw).hexdigest()})
                with self.assertRaises(FileExistsError):
                    gate.retained_command(output, "original", command, events.append, timeout=5)

    def test_prerequisite_timeout_preserves_partial_streams_and_original_exception(self):
        with tempfile.TemporaryDirectory() as temporary:
            output, events = Path(temporary), []
            command = [sys.executable, "-I", "-B", "-c",
                "import os,time; os.write(1,b'accepted original\\n'); "
                "os.write(2,b'pending observation\\n'); time.sleep(30)"]
            with self.assertRaises(subprocess.TimeoutExpired):
                gate.retained_command(output, "original", command, events.append, timeout=1)
            self.assertEqual((output / "original.stdout").read_bytes(), b"accepted original\n")
            self.assertEqual((output / "original.stderr").read_bytes(), b"pending observation\n")
            self.assertEqual([row["phase"] for row in events], ["command_intent", "command_error"])
            self.assertEqual(events[-1]["error"]["type"], "TimeoutExpired")
            self.assertIs(events[-1]["replacement_launch_authorized"], False)
            for name in ("stdout", "stderr"):
                raw = (output / ("original." + name)).read_bytes()
                self.assertEqual(events[-1]["streams"][name]["sha256"], gate.sha256(raw).hexdigest())

    def test_distinct_host_requires_machine_identity_and_nonloopback_route(self):
        first, second = {"machine_identity_sha256": "1" * 64}, {"machine_identity_sha256": "2" * 64}
        gate.distinct_hosts(first, second, "hostname worker.example\n")
        for host in ("localhost", "127.0.0.1", "127.2.3.4", "::1", "0.0.0.0"):
            with self.subTest(host=host), self.assertRaises(ValueError):
                gate.distinct_hosts(first, second, "hostname " + host + "\n")
        with self.assertRaises(ValueError):
            gate.distinct_hosts(first, first, "hostname worker.example\n")
        with self.assertRaises(ValueError):
            gate.distinct_hosts({}, second, "hostname worker.example\n")

    def test_log_pages_require_original_contiguous_bytes_and_eof(self):
        page = {"offset": 0, "size": 3, "bytes_hex": "616263", "next_offset": 3, "eof": True}
        self.assertEqual(gate.page_bytes(page, 0, 3), b"abc")
        for changes in ({"offset": 1}, {"next_offset": 2}, {"size": 4}, {"eof": False}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                gate.page_bytes({**page, **changes}, 0, 3)

    def test_terminal_rejects_unconfirmed_or_incomplete_output(self):
        terminal = {"job_id": "original", "state": "succeeded", "exit_code": 0,
            "terminal_publication_confirmed": True, "output_complete": True, "output_durable": True,
            "cancelled": False, "timed_out": False,
            "log_bytes": {name: {"seen": 0, "stored": 0} for name in ("stdout", "stderr")},
            "log_synced": {"stdout": True, "stderr": True},
            "log_truncated": {"stdout": False, "stderr": False},
            "log_errors": {"stdout": None, "stderr": None}}
        self.assertEqual(gate.terminal(terminal, "original"), terminal)
        for changes in ({"job_id": "replacement"}, {"exit_code": 2}, {"terminal_publication_confirmed": False},
                        {"output_complete": False}, {"output_durable": False}, {"cancelled": True},
                        {"log_synced": {"stdout": False, "stderr": True}}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                gate.terminal({**terminal, **changes}, "original")
        clipped = copy.deepcopy(terminal)
        clipped["log_bytes"]["stdout"] = {"seen": 5, "stored": 0}
        with self.assertRaises(ValueError):
            gate.terminal(clipped, "original")
        missing = copy.deepcopy(terminal)
        missing["log_bytes"]["stdout"] = {}
        with self.assertRaises(ValueError):
            gate.terminal(missing, "original")

    def test_private_config_cannot_reuse_production_state_or_broad_write_roots(self):
        output, remote = Path("/controller/result"), Path("/worker/private")
        config = {"state_dir": "/controller/result.controller-state", "controller_workspace_roots": [str(output)],
            "hosts": {"worker": {"execution_mode": "operator", "platform": "linux", "allow_execute": True,
                "allow_write": True, "allow_detached_fallback": False,
                "allow_job_network": True,
                "remote_state_dir": str(remote / "owner-state"), "allowed_write_path_prefixes": [str(remote)]}},
            "hia_worker": {"host": "worker", "state_root": str(remote / "worker-state"),
                "artifact_roots": [str(remote / "inputs")], "working_directory": "/worker/source",
                **{name: "1" * 64 for name in gate.PIN_FIELDS}}}
        self.assertEqual(gate.validate_config(config, output, remote)[0], "worker")
        for key, value in (("state_dir", "/production/state"), ("controller_workspace_roots", ["/"])):
            with self.subTest(key=key), self.assertRaises(ValueError):
                gate.validate_config({**config, key: value}, output, remote)
        changed = copy.deepcopy(config)
        changed["hosts"]["worker"]["allowed_write_path_prefixes"] = ["/"]
        with self.assertRaises(ValueError):
            gate.validate_config(changed, output, remote)
        changed = copy.deepcopy(config)
        changed["hosts"]["worker"]["allowed_cwd_prefixes"] = ["/worker/source"]
        with self.assertRaises(ValueError):
            gate.validate_config(changed, output, remote)
        changed = copy.deepcopy(config)
        changed["hia_worker"]["working_directory"] = str(remote / "source")
        with self.assertRaises(ValueError):
            gate.validate_config(changed, output, remote)

    def test_generic_result_preserves_errors_and_refuses_ambiguous_results(self):
        self.assertEqual(gate.generic_result({"content": [{"type": "text", "text": '{"jobs":[]}'},
                                                         {"type": "text", "text": "hint"}]}), {"jobs": []})
        for value in ({"isError": True, "structuredContent": {}},
                      {"content": [{"type": "text", "text": "{}"}, {"type": "text", "text": "{}"}]}):
            with self.assertRaises(ValueError):
                gate.generic_result(value)

    def test_recovery_requires_complete_original_intent_response_and_inventory(self):
        prior = {"schema": gate.SCHEMA, "status": "INCOMPLETE", "scope": {"mode": "default"},
            "scene": {"completed": True}, "sessions": [{"normal_exit": True}]}
        call = {"sequence": 1, "tool": "hia_artifact", "arguments": {"request_key": "original"}}
        rows = [{"phase": "intent", **call}, {"phase": "response", **call,
            "response": {"status": "completed"}, "elapsed_ns": "1"},
            {"phase": "owner_response", "tool": "process_list", "response": {
                "inventory_complete": True, "jobs": [{"id": "original", "host": "worker"}]}}]
        records, owners = gate.complete_scene_records(prior, rows, "default")
        self.assertEqual(records[0]["arguments"], call["arguments"])
        self.assertEqual(set(owners), {"original"})
        for changed in (rows[:1] + rows[2:], rows + [{"phase": "intent", **call}],
                        rows + [{"phase": "error"}]):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                gate.complete_scene_records(prior, changed, "default")
        with self.assertRaises(ValueError):
            gate.complete_scene_records({**prior, "sessions": [{"normal_exit": False}]}, rows, "default")

    def test_worker_report_must_bind_original_request_response_and_owner_key(self):
        worker = {name: "1" * 64 for name in gate.PIN_FIELDS}
        profile = gate.sha256(gate.wire(worker)).hexdigest()
        original = {"tool": "hia_artifact", "arguments": {"request_key": "original"},
                    "response": {"status": "completed"}}
        body = {"schema": "hia-agent-worker-request-v1", "tool": original["tool"],
            "arguments": original["arguments"], "profile_sha256": profile,
            "catalog_sha256": worker["catalog_sha256"]}
        report = {"schema": "hia-agent-worker-report-v1", "complete": True, **worker,
            "profile_sha256": profile, "request_sha256": gate.sha256(gate.wire(body)).hexdigest(),
            "response": original["response"]}
        owner = {"idempotency_key": "hia-agent-" + gate.sha256(gate.wire({
            "tool": "hia_artifact", "key": "original"})).hexdigest()}
        self.assertEqual(gate.bind_worker_report(gate.wire(report), owner, [original], worker), report)
        for changed in ({**report, "complete": False}, {**report, "worker_sha256": "2" * 64},
                        {**report, "response": {"status": "rejected"}}, {**report, "request_sha256": "3" * 64}):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                gate.bind_worker_report(gate.wire(changed), owner, [original], worker)
        with self.assertRaises(ValueError):
            gate.bind_worker_report(gate.wire(report), {"idempotency_key": "replacement"}, [original], worker)

    def test_module_selection_cannot_inherit_unrelated_generation_or_json_owner(self):
        generation = {"scope": {"generation": 3, "object_only_runtime": True,
            "execution_authority": False, "full_cold_qualification_inherited": False}}
        core = {"module_installation": generation, "native_helpers_sha256": "1" * 64}
        intake = {"native_core_installation": core, "manifest_sha256": "2" * 64,
            "private_json_owner_descriptor_sha256": "3" * 64,
            "scope": {"hosted_boundaries": ["RPC and metadata JSON"]}}
        producer = {"module_installation": generation, "native_core_installation": core,
            "native_json_installation": intake}
        compiler = {"backend": "hia-selfhost", "producer": producer}
        backend = {"producer": producer, "output_kinds": ["object"],
            "core_schemas": ["hepta.hia.program.v8", "hepta.hia.program.v9"],
            "native_core_admission": True, "primitive_core_declaration_and_body_policy_owner": "HIA",
            "hosted_primitive_core_declaration_and_body_policy": False,
            "native_raw_core_json_intake": True, "json_environment_selectors": False,
            "private_json_owner_descriptor_sha256": "3" * 64,
            "hosted_boundaries": intake["scope"]["hosted_boundaries"],
            **{name: False for name in ("evaluate_supported", "adopt_supported", "rollback_supported",
                "slot_status_supported", "slot_invocation_supported")}}
        worker = {"selfhost_compiler_sha256": "2" * 64, "selfhost_module_native_helpers_sha256": "1" * 64}
        self.assertEqual(gate.module_profiles(compiler, backend, worker)["producer"], producer)
        for changes in ({"native_raw_core_json_intake": False}, {"adopt_supported": True},
                        {"private_json_owner_descriptor_sha256": "4" * 64}, {"producer": {}}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                gate.module_profiles(compiler, {**backend, **changes}, worker)
        changed = copy.deepcopy(compiler)
        changed["producer"]["module_installation"]["scope"]["generation"] = 2
        with self.assertRaises(ValueError):
            gate.module_profiles(changed, {**backend, "producer": changed["producer"]}, worker)
        with self.assertRaises(ValueError):
            gate.module_profiles(compiler, backend, {**worker, "selfhost_compiler_sha256": "5" * 64})



if __name__ == "__main__":
    unittest.main()
