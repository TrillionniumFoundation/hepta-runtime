#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Controls for cross-host identity, complete logs and private namespaces."""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import Mock, call, patch

path = Path(__file__).with_name("hia_cross_host_lifecycle.py")
spec = importlib.util.spec_from_file_location("cross_host_lifecycle_controls", path)
gate = importlib.util.module_from_spec(spec)
exec(compile(path.read_bytes(), str(path), "exec"), gate.__dict__)


class LifecycleControls(unittest.TestCase):
    def leaf_worker(self):
        _, _, worker, _ = self.interrupted()
        worker.update(selfhost_compiler_manifest="/private/producer/producer-manifest.json",
                      selfhost_compiler_sha256="9" * 64, selfhost_delivery_profile="selfhost-scalar-leaf-v1",
                      selfhost_execution_profile="selfhost-scalar-leaf-execution-v1")
        return worker

    def test_leaf_requires_explicit_execution_delivery_and_compiler(self):
        worker = self.leaf_worker()
        leaf, pin = gate.leaf_client(worker)
        self.assertEqual(leaf.EXECUTION, worker["selfhost_execution_profile"])
        self.assertEqual(pin, gate.sha256(path.with_name("leaf_session.py").read_bytes()).hexdigest())
        for key, value in (("selfhost_compiler_manifest", "relative"), ("selfhost_compiler_sha256", None),
                           ("selfhost_execution_profile", None), ("selfhost_delivery_profile", "other"),
                           ("selfhost_module_profile", "other"), ("worker_release_manifest", "/manifest")):
            with self.subTest(key=key), self.assertRaises(ValueError):
                gate.leaf_client({**worker, key: value})

    def test_leaf_owner_digest_binds_both_profile_arguments_in_rust_order(self):
        worker = self.leaf_worker()
        original = {"tool": "hia_describe", "arguments": {"observation_key": "key"}}
        native = gate.native_binding(original, worker)["native_request"]
        self.assertEqual(native["args"][-9:], [
            "--selfhost-compiler-manifest", worker["selfhost_compiler_manifest"],
            "--selfhost-compiler-sha256", worker["selfhost_compiler_sha256"],
            "--selfhost-delivery-profile", worker["selfhost_delivery_profile"],
            "--selfhost-execution-profile", worker["selfhost_execution_profile"], "--request-json-stdin"])
        owner = {"idempotency_key": gate.request_owner(original, worker)[1], "args": native["args"],
                 "request_digest": gate.sha256(gate.wire(native)).hexdigest()}
        gate.bind_native_owner(owner, original, worker)
        for key in ("selfhost_compiler_sha256", "selfhost_delivery_profile", "selfhost_execution_profile"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                gate.bind_native_owner(owner, original, {**worker, key: "other"})

    def test_leaf_receipts_bind_both_original_artifacts_and_backend(self):
        worker = self.leaf_worker()
        producer = {"producer_manifest_sha256": worker["selfhost_compiler_sha256"],
                    "delivery_profile": worker["selfhost_delivery_profile"],
                    "execution_profile": worker["selfhost_execution_profile"]}
        worker["backend_sha256"] = gate.sha256(gate.wire(
            {"producer": producer, "worker_source_sha256": worker["worker_sha256"]})).hexdigest()
        installation = {key: worker[key] for key in gate.PIN_FIELDS}
        scene = {"retained_builds": []}
        for field in ("baseline_build", "candidate_build"):
            scene[field] = {"native_artifact": field, "linker_used": True, "llvm_codegen_used": False,
                            "external_assembler_used": False}
            scene["retained_builds"].append({"producer": producer, "native_build": {"producer": producer},
                                              "installation": installation, "native_artifact": field})
        gate.require_leaf_receipts(scene, installation, worker)
        for key in ("backend_sha256", "worker_sha256", "selfhost_compiler_sha256"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                gate.require_leaf_receipts(scene, installation, {**worker, key: "2" * 64})
        for field in ("baseline_build", "candidate_build"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                gate.require_leaf_receipts({**scene, field: {**scene[field], "external_assembler_used": True}},
                                          installation, worker)
        with self.assertRaises(ValueError):
            gate.require_leaf_receipts({**scene, "retained_builds": scene["retained_builds"][::-1]},
                                      installation, worker)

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
        for status in ("accepted", "unknown"):
            changed = copy.deepcopy(rows)
            changed[1]["response"]["status"] = status
            with self.assertRaises(ValueError):
                gate.complete_scene_records(prior, changed, "default")
        rows[-1]["response"]["jobs"].append({"id": "original", "host": "worker"})
        with self.assertRaises(ValueError):
            gate.complete_scene_records(prior, rows, "default")

    def test_owner_inventory_preserves_every_job_before_indexing(self):
        row = {"id": "a", "host": "worker"}
        self.assertEqual(gate.index_jobs([row], "worker"), {"a": row})
        self.assertEqual(gate.index_jobs([], "worker"), {})
        for changed in ([row, row], [row, {**row, "extra": True}], [{"id": "a", "host": "other"}],
                        [{}], [None], [{"id": False, "host": "worker"}], "a"):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                gate.index_jobs(changed, "worker")

    def interrupted(self):
        worker = {"host": "worker", **{key: "1" * 64 for key in gate.PIN_FIELDS},
                  "state_root": "/private/state", "artifact_roots": ["/private/inputs"],
                  "working_directory": "/source", "python_executable": "/usr/bin/python3",
                  "memory_max_bytes": 1073741824, "timeout_seconds": 120}
        prior = {"schema": gate.SCHEMA, "status": "INCOMPLETE", "scope": {"mode": "default"},
                 "sessions": [{"normal_exit": True}]}
        first = {"phase": "intent", "sequence": 1, "tool": "hia_describe", "arguments": {"section": "manifest"}}
        second = {"phase": "intent", "sequence": 2, "tool": "hia_context",
                  "arguments": {"request_key": "campaign/4/call", "baseline_program": None}}
        digest, _ = gate.request_owner(second, worker)
        unknown = {"contract_version": "hepta.hia.agent-native.v1", "status": "unknown",
                   "request_id": "hia_" + digest, "operation": {"host": "worker", "job_id": "b",
                   "request_sha256": digest, "report_artifact": None}, "error": {
                   "code": "HIA_OBSERVATION_UNAVAILABLE", "phase": "runtime_observation",
                   "retry_action": "observe_original",
                   "message": "stage=final_publication cause=publication_changed elapsed_us=123"}}
        rows = [first, {**first, "phase": "response", "response": {"status": "completed"}},
                second, {**second, "phase": "response", "response": unknown}]
        jobs = {}
        for job, call in (("a", first), ("b", second)):
            native = gate.native_binding(call, worker)["native_request"]
            jobs[job] = {"idempotency_key": gate.request_owner(call, worker)[1],
                         "args": native["args"], "request_digest": gate.sha256(gate.wire(native)).hexdigest()}
        return prior, rows, worker, jobs

    def test_interruption_needs_exact_durable_owners_and_one_final_unknown(self):
        prior, rows, worker, jobs = self.interrupted()
        prefix = gate.interrupted_prefix(prior, rows, worker)
        gate.bind_prefix(prefix, jobs, worker)
        self.assertEqual(gate.publication_job(prefix[-1], worker), "b")
        for changed in ({"b": jobs["b"]}, {**jobs, "c": jobs["a"]},
                        {"a": jobs["b"], "b": jobs["a"]}, {"a": jobs["a"], "replacement": jobs["b"]}):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                gate.bind_prefix(prefix, changed, worker)
        for changed in (rows[:-1], rows[2:], rows + [{"phase": "error"}],
                        [rows[0], {**rows[1], "response": {"status": "unknown"}}, *rows[2:]]):
            with self.assertRaises(ValueError):
                gate.interrupted_prefix(prior, changed, worker)
        for changed in ({"scene": {}}, {"sessions": [{"normal_exit": False}]},
                        {"status": "PASSED"}, {"scope": {"mode": "m3-json-core"}}):
            with self.assertRaises(ValueError):
                gate.interrupted_prefix({**prior, **changed}, rows, worker)

    def test_publication_recovery_refuses_drift_and_other_unknowns(self):
        prior, rows, worker, _ = self.interrupted()
        for parent, key, value in (("operation", "request_sha256", "2" * 64), ("operation", "host", "other"),
                                  ("operation", "job_id", "../other"), ("operation", "report_artifact", {}),
                                  ("error", "code", "HIA_WORKER_TERMINATED"), ("error", "phase", "adoption"),
                                  ("error", "retry_action", "new_key"), ("error", "message", "binding mismatch")):
            changed = copy.deepcopy(rows)
            changed[-1]["response"][parent][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                gate.interrupted_prefix(prior, changed, worker)
        changed = copy.deepcopy(rows)
        for row in changed[2:]:
            row["arguments"]["request_key"] = "replacement"
        with self.assertRaises(ValueError):
            gate.interrupted_prefix(prior, changed, worker)
        with self.assertRaises(ValueError):
            gate.interrupted_prefix(prior, rows, {**worker, "backend_sha256": "3" * 64})

    def test_key_alone_cannot_bind_altered_arguments_budget_or_owner(self):
        prior, rows, worker, jobs = self.interrupted()
        prefix = gate.interrupted_prefix(prior, rows, worker)
        for job in jobs:
            for field, value in (("request_digest", "0" * 64), ("args", [])):
                changed = copy.deepcopy(jobs)
                changed[job][field] = value
                with self.subTest(job=job, field=field), self.assertRaises(ValueError):
                    gate.bind_prefix(prefix, changed, worker)
        changed = copy.deepcopy(rows[-1])
        changed["arguments"]["baseline_program"] = "different"
        self.assertEqual(gate.request_owner(changed, worker)[1], jobs["b"]["idempotency_key"])
        with self.assertRaises(ValueError):
            gate.bind_native_owner(jobs["b"], changed, worker)
        for field in ("timeout_seconds", "memory_max_bytes"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                gate.bind_native_owner(jobs["b"], rows[-1], {**worker, field: 1})
        rows[-1]["response"]["error"]["message"] = (
            "stage=page_binding cause=binding_mismatch [stage=page_transport cause=unavailable elapsed_us=8 ]")
        with self.assertRaises(ValueError):
            gate.interrupted_prefix(prior, rows, worker)

    def disconnected(self):
        return {"isError": True, "content": [{"type": "text", "text":
            "remote helper on worker failed with 255\nstdout:\n\nstderr:\nConnection closed by worker port 22\n"}]}

    @patch.object(gate.time, "sleep")
    def test_bounded_disconnect_repeats_only_identical_reads(self, sleep):
        fields = {"host": "worker", "job_id": "b", "stdout_offset": 16}
        for tool in ("process_status", "process_read", "process_list"):
            with self.subTest(tool=tool):
                client, events = Mock(), []
                client.rpc.side_effect = [self.disconnected(), {"structuredContent": {"ok": True}}]
                self.assertEqual(gate.original_read(client, tool, fields, events.append), {"ok": True})
                self.assertEqual(client.rpc.call_args_list, [call("tools/call", {"name": tool, "arguments": fields})] * 2)
                self.assertEqual([e["phase"] for e in events], ["owner_intent", "owner_read_disconnected", "owner_intent"])
        client = Mock()
        client.rpc.return_value = self.disconnected()
        with self.assertRaises(ValueError):
            gate.original_read(client, "process_status", fields, lambda row: None)
        self.assertEqual(client.rpc.call_count, 5)
        self.assertEqual(sleep.call_args_list[-4:], [call(n) for n in (0.5, 1, 2, 4)])
        for tool in ("process_cancel", "process_start", "hia_adopt"):
            with self.subTest(tool=tool), self.assertRaises(ValueError):
                gate.original_read(client, tool, fields, lambda row: None)
        self.assertEqual(client.rpc.call_count, 5)
        banner = self.disconnected()
        banner["content"][0]["text"] = banner["content"][0]["text"].replace(
            "Connection closed by worker port 22", "banner exchange: Connection to UNKNOWN port -1: Broken pipe")
        self.assertTrue(gate.disconnected_read("process_read", banner))
        self.assertFalse(gate.disconnected_read("process_start", banner))
        for text in ("access denied", "Connection closed by worker port 22", "255", "timeout"):
            client.reset_mock()
            client.rpc.return_value = {"isError": True, "content": [{"type": "text", "text": text}]}
            with self.assertRaises(ValueError):
                gate.original_read(client, "process_status", fields, lambda row: None)
            client.rpc.assert_called_once()

    def test_page_interruption_requires_the_complete_original_rpc_pair(self):
        prior, rows, worker, jobs = self.interrupted()
        interrupted = rows[:-1] + [{**rows[-2], "phase": "error", "error_type": "ValueError",
                                   "error": "not a bound publication observation"}]
        response = rows[-1]["response"]
        response["error"]["message"] = "stage=page_transport cause=unavailable elapsed_us=123"
        rpc = {"request": {"id": 4, "method": "tools/call", "params": {
                   "name": rows[-1]["tool"], "arguments": rows[-1]["arguments"]}},
               "response": {"id": 4, "result": {"structuredContent": response}}}
        prior["sessions"][0]["protocol"] = [rpc]
        prefix = gate.interrupted_prefix(prior, interrupted, worker)
        gate.bind_prefix(prefix, jobs, worker)
        self.assertEqual(prefix[-1]["response"], response)
        for changed in ([], [{**rpc, "response": {**rpc["response"], "id": 5}}],
                        [{**rpc, "request": {**rpc["request"], "params": {"name": "hia_adopt"}}}],
                        [{**rpc, "response": {**rpc["response"], "error": {}}}]):
            prior["sessions"][0]["protocol"] = changed
            with self.assertRaises(ValueError):
                gate.interrupted_prefix(prior, interrupted, worker)

    def test_interrupted_original_status_read_cannot_hide_domain_dispatch(self):
        prior, rows, worker, _ = self.interrupted()
        prefix = gate.interrupted_prefix(prior, rows, worker)
        prior["resumed_from"] = {"prefix_calls": 2}
        interrupted = rows[:-1] + [{**rows[-2], "phase": "error", "error_type": "ValueError",
                                   "error": "generic MCP call was refused"}]
        rpc = {"request": {"id": 4, "method": "tools/call", "params": {
                   "name": "process_status", "arguments": {"host": "worker", "job_id": "b"}}},
               "response": {"id": 4, "result": self.disconnected()}}
        prior["sessions"][0]["protocol"] = [rpc]
        self.assertEqual(gate.interrupted_prefix(prior, interrupted, worker, prefix), prefix)
        for changed in ([], [{**rpc, "response": {**rpc["response"], "id": 5}}],
                        [{"request": {"method": "tools/call", "params": {"name": "hia_context"}}}, rpc],
                        [{"request": {"method": "tools/call", "params": {"name": "process_cancel"}}}, rpc]):
            prior["sessions"][0]["protocol"] = changed
            with self.assertRaises(ValueError):
                gate.interrupted_prefix(prior, interrupted, worker, prefix)
        rpc["request"]["params"]["arguments"]["job_id"] = "other"
        prior["sessions"][0]["protocol"] = [rpc]
        with self.assertRaises(ValueError):
            gate.interrupted_prefix(prior, interrupted, worker, prefix)

    def test_owner_coverage_requires_one_distinct_worker_for_each_original_request(self):
        worker = {name: "1" * 64 for name in gate.PIN_FIELDS}
        profile = gate.sha256(gate.wire(worker)).hexdigest()
        discover = {"tool": "hia_describe", "arguments": {"section": "manifest"}}
        mutation = {"tool": "hia_artifact", "arguments": {"request_key": "original"}}
        calls = [discover, mutation, copy.deepcopy(discover)]
        first, second = [gate.request_digest(call, profile, worker["catalog_sha256"])
                         for call in (discover, mutation)]
        # The third call is an exact replay, so a third Worker would be wrong.
        gate.require_owner_coverage(calls, worker, {"a": first, "b": second})
        for owners in ({}, {"a": first}, {"a": first, "b": first}, {"a": first, "b": "0" * 64},
                       {"a": first, "b": second, "c": first}):
            with self.subTest(owners=owners), self.assertRaises(ValueError):
                gate.require_owner_coverage(calls, worker, owners)
        with self.assertRaises(ValueError):
            gate.require_owner_coverage(calls, {**worker, "worker_sha256": "2" * 64},
                                        {"a": first, "b": second})

    def test_worker_report_must_bind_original_request_response_and_owner_key(self):
        worker = {name: "1" * 64 for name in gate.PIN_FIELDS}
        profile = gate.sha256(gate.wire(worker)).hexdigest()
        original = {"tool": "hia_artifact", "arguments": {"request_key": "original"},
                    "response": {"status": "completed", "result": {"adopted": False}}}
        body = {"schema": "hia-agent-worker-request-v1", "tool": original["tool"],
            "arguments": original["arguments"], "profile_sha256": profile,
            "catalog_sha256": worker["catalog_sha256"]}
        report = {"schema": "hia-agent-worker-report-v1", "complete": True, "tool": original["tool"], **worker,
            "profile_sha256": profile, "request_sha256": gate.sha256(gate.wire(body)).hexdigest(),
            "response": original["response"]}
        owner = {"idempotency_key": "hia-agent-" + gate.sha256(gate.wire({
            "tool": "hia_artifact", "key": "original"})).hexdigest()}
        self.assertEqual(gate.bind_worker_report(gate.wire(report), owner, [original], worker), report)
        for changed in ({**report, "complete": False}, {**report, "worker_sha256": "2" * 64},
                        {**report, "tool": "hia_read"},
                        {**report, "response": {"status": "completed", "result": {"adopted": 0}}},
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
