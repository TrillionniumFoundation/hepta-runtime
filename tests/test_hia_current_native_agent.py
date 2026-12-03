#!/usr/bin/env python3
"""Original-byte protocol refusal controls; no real Agent or native qualification."""
import copy
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import selectors
import signal
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("fresh_agent", ROOT / "tests/hia_current_native_agent.py")
agent = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(agent)


def envelope(result=None):
    return {"contract_version": "fixture.v1", "status": "completed",
            "result": {} if result is None else result}


def result(value):
    return {"content": [{"type": "text", "text": json.dumps(value)}], "structured_content": value}


def state():
    return {"pending": {}, "seen_ids": set(), "initializing": False, "tool_calls": 0, "requests": {}}


def descriptor():
    return {"catalog_sha256": "a" * 64, "request_prefix": "private/", "target_slot": "private-slot"}


def rpc(identifier, method, params):
    return {"jsonrpc": "2.0", "id": identifier, "method": method, "params": params}


class FreshAgentWireControls(unittest.TestCase):
    def test_exact_replay_is_retained_but_changed_same_key_and_foreign_slot_refuse(self):
        d, s = descriptor(), state()
        agent.request_guard(rpc(1, "initialize", {}), d, s)
        arguments = {"catalog_sha256": d["catalog_sha256"], "request_key": "private/1", "target_slot": d["target_slot"]}
        agent.request_guard(rpc(2, "tools/call", {"name": "hia_adopt", "arguments": arguments}), d, s)
        agent.request_guard(rpc("2", "tools/call", {"name": "hia_adopt", "arguments": arguments}), d, s)
        changed = {**arguments, "target_slot": "some-other-slot"}
        with self.assertRaises(ValueError):
            agent.request_guard(rpc(3, "tools/call", {"name": "hia_adopt", "arguments": changed}), d, s)
        with self.assertRaises(ValueError):
            agent.request_guard(rpc(4, "tools/call", {"name": "hia_rollback", "arguments": arguments}), d, s)
        changed = {**arguments, "request_key": "private/2", "target_slot": "other"}
        with self.assertRaises(ValueError):
            agent.request_guard(rpc(5, "tools/call", {"name": "hia_adopt", "arguments": changed}), d, s)

    def test_foreign_tool_catalog_prefix_and_boolean_rpc_ids_refuse(self):
        d = descriptor()
        cases = [
            rpc(True, "initialize", {}),
            rpc(1, "tools/call", {"name": "process_start", "arguments": {}}),
            rpc(1, "tools/call", {"name": "hia_read", "arguments": {"catalog_sha256": "b" * 64}}),
            rpc(1, "tools/call", {"name": "hia_artifact", "arguments": {
                "catalog_sha256": d["catalog_sha256"], "request_key": "foreign/1"}}),
            rpc(1, "resources/read", {"uri": "/hidden"}),
        ]
        for value in cases:
            s = state()
            s["initializing"] = True
            with self.subTest(value=value), self.assertRaises(ValueError):
                agent.request_guard(value, d, s)

    def test_raw_wire_correlates_exact_id_types_and_requires_every_original_response(self):
        d = descriptor()
        requests = [rpc(1, "initialize", {}), rpc(2, "tools/call", {
            "name": "hia_describe", "arguments": {"section": "manifest"}})]
        responses = [{"jsonrpc": "2.0", "id": 1, "result": {}},
                     {"jsonrpc": "2.0", "id": 2, "result": result(envelope({"answer": 7}))}]
        wire = lambda values: b"".join(agent.encoded(value) + b"\n" for value in values)
        calls = agent.wire_calls(wire(requests), wire(responses), d)
        self.assertEqual(calls, [{"tool": "hia_describe", "arguments": {"section": "manifest"},
                                 "response": envelope({"answer": 7})}])
        for altered in (responses[:1], [{**responses[0], "id": "1"}, responses[1]],
                        [responses[0], {**responses[1], "id": True}], responses + [responses[1]]):
            with self.subTest(altered=altered), self.assertRaises(ValueError):
                agent.wire_calls(wire(requests), wire(altered), d)
        with self.assertRaises(ValueError):
            agent.wire_calls(wire(requests)[:-1], wire(responses), d)

    def test_duplicate_json_and_conflicting_typed_envelopes_refuse(self):
        for raw in (b'{"a":1,"a":2}', b'{"x":NaN}', b'{"x":Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                agent.strict_json(raw)
        good = envelope({"identity": 1})
        value = result(good)
        self.assertEqual(agent.domain_result(value), good)
        value["structured_content"] = envelope({"identity": 2})
        with self.assertRaises(ValueError):
            agent.domain_result(value)

    def test_private_read_rejects_symlink_hardlink_and_mode_drift(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            path = root / "original"
            path.write_bytes(b"actual bounded bytes")
            path.chmod(0o600)
            self.assertEqual(agent.ordinary(path, 100, 0o600), b"actual bounded bytes")
            link = root / "symlink"
            link.symlink_to(path)
            with self.assertRaises(ValueError):
                agent.ordinary(link, 100)
            hard = root / "hardlink"
            os.link(path, hard)
            with self.assertRaises(ValueError):
                agent.ordinary(path, 100)
            hard.unlink()
            for mode in (0o644, 0o4600, 0o2600, 0o1600):
                path.chmod(mode)
                with self.subTest(mode=oct(mode)), self.assertRaises(ValueError):
                    agent.ordinary(path, 100, 0o600)


class FreshAgentEventControls(unittest.TestCase):
    def event(self, observer, value):
        observer.line(agent.encoded(value))

    def original(self, *, skip=None):
        observer = agent.AgentEvents()
        self.event(observer, {"type": "thread.started", "thread_id": "synthetic-control-not-model-evidence"})
        self.event(observer, {"type": "turn.started"})
        for number, tool in enumerate(sorted(agent.TOOLS)):
            if tool == skip:
                continue
            item = {"id": str(number), "type": "mcp_tool_call", "server": agent.SERVER,
                    "tool": tool, "arguments": {}, "result": None, "error": None, "status": "in_progress"}
            self.event(observer, {"type": "item.started", "item": item})
            item = {**item, "status": "completed", "result": result(envelope())}
            self.event(observer, {"type": "item.completed", "item": item})
        self.event(observer, {"type": "item.completed", "item": {
            "id": "final", "type": "agent_message", "text": "Synthetic parser fixture only."}})
        return observer

    def usage(self):
        return {"input_tokens": 100, "cached_input_tokens": 80,
                "output_tokens": 10, "reasoning_output_tokens": 4}

    def test_complete_original_cli_mcp_items_and_observed_usage_are_preserved(self):
        observer = self.original()
        self.event(observer, {"type": "turn.completed", "usage": self.usage()})
        actual = observer.complete()
        self.assertEqual(len(actual["calls"]), 11)
        self.assertEqual(actual["usage"], self.usage())
        self.assertEqual(actual["conservative_charged_tokens"], 114)
        self.assertTrue(actual["token_bound_observed_after_execution"])

    def test_missing_tool_changed_usage_shape_bool_and_over_budget_cannot_pass(self):
        observer = self.original(skip="hia_rollback")
        self.event(observer, {"type": "turn.completed", "usage": self.usage()})
        with self.assertRaises(ValueError):
            observer.complete()
        for mutation in (
            lambda u: u.pop("reasoning_output_tokens"),
            lambda u: u.update(input_tokens=True),
            lambda u: u.update(cached_input_tokens=101),
            lambda u: u.update(cache_write_input_tokens=0),
        ):
            observer = self.original()
            usage = self.usage()
            mutation(usage)
            with self.subTest(usage=usage), self.assertRaises(ValueError):
                self.event(observer, {"type": "turn.completed", "usage": usage})
        observer = self.original()
        self.event(observer, {"type": "turn.completed", "usage": {**self.usage(), "input_tokens": agent.MODEL_TOKEN_LIMIT}})
        with self.assertRaises(ValueError):
            observer.complete()

    def test_foreign_tools_resumed_threads_and_changed_requests_fail_at_the_original_event(self):
        for kind in ("command_execution", "file_change", "web_search", "collab_tool_call"):
            observer = agent.AgentEvents()
            self.event(observer, {"type": "thread.started", "thread_id": "fixture"})
            self.event(observer, {"type": "turn.started"})
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                self.event(observer, {"type": "item.started", "item": {"id": "1", "type": kind}})
        observer = self.original()
        with self.assertRaises(ValueError):
            self.event(observer, {"type": "thread.started", "thread_id": "resumed"})
        observer = agent.AgentEvents()
        self.event(observer, {"type": "thread.started", "thread_id": "fixture"})
        self.event(observer, {"type": "turn.started"})
        original = {"id": "mcp", "type": "mcp_tool_call", "server": agent.SERVER,
            "tool": "hia_describe", "arguments": {"section": "manifest"},
            "result": None, "error": None, "status": "in_progress"}
        self.event(observer, {"type": "item.started", "item": original})
        with self.assertRaises(ValueError):
            self.event(observer, {"type": "item.completed", "item": {**original,
                "arguments": {"section": "examples"}, "status": "completed", "result": result(envelope())}})


class FreshAgentTaskControls(unittest.TestCase):
    def original(self):
        calls = []
        def row(tool, arguments, answer):
            value = {"tool": tool, "arguments": arguments, "response": envelope(answer)}
            calls.append(value)
            return value
        def upload(value):
            raw = agent.encoded(value)
            reference = {"id": "fixture-" + str(len(calls)), "sha256": sha256(raw).hexdigest()}
            row("hia_artifact", {"source": {"kind": "utf8", "text": raw.decode()}},
                {"artifact": reference})
            return reference
        task = {"baseline_core": {"instructions": ["x+17", "x+0"]},
                "workload": {"cases": list(range(256))},
                "objective": {"metric": "artifact_bytes"},
                "budget": {"max_candidates": 8, "max_native_wall_ms": 10000},
                "cost_policy": {"external_costs_complete": False, "model_tokens": None}}
        refs = {name: upload(task[name]) for name in
                ("baseline_core", "workload", "objective", "cost_policy")}
        optimized = upload({"instructions": ["x+17"]})
        baseline = {"id": "baseline", "sha256": "1" * 64}
        candidate = {"id": "candidate", "sha256": "2" * 64}
        context = {"id": "context", "sha256": "3" * 64}
        base_artifact = {"id": "base-code", "sha256": "4" * 64}
        code = {"id": "candidate-code", "sha256": "5" * 64}
        build = {"id": "build", "sha256": "6" * 64}
        behavior = {"id": "behavior", "sha256": "7" * 64}
        encoding = {"id": "encoding", "sha256": "8" * 64}
        refinement = {"id": "refinement", "sha256": "f" * 64}
        evaluated = {"id": "evaluation", "sha256": "9" * 64}
        row("hia_candidate", {"change": {"kind": "import", "format": "core-json",
            "source": refs["baseline_core"]}}, {"candidate": baseline})
        row("hia_context", {"baseline_program": baseline, "workload": refs["workload"],
            "objective": refs["objective"], "budget": {**task["budget"],
            "cost_policy": refs["cost_policy"]}}, {"context": context})
        row("hia_candidate", {"context": context, "change": {
            "kind": "import", "format": "core-json", "source": optimized}}, {"candidate": candidate})
        row("hia_emit", {"context": context, "candidate": baseline},
            {"candidate": baseline, "native_artifact": base_artifact, "build_receipt": {"id": "base-build"}})
        row("hia_emit", {"context": context, "candidate": candidate},
            {"candidate": candidate, "native_artifact": code, "build_receipt": build})
        row("hia_verify", {"context": context, "candidate": candidate,
            "claims": ["core_admission", "behavior_equivalence"], "base_program": baseline},
            {"checks": [{"claim": name, "status": "proved"} for name in
                        ("core_admission", "behavior_equivalence")], "verification_receipt": behavior})
        row("hia_verify", {"context": context, "candidate": candidate,
            "claims": ["encoding_check"], "subject": {"native_artifact": code, "build_receipt": build}},
            {"checks": [{"claim": "encoding_check", "status": "proved"}], "verification_receipt": encoding})
        subject = {"kind": "native_artifact", "native_artifact": code, "build_receipt": build}
        row("hia_verify", {"context": context, "candidate": candidate,
            "claims": ["lowering_refinement"], "subject": subject},
            {"checks": [{"claim": "lowering_refinement", "status": "proved",
                         "subject": {**subject, "candidate": candidate, "context": context},
                         "checker": {"method": "checked_supplied_machine_bytes"},
                         "global_safety_proved": False, "execution_authority_granted": False}],
             "verification_receipt": refinement})
        row("hia_evaluate", {"context": context, "baseline_artifact": base_artifact,
            "candidate_artifact": code}, {"planned_workload_complete": True,
            "outcome": "improved", "evaluation_receipt": evaluated})
        row("hia_adopt", {"context": context, "target_slot": "private-slot",
            "expected_current": {"generation": "0", "epoch": "0"}, "candidate_artifact": code,
            "evaluation_receipt": evaluated, "verification_receipts": [behavior, encoding, refinement]},
            {"target_slot": "private-slot", "active_artifact": code,
             "previous": {"generation": "0", "epoch": "0"},
             "current": {"generation": "1", "epoch": "1"}})
        row("hia_rollback", {"context": context, "target_slot": "private-slot",
            "expected_current": {"generation": "1", "epoch": "1"}, "retained_generation": "0"},
            {"target_slot": "private-slot", "active_artifact": base_artifact,
             "previous": {"generation": "1", "epoch": "1"},
             "current": {"generation": "0", "epoch": "2"}})
        for tool in ("hia_describe", "hia_read", "hia_inspect"):
            row(tool, {}, {})
        return calls, task, descriptor()

    def test_scenario_and_registered_task_are_bound_to_original_uploads_and_receipts(self):
        calls, task, desc = self.original()
        scenario = agent.verify_scenario(calls, desc)
        bound = agent.verify_task_binding(calls, task, scenario)
        self.assertTrue(bound["complete_registered_task_unchanged"])
        self.assertEqual(bound["baseline"]["id"], "baseline")
        self.assertEqual(bound["context"]["id"], "context")

    def test_replacing_registered_task_budget_context_or_baseline_artifact_refuses(self):
        for field in ("baseline_core", "workload", "objective", "budget", "cost_policy"):
            calls, task, desc = self.original()
            scenario = agent.verify_scenario(calls, desc)
            task[field]["changed"] = True
            with self.subTest(field=field), self.assertRaises(ValueError):
                agent.verify_task_binding(calls, task, scenario)
        for mutation in ("upload_digest", "context", "baseline_artifact", "behavior_baseline"):
            calls, task, desc = self.original()
            scenario = agent.verify_scenario(calls, desc)
            if mutation == "upload_digest":
                calls[0]["arguments"]["source"]["text"] += " "
            elif mutation == "context":
                next(row for row in calls if row["tool"] == "hia_rollback")["arguments"]["context"] = {"id": "other"}
            elif mutation == "baseline_artifact":
                next(row for row in calls if row["tool"] == "hia_evaluate")["arguments"]["baseline_artifact"] = {"id": "other"}
            else:
                next(row for row in calls if row["tool"] == "hia_verify")["arguments"]["base_program"] = {"id": "other"}
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                agent.verify_task_binding(calls, task, scenario)

    def test_failed_proof_incomplete_workload_foreign_code_and_wrong_rollback_refuse(self):
        for mutation in ("proof", "workload", "artifact", "rollback", "missing_receipt"):
            calls, task, desc = self.original()
            if mutation == "proof":
                next(row for row in calls if row["tool"] == "hia_verify")["response"]["result"]["checks"][0]["status"] = "unknown"
            elif mutation == "workload":
                next(row for row in calls if row["tool"] == "hia_evaluate")["response"]["result"]["planned_workload_complete"] = False
            elif mutation == "artifact":
                next(row for row in calls if row["tool"] == "hia_verify" and
                     "encoding_check" in row["arguments"]["claims"])["arguments"]["subject"]["native_artifact"] = {"id": "other"}
            elif mutation == "rollback":
                next(row for row in calls if row["tool"] == "hia_rollback")["arguments"]["retained_generation"] = "9"
            else:
                next(row for row in calls if row["tool"] == "hia_adopt")["arguments"]["verification_receipts"] = []
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                agent.verify_scenario(calls, desc)



    def test_conditional_foreign_or_unrequested_machine_proofs_cannot_admit_adoption(self):
        for mutation in ("missing", "conditional", "canonical", "foreign", "claim",
                         "omitted_admission", "activation", "post_adoption"):
            calls, task, desc = self.original()
            row = next(row for row in calls if row["tool"] == "hia_verify"
                       and "lowering_refinement" in row["arguments"]["claims"])
            check = row["response"]["result"]["checks"][0]
            if mutation == "missing":
                calls.remove(row)
            elif mutation == "conditional":
                check["checker"]["method"] = "checked_explicit_machine_choices"
            elif mutation == "canonical":
                row["arguments"]["subject"]["kind"] = "canonical_lowering"
            elif mutation == "foreign":
                check["subject"]["candidate"] = {"id": "other"}
            elif mutation == "claim":
                check["claim"] = "encoding_check"
            elif mutation == "omitted_admission":
                proof = next(item for item in calls if item["tool"] == "hia_verify"
                             and "core_admission" in item["arguments"]["claims"])
                proof["arguments"]["claims"].remove("core_admission")
                proof["response"]["result"]["checks"] = [
                    item for item in proof["response"]["result"]["checks"] if item["claim"] != "core_admission"]
            elif mutation == "activation":
                check["execution_authority_granted"] = True
            else:
                calls.remove(row)
                calls.append(row)
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                agent.verify_scenario(calls, desc)

    def test_actual_adoption_and_rollback_active_artifacts_are_bound(self):
        for tool in ("hia_adopt", "hia_rollback"):
            calls, task, desc = self.original()
            next(row for row in calls if row["tool"] == tool)["response"]["result"]["active_artifact"] = {"id": "other"}
            with self.subTest(tool=tool), self.assertRaises(ValueError):
                scenario = agent.verify_scenario(calls, desc)
                agent.verify_task_binding(calls, task, scenario)


class PublicDescriptorControls(unittest.TestCase):
    def test_only_environment_names_and_private_descriptor_pin_are_publishable(self):
        synthetic = {"environment": {"OPENAI_API_KEY": "synthetic-do-not-publish-top", "PATH": "/bin"},
                     "loaded_consumer": {"environment": {"TOKEN": "synthetic-do-not-publish-nested"},
                                         "release_sha256": "a" * 64},
                     "command": ["/fixed/native-service"]}
        original = copy.deepcopy(synthetic)
        public = agent.public_descriptor(synthetic)
        self.assertEqual(synthetic, original)
        self.assertNotIn("environment", public)
        self.assertNotIn("environment", public["loaded_consumer"])
        self.assertEqual(public["environment_keys"], ["OPENAI_API_KEY", "PATH"])
        self.assertEqual(public["loaded_consumer"]["environment_keys"], ["TOKEN"])
        self.assertEqual(public["loaded_consumer"]["release_sha256"], "a" * 64)
        self.assertNotIn("synthetic-do-not-publish", json.dumps(public))
        self.assertNotIn("/bin", json.dumps(public))


class CurrentSlotBarrierControls(unittest.TestCase):
    def original(self):
        calls, task, desc = FreshAgentTaskControls().original()
        scenario = agent.verify_scenario(calls, desc)
        bound = agent.verify_task_binding(calls, task, scenario)
        rows = []
        for index, (phase, tool, selected, candidate) in enumerate((
                ("candidate_after_restart", "hia_adopt", scenario["adoption"], scenario["candidate"]),
                ("baseline_after_rollback", "hia_rollback", scenario["rollback"], bound["baseline"]))):
            actual = next(row for row in calls if row["tool"] == tool)
            mapping = {"exact_live_executable_bytes_observed": True, "image_binding": {"fixture": "exact"}}
            slot = {"current": selected["current"], "active_artifact": selected["active_artifact"],
                    "context_id": bound["context"]["id"]}
            observed = {"phase": phase, "status": "PASS", "actor": "independent_installed_consumer",
                "worker_live_mapping_proved": False, "native_artifact": selected["active_artifact"],
                "selection": {"operation": tool, "response": selected}, "slot_before": slot, "slot_after": copy.deepcopy(slot),
                "triple": {"core": {"sha256": candidate["sha256"]},
                           "final": {"sha256": selected["active_artifact"]["sha256"]}},
                "semantic_validation": {"ok": True, "complete": True,
                    "validation_mode": "independent_supplied_bytes", "image_binding": mapping["image_binding"]},
                "execution": {"native_calls": 256, "observations": [None] * 256, "resources_closed": True,
                              "loaded_before": mapping, "loaded_after": copy.deepcopy(mapping)}}
            row = {"phase": phase, "status": "PASS", "original_response_withheld": True,
                   "current_slot_actually_observed": True, "source_object_final_proved_and_executed": True,
                   "original_terminal": actual, "old_service_pid": 100 + index, "started_ns": 10 + index * 100,
                   "completed_ns": 50 + index * 100, "original_response_released_ns": 60 + index * 100,
                   "independent": {"observation": observed}}
            if index == 0:
                row.update(old_service_returncode=0, new_service_pid=101, old_service_reaped_ns=20,
                           restart_initialized_ns=30, original_adoption_replay=actual["response"])
            rows.append(row)
        return {"lifecycle_barriers": rows}, scenario, bound

    def test_ordered_actual_current_artifact_evidence_is_required(self):
        proxy, scenario, bound = self.original()
        self.assertEqual(agent.verify_lifecycle_barriers(proxy, scenario, bound), proxy["lifecycle_barriers"])

    def test_replayed_historical_artifact_or_claimed_mapping_cannot_replace_current_execution(self):
        for mutation in ("absent", "already_rolled_back", "same_process", "wrong_epoch", "different_active",
                         "mapping_hash_only", "incomplete_calls", "conditional", "wrong_actor", "wrong_replay",
                         "retained_candidate", "unreleased", "reverse_order", "changed_during_calls"):
            proxy, scenario, bound = self.original()
            rows = proxy["lifecycle_barriers"]
            first, second = rows
            obs = first["independent"]["observation"]
            if mutation == "absent":
                rows.pop()
            elif mutation == "already_rolled_back":
                first["original_response_released_ns"] = second["completed_ns"] + 1
            elif mutation == "same_process":
                first["new_service_pid"] = first["old_service_pid"]
            elif mutation == "wrong_epoch":
                obs["slot_before"]["current"] = {"generation": "1", "epoch": "999"}
            elif mutation == "different_active":
                obs["slot_before"]["active_artifact"] = {"id": "other"}
            elif mutation == "mapping_hash_only":
                obs["execution"]["loaded_before"]["exact_live_executable_bytes_observed"] = False
            elif mutation == "incomplete_calls":
                obs["execution"]["native_calls"] = 255
            elif mutation == "conditional":
                obs["semantic_validation"]["complete"] = False
            elif mutation == "wrong_actor":
                obs["worker_live_mapping_proved"] = True
            elif mutation == "wrong_replay":
                first["original_adoption_replay"] = {}
            elif mutation == "retained_candidate":
                obs["slot_after"] = {"active_artifact": scenario["rollback"]["active_artifact"]}
            elif mutation == "unreleased":
                first["original_response_released_ns"] = first["completed_ns"]
            elif mutation == "reverse_order":
                rows.reverse()
            else:
                obs["execution"]["loaded_after"]["image_binding"] = {"fixture": "changed"}
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                agent.verify_lifecycle_barriers(proxy, scenario, bound)



class LifecycleBarrierProcessControls(unittest.TestCase):
    def fixture(self, root, *, refuse=False):
        import base64
        def ref(name, raw):
            return {"id": name, "sha256": sha256(raw).hexdigest(), "uri": "hia://artifacts/" + name}
        core, obj, final = b"fixture Core", b"fixture object", b"fixture final"
        candidate, object_ref, artifact = ref("core", core), ref("object", obj), ref("final", final)
        context = {"id": "context", "sha256": "a" * 64}
        built_raw = agent.encoded({"object_artifact": object_ref})
        build = ref("build", built_raw)
        arguments = {"request_key": "private/adopt", "context": context}
        envelope_value = envelope({"target_slot": "private-slot", "current": {"generation": "1", "epoch": "1"},
                                   "active_artifact": artifact})
        original = {"tool": "hia_adopt", "arguments": arguments, "response": envelope_value}
        configuration = {"adoption": envelope_value, "refuse": refuse, "artifacts": {
            reference["id"]: base64.b64encode(raw).decode() for reference, raw in
            ((candidate, core), (object_ref, obj), (artifact, final), (build, built_raw))}}
        config_path = root / "fixture.json"
        config_path.write_text(json.dumps(configuration))
        server = root / "fixture_server.py"
        server.write_text(
            "import base64,json,sys\n"
            "config=json.load(open(sys.argv[1]))\n"
            "for line in sys.stdin.buffer:\n"
            " request=json.loads(line)\n"
            " if 'id' not in request: continue\n"
            " if request['method']=='initialize': answer={'protocolVersion':'fixture','serverInfo':{'name':'fixture'}}\n"
            " else:\n"
            "  params=request['params']\n"
            "  if params['name']=='hia_adopt':\n"
            "   value={'contract_version':'fixture.v1','status':'failed'} if config['refuse'] else config['adoption']\n"
            "  else:\n"
            "   artifact=params['arguments']['artifact']\n"
            "   value={'contract_version':'fixture.v1','status':'completed','result':{'artifact':artifact,"
            "'encoding':'base64','content':config['artifacts'][artifact['id']],'next_cursor':None}}\n"
            "  answer={'content':[{'type':'text','text':json.dumps(value)}]}\n"
            " print(json.dumps({'jsonrpc':'2.0','id':request['id'],'result':answer}),flush=True)\n")
        descriptor_value = {"command": [sys.executable, "-I", "-B", str(server), str(config_path)],
            "cwd": str(root), "environment": {"PATH": ""}, "catalog_sha256": "a" * 64,
            "loaded_consumer": {"workload": {"fixture": True}, "slot_store": {"fixture": True}}}
        calls = [{"tool": "hia_emit", "arguments": {"candidate": candidate}, "response": envelope({
            "candidate": candidate, "native_artifact": artifact, "build_receipt": build})}]
        return descriptor_value, original, calls

    def test_actual_process_restart_precedes_private_reads_and_consumer_before_response_release(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            desc, original, calls = self.fixture(root)
            with (root / "stderr").open("wb") as stderr:
                old = subprocess.Popen(desc["command"], cwd=root, env=desc["environment"],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr, bufsize=0)
                for stream in (old.stdin, old.stdout):
                    os.set_blocking(stream.fileno(), False)
                (root / "initial").mkdir()
                client = agent.ProxyObserver(old, time.monotonic() + 10, root / "initial")
                initialized = client.rpc("initialize", {})
                seen = []
                def fixture_consumer(_spec, request, _folder, _deadline):
                    self.assertEqual(old.poll(), 0)
                    self.assertEqual(request["selection"]["response"], original["response"]["result"])
                    for value in request["files"].values():
                        self.assertEqual(sha256(Path(value["path"]).read_bytes()).hexdigest(), value["sha256"])
                    seen.append(request["phase"])
                    # A protocol fixture is explicitly not a native checker or qualification.
                    return {"observation": {"execution": {"native_calls": 256}}}
                current = None
                try:
                    with patch.object(agent, "run_loaded_consumer", side_effect=fixture_consumer):
                        current, observed = agent.lifecycle_barrier(desc, root, old, original, calls,
                            {}, initialized, stderr, time.monotonic() + 10)
                    self.assertNotEqual(current.pid, old.pid)
                    self.assertEqual(observed["original_adoption_replay"], original["response"])
                    self.assertEqual(observed["status"], "PASS")
                    self.assertEqual(seen, ["candidate_after_restart"])
                    records = json.loads((root / "candidate_after_restart/observer-rpc.json").read_bytes())
                    self.assertEqual(records[0]["request"]["method"], "initialize")
                    self.assertEqual(records[1]["request"]["params"]["arguments"], original["arguments"])
                    self.assertEqual([row["request"]["params"]["name"] for row in records[1:]],
                                     ["hia_adopt", "hia_read", "hia_read", "hia_read", "hia_read"])
                finally:
                    if current is not None:
                        current.stdin.close()
                        current.wait(timeout=3)
                        current.stdout.close()
                    elif old.poll() is None:
                        old.kill()
                        old.wait(timeout=3)

    def test_original_replay_refusal_holds_before_any_consumer_and_reaps_restarted_process(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            desc, original, calls = self.fixture(root, refuse=True)
            with (root / "stderr").open("wb") as stderr:
                old = subprocess.Popen(desc["command"], cwd=root, env=desc["environment"],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr, bufsize=0)
                for stream in (old.stdin, old.stdout):
                    os.set_blocking(stream.fileno(), False)
                (root / "initial").mkdir()
                client = agent.ProxyObserver(old, time.monotonic() + 10, root / "initial")
                initialized = client.rpc("initialize", {})
                with patch.object(agent, "run_loaded_consumer") as checker, self.assertRaises(ValueError):
                    agent.lifecycle_barrier(desc, root, old, original, calls, {}, initialized,
                                            stderr, time.monotonic() + 10)
                checker.assert_not_called()
                report = json.loads((root / "candidate_after_restart/barrier.json").read_bytes())
                self.assertEqual(report["status"], "HOLD")
                with self.assertRaises(ProcessLookupError):
                    os.kill(report["new_service_pid"], 0)


class FreshAgentProxyControls(unittest.TestCase):
    def fixture(self, root, *, large=False, stall=False):
        native = Path(sys.executable).resolve()
        script = root / "synthetic_mcp.py"
        script.write_text(
            "import sys,json,time\n"
            "for raw in sys.stdin.buffer:\n"
            " value=json.loads(raw)\n"
            " if 'id' in value:\n"
            "  if " + str(stall) + " and value['method']!='initialize':time.sleep(60)\n"
            "  answer={'answer':7,'payload':'r'*" + str((2 << 20) if large else 0) + "}\n"
            "  result={} if value['method']=='initialize' else {'content':[{'type':'text','text':"
            "json.dumps({'contract_version':'fixture.v1','status':'completed','result':answer})}]}\n"
            "  sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':value['id'],'result':result})+'\\n');sys.stdout.flush()\n")
        d = {**descriptor(), "schema": "hepta.runtime.fresh-agent-proxy.v1",
             "output": str(root / "proxy"), "command": [str(native), "-I", "-B", str(script)],
             "cwd": str(root), "service": agent.pin(native.read_bytes()),
             "bound_inputs": {str(script): agent.pin(script.read_bytes())},
             "environment": {"PATH": os.defpath, "LANG": "C", "LC_ALL": "C"}}
        path = root / "descriptor.json"
        path.write_bytes(agent.encoded(d) + b"\n")
        path.chmod(0o600)
        command = [sys.executable, "-I", "-B", str(ROOT / "tests/hia_current_native_agent.py"),
                   "--stdio-proxy", str(path), agent.pin(path.read_bytes())["sha256"]]
        return d, command

    def interactive(self, command, wire, response_count):
        process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, start_new_session=True)
        close_input = threading.Event()
        errors = []
        def writer():
            try:
                process.stdin.write(wire)
                process.stdin.flush()
                if not close_input.wait(20):
                    raise TimeoutError("synthetic reader never received all responses")
                process.stdin.close()
            except BaseException as exc:
                errors.append(exc)
        thread = threading.Thread(target=writer, daemon=True)
        thread.start()
        selector = selectors.DefaultSelector()
        selector.register(process.stdout, selectors.EVENT_READ)
        raw = bytearray()
        deadline = time.monotonic() + 20
        try:
            while raw.count(b"\n") < response_count:
                self.assertLess(time.monotonic(), deadline, "bidirectional pipes failed to make progress")
                for key, _ in selector.select(0.05):
                    chunk = os.read(key.fd, 65536)
                    self.assertTrue(chunk, "proxy closed before all original responses")
                    raw.extend(chunk)
                    self.assertLessEqual(len(raw), agent.WIRE_LIMIT)
            close_input.set()
            thread.join(2)
            self.assertFalse(thread.is_alive(), "original writer remains blocked")
            self.assertEqual(errors, [])
            process.wait(timeout=5)
            raw.extend(process.stdout.read())
            stderr = process.stderr.read()
            self.assertEqual(process.returncode, 0, stderr)
            self.assertEqual(stderr, b"")
            return bytes(raw)
        finally:
            close_input.set()
            selector.close()
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=3)
            thread.join(2)
            for stream in (process.stdin, process.stdout, process.stderr):
                if not stream.closed:
                    stream.close()

    def test_actual_pipe_forwarding_and_clean_eof_without_native_or_agent_claim(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name).resolve()
            d, command = self.fixture(root)
            requests = [rpc(1, "initialize", {}),
                        {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
                        rpc(2, "tools/call", {"name": "hia_describe", "arguments": {"section": "manifest"}})]
            wire = b"".join(agent.encoded(row) + b"\n" for row in requests)
            actual = self.interactive(command, wire, 2)
            report = agent.strict_json((root / "proxy/proxy.json").read_bytes())
            self.assertEqual(report["status"], "PASS")
            self.assertEqual((root / "proxy/client.raw").read_bytes(), wire)
            self.assertEqual((root / "proxy/native.raw").read_bytes(), actual)
            self.assertEqual(len(agent.wire_calls(wire, actual, d)), 1)
            self.assertEqual(report["service_returncode"], 0)
            self.assertFalse(report["response_synthesis"])
            self.assertEqual(report["forwarded_bytes"], report["read_bytes"])
            self.assertEqual(report["queued_bytes"], {"client": 0, "native": 0})
            self.assertNotIn("real_fresh_agent", report)

    def test_real_bidirectional_large_pipes_drain_before_client_closes(self):
        # The synthetic 1 MiB upload tests the proxy line/pipe bounds, not an HIA tool schema.
        with tempfile.TemporaryDirectory() as name:
            root = Path(name).resolve()
            d, command = self.fixture(root, large=True)
            requests = [rpc(1, "initialize", {}),
                rpc(2, "tools/call", {"name": "hia_read", "arguments": {"catalog_sha256": d["catalog_sha256"]}}),
                rpc(3, "tools/call", {"name": "hia_artifact", "arguments": {
                    "catalog_sha256": d["catalog_sha256"], "request_key": "private/large",
                    "source": {"kind": "utf8", "text": "x" * (1 << 20)}}})]
            wire = b"".join(agent.encoded(row) + b"\n" for row in requests)
            actual = self.interactive(command, wire, 3)
            self.assertGreater(len(actual), 4 << 20)
            self.assertEqual((root / "proxy/client.raw").read_bytes(), wire)
            self.assertEqual((root / "proxy/native.raw").read_bytes(), actual)
            self.assertEqual(len(agent.wire_calls(wire, actual, d)), 2)
            report = agent.strict_json((root / "proxy/proxy.json").read_bytes())
            self.assertEqual(report["status"], "PASS")
            self.assertEqual(report["pending_request_count"], 0)
            self.assertEqual(report["forwarded_bytes"], {"client": len(wire), "native": len(actual)})

    def test_eof_with_original_request_outstanding_is_bounded_hold(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name).resolve()
            d, command = self.fixture(root, stall=True)
            wire = b"".join(agent.encoded(row) + b"\n" for row in [
                rpc(1, "initialize", {}), rpc(2, "tools/call", {
                    "name": "hia_read", "arguments": {"catalog_sha256": d["catalog_sha256"]}})])
            completed = subprocess.run(command, input=wire, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, timeout=8)
            self.assertEqual(completed.returncode, 1)
            report = agent.strict_json((root / "proxy/proxy.json").read_bytes())
            self.assertEqual(report["status"], "HOLD")
            self.assertIn("unknown in-flight", report["error"]["message"])
            self.assertGreater(report["pending_request_count"], 0)
            self.assertIsNotNone(report["service_returncode"])
            self.assertNotIn("cleanup_error", report)

    def test_fresh_namespaces_differ_while_original_descriptor_replay_is_stable(self):
        with tempfile.TemporaryDirectory() as name:
            one = Path(name) / "one"
            two = Path(name) / "two"
            one.mkdir()
            two.mkdir()
            first = agent.fresh_namespace(one, "a" * 40, "b" * 40)
            second = agent.fresh_namespace(two, "a" * 40, "b" * 40)
            repeated = agent.fresh_namespace(one, "a" * 40, "b" * 40)
            self.assertNotEqual(first["request_prefix"], second["request_prefix"])
            self.assertNotEqual(first["target_slot"], repeated["target_slot"])
            retained = agent.strict_json(agent.encoded(first))
            self.assertEqual(retained, first)
            self.assertEqual(retained["request_prefix"], first["target_slot"] + "/")
            self.assertEqual(first["output"], str(one.resolve()))


class ColdObserverExecutionControls(unittest.TestCase):
    """Synthetic refusal fixtures only; actual MCP execution is a separate gate."""

    def fixture(self):
        def reference(name, digit):
            return {"id": name, "sha256": digit * 64, "uri": "hia://artifacts/" + name}
        context = {"id": "context", "sha256": "c" * 64}
        baseline, candidate = reference("baseline-machine", "1"), reference("candidate-machine", "2")
        build, verification = reference("build", "3"), reference("proof", "4")
        task = {"workload": {"cases": [
                    {"function": "transform", "arguments": [x],
                     "expected": {"status": "returned", "values": [x + 17]}}
                    for x in range(2)], "warmup_iterations": 0, "repetitions": 1},
                "objective": {"metric": "artifact_bytes"},
                "cost_policy": {"external_costs": {"model_tokens": None,
                    "model_wall_ns": None, "discovery_wall_ns": None}}}
        context_arguments = {"workload": reference("workload", "5"), "objective": reference("objective", "6")}
        arguments = {"catalog_sha256": "a" * 64, "context": context, "request_key": "private/cold",
                     "baseline_artifact": baseline, "candidate_artifact": candidate,
                     "build_receipt": build, "verification_receipts": [verification]}
        documents, results = {}, {}
        def content_reference(name, value):
            return {"id": name, "sha256": sha256(agent.encoded(value)).hexdigest(),
                    "uri": "hia://artifacts/" + name}
        for phase, elapsed in (("original", 10), ("recovered", 20)):
            observations = []
            for index, case in enumerate(task["workload"]["cases"]):
                value = {"status": "returned", "values": case["expected"]["values"]}
                native = {**value, "mismatch": False, "elapsed_ns": str(elapsed + index)}
                observations.append({"index": index, "function": case["function"],
                    "arguments": case["arguments"], "baseline_vm": copy.deepcopy(value),
                    "candidate_vm": copy.deepcopy(value), "baseline_native": copy.deepcopy(native),
                    "candidate_native": copy.deepcopy(native)})
            runs = {}
            for arm in ("baseline", "candidate"):
                native = {"schema": "hepta.hia.agent.native-observation.v1",
                    "artifact_sha256": arguments[arm + "_artifact"]["sha256"], "complete": True,
                    "planned_cases": 2, "completed_cases": 2, "warmup": 0, "repetitions": 1,
                    "measured_calls": 2, "observations": [row[arm + "_native"] for row in observations]}
                runs[arm] = {"normal": {"status": "returned", "termination_confirmed": True,
                    "started": True, "returncode": 0, "report": native}, "traps": []}
            measurements = {"schema": "hepta.hia.agent.measurements.v1", "context": context,
                **context_arguments, "baseline_artifact": baseline, "candidate_artifact": candidate,
                "metric": "artifact_bytes", "baseline_value": "200", "candidate_value": "100",
                "planned_cases": 2, "planned_workload_complete": True, "outcome": "improved",
                "observations": observations, "native_runs": runs}
            costs = {"schema": "hepta.hia.agent.cost-ledger.v1", "context": context,
                "failed_attempts_retained": True, "external_costs_complete": False,
                "external_costs": task["cost_policy"]["external_costs"],
                "native_child_wall_ns": str(elapsed * 100)}
            result_value = {"baseline_artifact": baseline, "candidate_artifact": candidate,
                "report_complete": True, "planned_workload_complete": True,
                "termination_confirmed": True, "outcome": "improved", "adopted": False,
                "measurements": content_reference("measure-" + phase, measurements),
                "full_cost_ledger": content_reference("cost-" + phase, costs)}
            receipt = {"schema": "hepta.hia.agent.evaluation.v1", "context": context,
                "installation": {"catalog_sha256": "a" * 64},
                "baseline_core_sha256": "b" * 64, "candidate_core_sha256": "d" * 64,
                "build_receipt": build, "verification_receipts": [verification], **result_value}
            result_value["evaluation_receipt"] = content_reference("evaluation-" + phase, receipt)
            documents[phase] = {"evaluation_receipt": receipt, "measurements": measurements,
                                "full_cost_ledger": costs}
            results[phase] = result_value
        return task, context_arguments, arguments, results["original"], results["recovered"], documents

    def test_complete_original_and_recovered_native_results_allow_real_timing_differences(self):
        fixture = self.fixture()
        actual = agent.verify_cold_results(*fixture)
        self.assertEqual(actual["planned_cases"], 2)
        self.assertTrue(actual["same_registered_results"])
        self.assertTrue(actual["complete_baseline_and_candidate_native_execution"])
        self.assertEqual(actual["actor"], "observer")
        self.assertFalse(actual["second_model_turn"])
        self.assertFalse(actual["live_loaded_memory_bytes_proved"])
        self.assertTrue(actual["live_byte_proof_requires_same_release_loaded_byte_gate"])

    def test_changed_task_machine_result_workload_or_terminal_cannot_qualify(self):
        mutations = (
            lambda f: f[4].update(candidate_artifact={"id": "foreign"}),
            lambda f: f[4].update(evaluation_receipt=f[3]["evaluation_receipt"]),
            lambda f: f[5]["recovered"]["measurements"].update(workload={"id": "foreign"}),
            lambda f: f[5]["recovered"]["measurements"].update(planned_workload_complete=False),
            lambda f: f[5]["recovered"]["measurements"]["observations"].pop(),
            lambda f: f[5]["recovered"]["measurements"]["observations"][1].update(index=0),
            lambda f: f[5]["recovered"]["measurements"]["observations"][0]["candidate_native"].update(values=[99]),
            lambda f: f[5]["recovered"]["measurements"]["observations"][0]["candidate_native"].update(mismatch=True),
            lambda f: f[5]["recovered"]["measurements"]["native_runs"]["candidate"]["normal"].update(started=False),
            lambda f: f[5]["recovered"]["measurements"]["native_runs"]["candidate"]["normal"].update(termination_confirmed=False),
            lambda f: f[5]["recovered"]["measurements"]["native_runs"]["candidate"]["normal"]["report"].update(artifact_sha256="f" * 64),
            lambda f: f[5]["recovered"]["measurements"]["native_runs"]["candidate"]["normal"]["report"].update(completed_cases=1),
            lambda f: f[5]["recovered"]["measurements"]["native_runs"]["candidate"]["normal"]["report"].update(measured_calls=1),
            lambda f: f[5]["recovered"]["evaluation_receipt"].update(context={"id": "foreign"}),
            lambda f: f[5]["recovered"]["evaluation_receipt"].update(installation={}),
            lambda f: f[5]["recovered"]["full_cost_ledger"].update(external_costs_complete=True),
            lambda f: f[5]["recovered"]["full_cost_ledger"].update(native_child_wall_ns="0"),
        )
        for index, mutate in enumerate(mutations):
            fixture = self.fixture()
            mutate(fixture)
            with self.subTest(mutation=index), self.assertRaises(ValueError):
                agent.verify_cold_results(*fixture)

    def test_only_a_new_private_key_changes_the_original_evaluation_request(self):
        _, _, arguments, original, _, _ = self.fixture()
        arguments["request_key"] = "private/model-original"
        call = {"tool": "hia_evaluate", "arguments": arguments, "response": envelope(original)}
        scenario = {"evaluation": original, "build": {"native_artifact": arguments["candidate_artifact"],
                                                     "build_receipt": arguments["build_receipt"]}}
        bound = {"context": arguments["context"]}
        selected, actual = agent.cold_evaluation_request([call], scenario, bound, descriptor(), "private/cold")
        self.assertEqual(selected, call)
        self.assertEqual({key: value for key, value in actual.items() if key != "request_key"},
                         {key: value for key, value in arguments.items() if key != "request_key"})
        self.assertEqual(arguments["request_key"], "private/model-original")
        for key in ("foreign/cold", "private/model-original"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                agent.cold_evaluation_request([call], scenario, bound, descriptor(), key)
        for field in ("context", "baseline_artifact", "candidate_artifact", "build_receipt", "catalog_sha256"):
            bad = copy.deepcopy(call)
            bad["arguments"][field] = "other"
            with self.subTest(field=field), self.assertRaises(ValueError):
                agent.cold_evaluation_request([bad], scenario, bound, descriptor(), "private/cold")

    def schema(self):
        catalog = json.loads((ROOT / "src/mcp/hia_tool_catalog.json").read_bytes())
        return next(row for row in catalog["tools"] if row["name"] == "hia_evaluate")

    def responses(self):
        _, _, arguments, _, recovered, _ = self.fixture()
        operation = {"host": "fixture", "job_id": "cold-job", "request_sha256": "e" * 64,
                     "report_artifact": None}
        accepted = {"contract_version": "hepta.hia.agent-native.v1", "request_id": "accepted-request",
                    "status": "accepted", "operation": operation}
        completed = {"contract_version": "hepta.hia.agent-native.v1", "request_id": "completed-request",
                     "status": "completed", "result": recovered}
        return arguments, accepted, completed

    class Transport:
        def __init__(self, responses):
            self.responses = responses
            self.timeout = 180
            self.calls = []
        def rpc(self, method, params):
            self.calls.append((method, copy.deepcopy(params), self.timeout))
            return result(self.responses.pop(0))

    def test_accepted_repeats_exact_request_under_one_deadline_and_original_schema(self):
        arguments, accepted, completed = self.responses()
        transport = self.Transport([accepted, completed])
        record, journal = [], []
        from unittest import mock
        # This transport is synchronous fixture data, so advance an explicit
        # shared clock instead of charging cold dependency imports to its 3s.
        with mock.patch.object(agent.time, "monotonic", side_effect=[100.0, 100.05, 100.10, 100.15]), \
             mock.patch.object(agent.time, "sleep", return_value=None):
            actual = agent.observer_call(transport, "hia_evaluate", arguments, self.schema(), record,
                                         103.0, lambda: journal.append(copy.deepcopy(record)))
        self.assertEqual(actual, completed)
        self.assertAlmostEqual(transport.calls[0][2], 3.0)
        self.assertAlmostEqual(transport.calls[1][2], 2.9)
        self.assertEqual(len(transport.calls), 2)
        self.assertEqual(transport.calls[0][:2], transport.calls[1][:2])
        self.assertLessEqual(transport.calls[1][2], transport.calls[0][2])
        self.assertEqual(transport.timeout, 180)
        self.assertEqual(record[0]["operation"]["job_id"], "cold-job")
        self.assertEqual(journal[0][0]["responses"], [])

    def test_changed_accepted_job_unknown_schema_failure_and_expired_deadline_do_not_relaunch(self):
        from jsonschema import ValidationError
        arguments, accepted, completed = self.responses()
        changed = copy.deepcopy(accepted)
        changed["operation"]["job_id"] = "foreign-job"
        malformed = copy.deepcopy(completed)
        malformed["result"]["planned_workload_complete"] = 1
        unknown = {**copy.deepcopy(accepted), "status": "unknown",
            "error": {"code": "UNKNOWN", "phase": "execution", "message": "original outcome unknown",
                      "retry_action": "observe_original", "details_artifact": None}}
        for responses in ([accepted, changed], [unknown], [malformed]):
            transport, record = self.Transport(copy.deepcopy(responses)), []
            with self.subTest(responses=responses), self.assertRaises((ValueError, ValidationError)):
                agent.observer_call(transport, "hia_evaluate", arguments, self.schema(), record,
                                    time.monotonic() + 3, lambda: None)
            self.assertEqual(len(transport.calls), len(responses))
            self.assertEqual(transport.timeout, 180)
            self.assertTrue(all(row[1]["arguments"] == arguments for row in transport.calls))
        transport = self.Transport([completed])
        with self.assertRaises(ValueError):
            agent.observer_call(transport, "hia_evaluate", arguments, self.schema(), [],
                                time.monotonic() - 1, lambda: None)
        self.assertEqual(transport.calls, [])

    def test_new_native_job_must_bind_key_success_witness_and_preserve_original_jobs(self):
        _, _, arguments, _, _, _ = self.fixture()
        before = {"old.json": {"sha256": "a" * 64, "bytes": 10}}
        key = "hia-agent-" + sha256(agent.encoded({"tool": "hia_evaluate",
                                                  "key": arguments["request_key"]})).hexdigest()
        row = {"pin": {"sha256": "b" * 64, "bytes": 20},
            "record": {"id": "cold-job", "host": "fixture", "idempotency_key": key},
            "query": {"job_id": "cold-job", "request_digest": "c" * 64},
            "observed": {"job_id": "cold-job", "terminal_publication_confirmed": True,
                         "automatic_retry": False, "exit_code": 0},
            "terminal": {"sha256": "d" * 64, "bytes": 100},
            "witness": {"exit_sha256": "d" * 64}}
        after = {"old.json": {"pin": before["old.json"]}, "cold-job.json": row}
        self.assertEqual(agent.verify_cold_job(before, after, arguments)["job_id"], "cold-job")
        mutations = (
            lambda a: a.pop("cold-job.json"),
            lambda a: a.update(other=copy.deepcopy(a["cold-job.json"])),
            lambda a: a["old.json"].update(pin={"sha256": "f" * 64}),
            lambda a: a["cold-job.json"]["record"].update(idempotency_key="hia-agent-" + "f" * 64),
            lambda a: a["cold-job.json"]["observed"].update(exit_code=1),
            lambda a: a["cold-job.json"]["observed"].update(exit_code=False),
            lambda a: a["cold-job.json"]["observed"].update(terminal_publication_confirmed=False),
            lambda a: a["cold-job.json"]["witness"].update(exit_sha256="f" * 64),
        )
        for index, mutate in enumerate(mutations):
            changed = copy.deepcopy(after)
            mutate(changed)
            with self.subTest(mutation=index), self.assertRaises(ValueError):
                agent.verify_cold_job(before, changed, arguments)
        with self.assertRaises(ValueError):
            agent.verify_cold_job(before, after, arguments, {"host": "fixture", "job_id": "other"})

    def test_artifact_pages_preserve_original_bytes_and_reject_foreign_digest_or_cursor(self):
        import base64
        raw = b'{"actual":"original bytes"}'
        reference = {"id": "artifact", "sha256": sha256(raw).hexdigest(), "uri": "hia://artifacts/artifact"}
        pages = [{"artifact": reference, "encoding": "utf8", "content": raw[:10].decode(),
                  "next_cursor": "original-cursor"},
                 {"artifact": reference, "encoding": "base64", "content": base64.b64encode(raw[10:]).decode(),
                  "next_cursor": None}]
        calls = []
        def call(tool, arguments):
            calls.append((tool, copy.deepcopy(arguments)))
            return {"result": pages.pop(0)}
        self.assertEqual(agent.observer_read_artifact(call, reference, "a" * 64), raw)
        self.assertEqual(calls[1][1]["cursor"], "original-cursor")
        for mutation in ("digest", "identity", "cursor"):
            bad = {"artifact": reference, "encoding": "utf8", "content": raw.decode(), "next_cursor": None}
            if mutation == "digest":
                bad["content"] += " "
            elif mutation == "identity":
                bad["artifact"] = {**reference, "id": "foreign"}
            else:
                bad["next_cursor"] = "repeated"
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                agent.observer_read_artifact(lambda *_: {"result": bad}, reference, "a" * 64)



if __name__ == "__main__":
    unittest.main()
