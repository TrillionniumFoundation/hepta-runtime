#!/usr/bin/env python3
"""Offline admission, original observer and retained wire/cost boundary controls.

No provider/count/generation, native evaluator execution or private oracle runs
here. Synthetic wire explicitly exercises the consumer; the frozen registration
fixture retains its real complete 181da093 identity and no private case bodies.
"""
from __future__ import annotations

import argparse
import copy
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("provider_control", ROOT / "tools/hia_maintenance_provider_cell.py")
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)


def change(path, value, mode=0o400):
    os.chmod(path, 0o600)
    Path(path).write_bytes(value if type(value) is bytes else p.encoded(value) + b"\n")
    os.chmod(path, mode)


def state(authority):
    return {"schema": "hepta.runtime.maintenance-cell-state.v1", "sequence": 0,
        "previous_sha256": None, "rounds": 0, "pending": None, "model_tokens": None,
        "tokens_remaining_for_forecast": 125000, "calls": 0, "source_read_bytes": 0,
        "terminal_requested": False, "terminal_completed": False, "halted": False,
        "versions": ["v0"], "authority_sha256": authority, "provider_consumed_sequence": 0,
        "provider_completion_sha256": None, "provider_unknown_spend": False}


def profile_fixture():
    return {"schema": "hepta.runtime.codex-maintenance-provider-profile.v1",
        "selection": {"model_provider_id": "openai", "original_model_provider_sha256": "a" * 64,
            "selected_model_provider_sha256": "b" * 64,
            "original": {"request_max_retries": 4, "stream_max_retries": 5, "supports_websockets": True},
            "selected": {"request_max_retries": 0, "stream_max_retries": 0, "supports_websockets": False}},
        "original_api_provider_sha256": "c" * 64,
        "original_retry": {"max_attempts": 0, "base_delay_ns": 200000000,
                           "retry_429": False, "retry_5xx": True, "retry_transport": True},
        "bounded_retry": {"max_attempts": 1, "base_delay_ns": 200000000,
                          "retry_429": False, "retry_5xx": False, "retry_transport": False},
        "removed_metadata_headers": [{"name": "version", "value": "0.144.1"}],
        "original_compression": "None", "bounded_compression": "None"}


def header_fixture(extra=None):
    values = {"accept": "text/event-stream", "version": "0.144.1", **(extra or {})}
    return {"schema": "hepta.runtime.codex-maintenance-request-headers.v1",
        "original": [{"name": name, "bytes": len(value.encode()), "sha256": p.digest(value.encode())}
                     for name, value in sorted(values.items())],
        "removed_delivery_names": sorted(name for name in values if name not in ("openai-organization", "openai-project")),
        "preserved_scope_names": ["openai-organization", "openai-project"],
        "authentication": "same-official-auth-provider-after-delivery-conversion"}


class BoundaryFixture:
    """Real files, original VersionRouter/tools; synthetic CLI/provider evidence."""
    def __init__(self, root, arm="ndu"):
        self.root = Path(root)
        self.root.chmod(0o700)
        for name in ("controller", "journals", "parent"):
            (self.root / name).mkdir(mode=0o700)
        p.a.write_new(self.root / "parent/code.py", b"def repair(x):\n    return x\n", 0o644)
        inventory = p.a.source_inventory(self.root / "parent")
        requirement = {"schema": "hepta.runtime.maintenance-requirement.v1", "task_id": "hepta-pr-877",
            "parent_source_sha256": p.digest(inventory), "parent_commit": "a" * 40,
            "parent_tree": "b" * 40, "oracle_sha256": "c" * 64, "public": {"text": "component fixture"},
            "allowed_existing_symbols": {"code.py": ["repair"]}}
        self.task = {"task_id": "hepta-pr-877", "requirement": requirement,
                     "requirement_sha256": p.digest(requirement), "inventory": inventory}
        started = time.monotonic_ns() - 1_000_000
        unix = time.time_ns() - 1_000_000
        self.config = {"context": "maintenance:" + "d" * 64, "arm": arm, "started_monotonic_ns": started,
            "started_unix_ns": unix, "deadline_unix_ns": unix + p.WORK_NS}
        self.campaign = {"registration_sha256": p.COHORT, "journal_directory": str(self.root / "journals"),
            "runtime_commit": "e" * 40, "derived_cli_sha256": "f" * 64,
            "native_evaluator_sha256": p.a.NATIVE_BINARY_SHA256}
        self.ledger = p.a.Ledger(self.root / "ledger")
        setup = p.write_new(self.root / "setup.json", {"scope": "synthetic provider boundary control"})
        self.ledger.add("setup", "PASS", start=started, end=started + 1, receipt=setup["sha256"])
        first = p.write_new(self.root / "state-000000.json", state(self.task["requirement_sha256"]))
        capture = p.Captured(self.root / "ledger/event-000000.json")
        ledger_pin = capture.pin
        capture.close()
        self.admission = {"schema": p.ADMISSION_SCHEMA, "campaign_sha256": "1" * 64,
            "cell_config_sha256": "2" * 64, "cell_root": str(self.root), "context": self.config["context"],
            "controller_directory": str(self.root / "controller"), "initial_state": first, "initial_ledger": ledger_pin}
        self.admission_sha256 = p.write_new(self.root / "component-admission.json", self.admission)["sha256"]
        self.identity = p.cell_identity("1" * 64, self.campaign, self.task, 0, arm)
        self.records = [{"sequence": 0, "elapsed_ns": 0, "event": {"kind": "claim", "identity": self.identity}},
                        {"sequence": 1, "elapsed_ns": 1, "event": {"kind": "wire_required"}}]
        self.custody = p.Custody()
        self.cell = object.__new__(p.ProviderCell)
        self.cell.root, self.cell.config = self.root, self.config
        self.cell.task, self.cell.registration = self.task, {"protocol": p.m.reg.protocol()}
        self.cell.campaign, self.cell.admission = self.campaign, self.admission
        self.cell.admission_sha256, self.cell.identity = self.admission_sha256, self.identity
        self.cell.controller, self.cell.custody = self.root / "controller", self.custody
        self.cell.ledger, self.cell.native, self.cell.service_lock = self.ledger, None, None
        self.cell.router = p.a.VersionRouter(self.root / "project", requirement,
            original_source=self.root / "parent", original_inventory=inventory)
        self.cell.read_state()
        self.completed, self.spent, self.previous = 0, 0, None

    def close(self):
        self.cell.close()

    def completion(self, *, finish=True, actual_round=None, usage=None, ingress_change=None):
        sequence = self.completed + 1
        snapshot, _value = p.observer_snapshot(self.custody, self.root, self.task["requirement_sha256"])
        if actual_round is not None:
            snapshot["actual_round"] = actual_round
        base = self.root / "controller" / ("request-%06d" % sequence)
        request = {"model": "gpt-6.1-sol", "reasoning": {"effort": "high"}, "store": False,
            "stream": True, "input": [{"role": "user", "content": "synthetic boundary fixture"}],
            "tools": [{"type": "function", "name": "mcp__hia_maintenance__" + row["name"],
                       "description": row["description"], "parameters": row["inputSchema"]} for row in p.m.catalog()]}
        original = p.write_new(Path(str(base) + ".original.json"), request)
        began = time.monotonic_ns()
        ingress = {"schema": "hepta.runtime.codex-maintenance-provider-ingress.v1", "sequence": sequence,
            "previous_completion_sha256": self.previous, "admission_sha256": self.admission_sha256,
            "campaign_sha256": "1" * 64, "cell_config_sha256": "2" * 64, "identity": self.identity,
            "context": self.config["context"], "original_request": original,
            "adapted_request_sha256": p.digest(request), "removed_delivery_metadata_keys": [],
            "provider_profile": profile_fixture(), "request_headers": header_fixture(),
            "observer": snapshot, "started_monotonic_ns": began,
            "deadline_monotonic_ns": self.config["started_monotonic_ns"] + p.WORK_NS}
        if ingress_change is not None:
            ingress_change(ingress)
        ingress_pin = p.write_new(Path(str(base) + ".ingress.json"), ingress)
        cap, counted = 64, {"object": "response.input_tokens", "input_tokens": 100}
        usage = usage or {"input_tokens": 100, "input_tokens_details": {"cached_tokens": 90},
            "output_tokens": 30, "output_tokens_details": {"reasoning_tokens": 20}, "total_tokens": 130}
        response_id = "synthetic-response-%d" % sequence
        terminal = {"id": response_id, "model": "gpt-6.1-sol", "status": "completed",
                    "reasoning": {"effort": "high"}, "max_output_tokens": cap, "usage": usage}
        sse = b"".join(b"data: " + p.encoded(event) + b"\n\n" for event in (
            {"type": "response.created", "response": {"id": response_id, "model": "gpt-6.1-sol", "status": "in_progress"}},
            {"type": "response.completed", "response": terminal})) + b"data: [DONE]\n\n"
        count_body = {key: request[key] for key in ("model", "input", "tools", "reasoning")}
        count_body["truncation"] = "disabled"
        generation = {**request, "max_output_tokens": cap, "truncation": "disabled"}
        request_sequence = len(self.records)
        journal = "task-00-%s.jsonl" % self.config["arm"]
        raw = b"HIAWIRE1" + struct.pack("<QQ", request_sequence, len(journal)) + journal.encode()
        for part in (count_body, counted, generation):
            body = p.encoded(part)
            raw += struct.pack("<Q", len(body)) + body
        raw += b"HIARESP1" + sse
        wire_name = "%s.request-%016d.wire" % (journal, request_sequence)
        wire = p.write_new(self.root / "journals" / wire_name, raw)
        proof = {"filename": wire_name, "journal": journal, "request_sequence": request_sequence,
            "bytes": wire["bytes"], "sha256": wire["sha256"], "response_id": response_id, "usage": usage}
        charge = p.observed_usage(usage)
        for event in ({"kind": "request", "round": snapshot["budget_bucket"], "original": request},
                      {"kind": "reserved", "count": counted, "wire_body": generation, "maximum_charge": 100 + 2 * cap},
                      {"kind": "wire_sealed", "proof": proof},
                      {"kind": "completed", "response_id": response_id, "usage": usage, "conservative_charge": charge}):
            self.records.append({"sequence": len(self.records), "elapsed_ns": len(self.records), "event": event})
        journal_path = self.root / "journals" / journal
        journal_path.write_bytes(b"".join(p.encoded(record) + b"\n" for record in self.records))
        journal_path.chmod(0o600)
        completion = {"schema": "hepta.runtime.codex-maintenance-provider-completion.v1", "sequence": sequence,
            "previous_completion_sha256": self.previous, "ingress": ingress_pin,
            "admission_sha256": self.admission_sha256, "campaign_sha256": "1" * 64, "cell_config_sha256": "2" * 64,
            "original_request_sha256": original["sha256"], "observer": snapshot,
            "journal_request_sequence": request_sequence, "wire_proof": proof, "usage": usage,
            "cumulative_held_or_charged": self.spent + charge, "started_monotonic_ns": began,
            "ended_monotonic_ns": time.monotonic_ns(), "response_id": response_id, "response_status": 200,
            "response_headers": [], "generation_response_sha256": p.digest(sse), "generation_response_bytes": len(sse)}
        destination = Path(str(base) + ".completion.json")
        if finish:
            pin = p.write_new(destination, completion)
            self.completed, self.spent, self.previous = sequence, self.spent + charge, pin["sha256"]
        return destination, completion


class CustodyControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name).resolve()
        self.root.chmod(0o700)
    def tearDown(self):
        self.temp.cleanup()

    def test_positive_immutable_capture_and_full_mode(self):
        pin = p.write_new(self.root / "file", {"scope": "control"})
        capture = p.Captured(pin["path"], expected=pin)
        try:
            self.assertEqual(capture.value(), {"scope": "control"})
            self.assertEqual(pin["mode"], 0o400)
            capture.verify()
        finally:
            capture.close()

    def test_added_special_permission_bit_refused(self):
        pin = p.write_new(self.root / "file", b"x")
        capture = p.Captured(pin["path"])
        try:
            os.chmod(pin["path"], 0o4400)
            with self.assertRaises(ValueError): capture.verify()
        finally: capture.close()

    def test_same_bytes_replaced_inode_refused(self):
        pin = p.write_new(self.root / "file", b"x")
        capture = p.Captured(pin["path"])
        try:
            Path(pin["path"]).unlink()
            p.write_new(self.root / "file", b"x")
            with self.assertRaises(ValueError): capture.verify()
        finally: capture.close()

    def test_hardlink_and_symlink_refused(self):
        p.write_new(self.root / "file", b"x")
        os.link(self.root / "file", self.root / "hard")
        with self.assertRaises(ValueError): p.Captured(self.root / "file")
        (self.root / "symbolic").symlink_to(self.root / "file")
        with self.assertRaises(ValueError): p.Captured(self.root / "symbolic")

    def test_private_parent_mode_required(self):
        p.write_new(self.root / "file", b"x")
        self.root.chmod(0o755)
        with self.assertRaises(ValueError): p.Captured(self.root / "file")
        self.root.chmod(0o700)

    def test_private_directory_replacement_refused(self):
        child = self.root / "private"; child.mkdir(mode=0o700)
        captured = p.PrivateRoot(child)
        try:
            child.rename(self.root / "original")
            child.mkdir(mode=0o700)
            with self.assertRaises(ValueError): captured.verify()
        finally: captured.close()

    def test_duplicate_json_and_noncanonical_history_refused(self):
        with self.assertRaises(ValueError): p.strict_json(b'{"x":1,"x":2}')
        p.write_new(self.root / "file", b'{ "x": 1 }\n')
        captured = p.Captured(self.root / "file")
        try:
            with self.assertRaises(ValueError): captured.value(canonical_bytes=True)
        finally: captured.close()

    def test_mutated_source_mode_and_digest_refused(self):
        pin = p.write_new(self.root / "file", b"x")
        change(pin["path"], b"y")
        with self.assertRaises(ValueError): p.Captured(pin["path"], expected=pin)


class OriginalRegistrationControls(unittest.TestCase):
    setUp = CustodyControls.setUp
    tearDown = CustodyControls.tearDown
    def campaign(self):
        raw = (ROOT / "tests/data/hia_maintenance_provider/registration.json").read_bytes()
        self.assertEqual(p.digest(raw), p.COHORT)
        p.write_new(self.root / "registration.json", raw)
        (self.root / "journals").mkdir(mode=0o700)
        campaign = {"schema": "hepta.runtime.codex-maintenance-cli-campaign.v1", "upstream_commit": p.UPSTREAM,
            "registration": str(self.root / "registration.json"), "registration_sha256": p.COHORT,
            "journal_directory": str(self.root / "journals"), "derived_cli_sha256": "1" * 64,
            "runtime_commit": "2" * 40, "native_evaluator_sha256": p.a.NATIVE_BINARY_SHA256}
        pin = p.write_new(self.root / "campaign.json", campaign)
        return campaign, pin

    def test_actual_registration_full_protocol_components_and_eight_parents(self):
        campaign, pin = self.campaign(); custody = p.Custody()
        try:
            value, registered = p.campaign_authority(custody, pin["path"], pin["sha256"])
            self.assertEqual(campaign, value)
            self.assertEqual(len(registered["tasks"]) * len(p.a.ARM_NAMES), 16)
            self.assertEqual(registered["protocol"], p.m.reg.protocol())
            self.assertFalse(registered["model_execution_admitted"])
        finally: custody.close()

    def test_alternate_campaign_protocol_or_native_identity_refused(self):
        campaign, pin = self.campaign()
        for field, value in (("upstream_commit", "0" * 40), ("native_evaluator_sha256", "0" * 64),
                             ("registration_sha256", "0" * 64), ("schema", "other")):
            with self.subTest(field=field):
                changed = {**campaign, field: value}; change(pin["path"], changed)
                custody = p.Custody()
                try:
                    with self.assertRaises(ValueError): p.campaign_authority(custody, pin["path"], p.digest(p.encoded(changed) + b"\n"))
                finally: custody.close()

    def test_old_prepare_remains_control_only(self):
        campaign, _pin = self.campaign()
        with self.assertRaisesRegex(ValueError, "not yet implemented"):
            p.m.prepare_cell(campaign["registration"], p.COHORT, "hepta-pr-877", "ordinary",
                             self.root / "provider", origin="provider")

    def test_old_cell_rejects_provider_bool_switch(self):
        path = self.root / "config.json"
        pin = p.write_new(path, {"schema": "hepta.runtime.maintenance-cell-config.v1",
            "origin": "provider", "provider_admitted": False})
        with self.assertRaisesRegex(ValueError, "not implemented"):
            p.m.Cell(path, pin["sha256"])


class WireAndRoundControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.fixture = BoundaryFixture(Path(self.temp.name).resolve())
        self.cell = self.fixture.cell
    def tearDown(self):
        self.fixture.close(); self.temp.cleanup()

    def test_complete_wire_updates_original_ledger_and_forecast(self):
        self.fixture.completion()
        result = self.cell.sync_provider_cost()
        self.assertEqual(result["known_conservative_tokens"], 150)
        self.assertEqual(self.cell.state["model_tokens"], 150)
        self.assertEqual(self.cell.state["tokens_remaining_for_forecast"], 124850)
        self.assertEqual(self.cell.ledger.assessment()["model_tokens"], 150)
        self.assertFalse(result["provider_admitted_by_preparation"])

    def test_same_completion_consumed_once_after_repeated_reads(self):
        self.fixture.completion(); self.cell.sync_provider_cost()
        before = self.cell.state["sequence"]
        self.cell.sync_provider_cost(); self.cell.sync_provider_cost()
        self.assertEqual(self.cell.state["sequence"], before)
        self.assertEqual(len([e for e in self.cell.ledger.events if e["phase"] == "model"]), 1)

    def test_two_completed_requests_accumulate_without_cache_refund(self):
        self.fixture.completion(); self.cell.sync_provider_cost()
        self.fixture.completion(); self.cell.sync_provider_cost()
        self.assertEqual(self.cell.state["model_tokens"], 300)
        self.assertEqual(self.cell.state["tokens_remaining_for_forecast"], 124700)
        self.assertEqual(self.cell.ledger.assessment()["model_tokens"], 300)

    def test_no_receipts_are_not_reported_as_zero_observed_cost(self):
        value = self.cell.sync_provider_cost()
        self.assertIsNone(value["known_conservative_tokens"])
        self.assertIsNone(self.cell.state["model_tokens"])

    def original_stdio(self, extra):
        packets = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                   {"jsonrpc": "2.0", "method": "notifications/initialized"},
                   {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, *extra]
        source = io.BytesIO(b"".join(p.encoded(packet) + b"\n" for packet in packets))
        output = io.BytesIO()
        with mock.patch.object(sys, "stdin", SimpleNamespace(buffer=source)), \
             mock.patch.object(sys, "stdout", SimpleNamespace(buffer=output)):
            p.m.serve(self.cell)
        return [json.loads(line) for line in output.getvalue().splitlines()]

    def test_original_stdio_discovery_before_model_has_no_business_effect(self):
        original_state = copy.deepcopy(self.cell.state)
        result = self.original_stdio([{"jsonrpc": "2.0", "id": 3, "method": "ping"}])
        self.assertEqual([row["id"] for row in result], [1, 2, 3])
        self.assertEqual([row["name"] for row in result[1]["result"]["tools"]], list(p.m.TOOLS))
        self.assertEqual(self.cell.state, original_state)
        self.assertEqual(len(self.cell.ledger.events), 1)
        self.assertFalse(list(self.cell.controller.iterdir()))

    def test_original_stdio_tool_without_provider_settlement_is_held(self):
        result = self.original_stdio([{"jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "maintenance_describe", "arguments": {"idempotency_key": "no-provider-settlement"}}}])
        self.assertTrue(result[2]["result"]["isError"])
        self.assertEqual(result[2]["result"]["structuredContent"]["status"], "HOLD")
        self.assertEqual(self.cell.state["calls"], 0)
        self.assertEqual(self.cell.state["rounds"], 0)
        self.assertTrue(self.cell.state["halted"])
        self.assertTrue(self.cell.state["provider_unknown_spend"])
        self.assertIsNone(self.cell.state["model_tokens"])
        self.assertEqual(self.cell.state["tokens_remaining_for_forecast"], 0)
        self.assertFalse((self.cell.root / "requests").exists())
        self.assertFalse(any(row["phase"] in ("controller", "discovery") for row in self.cell.ledger.events))

    def test_missing_completion_halts_without_zero_or_refund(self):
        self.fixture.completion(finish=False)
        value = self.cell.invoke("maintenance_describe", {"idempotency_key": "unknown"})
        self.assertEqual(value["status"], "HOLD")
        self.assertTrue(self.cell.state["halted"])
        self.assertTrue(self.cell.state["provider_unknown_spend"])
        self.assertEqual(self.cell.state["tokens_remaining_for_forecast"], 0)
        self.assertIsNone(self.cell.ledger.assessment()["model_tokens"])
        self.assertEqual(self.cell.state["calls"], 0)

    def test_cost_is_consumed_before_original_plan_forecast(self):
        self.fixture.completion()
        captured = []
        def select(*args, **kwargs):
            captured.append(kwargs)
            return {"selected_id": "keep"}
        with mock.patch.object(p.a, "select_plan", side_effect=select):
            value = self.cell.invoke("maintenance_plan", self.plan("plan"))
        self.assertEqual(value["selected"]["round"], 1)
        self.assertEqual(captured[0]["remaining_tokens"], 124850)

    def plan(self, key):
        return {"context": self.cell.config["context"], "idempotency_key": key, "version": "v0",
            "plans": [{"id": "keep", "action": "keep", "forecast_remaining_ns": 1000000,
                       "uncertainty_ns": 0, "forecast_model_tokens": 0, "rationale": "synthetic control"}],
            "preferred": "keep", "stop_forecast_ns": 1000000}

    def test_failed_native_selection_consumes_original_round_before_error(self):
        self.fixture.completion()
        with mock.patch.object(p.a, "select_plan", side_effect=ValueError("synthetic native failure")):
            value = self.cell.invoke("maintenance_plan", self.plan("native-fails"))
        self.assertEqual(value["status"], "ERROR")
        self.assertEqual(self.cell.state["rounds"], 1)
        self.assertIsNone(self.cell.state["pending"])

    def test_four_failed_rounds_cannot_be_replaced_by_a_fifth(self):
        self.fixture.completion()
        with mock.patch.object(p.a, "select_plan", side_effect=ValueError("synthetic native failure")) as selected:
            for index in range(5):
                self.cell.invoke("maintenance_plan", self.plan("native-%d" % index))
        self.assertEqual(selected.call_count, 4)
        self.assertEqual(self.cell.state["rounds"], 4)

    def test_round_zero_maps_to_bucket_one_without_consuming_decision(self):
        snapshot, _ = p.observer_snapshot(self.cell.custody, self.cell.root, self.cell.task["requirement_sha256"])
        self.assertEqual((snapshot["actual_round"], snapshot["budget_bucket"]), (0, 1))
        self.assertEqual(self.cell.state["rounds"], 0)
        self.cell.save_state(rounds=1)
        snapshot, _ = p.observer_snapshot(self.cell.custody, self.cell.root, self.cell.task["requirement_sha256"])
        self.assertEqual((snapshot["actual_round"], snapshot["budget_bucket"]), (1, 1))

    def test_terminal_or_halted_state_cannot_authorize_inference(self):
        self.cell.save_state(terminal_requested=True)
        with self.assertRaises(ValueError):
            p.observer_snapshot(self.cell.custody, self.cell.root, self.cell.task["requirement_sha256"])

    def test_state_prefix_replacement_with_same_bytes_is_refused(self):
        path = self.cell.root / "state-000000.json"; raw = path.read_bytes()
        path.unlink(); p.write_new(path, raw)
        with self.assertRaises(ValueError): self.cell.read_state()

    def test_state_round_reset_is_refused_even_with_rehashed_chain(self):
        self.cell.save_state(rounds=1)
        with self.assertRaises(ValueError): self.cell.save_state(rounds=0)

    def test_snapshot_round_cannot_come_from_model_or_forged_receipt(self):
        self.fixture.completion(actual_round=1)
        with self.assertRaises(ValueError): self.cell.sync_provider_cost()

    def test_completion_identity_fields_cannot_be_substituted(self):
        path, value = self.fixture.completion()
        for field in ("admission_sha256", "campaign_sha256", "cell_config_sha256", "original_request_sha256"):
            with self.subTest(field=field):
                change(path, {**value, field: "0" * 64})
                fresh = p.Custody(); old = self.cell.custody; self.cell.custody = fresh
                try:
                    with self.assertRaises(ValueError): self.cell.sync_provider_cost()
                finally: fresh.close(); self.cell.custody = old

    def test_lower_cumulative_charge_is_not_a_refund(self):
        path, value = self.fixture.completion()
        value["cumulative_held_or_charged"] = 149; change(path, value)
        with self.assertRaises(ValueError): self.cell.sync_provider_cost()

    def test_original_retry_cannot_be_relabelled_as_single_attempt(self):
        self.fixture.completion(ingress_change=lambda value:
            value["provider_profile"]["bounded_retry"].update(retry_transport=True))
        with self.assertRaisesRegex(ValueError, "retry conversion"):
            self.cell.sync_provider_cost()

    def test_semantic_request_header_is_refused_even_with_complete_wire(self):
        self.fixture.completion(ingress_change=lambda value:
            value.update(request_headers=header_fixture({"openai-beta": "synthetic-feature"})))
        with self.assertRaisesRegex(ValueError, "semantic request header"):
            self.cell.sync_provider_cost()

    def test_new_deadline_does_not_replenish_time(self):
        path, value = self.fixture.completion()
        value["ended_monotonic_ns"] = self.cell.config["started_monotonic_ns"] + p.WORK_NS
        change(path, value)
        with self.assertRaises(ValueError): self.cell.sync_provider_cost()

    def test_wire_terminal_usage_must_equal_completion(self):
        path, value = self.fixture.completion()
        value["usage"]["output_tokens"] = 29; change(path, value)
        with self.assertRaises(ValueError): self.cell.sync_provider_cost()

    def test_completed_journal_window_is_required(self):
        _path, value = self.fixture.completion()
        journal = self.cell.root / "journals" / value["wire_proof"]["journal"]
        records = self.fixture.records[:-1]
        change(journal, b"".join(p.encoded(row) + b"\n" for row in records), 0o600)
        with self.assertRaises(ValueError): self.cell.sync_provider_cost()

    def test_full_wire_bytes_cannot_be_missing(self):
        _path, value = self.fixture.completion()
        (self.cell.root / "journals" / value["wire_proof"]["filename"]).unlink()
        with self.assertRaises(OSError): self.cell.sync_provider_cost()

    def test_success_bool_is_not_completion_authority(self):
        path, _value = self.fixture.completion()
        change(path, {"status": "PASS", "provider_admitted": True})
        with self.assertRaises((ValueError, KeyError)): self.cell.sync_provider_cost()

    def test_ledger_append_before_state_crash_is_accounted_once(self):
        self.fixture.completion()
        original = self.cell.save_state
        with mock.patch.object(self.cell, "save_state", side_effect=OSError("synthetic append boundary")):
            with self.assertRaises(OSError): self.cell.sync_provider_cost()
        self.cell.save_state = original
        self.cell.sync_provider_cost()
        models = [row for row in self.cell.ledger.events if row["phase"] == "model"]
        self.assertEqual(len(models), 1)
        self.assertEqual(self.cell.state["model_tokens"], 150)

    def test_terminal_private_failure_never_returns_oracle_detail(self):
        self.fixture.completion()
        self.cell.config["origin"] = "provider"
        def private_error(_name, _args, _directory):
            self.cell.save_state(terminal_requested=True)
            raise ValueError("synthetic private oracle detail must not reach model")
        with mock.patch.object(self.cell, "dispatch", side_effect=private_error):
            result = self.cell.invoke("maintenance_finish", {"context": self.cell.config["context"],
                "idempotency_key": "terminal", "decision": "hold", "reason": "synthetic control"})
        self.assertNotIn("private oracle detail", p.encoded(result).decode())
        self.assertTrue(result["independent_assessment_withheld"])


class PreparationControls(unittest.TestCase):
    setUp = CustodyControls.setUp
    tearDown = CustodyControls.tearDown
    campaign = OriginalRegistrationControls.campaign

    def inputs(self):
        campaign, campaign_pin = self.campaign()
        binary = self.root / "unexecuted-component-cli"
        binary.write_bytes(b"\x7fELFsynthetic-image-not-executed")
        binary.chmod(0o500)
        capture = p.Captured(binary, private=False, mode=0o500)
        executable = capture.pin; capture.close()
        campaign["derived_cli_sha256"] = executable["sha256"]
        change(campaign_pin["path"], campaign)
        capture = p.Captured(campaign_pin["path"]); campaign_pin = capture.pin; capture.close()
        source = self.root / "source"; source.mkdir(mode=0o700)
        subprocess.run(["git", "init", "-q", str(source)], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        raw = b"fn main() {}\n"
        (source / "main.rs").write_bytes(raw); (source / "main.rs").chmod(0o644)
        rows = [{"path": "main.rs", "sha256": p.digest(raw), "bytes": len(raw), "mode": "100644"}]
        inventory = p.write_new(self.root / "inventory.json", rows)
        derivation = p.write_new(self.root / "derivation.json", {"upstream_commit": p.UPSTREAM,
            "files": [{key: row[key] for key in ("path", "bytes", "sha256")} for row in rows],
            "scope": "synthetic source-identity boundary only"})
        envelope = {"schema": p.SOURCE_SCHEMA, "upstream_commit": p.UPSTREAM, "upstream_tree": p.UPSTREAM_TREE,
            "runtime_commit": campaign["runtime_commit"], "derived_cli_sha256": executable["sha256"],
            "inventory": inventory, "derivation": derivation}
        source_pin = p.write_new(self.root / "source-envelope.json", envelope)
        return campaign, campaign_pin, executable, {"manifest": source_pin, "root": str(source)}

    def prepare(self, inputs):
        _campaign, campaign_pin, executable, source = inputs
        native = p.a.NativeNDU(self.root / "unexecuted-native", self.root / "unread-native-receipt", self.root / "unread-native-source")
        with mock.patch.object(p.a.NativeNDU, "admit", return_value=None), mock.patch.object(p.a, "VersionRouter", return_value=SimpleNamespace(close=lambda: None)):
            return p.prepare_provider_cell(campaign_pin["path"], campaign_pin["sha256"], 0, "ordinary",
                executable=executable, cli_source=source, native=native)

    def staged(self, prepared, campaign_pin):
        config = p.strict_json(Path(prepared["config"]["path"]).read_bytes())
        staged_path = Path(config["provider_observer"]["path"])
        spec = importlib.util.spec_from_file_location("staged_provider_control", staged_path)
        module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
        native = module.a.NativeNDU(self.root / "unexecuted-native", self.root / "unread-native-receipt", self.root / "unread-native-source")
        registered = module.m.reg.load_registration(config["registration"], module.COHORT)
        oracle = SimpleNamespace(oracle_sha256=registered["tasks"][0]["requirement"]["oracle_sha256"])
        with mock.patch.object(module.a.NativeNDU, "admit", return_value=None), mock.patch.object(module.a, "VersionRouter", return_value=SimpleNamespace(close=lambda: None)), mock.patch.object(module.m.reg, "controller", return_value=oracle):
            cell = module.ProviderCell(prepared["config"]["path"], prepared["config"]["sha256"], native,
                campaign_path=campaign_pin["path"], admission_path=prepared["admission"]["path"],
                expected_admission_sha256=prepared["admission"]["sha256"])
        return module, cell

    def test_prepared_entry_retains_real_registration_but_claims_no_provider(self):
        inputs = self.inputs(); prepared = self.prepare(inputs)
        config = p.strict_json(Path(prepared["config"]["path"]).read_bytes())
        self.assertEqual(config["origin"], "provider")
        self.assertFalse(config["provider_admitted"])
        self.assertEqual(config["provider_admission_status"], p.STATUS)
        self.assertLess(prepared["remaining_original_ns"], p.WORK_NS)
        self.assertEqual(config["deadline_unix_ns"], config["started_unix_ns"] + p.WORK_NS)
        self.assertFalse((Path(config["root"]) / "model-not-performed.json").exists())
        for name, expected in p.ORIGINAL_FILES.items():
            path = Path(config["provider_observer"]["path"]).parent / name
            self.assertEqual(p.digest(path.read_bytes()), expected)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o400)

    def test_provider_constructor_reuses_exact_original_state_with_staged_code(self):
        inputs = self.inputs(); prepared = self.prepare(inputs)
        module, cell = self.staged(prepared, inputs[1])
        try:
            self.assertEqual(cell.state["rounds"], 0)
            self.assertIsNone(cell.state["model_tokens"])
            self.assertEqual(tuple(module.m.TOOLS), tuple(p.m.TOOLS))
            self.assertLess(cell.remaining(), p.WORK_NS)
        finally: cell.close()

    def test_duplicate_preparation_cannot_replace_same_campaign_cell(self):
        inputs = self.inputs(); first = self.prepare(inputs)
        with self.assertRaises(FileExistsError): self.prepare(inputs)
        self.assertEqual(p.digest(Path(first["config"]["path"]).read_bytes()), first["config"]["sha256"])

    def test_failed_native_admission_claim_is_retained(self):
        inputs = self.inputs()
        native = p.a.NativeNDU(self.root / "missing", self.root / "missing-receipt", self.root / "missing-source")
        with self.assertRaises(OSError):
            p.prepare_provider_cell(inputs[1]["path"], inputs[1]["sha256"], 0, "ordinary",
                                    executable=inputs[2], cli_source=inputs[3], native=native)
        self.assertTrue((self.root / "provider-cells/task-00-ordinary/prepare-intent.json").exists())
        with self.assertRaises(FileExistsError): self.prepare(inputs)

    def test_complete_source_name_set_includes_extra_untracked_file(self):
        inputs = self.inputs()
        (Path(inputs[3]["root"]) / "unregistered.rs").write_text("unregistered\n")
        with self.assertRaisesRegex(ValueError, "Git path inventory"):
            self.prepare(inputs)

    def test_physical_source_hash_must_match_complete_inventory(self):
        inputs = self.inputs()
        (Path(inputs[3]["root"]) / "main.rs").write_text("changed\n")
        with self.assertRaisesRegex(ValueError, "physical CLI source"):
            self.prepare(inputs)

    def test_source_special_mode_bits_are_not_normalized_to_git_mode(self):
        inputs = self.inputs()
        (Path(inputs[3]["root"]) / "main.rs").chmod(0o4644)
        with self.assertRaisesRegex(ValueError, "mode"):
            self.prepare(inputs)

    def test_source_envelope_cannot_bind_a_different_cli(self):
        inputs = self.inputs()
        envelope_path = Path(inputs[3]["manifest"]["path"])
        value = p.strict_json(envelope_path.read_bytes()); value["derived_cli_sha256"] = "0" * 64
        change(envelope_path, value)
        capture = p.Captured(envelope_path); inputs[3]["manifest"] = capture.pin; capture.close()
        with self.assertRaisesRegex(ValueError, "source authority"):
            self.prepare(inputs)

    def test_provider_true_cannot_authorize_constructor_even_when_repinned(self):
        inputs = self.inputs(); prepared = self.prepare(inputs)
        config_path = Path(prepared["config"]["path"])
        config = p.strict_json(config_path.read_bytes()); config["provider_admitted"] = True
        change(config_path, config)
        capture = p.Captured(config_path); prepared["config"] = capture.pin; capture.close()
        admission_path = Path(prepared["admission"]["path"])
        admission = p.strict_json(admission_path.read_bytes()); admission["cell_config_sha256"] = prepared["config"]["sha256"]
        change(admission_path, admission)
        capture = p.Captured(admission_path); prepared["admission"] = capture.pin; capture.close()
        with self.assertRaisesRegex(ValueError, "frozen successor"):
            self.staged(prepared, inputs[1])

    def test_wrong_running_observer_path_is_rejected(self):
        inputs = self.inputs(); prepared = self.prepare(inputs)
        native = p.a.NativeNDU(self.root / "unexecuted", self.root / "unread", self.root / "unread-source")
        with self.assertRaisesRegex(ValueError, "running provider observer"):
            p.ProviderCell(prepared["config"]["path"], prepared["config"]["sha256"], native,
                campaign_path=inputs[1]["path"], admission_path=prepared["admission"]["path"],
                expected_admission_sha256=prepared["admission"]["sha256"])


class AdditionalWireControls(unittest.TestCase):
    def test_provider_profile_has_exact_types_version_and_original_selection(self):
        p.provider_delivery_profile(profile_fixture())
        mutations = (
            lambda value: value.update(unrecognized=True),
            lambda value: value["selection"].update(model_provider_id="proxy"),
            lambda value: value["selection"]["selected"].update(request_max_retries=False),
            lambda value: value["selection"].update(selected_model_provider_sha256="a" * 64),
            lambda value: value["original_retry"].update(max_attempts=4),
            lambda value: value["removed_metadata_headers"][0].update(value="different-version"),
        )
        for mutate in mutations:
            value = profile_fixture(); mutate(value)
            with self.subTest(value=value), self.assertRaises(ValueError):
                p.provider_delivery_profile(value)

    def test_headers_keep_scopes_and_bind_original_turn_metadata(self):
        text = '{"turn":"synthetic-turn"}'
        request = {"client_metadata": {"x-codex-turn-metadata": text}}
        value = header_fixture({"x-codex-turn-metadata": text,
                                "openai-project": "synthetic-project", "session-id": "synthetic-session"})
        p.provider_request_headers(value, request)
        with self.assertRaises(ValueError): p.provider_request_headers(value, {})
        request["client_metadata"]["x-codex-turn-metadata"] = '{"turn":"different"}'
        with self.assertRaises(ValueError): p.provider_request_headers(value, request)

    def test_header_duplicate_reorder_extent_and_hash_refused(self):
        mutations = (
            lambda value: value["original"].append(copy.deepcopy(value["original"][0])),
            lambda value: value["original"].reverse(),
            lambda value: value["original"][0].update(bytes=4097),
            lambda value: value["original"][0].update(sha256="0" * 64),
            lambda value: value["removed_delivery_names"].append("openai-project"),
            lambda value: value.update(authentication="different-auth"),
        )
        for mutate in mutations:
            value = header_fixture(); mutate(value)
            with self.subTest(value=value), self.assertRaises(ValueError):
                p.provider_request_headers(value, {})

    def test_shared_raw_sse_fixture_matches_original_terminal_authority(self):
        fixture = json.loads((ROOT / "tests/data/hia_maintenance_provider/sse-terminal-cases.json").read_bytes())
        self.assertEqual(fixture["schema"], "hepta.runtime.maintenance-sse-cross-parser-controls.v1")
        self.assertEqual(len(fixture["cases"]), 19)
        for case in fixture["cases"]:
            with self.subTest(case=case["name"]):
                raw = bytes.fromhex(case["raw_hex"])
                cap = case["wire"]["max_output_tokens"]
                if case["accepted"]:
                    terminal = p.terminal_sse(raw, cap)
                    self.assertEqual(terminal, case["terminal"])
                    self.assertEqual(terminal["id"], case["response_id"])
                else:
                    with self.assertRaises(ValueError):
                        p.terminal_sse(raw, cap)

    def test_framing_acceptance_does_not_admit_incomplete_usage(self):
        fixture = json.loads((ROOT / "tests/data/hia_maintenance_provider/sse-terminal-cases.json").read_bytes())
        case = fixture["cases"][0]
        terminal = p.terminal_sse(bytes.fromhex(case["raw_hex"]), case["wire"]["max_output_tokens"])
        with self.assertRaises(ValueError):
            p.observed_usage(terminal["usage"])

    def tools(self):
        return {"tools": [{"type": "function", "name": "mcp__hia_maintenance__" + row["name"],
                "description": row["description"], "parameters": row["inputSchema"]} for row in p.m.catalog()]}

    def test_exact_flat_and_namespace_catalogs_supported(self):
        request = self.tools(); p.original_tool_inventory(request)
        for tool in request["tools"]:
            tool["name"] = tool["name"].removeprefix("mcp__hia_maintenance__")
        request["tools"] = [{"type": "namespace", "name": "mcp__hia_maintenance",
            "description": "Tools in the mcp__hia_maintenance namespace.", "tools": request["tools"]}]
        p.original_tool_inventory(request)

    def test_catalog_duplicate_extra_or_relaxed_schema_refused(self):
        for variant in ("duplicate", "extra", "schema"):
            with self.subTest(variant=variant):
                request = self.tools()
                if variant == "duplicate": request["tools"][-1] = copy.deepcopy(request["tools"][0])
                if variant == "extra": request["tools"].append({"type": "web_search"})
                if variant == "schema": request["tools"][0]["parameters"]["additionalProperties"] = True
                with self.assertRaises(ValueError): p.original_tool_inventory(request)

    def test_usage_missing_reasoning_bool_negative_and_zero_refused(self):
        usage = {"input_tokens": 1, "output_tokens": 1, "input_tokens_details": {"cached_tokens": 0},
                 "output_tokens_details": {"reasoning_tokens": 1}}
        for bad in (None, True, -1, "1"):
            value = copy.deepcopy(usage); value["output_tokens_details"]["reasoning_tokens"] = bad
            with self.subTest(bad=bad), self.assertRaises(ValueError): p.observed_usage(value)
        usage["input_tokens"] = usage["output_tokens"] = usage["output_tokens_details"]["reasoning_tokens"] = 0
        with self.assertRaises(ValueError): p.observed_usage(usage)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    began = time.monotonic_ns()
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__]))
    report = {"schema": "hepta.runtime.maintenance-provider-observer-controls.v1", "tests": result.testsRun,
        "failures": len(result.failures), "errors": len(result.errors), "skipped": len(result.skipped),
        "all_passed": result.wasSuccessful(), "wall_ns": time.monotonic_ns() - began,
        "count_requests": 0, "generation_requests": 0, "provider_admitted": False, "money": None,
        "scope": "offline real-files/original-observer boundary controls; synthetic provider wire; no actual native/provider qualification"}
    p.write_new(args.output.resolve() / "report.json", report)
    print(p.encoded(report).decode())
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
