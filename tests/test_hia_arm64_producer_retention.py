#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Synthetic custody controls; no MCP, producer, Worker or ARM execution claims."""
from copy import deepcopy
import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

PATH = Path(__file__).with_name("hia_arm64_producer_retention.py")
SPEC = importlib.util.spec_from_file_location("arm_retention_controls", PATH)
retention = importlib.util.module_from_spec(SPEC)
exec(compile(PATH.read_bytes(), str(PATH), "exec"), retention.__dict__)
route = retention.route


class RetentionControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.export, self.output = self.root / "export", self.root / "retained"
        self.export.mkdir(mode=0o700)
        self.identity = {"repository": route.REPOSITORY, "run_id": "7", "run_attempt": "1",
                         "runtime_commit": "a" * 40, "hepta_commit": route.HEPTA_SOURCE}
        self.pair = {"schema": "hepta.runtime.arm64-github-source-pair.v1", "sources": {
            "runtime": {"commit": "a" * 40, "tree": "b" * 40},
            "hepta": {"commit": route.HEPTA_SOURCE, "tree": "c" * 40}}}
        self.requests = {}
        self.preparation = {role + "_identity": {"manifest_path": str(self.export / (role + ".json")),
                            "manifest_sha256": "d" * 64} for role in retention.ROLES}
        for name in retention.FIXED:
            self.put(name, [] if name.endswith(".jsonl") else {})
        self.put(retention.PREPARATION, self.preparation)
        for label, target in zip(("macos", "android"), route.TARGETS):
            prefix = "targets/" + label + "/"
            request = dict.fromkeys(retention.REQUEST_FIELDS, "fixture")
            request.update(schema="hepta.runtime.arm64-six-owner-producer-request.v1",
                sources=self.pair["sources"], output=str(self.export / prefix),
                private=str(self.export.with_name("export.private") / label),
                hepta=str(self.root / "hepta"),
                preparation_path=str(self.export / retention.PREPARATION),
                preparation_sha256=route.digest((self.export / retention.PREPARATION).read_bytes()),
                selection={"label": label, "target": target, "profile": "synthetic-custody-only"},
                installation={key: "e" * 64 for key in ("worker_sha256", "backend_sha256", "catalog_sha256")})
            self.requests[label] = request
            self.put("requests/" + label + ".json", request)
            terminals = []
            for lane in range(3):
                ident = label + "-owner-%d" % lane
                flags = retention.expected_owner_arguments(request, self.preparation)
                owner = {"execution_mode": "operator", "system_jobctl": False, "id": ident,
                    "host": "loopback", "ssh_target": "ssh://runner@127.0.0.1:2222",
                    "unit": "hepta-runtime-job-" + ident,
                    "remote_job_dir": str(Path(request["private"]) / "owner-state/jobs" / ident),
                    "executable": sys.executable, "cwd": request["hepta"],
                    "args": ["-B", "-E", "-s", "-m", "hepta.hia_agent_worker",
                             *(value for item in flags.items() for value in item), "--request-json-stdin"],
                    "env_keys": ["HIA_TRANSPORT_ARGUMENTS_SHA256", "LC_ALL"],
                    "created_unix_ms": 1, "idempotency_key": "hia-agent-" + "f" * 64,
                    "request_fingerprint": 7, "request_digest": "1" * 64,
                    "launch_state": "launched", "launch_error": None}
                raw = self.put(prefix + "original-owner-inventory/" + ident + ".json", owner)
                terminals.append({"owner_id": ident, "controller_lane": lane, "owner_sha256": route.digest(raw),
                                  "status": {"state": "synthetic-custody-only"}})
                self.put(prefix + "lane-%d/capture.json" % lane,
                    {"status": "CAPTURED", "target": target, "lane": lane, "transport": {"returncode": 0}})
            terminal_raw = self.put(prefix + "original-owner-inventory/terminals.json", terminals)
            capture = {"schema": "hepta.runtime.arm64-six-owner-producer-capture.v1", "status": "CAPTURED",
                "target": target, "lanes": 3, "objects": 11, "cases": 868,
                "request_sha256": route.digest((self.export / ("requests/" + label + ".json")).read_bytes()),
                "sources": self.pair["sources"], "original_owner_inventory": {
                    "workers": 3, "original_terminals_sha256": route.digest(terminal_raw)}}
            capture_raw = self.put(prefix + "capture.json", capture)
            self.put(prefix + "producer-summary.json", {"original_capture_sha256": route.digest(capture_raw)})
            self.put(prefix + "producer.stdout.json", {"report_sha256": route.digest(capture_raw)})

    def put(self, name, value):
        raw = value if isinstance(value, bytes) else route.wire(value)
        path = self.export / name
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        path.write_bytes(raw)
        path.chmod(0o600)
        return raw

    def run_retention(self):
        with patch.object(route.subprocess, "run", side_effect=AssertionError("no subprocess")), \
                patch.object(route.subprocess, "check_output", side_effect=AssertionError("no subprocess")):
            return retention.retain(self.export, self.output, self.identity, self.pair)

    def owner_name(self):
        return "targets/macos/original-owner-inventory/macos-owner-0.json"

    def status_pair(self, ident, **changes):
        status = {"job_id": ident, "state": "succeeded", "exit_code": 0,
                  "terminal_publication_confirmed": True, "terminal_publication_protocol": 1,
                  "output_complete": True, "output_durable": True,
                  "timed_out": False, "cancelled": False}
        status.update(changes)
        intent = {"phase": "owner_intent", "tool": "process_status",
                  "arguments": {"host": "loopback", "job_id": ident}}
        response = {"phase": "owner_response", "tool": "process_status",
                    "result": {"content": [{"type": "text", "text": route.wire(status).decode()}],
                               "isError": False}}
        return route.wire(intent) + route.wire(response)

    def interrupt_target(self):
        prefix = "targets/macos/"
        for name in ("capture.json", "producer-summary.json", "producer.stdout.json",
                     "original-owner-inventory/terminals.json",
                     *("lane-%d/capture.json" % lane for lane in range(3))):
            (self.export / prefix / name).unlink()
        for lane in range(3):
            self.put(prefix + "original-owner-inventory/terminal-lane-%d.jsonl" % lane,
                     self.status_pair("macos-owner-%d" % lane))

    def test_business_status_original_retained_when_terminal_journal_has_no_repeat(self):
        self.interrupt_target()
        self.put("targets/macos/original-owner-inventory/terminal-lane-0.jsonl", b"")
        name = "targets/macos/lane-0/calls.jsonl"
        prefix = route.wire({"phase": "intent", "tool": "hia_describe", "arguments": {}})
        original = prefix + self.status_pair("macos-owner-0")
        self.put(name, original)
        result = self.run_retention()
        self.assertEqual(result["status"], "INCOMPLETE")
        target = result["targets"]["macos"]
        self.assertEqual(target["original_workers_retained"], 3)
        self.assertEqual((self.output / self.owner_name()).read_bytes(),
                         (self.export / self.owner_name()).read_bytes())
        partial = target["partial_originals"]
        row = next(row for row in partial["owners"] if row["owner_id"] == "macos-owner-0")
        self.assertEqual(row["journal"], name)
        self.assertEqual(row["journal_bytes"], [len(prefix), len(original)])
        self.assertEqual((row["intent_line"], row["response_line"]), (2, 3))
        self.assertFalse(partial["complete_inventory_proved"])
        self.assertFalse(partial["indexed_owner_digest_authenticated"])
        self.assertFalse(result["producer_qualification_accepted"])
        self.assertFalse(result["processes_started_observed_or_signalled"])

    def test_identical_same_lane_status_keeps_both_original_journal_references(self):
        self.interrupt_target()
        name = "targets/macos/lane-0/calls.jsonl"
        self.put(name, self.status_pair("macos-owner-0"))
        with patch.object(route, "ordinary", wraps=route.ordinary) as reader:
            result = self.run_retention()
        self.assertEqual(result["targets"]["macos"]["original_workers_retained"], 3)
        owners = result["targets"]["macos"]["partial_originals"]["owners"]
        row = next(row for row in owners if row["owner_id"] == "macos-owner-0")
        self.assertEqual(len(row["matching_original_status_references"]), 2)
        self.assertEqual({item["journal"] for item in row["matching_original_status_references"]},
            {name, "targets/macos/original-owner-inventory/terminal-lane-0.jsonl"})
        self.assertEqual(sum(call.args[0] == self.export / self.owner_name()
                             for call in reader.call_args_list), 1)

    def test_business_status_cannot_select_cross_lane_or_conflicting_original_identity(self):
        self.interrupt_target()
        for index, (lane, changes) in enumerate(((1, {}), (0, {"at_unix_ms": 2}))):
            self.output = self.root / ("business-conflict-%d" % index)
            if index:
                self.put("targets/macos/lane-1/calls.jsonl", b"")
            self.put("targets/macos/lane-%d/calls.jsonl" % lane,
                     self.status_pair("macos-owner-0", **changes))
            with patch.object(route, "ordinary", wraps=route.ordinary) as reader:
                result = self.run_retention()
            self.assertEqual(result["targets"]["macos"]["original_workers_retained"], 2)
            self.assertFalse((self.output / self.owner_name()).exists())
            self.assertNotIn(self.export / self.owner_name(), {call.args[0] for call in reader.call_args_list})

    def test_business_status_parser_stops_at_unfinished_invalid_or_nonadjacent_pairs(self):
        good = self.status_pair("owner-0")
        intent, response = self.status_pair("owner-1").splitlines(keepends=True)
        unrelated = route.wire({"phase": "intent", "tool": "hia_read", "arguments": {}})
        tails = ((intent, "unfinished_intent"), (b'{"cut":', "unfinished_line"),
                 (b'{"bad":}\n', "invalid_journal_row"),
                 (intent + unrelated + response, "invalid_status_pair"),
                 (response, "invalid_status_pair"))
        for tail, stop in tails:
            with self.subTest(stop=stop):
                rows, detail = retention.partial_business_rows(good + tail, 0)
                self.assertEqual([row["owner_id"] for row in rows], ["owner-0"])
                self.assertEqual(detail["stop"], stop)
        rows, detail = retention.partial_business_rows(good + good, 0)
        self.assertEqual([row["owner_id"] for row in rows], ["owner-0"])
        self.assertEqual(detail["stop"], "duplicate_original_identity")

    def test_business_status_requires_original_successful_full_durable_response(self):
        variants = [{"state": "unknown"}, {"exit_code": False}, {"exit_code": 1},
                    {"terminal_publication_confirmed": False}, {"terminal_publication_protocol": True},
                    {"output_complete": False}, {"output_durable": False},
                    {"timed_out": True}, {"cancelled": True}, {"job_id": "foreign"}]
        for changes in variants:
            with self.subTest(changes=changes):
                rows, detail = retention.partial_business_rows(self.status_pair("owner-0", **changes), 0)
                self.assertEqual(rows, [])
                self.assertEqual(detail["stop"], "invalid_status_pair")

    def test_business_status_rejects_path_escape_wrong_host_extra_fields_and_duplicate_keys(self):
        original = self.status_pair("owner-0").splitlines(keepends=True)
        intent = route.document(original[0])
        bad = []
        for arguments in ({"host": "loopback", "job_id": "../../private"},
                          {"host": "foreign", "job_id": "owner-0"},
                          {"host": "loopback", "job_id": "owner-0", "path": "private"}):
            bad.append(route.wire(dict(intent, arguments=arguments)) + original[1])
        bad.append(b'{"phase":"owner_intent","phase":"owner_response","tool":"process_status"}\n')
        for raw in bad:
            rows, detail = retention.partial_business_rows(raw, 0)
            self.assertEqual(rows, [])
            self.assertIn(detail["stop"], ("invalid_status_pair", "invalid_journal_row"))

    def test_business_status_record_and_owner_bounds_stop_before_extra_candidate(self):
        unrelated = route.wire({"phase": "intent", "tool": "hia_read", "arguments": {}})
        with patch.object(retention, "MAX_WORKERS_PER_TARGET", 1):
            rows, detail = retention.partial_business_rows(unrelated * 32 + self.status_pair("owner-0"), 0)
            self.assertEqual(rows, [])
            self.assertEqual(detail["stop"], "record_limit")
            rows, detail = retention.partial_business_rows(
                self.status_pair("owner-0") + self.status_pair("owner-1"), 0)
            self.assertEqual([row["owner_id"] for row in rows], ["owner-0"])
            self.assertEqual(detail["stop"], "worker_limit")

    def test_business_status_cannot_bypass_existing_invalid_terminal_index(self):
        self.put("targets/macos/lane-0/calls.jsonl", self.status_pair("macos-owner-0"))
        self.put("targets/macos/original-owner-inventory/terminals.json", b'{"interrupted":')
        with patch.object(route, "ordinary", wraps=route.ordinary) as reader:
            result = self.run_retention()
        self.assertNotIn("partial_originals", result["targets"]["macos"])
        self.assertNotIn(self.export / self.owner_name(), {call.args[0] for call in reader.call_args_list})
        self.assertFalse((self.output / self.owner_name()).exists())

    def test_business_status_never_copies_environment_bearing_owner(self):
        self.interrupt_target()
        self.put("targets/macos/original-owner-inventory/terminal-lane-0.jsonl", b"")
        self.put("targets/macos/lane-0/calls.jsonl", self.status_pair("macos-owner-0"))
        owner = route.document((self.export / self.owner_name()).read_bytes())
        self.put(self.owner_name(), dict(owner, env={"TOKEN": "must-not-retain"}))
        result = self.run_retention()
        self.assertEqual(result["files"][self.owner_name()]["state"], "unavailable")
        self.assertFalse((self.output / self.owner_name()).exists())

    def test_business_status_cannot_use_changed_retained_journal(self):
        self.interrupt_target()
        self.put("targets/macos/original-owner-inventory/terminal-lane-0.jsonl", b"")
        name = "targets/macos/lane-0/calls.jsonl"
        self.put(name, self.status_pair("macos-owner-0"))
        original = route.ordinary
        def changed(path, **kwargs):
            raw = original(path, **kwargs)
            return raw + b"\n" if path == self.output / name else raw
        with patch.object(route, "ordinary", side_effect=changed) as reader:
            result = self.run_retention()
        self.assertEqual(result["targets"]["macos"]["original_workers_retained"], 2)
        self.assertFalse((self.output / self.owner_name()).exists())
        self.assertNotIn(self.export / self.owner_name(), {call.args[0] for call in reader.call_args_list})

    def test_interrupted_target_retains_only_completed_status_named_originals(self):
        self.interrupt_target()
        sentinel = b"unreferenced-private-original"
        unreferenced = "targets/macos/original-owner-inventory/unreferenced.json"
        self.put(unreferenced, sentinel)
        name = "targets/macos/original-owner-inventory/terminal-lane-0.jsonl"
        original = (self.export / name).read_bytes()
        self.put(name, original + b'{"phase":"owner_intent"')
        with patch.object(route, "ordinary", wraps=route.ordinary) as reader:
            result = self.run_retention()
        self.assertEqual(result["status"], "INCOMPLETE")
        target = result["targets"]["macos"]
        self.assertEqual(target["state"], "partial_originals_retained")
        self.assertEqual(target["original_workers_retained"], 3)
        partial = target["partial_originals"]
        self.assertFalse(partial["complete_inventory_proved"])
        self.assertFalse(partial["indexed_owner_digest_authenticated"])
        self.assertEqual(partial["journals"][name]["stop"], "unfinished_line")
        self.assertEqual(partial["journals"][name]["bytes_parsed"], len(original))
        self.assertFalse((self.output / unreferenced).exists())
        self.assertNotIn(self.export / unreferenced, {call.args[0] for call in reader.call_args_list})
        for lane in range(3):
            owner = "targets/macos/original-owner-inventory/macos-owner-%d.json" % lane
            self.assertEqual((self.output / owner).read_bytes(), (self.export / owner).read_bytes())
        self.assertFalse(result["producer_qualification_accepted"])
        self.assertFalse(result["processes_started_observed_or_signalled"])

    def test_partial_status_unknown_failure_incomplete_output_and_wrong_owner_are_not_admitted(self):
        variants = [{"state": "unknown"}, {"exit_code": 1}, {"exit_code": False},
                    {"terminal_publication_confirmed": False}, {"terminal_publication_protocol": True},
                    {"output_complete": False}, {"output_durable": False},
                    {"timed_out": True}, {"cancelled": True}, {"job_id": "different"}]
        for changes in variants:
            with self.subTest(changes=changes):
                rows, detail = retention.partial_terminal_rows(self.status_pair("owner-0", **changes), 0)
                self.assertEqual(rows, [])
                self.assertEqual(detail["stop"], "invalid_journal_row")

    def test_partial_journal_preserves_prefix_and_stops_at_invalid_or_unfinished_pair(self):
        complete = self.status_pair("owner-0")
        trailing = route.wire({"phase": "owner_intent", "tool": "process_status",
                               "arguments": {"host": "loopback", "job_id": "owner-1"}})
        for tail, stop in ((trailing, "unfinished_intent"), (b'{"cut":', "unfinished_line"),
                           (b'{"bad":}\n' + self.status_pair("owner-2"), "invalid_journal_row")):
            with self.subTest(stop=stop):
                rows, detail = retention.partial_terminal_rows(complete + tail, 1)
                self.assertEqual([row["owner_id"] for row in rows], ["owner-0"])
                self.assertEqual(rows[0]["journal_bytes"], [0, len(complete)])
                self.assertEqual(detail["stop"], stop)

    def test_partial_journal_rejects_path_escape_other_host_extra_fields_and_duplicate_keys(self):
        intents = [{"phase": "owner_intent", "tool": "process_status",
                    "arguments": {"host": "loopback", "job_id": "../../outside"}},
                   {"phase": "owner_intent", "tool": "process_status",
                    "arguments": {"host": "foreign", "job_id": "owner"}},
                   {"phase": "owner_intent", "tool": "process_status",
                    "arguments": {"host": "loopback", "job_id": "owner", "path": "private"}}]
        for raw in [*(route.wire(row) for row in intents),
                    b'{"phase":"owner_intent","phase":"owner_response","tool":"process_status"}\n']:
            rows, detail = retention.partial_terminal_rows(raw, 0)
            self.assertEqual(rows, [])
            self.assertEqual(detail["stop"], "invalid_journal_row")

    def test_partial_cross_lane_duplicate_does_not_select_or_read_an_owner(self):
        self.interrupt_target()
        self.put("targets/macos/original-owner-inventory/terminal-lane-1.jsonl",
                 self.status_pair("macos-owner-0"))
        with patch.object(route, "ordinary", wraps=route.ordinary) as reader:
            result = self.run_retention()
        self.assertNotIn(self.export / self.owner_name(), {call.args[0] for call in reader.call_args_list})
        self.assertFalse((self.output / self.owner_name()).exists())
        self.assertEqual(result["targets"]["macos"]["original_workers_retained"], 1)

    def test_partial_owner_keeps_closed_argv_and_environment_contract(self):
        self.interrupt_target()
        name = self.owner_name()
        owner = route.document((self.export / name).read_bytes())
        self.put(name, dict(owner, env={"TOKEN": "must-not-retain"}))
        result = self.run_retention()
        self.assertEqual(result["files"][name]["state"], "unavailable")
        self.assertFalse((self.output / name).exists())
        self.assertEqual(result["status"], "INCOMPLETE")

    def test_available_invalid_final_index_cannot_fall_back_to_partial_journals(self):
        for lane in range(3):
            self.put("targets/macos/original-owner-inventory/terminal-lane-%d.jsonl" % lane,
                     self.status_pair("macos-owner-%d" % lane))
        self.put("targets/macos/original-owner-inventory/terminals.json", b'{"interrupted":')
        result = self.run_retention()
        self.assertEqual(result["status"], "INCOMPLETE")
        self.assertNotIn("partial_originals", result["targets"]["macos"])
        self.assertFalse((self.output / self.owner_name()).exists())

    def test_dangling_final_index_is_unavailable_and_cannot_select_partial_retention(self):
        self.interrupt_target()
        name = "targets/macos/original-owner-inventory/terminals.json"
        (self.export / name).symlink_to(self.root / "missing-outside-index.json")
        with patch.object(route, "ordinary", wraps=route.ordinary) as reader:
            result = self.run_retention()
        self.assertEqual(result["files"][name]["state"], "unavailable")
        self.assertNotIn("partial_originals", result["targets"]["macos"])
        self.assertNotIn(self.export / self.owner_name(), {call.args[0] for call in reader.call_args_list})
        self.assertFalse((self.output / self.owner_name()).exists())
        self.assertFalse(retention.original_index_absent(self.root / "missing-parent/index.json"))

    def test_partial_observations_cannot_bypass_public_source_binding(self):
        self.interrupt_target()
        name = "requests/macos.json"
        request = route.document((self.export / name).read_bytes())
        request["sources"]["hepta"]["commit"] = "0" * 40
        self.put(name, request)
        with patch.object(route, "ordinary", wraps=route.ordinary) as reader:
            result = self.run_retention()
        self.assertNotIn(self.export / self.owner_name(), {call.args[0] for call in reader.call_args_list})
        self.assertNotIn("partial_originals", result["targets"]["macos"])

    def test_partial_status_record_bound_preserves_only_the_admitted_prefix(self):
        raw = b"".join(self.status_pair("owner-%d" % index) for index in range(4))
        with patch.object(retention, "MAX_WORKERS_PER_TARGET", 1):
            rows, detail = retention.partial_terminal_rows(raw, 0)
        self.assertEqual([row["owner_id"] for row in rows], ["owner-0"])
        self.assertEqual(detail["stop"], "record_limit")

    def test_complete_original_bytes_and_indexed_owners_remain_unqualified(self):
        before = {str(path.relative_to(self.export)): path.read_bytes()
                  for path in self.export.rglob("*") if path.is_file()}
        result = self.run_retention()
        self.assertEqual(result["status"], "ORIGINALS_RETAINED")
        self.assertEqual(result["retained_files"], len(retention.FIXED) + 6)
        for name, raw in before.items():
            self.assertEqual((self.output / name).read_bytes(), raw)
            self.assertEqual(result["files"][name]["sha256"], route.digest(raw))
            self.assertEqual((self.export / name).read_bytes(), raw)
        for key in ("producer_qualification_accepted", "target_execution_qualified",
                    "processes_started_observed_or_signalled", "private_configs_or_supervisor_environments_read",
                    "original_qualification_or_cleanup_limits_changed"):
            self.assertFalse(result[key])
        self.assertTrue(result["targets"]["macos"]["independent_terminal_review_required"])

    def test_full_lane_capture_larger_than_failure_diagnostic_cap_is_retained(self):
        name = "targets/macos/lane-0/capture.json"
        value = route.document((self.export / name).read_bytes())
        value["original_fixture_protocol"] = "x" * (route.DIAGNOSTIC_FILE_BYTES + 1)
        raw = self.put(name, value)
        self.assertEqual(self.run_retention()["status"], "ORIGINALS_RETAINED")
        self.assertEqual((self.output / name).read_bytes(), raw)

    def test_missing_original_lane_cannot_be_filled_from_summary(self):
        name = "targets/android/lane-2/capture.json"
        (self.export / name).unlink()
        result = self.run_retention()
        self.assertEqual(result["status"], "INCOMPLETE")
        self.assertEqual(result["files"][name]["state"], "missing")
        self.assertFalse((self.output / name).exists())

    def test_unindexed_private_files_configs_and_supervisor_requests_are_never_read(self):
        names = ("private/client_key", "targets/macos/runtime-config.json",
                 "targets/macos/owner-receipt.json.request.json", "targets/macos/lane-0/runtime-config.json",
                 "targets/macos/original-owner-inventory/unreferenced.json")
        sentinel = b"synthetic-private-must-not-publish"
        for name in names:
            self.put(name, sentinel)
        with patch.object(route, "ordinary", wraps=route.ordinary) as reader:
            result = self.run_retention()
        read_paths = {call.args[0] for call in reader.call_args_list}
        for name in names:
            self.assertNotIn(self.export / name, read_paths)
            self.assertFalse((self.output / name).exists())
        self.assertEqual(result["status"], "ORIGINALS_RETAINED")
        self.assertNotIn(sentinel, (self.output / "retention.json").read_bytes())

    def test_owner_with_environment_or_stdin_is_not_published(self):
        name = self.owner_name()
        original = route.document((self.export / name).read_bytes())
        for field in ("env", "stdin", "request"):
            with self.subTest(field=field):
                self.output = self.root / ("retained-" + field)
                self.put(name, dict(original, **{field: "synthetic-secret"}))
                result = self.run_retention()
                self.assertEqual(result["status"], "INCOMPLETE")
                self.assertEqual(result["files"][name]["state"], "unavailable")
                self.assertFalse((self.output / name).exists())

    def test_owner_changed_command_flags_launch_error_or_environment_keys_are_rejected(self):
        name = self.owner_name()
        original = route.document((self.export / name).read_bytes())
        variants = [{"args": ["-c", "synthetic-private-command"]}, {"launch_error": "synthetic-secret"},
                    {"env_keys": ["TOKEN"]}, {"ssh_target": "ssh://user@outside.invalid:22"}]
        for index, variant in enumerate(variants):
            with self.subTest(index=index):
                self.output = self.root / ("invalid-owner-%d" % index)
                self.put(name, dict(original, **variant))
                self.assertEqual(self.run_retention()["files"][name]["state"], "unavailable")
                self.assertFalse((self.output / name).exists())

    def test_owner_digest_change_is_rejected_without_mutating_original(self):
        name = self.owner_name()
        raw = (self.export / name).read_bytes() + b"\n"
        self.put(name, raw)
        result = self.run_retention()
        self.assertEqual(result["files"][name]["state"], "unavailable")
        self.assertEqual((self.export / name).read_bytes(), raw)

    def test_original_symlink_and_hardlink_are_unavailable(self):
        name = self.owner_name()
        path = self.export / name
        foreign = self.root / "foreign"
        foreign.write_bytes(path.read_bytes())
        foreign.chmod(0o600)
        path.unlink()
        for mode in ("symlink", "hardlink"):
            self.output = self.root / mode
            if mode == "symlink":
                path.symlink_to(foreign)
            else:
                os.link(foreign, path)
            self.assertEqual(self.run_retention()["files"][name]["state"], "unavailable")
            self.assertFalse((self.output / name).exists())
            path.unlink()

    def test_public_request_extra_environment_is_never_copied(self):
        name = "requests/macos.json"
        self.put(name, dict(self.requests["macos"], env={"TOKEN": "synthetic-secret"}))
        self.assertEqual(self.run_retention()["files"][name]["state"], "unavailable")
        self.assertFalse((self.output / name).exists())

    def test_unbound_or_duplicate_terminal_owner_names_cannot_add_paths(self):
        terminal_name = "targets/macos/original-owner-inventory/terminals.json"
        capture_name = "targets/macos/capture.json"
        original = route.document((self.export / terminal_name).read_bytes())
        for index, owners in enumerate(([dict(original[0], owner_id="../../outside")], [original[0], original[0]])):
            self.output = self.root / ("terminal-names-%d" % index)
            raw = self.put(terminal_name, owners)
            capture = route.document((self.export / capture_name).read_bytes())
            capture["original_owner_inventory"].update(workers=len(owners), original_terminals_sha256=route.digest(raw))
            capture_raw = self.put(capture_name, capture)
            self.put("targets/macos/producer-summary.json", {"original_capture_sha256": route.digest(capture_raw)})
            self.put("targets/macos/producer.stdout.json", {"report_sha256": route.digest(capture_raw)})
            result = self.run_retention()
            self.assertEqual(result["status"], "INCOMPLETE")
            self.assertFalse(any(".." in Path(name).parts for name in result["files"]))

    def test_partial_original_json_retained_without_claiming_complete(self):
        name = "targets/macos/capture.json"
        raw = b'{"schema":"interrupted original"'
        self.put(name, raw)
        result = self.run_retention()
        self.assertEqual(result["status"], "INCOMPLETE")
        self.assertEqual((self.output / name).read_bytes(), raw)

    def test_changed_read_is_not_retried_or_partially_written(self):
        name = "targets/macos/lane-0/capture.json"
        original = route.ordinary
        def changed(path, **kwargs):
            if path == self.export / name:
                raise RuntimeError("changed original metadata")
            return original(path, **kwargs)
        with patch.object(route, "ordinary", side_effect=changed) as reader:
            result = self.run_retention()
        self.assertEqual(sum(call.args[0] == self.export / name for call in reader.call_args_list), 1)
        self.assertEqual(result["status"], "INCOMPLETE")
        self.assertFalse((self.output / name).exists())

    def test_archive_total_bound_is_enforced_without_truncation(self):
        with patch.object(retention, "TOTAL_BYTES", 1):
            result = self.run_retention()
        self.assertEqual(result["status"], "INCOMPLETE")
        self.assertLessEqual(result["retained_bytes"], 1)

    def test_foreign_source_pair_and_overlapping_output_fail_before_write(self):
        foreign = dict(self.identity, runtime_commit="0" * 40)
        with self.assertRaises(RuntimeError):
            retention.retain(self.export, self.output, foreign, self.pair)
        self.assertFalse(self.output.exists())
        with self.assertRaises(RuntimeError):
            retention.retain(self.export, self.export / "sub", self.identity, self.pair)


class WorkflowControls(unittest.TestCase):
    def test_original_owners_and_failure_diagnostics_precede_independent_retention(self):
        workflow = (PATH.parents[1] / ".github/workflows/hia-arm64-retained-subjects.yml").read_text()
        exporter = workflow.index("--allow-disposable-sshd")
        diagnostics = workflow.index("diagnose-producer")
        retention_command = workflow.index("python -I -B tests/hia_arm64_producer_retention.py")
        publication = workflow.index("Bind the complete published bundle")
        self.assertLess(exporter, diagnostics)
        self.assertLess(diagnostics, retention_command)
        self.assertLess(retention_command, publication)
        self.assertIn('required+=(--require-complete)', workflow)
        self.assertIn('test_hia_arm64_producer_retention.py -v', workflow)
        self.assertIn('${{ runner.temp }}/hia-arm-original-captures', workflow)
        self.assertNotIn('${{ runner.temp }}/hia-arm-export.private', workflow)


if __name__ == "__main__":
    unittest.main()
