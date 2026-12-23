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


class ObservationRetentionControls(unittest.TestCase):
    setUp = RetentionControls.setUp
    put = RetentionControls.put
    run_retention = RetentionControls.run_retention
    owner_name = RetentionControls.owner_name

    def select_observation(self):
        def directory(path):
            return {"path": str(path), "identity": [1, 2, 1001, 1001, 0o40700]}
        profile = self.export / "observation-ssh"
        private = self.export.with_name("export.private")
        binding = {"schema": "hepta.qualification.disposable-observation-selection.v1",
            "target": "ssh://runner@127.0.0.1:2222", "directory": directory(profile),
            "source_sha256": route.PINS["runtime"]["tests/hia_ssh_observation_profile.py"],
            "socket_parent": directory("/tmp/hio-original"), "preparation_elapsed_ns": "1",
            "agent_socket": {"path": str(private / "agent.sock"), "parent": directory(private),
                "identity": [1, 3, 1001, 1001, 0o140600, 1, 0, 1, 1]},
            "files": {name: {"path": str(profile / name), "bytes": 1, "sha256": "a" * 64,
                "identity": [1, 4, 1001, 1001, 0o100600, 1, 1, 1, 1]}
                for name in retention.OBSERVATION_FILES}}
        self.put("report.json", {"observation_ssh": binding})
        for label in self.requests:
            request = self.requests[label]
            request["observation_ssh"] = deepcopy(binding)
            request["qualification_sources"] = {
                "tests/hia_ssh_observation_profile.py": binding["source_sha256"]}
            raw = self.put("requests/" + label + ".json", request)
            name = "targets/" + label + "/capture.json"
            capture = route.document((self.export / name).read_bytes())
            capture.update(request_sha256=route.digest(raw), observation_ssh=deepcopy(binding))
            self.put_capture(label, capture)
        return binding

    def put_capture(self, label, capture):
        prefix = "targets/" + label + "/"
        raw = self.put(prefix + "capture.json", capture)
        self.put(prefix + "producer-summary.json", {"original_capture_sha256": route.digest(raw)})
        self.put(prefix + "producer.stdout.json", {"report_sha256": route.digest(raw)})

    def test_selected_public_binding_retains_exact_requests_without_private_reads(self):
        binding = self.select_observation()
        before = {name: (self.export / name).read_bytes() for name in retention.FIXED}
        with patch.object(route, "ordinary", wraps=route.ordinary) as reader:
            result = self.run_retention()
        self.assertEqual(result["status"], "ORIGINALS_RETAINED")
        self.assertEqual([v["original_workers_retained"] for v in result["targets"].values()], [3, 3])
        for name, raw in before.items():
            self.assertEqual((self.output / name).read_bytes(), raw)
        self.assertTrue(all(call.args[0].is_relative_to(self.export)
                            or call.args[0].is_relative_to(self.output) for call in reader.call_args_list))
        self.assertFalse(Path(binding["agent_socket"]["path"]).exists())
        self.assertFalse(result["processes_started_observed_or_signalled"])
        self.assertFalse(result["producer_qualification_accepted"])

    def test_private_or_unknown_nested_fields_are_not_copied(self):
        self.select_observation()
        original = self.requests["macos"]
        containers = [(), ("observation_ssh",), ("observation_ssh", "directory"),
            ("observation_ssh", "agent_socket"), ("observation_ssh", "agent_socket", "parent"),
            ("observation_ssh", "files"), ("observation_ssh", "files", "profile.json")]
        for index, path in enumerate(containers):
            with self.subTest(path=path):
                self.output = self.root / ("refused-private-%d" % index)
                request = deepcopy(original)
                target = request
                for key in path:
                    target = target[key]
                target["private_environment"] = {"SECRET": "never-copy-this-private-sentinel"}
                self.put("requests/macos.json", request)
                result = self.run_retention()
                self.assertEqual(result["files"]["requests/macos.json"]["state"], "unavailable")
                self.assertFalse((self.output / "requests/macos.json").exists())
                self.assertNotIn(b"never-copy-this-private-sentinel", (self.output / "retention.json").read_bytes())

    def test_malformed_or_foreign_public_binding_refuses(self):
        self.select_observation()
        original = self.requests["macos"]
        mutations = [
            lambda r: r.update(output="/"),
            lambda r: r["observation_ssh"].update(target="ssh://root@127.0.0.1:2222"),
            lambda r: r["observation_ssh"].update(target="ssh://runner@192.0.2.1:2222"),
            lambda r: r["observation_ssh"].update(source_sha256="0" * 64),
            lambda r: r.update(qualification_sources={}),
            lambda r: r["observation_ssh"]["directory"].update(path="/tmp/foreign"),
            lambda r: r["observation_ssh"]["socket_parent"].update(path="/tmp/hio-a/../b"),
            lambda r: r["observation_ssh"]["agent_socket"].update(path="/tmp/foreign.sock"),
            lambda r: r["observation_ssh"]["files"]["ssh_config"].update(bytes=True),
            lambda r: r["observation_ssh"]["files"]["ssh_config"]["identity"].__setitem__(4, 1 << 120),
            lambda r: r["observation_ssh"]["files"]["ssh_config"]["identity"].__setitem__(2, 1002),
            lambda r: r["observation_ssh"].update(preparation_elapsed_ns="1" * 40),
        ]
        for index, mutate in enumerate(mutations):
            with self.subTest(index=index):
                request = deepcopy(original)
                mutate(request)
                with self.assertRaises(RuntimeError):
                    retention.admit_public_request(route.wire(request))

    def test_capture_or_export_cannot_substitute_an_observation_binding(self):
        self.select_observation()
        original_capture = route.document((self.export / "targets/macos/capture.json").read_bytes())
        for index, changed in enumerate(("capture", "export", "absent-capture")):
            with self.subTest(changed=changed):
                self.output = self.root / ("refused-binding-%d" % index)
                self.select_observation()
                if changed == "export":
                    self.put("report.json", {"observation_ssh": {}})
                else:
                    capture = deepcopy(original_capture)
                    if changed == "capture":
                        capture["observation_ssh"]["preparation_elapsed_ns"] = "2"
                    else:
                        del capture["observation_ssh"]
                    self.put_capture("macos", capture)
                result = self.run_retention()
                self.assertEqual(result["status"], "INCOMPLETE")
                self.assertEqual(result["targets"]["macos"]["original_workers_retained"], 0)

    def test_indexed_worker_cannot_switch_selected_observation_destination(self):
        self.select_observation()
        name = self.owner_name()
        owner = route.document((self.export / name).read_bytes())
        owner["ssh_target"] = "ssh://runner@127.0.0.1:3333"
        # Even a recomputed terminal digest cannot change the original target.
        raw = self.put(name, owner)
        terminal_name = "targets/macos/original-owner-inventory/terminals.json"
        terminals = route.document((self.export / terminal_name).read_bytes())
        terminals[0]["owner_sha256"] = route.digest(raw)
        raw = self.put(terminal_name, terminals)
        capture = route.document((self.export / "targets/macos/capture.json").read_bytes())
        capture["original_owner_inventory"]["original_terminals_sha256"] = route.digest(raw)
        self.put_capture("macos", capture)
        result = self.run_retention()
        self.assertEqual(result["status"], "INCOMPLETE")
        self.assertEqual(result["files"][name]["state"], "unavailable")
        self.assertFalse((self.output / name).exists())


class InterpreterRetentionControls(unittest.TestCase):
    setUp = RetentionControls.setUp
    put = RetentionControls.put
    run_retention = RetentionControls.run_retention
    put_capture = ObservationRetentionControls.put_capture

    def bind_fixture_interpreter(self):
        selected = self.root / "prefix/bin/python3.14"
        selected.parent.mkdir(parents=True)
        selected.write_bytes(b"synthetic interpreter identity; never executed\n")
        for label in self.requests:
            prefix = "targets/" + label + "/"
            terminal_name = prefix + "original-owner-inventory/terminals.json"
            terminals = route.document((self.export / terminal_name).read_bytes())
            for row in terminals:
                name = prefix + "original-owner-inventory/" + row["owner_id"] + ".json"
                owner = route.document((self.export / name).read_bytes())
                owner["executable"] = str(selected)
                row["owner_sha256"] = route.digest(self.put(name, owner))
            terminal_raw = self.put(terminal_name, terminals)
            capture = route.document((self.export / (prefix + "capture.json")).read_bytes())
            capture["original_owner_inventory"]["original_terminals_sha256"] = route.digest(terminal_raw)
            self.put_capture(label, capture)
        return selected

    def test_same_selected_interpreter_retains_all_original_fixture_bytes(self):
        selected = self.bind_fixture_interpreter()
        before = {str(path.relative_to(self.export)): path.read_bytes()
                  for path in self.export.rglob("*") if path.is_file()}
        with patch.object(retention.sys, "executable", str(selected)):
            result = self.run_retention()
        self.assertEqual(result["status"], "ORIGINALS_RETAINED")
        self.assertEqual([value["original_workers_retained"]
                          for value in result["targets"].values()], [3, 3])
        for name, raw in before.items():
            self.assertEqual((self.output / name).read_bytes(), raw)
            self.assertEqual(result["files"][name]["sha256"], route.digest(raw))
            self.assertEqual((self.export / name).read_bytes(), raw)
        self.assertFalse(result["producer_qualification_accepted"])
        self.assertFalse(result["processes_started_observed_or_signalled"])

    def test_same_file_alias_cannot_replace_exact_selected_interpreter(self):
        selected = self.bind_fixture_interpreter()
        for alias_name in ("python", "python3"):
            with self.subTest(alias=alias_name):
                alias = selected.with_name(alias_name)
                alias.symlink_to(selected.name)
                self.assertEqual(alias.resolve(), selected.resolve())
                self.output = self.root / ("refused-interpreter-" + alias_name)
                with patch.object(retention.sys, "executable", str(alias)):
                    name = "targets/macos/original-owner-inventory/macos-owner-0.json"
                    with self.assertRaisesRegex(RuntimeError, "original disposable HIA owner identity"):
                        retention.admit_owner_shape((self.export / name).read_bytes(),
                            "macos-owner-0", self.requests["macos"], self.preparation)
                    result = self.run_retention()
                self.assertEqual(result["status"], "INCOMPLETE")
                for label in self.requests:
                    self.assertEqual(result["targets"][label]["original_workers_retained"], 0)
                    for lane in range(3):
                        name = ("targets/" + label + "/original-owner-inventory/"
                                + label + "-owner-%d.json" % lane)
                        self.assertEqual(result["files"][name]["state"], "unavailable")
                        self.assertFalse((self.output / name).exists())
                self.assertFalse(result["producer_qualification_accepted"])
                self.assertFalse(result["processes_started_observed_or_signalled"])


class BusinessOriginalControls(unittest.TestCase):
    """Real file copies of inert records; no Worker, process launch or target execution."""
    put = RetentionControls.put
    put_capture = ObservationRetentionControls.put_capture

    def setUp(self):
        RetentionControls.setUp(self)
        self.business_files = []
        for label, target in zip(("macos", "android"), route.TARGETS):
            prefix = "targets/" + label + "/"
            request = self.requests[label]
            template = route.document((self.export / (prefix + "original-owner-inventory/" + label + "-owner-0.json")).read_bytes())
            terminals, subjects, business, lane_calls = [], [], [], {lane: [] for lane in range(3)}
            for index in range(11):
                name = "inert_fixture_%02d" % index
                row = {"name": name, "context": {"id": name}, "source": {"id": name},
                    "candidate": {"id": name}, "verification_receipt_sha256": "9" * 64, "target_native_calls": 0}
                calls = []
                for role, directory, tool in zip(("import", "core_admission", "emit"),
                        ("import-worker", "admission-worker", "emit-worker"), ("hia_candidate", "hia_verify", "hia_emit")):
                    ident = label + "-" + name + "-" + role
                    arguments = {"request_key": ident, "synthetic_not_native_qualification": True}
                    call = {"tool": tool, "arguments": arguments, "elapsed_ns": "1",
                            "response": {"status": "completed", "result": {"inert": name, "role": role}}}
                    calls.append(call)
                    lane_calls[index % 3].append(call)
                    worker_request = {"schema": "hia-agent-worker-request-v1", "tool": tool,
                        "arguments": arguments, "profile_sha256": "2" * 64,
                        "catalog_sha256": request["installation"]["catalog_sha256"]}
                    worker_request["request_sha256"] = route.digest(route.wire(worker_request)[:-1])
                    stdin = route.wire(worker_request)
                    worker = {"schema": "hia-agent-worker-report-v1", "tool": tool,
                        "complete": True, "response": call["response"], **request["installation"],
                        "profile_sha256": "2" * 64, "request_sha256": worker_request["request_sha256"]}
                    stdout = route.wire(worker)
                    owner = dict(template, id=ident, unit="hepta-runtime-job-" + ident,
                        remote_job_dir=str(Path(request["private"]) / "owner-state/jobs" / ident),
                        idempotency_key="hia-agent-" + route.digest(route.wire({"tool": tool, "key": ident})[:-1]))
                    nonce = route.digest(ident.encode())[:32]
                    process = {"allow_detached_fallback": False, "allow_job_network": True,
                        "allowed_cwd_prefixes": [], "args": owner["args"], "cpu_quota_percent": 100,
                        "cwd": owner["cwd"], "default_cwd": str(self.root),
                        "env": {"LC_ALL": "C.UTF-8", "HIA_TRANSPORT_ARGUMENTS_SHA256": route.digest(route.wire(arguments)[:-1])},
                        "executable": owner["executable"], "execution_mode": "operator", "job_dir": owner["remote_job_dir"],
                        "job_id": ident, "launch_nonce": nonce, "memory_max_bytes": 1 << 30, "nice": 0,
                        "platform": "linux", "stdin_path": owner["remote_job_dir"] + "/stdin.bin",
                        "terminal_publication_protocol": 1, "timeout_seconds": 120, "unit": owner["unit"]}
                    digest_body = {k: process[k] for k in ("args", "cpu_quota_percent", "cwd", "env", "executable",
                                                          "memory_max_bytes", "nice", "timeout_seconds")}
                    digest_body.update(host="loopback", stdin=stdin.decode())
                    digest = route.digest(route.wire(digest_body)[:-1])
                    owner.update(request_digest=digest, request_fingerprint=int(digest[:16], 16))
                    process.update(request_digest=digest, request_fingerprint=digest)
                    process_raw = route.wire(process)
                    status = {"job_id": ident, "state": "succeeded", "exit_code": 0, "launch_nonce": nonce,
                        "terminal_publication_confirmed": True, "terminal_publication_protocol": 1,
                        "output_complete": True, "output_durable": True, "timed_out": False, "cancelled": False,
                        "log_bytes": {"stdout": {"seen": len(stdout), "stored": len(stdout)}, "stderr": {"seen": 0, "stored": 0}},
                        "log_synced": {"stdout": True, "stderr": True}, "log_truncated": {"stdout": False, "stderr": False},
                        "log_errors": {"stdout": None, "stderr": None}}
                    owner_raw = self.put(prefix + "original-owner-inventory/" + ident + ".json", owner)
                    terminals.append({"owner_id": ident, "controller_lane": index % 3,
                                      "owner_sha256": route.digest(owner_raw), "status": status})
                    binding = {"owner_id": ident, "idempotency_key": owner["idempotency_key"],
                        "request_sha256": worker_request["request_sha256"], "profile_sha256": "2" * 64,
                        "stdin_bytes": len(stdin), "stdin_sha256": route.digest(stdin),
                        "process_request_sha256": route.digest(process_raw), "worker_report_sha256": route.digest(stdout)}
                    row[role] = binding
                    captured = {"host": "loopback", "job_id": ident, "status": "COMPLETE",
                                "limit_per_stream": 512 << 10, "read_calls": 1, "streams": {}}
                    for stream, raw in (("stdout", stdout), ("stderr", b"")):
                        captured["streams"][stream] = {"path": ident + "." + stream, "retained_bytes": len(raw),
                            "sha256": route.digest(raw), "observation": {"eof": True, "next_offset": len(raw), "size": len(raw)}}
                    directory = prefix + "lane-%d/" % (index % 3) + name + "/" + directory + "/"
                    for leaf, raw in (("owner-record.json", owner_raw), ("binding.json", binding),
                            ("terminal-observation.json", status), ("request.stdin.bin", stdin),
                            ("process-request.json", process_raw), (ident + ".json", captured),
                            (ident + ".stdout", stdout), (ident + ".stderr", b"")):
                        self.put(directory + leaf, raw)
                        self.business_files.append(directory + leaf)
                call_name = prefix + "lane-%d/" % (index % 3) + name + "/original-business-calls.json"
                self.put(call_name, calls)
                self.business_files.append(call_name)
                business.append(row)
                subjects.append({"name": name, "target": target})
            terminal_raw = self.put(prefix + "original-owner-inventory/terminals.json", terminals)
            for lane, calls in lane_calls.items():
                self.put(prefix + "lane-%d/capture.json" % lane,
                    {"status": "CAPTURED", "target": target, "lane": lane, "transport": {"returncode": 0}, "calls": calls})
            capture = route.document((self.export / (prefix + "capture.json")).read_bytes())
            capture.update(original_business_workers=business, subjects=subjects, profile_sha256="2" * 64,
                original_owner_inventory={"workers": 33, "original_terminals_sha256": route.digest(terminal_raw)})
            self.put_capture(label, capture)

    def run_business(self):
        with patch.object(route.subprocess, "run", side_effect=AssertionError("no subprocess")), \
                patch.object(route.subprocess, "check_output", side_effect=AssertionError("no subprocess")):
            return retention.retain(self.export, self.output, self.identity, self.pair, business_originals=True)

    def selection(self, role="core_admission"):
        capture = route.document((self.export / "targets/macos/capture.json").read_bytes())
        row = capture["original_business_workers"][0]
        directory = {"import": "import-worker", "core_admission": "admission-worker", "emit": "emit-worker"}[role]
        return capture, row, row[role], "targets/macos/lane-0/" + row["name"] + "/" + directory + "/"

    def repin(self, leaf, value, field, role="core_admission"):
        capture, row, selected, directory = self.selection(role)
        raw = self.put(directory + leaf, value)
        selected[field] = route.digest(raw)
        if leaf == "request.stdin.bin":
            selected["stdin_bytes"] = len(raw)
        self.put(directory + "binding.json", selected)
        self.put_capture("macos", capture)
        return directory + leaf

    def test_actual_selected_files_are_copied_without_reconstruction_or_original_mutation(self):
        before = {name: (self.export / name).read_bytes() for name in self.business_files}
        result = self.run_business()
        self.assertEqual(result["status"], "ORIGINALS_RETAINED")
        self.assertTrue(result["business_originals_requested"])
        self.assertTrue(result["business_originals_complete"])
        self.assertEqual(len(before), 550)
        self.assertEqual(sum(len(row["business_originals"]["workers"]) for row in result["targets"].values()), 66)
        self.assertEqual(sum(name.endswith("/process-request.json") for name in before), 66)
        self.assertEqual(sum(name.endswith("/admission-worker/request.stdin.bin") for name in before), 22)
        for name, raw in before.items():
            self.assertEqual((self.export / name).read_bytes(), raw)
            self.assertEqual((self.output / name).read_bytes(), raw)
            self.assertEqual(result["files"][name]["sha256"], route.digest(raw))
        for key in ("producer_qualification_accepted", "target_execution_qualified", "processes_started_observed_or_signalled",
                    "private_configs_or_supervisor_environments_read", "outer_supervisor_request_originals_retained",
                    "original_qualification_or_cleanup_limits_changed"):
            self.assertFalse(result[key])

    def test_business_selection_never_reads_outer_environment_or_private_owner_state(self):
        names = ("targets/macos/owner-receipt.json.request.json", "targets/android/owner-receipt.json.request.json",
                 "private/client_key", "targets/macos/lane-0/runtime-config.json")
        for name in names:
            self.put(name, b"INERT_PRIVATE_SENTINEL_DO_NOT_COPY")
        with patch.object(route, "ordinary", wraps=route.ordinary) as reader:
            result = self.run_business()
        self.assertEqual(result["status"], "ORIGINALS_RETAINED")
        read_paths = {call.args[0] for call in reader.call_args_list}
        for name in names:
            self.assertNotIn(self.export / name, read_paths)
            self.assertFalse((self.output / name).exists())
        self.assertFalse(any("owner-state" in path.parts for path in read_paths))
        self.assertNotIn(b"INERT_PRIVATE_SENTINEL_DO_NOT_COPY", (self.output / "retention.json").read_bytes())

    def test_missing_process_request_or_original_core_stdin_cannot_be_filled_from_bindings(self):
        _, _, _, directory = self.selection()
        for index, leaf in enumerate(("process-request.json", "request.stdin.bin")):
            with self.subTest(leaf=leaf):
                self.output = self.root / ("missing-business-%d" % index)
                path = self.export / directory / leaf
                before = path.read_bytes()
                path.unlink()
                result = self.run_business()
                self.assertEqual(result["status"], "INCOMPLETE")
                self.assertFalse(result["business_originals_complete"])
                self.assertEqual(result["files"][directory + leaf]["state"], "missing")
                self.assertFalse((self.output / directory / leaf).exists())
                self.put(directory + leaf, before)

    def test_rebound_process_request_with_private_environment_is_never_published(self):
        _, _, _, directory = self.selection()
        process = route.document((self.export / directory / "process-request.json").read_bytes())
        process["env"]["TOKEN"] = "INERT_PRIVATE_SENTINEL"
        name = self.repin("process-request.json", process, "process_request_sha256")
        result = self.run_business()
        self.assertEqual(result["status"], "INCOMPLETE")
        self.assertEqual(result["files"][name]["state"], "unavailable")
        self.assertFalse((self.output / name).exists())
        self.assertNotIn(b"INERT_PRIVATE_SENTINEL", (self.output / "retention.json").read_bytes())

    def test_rebound_wrong_command_cwd_nonce_or_original_budget_is_refused(self):
        _, _, _, directory = self.selection()
        original = route.document((self.export / directory / "process-request.json").read_bytes())
        changes = ({"args": ["-c", "inert"]}, {"cwd": str(self.root)}, {"launch_nonce": "f" * 32},
                   {"timeout_seconds": 121}, {"memory_max_bytes": 1073741825}, {"nice": False},
                   {"terminal_publication_protocol": True}, {"allow_detached_fallback": True},
                   {"stdin_path": original["stdin_path"] + ".foreign"}, {"request_digest": "f" * 64})
        for index, change in enumerate(changes):
            with self.subTest(change=change):
                self.output = self.root / ("process-refusal-%d" % index)
                name = self.repin("process-request.json", dict(original, **change), "process_request_sha256")
                result = self.run_business()
                self.assertEqual(result["status"], "INCOMPLETE")
                self.assertEqual(result["files"][name]["state"], "unavailable")
                self.assertFalse((self.output / name).exists())

    def test_unknown_process_field_is_not_copied_even_with_a_matching_raw_pin(self):
        _, _, _, directory = self.selection()
        process = route.document((self.export / directory / "process-request.json").read_bytes())
        process["private_metadata"] = "INERT_PRIVATE_SENTINEL"
        name = self.repin("process-request.json", process, "process_request_sha256")
        result = self.run_business()
        self.assertEqual(result["status"], "INCOMPLETE")
        self.assertFalse((self.output / name).exists())

    def test_changed_stdin_and_noncanonical_wire_cannot_be_substituted(self):
        _, _, _, directory = self.selection()
        original = (self.export / directory / "request.stdin.bin").read_bytes()
        variants = [original + b"\n", original.replace(b'"synthetic_not_native_qualification":true',
                                                      b'"synthetic_not_native_qualification":false')]
        for index, value in enumerate(variants):
            self.output = self.root / ("stdin-refusal-%d" % index)
            name = self.repin("request.stdin.bin", value, "stdin_sha256")
            result = self.run_business()
            self.assertEqual(result["status"], "INCOMPLETE")
            self.assertFalse((self.output / name).exists())

    def test_original_owner_and_terminal_copies_must_match_indexed_original_bytes(self):
        _, _, _, directory = self.selection()
        for index, leaf in enumerate(("owner-record.json", "terminal-observation.json", "binding.json")):
            self.output = self.root / ("copy-refusal-%d" % index)
            name = directory + leaf
            original = (self.export / name).read_bytes()
            value = route.document(original)
            value["unbound"] = True
            self.put(name, value)
            result = self.run_business()
            self.assertEqual(result["status"], "INCOMPLETE")
            self.assertFalse((self.output / name).exists())
            self.put(name, original)

    def test_original_business_call_must_match_its_controller_lane_before_copy(self):
        _, row, _, _ = self.selection()
        name = "targets/macos/lane-0/" + row["name"] + "/original-business-calls.json"
        value = route.document((self.export / name).read_bytes())
        value[0]["arguments"]["secret"] = "INERT_PRIVATE_SENTINEL"
        self.put(name, value)
        result = self.run_business()
        self.assertEqual(result["status"], "INCOMPLETE")
        self.assertFalse((self.output / name).exists())

    def test_selected_stdin_symlink_and_hardlink_are_rejected(self):
        _, _, _, directory = self.selection()
        name = directory + "request.stdin.bin"
        path = self.export / name
        original = path.read_bytes()
        for index, link in enumerate(("symlink", "hardlink")):
            self.output = self.root / ("link-refusal-%d" % index)
            outside = self.root / ("outside-%d.bin" % index)
            outside.write_bytes(original)
            path.unlink()
            if link == "symlink":
                path.symlink_to(outside)
            else:
                os.link(outside, path)
            result = self.run_business()
            self.assertEqual(result["status"], "INCOMPLETE")
            self.assertFalse((self.output / name).exists())
            path.unlink()
            self.put(name, original)

    def test_selected_fifo_is_rejected_before_a_blocking_open(self):
        _, _, _, directory = self.selection()
        name = directory + "process-request.json"
        path = self.export / name
        path.unlink()
        os.mkfifo(path, 0o600)
        with patch.object(retention.os, "open", wraps=os.open) as opening:
            result = self.run_business()
        self.assertEqual(result["status"], "INCOMPLETE")
        self.assertNotIn(path, {call.args[0] for call in opening.call_args_list})
        self.assertFalse((self.output / name).exists())

    def test_selected_file_bound_rejects_without_truncating_or_copying_prefix(self):
        _, _, _, directory = self.selection()
        name = self.repin("request.stdin.bin", b"x" * ((512 << 10) + 1), "stdin_sha256")
        result = self.run_business()
        self.assertEqual(result["status"], "INCOMPLETE")
        self.assertFalse((self.output / name).exists())
        self.assertEqual((self.export / name).stat().st_size, (512 << 10) + 1)

    def test_stream_capture_cannot_choose_an_unrelated_path(self):
        _, _, selected, directory = self.selection()
        name = directory + selected["owner_id"] + ".json"
        value = route.document((self.export / name).read_bytes())
        value["streams"]["stdout"]["path"] = "../../private"
        self.put(name, value)
        result = self.run_business()
        self.assertEqual(result["status"], "INCOMPLETE")
        self.assertFalse((self.output / name).exists())

    def test_stream_eof_types_sizes_and_missing_original_stdout_fail_closed(self):
        _, _, selected, directory = self.selection()
        name = directory + selected["owner_id"] + ".json"
        original = route.document((self.export / name).read_bytes())
        changes = ({"retained_bytes": False}, {"observation": {"eof": False, "next_offset": 0, "size": 0}},
                   {"observation": {"eof": True, "next_offset": False, "size": False}})
        for index, change in enumerate(changes):
            self.output = self.root / ("stream-refusal-%d" % index)
            value = deepcopy(original)
            value["streams"]["stderr"].update(change)
            self.put(name, value)
            result = self.run_business()
            self.assertEqual(result["status"], "INCOMPLETE")
            self.assertFalse((self.output / name).exists())
        self.put(name, original)
        self.output = self.root / "missing-original-stdout"
        stdout_name = directory + selected["owner_id"] + ".stdout"
        (self.export / stdout_name).unlink()
        result = self.run_business()
        self.assertEqual(result["status"], "INCOMPLETE")
        self.assertEqual(result["files"][stdout_name]["state"], "missing")
        self.assertFalse((self.output / stdout_name).exists())

    def test_incomplete_or_path_escape_fixture_index_cannot_select_more_paths(self):
        capture, _, _, _ = self.selection()
        variants = [dict(capture, original_business_workers=capture["original_business_workers"][:-1])]
        changed = deepcopy(capture)
        changed["original_business_workers"][0]["name"] = "../../private"
        variants.append(changed)
        for index, value in enumerate(variants):
            self.output = self.root / ("index-refusal-%d" % index)
            self.put_capture("macos", value)
            result = self.run_business()
            self.assertEqual(result["status"], "INCOMPLETE")
            self.assertFalse(result["business_originals_complete"])

    def test_duplicate_original_business_owner_cannot_cover_a_second_role(self):
        capture, row, _, _ = self.selection()
        row["core_admission"] = deepcopy(row["import"])
        self.put_capture("macos", capture)
        result = self.run_business()
        self.assertEqual(result["status"], "INCOMPLETE")
        self.assertFalse(result["business_originals_complete"])

    def test_nonboolean_business_selection_is_refused_before_any_write(self):
        for value in (1, "true", None):
            with self.subTest(value=value), self.assertRaisesRegex(RuntimeError, "explicit business-original"):
                retention.retain(self.export, self.output, self.identity, self.pair, business_originals=value)
            self.assertFalse(self.output.exists())

    def test_workflow_selects_only_retention_and_keeps_unchanged_product_commands(self):
        workflow = (PATH.parents[1] / ".github/workflows/hia-arm64-retained-subjects.yml").read_text()
        block = workflow.split("      - name: Retain full original public captures and indexed HIA owners\n", 1)[1]
        block = block.split("      - name: Bind the complete published bundle", 1)[0]
        self.assertIn("--business-originals", block)
        self.assertIn('required+=(--require-complete)', block)
        self.assertNotIn("--business-originals", workflow.split("      - name: Retain full original public captures and indexed HIA owners\n", 1)[0])
        self.assertIn("HEPTA_SOURCE_SHA: '78dc7aff54ffa76d677ab5e316795b448fb1d78f'", workflow)


class WorkflowControls(unittest.TestCase):
    def test_collector_uses_the_exact_selected_producer_interpreter(self):
        workflow = (PATH.parents[1] / ".github/workflows/hia-arm64-retained-subjects.yml").read_text()
        self.assertIn('"$HIA_ARM_PRIVATE_PYTHON" -B tools/replay_hia_selfhost_cold.py', workflow)
        self.assertIn('"$HIA_ARM_PRIVATE_PYTHON" -I -B tests/hia_arm64_subject_export.py', workflow)
        block = workflow.split("      - name: Retain full original public captures and indexed HIA owners\n", 1)[1]
        block = block.split("      - name: Bind the complete published bundle", 1)[0]
        self.assertIn('"$HIA_ARM_PRIVATE_PYTHON" -I -B tests/hia_arm64_producer_retention.py', block)
        self.assertNotIn("python -I -B tests/hia_arm64_producer_retention.py", block)
        self.assertIn('required+=(--require-complete)', block)

    def test_original_owners_and_failure_diagnostics_precede_independent_retention(self):
        workflow = (PATH.parents[1] / ".github/workflows/hia-arm64-retained-subjects.yml").read_text()
        exporter = workflow.index("--allow-disposable-sshd")
        diagnostics = workflow.index("diagnose-producer")
        retention_command = workflow.index('"$HIA_ARM_PRIVATE_PYTHON" -I -B tests/hia_arm64_producer_retention.py')
        publication = workflow.index("Bind the complete published bundle")
        self.assertLess(exporter, diagnostics)
        self.assertLess(diagnostics, retention_command)
        self.assertLess(retention_command, publication)
        self.assertIn('required+=(--require-complete)', workflow)
        self.assertIn('test_hia_arm64_producer_retention.py -v', workflow)
        self.assertIn('${{ runner.temp }}/hia-arm-original-captures', workflow)
        self.assertNotIn('${{ runner.temp }}/hia-arm-export.private', workflow)


class ExplicitCurrentRetentionControls(unittest.TestCase):
    """Copy the existing inert fixture; never read an outer private environment."""
    put = RetentionControls.put
    run_retention = RetentionControls.run_retention

    def setUp(self):
        RetentionControls.setUp(self)

    def select_current_fixture(self):
        self.identity.update(hepta_commit=route.CURRENT_HEPTA_SOURCE,
                             qualification_source_profile=route.CURRENT_SOURCE_PROFILE)
        self.pair["sources"]["hepta"]["commit"] = route.CURRENT_HEPTA_SOURCE
        self.pair["qualification_source_profile"] = route.CURRENT_SOURCE_PROFILE
        self.pair["tracked_source_pair"] = {"synthetic_source_control": True}
        for label in ("macos", "android"):
            prefix = "targets/" + label + "/"
            request = self.requests[label]
            request["sources"] = self.pair["sources"]
            request_raw = self.put("requests/" + label + ".json", request)
            capture = route.document((self.export / prefix / "capture.json").read_bytes())
            capture.update(sources=self.pair["sources"], request_sha256=route.digest(request_raw))
            raw = self.put(prefix + "capture.json", capture)
            self.put(prefix + "producer-summary.json", {"original_capture_sha256": route.digest(raw)})
            self.put(prefix + "producer.stdout.json", {"report_sha256": route.digest(raw)})

    def test_current_identity_retains_actual_inert_originals_without_qualification(self):
        self.select_current_fixture()
        forbidden = self.export / "targets/macos/owner-receipt.json.request.json"
        self.put(str(forbidden.relative_to(self.export)), b"synthetic-private-environment-must-not-be-read")
        with patch.object(route, "ordinary", wraps=route.ordinary) as reader:
            result = self.run_retention()
        self.assertEqual(result["status"], "ORIGINALS_RETAINED")
        self.assertEqual(result["run"], self.identity)
        self.assertEqual(result["source_pair_before"], self.pair)
        self.assertNotIn(forbidden, {call.args[0] for call in reader.call_args_list})
        self.assertFalse((self.output / forbidden.relative_to(self.export)).exists())
        self.assertFalse(result["producer_qualification_accepted"])
        self.assertFalse(result["target_execution_qualified"])
        self.assertFalse(result["outer_supervisor_request_originals_retained"])
        self.assertFalse(result["private_configs_or_supervisor_environments_read"])

    def test_current_source_cannot_use_a_legacy_run_identity(self):
        self.select_current_fixture()
        self.identity["hepta_commit"] = route.HEPTA_SOURCE
        with self.assertRaisesRegex(RuntimeError, "original run/source pair"):
            self.run_retention()
        self.assertFalse(self.output.exists())

    def test_legacy_source_cannot_use_a_current_run_identity(self):
        self.identity["hepta_commit"] = route.CURRENT_HEPTA_SOURCE
        with self.assertRaisesRegex(RuntimeError, "original run/source pair"):
            self.run_retention()
        self.assertFalse(self.output.exists())

    def test_retainer_cli_propagates_explicit_current_or_default_legacy_identity(self):
        environment = {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted",
            "GITHUB_REPOSITORY": route.REPOSITORY, "GITHUB_RUN_ID": "7",
            "GITHUB_RUN_ATTEMPT": "1", "RUNTIME_SOURCE_SHA": "a" * 40}
        source = self.root / "source-before.json"
        source.write_bytes(route.wire(self.pair))
        for profile in (route.LEGACY_SOURCE_PROFILE, route.CURRENT_SOURCE_PROFILE):
            argv = ["--source-before", str(source), "--export-output", str(self.export),
                    "--output", str(self.output), "--business-originals", "--require-complete"]
            if profile == route.CURRENT_SOURCE_PROFILE:
                argv += ["--source-profile", profile]
            with self.subTest(profile=profile), patch.dict(os.environ, environment, clear=True), \
                    patch.object(route, "run_identity", wraps=route.run_identity) as identity, \
                    patch.object(retention, "retain", return_value={"status": "INCOMPLETE",
                        "retained_files": 0, "retained_bytes": 0}) as retain, patch("builtins.print"):
                self.assertEqual(retention.main(argv), 1)
                self.assertEqual(identity.call_args.kwargs, {"source_profile": profile})
                self.assertEqual(retain.call_args.args[2]["hepta_commit"],
                                 route.selected_source_profile(profile)["hepta_source"])
                self.assertEqual(retain.call_args.kwargs, {"business_originals": True})

    def test_unknown_retainer_profile_is_refused_before_originals_are_read(self):
        with patch.object(route, "ordinary", side_effect=AssertionError("no original read")), \
                patch.object(retention, "retain", side_effect=AssertionError("no retention")), \
                patch.object(sys, "stderr"), self.assertRaises(SystemExit) as raised:
            retention.main(["--source-before", str(self.root / "missing"),
                "--export-output", str(self.export), "--output", str(self.output),
                "--source-profile", "HEAD"])
        self.assertEqual(raised.exception.code, 2)
        self.assertFalse(self.output.exists())


class ExplicitCurrentBusinessOriginalControls(unittest.TestCase):
    """Current source binding around the original 66-request/22-Core-stdin fixture."""
    put = RetentionControls.put
    put_capture = ObservationRetentionControls.put_capture
    run_business = BusinessOriginalControls.run_business
    select_current_fixture = ExplicitCurrentRetentionControls.select_current_fixture

    def setUp(self):
        BusinessOriginalControls.setUp(self)
        self.select_current_fixture()

    def test_current_source_copies_all_selected_original_bytes_and_excludes_outer_environments(self):
        before = {name: (self.export / name).read_bytes() for name in self.business_files}
        forbidden = []
        for label in ("macos", "android"):
            name = "targets/" + label + "/owner-receipt.json.request.json"
            self.put(name, b"synthetic-private-outer-environment-must-not-be-read")
            forbidden.append(self.export / name)
        with patch.object(route, "ordinary", wraps=route.ordinary) as reader:
            result = self.run_business()
        self.assertEqual(result["status"], "ORIGINALS_RETAINED")
        self.assertTrue(result["business_originals_complete"])
        self.assertEqual(result["run"]["hepta_commit"], route.CURRENT_HEPTA_SOURCE)
        self.assertEqual(sum(name.endswith("/process-request.json") for name in before), 66)
        self.assertEqual(sum(name.endswith("/admission-worker/request.stdin.bin") for name in before), 22)
        for name, raw in before.items():
            self.assertEqual((self.output / name).read_bytes(), raw)
            self.assertEqual((self.export / name).read_bytes(), raw)
            self.assertEqual(result["files"][name]["sha256"], route.digest(raw))
        reads = {call.args[0] for call in reader.call_args_list}
        self.assertFalse(reads.intersection(forbidden))
        self.assertFalse(result["private_configs_or_supervisor_environments_read"])
        self.assertFalse(result["outer_supervisor_request_originals_retained"])
        self.assertFalse(result["producer_qualification_accepted"])
        self.assertFalse(result["target_execution_qualified"])

    def test_current_pair_cannot_fill_a_missing_original_core_stdin(self):
        name = next(name for name in self.business_files if name.endswith("/admission-worker/request.stdin.bin"))
        (self.export / name).unlink()
        result = self.run_business()
        self.assertEqual(result["status"], "INCOMPLETE")
        self.assertFalse(result["business_originals_complete"])
        self.assertEqual(result["files"][name]["state"], "missing")
        self.assertFalse((self.output / name).exists())


class BusinessLaneLayoutControls(unittest.TestCase):
    """Existing inert originals follow the producer's queue-selected lane directory."""
    put = RetentionControls.put
    put_capture = ObservationRetentionControls.put_capture
    setUp = BusinessOriginalControls.setUp
    run_business = BusinessOriginalControls.run_business
    selection = BusinessOriginalControls.selection

    def terminal_index(self):
        return route.document((self.export / "targets/macos/original-owner-inventory/terminals.json").read_bytes())

    def bind_terminal_index(self, terminals):
        raw = self.put("targets/macos/original-owner-inventory/terminals.json", terminals)
        capture = route.document((self.export / "targets/macos/capture.json").read_bytes())
        capture["original_owner_inventory"].update(workers=len(terminals), original_terminals_sha256=route.digest(raw))
        self.put_capture("macos", capture)

    def test_actual_lane_is_selected_from_all_three_original_indexed_owners(self):
        _, row, _, _ = self.selection()
        owners = {row[role]["owner_id"] for role in ("import", "core_admission", "emit")}
        terminals = self.terminal_index()
        for terminal in terminals:
            if terminal["owner_id"] in owners:
                terminal["controller_lane"] = 2
        self.bind_terminal_index(terminals)
        old = "targets/macos/lane-0/" + row["name"] + "/"
        new = "targets/macos/lane-2/" + row["name"] + "/"
        calls = route.document((self.export / old / "original-business-calls.json").read_bytes())
        for lane in (0, 2):
            name = "targets/macos/lane-%d/capture.json" % lane
            value = route.document((self.export / name).read_bytes())
            value["calls"] = ([call for call in value["calls"] if call not in calls] if lane == 0
                              else value["calls"] + calls)
            self.put(name, value)
        os.replace(self.export / old, self.export / new)
        before = {new + name[len(old):]: (self.export / (new + name[len(old):])).read_bytes()
                  for name in self.business_files if name.startswith(old)}
        self.assertEqual(len(before), 25)
        result = self.run_business()
        self.assertEqual(result["status"], "ORIGINALS_RETAINED")
        selected = [item for item in result["targets"]["macos"]["business_originals"]["workers"]
                    if item["fixture"] == row["name"]]
        self.assertEqual(len(selected), 3)
        self.assertTrue(all(item["path"].startswith(new) for item in selected))
        self.assertFalse(any(name.startswith(old) for name in result["files"]))
        for name, raw in before.items():
            self.assertEqual((self.output / name).read_bytes(), raw)
            self.assertEqual((self.export / name).read_bytes(), raw)

    def test_flat_only_originals_are_refused_without_a_fallback_read(self):
        flat_files = []
        for label in ("macos", "android"):
            prefix = "targets/" + label + "/"
            capture = route.document((self.export / prefix / "capture.json").read_bytes())
            for index, row in enumerate(capture["original_business_workers"]):
                lane = prefix + "lane-%d/" % (index % 3) + row["name"] + "/"
                flat = prefix + row["name"] + "/"
                os.replace(self.export / lane, self.export / flat)
                flat_files += [self.export / (flat + name[len(lane):])
                               for name in self.business_files if name.startswith(lane)]
        before = {path: path.read_bytes() for path in flat_files}
        with patch.object(route, "ordinary", wraps=route.ordinary) as reader:
            result = self.run_business()
        self.assertEqual(result["status"], "INCOMPLETE")
        self.assertFalse(result["business_originals_complete"])
        self.assertFalse({call.args[0] for call in reader.call_args_list}.intersection(before))
        for path, raw in before.items():
            self.assertEqual(path.read_bytes(), raw)
            self.assertFalse((self.output / path.relative_to(self.export)).exists())
        for label in ("macos", "android"):
            missing = "targets/" + label + "/lane-0/inert_fixture_00/original-business-calls.json"
            self.assertEqual(result["files"][missing]["state"], "missing")

    def test_unselected_flat_decoys_do_not_override_actual_lane_bytes(self):
        flat_files = []
        for name in self.business_files:
            parts = Path(name).parts
            flat = str(Path(*parts[:2], *parts[3:]))
            self.put(flat, b"INERT_UNSELECTED_FLAT_DECOY")
            flat_files.append(self.export / flat)
        with patch.object(route, "ordinary", wraps=route.ordinary) as reader:
            result = self.run_business()
        self.assertEqual(result["status"], "ORIGINALS_RETAINED")
        self.assertFalse({call.args[0] for call in reader.call_args_list}.intersection(flat_files))
        for path in flat_files:
            self.assertEqual(path.read_bytes(), b"INERT_UNSELECTED_FLAT_DECOY")
            self.assertFalse((self.output / path.relative_to(self.export)).exists())

    def test_cross_lane_original_role_owners_refuse_before_selecting_business_files(self):
        _, row, _, _ = self.selection()
        terminals = self.terminal_index()
        for terminal in terminals:
            if terminal["owner_id"] == row["emit"]["owner_id"]:
                terminal["controller_lane"] = 1
        self.bind_terminal_index(terminals)
        calls = route.document((self.export / "targets/macos/lane-0/inert_fixture_00/original-business-calls.json").read_bytes())
        name = "targets/macos/lane-1/capture.json"
        capture = route.document((self.export / name).read_bytes())
        capture["calls"].append(calls[2])
        self.put(name, capture)
        with patch.object(route, "ordinary", wraps=route.ordinary) as reader:
            result = self.run_business()
        self.assertEqual(result["status"], "INCOMPLETE")
        self.assertEqual(result["targets"]["macos"]["state"], "business_originals_incomplete")
        originals = {self.export / name for name in self.business_files if name.startswith("targets/macos/")}
        self.assertFalse({call.args[0] for call in reader.call_args_list}.intersection(originals))
        self.assertFalse(result["business_originals_complete"])

    def test_each_role_requires_a_known_original_owner_before_path_selection(self):
        original, _, _, _ = self.selection()
        for index, role in enumerate(("import", "core_admission", "emit")):
            with self.subTest(role=role):
                self.output = self.root / ("missing-lane-owner-%d" % index)
                capture = deepcopy(original)
                capture["original_business_workers"][0][role]["owner_id"] = "unindexed-owner"
                self.put_capture("macos", capture)
                with patch.object(route, "ordinary", wraps=route.ordinary) as reader:
                    result = self.run_business()
                self.assertEqual(result["status"], "INCOMPLETE")
                self.assertFalse(result["business_originals_complete"])
                originals = {self.export / name for name in self.business_files if name.startswith("targets/macos/")}
                self.assertFalse({call.args[0] for call in reader.call_args_list}.intersection(originals))

    def test_malformed_original_lane_cannot_select_a_business_directory(self):
        original = self.terminal_index()
        for index, lane in enumerate((True, False, 0.0, -1, 3, "0", None)):
            with self.subTest(lane=lane):
                self.output = self.root / ("invalid-lane-%d" % index)
                terminals = deepcopy(original)
                terminals[0]["controller_lane"] = lane
                self.bind_terminal_index(terminals)
                with patch.object(route, "ordinary", wraps=route.ordinary) as reader:
                    result = self.run_business()
                self.assertEqual(result["status"], "INCOMPLETE")
                self.assertFalse(result["business_originals_complete"])
                originals = {self.export / name for name in self.business_files if name.startswith("targets/macos/")}
                self.assertFalse({call.args[0] for call in reader.call_args_list}.intersection(originals))

    def test_original_bound_index_is_used_without_a_second_terminal_json_selection(self):
        original = retention.retain_business_originals
        checked = []

        def observed(prefix, capture, request, terminals, keep, retained_raw, retained_json):
            def read_json(name):
                self.assertFalse(name.endswith("original-owner-inventory/terminals.json"))
                return retained_json(name)
            checked.append(prefix)
            return original(prefix, capture, request, terminals, keep, retained_raw, read_json)

        with patch.object(retention, "retain_business_originals", side_effect=observed):
            result = self.run_business()
        self.assertEqual(result["status"], "ORIGINALS_RETAINED")
        self.assertEqual(checked, ["targets/macos/", "targets/android/"])

    def test_selected_fixture_directory_symlink_does_not_read_external_originals(self):
        _, row, _, _ = self.selection()
        directory = self.export / "targets/macos/lane-0" / row["name"]
        external = self.root / "unselected-originals"
        os.replace(directory, external)
        directory.symlink_to(external, target_is_directory=True)
        with patch.object(retention.os, "open", wraps=os.open) as opening:
            result = self.run_business()
        self.assertEqual(result["status"], "INCOMPLETE")
        self.assertFalse(result["business_originals_complete"])
        selected = directory / "original-business-calls.json"
        self.assertEqual(result["files"][str(selected.relative_to(self.export))]["state"], "unavailable")
        self.assertNotIn(selected, {call.args[0] for call in opening.call_args_list})
        self.assertFalse((self.output / selected.relative_to(self.export)).exists())


class FailedBusinessDiagnosticControls(unittest.TestCase):
    """Only existing inert snapshots; diagnostics cannot fill required evidence."""
    put = RetentionControls.put
    put_capture = ObservationRetentionControls.put_capture
    setUp = BusinessOriginalControls.setUp
    selection = BusinessOriginalControls.selection
    repin = BusinessOriginalControls.repin
    terminal_index = BusinessLaneLayoutControls.terminal_index
    bind_terminal_index = BusinessLaneLayoutControls.bind_terminal_index

    def run_diagnostics(self, **options):
        with patch.object(route.subprocess, "run", side_effect=AssertionError("no subprocess")), \
                patch.object(route.subprocess, "check_output", side_effect=AssertionError("no subprocess")):
            return retention.retain(self.export, self.output, self.identity, self.pair,
                                    business_originals=True, diagnostic_business_originals=True, **options)

    def remove_calls(self, label="macos"):
        name = "targets/" + label + "/lane-0/inert_fixture_00/original-business-calls.json"
        (self.export / name).unlink()
        return name

    def assert_incomplete(self, result):
        self.assertEqual(result["status"], "INCOMPLETE")
        self.assertFalse(result["business_originals_complete"])
        self.assertFalse(result["producer_qualification_accepted"])
        self.assertFalse(result["target_execution_qualified"])
        self.assertFalse(result["diagnostic_business_originals"]["required_originals_repaired"])
        self.assertFalse(result["diagnostic_business_originals"]["qualification_accepted"])

    def test_diagnostics_require_boolean_explicit_business_selection_before_write(self):
        for selected in (None, 1, "yes"):
            with self.subTest(selected=selected), self.assertRaisesRegex(RuntimeError, "explicit business-original diagnostics"):
                retention.retain(self.export, self.output, self.identity, self.pair,
                                 business_originals=True, diagnostic_business_originals=selected)
            self.assertFalse(self.output.exists())
        with self.assertRaisesRegex(RuntimeError, "explicit business-original diagnostics"):
            retention.retain(self.export, self.output, self.identity, self.pair, diagnostic_business_originals=True)
        self.assertFalse(self.output.exists())

    def test_default_failure_has_no_diagnostic_paths_keys_or_reads(self):
        self.remove_calls()
        with patch.object(route, "ordinary", wraps=route.ordinary) as reads:
            result = BusinessOriginalControls.run_business(self)
        self.assertNotIn("diagnostic_business_originals", result)
        self.assertNotIn("total_reserved_bytes", result)
        self.assertFalse((self.output / "business-diagnostics").exists())
        _, _, _, directory = self.selection()
        self.assertNotIn(self.export / (directory + "binding.json"), {item.args[0] for item in reads.call_args_list})
        self.assertEqual(result["status"], "INCOMPLETE")

    def test_complete_business_originals_are_not_copied_again(self):
        with patch.object(route, "create", wraps=route.create) as creates:
            result = self.run_diagnostics()
        self.assertEqual(result["status"], "ORIGINALS_RETAINED")
        self.assertTrue(result["business_originals_complete"])
        diagnostics = result["diagnostic_business_originals"]
        self.assertEqual(diagnostics["files"], {})
        self.assertEqual(diagnostics["retained_bytes"], 0)
        self.assertEqual(diagnostics["reserved_bytes"], 0)
        self.assertEqual({row["status"] for row in diagnostics["targets"].values()}, {"NOT_NEEDED"})
        self.assertFalse(any("business-diagnostics" in item.args[0].parts for item in creates.call_args_list))
        self.assertFalse((self.output / "business-diagnostics").exists())

    def test_missing_calls_retain_independent_siblings_without_reading_dependents(self):
        missing = self.remove_calls()
        with patch.object(route, "ordinary", wraps=route.ordinary) as reads:
            result = self.run_diagnostics()
        self.assert_incomplete(result)
        self.assertEqual(result["files"][missing]["state"], "missing")
        diagnostics = result["diagnostic_business_originals"]
        self.assertEqual(len(diagnostics["files"]), 275)
        self.assertEqual(diagnostics["retained_files"], 265)
        self.assertEqual(diagnostics["files"][missing]["state"], "missing")
        observed_reads = {item.args[0] for item in reads.call_args_list}
        for role in ("import", "core_admission", "emit"):
            _, _, selected, directory = self.selection(role)
            for leaf, reason in (("request.stdin.bin", "OriginalCallUnavailable"),
                                 ("process-request.json", "OriginalStdinUnavailable"),
                                 (selected["owner_id"] + ".stdout", "OriginalCallUnavailable")):
                self.assertEqual(diagnostics["files"][directory + leaf]["reason"], reason)
                self.assertNotIn(self.export / (directory + leaf), observed_reads)
                self.assertFalse((self.output / "business-diagnostics" / (directory + leaf)).exists())
            for leaf in ("owner-record.json", "binding.json", "terminal-observation.json",
                         selected["owner_id"] + ".json", selected["owner_id"] + ".stderr"):
                row = diagnostics["files"][directory + leaf]
                self.assertEqual(row["state"], "retained")
                self.assertEqual((self.output / row["destination"]).read_bytes(), (self.export / (directory + leaf)).read_bytes())
        self.assertFalse((self.output / missing).exists())
        self.assertEqual(diagnostics["targets"]["android"]["status"], "NOT_NEEDED")

    def test_missing_stdin_keeps_original_failure_and_never_fabricates_process_input(self):
        _, _, selected, directory = self.selection()
        missing = directory + "request.stdin.bin"
        (self.export / missing).unlink()
        with patch.object(route, "ordinary", wraps=route.ordinary) as reads, \
                patch.object(route, "create", wraps=route.create) as creates:
            result = self.run_diagnostics()
        self.assert_incomplete(result)
        diagnostics = result["diagnostic_business_originals"]
        self.assertEqual(result["files"][missing]["state"], "missing")
        self.assertEqual(diagnostics["files"][missing]["state"], "missing")
        self.assertEqual(diagnostics["files"][directory + "process-request.json"]["reason"], "OriginalStdinUnavailable")
        self.assertNotIn(self.export / (directory + "process-request.json"), {item.args[0] for item in reads.call_args_list})
        self.assertEqual(diagnostics["files"][directory + selected["owner_id"] + ".stdout"]["state"], "retained")
        reused = {name for name, row in diagnostics["files"].items() if row["state"] == "already_retained"}
        self.assertEqual(len(reused), 12)
        destinations = {item.args[0] for item in creates.call_args_list}
        for name in reused:
            self.assertNotIn(self.output / "business-diagnostics" / name, destinations)
        self.assertFalse((self.output / "business-diagnostics" / missing).exists())

    def test_missing_process_preserves_later_streams_without_reconstructing_original(self):
        _, _, selected, directory = self.selection()
        missing = directory + "process-request.json"
        (self.export / missing).unlink()
        result = self.run_diagnostics()
        self.assert_incomplete(result)
        diagnostics = result["diagnostic_business_originals"]
        self.assertEqual(result["files"][missing]["state"], "missing")
        self.assertEqual(diagnostics["files"][missing]["state"], "missing")
        for suffix in (".json", ".stdout", ".stderr"):
            self.assertEqual(diagnostics["files"][directory + selected["owner_id"] + suffix]["state"], "retained")
        self.assertFalse((self.output / "business-diagnostics" / missing).exists())

    def test_private_environment_and_unknown_process_fields_remain_excluded(self):
        for index, mutation in enumerate(("environment", "unknown_field")):
            if index:
                self.setUp()
            with self.subTest(mutation=mutation):
                _, _, _, directory = self.selection()
                name = directory + "process-request.json"
                value = route.document((self.export / name).read_bytes())
                if mutation == "environment":
                    value["env"]["PRIVATE_UNRELATED_KEY"] = "inert-sensitive-marker"
                else:
                    value["private_unknown"] = "inert-sensitive-marker"
                self.repin("process-request.json", value, "process_request_sha256")
                result = self.run_diagnostics()
                self.assert_incomplete(result)
                self.assertEqual(result["files"][name]["state"], "unavailable")
                self.assertEqual(result["diagnostic_business_originals"]["files"][name]["state"], "unavailable")
                self.assertFalse((self.output / name).exists())
                self.assertFalse((self.output / "business-diagnostics" / name).exists())
                self.assertNotIn(b"inert-sensitive-marker", route.wire(result))

    def test_missing_stream_capture_never_reads_dependent_streams(self):
        _, _, selected, directory = self.selection()
        missing = directory + selected["owner_id"] + ".json"
        (self.export / missing).unlink()
        with patch.object(route, "ordinary", wraps=route.ordinary) as reads:
            result = self.run_diagnostics()
        self.assert_incomplete(result)
        diagnostics = result["diagnostic_business_originals"]
        for suffix in (".stdout", ".stderr"):
            name = directory + selected["owner_id"] + suffix
            self.assertEqual(diagnostics["files"][name]["reason"], "OriginalStreamCaptureUnavailable")
            self.assertNotIn(self.export / name, {item.args[0] for item in reads.call_args_list})
            self.assertFalse((self.output / "business-diagnostics" / name).exists())

    def test_partial_or_unbound_capture_cannot_select_diagnostic_business_files(self):
        for index, mutation in enumerate(("missing_index", "capture_digest", "missing_lane")):
            if index:
                self.setUp()
            with self.subTest(mutation=mutation):
                if mutation == "missing_index":
                    (self.export / "targets/macos/original-owner-inventory/terminals.json").unlink()
                elif mutation == "capture_digest":
                    capture, _, _, _ = self.selection()
                    capture["request_sha256"] = "0" * 64
                    self.put_capture("macos", capture)
                else:
                    (self.export / "targets/macos/lane-2/capture.json").unlink()
                with patch.object(route, "ordinary", wraps=route.ordinary) as reads:
                    result = self.run_diagnostics()
                self.assert_incomplete(result)
                diagnostics = result["diagnostic_business_originals"]
                self.assertEqual(diagnostics["targets"]["macos"]["status"], "UNAVAILABLE")
                self.assertEqual(diagnostics["files"], {})
                self.assertFalse(any(str(item.args[0]).startswith(str(self.export / "targets/macos/lane-0/inert_fixture_00"))
                                     for item in reads.call_args_list))

    def test_cross_lane_unknown_owner_and_noninteger_lane_cannot_select_diagnostics(self):
        for index, mutation in enumerate(("cross_lane", "unknown_owner", "bool_lane")):
            if index:
                self.setUp()
            with self.subTest(mutation=mutation):
                capture, row, selected, _ = self.selection()
                if mutation == "unknown_owner":
                    selected["owner_id"] = "unindexed-owner"
                    self.put_capture("macos", capture)
                else:
                    terminals = self.terminal_index()
                    next(item for item in terminals if item["owner_id"] == selected["owner_id"])["controller_lane"] = 1 if mutation == "cross_lane" else True
                    self.bind_terminal_index(terminals)
                with patch.object(route, "ordinary", wraps=route.ordinary) as reads:
                    result = self.run_diagnostics()
                self.assert_incomplete(result)
                self.assertEqual(result["diagnostic_business_originals"]["targets"]["macos"]["status"], "UNAVAILABLE")
                self.assertEqual(result["diagnostic_business_originals"]["files"], {})
                self.assertFalse(any(str(item.args[0]).startswith(str(self.export / "targets/macos/lane-0/inert_fixture_00"))
                                     for item in reads.call_args_list))

    def test_diagnostics_use_the_already_bound_index_and_never_select_flat_decoys(self):
        missing = self.remove_calls()
        _, row, selected, directory = self.selection()
        index_path = self.export / "targets/macos/original-owner-inventory/terminals.json"
        changed, reads = False, []
        ordinary = route.ordinary
        def original(path, **kwargs):
            nonlocal changed
            reads.append(path)
            if path == self.export / missing and not changed:
                changed = True
                value = route.document(index_path.read_bytes())
                for terminal in value:
                    if terminal["owner_id"] == selected["owner_id"]:
                        terminal["controller_lane"] = 2
                index_path.write_bytes(route.wire(value))
            return ordinary(path, **kwargs)
        decoy = "targets/macos/" + row["name"] + "/admission-worker/binding.json"
        self.put(decoy, {"private_decoy": True})
        with patch.object(route, "ordinary", side_effect=original):
            result = self.run_diagnostics()
        self.assert_incomplete(result)
        self.assertTrue(changed)
        self.assertEqual(reads.count(index_path), 1)
        self.assertNotIn(self.export / decoy, reads)
        self.assertEqual(result["diagnostic_business_originals"]["files"][directory + "binding.json"]["state"], "retained")

    def test_diagnostic_symlink_hardlink_fifo_and_middle_link_are_refused(self):
        for index, kind in enumerate(("symlink", "hardlink", "fifo", "middle_link")):
            if index:
                self.setUp()
            with self.subTest(kind=kind):
                self.remove_calls()
                _, _, _, directory = self.selection()
                name = directory + "binding.json"
                path = self.export / name
                if kind == "middle_link":
                    target = self.root / "external-diagnostic-directory"
                    os.replace(path.parent, target)
                    path.parent.symlink_to(target, target_is_directory=True)
                else:
                    external = self.root / "external-original"
                    external.write_bytes(path.read_bytes())
                    external.chmod(0o600)
                    path.unlink()
                    if kind == "symlink":
                        path.symlink_to(external)
                    elif kind == "hardlink":
                        os.link(external, path)
                    else:
                        os.mkfifo(path, 0o600)
                with patch.object(retention.os, "open", wraps=os.open) as opening:
                    result = self.run_diagnostics()
                self.assert_incomplete(result)
                self.assertEqual(result["diagnostic_business_originals"]["files"][name]["state"], "unavailable")
                self.assertNotIn(path, {item.args[0] for item in opening.call_args_list})
                self.assertFalse((self.output / "business-diagnostics" / name).exists())

    def test_original_business_file_bound_is_not_truncated_or_relaxed(self):
        for index, excess in enumerate((0, 1)):
            if index:
                self.setUp()
            with self.subTest(excess=excess):
                _, _, _, directory = self.selection()
                missing = directory + "process-request.json"
                (self.export / missing).unlink()
                call_name = "targets/macos/lane-0/inert_fixture_00/original-business-calls.json"
                body = (self.export / call_name).read_bytes()
                padded = body + b" " * (retention.BUSINESS_BYTES + excess - len(body))
                self.put(call_name, padded)
                result = self.run_diagnostics()
                self.assert_incomplete(result)
                row = result["diagnostic_business_originals"]["files"][call_name]
                if excess:
                    self.assertEqual(row["state"], "unavailable")
                    self.assertFalse((self.output / call_name).exists())
                    self.assertFalse((self.output / "business-diagnostics" / call_name).exists())
                else:
                    self.assertEqual(row["state"], "already_retained")
                    self.assertEqual((self.output / call_name).read_bytes(), padded)

    def test_diagnostic_publication_consumes_the_same_exact_remaining_budget(self):
        for index, allowance_delta in enumerate((0, -1)):
            if index:
                self.setUp()
            with self.subTest(allowance_delta=allowance_delta):
                self.remove_calls()
                _, _, _, directory = self.selection("import")
                first = directory + "owner-record.json"
                first_size = (self.export / first).stat().st_size
                created_bytes, admitted_cap = 0, None
                create, diagnose = route.create, retention.retain_failed_business_diagnostics
                def tracking_create(path, raw):
                    nonlocal created_bytes
                    result = create(path, raw)
                    if path.name != "retention.json":
                        created_bytes += len(raw)
                    return result
                def bounded_diagnostics(*args, **kwargs):
                    nonlocal admitted_cap
                    if admitted_cap is None:
                        admitted_cap = created_bytes + first_size + allowance_delta
                        retention.TOTAL_BYTES = admitted_cap
                    return diagnose(*args, **kwargs)
                with patch.object(retention, "TOTAL_BYTES", retention.TOTAL_BYTES), \
                        patch.object(route, "create", side_effect=tracking_create), \
                        patch.object(retention, "retain_failed_business_diagnostics", side_effect=bounded_diagnostics):
                    result = self.run_diagnostics()
                self.assert_incomplete(result)
                self.assertIsNotNone(admitted_cap)
                self.assertLessEqual(result["total_reserved_bytes"], admitted_cap)
                self.assertLessEqual(created_bytes, admitted_cap)
                row = result["diagnostic_business_originals"]["files"][first]
                self.assertEqual(row["state"], "retained" if allowance_delta == 0 else "unavailable")
                if allowance_delta:
                    self.assertFalse((self.output / "business-diagnostics" / first).exists())

    def test_unknown_or_unconfirmed_terminal_cannot_admit_diagnostic_siblings(self):
        for index, change in enumerate(({"state": "unknown"}, {"exit_code": False},
                                        {"terminal_publication_confirmed": False}, {"output_durable": False})):
            if index:
                self.setUp()
            with self.subTest(change=change):
                self.remove_calls()
                _, _, selected, _ = self.selection()
                terminals = self.terminal_index()
                next(row for row in terminals if row["owner_id"] == selected["owner_id"])["status"].update(change)
                self.bind_terminal_index(terminals)
                result = self.run_diagnostics()
                self.assert_incomplete(result)
                self.assertEqual(result["diagnostic_business_originals"]["files"], {})
                self.assertEqual(result["diagnostic_business_originals"]["targets"]["macos"]["status"], "UNAVAILABLE")
                self.assertFalse((self.output / "business-diagnostics").exists())

    def test_failed_publication_keeps_reservation_and_unknown_effect_without_success(self):
        self.remove_calls()
        _, _, _, directory = self.selection("import")
        first = directory + "owner-record.json"
        destination = self.output / "business-diagnostics" / first
        create = route.create
        def changed_readback(path, raw):
            result = create(path, raw)
            if path == destination:
                path.write_bytes(b"X" * len(raw))
            return result
        with patch.object(route, "create", side_effect=changed_readback):
            result = self.run_diagnostics()
        self.assert_incomplete(result)
        diagnostics = result["diagnostic_business_originals"]
        row = diagnostics["files"][first]
        self.assertEqual(row["state"], "unavailable")
        self.assertTrue(row["publication_effect_unknown"])
        self.assertEqual(row["reserved_bytes"], (self.export / first).stat().st_size)
        self.assertEqual(diagnostics["reserved_bytes"] - diagnostics["retained_bytes"], row["reserved_bytes"])
        self.assertNotIn("sha256", row)

    def test_two_complete_failed_targets_have_at_most_exact_550_selected_files(self):
        missing = {self.remove_calls(label) for label in ("macos", "android")}
        result = self.run_diagnostics()
        self.assert_incomplete(result)
        diagnostics = result["diagnostic_business_originals"]
        self.assertEqual(retention.BUSINESS_DIAGNOSTIC_FILES, 550)
        self.assertEqual(len(diagnostics["files"]), 550)
        self.assertEqual(diagnostics["retained_files"], 530)
        self.assertEqual({name for name, row in diagnostics["files"].items() if row["state"] == "missing"}, missing)
        self.assertTrue(all(row["status"] == "DIAGNOSTIC_ONLY" for row in diagnostics["targets"].values()))
        self.assertEqual(result["total_retained_bytes"], result["retained_bytes"] + diagnostics["retained_bytes"])
        self.assertLessEqual(result["total_reserved_bytes"], retention.TOTAL_BYTES)

    def test_cli_opt_in_keeps_original_required_failure_exit_and_no_extra_profile(self):
        source = self.root / "source-before.json"
        source.write_bytes(route.wire(self.pair))
        argv = ["--source-before", str(source), "--export-output", str(self.export), "--output", str(self.output),
                "--business-originals", "--diagnostic-business-originals", "--require-complete"]
        with patch.object(route, "run_identity", return_value=self.identity), \
                patch.object(retention, "retain", return_value={"status": "INCOMPLETE", "retained_files": 0, "retained_bytes": 0}) as retained, \
                patch("builtins.print"):
            self.assertEqual(retention.main(argv), 1)
        self.assertEqual(retained.call_args.kwargs, {"business_originals": True, "diagnostic_business_originals": True})

    def test_workflow_explicit_opt_in_uses_existing_capture_output_without_glob(self):
        workflow = (PATH.parents[1] / ".github/workflows/hia-arm64-retained-subjects.yml").read_text()
        self.assertEqual(workflow.count("--diagnostic-business-originals"), 1)
        before, block = workflow.split("      - name: Retain full original public captures and indexed HIA owners\n", 1)
        block, after = block.split("      - name: Bind the complete published bundle", 1)
        self.assertIn("--diagnostic-business-originals", block)
        self.assertIn("--business-originals", block)
        self.assertIn('required+=(--require-complete)', block)
        self.assertNotIn("--diagnostic-business-originals", before + after)
        self.assertNotIn("hia-arm-export/targets/**", workflow)
        self.assertIn("${{ runner.temp }}/hia-arm-original-captures", workflow)


if __name__ == "__main__":
    unittest.main()
