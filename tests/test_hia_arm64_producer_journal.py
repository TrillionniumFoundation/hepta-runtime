#!/usr/bin/env python3
# Copyright 2027 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Original journal controls; no native or Worker execution."""
from copy import deepcopy
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

PATH = Path(__file__).with_name("test_hia_arm64_github_qualification.py")
SPEC = importlib.util.spec_from_file_location("original_arm_metadata_controls", PATH)
_original = importlib.util.module_from_spec(SPEC)
exec(compile(PATH.read_bytes(), str(PATH), "exec"), _original.__dict__)
route, pair = _original.route, _original.pair


class ProducerJournalProjectionControls(unittest.TestCase):
    """Synthetic custody/parser controls, never retained producer qualification."""

    SECRET = "synthetic-journal-credential-payload-must-not-be-published"

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.serial = 0
        self.identity = {"repository": route.REPOSITORY, "run_id": "7", "run_attempt": "1",
                         "runtime_commit": "a" * 40, "hepta_commit": route.HEPTA_SOURCE}

    def calls(self, *, sequence=1, tool="hia_read"):
        arguments = {"synthetic_payload": self.SECRET}
        return [
            {"phase": "intent", "sequence": sequence, "tool": tool, "arguments": arguments},
            {"phase": "response", "sequence": sequence, "tool": tool, "arguments": arguments,
             "response": {"status": "completed", "payload": self.SECRET}, "elapsed_ns": "1234567"},
        ]

    def observations(self):
        arguments = {"synthetic_payload": self.SECRET}
        deadline = "123456789"
        original = {"host": "loopback", "job_id": "original-control",
                    "request_sha256": "b" * 64, "launch_nonce": "c" * 32}
        return [
            {"phase": "original_unknown", "tool": "hia_emit", "arguments": arguments,
             "response": {"status": "unknown", "payload": self.SECRET}, "deadline_monotonic_ns": deadline},
            {"phase": "intent", "tool": "process_status", "arguments": {"payload": self.SECRET},
             "deadline_monotonic_ns": deadline},
            {"phase": "response", "tool": "process_status", "response": {"payload": self.SECRET}},
            {"phase": "intent", "tool": "process_observe_hia", "arguments": {"payload": self.SECRET},
             "deadline_monotonic_ns": deadline},
            {"phase": "response", "tool": "process_observe_hia", "response": {"payload": self.SECRET}},
            {"phase": "original_observed", "tool": "hia_emit", "arguments": arguments,
             "original": original, "response": {"status": "completed", "payload": self.SECRET},
             "deadline_monotonic_ns": deadline},
        ]

    def raw(self, records):
        return b"".join(route.wire(row) for row in records)

    def project(self, raw, *, kind="calls", mode=None):
        self.serial += 1
        export = self.root / ("export-" + str(self.serial))
        output = self.root / ("output-" + str(self.serial))
        export.mkdir(mode=0o700)
        filename = "calls.jsonl" if kind == "calls" else "original-observations.jsonl"
        name = "targets/macos/lane-0/" + filename
        source = export / name
        route.create(source, raw)
        if mode is not None:
            mode(source, export)
        before = source.lstat()
        with patch.object(route, "ordinary", wraps=route.ordinary) as reader, \
                patch.object(route.subprocess, "run", side_effect=AssertionError("no process launch")), \
                patch.object(route.subprocess, "check_output", side_effect=AssertionError("no command")), \
                patch.object(route.subprocess, "Popen", side_effect=AssertionError("no child")):
            report = route.retain_producer_diagnostics(export, output, self.identity, pair())
        observed = report["journal_observations"][name]
        projected = (route.document((output / observed["projection"]["path"]).read_bytes())
                     if "projection" in observed else None)
        self.assertEqual(sum(call.args[0] == source for call in reader.call_args_list), 1)
        self.assertFalse((output / name).exists())
        self.assertFalse(report["producer_qualification_accepted"])
        self.assertFalse(observed["complete_172_request_inventory_confirmed"])
        self.assertFalse(report["private_state_or_request_environments_read"])
        self.assertNotIn(self.SECRET.encode(), b"".join(
            path.read_bytes() for path in output.rglob("*") if path.is_file()))
        after = source.lstat()
        self.assertEqual((before.st_ino, before.st_mtime_ns, before.st_ctime_ns),
                         (after.st_ino, after.st_mtime_ns, after.st_ctime_ns))
        return report, observed, projected, output

    def test_original_call_payloads_are_excluded_while_timings_are_projected(self):
        records = self.calls()
        records.extend([
            {"phase": "owner_intent", "tool": "process_read", "arguments": {"payload": self.SECRET}},
            {"phase": "owner_response", "tool": "process_read", "result": {"payload": self.SECRET}},
        ])
        records.extend(self.calls(sequence=2, tool="hia_emit"))
        raw = self.raw(records)
        report, observed, projected, _ = self.project(raw)
        self.assertEqual(report["maximum_files"], len(route.DIAGNOSTIC_FILES) + 2 * 512)
        self.assertEqual(report["maximum_journal_projections"], 12)
        self.assertEqual(report["retained_files"], 0)
        self.assertEqual(observed["source_bytes"], len(raw))
        self.assertEqual(observed["source_sha256"], route.digest(raw))
        self.assertEqual(observed["state"], "observed")
        self.assertTrue(observed["complete_stream"])
        self.assertNotIn("events", observed)
        self.assertEqual(projected["phase_counts"], {
            "intent": 2, "response": 2, "owner_intent": 1, "owner_response": 1})
        self.assertEqual(projected["tool_durations"], {
            "hia_read": {"calls": 1, "elapsed_ns": "1234567"},
            "hia_emit": {"calls": 1, "elapsed_ns": "1234567"}})
        self.assertEqual(projected["events"][-1]["sequence"], 2)
        self.assertFalse(projected["original_journal_retained"])
        self.assertFalse(projected["request_payloads_retained"])

    def test_truncated_tail_is_hashed_but_never_parsed_or_copied(self):
        prefix = self.raw(self.calls())
        tail = b'{"arguments":"' + self.SECRET.encode()
        _, observed, projected, _ = self.project(prefix + tail)
        self.assertEqual(observed["state"], "incomplete")
        self.assertFalse(observed["complete_stream"])
        self.assertEqual(observed["complete_record_bytes"], len(prefix))
        self.assertEqual(observed["incomplete_trailing_bytes"], len(tail))
        self.assertEqual(observed["source_sha256"], route.digest(prefix + tail))
        self.assertEqual(projected["complete_records"], 2)

    def test_unanswered_intent_and_recorded_error_do_not_become_complete(self):
        intent, response = self.calls()
        error = {key: value for key, value in response.items() if key != "response"}
        error.update(phase="error", outcome="unknown", error_type="RuntimeError", error=self.SECRET)
        for records in ([intent], [intent, error]):
            with self.subTest(records=len(records)):
                _, observed, projected, _ = self.project(self.raw(records))
                self.assertEqual(observed["state"], "incomplete")
                self.assertFalse(observed["complete_stream"])
                self.assertFalse(projected["complete_172_request_inventory_confirmed"])
        self.assertEqual(projected["events"][-1]["status"], "unknown")

    def test_gap_duplicate_reorder_and_changed_binding_are_invalid(self):
        first = self.calls()
        wrong_tool = deepcopy(first)
        wrong_tool[1]["tool"] = "hia_emit"
        wrong_body = deepcopy(first)
        wrong_body[1]["arguments"] = {"changed": True}
        for records in (first + self.calls(sequence=3), first + self.calls(sequence=1),
                        [first[1], first[0]], wrong_tool, wrong_body):
            with self.subTest(records=records):
                _, observed, projected, output = self.project(self.raw(records))
                self.assertEqual(observed["state"], "invalid")
                self.assertFalse(observed["complete_stream"])
                self.assertIsNone(projected)
                self.assertEqual(route.inventory(output), {"diagnostics.json"})

    def test_malformed_unknown_or_extra_shapes_never_echo_the_original(self):
        malformed = [
            b"not-json-" + self.SECRET.encode() + b"\n",
            b'{"phase":"intent","phase":"response"}\n',
            b'{"phase":NaN}\n',
            self.raw([{"phase": self.SECRET, "tool": "hia_read"}]),
            self.raw([dict(self.calls()[0], extra=self.SECRET)]),
            self.raw([dict(self.calls()[0], tool=self.SECRET)]),
        ]
        for raw in malformed:
            with self.subTest(size=len(raw)):
                _, observed, projected, _ = self.project(raw)
                self.assertEqual(observed["state"], "invalid")
                self.assertIsNone(projected)

    def test_clock_boolean_negative_and_overflow_are_refused(self):
        for elapsed in (True, -1, "01", "-1", "18446744073709551616", "1" * 21):
            records = self.calls()
            records[1]["elapsed_ns"] = elapsed
            with self.subTest(elapsed=elapsed):
                _, observed, _, _ = self.project(self.raw(records))
                self.assertEqual(observed["state"], "invalid")

    def test_original_observation_order_and_payload_exclusion(self):
        raw = self.raw(self.observations())
        _, observed, projected, _ = self.project(raw, kind="observations")
        self.assertEqual(observed["state"], "observed")
        self.assertTrue(observed["complete_stream"])
        self.assertEqual(projected["phase_counts"], {
            "original_unknown": 1, "intent": 2, "response": 2, "original_observed": 1})
        self.assertEqual(projected["tool_durations"], {})
        self.assertEqual(projected["events"][-1]["status"], "completed")

    def test_observation_gap_replacement_and_unknown_rpc_are_invalid(self):
        rows = self.observations()
        changed_deadline = deepcopy(rows)
        changed_deadline[1]["deadline_monotonic_ns"] = "123456790"
        changed_body = deepcopy(rows)
        changed_body[-1]["arguments"] = {"changed": True}
        changed_identity = deepcopy(rows)
        changed_identity[-1]["original"]["launch_nonce"] = "bad"
        for records in ([rows[2]], [rows[0], rows[3]], [rows[0], rows[0]],
                        changed_deadline, changed_body, changed_identity, rows + [rows[-1]]):
            with self.subTest(length=len(records)):
                _, observed, projected, _ = self.project(self.raw(records), kind="observations")
                self.assertEqual(observed["state"], "invalid")
                self.assertIsNone(projected)

    def test_pending_original_observation_and_rpc_error_stay_incomplete(self):
        rows = self.observations()
        error = {"phase": "error", "tool": "process_status",
                 "error_type": "RuntimeError", "error": self.SECRET}
        for records in (rows[:1], rows[:3], rows[:2] + [error]):
            with self.subTest(length=len(records)):
                _, observed, projected, _ = self.project(self.raw(records), kind="observations")
                self.assertEqual(observed["state"], "incomplete")
                self.assertFalse(observed["complete_stream"])
                self.assertFalse(projected["producer_qualification_accepted"])

    def test_empty_journal_is_not_a_complete_request_inventory(self):
        for kind in ("calls", "observations"):
            _, observed, projected, _ = self.project(b"", kind=kind)
            self.assertEqual(observed["state"], "empty")
            self.assertEqual(projected["complete_records"], 0)
            self.assertFalse(projected["complete_172_request_inventory_confirmed"])

    def test_byte_record_and_projection_bounds_do_not_publish_partial_files(self):
        with patch.object(route, "JOURNAL_FILE_BYTES", 16):
            _, observed, projected, output = self.project(b"x" * 17)
            self.assertEqual(observed["state"], "unavailable")
            self.assertIsNone(projected)
            self.assertEqual(route.inventory(output), {"diagnostics.json"})
        with patch.object(route, "JOURNAL_EVENTS", 1):
            _, observed, projected, _ = self.project(self.raw(self.calls()))
            self.assertEqual(observed["reason"], "journal_event_bound")
            self.assertIsNone(projected)
        with patch.object(route, "JOURNAL_PROJECTION_BYTES", 16):
            _, observed, projected, output = self.project(self.raw(self.calls()))
            self.assertEqual(observed["reason"], "projection_byte_bound")
            self.assertIsNone(projected)
            self.assertEqual(route.inventory(output), {"diagnostics.json"})

    def test_journal_symlink_hardlink_and_writable_modes_are_unavailable(self):
        def change(kind):
            def apply(path, export):
                raw = path.read_bytes()
                path.unlink()
                other = export / "unselected-original"
                route.create(other, raw)
                if kind == "symlink":
                    path.symlink_to(other)
                elif kind == "hardlink":
                    os.link(other, path)
                else:
                    route.create(path, raw)
                    path.chmod(0o666)
            return apply
        for kind in ("symlink", "hardlink", "writable"):
            with self.subTest(kind=kind):
                _, observed, projected, output = self.project(self.raw(self.calls()), mode=change(kind))
                self.assertEqual(observed["state"], "unavailable")
                self.assertIsNone(projected)
                self.assertEqual(route.inventory(output), {"diagnostics.json"})

    def test_unparsed_tail_keeps_only_identity_and_an_incomplete_boundary(self):
        raw = self.SECRET.encode()
        _, observed, projected, output = self.project(raw)
        self.assertEqual(observed["state"], "incomplete")
        self.assertEqual(observed["source_sha256"], route.digest(raw))
        self.assertEqual(observed["complete_record_bytes"], 0)
        self.assertEqual(observed["incomplete_trailing_bytes"], len(raw))
        self.assertFalse(observed["complete_stream"])
        self.assertIsNone(projected)
        self.assertEqual(route.inventory(output), {"diagnostics.json"})

    def test_changed_journal_read_has_no_retry_or_projection(self):
        original = route.ordinary
        seen = []
        def changed(path, **kwargs):
            if str(path).endswith("/targets/macos/lane-0/calls.jsonl"):
                seen.append(path)
                raise RuntimeError(self.SECRET)
            return original(path, **kwargs)
        with patch.object(route, "ordinary", side_effect=changed):
            _, observed, projected, output = self.project(self.raw(self.calls()))
        self.assertEqual(len(seen), 1)
        self.assertEqual(observed["state"], "unavailable")
        self.assertIsNone(projected)
        self.assertEqual(route.inventory(output), {"diagnostics.json"})


if __name__ == "__main__":
    unittest.main()
