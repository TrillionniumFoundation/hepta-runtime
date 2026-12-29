#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Boundary controls for failure evidence and narrowly bounded recovery."""
import copy
import importlib.util
from pathlib import Path
import unittest

path = Path(__file__).with_name("hia_cross_host_failure_recovery.py")
spec = importlib.util.spec_from_file_location("failure_recovery_controls", path)
recovery = importlib.util.module_from_spec(spec)
exec(compile(path.read_bytes(), str(path), "exec"), recovery.__dict__)
failure = recovery.failure


class FailureControls(unittest.TestCase):
    def terminal(self, mode):
        return {"job_id": "original", "state": mode, "exit_code": 2 if mode == "failed" else -15,
            "terminal_publication_protocol": 1, "terminal_publication_confirmed": True,
            "output_complete": True, "output_durable": True, "timed_out": mode == "timed_out",
            "cancelled": mode == "cancelled", "launch_nonce": "a" * 32,
            "log_bytes": {key: {"seen": 0, "stored": 0} for key in ("stdout", "stderr")},
            "log_synced": {"stdout": True, "stderr": True},
            "log_truncated": {"stdout": False, "stderr": False},
            "log_errors": {"stdout": None, "stderr": None}}

    def test_no_success_or_different_failure_can_replace_the_original_outcome(self):
        for mode in failure.MODES:
            original = self.terminal(mode)
            failure.failure_terminal(original, "original", mode)
            for field, value in (("job_id", "replacement"), ("state", "succeeded"),
                    ("timed_out", not original["timed_out"]), ("cancelled", not original["cancelled"]),
                    ("exit_code", True), ("launch_nonce", "")):
                changed = copy.deepcopy(original); changed[field] = value
                with self.subTest(mode=mode, field=field), self.assertRaises(ValueError):
                    failure.failure_terminal(changed, "original", mode)

    def test_incomplete_or_unsynced_failure_evidence_is_not_a_pass(self):
        original = self.terminal("timed_out")
        for field in ("output_complete", "output_durable", "terminal_publication_confirmed"):
            changed = copy.deepcopy(original); changed[field] = False
            with self.subTest(field=field), self.assertRaises(ValueError):
                failure.failure_terminal(changed, "original", "timed_out")
        for field, value in (("log_synced", False), ("log_truncated", True), ("log_errors", "lost bytes")):
            changed = copy.deepcopy(original); changed[field]["stdout"] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                failure.failure_terminal(changed, "original", "timed_out")
        changed = copy.deepcopy(original); changed["log_bytes"]["stderr"]["seen"] = 1
        with self.assertRaises(ValueError): failure.failure_terminal(changed, "original", "timed_out")

    def evidence(self):
        prior = {"schema": failure.SCHEMA, "status": "INCOMPLETE", "mode": "timed_out",
            "scope": {"worker_timeout_seconds": 4}, "sessions": [{"exit_code": 0, "unconsumed_bytes": 0}]}
        request = {"phase": "intent", "sequence": 1, "tool": "hia_describe", "arguments": {"section": "manifest"}}
        response = {**request, "phase": "response", "response": {"status": "unknown",
            "error": {"code": "HIA_WORKER_TERMINATED", "retry_action": "observe_original"}}}
        return prior, [request, response]

    def test_recovery_cannot_reinterpret_an_unfinished_or_mutating_request(self):
        prior, rows = self.evidence()
        self.assertEqual(recovery.original_call(prior, rows), rows[1])
        for changed in (rows[:1], rows + [rows[0]], [rows[0], {**rows[1], "phase": "error"}],
                        [rows[0], {**rows[1], "tool": "hia_artifact"}]):
            with self.assertRaises(ValueError): recovery.original_call(prior, changed)

    def test_recovery_requires_original_completed_session_and_unchanged_scope(self):
        prior, rows = self.evidence()
        for field, value in (("status", "PASSED"), ("mode", "cancelled"), ("lock_acquired", {}),
                ("scope", {"worker_timeout_seconds": 120}), ("sessions", [{"exit_code": -9, "unconsumed_bytes": 0}])):
            changed = {**prior, field: value}
            with self.subTest(field=field), self.assertRaises(ValueError): recovery.original_call(changed, rows)

    def held(self, mode):
        timeout = 4 if mode == "timed_out" else 120
        pins = {key: "1" * 64 for key in recovery.gate.PIN_FIELDS}
        worker = {"host": "worker", "timeout_seconds": timeout, **pins}
        identity = {"host": "worker", "job_id": "original"}
        tool, fields = "hia_describe", {"section": "manifest", "observation_key": "example:held"}
        first = {"operation": identity, "status": "accepted", "request_id": "request"}
        live = {"state": "running", "job_id": "original"}
        terminal = self.terminal(mode)
        unknown = {**first, "status": "unknown", "error": {
            "code": "HIA_WORKER_TERMINATED", "retry_action": "observe_original"}}
        status = {"tool": "process_status", "arguments": identity, "phase": "owner_response"}
        rpc = {"request": {"method": "tools/call", "id": 4, "params": {
            "name": "process_status", "arguments": identity}}, "response": {"id": 4, "result": {
                "isError": True, "content": [{"type": "text", "text":
                "remote helper on worker failed with 255\nstdout:\n\nstderr:\nConnection closed by worker port 22\n"}]}}}
        session = {"exit_code": 0, "unconsumed_bytes": 0}
        prior = {"schema": failure.SCHEMA, "status": "INCOMPLETE", "mode": mode,
                 "sessions": [session, {**session, "protocol": [rpc]}], "scope": {"worker_timeout_seconds": timeout},
                 "lock_acquired": {"phase": "locked"}, "lock_release": {"observation": {"phase": "released"}},
                 "error": {"type": "ValueError", "message": "generic MCP call was refused"},
                 "actual_installation": pins, "live_before_failure": live, "response": unknown,
                 "original_request": {"tool": tool, "arguments": fields, "first_response": first}}
        rows = [{"phase": "original_request_intent", "tool": tool, "arguments": fields},
                {"phase": "original_response", "response": first}, {**status, "response": live}]
        if mode == "cancelled":
            cancellation = {"job_id": "original", "atomic_identity": True, "automatic_retry": False,
                            "result": "stop_requested"}
            request = {"tool": "process_cancel", "arguments": {**identity, "grace_seconds": 1}}
            prior["cancellation"] = cancellation
            rows.extend([{**request, "phase": "owner_intent"},
                         {**request, "phase": "owner_response", "response": cancellation}])
        rows.extend([{"phase": "terminal_domain_response", "response": unknown},
                     {**status, "response": terminal}, {**status, "response": terminal},
                     {"phase": "restart_recovered", "response": unknown},
                     {**status, "response": terminal}, {**status, "phase": "owner_intent"}])
        return prior, rows, worker

    def test_held_recovery_needs_original_observations_and_disconnected_status(self):
        for mode in ("cancelled", "timed_out"):
            prior, rows, worker = self.held(mode)
            call, terminal = recovery.interrupted_failure(prior, rows, worker)
            self.assertEqual(call["response"], prior["response"])
            self.assertEqual(terminal, self.terminal(mode))
            for changed in (rows[:-1], rows[1:], rows[:-3] + rows[-2:], rows[:3] + [rows[3]] + rows[3:],
                            rows[:-2] + [{**rows[-2], "response": {**terminal, "launch_nonce": "b" * 32}}, rows[-1]]):
                with self.subTest(mode=mode), self.assertRaises(ValueError):
                    recovery.interrupted_failure(prior, changed, worker)
            for changes in ({"timeout_seconds": 8}, {"host": "other"}, {"catalog_sha256": "2" * 64}):
                with self.subTest(mode=mode, changes=changes), self.assertRaises(ValueError):
                    recovery.interrupted_failure(prior, rows, {**worker, **changes})
            prior["sessions"][1]["protocol"][0]["response"]["id"] = 5
            with self.assertRaises(ValueError):
                recovery.interrupted_failure(prior, rows, worker)

    def test_timeout_cannot_be_relabelled_as_cancellation_or_repeated(self):
        prior, rows, worker = self.held("cancelled")
        for changed in (rows[:3] + rows[5:], rows[:3] + rows[3:5] + rows[3:]):
            with self.assertRaises(ValueError):
                recovery.interrupted_failure(prior, changed, worker)
        prior["cancellation"]["automatic_retry"] = True
        with self.assertRaises(ValueError):
            recovery.interrupted_failure(prior, rows, worker)
        prior, rows, worker = self.held("timed_out")
        prior["cancellation"] = {}
        with self.assertRaises(ValueError):
            recovery.interrupted_failure(prior, rows, worker)


if __name__ == "__main__":
    unittest.main()
