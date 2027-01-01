#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Metadata-only optional phase custody; never an SSH, Worker or ARM execution."""
import ast
from copy import deepcopy
import importlib.util
import json
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


def load(name, filename):
    path = Path(__file__).with_name(filename)
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(path.read_bytes(), str(path), "exec"), module.__dict__)
    return module


route = load("runtime_phase_route_controls", "hia_arm64_github_qualification.py")
export = load("runtime_phase_export_controls", "hia_arm64_subject_export.py")


def event(sequence=1, call=1, parent=0, phase="pool_roundtrip", kind="start", elapsed="10", duration=None, dropped=0):
    return dict(schema="hepta.runtime.observation-phase-timing.v1", sequence=sequence, call=call,
        parent=parent, phase=phase, event=kind, elapsed_ns=elapsed, duration_ns=duration, dropped=dropped)


def stop(sequence=3, elapsed="30", dropped=0, reason="observer_closed"):
    return dict(schema="hepta.runtime.observation-phase-timing.v1", sequence=sequence,
        event="stopped", reason=reason, elapsed_ns=elapsed, dropped=dropped)


def wire(rows):
    return b"".join((json.dumps(row, separators=(",", ":")) + "\n").encode() for row in rows)


def complete():
    return [event(), event(sequence=2, kind="returned", elapsed="20", duration="10"), stop()]


class PhaseSummaryControls(unittest.TestCase):
    def test_complete_intervals_never_grant_business_success(self):
        result = route.summarize_runtime_phase_timing(wire(complete()))
        self.assertEqual(result["state"], "observed")
        self.assertTrue(result["complete_observation"])
        self.assertEqual(result["returned_calls"], 1)
        self.assertEqual(result["worker_internal_timing"], "unknown")
        for field in ("returned_implies_business_success", "nested_durations_are_disjoint",
                      "producer_qualification_accepted", "processes_started_or_signalled"):
            self.assertIs(result[field], False)

    def test_abandonment_and_unclosed_intervals_stay_unknown(self):
        cases = ([event()], [event(), event(sequence=2, kind="abandoned", elapsed="20", duration="10"), stop()],
                 complete()[:-1])
        for rows in cases:
            with self.subTest(rows=rows):
                result = route.summarize_runtime_phase_timing(wire(rows))
                self.assertEqual(result["state"], "observed")
                self.assertFalse(result["complete_observation"])
                self.assertEqual(result["incomplete_outcomes"], "unknown")

    def test_every_truncated_final_record_preserves_earlier_closed_intervals(self):
        first = wire(complete()[:-1])
        final = wire(complete()[-1:])
        for length in range(len(final)):
            with self.subTest(length=length):
                result = route.summarize_runtime_phase_timing(first + final[:length])
                self.assertEqual(result["returned_calls"], 1)
                self.assertFalse(result["complete_observation"])
                self.assertEqual(result["incomplete_trailing_bytes"], length)

    def test_dropped_sequence_and_contention_are_explicit(self):
        rows = [event(), event(sequence=4, kind="returned", elapsed="20", duration="10", dropped=2),
                stop(sequence=5, dropped=2)]
        result = route.summarize_runtime_phase_timing(wire(rows))
        self.assertTrue(result["loss_observed"])
        self.assertFalse(result["complete_observation"])
        rows = [event(sequence=2, call=2, parent=1, dropped=1), stop(sequence=3, dropped=1)]
        self.assertTrue(route.summarize_runtime_phase_timing(wire(rows))["missing_parent_observed"])

    def test_lost_start_does_not_turn_end_into_measured_success(self):
        rows = [event(sequence=2, kind="returned", elapsed="20", duration="10", dropped=1),
                stop(sequence=3, dropped=1)]
        result = route.summarize_runtime_phase_timing(wire(rows))
        self.assertEqual(result["returned_calls"], 0)
        self.assertEqual(result["phases"]["pool_roundtrip"]["unmatched_ends"], 1)
        self.assertFalse(result["complete_observation"])

    def test_nested_intervals_may_outlive_abandoned_parent(self):
        rows = [event(), event(sequence=2, call=2, parent=1, phase="pool_ssh_capture_and_reap", elapsed="12"),
                event(sequence=3, kind="abandoned", elapsed="15", duration="5"),
                event(sequence=4, call=2, parent=1, phase="pool_ssh_capture_and_reap", kind="returned", elapsed="20", duration="8"),
                stop(sequence=5)]
        result = route.summarize_runtime_phase_timing(wire(rows))
        self.assertEqual(result["state"], "observed")
        self.assertFalse(result["complete_observation"])
        self.assertEqual(result["abandoned_calls"], 1)

    def test_closed_field_type_order_identity_and_duration_refusals(self):
        mutations = [(0, "sequence", True), (0, "sequence", 0), (0, "call", False), (0, "parent", 1),
                     (0, "phase", "request-key"), (0, "dropped", -1), (0, "duration_ns", "0"),
                     (0, "elapsed_ns", "01"), (0, "elapsed_ns", str(1 << 64)),
                     (1, "sequence", 1), (1, "elapsed_ns", "9"), (1, "duration_ns", "11"),
                     (1, "phase", "profile_full_file_reads"), (1, "event", "completed"),
                     (2, "reason", "success"), (2, "dropped", False)]
        for index, key, value in mutations:
            rows = complete(); rows[index][key] = value
            with self.subTest(index=index, key=key, value=value):
                self.assertEqual(route.summarize_runtime_phase_timing(wire(rows))["state"], "invalid")
        for extra in ("arguments", "environment", "path", "stdout", "status", "error"):
            rows = complete(); rows[0][extra] = "must-not-be-admitted"
            with self.subTest(extra=extra):
                self.assertEqual(route.summarize_runtime_phase_timing(wire(rows))["state"], "invalid")

    def test_unknown_parent_replay_and_post_stop_are_refused(self):
        skipped_call = complete()
        skipped_call[0]["call"] = skipped_call[1]["call"] = 2
        repeated_lost_end = [event(sequence=2, kind="returned", elapsed="20", duration="10", dropped=1),
                             event(sequence=3, kind="returned", elapsed="30", duration="20", dropped=1)]
        cases = ([event(call=2, parent=1)], complete() + [event(sequence=4, call=2)],
                 complete()[:-1] + [event(sequence=3, call=1)],
                 [event(sequence=1, kind="returned", duration="0")], skipped_call, repeated_lost_end)
        for rows in cases:
            with self.subTest(rows=rows):
                self.assertEqual(route.summarize_runtime_phase_timing(wire(rows))["state"], "invalid")

    def test_invalid_json_and_duplicate_keys_stay_invalid(self):
        for raw in (b"{\"schema\":0,\"schema\":1}\n", b"[]\n", b"{\"n\":NaN}\n", b"\xff\n"):
            with self.subTest(raw=raw):
                self.assertEqual(route.summarize_runtime_phase_timing(raw)["state"], "invalid")

    def test_bounded_limits_and_empty_observations(self):
        self.assertEqual(route.summarize_runtime_phase_timing(b"")["state"], "unknown")
        self.assertEqual(route.summarize_runtime_phase_timing(b"x" * (route.RUNTIME_PHASE_BYTES + 1))["state"], "unavailable")
        self.assertEqual(route.summarize_runtime_phase_timing(b"{}\n" * (route.RUNTIME_PHASE_EVENTS + 1))["state"], "unavailable")
        for reason in ("event_limit", "byte_limit"):
            rows = complete(); rows[-1]["reason"] = reason
            result = route.summarize_runtime_phase_timing(wire(rows))
            self.assertFalse(result["complete_observation"])
            self.assertEqual(result["stopped_reason"], reason)

    def test_original_clock_fields_cannot_be_boolean_or_float(self):
        for field in ("elapsed_ns", "duration_ns"):
            for value in (True, False, 0, 0.0, -0.0, "-0", "+1", "1.0"):
                rows = complete(); rows[1][field] = value
                with self.subTest(field=field, value=value):
                    self.assertEqual(route.summarize_runtime_phase_timing(wire(rows))["state"], "invalid")


class ExplicitDiagnosticSelectionControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.lane = self.root / "lane-0"; self.lane.mkdir(mode=0o700)
        self.path = self.lane / "runtime-phase-initial.jsonl"
        self.env = {"PATH": "/original/private/bin", "ORIGINAL": "unchanged"}

    def invoke(self, path, observation=None):
        return export.runtime_invocation(Path("/original/runtime"), self.root,
            self.root / "config.json", {"hosts": {"loopback": {"ssh_target": "original"}}},
            self.env, observation, phase_timing_path=path)

    def test_default_command_and_explicit_diagnostic_command(self):
        args, environment = self.invoke(None)
        self.assertEqual(args, ["/original/runtime", "mcp", "--path", str(self.root), "--runtime-config", str(self.root / "config.json")])
        self.assertIs(environment, self.env)
        with patch.object(export, "check_observation_transport", return_value=(["--runtime-observation-pool-profile", "/original/profile"], self.env)) as checked:
            actual, environment = self.invoke(self.path, {})
        self.assertEqual(actual, args + ["--runtime-observation-pool-profile", "/original/profile",
                                        "--runtime-observation-phase-timing", str(self.path)])
        self.assertIs(environment, self.env)
        checked.assert_called_once()
        self.assertFalse(self.path.exists())

    def test_direct_arbitrary_and_changed_output_paths_are_refused(self):
        with self.assertRaises(RuntimeError): self.invoke(self.path)
        with patch.object(export, "check_observation_transport", return_value=([], self.env)):
            for path in (str(self.path), Path("relative.jsonl"), self.root / "other.jsonl", self.lane / "arbitrary.jsonl"):
                with self.subTest(path=path), self.assertRaises(RuntimeError): self.invoke(path, {})
            self.path.write_bytes(b"original")
            with self.assertRaises(RuntimeError): self.invoke(self.path, {})
            self.assertEqual(self.path.read_bytes(), b"original")
            self.path.unlink(); self.lane.chmod(0o777)
            with self.assertRaises(RuntimeError): self.invoke(self.path, {})
            self.lane.chmod(0o700)

    def test_original_budgets_lanes_and_progress_are_unmodified(self):
        self.assertEqual((export.QUALIFICATION_SECONDS, export.CLEANUP_SECONDS, export.LANES), (180, 3, 3))
        self.assertEqual(route.WHOLE_SECONDS, 90)
        self.assertEqual(route.DIAGNOSTIC_FILE_BYTES, 1 << 20)
        self.assertEqual((route.RUNTIME_PHASE_BYTES, route.RUNTIME_PHASE_EVENTS), (2 << 20, 8192))
        self.assertEqual(len(route.RUNTIME_PHASE_FILES), 12)
        self.assertEqual(len(set(route.RUNTIME_PHASE_FILES)), 12)
        self.assertTrue(all(name.startswith("targets/") and "lane-" in name for name in route.RUNTIME_PHASE_FILES))

    def test_optional_source_request_flag_is_typed_and_only_two_original_opens(self):
        tree = ast.parse(Path(export.__file__).read_bytes())
        producer = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "produce_target")
        prefix = []
        for node in producer.body:
            if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "deadline_ns" for t in node.targets): break
            prefix.append(node)
        # Execute the actual admission prefix. It stops before imports, source reads, or any Worker operation.
        definition = ast.FunctionDef(name="admit", args=ast.arguments(posonlyargs=[], args=[ast.arg(arg="argv")], kwonlyargs=[], kw_defaults=[], defaults=[]), body=prefix, decorator_list=[])
        namespace = dict(export.__dict__)
        namespace["sys"] = SimpleNamespace(flags=SimpleNamespace(isolated=1), dont_write_bytecode=True)
        namespace["read_original"] = lambda path: b"actual request bytes"
        namespace["digest"] = lambda raw: "a" * 64
        exec(compile(ast.fix_missing_locations(ast.Module(body=[definition], type_ignores=[])), "original-admission-prefix", "exec"), namespace)
        required = {"schema", "runtime", "runtime_source", "hepta", "sources", "runtime_binary_sha256", "qualification_sources", "output", "private", "bundle", "config_path", "config_sha256", "source_manifest_sha256", "preparation_path", "preparation_sha256", "selection", "installation", "cold_report", "cold_report_sha256"}
        request = dict.fromkeys(required); request["schema"] = export.REQUEST_SCHEMA
        for value in (None, True, False, 0, 1, "true", {}):
            row = dict(request)
            if value is not None: row["runtime_phase_timing"] = value
            namespace["document"] = lambda raw, row=row: row
            if value is None or type(value) is bool:
                namespace["admit"](["--request", "/inert", "--request-sha256", "a" * 64])
            else:
                with self.assertRaises(RuntimeError): namespace["admit"](["--request", "/inert", "--request-sha256", "a" * 64])

    def test_failed_or_truncated_diagnostics_are_copied_without_granting_qualification(self):
        source = self.root / "producer"; source.mkdir(mode=0o700)
        name = route.RUNTIME_PHASE_FILES[0]
        path = source / name; path.parent.mkdir(parents=True)
        raw = wire(complete()[:-1]) + b'{"unfinished"'
        path.write_bytes(raw)
        identity = {"runtime_commit": "a" * 40, "hepta_commit": route.HEPTA_SOURCE}
        pair = {"schema": "hepta.runtime.arm64-github-source-pair.v1", "sources": {
            "runtime": {"commit": identity["runtime_commit"]}, "hepta": {"commit": identity["hepta_commit"]}}}
        output = self.root / "retained"
        result = route.retain_producer_diagnostics(source, output, identity, pair)
        self.assertEqual((output / name).read_bytes(), raw)
        self.assertFalse(result["runtime_phases"][name]["complete_observation"])
        self.assertFalse(result["producer_qualification_accepted"])
        self.assertEqual(result["runtime_phases"][route.RUNTIME_PHASE_FILES[-1]]["state"], "missing")
        self.assertEqual(result["runtime_phases"][route.RUNTIME_PHASE_FILES[-1]]["worker_internal_timing"], "unknown")


if __name__ == "__main__":
    unittest.main(verbosity=2)
