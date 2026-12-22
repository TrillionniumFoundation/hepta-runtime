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
