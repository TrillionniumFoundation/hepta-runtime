#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Inert process/retention controls; no HIA, SSH, Runtime or native execution."""
from copy import deepcopy
from contextlib import contextmanager
import ast
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "scripts/hia_module_mcp_capture.py"
spec = importlib.util.spec_from_file_location("module_capture_controls", SOURCE)
cap = importlib.util.module_from_spec(spec)
exec(compile(SOURCE.read_bytes(), str(SOURCE), "exec"), cap.__dict__)


class CaptureControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hia-capture-controls-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.evidence = self.root / "evidence"
        self.evidence.mkdir(mode=0o700)
        self.hepta = self.root / "hepta"
        self.observer = self.hepta / cap.OBSERVER
        self.observer.parent.mkdir(parents=True)
        self.observer.write_bytes(b"# inert source fixture, never executed\n")

    def arguments(self, kind="module"):
        values = {
            "runtime": str(self.root / "runtime-inert"),
            "runtime-source": str(self.root / "runtime-source-inert"),
            "expected-runtime-source": "a" * 40,
            "hepta": str(self.hepta), "expected-hepta-source": "b" * 40,
            "manifest": str(self.root / "manifest-inert.json"),
            "expected-manifest-sha256": "c" * 64,
            "expected-word-object-sha256": "d" * 64, "expected-word-object-bytes": "7",
            "expected-complete-object-sha256": "e" * 64, "expected-complete-object-bytes": "13",
            "worker-profile": cap.PROFILES[kind],
            "environment-profile": "github-disposable-ssh-v1",
            "output": str(self.evidence / (kind + "-mcp")),
        }
        return [item for key, value in values.items() for item in ("--" + key, value)] + ["--allow-disposable-sshd"]

    def write(self, path, value):
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.write_bytes(value if isinstance(value, bytes) else cap.wire(value))
        path.chmod(0o600)
        return path

    def fixture(self, kind="module", *, with_output=True):
        arguments = self.arguments(kind)
        selected, output, values, command = cap.original_command(self.observer, arguments)
        record = {"schema": cap.SCHEMA, "profile": selected,
            "phase": "prepared_for_same_pid_exec", "boot_id": cap.boot_id(),
            "process": cap.proc_identity(os.getpid()), "command": command,
            "command_sha256": cap.sha(cap.wire(command)), "output": str(output),
            "source_commits": {"runtime": values["expected-runtime-source"],
                               "hepta": values["expected-hepta-source"]}}
        owner = self.write(self.evidence / (kind + "-mcp-controller.json"), record)
        self.write(self.evidence / (kind + "-mcp.log"), b"inert observer transcript\n")
        if with_output:
            worker = {"source_control_fixture": True, "no_product_execution": True}
            stdout = cap.wire(worker)
            ident = "fixture-original-job"
            index = {"job_id": ident, "streams": {
                "stdout": {"path": ident + ".stdout", "retained_bytes": len(stdout), "sha256": cap.sha(stdout)},
                "stderr": {"path": ident + ".stderr", "retained_bytes": 0, "sha256": cap.sha(b"")}}}
            self.write(output / "owner-fixture" / (ident + ".json"), index)
            self.write(output / "owner-fixture" / (ident + ".stdout"), stdout)
            self.write(output / "owner-fixture" / (ident + ".stderr"), b"")
            self.write(output / "report.json", {"status": "STARTED", "owner_observations": {
                "fixture": {"owner": {"id": ident}, "capture": index, "worker": worker}}})
        return output, owner, record

    def capture_fixture(self):
        with patch.object(cap, "writer_exit", return_value={
                "confirmed_exited": True, "observation": "inert_control_fixture"}):
            return cap.capture(self.evidence)

    def test_all_four_original_commands_preserve_argument_bytes_and_order(self):
        for kind in cap.PROFILES:
            args = self.arguments(kind)
            selected, output, values, command = cap.original_command(self.observer, args)
            with self.subTest(kind=kind):
                self.assertEqual(selected, kind)
                self.assertEqual(command, [cap.sys.executable, "-I", "-B", str(self.observer), *args])
                self.assertEqual(set(values), cap.OPTIONS)
                self.assertEqual(output, self.evidence / (kind + "-mcp"))

    def test_duplicate_missing_unknown_or_changed_authority_is_refused(self):
        original = self.arguments()
        cases = [original + ["--runtime", "different"], original[:-1],
                 original + ["--timeout", "999"], original + ["--allow-disposable-sshd"]]
        for option, replacement in (("--worker-profile", "other"),
                ("--environment-profile", "existing-dev-ssh-v1"),
                ("--expected-hepta-source", "main"),
                ("--expected-manifest-sha256", "0" * 63),
                ("--expected-word-object-bytes", "-1")):
            changed = original.copy()
            changed[changed.index(option) + 1] = replacement
            cases.append(changed)
        for case in cases:
            with self.subTest(case=case), self.assertRaises(ValueError):
                cap.original_command(self.observer, case)

    def test_observer_and_new_output_are_bound_to_the_exact_selected_paths(self):
        alternate = self.write(self.root / "other.py", b"# never executed\n")
        with self.assertRaisesRegex(ValueError, "selected exact"):
            cap.original_command(alternate, self.arguments())
        self.fixture()
        with self.assertRaisesRegex(ValueError, "new original"):
            cap.original_command(self.observer, self.arguments())

    def test_same_pid_exec_receipt_and_exact_argv_are_written_without_popen_or_tee(self):
        args = self.arguments()
        real_uid = os.geteuid()
        directory = cap.canonical_directory
        def opened(path):
            # Only the nonroot admission is mocked. File operations remain real.
            with patch.object(cap.os, "geteuid", return_value=real_uid):
                return directory(path)
        with patch.object(cap.sys, "flags", SimpleNamespace(isolated=1, optimize=0)), \
                patch.object(cap.sys, "dont_write_bytecode", True), \
                patch.object(cap.os, "geteuid", return_value=1000), \
                patch.object(cap, "canonical_directory", side_effect=opened), \
                patch.dict(cap.os.environ, {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted"}), \
                patch.object(cap.os, "dup2") as dup, \
                patch.object(cap.os, "execve", side_effect=RuntimeError("inert exec boundary")) as execute:
            with self.assertRaisesRegex(RuntimeError, "inert exec boundary"):
                cap.direct_exec(self.observer, args)
        record = cap.document((self.evidence / "module-mcp-controller.json").read_bytes())
        self.assertEqual(record["process"]["pid"], os.getpid())
        self.assertEqual(record["command"], [cap.sys.executable, "-I", "-B", str(self.observer), *args])
        self.assertEqual(execute.call_args.args[1], record["command"])
        self.assertEqual(record["command_sha256"], cap.sha(cap.wire(record["command"])))
        self.assertEqual(dup.call_count, 2)
        self.assertEqual(stat.S_IMODE((self.evidence / "module-mcp-controller.json").stat().st_mode), 0o400)
        names = {node.func.attr for node in ast.walk(legacy_capture_scope(ast.parse(SOURCE.read_bytes())))
                 if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)}
        self.assertNotIn("Popen", names)
        self.assertNotIn("kill", names)
        self.assertNotIn("killpg", names)

    def test_live_original_pid_is_refused_without_signal_or_wait(self):
        _, _, record = self.fixture(with_output=False)
        with self.assertRaisesRegex(ValueError, "still alive"):
            cap.writer_exit(record)

    def test_exit_absence_and_pid_reuse_remain_bound_to_original_birth(self):
        _, _, record = self.fixture(with_output=False)
        with patch.object(cap, "proc_identity", side_effect=FileNotFoundError):
            self.assertEqual(cap.writer_exit(record)["observation"], "original_proc_absent")
        reused = {**record["process"], "start_ticks": record["process"]["start_ticks"] + 1}
        with patch.object(cap, "proc_identity", return_value=reused):
            self.assertEqual(cap.writer_exit(record)["observation"], "pid_reused_after_original_exit")
        for value in (True, 0, -1):
            bad = deepcopy(record)
            bad["process"]["start_ticks"] = value
            with self.subTest(value=value), self.assertRaises(ValueError):
                cap.writer_exit(bad)

    def test_foreign_boot_or_uid_cannot_authorize_snapshot(self):
        _, _, record = self.fixture(with_output=False)
        for key, value in (("boot_id", "0" * 36), ("schema", "other")):
            with self.subTest(key=key), self.assertRaises(ValueError):
                cap.writer_exit({**record, key: value})
        changed = deepcopy(record)
        changed["process"]["uid"] += 1
        with self.assertRaises(ValueError):
            cap.writer_exit(changed)

    def test_complete_snapshot_binds_original_report_streams_log_and_copy_bytes(self):
        output, _, _ = self.fixture()
        original = {p.relative_to(output).as_posix(): p.read_bytes()
                    for p in output.rglob("*") if p.is_file()}
        result = self.capture_fixture()
        self.assertEqual(result["status"], "CAPTURED")
        self.assertFalse(result["product_qualification_granted"])
        self.assertEqual(result["processes_signalled"], 0)
        entry = result["profiles"]["module"]
        self.assertEqual(entry["report"]["status"], "STARTED")
        self.assertEqual(entry["original_owner_observations_joined"], 1)
        frozen = self.evidence / "mcp-capture/module-mcp"
        for name, raw in original.items():
            self.assertEqual((frozen / name).read_bytes(), raw)
            self.assertEqual(stat.S_IMODE((frozen / name).stat().st_mode), 0o400)
        self.assertEqual(entry["report"]["sha256"], cap.sha((frozen / "report.json").read_bytes()))
        self.assertEqual((frozen / "module-mcp.log").read_bytes(), b"inert observer transcript\n")

    def test_missing_referenced_original_retains_incomplete_bytes_but_not_outcome_input(self):
        output, _, _ = self.fixture()
        missing = output / "owner-fixture/fixture-original-job.stdout"
        missing.unlink()
        raw = (output / "report.json").read_bytes()
        result = self.capture_fixture()
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(result["profiles"]["module"]["status"], "INCOMPLETE_REFERENCES")
        self.assertFalse((self.evidence / "mcp-capture/module-mcp").exists())
        self.assertEqual((self.evidence / "mcp-incomplete/module-mcp/report.json").read_bytes(), raw)
        self.assertIn("FileNotFoundError", result["profiles"]["module"]["reference_error"]["type"])

    def test_missing_original_index_is_retained_as_incomplete_not_reconstructed(self):
        output, _, _ = self.fixture()
        (output / "owner-fixture/fixture-original-job.json").unlink()
        result = self.capture_fixture()
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(result["profiles"]["module"]["status"], "INCOMPLETE_REFERENCES")
        snapshot = self.evidence / "mcp-incomplete/module-mcp"
        self.assertFalse((snapshot / "owner-fixture/fixture-original-job.json").exists())
        self.assertTrue((snapshot / "owner-fixture/fixture-original-job.stdout").is_file())
        self.assertFalse((self.evidence / "mcp-capture/module-mcp").exists())

    def test_missing_report_keeps_the_original_outcome_hold_after_stable_capture(self):
        output, _, _ = self.fixture()
        (output / "report.json").unlink()
        result = self.capture_fixture()
        self.assertEqual(result["profiles"]["module"]["status"], "CAPTURED")
        source = ROOT / "scripts/hia_current_module_core_ci.py"
        spec = importlib.util.spec_from_file_location("original_outcome_capture_control", source)
        original = importlib.util.module_from_spec(spec)
        exec(compile(source.read_bytes(), str(source), "exec"), original.__dict__)
        outcome = original.mcp_outcome("module", self.evidence / "mcp-capture/module-mcp/report.json",
            {name: "success" for name in original.required_stages("module")}, "a" * 40, "b" * 40)
        self.assertEqual(outcome["status"], "HOLD")
        self.assertFalse(outcome["runtime_mcp_qualified"])
        self.assertEqual(outcome["mcp_report_read_error"]["type"], "FileNotFoundError")

    def test_stream_digest_or_embedded_worker_drift_cannot_reach_outcome_path(self):
        output, _, _ = self.fixture()
        report = cap.document((output / "report.json").read_bytes())
        report["owner_observations"]["fixture"]["worker"] = {"different": True}
        self.write(output / "report.json", report)
        result = self.capture_fixture()
        self.assertEqual(result["status"], "HOLD")
        self.assertFalse((self.evidence / "mcp-capture/module-mcp").exists())
        self.assertIn("Worker report differs", result["profiles"]["module"]["reference_error"]["message"])

    def test_changed_stream_and_unsafe_stream_basename_are_independently_rejected(self):
        output, _, _ = self.fixture()
        original = cap.document((output / "report.json").read_bytes())
        stream = output / "owner-fixture/fixture-original-job.stdout"
        raw = stream.read_bytes()
        stream.write_bytes(b"different bytes")
        with self.assertRaisesRegex(ValueError, "stream does not join"):
            cap.references(output, original)
        stream.write_bytes(raw)
        changed = deepcopy(original)
        changed_row = changed["owner_observations"]["fixture"]
        changed_row["capture"]["streams"]["stdout"]["path"] = "../foreign.stdout"
        self.write(output / "owner-fixture/fixture-original-job.json", changed_row["capture"])
        with self.assertRaisesRegex(ValueError, "stream basename"):
            cap.references(output, changed)

    def test_worker_boolean_or_float_cannot_alias_an_integer_in_report_json(self):
        output, _, _ = self.fixture()
        for actual in (True, 1.0):
            report = cap.document((output / "report.json").read_bytes())
            row = report["owner_observations"]["fixture"]
            raw = cap.wire({"value": actual})
            row["worker"] = {"value": 1}
            row["capture"]["streams"]["stdout"].update(retained_bytes=len(raw), sha256=cap.sha(raw))
            self.write(output / "owner-fixture/fixture-original-job.stdout", raw)
            self.write(output / "owner-fixture/fixture-original-job.json", row["capture"])
            with self.subTest(actual=actual), self.assertRaisesRegex(ValueError, "Worker report differs"):
                cap.references(output, report)

    def test_capture_index_boolean_and_integer_are_different_original_json(self):
        output, _, _ = self.fixture()
        report = cap.document((output / "report.json").read_bytes())
        capture = report["owner_observations"]["fixture"]["capture"]
        capture["inert_fixture_field"] = 1
        self.write(output / "owner-fixture/fixture-original-job.json", {**capture, "inert_fixture_field": True})
        with self.assertRaisesRegex(ValueError, "capture index does not join"):
            cap.references(output, report)

    def test_retained_stream_bytes_reject_boolean_float_negative_and_oversize(self):
        output, _, _ = self.fixture()
        for invalid in (False, 0.0, -1, (64 << 20) + 1):
            report = cap.document((output / "report.json").read_bytes())
            capture = report["owner_observations"]["fixture"]["capture"]
            capture["streams"]["stderr"]["retained_bytes"] = invalid
            self.write(output / "owner-fixture/fixture-original-job.json", capture)
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, "stream byte count"):
                cap.references(output, report)

    def test_missing_empty_or_partial_pass_owner_map_keeps_original_outcome_hold(self):
        source = ROOT / "scripts/hia_current_module_core_ci.py"
        spec = importlib.util.spec_from_file_location("original_capture_map_outcome", source)
        original = importlib.util.module_from_spec(spec)
        exec(compile(source.read_bytes(), str(source), "exec"), original.__dict__)
        outcomes = {name: "success" for name in original.required_stages("module")}
        for omission in ("absent", "empty", "only_one"):
            self.evidence = self.root / omission
            self.evidence.mkdir(mode=0o700)
            output, _, _ = self.fixture()
            report = cap.document((output / "report.json").read_bytes())
            report.update(schema="hepta.runtime.current-v9-module-mcp.v1", status="PASS",
                checks={"inert_fixture_no_product_execution": True}, cleanup_errors=[],
                scope={"selected_profile": cap.PROFILES["module"], "object_only": True,
                       "generated_object_invocations": 0, "production_deployed": False},
                sources={"runtime": {"commit": "a" * 40}, "hepta": {"commit": "b" * 40}})
            if omission == "absent":
                report.pop("owner_observations")
            elif omission == "empty":
                report["owner_observations"] = {}
            self.write(output / "report.json", report)
            before = original.mcp_outcome("module", output / "report.json", outcomes, "a" * 40, "b" * 40)
            self.assertTrue(before["mcp_report_passed"])
            retained = self.capture_fixture()
            after = original.mcp_outcome("module", self.evidence / "mcp-capture/module-mcp/report.json",
                                         outcomes, "a" * 40, "b" * 40)
            with self.subTest(omission=omission):
                self.assertEqual(retained["status"], "HOLD")
                self.assertEqual(retained["profiles"]["module"]["status"], "INCOMPLETE_REFERENCES")
                self.assertEqual(after["status"], "HOLD")
                self.assertFalse(after["runtime_mcp_qualified"])
                self.assertTrue((self.evidence / "mcp-incomplete/module-mcp/report.json").is_file())

    def test_complete_original_owner_label_map_joins_every_fixture_file(self):
        output, _, _ = self.fixture()
        template = cap.document((output / "report.json").read_bytes())["owner_observations"]["fixture"]
        rows = {}
        for number, label in enumerate(sorted(cap.COMPLETE_OWNER_LABELS)):
            row = deepcopy(template)
            ident = "inert-owner-" + str(number)
            row["owner"]["id"] = row["capture"]["job_id"] = ident
            for stream, raw in (("stdout", cap.wire(row["worker"])), ("stderr", b"")):
                row["capture"]["streams"][stream]["path"] = ident + "." + stream
                self.write(output / ("owner-" + label) / (ident + "." + stream), raw)
            self.write(output / ("owner-" + label) / (ident + ".json"), row["capture"])
            rows[label] = row
        self.assertEqual(len(rows), 23)
        self.assertEqual(cap.references(output, {"status": "PASS", "owner_observations": rows}), 23)
        with self.assertRaisesRegex(ValueError, "every original"):
            cap.references(output, {"status": "PASS", "owner_observations": {**rows, "extra": template}})

    def test_started_report_may_have_explicit_empty_owners_without_granting_pass(self):
        output, _, _ = self.fixture()
        self.write(output / "report.json", {"status": "STARTED", "owner_observations": {}})
        result = self.capture_fixture()
        self.assertEqual(result["profiles"]["module"]["status"], "CAPTURED")
        self.assertEqual(result["profiles"]["module"]["report"]["status"], "STARTED")
        self.assertEqual(result["profiles"]["module"]["original_owner_observations_joined"], 0)
        self.assertFalse(result["product_qualification_granted"])

    def test_stable_malformed_report_is_preserved_without_becoming_an_outcome_input(self):
        output, _, _ = self.fixture()
        self.write(output / "report.json", ["not a report object"])
        result = self.capture_fixture()
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(result["profiles"]["module"]["status"], "INCOMPLETE_REFERENCES")
        raw = (self.evidence / "mcp-incomplete/module-mcp/report.json").read_bytes()
        self.assertEqual(cap.document(raw), ["not a report object"])
        self.assertFalse((self.evidence / "mcp-capture/module-mcp/report.json").exists())

    def test_later_original_mutation_cannot_change_published_report_bytes(self):
        output, _, _ = self.fixture()
        result = self.capture_fixture()
        snapshot = self.evidence / "mcp-capture/module-mcp/report.json"
        raw = snapshot.read_bytes()
        self.write(output / "report.json", {"different later writer": True})
        self.assertEqual(snapshot.read_bytes(), raw)
        self.assertEqual(result["profiles"]["module"]["report"]["sha256"], cap.sha(raw))

    def test_live_controller_refusal_occurs_before_reading_any_public_output(self):
        self.fixture()
        with patch.object(cap, "writer_exit", side_effect=ValueError("still alive")), \
                patch.object(cap, "scan") as scanner:
            result = cap.capture(self.evidence)
        scanner.assert_not_called()
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(result["processes_signalled"], 0)

    def test_live_controller_is_not_snapshotted_and_other_independent_profile_survives(self):
        self.fixture("module")
        self.fixture("core")
        def exit_by_profile(record):
            if record["profile"] == "module":
                raise ValueError("original controller is still alive")
            return {"confirmed_exited": True, "observation": "inert control fixture"}
        with patch.object(cap, "writer_exit", side_effect=exit_by_profile):
            result = cap.capture(self.evidence)
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(result["profiles"]["module"]["status"], "HOLD")
        self.assertEqual(result["profiles"]["core"]["status"], "CAPTURED")
        self.assertFalse((self.evidence / "mcp-capture/module-mcp").exists())
        self.assertTrue((self.evidence / "mcp-capture/core-mcp/report.json").is_file())

    def test_changed_original_between_scans_is_not_published(self):
        output, _, _ = self.fixture()
        original_scan = cap.scan
        def changed(fd, destination_fd=None, prefix="", rows=None, budget=None):
            result = original_scan(fd, destination_fd, prefix, rows, budget)
            if destination_fd is not None and prefix == "":
                self.write(output / "after-controller-exit.txt", b"unexpected writer")
            return result
        with patch.object(cap, "scan", side_effect=changed):
            result = self.capture_fixture()
        self.assertEqual(result["status"], "HOLD")
        self.assertFalse((self.evidence / "mcp-capture/module-mcp").exists())
        self.assertIn("changed after", result["profiles"]["module"]["error"]["message"])

    def test_byte_identical_source_file_replacement_after_copy_is_refused(self):
        output, _, _ = self.fixture()
        original_scan = cap.scan
        target = output / "report.json"
        def changed(fd, destination_fd=None, prefix="", rows=None, budget=None):
            result = original_scan(fd, destination_fd, prefix, rows, budget)
            if destination_fd is not None and prefix == "":
                replacement = output / "replacement"
                replacement.write_bytes(target.read_bytes())
                os.replace(replacement, target)
            return result
        with patch.object(cap, "scan", side_effect=changed):
            result = self.capture_fixture()
        self.assertEqual(result["status"], "HOLD")
        self.assertFalse((self.evidence / "mcp-capture/module-mcp").exists())
        self.assertIn("changed after", result["profiles"]["module"]["error"]["message"])

    def test_file_growth_during_copy_is_rejected_before_publication(self):
        output, _, _ = self.fixture()
        target = output / "report.json"
        raw = target.read_bytes()
        original_read = cap.os.read
        changed = False
        def growing(fd, count):
            nonlocal changed
            value = original_read(fd, count)
            if not changed and os.readlink('/proc/self/fd/' + str(fd)) == str(target):
                changed = True
                target.write_bytes(raw + b" growth")
            return value
        with patch.object(cap.os, "read", side_effect=growing):
            result = self.capture_fixture()
        self.assertTrue(changed)
        self.assertEqual(result["status"], "HOLD")
        self.assertFalse((self.evidence / "mcp-capture/module-mcp").exists())
        self.assertIn("capture file grew", result["profiles"]["module"]["error"]["message"])

    def test_replaced_source_directory_after_scan_is_not_published(self):
        output, _, _ = self.fixture()
        original_scan = cap.scan
        replaced = False
        def changed(fd, destination_fd=None, prefix="", rows=None, budget=None):
            nonlocal replaced
            result = original_scan(fd, destination_fd, prefix, rows, budget)
            if destination_fd is None and prefix == "" and not replaced:
                replaced = True
                output.rename(output.with_name("original-held"))
                output.mkdir(mode=0o700)
            return result
        with patch.object(cap, "scan", side_effect=changed):
            result = self.capture_fixture()
        self.assertEqual(result["status"], "HOLD")
        self.assertIn("directory was replaced", result["profiles"]["module"]["error"]["message"])

    def test_changed_controller_log_cannot_be_published(self):
        self.fixture()
        original_read = cap.read
        count = 0
        def changed(path, maximum=64 << 20):
            nonlocal count
            raw = original_read(path, maximum)
            if Path(path).name == "module-mcp.log":
                count += 1
                if count == 1:
                    Path(path).write_bytes(b"still writing\n")
            return raw
        with patch.object(cap, "read", side_effect=changed):
            result = self.capture_fixture()
        self.assertEqual(result["status"], "HOLD")
        self.assertFalse((self.evidence / "mcp-capture/module-mcp").exists())

    def test_symlink_fifo_and_special_mode_are_rejected_without_following_or_blocking(self):
        output, _, _ = self.fixture()
        danger = output / "bad"
        for kind in ("symlink", "fifo", "setuid"):
            with self.subTest(kind=kind):
                if kind == "symlink":
                    danger.symlink_to(self.root / "outside")
                elif kind == "fifo":
                    os.mkfifo(danger, 0o600)
                else:
                    danger.write_bytes(b"not executable")
                    danger.chmod(0o4600)
                _, fd = cap.canonical_directory(output)
                try:
                    with self.assertRaisesRegex(ValueError, "bounded regular"):
                        cap.scan(fd)
                finally:
                    os.close(fd)
                    danger.unlink()

    def test_group_writable_directory_and_file_entry_byte_limits_fail_closed(self):
        output, _, _ = self.fixture()
        child = output / "open-directory"
        child.mkdir(mode=0o770)
        child.chmod(0o770)
        _, fd = cap.canonical_directory(output)
        try:
            with self.assertRaisesRegex(ValueError, "protected nonspecial"):
                cap.scan(fd)
        finally:
            os.close(fd)
        child.rmdir()
        for name, value in (("MAX_FILES", 1), ("MAX_FILE_BYTES", 1), ("MAX_TOTAL_BYTES", 1)):
            _, fd = cap.canonical_directory(output)
            try:
                with self.subTest(name=name), patch.object(cap, name, value), self.assertRaises(ValueError):
                    cap.scan(fd)
            finally:
                os.close(fd)

    def test_receipt_rebinding_or_public_output_without_owner_is_rejected(self):
        output, owner, record = self.fixture()
        record["command_sha256"] = "0" * 64
        self.write(owner, record)
        result = self.capture_fixture()
        self.assertEqual(result["status"], "HOLD")
        self.assertIn("binding differs", result["profiles"]["module"]["error"]["message"])

    def test_public_output_without_any_controller_receipt_is_refused(self):
        self.write(self.evidence / "module-mcp/report.json", {"status": "STARTED"})
        result = self.capture_fixture()
        self.assertEqual(result["status"], "HOLD")
        self.assertIn("without direct-exec ownership", result["profiles"]["module"]["error"]["message"])
        self.assertFalse((self.evidence / "mcp-capture/module-mcp").exists())

    def test_exited_controller_without_output_does_not_invent_a_report(self):
        self.fixture(with_output=False)
        result = self.capture_fixture()
        self.assertEqual(result["profiles"]["module"]["status"], "CONTROLLER_EXITED_WITHOUT_OUTPUT")
        self.assertFalse(result["product_qualification_granted"])
        self.assertFalse((self.evidence / "mcp-capture/module-mcp/report.json").exists())

    def test_existing_root_symlink_or_group_write_is_rejected_before_capture(self):
        link = self.root / "alias"
        link.symlink_to(self.evidence)
        with self.assertRaisesRegex(ValueError, "canonical"):
            cap.capture(link)
        self.evidence.chmod(0o770)
        try:
            with self.assertRaisesRegex(ValueError, "not be group/other writable"):
                cap.capture(self.evidence)
        finally:
            self.evidence.chmod(0o700)

    def test_no_controller_does_not_grant_qualification_and_previous_capture_is_never_overwritten(self):
        result = self.capture_fixture()
        self.assertEqual(result["status"], "CAPTURED")
        self.assertFalse(result["product_qualification_granted"])
        self.assertEqual({row["status"] for row in result["profiles"].values()}, {"NOT_STARTED"})
        prior = (self.evidence / "mcp-capture-result.json").read_bytes()
        with self.assertRaises(FileExistsError):
            self.capture_fixture()
        self.assertEqual((self.evidence / "mcp-capture-result.json").read_bytes(), prior)


class PrivatePythonControls(unittest.TestCase):
    # Reuse only inert fixture builders; no inherited product-like test runs.
    setUp = CaptureControls.setUp
    write = CaptureControls.write
    arguments = CaptureControls.arguments
    fixture = CaptureControls.fixture
    capture_fixture = CaptureControls.capture_fixture

    def preparation(self):
        output = self.root / "private-python"
        prefix = output / "prefix"
        (prefix / "bin").mkdir(parents=True)
        (prefix / "lib").mkdir()
        executable = prefix / "bin/python3.14"
        library = prefix / "lib/libpython3.14.so.1.0"
        executable.write_bytes(b"inert ELF-shaped input, never executed")
        library.write_bytes(b"inert shared-library-shaped input, never loaded")
        executable.chmod(0o555)
        library.chmod(0o555)
        invoked = prefix / "bin/python"
        invoked.symlink_to("python3")
        (prefix / "bin/python3").symlink_to("python3.14")
        for directory in (prefix / "bin", prefix / "lib", prefix):
            directory.chmod(0o500)
        rows = {}
        for path in (prefix, *sorted(prefix.rglob("*"))):
            info = path.lstat()
            name = str(path.relative_to(prefix)) if path != prefix else ""
            identity = cap.python_identity(info)
            if path.is_symlink():
                row = {"kind": "link", "identity": identity, "target": os.readlink(path)}
            elif path.is_dir():
                row = {"kind": "directory", "identity": identity}
            else:
                raw = path.read_bytes()
                row = {"kind": "file", "identity": identity, "bytes": len(raw), "sha256": cap.sha(raw)}
            rows[name] = row
        raw = cap.wire(rows)
        self.write(output / "private-inventory.json", raw)
        probe = {"schema": "hepta.runtime.private-python-probe.v1", "version": cap.sys.version,
            "executable": str(executable), "proc_self_exe": str(executable), "shared_libpython": 1,
            **{key: str(prefix) for key in ("prefix", "base_prefix", "exec_prefix", "base_exec_prefix")},
            "mapped_identities": {"prefix/" + name: rows[name] for name in (
                "bin/python3.14", "lib/libpython3.14.so.1.0")}}
        value = {"schema": "hepta.runtime.private-python-preparation.v1", "status": "PREPARED",
            "budget_seconds": 120, "output": str(output), "selected_executable": str(executable),
            "selected_identity": rows["bin/python3.14"], "private_probe": probe,
            "private_inventory": {"entries": len(rows), "bytes": len(raw), "sha256": cap.sha(raw)},
            "source_prefix_unchanged": True, "private_prefix_unchanged": True,
            "installed_MCP_verified": False, "production_activated": False,
            "source_control_fixture_only": True}
        preparation = self.write(output / "preparation.json", value)
        mapped = b""
        for index, path in enumerate((executable, library)):
            info = path.stat()
            mapped += (f"{index+1:x}000-{index+2:x}000 r-xp 00000000 "
                       f"{os.major(info.st_dev):02x}:{os.minor(info.st_dev):02x} "
                       f"{info.st_ino} {path}\n").encode()
        return {"path": preparation, "value": value, "prefix": prefix, "executable": executable,
                "invoked": invoked, "library": library, "rows": rows, "maps": mapped}

    def select(self, fixture, *, maps=None, proc_executable=None):
        original_resolve = Path.resolve
        def resolve(path, *args, **kwargs):
            if str(path) == "/proc/self/exe":
                return fixture["executable"] if proc_executable is None else proc_executable
            return original_resolve(path, *args, **kwargs)
        with patch.object(cap.Path, "resolve", new=resolve), \
                patch.multiple(cap.sys, executable=str(fixture["invoked"]),
                    **{key: str(fixture["prefix"]) for key in
                       ("prefix", "base_prefix", "exec_prefix", "base_exec_prefix")}), \
                patch.object(cap, "read_process_maps", return_value=fixture["maps"], side_effect=maps), \
                patch.dict(cap.os.environ, {"LD_LIBRARY_PATH": ""}, clear=True):
            return cap.private_python_selection(fixture["path"])

    def complete_prefix_fixture(self):
        fixture = self.preparation()
        selection = self.select(fixture)
        output, receipt, controller = self.fixture()
        controller["command"][0] = str(fixture["invoked"])
        controller["command_sha256"] = cap.sha(cap.wire(controller["command"]))
        controller["python"] = {"path": str(fixture["executable"]),
                                "sha256": fixture["rows"]["bin/python3.14"]["sha256"]}
        controller["python_prefix"] = selection
        self.write(receipt, controller)
        private = output.with_name(output.name + ".private")
        config = {"hia_worker": {"python_executable": str(fixture["invoked"]), "fixture_only": True},
                  "state_dir": str(private / "controller-state")}
        fresh = deepcopy(config)
        fresh["state_dir"] = str(private / "fresh-controller-state")
        for name, value in (("runtime-config.json", config), ("runtime-config-restart.json", config),
                            ("runtime-config-fresh-worker.json", fresh)):
            self.write(output / name, value)
        profile = cap.sha(json.dumps(config["hia_worker"], sort_keys=True, separators=(",", ":"),
                                    ensure_ascii=False).encode())
        report = {"schema": "hepta.runtime.current-v9-module-mcp.v1", "status": "PASS",
            "checks": {"inert_source_fixture_only": True}, "cleanup_errors": [],
            "sources": {"runtime": {"commit": "a" * 40}, "hepta": {"commit": "b" * 40}},
            "scope": {"selected_profile": cap.PROFILES["module"], "object_only": True,
                      "generated_object_invocations": 0, "production_deployed": False},
            "owner_observations": {}}
        for label in sorted(cap.COMPLETE_OWNER_LABELS):
            use_fresh = label.endswith("emission-fresh-worker")
            ident = "inert-fresh-owner" if use_fresh else "inert-original-owner"
            owner = {"id": ident, "executable": str(fixture["invoked"]), "args": ["inert-only"],
                     "request_digest": "9" * 64, "env_keys": [], "fixture_only": True}
            owner_file = Path((fresh if use_fresh else config)["state_dir"]) / "jobs" / (ident + ".json")
            self.write(owner_file, owner)
            worker = {"fixture_only": True, "profile_sha256": profile, "request_sha256": "8" * 64}
            stdout = cap.wire(worker)
            capture = {"job_id": ident, "streams": {
                "stdout": {"path": ident + ".stdout", "retained_bytes": len(stdout), "sha256": cap.sha(stdout)},
                "stderr": {"path": ident + ".stderr", "retained_bytes": 0, "sha256": cap.sha(b"")}}}
            for suffix, raw in ((".json", cap.wire(capture)), (".stdout", stdout), (".stderr", b"")):
                self.write(output / ("owner-" + label) / (ident + suffix), raw)
            report["owner_observations"][label] = {"owner": owner, "capture": capture, "worker": worker}
        self.write(output / "report.json", report)
        return fixture, output, receipt, controller, report

    def test_bound_preparation_preserves_realpath_aliases_and_controller_map_scope(self):
        fixture = self.preparation()
        selected = self.select(fixture)
        self.assertEqual(selected["invoked_executable"], str(fixture["invoked"]))
        self.assertEqual(selected["selected_executable"], str(fixture["executable"]))
        self.assertEqual([row["relative"] for row in selected["aliases"]],
                         ["bin/python", "bin/python3", "bin/python3.14"])
        self.assertEqual(set(selected["controller_actual_mappings"]),
                         {"bin/python3.14", "lib/libpython3.14.so.1.0"})
        self.assertTrue(selected["controller_actual_executable_verified"])
        for name in ("worker_proc_exe_independently_observed", "continuous_stdlib_custody", "qualification_granted"):
            self.assertIs(selected[name], False)

    def test_failed_or_typed_preparation_and_changed_inventory_are_refused(self):
        fixture = self.preparation()
        original = fixture["value"]
        for key, value in (("status", "HOLD"), ("budget_seconds", 120.0), ("budget_seconds", True),
                           ("source_prefix_unchanged", 1), ("private_prefix_unchanged", False),
                           ("installed_MCP_verified", True), ("production_activated", True)):
            self.write(fixture["path"], {**original, key: value})
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                cap.preparation_inputs(fixture["path"])
        self.write(fixture["path"], original)
        inventory = fixture["path"].parent / "private-inventory.json"
        inventory.write_bytes(inventory.read_bytes() + b" ")
        with self.assertRaisesRegex(ValueError, "inventory"):
            cap.preparation_inputs(fixture["path"])

    def test_replaced_or_modified_selected_file_is_not_a_prepared_identity(self):
        fixture = self.preparation()
        selected = fixture["library"]
        raw = selected.read_bytes()
        selected.parent.chmod(0o700)
        selected.unlink()
        selected.write_bytes(raw)
        selected.chmod(0o555)
        selected.parent.chmod(0o500)
        with self.assertRaises(ValueError):
            cap.preparation_inputs(fixture["path"])

    def test_changed_alias_and_parent_identity_are_refused(self):
        fixture = self.preparation()
        fixture["invoked"].parent.chmod(0o700)
        fixture["invoked"].unlink()
        fixture["invoked"].symlink_to("/usr/bin/python3")
        fixture["invoked"].parent.chmod(0o500)
        with self.assertRaises(ValueError):
            cap.prefix_alias(fixture["prefix"], str(fixture["invoked"]), fixture["executable"], fixture["rows"])

    def test_wrong_missing_deleted_or_foreign_libpython_map_is_refused(self):
        fixture = self.preparation()
        inputs, _, _, _ = cap.preparation_inputs(fixture["path"])
        raw = fixture["maps"]
        cases = [raw.splitlines(keepends=True)[0], raw.replace(str(fixture["library"]).encode(),
                 b"/outside/libpython3.14.so.1.0"), raw.replace(str(fixture["library"]).encode(),
                 str(fixture["library"]).encode() + b" (deleted)"),
                 raw.replace(str(fixture["library"].stat().st_ino).encode(), b"1")]
        for changed in cases:
            with self.subTest(raw=changed), self.assertRaises(ValueError):
                cap.selected_mappings(changed, fixture["prefix"], inputs["bound_files"])

    def test_nonempty_loader_environment_is_refused_before_controller_maps(self):
        fixture = self.preparation()
        with patch.dict(cap.os.environ, {"LD_PRELOAD": "/wrong/library"}, clear=True), \
                patch.object(cap, "read_process_maps") as maps:
            with self.assertRaisesRegex(ValueError, "loader environment"):
                cap.private_python_selection(fixture["path"])
            maps.assert_not_called()

    def test_shared_or_wrong_actual_controller_prefix_cannot_select_private_profile(self):
        fixture = self.preparation()
        with patch.dict(cap.os.environ, {}, clear=True):
            with self.assertRaises(ValueError):
                cap.private_python_selection(fixture["path"])

    def test_controller_library_mapping_change_between_reads_is_refused(self):
        fixture = self.preparation()
        changed = fixture["maps"].replace(str(fixture["executable"].stat().st_ino).encode(), b"3")
        with self.assertRaises(ValueError):
            self.select(fixture, maps=[fixture["maps"], changed])

    def test_actual_proc_executable_cannot_be_replaced_by_an_invoked_alias_claim(self):
        fixture = self.preparation()
        with self.assertRaisesRegex(ValueError, "actual controller"):
            self.select(fixture, proc_executable=Path("/outside/other-python"))

    def test_wrapper_option_is_separate_from_all_original_observer_arguments(self):
        args = self.arguments()
        selected = self.root / "preparation.json"
        with patch.object(cap, "direct_exec") as call:
            self.assertEqual(cap.main(["run", "--python-preparation", str(selected), str(self.observer), *args]), 1)
            call.assert_called_once_with(self.observer, args, python_preparation=selected)
        with patch.object(cap, "direct_exec") as call:
            self.assertEqual(cap.main(["run", str(self.observer), *args]), 1)
            call.assert_called_once_with(self.observer, args)

    def test_complete_capture_retains_actual_original_record_bytes_and_scope(self):
        fixture, output, receipt, controller, report = self.complete_prefix_fixture()
        result = self.capture_fixture()
        self.assertEqual(result["status"], "CAPTURED")
        root = self.evidence / "mcp-capture/module-mcp"
        joined = cap.document(cap.read(root / "python-prefix-owner-join.json"))
        self.assertEqual(len(joined["original_owner_observations"]), 23)
        self.assertEqual(len(joined["original_records"]), 2)
        for pin in joined["original_records"].values():
            self.assertEqual((root / pin["retained_path"]).read_bytes(), Path(pin["path"]).read_bytes())
        checked = cap.verify_private_python_capture("module", root / "report.json", report,
                                                     cap.sha(cap.wire(report)), "a" * 40, "b" * 40)
        self.assertEqual(checked["original_owner_observations_joined"], 23)
        self.assertFalse(checked["worker_proc_exe_independently_observed"])
        self.assertFalse(checked["continuous_stdlib_custody"])
        self.assertFalse(checked["qualification_granted"])
        source = ROOT / "scripts/hia_current_module_core_ci.py"
        spec = importlib.util.spec_from_file_location("private_capture_outcome_controls", source)
        ci = importlib.util.module_from_spec(spec)
        exec(compile(source.read_bytes(), str(source), "exec"), ci.__dict__)
        stages = {name: "success" for name in ci.required_stages("module", require_private_python=True)}
        value = ci.mcp_outcome("module", root / "report.json", stages, "a" * 40, "b" * 40,
                               require_private_python=True)
        self.assertEqual(value["status"], "PASS")
        self.assertEqual(value["private_python_capture"]["original_owner_observations_joined"], 23)
        (root / "python-prefix-owner-join.json").unlink()
        value = ci.mcp_outcome("module", root / "report.json", stages, "a" * 40, "b" * 40,
                               require_private_python=True)
        self.assertEqual(value["status"], "HOLD")
        self.assertFalse(value["mcp_report_passed"])

    def test_wrong_configuration_or_missing_owner_stays_incomplete(self):
        _, output, _, _, _ = self.complete_prefix_fixture()
        config = cap.document((output / "runtime-config.json").read_bytes())
        Path(config["state_dir"], "jobs/inert-original-owner.json").unlink()
        result = self.capture_fixture()
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(result["profiles"]["module"]["status"], "INCOMPLETE_REFERENCES")
        self.assertFalse((self.evidence / "mcp-capture/module-mcp").exists())

    def test_worker_profile_or_interpreter_mismatch_does_not_publish_a_join(self):
        _, output, _, _, report = self.complete_prefix_fixture()
        path = output / "runtime-config.json"
        config = cap.document(path.read_bytes())
        config["hia_worker"]["python_executable"] = "/outside/python"
        self.write(path, config)
        result = self.capture_fixture()
        self.assertEqual(result["status"], "HOLD")
        self.assertFalse((self.evidence / "mcp-capture/module-mcp").exists())

    def test_unrelated_state_inventory_cannot_substitute_original_owner(self):
        _, output, _, _, _ = self.complete_prefix_fixture()
        path = output / "runtime-config.json"
        value = cap.document(path.read_bytes())
        value["state_dir"] = str(self.root)
        self.write(path, value)
        result = self.capture_fixture()
        self.assertEqual(result["status"], "HOLD")

    def test_changed_original_record_during_join_is_refused(self):
        _, output, _, _, report = self.complete_prefix_fixture()
        original = cap.read
        changed = False
        def mutate(path, *args, **kwargs):
            nonlocal changed
            raw = original(path, *args, **kwargs)
            if Path(path).name == "inert-original-owner.json" and not changed:
                changed = True
                Path(path).write_bytes(raw + b" ")
            return raw
        with patch.object(cap, "read", side_effect=mutate):
            result = self.capture_fixture()
        self.assertTrue(changed)
        self.assertEqual(result["status"], "HOLD")
        self.assertFalse((self.evidence / "mcp-capture/module-mcp").exists())

    def test_capture_consumer_rejects_scope_types_report_pin_and_missing_originals(self):
        _, _, _, _, report = self.complete_prefix_fixture()
        self.capture_fixture()
        root = self.evidence / "mcp-capture/module-mcp"
        sidecar = root / "python-prefix-owner-join.json"
        original = sidecar.read_bytes()
        joined = cap.document(original)
        for key, value in (("worker_proc_exe_independently_observed", 0),
                           ("controller_actual_executable_verified", 1),
                           ("qualification_granted", True), ("report_sha256", "0" * 64)):
            sidecar.chmod(0o600)
            self.write(sidecar, {**joined, key: value})
            with self.subTest(key=key), self.assertRaises(ValueError):
                cap.verify_private_python_capture("module", root / "report.json", report,
                    cap.sha(cap.wire(report)), "a" * 40, "b" * 40)
        self.write(sidecar, original)
        pin = next(iter(joined["original_records"].values()))
        (root / pin["retained_path"]).unlink()
        with self.assertRaises(FileNotFoundError):
            cap.verify_private_python_capture("module", root / "report.json", report,
                cap.sha(cap.wire(report)), "a" * 40, "b" * 40)

    def test_prefix_file_change_while_retaining_owners_keeps_capture_incomplete(self):
        fixture, _, _, _, _ = self.complete_prefix_fixture()
        original = cap.read
        changed = False
        def mutate(path, *args, **kwargs):
            nonlocal changed
            raw = original(path, *args, **kwargs)
            if Path(path).name == "inert-original-owner.json" and not changed:
                changed = True
                fixture["library"].chmod(0o755)
                fixture["library"].write_bytes(b"changed after initial prefix selection")
                fixture["library"].chmod(0o555)
            return raw
        with patch.object(cap, "read", side_effect=mutate):
            result = self.capture_fixture()
        self.assertTrue(changed)
        self.assertEqual(result["status"], "HOLD")
        self.assertFalse((self.evidence / "mcp-capture/module-mcp").exists())

    def test_nonpass_original_report_keeps_explicit_performance_capture_incomplete(self):
        _, output, _, _, report = self.complete_prefix_fixture()
        report["status"] = "HOLD"
        self.write(output / "report.json", report)
        result = self.capture_fixture()
        self.assertEqual(result["status"], "HOLD")
        self.assertFalse((self.evidence / "mcp-capture/module-mcp").exists())

    def test_explicit_private_profile_missing_report_is_retained_as_incomplete(self):
        _, output, _, _, _ = self.complete_prefix_fixture()
        (output / "report.json").unlink()
        result = self.capture_fixture()
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(result["profiles"]["module"]["reference_error"]["type"], "MissingOriginalReport")

    def test_prefix_original_retention_cannot_exceed_the_existing_capture_budget(self):
        _, output, receipt, controller, report = self.complete_prefix_fixture()
        budget = {"entries": cap.MAX_FILES, "files": 0, "bytes": 0}
        with self.assertRaisesRegex(ValueError, "capture bounds"):
            cap.private_python_owner_join(output, output, controller, receipt.read_bytes(),
                                          cap.wire(report), budget=budget)
        self.assertFalse((output / "python-prefix-originals").exists())

    def join_record_budget_edge(self, counter, *, accept=False):
        self.complete_prefix_fixture()
        original = cap.private_python_owner_join
        observed = {}
        def edge(*args, **kwargs):
            joined = original(*args, **kwargs)
            budget = kwargs["budget"]
            raw = cap.wire(joined)
            observed.update(budget=budget, raw=raw)
            if counter == "bytes":
                cap.MAX_TOTAL_BYTES = budget["bytes"] + len(raw) - (0 if accept else 1)
            else:
                # Exercise each independent admission counter at its exact
                # retained boundary, without allocating MAX_FILES fixtures.
                budget[counter] = cap.MAX_FILES - (1 if accept else 0)
            observed["before"] = dict(budget)
            return joined
        with patch.object(cap, "MAX_TOTAL_BYTES", cap.MAX_TOTAL_BYTES), \
                patch.object(cap, "private_python_owner_join", side_effect=edge):
            result = self.capture_fixture()
        self.assertIn("before", observed)
        if accept:
            self.assertEqual(result["status"], "CAPTURED")
            root = self.evidence / "mcp-capture/module-mcp"
            self.assertEqual((root / "python-prefix-owner-join.json").read_bytes(), observed["raw"])
            self.assertEqual(observed["budget"], {
                "entries": observed["before"]["entries"] + 1,
                "files": observed["before"]["files"] + 1,
                "bytes": observed["before"]["bytes"] + len(observed["raw"])})
        else:
            self.assertEqual(result["status"], "HOLD")
            self.assertEqual(result["profiles"]["module"]["status"], "INCOMPLETE_REFERENCES")
            self.assertIn("join record exceeds", result["profiles"]["module"]["reference_error"]["message"])
            self.assertEqual(observed["budget"], observed["before"])
            self.assertFalse((self.evidence / "mcp-capture/module-mcp").exists())
            root = self.evidence / "mcp-incomplete/module-mcp"
            self.assertTrue((root / "python-prefix-originals/preparation.json").is_file())
            self.assertFalse((root / "python-prefix-owner-join.json").exists())

    def test_join_record_rejects_exhausted_shared_entry_budget_before_creation(self):
        self.join_record_budget_edge("entries")

    def test_join_record_rejects_exhausted_shared_file_budget_before_creation(self):
        self.join_record_budget_edge("files")

    def test_join_record_rejects_one_byte_beyond_shared_capture_budget(self):
        self.join_record_budget_edge("bytes")

    def test_join_record_exact_byte_boundary_updates_all_shared_counters(self):
        self.join_record_budget_edge("bytes", accept=True)

    def assert_owner_directory_refused(self, result):
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(result["profiles"]["module"]["status"], "INCOMPLETE_REFERENCES")
        self.assertFalse((self.evidence / "mcp-capture/module-mcp").exists())
        self.assertTrue((self.evidence / "mcp-incomplete/module-mcp/report.json").is_file())

    def symlinked_jobs_fixture(self, *, fresh):
        _, output, _, _, _ = self.complete_prefix_fixture()
        name = "runtime-config-fresh-worker.json" if fresh else "runtime-config.json"
        state = Path(cap.document((output / name).read_bytes())["state_dir"])
        jobs = state / "jobs"
        outside = self.root / "outside-original-jobs"
        jobs.rename(outside)
        jobs.symlink_to(outside, target_is_directory=True)
        self.assert_owner_directory_refused(self.capture_fixture())

    def test_original_jobs_symlink_cannot_escape_its_state(self):
        self.symlinked_jobs_fixture(fresh=False)

    def test_fresh_jobs_symlink_cannot_escape_its_state(self):
        self.symlinked_jobs_fixture(fresh=True)

    def test_jobs_parent_replacement_during_original_read_is_refused(self):
        _, output, _, _, _ = self.complete_prefix_fixture()
        state = Path(cap.document((output / "runtime-config.json").read_bytes())["state_dir"])
        original = cap.read
        changed = False
        def replace(path, *args, **kwargs):
            nonlocal changed
            raw = original(path, *args, **kwargs)
            if Path(path).name == "inert-original-owner.json" and not changed:
                changed = True
                jobs = state / "jobs"
                moved = self.root / "moved-original-jobs"
                jobs.rename(moved)
                jobs.symlink_to(moved, target_is_directory=True)
            return raw
        with patch.object(cap, "read", side_effect=replace):
            result = self.capture_fixture()
        self.assertTrue(changed)
        self.assert_owner_directory_refused(result)

    def test_state_replacement_after_final_prefix_check_is_refused(self):
        _, output, _, _, _ = self.complete_prefix_fixture()
        state = Path(cap.document((output / "runtime-config.json").read_bytes())["state_dir"])
        original = cap.preparation_inputs
        calls = 0
        def replace(path):
            nonlocal calls
            result = original(path)
            calls += 1
            if calls == 2:
                moved = self.root / "moved-original-state"
                state.rename(moved)
                state.symlink_to(moved, target_is_directory=True)
            return result
        with patch.object(cap, "preparation_inputs", side_effect=replace):
            result = self.capture_fixture()
        self.assertEqual(calls, 2)
        self.assert_owner_directory_refused(result)

    def test_second_jobs_open_failure_closes_all_owned_directory_fds(self):
        _, output, _, _, _ = self.complete_prefix_fixture()
        state = Path(cap.document((output / "runtime-config-fresh-worker.json").read_bytes())["state_dir"])
        real_open, real_close = os.open, os.close
        live, failed = set(), []
        def opened(path, flags, *args, **kwargs):
            parent = kwargs.get("dir_fd")
            if path == "jobs" and parent is not None and Path(f"/proc/self/fd/{parent}").resolve() == state:
                failed.append(True)
                raise PermissionError("inert second inventory admission failure")
            fd = real_open(path, flags, *args, **kwargs)
            if flags & os.O_DIRECTORY:
                live.add(fd)
            return fd
        def closed(fd):
            try:
                return real_close(fd)
            finally:
                live.discard(fd)
        with patch.object(cap.os, "open", side_effect=opened), patch.object(cap.os, "close", side_effect=closed):
            result = self.capture_fixture()
        self.assertEqual(failed, [True])
        self.assertEqual(live, set())
        self.assert_owner_directory_refused(result)

    def test_owner_read_failure_closes_leaf_and_inventory_fds(self):
        _, output, _, _, _ = self.complete_prefix_fixture()
        private = output.with_name(output.name + ".private")
        real_open, real_close, real_read = os.open, os.close, os.read
        live, failed = set(), []
        def opened(path, flags, *args, **kwargs):
            fd = real_open(path, flags, *args, **kwargs)
            target = Path(os.readlink(f"/proc/self/fd/{fd}"))
            if target.is_relative_to(private):
                live.add(fd)
            return fd
        def closed(fd):
            try:
                return real_close(fd)
            finally:
                live.discard(fd)
        def read_failed(fd, length):
            target = os.readlink(f"/proc/self/fd/{fd}")
            if target.endswith("/jobs/inert-original-owner.json") and not failed:
                failed.append(True)
                raise OSError("inert original owner read failure")
            return real_read(fd, length)
        with patch.object(cap.os, "open", side_effect=opened), \
                patch.object(cap.os, "close", side_effect=closed), \
                patch.object(cap.os, "read", side_effect=read_failed):
            result = self.capture_fixture()
        self.assertEqual(failed, [True])
        self.assertEqual(live, set())
        self.assert_owner_directory_refused(result)


PERFORMANCE_PREPARATION_STEP = "      - name: Prepare the explicit task-private Python profile within the original job budget\n        id: python_prefix\n        run: |\n          set -euo pipefail\n          python -I -B tests/test_hia_private_python.py -v 2>&1 | tee \"$RUNNER_TEMP/hia-current-module-core/prefix-source-controls.log\"\n          python -I -B tests/test_hia_private_timestamp_cache.py -v 2>&1 | tee \"$RUNNER_TEMP/hia-current-module-core/timestamp-cache-source-controls.log\"\n          python -I -B deploy/prepare_hia_private_python.py --derive-timestamp-pyc --output \"$RUNNER_TEMP/hia-four-profile-private-python\" \\\n            2>&1 | tee \"$RUNNER_TEMP/hia-current-module-core/prefix-preparation.log\"\n          printf '%s\\n' \"$RUNNER_TEMP/hia-four-profile-private-python/prefix/bin\" >> \"$GITHUB_PATH\"\n          printf 'LD_LIBRARY_PATH=\\n' >> \"$GITHUB_ENV\"\n\n"
PERFORMANCE_WORKFLOW_LINES = [
    [
        1,
        "      - 'deploy/prepare_hia_private_python.py'\n"
    ],
    [
        1,
        "      - 'tests/test_hia_private_python.py'\n"
    ],
    [
        1,
        "      - 'tests/test_hia_private_timestamp_cache.py'\n"
    ],
    [
        4,
        "            --python-preparation \"$RUNNER_TEMP/hia-four-profile-private-python/preparation.json\" \\\n"
    ],
    [
        3,
        "              --require-private-python \\\n"
    ],
    [
        1,
        "            ${{ runner.temp }}/hia-four-profile-private-python/*.json\n"
    ],
    [
        1,
        "            ${{ runner.temp }}/hia-four-profile-private-python/*.elf\n"
    ],
    [
        1,
        "            ${{ runner.temp }}/hia-four-profile-private-python/*-probe.stdout\n"
    ],
    [
        1,
        "            ${{ runner.temp }}/hia-four-profile-private-python/*-probe.stderr\n"
    ],
    [
        1,
        "            ${{ runner.temp }}/hia-four-profile-private-python/timestamp-cache-compiler.stdout\n"
    ],
    [
        1,
        "            ${{ runner.temp }}/hia-four-profile-private-python/timestamp-cache-compiler.stderr\n"
    ],
    [
        1,
        "            ${{ runner.temp }}/hia-four-profile-private-python/timestamp-cache-files/*.pyc\n"
    ],
    [
        1,
        "            ${{ runner.temp }}/hia-four-profile-private-python/timestamp-cache-mode-files/*.pyc\n"
    ]
]
CAPTURE_ONLY_WORKFLOW_SHA256 = "7c1b45e863317e04b8661bd81cd8d39e663ca84441b25f834f7d43a687306238"


def capture_only_workflow(workflow):
    """Exact inverse of this separate performance-profile version, not a relaxed assertion."""
    for count, text in [(1, PERFORMANCE_PREPARATION_STEP), *PERFORMANCE_WORKFLOW_LINES]:
        if workflow.count(text) != count:
            raise AssertionError("explicit performance workflow seam differs: " + repr(text))
        workflow = workflow.replace(text, "")
    if cap.sha(workflow.encode()) != CAPTURE_ONLY_WORKFLOW_SHA256:
        raise AssertionError("the original capture-only workflow or observer tails changed")
    return workflow



OWNED_PARENT_WORKFLOW_SHA256 = '8fe5ea582cb36306fcb97e1f81cd2a1ac6496c07958f232db3712a15a3a1118c'
OWNED_ORIGINAL_IDS = ('runtime_checkout', 'pair', 'hepta_checkout', 'python', 'identities', 'dependencies', 'python_prefix', 'catalog', 'contracts', 'ci_controls', 'source_controls', 'rust', 'build', 'cold', 'module_build', 'module_pin', 'bridge', 'admission', 'module_worker', 'core_build', 'core_pin', 'core_controls', 'core_worker', 'core_objects', 'core_mcp', 'module_objects', 'module_mcp', 'generation_controls', 'generation_run', 'generation_pin', 'generation_interrupt', 'generation_build', 'generation_manifest', 'generation_worker', 'generation_objects', 'generation_mcp', 'generation_core_source_controls', 'generation_core_interrupt', 'generation_core_build', 'generation_core_manifest', 'generation_core_controls', 'generation_core_worker', 'generation_core_objects', 'generation_core_mcp')
OWNED_NEW_IDS = ('runtime_checkout', 'pair', 'hepta_checkout', 'python', 'identities', 'dependencies', 'python_prefix', 'catalog', 'contracts', 'ci_controls', 'source_controls', 'rust', 'build', 'cold', 'module_build', 'module_pin', 'bridge', 'admission', 'module_worker', 'core_build', 'core_pin', 'core_controls', 'module_objects', 'owned_module_core', 'core_worker', 'module_mcp', 'core_objects', 'generation_controls', 'generation_run', 'generation_pin', 'generation_interrupt', 'generation_build', 'generation_manifest', 'owned_core_generation', 'core_mcp', 'generation_worker', 'generation_objects', 'generation_core_source_controls', 'generation_core_interrupt', 'generation_core_build', 'generation_core_manifest', 'generation_core_controls', 'owned_generation_generation_core', 'generation_mcp', 'generation_core_worker', 'generation_core_objects', 'generation_core_mcp')
OWNED_ORIGINAL_BLOCKS = {'core_mcp': '      - name: Qualify native-Core module objects over actual Rust MCP and SSH\n        id: core_mcp\n        working-directory: hia-source\n        env:\n          RUNTIME_SOURCE_SHA: ${{ github.sha }}\n          HEPTA_SOURCE_SHA: ${{ steps.pair.outputs.hepta_source_sha }}\n          CORE_SHA256: ${{ steps.core_pin.outputs.manifest_sha256 }}\n          WORD_SHA256: ${{ steps.core_objects.outputs.word_object_sha256 }}\n          WORD_BYTES: ${{ steps.core_objects.outputs.word_object_bytes }}\n          COMPLETE_SHA256: ${{ steps.core_objects.outputs.complete_object_sha256 }}\n          COMPLETE_BYTES: ${{ steps.core_objects.outputs.complete_object_bytes }}\n        run: |\n          set -euo pipefail\n          exec python -I -B "$GITHUB_WORKSPACE/scripts/hia_module_mcp_capture.py" run \\\n            --python-preparation "$RUNNER_TEMP/hia-four-profile-private-python/preparation.json" \\\n            experiments/hia_compiler_modules_v9_worker/run_mcp_qualification.py \\\n            --worker-profile module-built-classic-v9-native-core-object-development-v1 \\\n            --runtime "$GITHUB_WORKSPACE/target/debug/hepta-runtime" \\\n            --runtime-source "$GITHUB_WORKSPACE" --expected-runtime-source "$RUNTIME_SOURCE_SHA" \\\n            --hepta "$GITHUB_WORKSPACE/hia-source" --expected-hepta-source "$HEPTA_SOURCE_SHA" \\\n            --manifest "$RUNNER_TEMP/hia-current-module-core/core-build/installation-files/module-core-manifest.json" \\\n            --expected-manifest-sha256 "$CORE_SHA256" \\\n            --expected-word-object-sha256 "$WORD_SHA256" --expected-word-object-bytes "$WORD_BYTES" \\\n            --expected-complete-object-sha256 "$COMPLETE_SHA256" --expected-complete-object-bytes "$COMPLETE_BYTES" \\\n            --environment-profile github-disposable-ssh-v1 --allow-disposable-sshd \\\n            --output "$RUNNER_TEMP/hia-current-module-core/core-mcp"\n\n', 'core_objects': '      - name: Derive both object pins from this successful native-Core worker\n        id: core_objects\n        run: |\n          set -euo pipefail\n          python -I -B scripts/hia_current_module_core_ci.py objects --kind core \\\n            --manifest "$RUNNER_TEMP/hia-current-module-core/core-build/installation-files/module-core-manifest.json" \\\n            --worker-root "$RUNNER_TEMP/hia-current-module-core/core-worker" \\\n            --output "$RUNNER_TEMP/hia-current-module-core/core-object-selection.json"\n\n', 'core_worker': '      - name: Qualify the native-Core installed worker on both complete subjects\n        id: core_worker\n        working-directory: hia-source\n        env:\n          CORE_SHA256: ${{ steps.core_pin.outputs.manifest_sha256 }}\n        run: |\n          set -euo pipefail\n          python -I -B experiments/hia_compiler_modules_v9_worker/run_worker_qualification.py --native-core \\\n            --manifest "$RUNNER_TEMP/hia-current-module-core/core-build/installation-files/module-core-manifest.json" \\\n            --manifest-sha256 "$CORE_SHA256" --output "$RUNNER_TEMP/hia-current-module-core/core-worker" \\\n            2>&1 | tee "$RUNNER_TEMP/hia-current-module-core/core-worker.log"\n\n', 'generation_controls': '      - name: Check the original M3 lineage, installation and observer controls\n        id: generation_controls\n        if: ${{ !cancelled() && steps.module_pin.outcome == \'success\' }}\n        working-directory: hia-source\n        run: |\n          set -euo pipefail\n          python -I -B tools/run_hia_unittest_gate.py \\\n            tests.test_hia_module_compiler_v9_generations \\\n            tests.test_hia_module_compiler_v9_generation_installation \\\n            tests.test_hia_module_mcp_generational \\\n            2>&1 | tee "$RUNNER_TEMP/hia-current-module-core/generation-controls.log"\n\n', 'generation_core_worker': '      - name: Qualify the M3 native-Core ordinary Worker on both complete subjects\n        id: generation_core_worker\n        if: ${{ !cancelled() && steps.generation_core_controls.outcome == \'success\' }}\n        working-directory: hia-source\n        env:\n          M3_CORE_SHA256: ${{ steps.generation_core_manifest.outputs.manifest_sha256 }}\n        run: |\n          set -euo pipefail\n          env -i PATH="$PATH" LANG=C LC_ALL=C TZ=UTC PYTHONDONTWRITEBYTECODE=1 \\\n            python -I -B experiments/hia_compiler_modules_v9_generations/run_core_worker_qualification.py \\\n            --manifest "$RUNNER_TEMP/hia-current-module-core/generation_core-build/installation-files/module-generation-core-manifest.json" \\\n            --manifest-sha256 "$M3_CORE_SHA256" --output "$RUNNER_TEMP/hia-current-module-core/generation_core-worker" \\\n            2>&1 | tee "$RUNNER_TEMP/hia-current-module-core/generation_core-worker.log"\n\n', 'generation_mcp': '      - name: Qualify the actual M3 objects over the original Rust MCP and SSH observer\n        id: generation_mcp\n        if: ${{ !cancelled() && steps.generation_objects.outcome == \'success\' }}\n        working-directory: hia-source\n        env:\n          RUNTIME_SOURCE_SHA: ${{ github.sha }}\n          HEPTA_SOURCE_SHA: ${{ steps.pair.outputs.hepta_source_sha }}\n          M3_SHA256: ${{ steps.generation_manifest.outputs.manifest_sha256 }}\n          WORD_SHA256: ${{ steps.generation_objects.outputs.word_object_sha256 }}\n          WORD_BYTES: ${{ steps.generation_objects.outputs.word_object_bytes }}\n          COMPLETE_SHA256: ${{ steps.generation_objects.outputs.complete_object_sha256 }}\n          COMPLETE_BYTES: ${{ steps.generation_objects.outputs.complete_object_bytes }}\n        run: |\n          set -euo pipefail\n          exec python -I -B "$GITHUB_WORKSPACE/scripts/hia_module_mcp_capture.py" run \\\n            --python-preparation "$RUNNER_TEMP/hia-four-profile-private-python/preparation.json" \\\n            experiments/hia_compiler_modules_v9_worker/run_mcp_qualification.py \\\n            --worker-profile module-built-classic-v9-generational-object-development-v1 \\\n            --runtime "$GITHUB_WORKSPACE/target/debug/hepta-runtime" \\\n            --runtime-source "$GITHUB_WORKSPACE" --expected-runtime-source "$RUNTIME_SOURCE_SHA" \\\n            --hepta "$GITHUB_WORKSPACE/hia-source" --expected-hepta-source "$HEPTA_SOURCE_SHA" \\\n            --manifest "$RUNNER_TEMP/hia-current-module-core/generation-build/installation-files/module-generation-manifest.json" \\\n            --expected-manifest-sha256 "$M3_SHA256" \\\n            --expected-word-object-sha256 "$WORD_SHA256" --expected-word-object-bytes "$WORD_BYTES" \\\n            --expected-complete-object-sha256 "$COMPLETE_SHA256" --expected-complete-object-bytes "$COMPLETE_BYTES" \\\n            --environment-profile github-disposable-ssh-v1 --allow-disposable-sshd \\\n            --output "$RUNNER_TEMP/hia-current-module-core/generation-mcp"\n\n', 'generation_worker': '      - name: Qualify the installed M3 ordinary Worker on both complete subjects\n        id: generation_worker\n        if: ${{ !cancelled() && steps.generation_manifest.outcome == \'success\' }}\n        working-directory: hia-source\n        env:\n          M3_SHA256: ${{ steps.generation_manifest.outputs.manifest_sha256 }}\n        run: |\n          set -euo pipefail\n          env -i PATH="$PATH" LANG=C LC_ALL=C TZ=UTC PYTHONDONTWRITEBYTECODE=1 \\\n            python -I -B experiments/hia_compiler_modules_v9_generations/run_worker_qualification.py \\\n            --manifest "$RUNNER_TEMP/hia-current-module-core/generation-build/installation-files/module-generation-manifest.json" \\\n            --manifest-sha256 "$M3_SHA256" --output "$RUNNER_TEMP/hia-current-module-core/generation-worker" \\\n            2>&1 | tee "$RUNNER_TEMP/hia-current-module-core/generation-worker.log"\n\n', 'module_mcp': '      - name: Qualify module-only objects over actual Rust MCP and SSH\n        id: module_mcp\n        if: ${{ !cancelled() && steps.module_objects.outcome == \'success\' }}\n        working-directory: hia-source\n        env:\n          RUNTIME_SOURCE_SHA: ${{ github.sha }}\n          HEPTA_SOURCE_SHA: ${{ steps.pair.outputs.hepta_source_sha }}\n          MODULE_SHA256: ${{ steps.module_pin.outputs.manifest_sha256 }}\n          WORD_SHA256: ${{ steps.module_objects.outputs.word_object_sha256 }}\n          WORD_BYTES: ${{ steps.module_objects.outputs.word_object_bytes }}\n          COMPLETE_SHA256: ${{ steps.module_objects.outputs.complete_object_sha256 }}\n          COMPLETE_BYTES: ${{ steps.module_objects.outputs.complete_object_bytes }}\n        run: |\n          set -euo pipefail\n          exec python -I -B "$GITHUB_WORKSPACE/scripts/hia_module_mcp_capture.py" run \\\n            --python-preparation "$RUNNER_TEMP/hia-four-profile-private-python/preparation.json" \\\n            experiments/hia_compiler_modules_v9_worker/run_mcp_qualification.py \\\n            --worker-profile module-built-classic-v9-object-development-v1 \\\n            --runtime "$GITHUB_WORKSPACE/target/debug/hepta-runtime" \\\n            --runtime-source "$GITHUB_WORKSPACE" --expected-runtime-source "$RUNTIME_SOURCE_SHA" \\\n            --hepta "$GITHUB_WORKSPACE/hia-source" --expected-hepta-source "$HEPTA_SOURCE_SHA" \\\n            --manifest "$RUNNER_TEMP/hia-current-module-core/module-build/installation-files/module-manifest.json" \\\n            --expected-manifest-sha256 "$MODULE_SHA256" \\\n            --expected-word-object-sha256 "$WORD_SHA256" --expected-word-object-bytes "$WORD_BYTES" \\\n            --expected-complete-object-sha256 "$COMPLETE_SHA256" --expected-complete-object-bytes "$COMPLETE_BYTES" \\\n            --environment-profile github-disposable-ssh-v1 --allow-disposable-sshd \\\n            --output "$RUNNER_TEMP/hia-current-module-core/module-mcp"\n\n'}
OWNED_CHANGED_BLOCK_HASHES = {'core_mcp': 'af55dad434e670cc23a7d06bad770b6ff883d707490e8025bb0cc5c69ca32d60', 'core_objects': 'db2e2acf469b38e1c6847379c446a43087886ac3bdcdb3a33f1cd6b5f00bc989', 'core_worker': 'ca0e23c0fe5a6db4ecf165c44610923e4d895d8b1fc8749cc2d7bf68ba4c0d0e', 'generation_controls': '7dc6e805f0a56e7bea06429141262a7e2295258557d5af224971ec73e597c64c', 'generation_core_worker': 'e4edc68fc148ca803e53f76252367ef6380b47f9f80d4a588662df62052806a5', 'generation_mcp': '4f97a5e5adfa8b22f4563bdcada64b56c0d4c4f228b7ef9a528ca2e1b1025f4a', 'generation_worker': '12b6e8a3db9c79345437a4f602a0779403ce1eb14c3c8b46ad28375ba38317f1', 'module_mcp': '3e580ca75019a353f0aeef0a189f6412a38e2be647b6760e844269f2e9834fe3'}
OWNED_PAIR_BLOCK_HASHES = {'owned_core_generation': 'a63a5c353ea888b08e0fd26f66b0c186f22836c6089061e02b8a658095101aa3', 'owned_generation_generation_core': '9673d125dc61a9816f62e7c5802fd1dd3d3dbca87bf6b546d6dddf1412d422c6', 'owned_module_core': '7757f1a0af260a4b4c55d788b2da636ad7da449ab1617afa76fcc95efecd878c'}
OWNED_FINAL_FLAG = '              --owned-overlap-root "$RUNNER_TEMP/hia-current-module-core/owned-overlap" \\\n'
OWNED_PUBLICATION_LINE = '            ${{ runner.temp }}/hia-current-module-core/owned-overlap/\n'


ADJACENT_PREFIX_FLAG = "--adjacent-prefix-copy"
ADJACENT_PREFIX_OWNED_WORKFLOW_SHA256 = "99dea2bee3bdea8b1c1217ffebbd20d391453757f3bf21440355329a026afa7a"
ADJACENT_PREFIX_COMMAND = '          python -I -B deploy/prepare_hia_private_python.py --derive-timestamp-pyc --output "$RUNNER_TEMP/hia-four-profile-private-python" \\\n'


def pre_adjacent_prefix_copy_workflow(workflow):
    """Remove only the explicit copy flag at its single original prefix call."""
    selected = ADJACENT_PREFIX_COMMAND.replace(" --derive-timestamp-pyc", " " + ADJACENT_PREFIX_FLAG + " --derive-timestamp-pyc")
    if workflow.count(ADJACENT_PREFIX_FLAG) != 1 or workflow.count(selected) != 1:
        raise AssertionError("adjacent prefix flag position or count differs")
    restored = workflow.replace(selected, ADJACENT_PREFIX_COMMAND, 1)
    if cap.sha(restored.encode()) != ADJACENT_PREFIX_OWNED_WORKFLOW_SHA256:
        raise AssertionError("removing the explicit copy flag did not recover the reviewed owned workflow")
    return restored


class AdjacentPrefixWorkflowControls(unittest.TestCase):
    def test_only_one_original_prefix_call_selects_adjacent_copy_and_strict_inverse_refuses_drift(self):
        workflow = (ROOT / ".github/workflows/hia-current-module-core.yml").read_text()
        restored = pre_adjacent_prefix_copy_workflow(workflow)
        self.assertEqual(cap.sha(restored.encode()), ADJACENT_PREFIX_OWNED_WORKFLOW_SHA256)
        self.assertEqual(cap.sha(pre_overlap_workflow(workflow).encode()), OWNED_PARENT_WORKFLOW_SHA256)
        self.assertEqual(workflow.count(ADJACENT_PREFIX_FLAG), 1)
        self.assertEqual(workflow.count("python -I -B deploy/prepare_hia_private_python.py "), 1)
        selected = ADJACENT_PREFIX_COMMAND.replace(" --derive-timestamp-pyc", " " + ADJACENT_PREFIX_FLAG + " --derive-timestamp-pyc")
        mutations = (
            workflow.replace(" " + ADJACENT_PREFIX_FLAG, "", 1),
            workflow.replace(ADJACENT_PREFIX_FLAG, ADJACENT_PREFIX_FLAG + " " + ADJACENT_PREFIX_FLAG, 1),
            workflow.replace(ADJACENT_PREFIX_FLAG, ADJACENT_PREFIX_FLAG + "=true", 1),
            workflow.replace(" " + ADJACENT_PREFIX_FLAG, "", 1).replace(
                "python -I -B tests/test_hia_private_python.py", "python -I -B tests/test_hia_private_python.py " + ADJACENT_PREFIX_FLAG, 1),
            workflow.replace(selected, selected.replace("python -I -B ", "python -B "), 1),
            workflow.replace(selected, selected.replace("--output", "--foreign-output"), 1),
            workflow.replace("timeout-minutes: 60", "timeout-minutes: 61", 1))
        for changed in mutations:
            with self.subTest(sha256=cap.sha(changed.encode())):
                self.assertNotEqual(changed, workflow)
                with self.assertRaises(AssertionError):
                    pre_adjacent_prefix_copy_workflow(changed)


def pre_overlap_workflow(workflow):
    """Exact inverse of only the owned scheduling delta against fixed46f.

    Original assertions inspect this verified projection. Additional controls
    below inspect the ACTUAL owner/DAG/role commands; this inverse is not their
    qualification or a substitute for two real child terminals.
    """
    workflow = pre_adjacent_prefix_copy_workflow(workflow)
    pieces = re.split(r"(?=^      - name:)", workflow, flags=re.M)
    header, before, after, blocks = pieces[0], [], [], {}
    for block in pieces[1:]:
        match = re.search(r"^        id: ([a-z_]+)$", block, re.M)
        if match:
            name = match.group(1)
            if name in blocks:
                raise AssertionError("duplicate actual workflow stage")
            blocks[name] = block
        elif blocks:
            after.append(block)
        else:
            before.append(block)
    if tuple(blocks) != OWNED_NEW_IDS:
        raise AssertionError("actual owned scheduling order differs")
    for name, digest in OWNED_PAIR_BLOCK_HASHES.items():
        if cap.sha(blocks[name].encode()) != digest:
            raise AssertionError("foreground owner invocation differs")
        del blocks[name]
    for name, digest in OWNED_CHANGED_BLOCK_HASHES.items():
        if cap.sha(blocks[name].encode()) != digest:
            raise AssertionError("actual role admission or independent guard differs")
        blocks[name] = OWNED_ORIGINAL_BLOCKS[name]
    tail = "".join(after)
    if tail.count(OWNED_FINAL_FLAG) != 3 or tail.count(OWNED_PUBLICATION_LINE) != 1:
        raise AssertionError("owned final read-only gate or evidence publication differs")
    tail = tail.replace(OWNED_FINAL_FLAG, "").replace(OWNED_PUBLICATION_LINE, "")
    original = header + "".join(before) + "".join(blocks[name] for name in OWNED_ORIGINAL_IDS) + tail
    if cap.sha(original.encode()) != OWNED_PARENT_WORKFLOW_SHA256:
        raise AssertionError("inverse does not exactly recover the original46f workflow")
    return original


def legacy_capture_scope(tree):
    """Original entry closure keeps its no-new-process/no-signal protection."""
    definitions = {node.name: node for node in tree.body
                   if isinstance(node, (ast.FunctionDef, ast.ClassDef))}
    pending = ["direct_exec", "original_command", "writer_exit", "capture"]
    selected = {}
    while pending:
        name = pending.pop()
        if name in selected:
            continue
        node = definitions[name]
        selected[name] = node
        for call in ast.walk(node):
            if isinstance(call, ast.Call) and isinstance(call.func, ast.Name) and call.func.id in definitions:
                pending.append(call.func.id)
    return ast.Module(body=list(selected.values()), type_ignores=[])


class WorkflowControls(unittest.TestCase):
    def workflow(self):
        return pre_overlap_workflow((ROOT / ".github/workflows/hia-current-module-core.yml").read_text())

    def test_original_interpreter_and_budget_are_unchanged_by_capture_only_patch(self):
        workflow = capture_only_workflow(self.workflow())
        self.assertIn("python-version: '3.14'", workflow)
        self.assertNotIn("hia-four-profile-private-python", workflow)
        self.assertNotIn("--derive-timestamp-pyc", workflow)
        self.assertIn("cargo build --locked --all-features --bin hepta-runtime", workflow)
        self.assertIn("timeout-minutes: 60", workflow)
        self.assertNotIn("--timeout", workflow)

    def test_every_original_observer_is_direct_exec_without_detached_tee(self):
        workflow = capture_only_workflow(self.workflow())
        blocks = {re.search(r"^        id: ([a-z_]+)$", block, re.M).group(1): block
                  for block in workflow.split("      - name: ") if re.search(r"^        id: ([a-z_]+)$", block, re.M)}
        for kind in cap.PROFILES:
            with self.subTest(kind=kind):
                block = blocks[kind + "_mcp"]
                self.assertIn('exec python -I -B "$GITHUB_WORKSPACE/scripts/hia_module_mcp_capture.py" run', block)
                self.assertIn(cap.OBSERVER, block)
                self.assertNotIn("| tee", block)
                actual = re.findall(r"(?<![A-Za-z0-9-])--([a-z0-9-]+)", block)
                self.assertEqual(set(actual), cap.OPTIONS | {"allow-disposable-sshd"})
                self.assertEqual(len(actual), len(cap.OPTIONS) + 1)

    def test_outcomes_and_upload_only_consume_stable_or_explicit_incomplete_copies(self):
        workflow = self.workflow()
        self.assertLess(workflow.index("scripts/hia_module_mcp_capture.py capture"),
                        workflow.index("--module-mcp-report"))
        self.assertIn('test "$capture_status" -eq 0', workflow)
        for kind in cap.PROFILES:
            self.assertIn("/mcp-capture/" + kind + "-mcp/report.json", workflow)
            self.assertIn("/mcp-capture/" + kind + "-mcp/", workflow)
            self.assertNotRegex(workflow, r"(?m)^            \$\{\{ runner\.temp \}\}/hia-current-module-core/" + kind + r"-mcp/$")
        self.assertIn("/mcp-incomplete/", workflow)
        self.assertNotIn("/mcp-capture-work/", workflow)
        self.assertEqual(workflow.count("if: always()"), 4)



    def test_explicit_performance_stage_is_inside_the_same_budget_and_keeps_original_projection(self):
        workflow = self.workflow()
        original = capture_only_workflow(workflow)
        self.assertEqual(cap.sha(original.encode()), CAPTURE_ONLY_WORKFLOW_SHA256)
        ids = re.findall(r"^        id: ([a-z_]+)$", workflow, re.M)
        old_ids = re.findall(r"^        id: ([a-z_]+)$", original, re.M)
        self.assertEqual(len(old_ids), 43)
        self.assertEqual(len(ids), 44)
        self.assertEqual([value for value in ids if value != "python_prefix"], old_ids)
        self.assertEqual(ids[ids.index("dependencies") + 1], "python_prefix")
        self.assertEqual(ids[ids.index("python_prefix") + 1], "catalog")
        self.assertEqual(workflow.count("--python-preparation "), 4)
        self.assertEqual(workflow.count("--require-private-python"), 3)
        blocks = {re.search(r"^        id: ([a-z_]+)$", block, re.M).group(1): block
                  for block in workflow.split("      - name: ") if re.search(r"^        id: ([a-z_]+)$", block, re.M)}
        for kind in cap.PROFILES:
            block = blocks[kind + "_mcp"]
            self.assertEqual(block.count("--python-preparation "), 1)
            self.assertLess(block.index("hia_module_mcp_capture.py\" run"), block.index("--python-preparation "))
            self.assertLess(block.index("--python-preparation "), block.index(cap.OBSERVER))
        self.assertIn("deploy/prepare_hia_private_python.py --derive-timestamp-pyc", workflow)
        self.assertEqual(workflow.count("timeout-minutes:"), 1)
        self.assertIn("timeout-minutes: 60", workflow)
        self.assertNotIn("--budget", workflow)

    def test_performance_retention_is_bounded_and_does_not_upload_private_prefix_or_keys(self):
        workflow = self.workflow()
        for name in ("*.json", "*.elf", "*-probe.stdout", "*-probe.stderr",
                     "timestamp-cache-files/*.pyc", "timestamp-cache-mode-files/*.pyc"):
            self.assertIn("/hia-four-profile-private-python/" + name, workflow)
        self.assertNotRegex(workflow, r"(?m)^            .*hia-four-profile-private-python/$")
        self.assertNotIn("/hia-four-profile-private-python/prefix/", workflow.split("path: |", 1)[1])
        self.assertNotIn(".private/", workflow)
        self.assertIn("printf 'LD_LIBRARY_PATH=\\n'", workflow)
        self.assertNotIn("LD_PRELOAD=", workflow)


class OwnedSourceControls(unittest.TestCase):
    def actual_workflow(self):
        return (ROOT / ".github/workflows/hia-current-module-core.yml").read_text()

    def test_actual_owner_invocations_and_admissions_are_not_the_inverse_projection(self):
        workflow = self.actual_workflow()
        self.assertEqual(tuple(re.findall(r"^        id: ([a-z_]+)$", workflow, re.M)), OWNED_NEW_IDS)
        self.assertEqual(len(OWNED_NEW_IDS), 47)
        self.assertEqual(set(OWNED_NEW_IDS) - set(OWNED_ORIGINAL_IDS), set(cap.OWNED_LAUNCHERS.values()))
        self.assertEqual(workflow.count('" pair-run \\'), 3)
        self.assertEqual(workflow.count('py pair-admit \\'), 6)
        self.assertEqual(workflow.count(OWNED_FINAL_FLAG), 3)
        self.assertEqual(workflow.count(OWNED_PUBLICATION_LINE), 1)
        self.assertIn("steps.owned_module_core.outcome == 'success'", workflow)
        self.assertIn("steps.owned_module_core.outputs.safe_to_start_next_pair == 'true'", workflow)
        self.assertNotIn("continue-on-error", workflow)
        self.assertEqual(workflow.count("timeout-minutes:"), 1)
        self.assertIn("timeout-minutes: 60", workflow)
        self.assertEqual(workflow.count("if: always()"), 4)
        self.assertEqual(cap.sha(pre_overlap_workflow(workflow).encode()), OWNED_PARENT_WORKFLOW_SHA256)

    def test_inverse_rejects_changed_owner_command_guard_flag_or_extra_stage(self):
        workflow = self.actual_workflow()
        mutations = (workflow.replace("pair-run", "run", 1),
            workflow.replace("safe_to_start_next_pair == 'true'", "safe_to_start_next_pair != 'false'", 1),
            workflow.replace(OWNED_FINAL_FLAG, "", 1),
            workflow.replace("id: owned_module_core", "id: unknown_owner", 1),
            workflow.replace("timeout-minutes: 60", "timeout-minutes: 61", 1))
        for value in mutations:
            with self.subTest(mutation=cap.sha(value.encode())), self.assertRaises(AssertionError):
                pre_overlap_workflow(value)

    def test_only_explicit_owner_functions_can_launch_signal_or_reap(self):
        tree = ast.parse(SOURCE.read_bytes())
        functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
        actual = {}
        operations = {"Popen", "pidfd_send_signal", "waitid", "waitpid", "CDLL", "kill", "killpg"}
        for name, function in functions.items():
            for node in ast.walk(function):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in operations:
                    actual.setdefault(node.func.attr, set()).add(name)
        self.assertEqual(actual, {"Popen": {"_owned_launch"}, "pidfd_send_signal": {"_owned_signal"},
                                  "waitid": {"_owned_wait_one", "_owned_reap_adopted"},
                                  "waitpid": {"_owned_cleanup"}, "CDLL": {"_owned_subreaper"}})
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.ClassDef, ast.Import, ast.ImportFrom)):
                continue
            self.assertFalse(any(isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
                and call.func.id in {"owned_pair_run", "_owned_subreaper", "_owned_launch", "_owned_signal"}
                for call in ast.walk(node)))
        scope = legacy_capture_scope(tree)
        legacy_calls = {node.func.id for node in ast.walk(scope)
                        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
        self.assertFalse(any(name.startswith("_owned") or name.startswith("owned_pair") for name in legacy_calls))

    def test_original_cli_run_and_capture_do_not_enter_owner_dispatch(self):
        with patch.object(cap, "direct_exec") as execute, patch.object(cap, "owned_pair_run") as owner, \
                patch.object(cap, "owned_pair_admit") as admit:
            self.assertEqual(cap.main(["run", "never-executed.py"]), 1)
            execute.assert_called_once()
            owner.assert_not_called()
            admit.assert_not_called()
        result = {"schema": cap.CAPTURE_SCHEMA, "status": "CAPTURED", "product_qualification_granted": False}
        with patch.object(cap, "capture", return_value=result), patch.object(cap, "owned_pair_run") as owner, \
                patch.object(cap, "owned_pair_admit") as admit, patch("builtins.print"):
            self.assertEqual(cap.main(["capture", "/inert"]), 0)
            owner.assert_not_called()
            admit.assert_not_called()

    def test_role_environments_preserve_original_inheritance_or_exact_env_i(self):
        source = {"runtime": "a" * 40, "hepta": "b" * 40}
        pins = {"manifest_sha256": "c" * 64, "word_sha256": "d" * 64, "word_bytes": 32,
                "complete_sha256": "e" * 64, "complete_bytes": 64}
        base = {"PATH": "/inert/bin", "GITHUB_OUTPUT": "/inert/gha-output", "HOME": "/inert/home",
                "LANG": "C.UTF-8", "INERT_TOKEN": "not-a-real-credential", cap.OWNED_CONTROL_ENV: "{}"}
        original = deepcopy(base)
        for roles in cap.OWNED_PAIRS.values():
            for role in roles:
                with self.subTest(role=role):
                    env, witness = cap._owned_environment(base, role, source, pins)
                    self.assertEqual(witness["sha256"], cap.sha(cap.wire(env)))
                    self.assertEqual(witness["names"], sorted(env))
                    self.assertIs(witness["full_values_retained"], False)
                    self.assertNotIn("not-a-real-credential", cap.wire(witness).decode())
                    self.assertNotIn(cap.OWNED_CONTROL_ENV, env)
                    if role in {"generation_worker", "generation_core_worker"}:
                        self.assertEqual(env, {"PATH": base["PATH"], "LANG": "C", "LC_ALL": "C",
                                              "TZ": "UTC", "PYTHONDONTWRITEBYTECODE": "1"})
                        self.assertNotIn("GITHUB_OUTPUT", env)
                    else:
                        for key in original:
                            if key != cap.OWNED_CONTROL_ENV and key != "LANG":
                                self.assertEqual(env[key], original[key])
                        self.assertEqual(env["LANG"], original["LANG"])
                    cap._owned_validate_environment(witness, role, {"pins": pins}, source)
        self.assertEqual(base, original)

    def test_wrong_env_mode_or_full_value_projection_is_refused(self):
        source = {"runtime": "a" * 40, "hepta": "b" * 40}
        pins = {"manifest_sha256": "c" * 64}
        _, witness = cap._owned_environment({"PATH": "/inert"}, "generation_worker", source, pins)
        for key, value in (("full_values_retained", 0), ("mode", "original-inherited-role-environment"),
                           ("names", witness["names"] + ["GITHUB_OUTPUT"]),
                           ("safe_values", {**witness["safe_values"], "TOKEN": "inert"})):
            bad = {**witness, key: value}
            with self.subTest(key=key), self.assertRaises(ValueError):
                cap._owned_validate_environment(bad, "generation_worker", {"pins": pins}, source)

    def test_independent_original_role_guards_are_not_changed_to_both_eligible(self):
        steps = {name: {"outcome": "success"} for names in cap.OWNED_REQUIREMENTS.values() for name in names}
        for pair, failed in (("module_core", "core_controls"), ("core_generation", "generation_manifest"),
                             ("generation_generation_core", "generation_core_controls")):
            view = deepcopy(steps)
            view[failed]["outcome"] = "failure"
            mcp, worker = cap.OWNED_PAIRS[pair]
            self.assertIs(cap._owned_eligibility(mcp, view)["eligible"], True)
            self.assertIs(cap._owned_eligibility(worker, view)["eligible"], False)
        self.assertIs(cap._owned_eligibility("module_mcp", {})["eligible"], False)
        with self.assertRaises(ValueError):
            cap._owned_eligibility("module_mcp", {"module_objects": {"outcome": True}})

    def test_terminal_integers_and_environment_booleans_are_literal_typed(self):
        for value in (True, False, 0.0, 1.0, "0", None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                cap._owned_int(value, -10, 10)
        self.assertEqual(cap._owned_int(0), 0)
        self.assertFalse(cap._owned_equal({"returncode": 0}, {"returncode": False}))
        self.assertFalse(cap._owned_equal({"returncode": 0}, {"returncode": 0.0}))

    def test_durable_request_readback_rejects_changed_bytes_inode_and_hardlinks(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            path = root / "request.json"
            value = {"schema": "inert.v1", "argv": ["never-executed"], "generation": 0}
            pin = cap._owned_create(path, value)
            self.assertEqual(cap._owned_check_pin(pin), cap.wire(value))
            path.chmod(0o600)
            path.write_bytes(cap.wire({**value, "generation": False}))
            with self.assertRaises(ValueError):
                cap._owned_check_pin(pin)
            path.unlink()
            path.write_bytes(cap.wire(value))
            with self.assertRaises(ValueError):
                cap._owned_check_pin(pin)
            link = root / "other.json"
            os.link(path, link)
            with self.assertRaises(ValueError):
                cap._owned_file(path)

    def test_next_pair_refuses_missing_or_failed_launcher_even_if_cached_safe_true(self):
        for outcome in ("failure", "cancelled", "skipped", "missing"):
            steps = {"owned_module_core": {"outcome": outcome, "outputs": {"safe_to_start_next_pair": "true"}}}
            with self.subTest(outcome=outcome), self.assertRaises(ValueError):
                cap._owned_previous(Path("/never-read"), "core_generation", {"runtime": "a" * 40, "hepta": "b" * 40}, steps)
        with self.assertRaises(ValueError):
            cap._owned_previous(Path("/never-read"), "core_generation", {}, {"owned_module_core": {"outcome": "success"}})

    def test_safety_publication_has_only_one_fixed_parent_boolean(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary).resolve() / "output"
            path.write_bytes(b"")
            with patch.dict(cap.os.environ, {"GITHUB_OUTPUT": str(path)}), patch.object(cap, "_owned_check_pin"):
                cap._owned_publish_safe(True, {})
                self.assertEqual(path.read_bytes(), b"safe_to_start_next_pair=true\n")
                with self.assertRaises(ValueError):
                    cap._owned_publish_safe(1, {})
                with patch.object(cap.os, "write", return_value=0), self.assertRaises(ValueError):
                    cap._owned_publish_safe(True, {})

    def test_cleanup_requires_exact_echild_waits_and_no_cancellation_or_overrun(self):
        clean = {"schema": cap.OWNED_SCHEMA + "-cleanup.v1", "complete": True,
            "echild_observed": True, "direct_statuses_all_waited": True, "pending_direct_pids": [],
            "remaining": [], "events": [], "blocked_observations": [], "adopted_reaps": [], "errors": [], "cancel_requested": False,
            "started_monotonic_ns": 100, "finished_monotonic_ns": 200,
            "cleanup_bound_seconds": 3, "bound_exceeded": False}
        cap._owned_clean(clean)
        for key, value in (("complete", 1), ("echild_observed", False), ("direct_statuses_all_waited", False),
            ("pending_direct_pids", [9999]), ("cancel_requested", True), ("bound_exceeded", True),
            ("cleanup_bound_seconds", 3.0), ("finished_monotonic_ns", 3_000_000_101)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                cap._owned_clean({**clean, key: value})
        with self.assertRaises(ValueError):
            cap._owned_clean({**clean, "adopted_reaps": [{"pid": 9999, "wait_status": 0, "returncode": False}]})

    def test_all_six_actual_child_commands_equal_the_original_shell_role_commands(self):
        import shlex
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary).resolve()
            runtime, hepta, evidence = temp / "runtime", temp / "runtime/hia-source", temp / "hia-current-module-core"
            hepta.mkdir(parents=True)
            evidence.mkdir()
            capture = runtime / "scripts/hia_module_mcp_capture.py"
            capture.parent.mkdir()
            capture.write_bytes(b"# inert fixed source; never executed\n")
            for relative in {cap.OBSERVER, *(row[0] for row in cap.OWNED_WORKERS.values())}:
                path = hepta / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"# inert original entry; never executed\n")
            steps, manifest_pins = {}, {}
            for kind, (directory, filename, step, variable) in cap.OWNED_MANIFESTS.items():
                path = evidence / (directory + "-build") / "installation-files" / filename
                path.parent.mkdir(parents=True)
                raw = cap.wire({"fixture": kind})
                path.write_bytes(raw)
                manifest_pins[kind] = cap.sha(raw)
                steps[step] = {"outputs": {"manifest_sha256": cap.sha(raw)}}
                objects = {subject: {"sha256": char * 64, "bytes": size}
                           for subject, char, size in (("word", "d", 16), ("complete", "e", 32))}
                selection = {"schema": "hepta.runtime.current-module-core-object-selection.v2", "kind": kind,
                    "selected_profile": cap.PROFILES[kind], "manifest": {"sha256": cap.sha(raw)}, "objects": objects}
                (evidence / (kind + "-object-selection.json")).write_bytes(cap.wire(selection))
                steps[kind + "_objects"] = {"outputs": {subject + suffix: str(row[field])
                    for subject, row in objects.items() for suffix, field in (("_object_sha256", "sha256"), ("_object_bytes", "bytes"))}}
            sources = {"runtime": "a" * 40, "hepta": "b" * 40}
            preparation = temp / "hia-four-profile-private-python/preparation.json"
            variables = {"GITHUB_WORKSPACE": str(runtime), "RUNNER_TEMP": str(temp),
                "RUNTIME_SOURCE_SHA": sources["runtime"], "HEPTA_SOURCE_SHA": sources["hepta"],
                "WORD_SHA256": "d" * 64, "WORD_BYTES": "16", "COMPLETE_SHA256": "e" * 64, "COMPLETE_BYTES": "32",
                **{row[3]: manifest_pins[kind] for kind, row in cap.OWNED_MANIFESTS.items()}}
            with patch.object(cap, "__file__", str(capture)):
                for roles in cap.OWNED_PAIRS.values():
                    for role in roles:
                        plan, env = cap._owned_plan(role, evidence, hepta, runtime / "target/debug/hepta-runtime",
                            runtime, sources, preparation, steps, {"PATH": "/inert/bin", "GITHUB_OUTPUT": "/inert/out"})
                        old = OWNED_ORIGINAL_BLOCKS[role].split("        run: |\n", 1)[1]
                        old = old.replace("\\\n", " ").split("set -euo pipefail", 1)[1].split("2>&1", 1)[0]
                        for key, value in variables.items():
                            old = old.replace("$" + key, value)
                        tokens = shlex.split(old)
                        if tokens[0] == "exec":
                            tokens = tokens[1:]
                        if tokens[0] == "env":
                            tokens = tokens[tokens.index("python"):]
                        self.assertEqual(tokens[0], "python")
                        tokens[0] = cap.sys.executable
                        self.assertEqual(plan["command"], tokens, role)
                        self.assertEqual(plan["command_sha256"], cap.sha(cap.wire(tokens)))
                        self.assertEqual(plan["cwd"], str(hepta))
                        if role == "core_worker":
                            self.assertEqual(env[cap.OWNED_MANIFESTS[plan["kind"]][3]], manifest_pins[plan["kind"]])


    def test_foreign_uid_and_opaque_branches_hold_without_skipping_same_uid_cleanup(self):
        parent = {"pid": 7000, "start_ticks": 1, "uid": 1001, "ppid": 6999, "process_group": 7000, "session": 7000}
        own = {**parent, "pid": 7001, "ppid": 7000, "start_ticks": 2}
        privileged = {**own, "pid": 7002, "uid": 0, "start_ticks": 3}
        opaque = {"pid": 7003, "opaque": True, "observed_parent": parent, "reason": "PermissionError"}
        ticks = [0]
        def clock():
            ticks[0] += 250_000_000
            return ticks[0]
        with patch.object(cap, "_owned_children", return_value={7001: own, 7002: privileged, 7003: opaque}), \
                patch.object(cap, "_owned_signal", return_value="pidfd_sent") as signalled, \
                patch.object(cap.time, "monotonic_ns", side_effect=clock), patch.object(cap.time, "sleep"), \
                patch.object(cap.os, "waitpid", return_value=(0, 0)):
            result = cap._owned_cleanup(parent, [], cancel=True)
        self.assertIs(result["complete"], False)
        self.assertIs(result["echild_observed"], False)
        self.assertTrue(signalled.call_args_list)
        self.assertTrue(all(call.args[0] == own for call in signalled.call_args_list))
        self.assertEqual({row["pid"] for row in result["blocked_observations"]}, {7002, 7003})
        self.assertEqual(len(result["remaining"]), 3)
        with self.assertRaises(ValueError):
            cap._owned_clean(result)

    def test_failed_last_child_observation_is_retained_as_opaque_not_absence(self):
        parent = {"pid": 7000, "start_ticks": 1, "uid": 1001, "ppid": 6999, "process_group": 7000, "session": 7000}
        with patch.object(cap, "_owned_children", side_effect=[{}, RuntimeError("inert"), RuntimeError("inert-final")]), \
                patch.object(cap.os, "waitpid", side_effect=ChildProcessError):
            result = cap._owned_cleanup(parent, [], cancel=False)
        self.assertIs(result["complete"], False)
        self.assertEqual(result["errors"], ["observe:RuntimeError", "final-observe:RuntimeError"])
        self.assertIs(result["remaining"][0]["opaque"], True)
        with self.assertRaises(ValueError):
            cap._owned_clean(result)


    def test_inherited_signal_state_is_refused_before_files_or_children(self):
        import signal
        for blocked in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            with self.subTest(blocked=int(blocked)), \
                    patch.object(cap.sys, "flags", SimpleNamespace(isolated=1, optimize=0)), \
                    patch.object(cap.sys, "dont_write_bytecode", True), \
                    patch.object(cap.sys, "argv", [str(SOURCE), "pair-run"]), \
                    patch.object(cap.os, "geteuid", return_value=1001), \
                    patch.dict(cap.os.environ, {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted"}), \
                    patch.object(signal, "pthread_sigmask", return_value={blocked}) as mask, \
                    patch.object(cap, "_owned_layout") as layout, \
                    patch.object(cap, "_owned_launch") as launch, \
                    patch.object(cap, "_owned_subreaper") as subreaper:
                with self.assertRaisesRegex(ValueError, "inherit blocked cancellation"):
                    cap.owned_pair_run("module_core", "/inert", "/inert", "/inert", "a" * 40, "b" * 40, "/inert")
                mask.assert_called_once_with(signal.SIG_BLOCK, set())
                layout.assert_not_called()
                launch.assert_not_called()
                subreaper.assert_not_called()
        for handler in (signal.SIG_IGN, lambda *_: None):
            with self.subTest(handler=repr(handler)), \
                    patch.object(cap.sys, "flags", SimpleNamespace(isolated=1, optimize=0)), \
                    patch.object(cap.sys, "dont_write_bytecode", True), \
                    patch.object(cap.sys, "argv", [str(SOURCE), "pair-run"]), \
                    patch.object(cap.os, "geteuid", return_value=1001), \
                    patch.dict(cap.os.environ, {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted"}), \
                    patch.object(signal, "pthread_sigmask", return_value=set()) as mask, \
                    patch.object(signal, "getsignal", return_value=handler) as read_handler, \
                    patch.object(signal, "signal") as change_handler, \
                    patch.object(cap, "_owned_layout") as layout, \
                    patch.object(cap, "_owned_launch") as launch:
                with self.assertRaisesRegex(ValueError, "default SIGCHLD"):
                    cap.owned_pair_run("module_core", "/inert", "/inert", "/inert", "a" * 40, "b" * 40, "/inert")
                mask.assert_called_once_with(signal.SIG_BLOCK, set())
                read_handler.assert_called_once_with(signal.SIGCHLD)
                change_handler.assert_not_called()
                layout.assert_not_called()
                launch.assert_not_called()

    def test_kernel_echild_and_popen_zero_cannot_substitute_a_real_nonzero_terminal(self):
        import signal
        from unittest.mock import Mock
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary).resolve()
            process = SimpleNamespace(pid=7001, returncode=None, wait=Mock(return_value=0))
            state = {"popen": process, "pair": "module_core", "role": "core_worker", "directory": directory,
                "process": {"pid": 7001, "start_ticks": 1, "uid": os.geteuid(), "ppid": 7000,
                            "process_group": 7001, "session": 7001}, "request_pin": {"sha256": "0" * 64}}
            with patch.object(cap.os, "waitid", side_effect=ChildProcessError) as waitid:
                with self.assertRaisesRegex(ValueError, "kernel ECHILD"):
                    cap._owned_wait_one(state)
                waitid.assert_called_once_with(os.P_PID, 7001, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            process.wait.assert_not_called()
            self.assertNotIn("direct_wait_done", state)
            self.assertEqual(list(directory.iterdir()), [])
            event = SimpleNamespace(si_pid=7001, si_uid=os.geteuid(), si_signo=int(signal.SIGCHLD),
                                    si_code=int(os.CLD_EXITED), si_status=7)
            with patch.object(cap.os, "waitid", return_value=event):
                with self.assertRaisesRegex(ValueError, "differs from original kernel terminal"):
                    cap._owned_wait_one(state)
            process.wait.assert_called_once_with()
            kernel = cap.document((directory / "kernel-terminal.json").read_bytes())
            waited = cap.document((directory / "wait.json").read_bytes())
            self.assertEqual(kernel["terminal"]["si_status"], 7)
            self.assertEqual(kernel["returncode"], 7)
            self.assertEqual(waited["returncode"], 0)
            self.assertEqual(waited["kernel_returncode"], 7)
            self.assertIs(waited["kernel_terminal_matches_popen"], False)
            self.assertIs(state["direct_wait_done"], True)

    def test_all_task_token_queue_and_opaque_observations_share_one_stop_bound(self):
        parent = {"pid": 7000, "start_ticks": 1, "uid": 1001, "ppid": 6999,
                  "process_group": 7000, "session": 7000}
        for mode in ("tasks", "opaque", "queue"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as temporary:
                proc = Path(temporary).resolve() / "proc"
                tasks = proc / "7000/task"
                tasks.mkdir(parents=True)
                for i in range(64 if mode == "tasks" else 1):
                    thread = tasks / str(7000 + i)
                    thread.mkdir()
                    (thread / "children").write_text("" if mode == "tasks" else
                        " ".join(str(pid) for pid in range(7100, 7164)))
                def path(value):
                    text = os.fspath(value)
                    return proc / text[6:] if text.startswith("/proc/") else Path(value)
                def process(pid):
                    if pid == 7000:
                        return parent
                    if mode == "opaque":
                        raise PermissionError("inert unreadable child")
                    return {**parent, "pid": pid, "ppid": 7000, "start_ticks": pid}
                with patch.object(cap, "OWNED_MAX_CHILDREN", 32), patch.object(cap, "Path", side_effect=path), \
                        patch.object(cap, "_owned_proc", side_effect=process) as observed:
                    result = cap._owned_children(parent)
                self.assertLessEqual(observed.call_count, 32)
                self.assertLessEqual(len(result), 32)
                self.assertEqual(result["opaque-limit"], {"opaque": True,
                    "observed_parent": parent, "reason": "ObservationLimit"})
                self.assertTrue(any(row.get("opaque") is True for row in result.values()))


class OwnedMissingInterfaceControls(unittest.TestCase):
    def test_live_task_without_children_is_opaque_and_cannot_launch(self):
        parent = {"pid": 7000, "start_ticks": 1, "uid": os.geteuid(), "ppid": 6999,
                  "process_group": 7000, "session": 7000}
        with tempfile.TemporaryDirectory() as temporary:
            proc = Path(temporary).resolve() / "proc"
            task = proc / "7000/task/7000"
            task.mkdir(parents=True)
            def path(value):
                text = os.fspath(value)
                return proc / text[6:] if text.startswith("/proc/") else Path(value)
            with patch.object(cap, "Path", side_effect=path), patch.object(cap, "_owned_proc", return_value=parent), \
                    patch.object(cap.os, "getpid", return_value=7000), patch("subprocess.Popen") as launch:
                observed = cap._owned_children(parent)
                self.assertTrue(observed)
                self.assertTrue(any(row.get("opaque") is True for row in observed.values()))
                with self.assertRaises(ValueError):
                    cap._owned_launch(["unused-inert-command"], temporary, {}, 1)
                launch.assert_not_called()

    def test_only_bound_task_disappearance_can_be_ignored_and_replacement_is_refused(self):
        original_open = os.open
        for action in ("disappeared", "replaced"):
            with self.subTest(action=action), tempfile.TemporaryDirectory() as temporary:
                task = Path(temporary).resolve() / "task"
                task.mkdir()
                seen = []
                def opening(path, flags, *args, **kwargs):
                    if path == "children" and "dir_fd" in kwargs:
                        seen.append(kwargs["dir_fd"])
                        if action == "disappeared":
                            task.rmdir()
                        else:
                            task.rename(task.with_name("retained-old-task"))
                            task.mkdir()
                        raise FileNotFoundError("fixed inert missing children")
                    return original_open(path, flags, *args, **kwargs)
                with patch.object(cap.os, "open", side_effect=opening):
                    if action == "disappeared":
                        self.assertIsNone(cap._owned_task_children(task))
                    else:
                        with self.assertRaises(ValueError):
                            cap._owned_task_children(task)
                self.assertEqual(len(seen), 1)
                with self.assertRaises(OSError):
                    os.fstat(seen[0])

    def test_children_read_preserves_raw_text_original_bound_and_no_symlink(self):
        with tempfile.TemporaryDirectory() as temporary:
            task = Path(temporary).resolve() / "task"
            task.mkdir()
            children = task / "children"
            for body in (b"", b"7001 7002 ", b"2 " * 32768):
                children.write_bytes(body)
                self.assertEqual(cap._owned_task_children(task).encode("ascii"), body)
            children.write_bytes(b"2" * 65537)
            with self.assertRaises(ValueError):
                cap._owned_task_children(task)
            children.unlink()
            (task / "other").write_text("7001 ")
            children.symlink_to("other")
            with self.assertRaises(OSError):
                cap._owned_task_children(task)

    def test_empty_task_inventory_and_unavailable_live_owner_never_mean_no_children(self):
        parent = {"pid": 7000, "start_ticks": 1, "uid": os.geteuid(), "ppid": 6999,
                  "process_group": 7000, "session": 7000}
        with tempfile.TemporaryDirectory() as temporary:
            proc = Path(temporary).resolve() / "proc"
            (proc / "7000/task").mkdir(parents=True)
            def path(value):
                text = os.fspath(value)
                return proc / text[6:] if text.startswith("/proc/") else Path(value)
            with patch.object(cap, "Path", side_effect=path), patch.object(cap, "_owned_proc", return_value=parent):
                missing_tasks = cap._owned_children(parent)
            with patch.object(cap, "_owned_proc", side_effect=FileNotFoundError("inert live-owner coordinate missing")):
                missing_owner = cap._owned_children(parent)
            for observed in (missing_tasks, missing_owner):
                self.assertTrue(observed)
                self.assertTrue(any(row.get("opaque") is True for row in observed.values()))

    def test_every_explicit_popen_has_a_fresh_child_interface_and_owner_birth_guard(self):
        functions = {n.name: n for n in ast.parse(SOURCE.read_bytes()).body if isinstance(n, ast.FunctionDef)}
        launch = functions["_owned_launch"]
        named = [(n.lineno, n.func.id) for n in ast.walk(launch)
                 if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)]
        popen = [n for n in ast.walk(launch) if isinstance(n, ast.Call)
                 and isinstance(n.func, ast.Attribute) and n.func.attr == "Popen"]
        self.assertEqual(len(popen), 1)
        self.assertEqual(len([name for _, name in named if name == "_owned_children"]), 1)
        self.assertEqual(len([name for _, name in named if name == "_owned_proc"]), 2)
        self.assertTrue(all(line < popen[0].lineno for line, name in named
                            if name in {"_owned_children", "_owned_proc", "require"}))
        source = ast.get_source_segment(SOURCE.read_text(), launch)
        self.assertIn('row.get("opaque") is True', source)
        self.assertIn('stdin=subprocess.DEVNULL', source)
        self.assertIn('start_new_session=True', source)


class OwnedBlockedHistoryControls(unittest.TestCase):
    def test_historical_opaque_and_foreign_uid_block_cleanup_and_readonly_admission_even_after_echild(self):
        parent = {"pid": 7000, "start_ticks": 1, "uid": os.geteuid(), "ppid": 6999,
                  "process_group": 7000, "session": 7000}
        opaque = {"opaque": True, "observed_parent": parent, "reason": "FileNotFoundError"}
        foreign = {**parent, "pid": 7001, "ppid": 7000, "uid": parent["uid"] + 1}
        for blocked in (opaque, foreign):
            with self.subTest(blocked=blocked), \
                    patch.object(cap, "_owned_children", side_effect=[{7001: blocked}, {}, {}]) as children, \
                    patch.object(cap.os, "waitpid", side_effect=ChildProcessError) as waitpid, \
                    patch.object(cap, "_owned_signal") as signal_child, \
                    patch.object(cap.time, "monotonic_ns", side_effect=[100, 101, 102]):
                result = cap._owned_cleanup(parent, [], cancel=False)
            self.assertEqual(children.call_count, 3)
            waitpid.assert_called_once_with(-1, os.WNOHANG)
            signal_child.assert_not_called()
            self.assertEqual(result["blocked_observations"], [blocked])
            self.assertEqual(result["remaining"], [])
            self.assertEqual(result["pending_direct_pids"], [])
            self.assertEqual(result["errors"], [])
            self.assertIs(result["echild_observed"], True)
            self.assertIs(result["direct_statuses_all_waited"], True)
            self.assertIs(result["complete"], False)
            with self.assertRaises(ValueError):
                cap._owned_clean(result)
            with self.assertRaises(ValueError):
                cap._owned_clean({**result, "complete": True})
            cap._owned_clean({**result, "complete": True, "blocked_observations": []})


def adopted_test_fixture(parent=None, *, started=1):
    parent = parent or {"pid": 7000, "start_ticks": 1, "uid": 1001, "ppid": 6999,
                        "process_group": 7000, "session": 7000}
    request = {"pair": "module_core", "source_commits": {"runtime": "a" * 40, "hepta": "b" * 40},
        "parent_process": parent, "boot_id": "fixed-inert-boot", "created_monotonic_ns": started,
        "role_order": ["module_mcp", "core_worker"]}
    request_pin = {"sha256": "c" * 64}
    ledger = {"schema": cap.OWNED_SCHEMA + "-adopted-reaps.v1", "pair": request["pair"],
        "pair_request_sha256": request_pin["sha256"], "source_commits": request["source_commits"],
        "parent_process": parent, "boot_id": request["boot_id"], "records": [], "errors": [],
        "observation_bound": cap.OWNED_MAX_CHILDREN, "file_byte_bound": 64 << 20,
        "started_monotonic_ns": started, "finished_monotonic_ns": None}
    roles = {"module_mcp": {"process": {**parent, "pid": 7100, "ppid": parent["pid"], "start_ticks": 9}},
             "core_worker": {"process": None}}
    cleanup = {"started_monotonic_ns": 500, "finished_monotonic_ns": 600}
    return SimpleNamespace(parent=parent, request=request, request_pin=request_pin, ledger=ledger,
                           roles=roles, cleanup=cleanup, running=[])


class OwnedAdoptedKernelControls(unittest.TestCase):
    def terminal(self, pid=7001, uid=1001, status=255, code=None):
        import signal
        return SimpleNamespace(si_pid=pid, si_uid=uid, si_signo=int(signal.SIGCHLD),
                               si_code=int(os.CLD_EXITED if code is None else code), si_status=status)

    @contextmanager
    def observation(self, frames=None, *, child=None, process=None, fixture=None):
        value = fixture or adopted_test_fixture()
        child = child or {**value.parent, "pid": 7001, "ppid": value.parent["pid"], "start_ticks": 2}
        terminal = self.terminal()
        frames = [terminal, terminal, terminal, None] if frames is None else frames
        def observed(pid):
            if pid == value.parent["pid"]:
                return value.parent
            if process is not None:
                return process(pid)
            self.assertEqual(pid, child["pid"])
            return child
        with patch.object(cap.os, "getpid", return_value=value.parent["pid"]), \
                patch.object(cap, "_owned_proc", side_effect=observed), \
                patch.object(cap.os, "waitid", side_effect=frames) as waitid, \
                patch.object(cap.os, "pidfd_open", return_value=90) as pidfd, \
                patch.object(cap.os, "close") as close, \
                patch.object(cap.os, "waitpid") as waitpid, \
                patch.object(cap, "_owned_signal") as signal_child, \
                patch.object(cap.time, "monotonic_ns", return_value=100):
            value.waitid, value.pidfd, value.close = waitid, pidfd, close
            value.waitpid, value.signal_child = waitpid, signal_child
            yield value

    def check(self, value):
        value.ledger["finished_monotonic_ns"] = 900
        cap._owned_check_adopted(value.ledger, value.request, value.request_pin,
                                value.roles, value.cleanup, 1000)

    def test_terminal_reap_keeps_proc_owner_and_kernel_real_uids_distinct(self):
        for real_uid in (1001, 0):
            with self.subTest(real_uid=real_uid):
                terminal = self.terminal(uid=real_uid)
                child = {"pid": 7001, "start_ticks": 2, "uid": 0, "ppid": 7000,
                         "process_group": 7001, "session": 7001}
                with self.observation([terminal, terminal, terminal, None], child=child) as value:
                    cap._owned_reap_adopted(value.parent, [], value.ledger, phase="running")
                    self.assertEqual(value.waitid.call_args_list, [
                        unittest.mock.call(os.P_ALL, 0, os.WEXITED | os.WNOHANG | os.WNOWAIT),
                        unittest.mock.call(os.P_PIDFD, 90, os.WEXITED | os.WNOHANG | os.WNOWAIT),
                        unittest.mock.call(os.P_PIDFD, 90, os.WEXITED | os.WNOHANG),
                        unittest.mock.call(os.P_ALL, 0, os.WEXITED | os.WNOHANG | os.WNOWAIT)])
                    value.signal_child.assert_not_called()
                    value.waitpid.assert_not_called()
                    value.close.assert_called_once_with(90)
                    row = value.ledger["records"][0]
                    self.assertEqual(row["proc_owner_uid"], 0)
                    self.assertEqual(row["kernel_real_uid"], real_uid)
                    self.assertEqual(row["returncode"], 255)
                    self.assertEqual(row["discovery_terminal"], row["pidfd_terminal"])
                    self.assertEqual(row["discovery_terminal"], row["reaped_terminal"])
                    self.check(value)

    def test_direct_popen_terminal_keeps_its_original_wait_and_must_make_progress(self):
        for progress in (True, False):
            state = {"popen": SimpleNamespace(pid=7001), "process": {"pid": 7001, "start_ticks": 2}}
            terminal = self.terminal()
            def direct_wait(actual):
                self.assertIs(actual, state)
                if progress:
                    actual["direct_wait_done"] = True
                return True
            with self.subTest(progress=progress), self.observation([terminal, None]) as value, \
                    patch.object(cap, "_owned_wait_one", side_effect=direct_wait) as waited:
                if progress:
                    cap._owned_reap_adopted(value.parent, [state], value.ledger, phase="running")
                    self.assertEqual(value.ledger["errors"], [])
                    self.assertEqual(value.waitid.call_count, 2)
                else:
                    with self.assertRaisesRegex(ValueError, "Popen terminal"):
                        cap._owned_reap_adopted(value.parent, [state], value.ledger, phase="running")
                    self.assertEqual(value.waitid.call_count, 1)
                    self.assertTrue(value.ledger["errors"])
                waited.assert_called_once_with(state)
                value.pidfd.assert_not_called()
                value.waitpid.assert_not_called()
                self.assertEqual(value.ledger["records"], [])

    def test_reused_completed_popen_number_requires_a_distinct_birth(self):
        for same_birth in (True, False):
            old = {"pid": 7001, "start_ticks": 2, "uid": 1001, "ppid": 7000,
                   "process_group": 7001, "session": 7001}
            child = {**old, "start_ticks": 2 if same_birth else 3}
            state = {"popen": SimpleNamespace(pid=7001), "process": old, "direct_wait_done": True}
            with self.subTest(same_birth=same_birth), self.observation(child=child) as value:
                value.roles["module_mcp"]["process"] = old
                if same_birth:
                    with self.assertRaisesRegex(ValueError, "Popen child's status"):
                        cap._owned_reap_adopted(value.parent, [state], value.ledger, phase="running")
                    self.assertEqual(value.waitid.call_count, 1)
                else:
                    cap._owned_reap_adopted(value.parent, [state], value.ledger, phase="running")
                    self.check(value)
                    self.assertEqual(value.ledger["records"][0]["process"]["start_ticks"], 3)
                value.close.assert_called_once_with(90)
                value.waitpid.assert_not_called()

    def test_pidfd_terminal_disagreement_never_consumes_an_unbound_status(self):
        terminal = self.terminal()
        for key, changed in (("si_pid", 7002), ("si_uid", 0), ("si_status", 7),
                             ("si_code", int(os.CLD_KILLED)), ("si_signo", 1)):
            wrong = SimpleNamespace(**{**vars(terminal), key: changed})
            with self.subTest(field=key), self.observation([terminal, wrong]) as value:
                with self.assertRaisesRegex(ValueError, "pidfd terminal"):
                    cap._owned_reap_adopted(value.parent, [], value.ledger, phase="running")
                self.assertEqual(value.waitid.call_count, 2)
                self.assertTrue(all(call.args[2] & os.WNOWAIT for call in value.waitid.call_args_list))
                self.assertEqual(value.ledger["records"][0]["pidfd_terminal"][key], changed)
                self.assertEqual(value.ledger["records"][0]["error"], "ValueError")
                self.assertTrue(value.ledger["errors"])
                value.close.assert_called_once_with(90)
                value.signal_child.assert_not_called()

    def test_consuming_wait_must_supply_the_same_complete_original_terminal(self):
        terminal = self.terminal()
        wrong = self.terminal(status=7)
        for result in (wrong, None, ChildProcessError("inert stolen terminal")):
            with self.subTest(result=repr(result)), self.observation([terminal, terminal, result]) as value:
                with self.assertRaises((ValueError, ChildProcessError)):
                    cap._owned_reap_adopted(value.parent, [], value.ledger, phase="running")
                self.assertEqual(value.waitid.call_count, 3)
                self.assertEqual(value.waitid.call_args.args, (os.P_PIDFD, 90, os.WEXITED | os.WNOHANG))
                self.assertTrue(value.ledger["errors"])
                self.assertIsNotNone(value.ledger["records"][0]["error"])
                with self.assertRaises(ValueError):
                    self.check(value)
                value.close.assert_called_once_with(90)

    def test_wrong_parent_changed_birth_and_opaque_process_are_not_reaped(self):
        for failure in ("parent", "birth", "opaque"):
            observed = [0]
            def process(pid):
                observed[0] += 1
                if failure == "opaque":
                    raise PermissionError("inert opaque process")
                return {"pid": pid, "start_ticks": 3 if failure == "birth" and observed[0] > 1 else 2,
                        "uid": 1001, "ppid": 7999 if failure == "parent" else 7000,
                        "process_group": 7001, "session": 7001}
            with self.subTest(failure=failure), self.observation(process=process) as value:
                with self.assertRaises((ValueError, PermissionError)):
                    cap._owned_reap_adopted(value.parent, [], value.ledger, phase="running")
                self.assertTrue(all(call.args[2] & os.WNOWAIT for call in value.waitid.call_args_list))
                self.assertTrue(value.ledger["errors"])
                value.signal_child.assert_not_called()
                value.close.assert_called_once_with(90)

    def test_no_waitable_child_and_echild_keep_their_different_meanings(self):
        with self.observation([None]) as value:
            cap._owned_reap_adopted(value.parent, [], value.ledger, phase="running")
            self.assertEqual(value.ledger["records"], [])
            self.assertEqual(value.ledger["errors"], [])
            self.assertNotIn("complete", value.ledger)
            value.pidfd.assert_not_called()
        for pending in (False, True):
            states = [{"popen": SimpleNamespace(pid=7001)}] if pending else []
            with self.subTest(pending=pending), self.observation([ChildProcessError("inert ECHILD")]) as value:
                if pending:
                    with self.assertRaisesRegex(ValueError, "ECHILD"):
                        cap._owned_reap_adopted(value.parent, states, value.ledger, phase="running")
                    self.assertTrue(value.ledger["errors"])
                else:
                    cap._owned_reap_adopted(value.parent, states, value.ledger, phase="running")
                    self.assertEqual(value.ledger["errors"], [])
                value.pidfd.assert_not_called()
                value.waitpid.assert_not_called()

    def test_original_history_refusals_survive_the_new_cleanup_drain(self):
        parent = adopted_test_fixture().parent
        foreign = {**parent, "pid": 7001, "ppid": parent["pid"], "uid": 0}
        opaque = {"opaque": True, "observed_parent": parent, "reason": "ObservationLimit"}
        for blocked in (foreign, opaque):
            ticks = [100]
            def clock():
                ticks[0] += 1
                return ticks[0]
            with self.subTest(blocked=blocked), self.observation([None]) as value, \
                    patch.object(cap, "_owned_children", side_effect=[{7001: blocked}, {}, {}]), \
                    patch.object(cap.os, "waitpid", side_effect=ChildProcessError), \
                    patch.object(cap.time, "monotonic_ns", side_effect=clock):
                result = cap._owned_cleanup(parent, [], cancel=False, adopted=value.ledger)
                self.assertEqual(result["blocked_observations"], [blocked])
                self.assertEqual(result["remaining"], [])
                self.assertIs(result["echild_observed"], True)
                self.assertIs(result["complete"], False)
                self.assertEqual(value.ledger["errors"], [])
                value.signal_child.assert_not_called()
                with self.assertRaises(ValueError):
                    cap._owned_clean(result)

    def test_cancel_deadline_and_cumulative_original_count_are_bounded(self):
        with self.observation([]) as value:
            cap._owned_reap_adopted(value.parent, [], value.ledger, phase="running", cancel={"signal": 15})
            value.waitid.assert_not_called()
            self.assertEqual(value.ledger["records"], [])
        with self.observation([]) as value:
            with self.assertRaisesRegex(ValueError, "cleanup bound"):
                cap._owned_reap_adopted(value.parent, [], value.ledger, phase="cleanup", deadline=100)
            value.waitid.assert_not_called()
            self.assertTrue(value.ledger["errors"])
        with patch.object(cap, "OWNED_MAX_CHILDREN", 4), self.observation([self.terminal()]) as value:
            value.ledger["records"] = [None] * 3
            with self.assertRaisesRegex(ValueError, "existing observation bound"):
                cap._owned_reap_adopted(value.parent, [], value.ledger, phase="running")
            value.pidfd.assert_not_called()
            self.assertEqual(value.waitid.call_count, 1)
            self.assertEqual(len(value.ledger["records"]), 3)
        states = [{"popen": SimpleNamespace(pid=7001 + i)} for i in range(3)]
        def advance(state):
            state["direct_wait_done"] = True
            return True
        with patch.object(cap, "OWNED_MAX_CHILDREN", 4), \
                self.observation([self.terminal(pid=7001 + i) for i in range(3)]) as value, \
                patch.object(cap, "_owned_wait_one", side_effect=advance):
            with self.assertRaisesRegex(ValueError, "existing observation bound"):
                cap._owned_reap_adopted(value.parent, states, value.ledger, phase="running")
            self.assertEqual(value.waitid.call_count, 3)
            value.pidfd.assert_not_called()
            self.assertTrue(value.ledger["errors"])

    def test_complete_ledger_binds_lineage_each_birth_and_all_kernel_fields(self):
        with self.observation() as value:
            cap._owned_reap_adopted(value.parent, [], value.ledger, phase="running")
            self.check(value)
        changes = (
            (("pair",), "core_generation"), (("pair_request_sha256",), "d" * 64),
            (("source_commits", "runtime"), "e" * 40), (("boot_id",), "another-boot"),
            (("parent_process", "start_ticks"), 99), (("observation_bound",), cap.OWNED_MAX_CHILDREN + 1),
            (("file_byte_bound",), (64 << 20) + 1), (("records", 0, "sequence"), True),
            (("records", 0, "process", "ppid"), 7999), (("records", 0, "proc_owner_uid"), 0),
            (("records", 0, "kernel_real_uid"), 0), (("records", 0, "pidfd_terminal", "si_status"), 7),
            (("records", 0, "reaped_terminal", "si_uid"), 0), (("records", 0, "returncode"), False),
            (("records", 0, "pidfd_bound"), False), (("records", 0, "direct_popen_child"), True),
            (("records", 0, "phase"), "cleanup"), (("records", 0, "reaped_monotonic_ns"), 700),
            (("records", 0, "error"), "OSError"), (("errors",), [{"type": "OSError"}]),
        )
        for path, replacement in changes:
            bad = deepcopy(value.ledger)
            target = bad
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = replacement
            with self.subTest(path=path), self.assertRaises(ValueError):
                cap._owned_check_adopted(bad, value.request, value.request_pin,
                                        value.roles, value.cleanup, 1000)
        duplicate = deepcopy(value.ledger)
        duplicate["records"].append({**deepcopy(duplicate["records"][0]), "sequence": 1})
        with self.assertRaisesRegex(ValueError, "duplicates"):
            cap._owned_check_adopted(duplicate, value.request, value.request_pin,
                                    value.roles, value.cleanup, 1000)
        stolen = {"module_mcp": {"process": value.ledger["records"][0]["process"]}}
        for roles in (stolen, {"module_mcp": {"process": None}}):
            with self.subTest(roles=roles), self.assertRaises(ValueError):
                cap._owned_check_adopted(value.ledger, value.request, value.request_pin,
                                        roles, value.cleanup, 1000)

    def retained_custody(self, root, value):
        """Closed inert metadata originals; no business-role qualification."""
        root.mkdir(mode=0o700, parents=True)
        request = {**deepcopy(value.request), "schema": cap.OWNED_SCHEMA + "-pair-request.v1"}
        request_pin = cap._owned_create(root / "request.json", request)
        cleanup = {"schema": cap.OWNED_SCHEMA + "-cleanup.v1", "complete": True,
            "echild_observed": True, "direct_statuses_all_waited": True,
            "pending_direct_pids": [], "remaining": [], "events": [], "blocked_observations": [],
            "adopted_reaps": [], "errors": [], "cancel_requested": False,
            "started_monotonic_ns": 500, "finished_monotonic_ns": 600,
            "cleanup_bound_seconds": 3, "bound_exceeded": False}
        cleanup_pin = cap._owned_create(root / "cleanup.json", cleanup)
        ledger = {**deepcopy(value.ledger), "pair_request_sha256": request_pin["sha256"]}
        pin = cap._owned_create(root / "adopted-reaps.json", ledger)
        role_pins, role_values = {}, {}
        for role, prior in value.roles.items():
            directory = root / role
            directory.mkdir(mode=0o700)
            started = prior["process"] is not None
            role_request = {"schema": cap.OWNED_SCHEMA + "-role-request.v1", "pair": request["pair"],
                "role": role, "pair_request_sha256": request_pin["sha256"],
                "source_commits": request["source_commits"], "eligibility": {"eligible": started},
                "plan": None, "preparation_error": None}
            role_request_pin = cap._owned_create(directory / "request.json", role_request)
            process = deepcopy(prior["process"])
            if process is not None:
                process["process_group"] = process["session"] = process["pid"]
            result = {"schema": cap.OWNED_SCHEMA + "-role-terminal.v1", "pair": request["pair"],
                "role": role, "request": role_request_pin, "eligible": started, "started": started,
                "spawn": None, "process": process, "wait": None, "returncode": 7 if started else None,
                "cancel_signal": None, "spawn_error": None, "launch_log": None, "inputs_unchanged": True,
                "readback_error": None, "cleanup": cleanup_pin, "finished_originals": {},
                "originals_errors": {}, "finished_monotonic_ns": 700}
            role_values[role] = result
            role_pins[role] = cap._owned_create(directory / "terminal.json", result)
        terminal = {"schema": cap.OWNED_SCHEMA + "-pair-terminal.v2", "pair": request["pair"],
            "request_sha256": request_pin["sha256"], "roles": role_pins, "cleanup": cleanup_pin,
            "adopted": pin, "adopted_error": None, "cancel_signal": None, "parent_error": None,
            "status": "HOLD", "safe_to_start_next_pair": True, "exit_code_intended": 0,
            "parent_exit_observed_here": False, "finished_monotonic_ns": 1000}
        cap._owned_create(root / "terminal.json", terminal)
        return SimpleNamespace(root=root, request=request, request_pin=request_pin,
            cleanup=cleanup, cleanup_pin=cleanup_pin, ledger=ledger, pin=pin,
            role_values=role_values, role_pins=role_pins, terminal=terminal)

    @contextmanager
    def mutable_custody_fixture(self, path):
        """Edit only an inert test original, then restore its production mode."""
        path = Path(path)
        before = path.lstat()
        self.assertTrue(stat.S_ISREG(before.st_mode))
        self.assertEqual(before.st_uid, os.geteuid())
        self.assertEqual(before.st_nlink, 1)
        self.assertEqual(stat.S_IMODE(before.st_mode), 0o400)
        path.chmod(0o600)
        try:
            yield path
        finally:
            path.chmod(0o400)
            after = path.lstat()
            self.assertEqual((after.st_dev, after.st_ino, after.st_uid, after.st_gid, after.st_nlink),
                             (before.st_dev, before.st_ino, before.st_uid, before.st_gid, before.st_nlink))
            self.assertEqual(stat.S_IMODE(after.st_mode), 0o400)

    def test_readmission_uses_the_complete_original_ledger_pin(self):
        with self.observation() as value:
            cap._owned_reap_adopted(value.parent, [], value.ledger, phase="running")
            self.check(value)
        cases = ("bytes", "missing_custody", "failed_custody", "oversize_declared", "oversize_actual",
            "role_oversize_declared", "role_oversize_actual", "role_pin_extra_field", "role_pin_bool_bytes",
            "role_redirect", "request_schema", "request_pair", "role_order_duplicate", "role_order_reverse",
            "role_order_absolute", "role_order_extra", "missing_role", "extra_role", "role_schema", "role_pair",
            "role_name", "role_cleanup", "role_before_cleanup", "role_noncanonical", "role_missing_field", "process_bool_pid",
            "process_bool_birth", "process_wrong_parent", "process_wrong_owner", "process_wrong_session",
            "process_zero_birth", "ineligible_process", "unstarted_process", "started_no_process",
            "role_bool_started", "role_bool_eligible", "duplicate_direct_birth")
        for corruption in cases:
            with self.subTest(corruption=corruption), tempfile.TemporaryDirectory() as temporary:
                current = self.retained_custody(Path(temporary).resolve() / "pair" / "module_core", value)
                root, request, request_pin = current.root, current.request, current.request_pin
                terminal, ledger = current.terminal, current.ledger
                # A nonzero started sibling plus an ineligible/unstarted sibling
                # is valid ownership metadata; business outcome remains separate.
                self.assertEqual(current.role_values["module_mcp"]["returncode"], 7)
                self.assertIs(current.role_values["core_worker"]["eligible"], False)
                self.assertEqual(cap._owned_read_adopted(root, request, request_pin,
                                                        terminal, current.cleanup), ledger)
                if corruption in {"oversize_declared", "role_oversize_declared", "role_pin_extra_field",
                        "role_pin_bool_bytes", "role_redirect", "request_schema", "request_pair",
                        "role_order_duplicate", "role_order_reverse", "role_order_absolute",
                        "role_order_extra", "missing_role", "extra_role"}:
                    if corruption == "oversize_declared":
                        terminal["adopted"] = {**current.pin, "bytes": (64 << 20) + 1}
                    elif corruption == "role_oversize_declared":
                        terminal["roles"]["core_worker"] = {**terminal["roles"]["core_worker"],
                                                           "bytes": (64 << 20) + 1}
                    elif corruption == "role_pin_extra_field":
                        terminal["roles"]["core_worker"] = {**terminal["roles"]["core_worker"], "extra": 0}
                    elif corruption == "role_pin_bool_bytes":
                        terminal["roles"]["core_worker"] = {**terminal["roles"]["core_worker"], "bytes": True}
                    elif corruption == "role_redirect":
                        terminal["roles"]["core_worker"] = {**terminal["roles"]["core_worker"],
                                                           "path": str(root / "module_mcp" / "terminal.json")}
                    elif corruption == "request_schema":
                        request["schema"] = "inert-unknown-request.v1"
                    elif corruption == "request_pair":
                        request["pair"] = "core_generation"
                    elif corruption == "role_order_duplicate":
                        request["role_order"] = ["module_mcp", "module_mcp"]
                    elif corruption == "role_order_reverse":
                        request["role_order"] = ["core_worker", "module_mcp"]
                    elif corruption == "role_order_absolute":
                        request["role_order"] = ["/inert-role", "core_worker"]
                    elif corruption == "role_order_extra":
                        request["role_order"].append("unknown_role")
                    elif corruption == "missing_role":
                        del terminal["roles"]["core_worker"]
                    else:
                        terminal["roles"]["unknown_role"] = terminal["roles"]["core_worker"]
                    with patch.object(cap, "_owned_file") as opened, self.assertRaises(ValueError):
                        cap._owned_read_adopted(root, request, request_pin, terminal, current.cleanup)
                    opened.assert_not_called()
                    continue
                if corruption in {"oversize_actual", "role_oversize_actual"}:
                    target = root / ("adopted-reaps.json" if corruption == "oversize_actual"
                                     else "core_worker/terminal.json")
                    with self.mutable_custody_fixture(target), target.open("r+b") as stream:
                        stream.truncate((64 << 20) + 1)  # Sparse; never read a large payload.
                    oversized = (target.stat().st_dev, target.stat().st_ino)
                    original_read = os.read
                    def bounded_read(descriptor, count):
                        observed = os.fstat(descriptor)
                        self.assertNotEqual((observed.st_dev, observed.st_ino), oversized,
                                            "oversized custody payload was read")
                        return original_read(descriptor, count)
                    with patch.object(cap.os, "read", side_effect=bounded_read), self.assertRaises(ValueError):
                        cap._owned_read_adopted(root, request, request_pin, terminal, current.cleanup)
                    continue
                if corruption == "bytes":
                    with self.mutable_custody_fixture(root / "adopted-reaps.json") as path:
                        path.write_bytes(cap.wire({**ledger, "records": []}))
                elif corruption == "missing_custody":
                    del terminal["adopted_error"]
                elif corruption == "failed_custody":
                    terminal["adopted_error"] = "OSError"
                else:
                    role = "core_worker" if corruption == "duplicate_direct_birth" else "module_mcp"
                    result = deepcopy(current.role_values[role])
                    if corruption == "role_schema":
                        result["schema"] = "inert-unknown-role.v1"
                    elif corruption == "role_pair":
                        result["pair"] = "core_generation"
                    elif corruption == "role_name":
                        result["role"] = "core_worker"
                    elif corruption == "role_cleanup":
                        result["cleanup"] = {**current.cleanup_pin, "sha256": "d" * 64}
                    elif corruption == "role_before_cleanup":
                        result["finished_monotonic_ns"] = current.cleanup["finished_monotonic_ns"] - 1
                    elif corruption == "role_missing_field":
                        del result["process"]
                    elif corruption == "process_bool_pid":
                        result["process"]["pid"] = True
                    elif corruption == "process_bool_birth":
                        result["process"]["start_ticks"] = True
                    elif corruption == "process_wrong_parent":
                        result["process"]["ppid"] += 1
                    elif corruption == "process_wrong_owner":
                        result["process"]["uid"] += 1
                    elif corruption == "process_wrong_session":
                        result["process"]["session"] += 1
                    elif corruption == "process_zero_birth":
                        result["process"]["start_ticks"] = 0
                    elif corruption == "ineligible_process":
                        result["eligible"] = False
                    elif corruption == "unstarted_process":
                        result["started"] = False
                    elif corruption == "started_no_process":
                        result["process"] = None
                    elif corruption == "role_bool_started":
                        result["started"] = 1
                    elif corruption == "role_bool_eligible":
                        result["eligible"] = 1
                    elif corruption == "duplicate_direct_birth":
                        result.update(eligible=True, started=True,
                                      process=deepcopy(current.role_values["module_mcp"]["process"]))
                    else:
                        self.assertEqual(corruption, "role_noncanonical")
                    path = root / role / "terminal.json"
                    with self.mutable_custody_fixture(path):
                        path.write_bytes((json.dumps(result, sort_keys=True, indent=2).encode() + b"\n")
                                         if corruption == "role_noncanonical" else cap.wire(result))
                    # Recompute the real file pin, so schema/lineage refusal
                    # cannot pass merely because a stale digest was supplied.
                    _, terminal["roles"][role] = cap._owned_file(path, 64 << 20)
                with self.assertRaises(ValueError):
                    cap._owned_read_adopted(root, request, request_pin, terminal, current.cleanup)

    def test_previous_pair_rejects_unclosed_roles_before_reading_any_custody_payload(self):
        with self.observation() as value:
            cap._owned_reap_adopted(value.parent, [], value.ledger, phase="running")
            self.check(value)
        for corruption in ("duplicate_order", "absolute_order", "second_redirect", "second_declared_oversize"):
            with self.subTest(corruption=corruption), tempfile.TemporaryDirectory() as temporary:
                base = Path(temporary).resolve()
                current = self.retained_custody(base / "pair" / "module_core", value)
                if corruption == "duplicate_order":
                    current.request["role_order"] = ["module_mcp", "module_mcp"]
                elif corruption == "absolute_order":
                    current.request["role_order"] = ["/inert-role", "core_worker"]
                elif corruption == "second_redirect":
                    current.terminal["roles"]["core_worker"] = {
                        **current.terminal["roles"]["core_worker"], "path": str(base / "terminal.json")}
                else:
                    current.terminal["roles"]["core_worker"] = {
                        **current.terminal["roles"]["core_worker"], "bytes": (64 << 20) + 1}
                with self.mutable_custody_fixture(current.root / "request.json") as path:
                    path.write_bytes(cap.wire(current.request))
                _, current.request_pin = cap._owned_file(current.root / "request.json", 64 << 20)
                current.terminal["request_sha256"] = current.request_pin["sha256"]
                with self.mutable_custody_fixture(current.root / "terminal.json") as path:
                    path.write_bytes(cap.wire(current.terminal))
                allowed = [current.root / name for name in ("terminal.json", "request.json", "cleanup.json")]
                original_file, opened = cap._owned_file, []
                def closed_file(path, *args, **kwargs):
                    selected = Path(path).absolute()
                    self.assertIn(selected, allowed, "unadmitted custody payload was selected")
                    opened.append(selected)
                    return original_file(path, *args, **kwargs)
                steps = {"owned_module_core": {"outcome": "success",
                                              "outputs": {"safe_to_start_next_pair": "true"}}}
                with patch.object(cap, "_owned_dead", return_value=True), \
                        patch.object(cap, "_owned_file", side_effect=closed_file), \
                        self.assertRaisesRegex(ValueError, "custody|role|metadata|integer"):
                    cap._owned_previous(base, "core_generation", current.request["source_commits"], steps)
                self.assertEqual(opened, allowed)


class OwnedTinyProcessControls(unittest.TestCase):
    """Only fixed tiny Python children. The approved outer observer must own
    adopted descendants too: child sessions deliberately differ from its group.
    No Runtime, HIA, SSH, generated image, or arbitrary caller command is run.
    """
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="owned-overlap-tiny-")
        self.root = Path(self.temp.name).resolve()
        self.parent = cap._owned_proc(os.getpid())
        self.assertEqual(cap._owned_children(self.parent), {})
        self.states = []
        cap._owned_subreaper(True)

    def tearDown(self):
        try:
            if cap._owned_children(self.parent) or any(not s.get("direct_wait_done") for s in self.states):
                result = cap._owned_cleanup(self.parent, self.states, cancel=True)
                self.assertIs(result["complete"], True, result)
            cap._owned_subreaper(False)
        finally:
            self.temp.cleanup()

    def launch(self, code):
        # Only this test helper supplies these fixed -c programs; production's
        # pair CLI has no executable, code, shell or generic argv input.
        index = len(self.states)
        self.assertLess(index, 2)
        role = cap.OWNED_PAIRS["module_core"][index]
        directory = self.root / role
        directory.mkdir(mode=0o700)
        log = directory / "tiny.log"
        fd = os.open(log, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            process = cap._owned_launch([cap.sys.executable, "-I", "-B", "-c", code], str(self.root),
                {"PATH": os.defpath, "LANG": "C", "LC_ALL": "C"}, fd)
        finally:
            os.close(fd)
        state = {"pair": "module_core", "role": role, "directory": directory, "popen": process,
                 "process": cap._owned_proc(process.pid), "request_pin": {"sha256": "0" * 64}, "wait": None}
        self.states.append(state)
        self.assertEqual(state["process"]["ppid"], self.parent["pid"])
        self.assertEqual(state["process"]["session"], process.pid)
        return state, log

    def ready(self, log):
        stop = cap.time.monotonic() + 2.0
        while cap.time.monotonic() < stop:
            if b"READY\n" in log.read_bytes():
                return
            cap.time.sleep(0.01)
        self.fail("bounded tiny child did not publish READY; cleanup retains the failed case")

    def wait_leaders(self):
        stop = cap.time.monotonic() + 2.0
        while cap.time.monotonic() < stop and any(not s.get("direct_wait_done") for s in self.states):
            for state in self.states:
                cap._owned_wait_one(state)
            cap.time.sleep(0.01)
        self.assertTrue(all(s.get("direct_wait_done") for s in self.states))

    def test_both_real_direct_waits_keep_zero_and_nonzero_before_generic_reap(self):
        first, _ = self.launch("raise SystemExit(0)")
        second, _ = self.launch("raise SystemExit(7)")
        original_waitpid = os.waitpid
        seen = []
        def checked_waitpid(pid, flags):
            if pid == -1:
                self.assertTrue(all(s.get("direct_wait_done") for s in self.states),
                                "generic reap would steal an unobserved Popen status")
                seen.append(pid)
            return original_waitpid(pid, flags)
        with patch.object(cap.os, "waitpid", side_effect=checked_waitpid):
            self.wait_leaders()
            cleanup = cap._owned_cleanup(self.parent, self.states, cancel=False)
        self.assertEqual(first["wait"]["returncode"], 0)
        self.assertEqual(second["wait"]["returncode"], 7)
        self.assertTrue(seen)
        cap._owned_clean(cleanup)
        for state in self.states:
            self.assertEqual(cap.document((state["directory"] / "wait.json").read_bytes())["returncode"],
                             state["popen"].returncode)
            kernel = cap.document((state["directory"] / "kernel-terminal.json").read_bytes())
            self.assertEqual(kernel["terminal"]["si_pid"], state["popen"].pid)
            self.assertEqual(kernel["returncode"], state["popen"].returncode)
            self.assertIs(kernel["does_not_reap"], True)
            self.assertIs(state["wait"]["kernel_terminal_matches_popen"], True)

    def test_cancel_reaps_owned_leader_and_escaped_session_descendant(self):
        child = "import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); print('CHILD',flush=True); time.sleep(10)"
        code = "import subprocess,sys,time; subprocess.Popen([sys.executable,'-I','-B','-c'," + repr(child) + \
               "],start_new_session=True); print('READY',flush=True); time.sleep(10)"
        state, log = self.launch(code)
        stop = cap.time.monotonic() + 2.0
        while cap.time.monotonic() < stop:
            observed = log.read_bytes()
            if b"READY\n" in observed and b"CHILD\n" in observed:
                break
            cap.time.sleep(0.01)
        else:
            self.fail("bounded tiny parent and TERM-ignoring child did not publish READY and CHILD")
        cleanup = cap._owned_cleanup(self.parent, self.states, cancel=True)
        self.assertIs(cleanup["complete"], True, cleanup)
        self.assertIs(cleanup["cancel_requested"], True)
        self.assertIs(cleanup["echild_observed"], True)
        self.assertLess(state["wait"]["returncode"], 0)
        self.assertTrue(cleanup["adopted_reaps"])
        self.assertEqual(cap._owned_children(self.parent), {})
        with self.assertRaises(ValueError):
            cap._owned_clean(cleanup)

    def test_reused_birth_cannot_signal_the_actual_live_child(self):
        import signal
        state, log = self.launch("import time; print('READY',flush=True); time.sleep(10)")
        self.ready(log)
        wrong = {**state["process"], "start_ticks": state["process"]["start_ticks"] + 1}
        with self.assertRaises(ValueError):
            cap._owned_signal(wrong, signal.SIGTERM, self.parent)
        self.assertIsNone(state["popen"].poll())
        # A correctly identified unrelated ancestor is still outside this owner.
        with self.assertRaises(ValueError):
            cap._owned_signal(self.parent, signal.SIGTERM, self.parent)
        cleanup = cap._owned_cleanup(self.parent, self.states, cancel=True)
        self.assertIs(cleanup["complete"], True, cleanup)

    def test_exited_leader_still_requires_its_adopted_child_cleanup(self):
        child = "import signal,time; signal.signal(signal.SIGTERM,signal.SIG_IGN); time.sleep(10)"
        code = "import subprocess,sys; subprocess.Popen([sys.executable,'-I','-B','-c'," + repr(child) + \
               "],start_new_session=True); print('READY',flush=True)"
        state, log = self.launch(code)
        self.ready(log)
        self.wait_leaders()
        self.assertEqual(state["wait"]["returncode"], 0)
        self.assertTrue(cap._owned_children(self.parent))
        cleanup = cap._owned_cleanup(self.parent, self.states, cancel=False)
        cap._owned_clean(cleanup)
        self.assertTrue(cleanup["adopted_reaps"])

    def test_late_signal_before_and_after_last_pending_check_cannot_exit_zero(self):
        import signal
        for after_check in (False, True):
            code = ("import importlib.util,os,signal; "
                "s=importlib.util.spec_from_file_location('fixed_owned_fixture'," + repr(str(SOURCE)) + "); "
                "m=importlib.util.module_from_spec(s); s.loader.exec_module(m); "
                "c={'signal':None,'observed_monotonic_ns':None}; "
                "old=m._owned_begin_closing(c); ")
            if after_check:
                code += "assert m._owned_pending_cancel(c)==[]; "
            code += "os.kill(os.getpid(),signal.SIGTERM); "
            if not after_check:
                code += "assert m._owned_pending_cancel(c)==[int(signal.SIGTERM)]; "
            code += "m._owned_exit_signals(old); raise SystemExit(0)"
            state, _ = self.launch(code)
            self.wait_leaders()
            self.assertEqual(state["wait"]["returncode"], -int(signal.SIGTERM))
        cleanup = cap._owned_cleanup(self.parent, self.states, cancel=False)
        cap._owned_clean(cleanup)


    def test_running_owner_reaps_terminal_adoptions_before_the_leader_exits(self):
        # Forty cumulative double-fork exits exceed the smaller observation
        # window if retained together. At most one batch is outstanding.
        code = """import os,time
for index in range(40):
    middle = os.fork()
    if middle == 0:
        child = os.fork()
        if child == 0:
            os._exit(0 if index % 2 == 0 else 255)
        os._exit(0)
    os.waitpid(middle, 0)
    while not os.path.exists("ack-" + str(index)):
        time.sleep(0.002)
print("READY", flush=True)
while not os.path.exists("leader-release"):
    time.sleep(0.002)
"""
        with patch.object(cap, "OWNED_MAX_CHILDREN", 64):
            value = adopted_test_fixture(self.parent, started=cap.time.monotonic_ns())
            state, _ = self.launch(code)
            deadline = cap.time.monotonic() + 2.0
            for index in range(40):
                while cap.time.monotonic() < deadline and len(value.ledger["records"]) <= index:
                    cap._owned_reap_adopted(self.parent, self.states, value.ledger, phase="running")
                    cap.time.sleep(0.002)
                self.assertEqual(len(value.ledger["records"]), index + 1)
                self.assertIsNone(state["popen"].returncode)
                self.assertIsNot(state.get("direct_wait_done"), True)
                (self.root / ("ack-" + str(index))).write_bytes(b"")
            self.assertEqual(sorted(row["returncode"] for row in value.ledger["records"]),
                             [0] * 20 + [255] * 20)
            self.assertTrue(all(row["phase"] == "running" for row in value.ledger["records"]))
            observed = cap._owned_children(self.parent)
            self.assertEqual(set(observed), {state["popen"].pid})
            (self.root / "leader-release").write_bytes(b"")
            self.wait_leaders()
            cleanup = cap._owned_cleanup(self.parent, self.states, cancel=False, adopted=value.ledger)
            cap._owned_clean(cleanup)
            self.assertEqual(cleanup["events"], [])
            self.assertEqual(cleanup["adopted_reaps"], [])
            value.roles["module_mcp"]["process"] = state["process"]
            value.ledger["finished_monotonic_ns"] = cap.time.monotonic_ns()
            cap._owned_check_adopted(value.ledger, value.request, value.request_pin,
                                    value.roles, cleanup, value.ledger["finished_monotonic_ns"])
            self.assertEqual(cap._owned_children(self.parent), {})

    def test_final_cleanup_drains_a_proven_terminal_without_a_signal(self):
        code = """import os,time
child = os.fork()
if child == 0:
    time.sleep(0.05)
    os._exit(7)
print("READY", flush=True)
"""
        value = adopted_test_fixture(self.parent, started=cap.time.monotonic_ns())
        state, log = self.launch(code)
        self.ready(log)
        self.wait_leaders()
        self.assertEqual(state["wait"]["returncode"], 0)
        deadline = cap.time.monotonic() + 2.0
        terminal = None
        while cap.time.monotonic() < deadline:
            terminal = os.waitid(os.P_ALL, 0, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            if terminal is not None:
                break
            cap.time.sleep(0.01)
        self.assertIsNotNone(terminal)
        self.assertNotEqual(terminal.si_pid, state["popen"].pid)
        cleanup = cap._owned_cleanup(self.parent, self.states, cancel=False, adopted=value.ledger)
        cap._owned_clean(cleanup)
        self.assertEqual(cleanup["events"], [])
        self.assertEqual(cleanup["adopted_reaps"], [])
        self.assertEqual(len(value.ledger["records"]), 1)
        row = value.ledger["records"][0]
        self.assertEqual(row["phase"], "cleanup")
        self.assertEqual(row["returncode"], 7)
        self.assertEqual(row["reaped_terminal"]["si_pid"], terminal.si_pid)
        value.roles["module_mcp"]["process"] = state["process"]
        value.ledger["finished_monotonic_ns"] = cap.time.monotonic_ns()
        cap._owned_check_adopted(value.ledger, value.request, value.request_pin,
                                value.roles, cleanup, value.ledger["finished_monotonic_ns"])
        self.assertEqual(cap._owned_children(self.parent), {})


if __name__ == "__main__":
    unittest.main()
