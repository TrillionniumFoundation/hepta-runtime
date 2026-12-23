#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Inert process/retention controls; no HIA, SSH, Runtime or native execution."""
from copy import deepcopy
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
        names = {node.func.attr for node in ast.walk(ast.parse(SOURCE.read_bytes()))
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


class WorkflowControls(unittest.TestCase):
    def workflow(self):
        return (ROOT / ".github/workflows/hia-current-module-core.yml").read_text()

    def test_original_interpreter_and_budget_are_unchanged_by_capture_only_patch(self):
        workflow = self.workflow()
        self.assertIn("python-version: '3.14'", workflow)
        self.assertNotIn("hia-four-profile-private-python", workflow)
        self.assertNotIn("--derive-timestamp-pyc", workflow)
        self.assertIn("cargo build --locked --all-features --bin hepta-runtime", workflow)
        self.assertIn("timeout-minutes: 60", workflow)
        self.assertNotIn("--timeout", workflow)

    def test_every_original_observer_is_direct_exec_without_detached_tee(self):
        workflow = self.workflow()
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


if __name__ == "__main__":
    unittest.main()
