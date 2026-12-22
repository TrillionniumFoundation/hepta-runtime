# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bounded observer controls; no systemd unit, Worker or security policy changes."""
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import observe_kernel_audit as audit
from kernel_denial_index_tests import KernelDenialIndexTests


BOOT = "12345678-1234-1234-1234-123456789abc"
BINDINGS = {"job_id": "owned-observer-fixture", "unit": "owned-observer-fixture.service",
            "request_digest": "a" * 64, "subject_sha256": "b" * 64}


def clock(offset=0, *, boot=BOOT, wall_extra=0):
    return {"boot_id": boot, "realtime_ns": 1_700_000_000_000_000_000 + offset + wall_extra,
            "monotonic_before_ns": 20_000_000_000 + offset,
            "monotonic_after_ns": 20_000_000_001 + offset,
            "observer_pid": os.getpid(), "observer_uid": os.getuid(),
            "observer_euid": os.geteuid()}


def journal_line(*, boot=BOOT, transport="kernel", message="fixture data only"):
    return audit.p.canonical({"_BOOT_ID": boot.replace("-", ""),
                              "_TRANSPORT": transport, "MESSAGE": message})


def inert_capture(stdout=b"", stderr=b"", code=0):
    return {"argv": ["inert-test-fixture"], "command_transport_complete": True,
            "exit_code": code, "leader_reaped": True,
            "process_group_quiescence_verified": False,
            "streams": {"stdout": {"raw": stdout, "eof_observed": True, "prefix_only": False},
                        "stderr": {"raw": stderr, "eof_observed": True, "prefix_only": False}}}


@unittest.skipUnless(sys.platform.startswith("linux") and hasattr(os, "pidfd_open"),
                     "original observer requires Linux pidfds")
class BoundedObserverProcessTests(unittest.TestCase):
    def capture(self, source, **kwargs):
        return audit.bounded_capture([sys.executable, "-I", "-S", "-B", "-c", source], **kwargs)

    def test_complete_actual_streams_and_nonzero_exit_are_retained(self):
        result = self.capture("import os;os.write(1,b'original-out');os.write(2,b'original-error');raise SystemExit(7)")
        self.assertEqual(result["exit_code"], 7)
        self.assertTrue(result["command_transport_complete"])
        self.assertTrue(result["leader_reaped"])
        self.assertEqual(result["streams"]["stdout"]["raw"], b"original-out")
        self.assertEqual(result["streams"]["stderr"]["raw"], b"original-error")
        self.assertFalse(result["process_group_quiescence_verified"])

    def test_exact_byte_limit_with_eof_remains_complete(self):
        result = self.capture("import os;os.write(1,b'a'*64)", stdout_limit=64)
        self.assertEqual(result["streams"]["stdout"]["raw"], b"a" * 64)
        self.assertTrue(result["command_transport_complete"])
        self.assertEqual(result["exit_code"], 0)

    def test_stdout_and_stderr_caps_stop_before_unbounded_accumulation(self):
        for fd, stream in ((1, "stdout"), (2, "stderr")):
            with self.subTest(stream=stream):
                result = self.capture("import os,time;os.write(" + str(fd)
                                      + ",b'z'*4096);time.sleep(30)",
                                      stdout_limit=64, stderr_limit=32)
                limit = 64 if fd == 1 else 32
                self.assertEqual(result["streams"][stream]["raw"], b"z" * limit)
                self.assertEqual(result["stop_reason"], stream + "_byte_limit")
                self.assertTrue(result["streams"][stream]["prefix_only"])
                self.assertFalse(result["command_transport_complete"])
                self.assertTrue(result["leader_reaped"])

    def test_deadline_physically_stops_and_reaps_this_observer(self):
        before = time.monotonic()
        result = self.capture("import time;time.sleep(30)", seconds=0.4)
        self.assertLess(time.monotonic() - before, 1.5)
        self.assertEqual(result["stop_reason"], "observation_deadline")
        self.assertEqual(result["exit_code"], -9)
        self.assertTrue(result["group_stop_requested"])
        self.assertTrue(result["leader_reaped"])
        self.assertFalse(result["command_transport_complete"])

    def test_exited_leader_does_not_hide_original_children_holding_pipes(self):
        source = ("import os,time,json\n"
                  "child=os.fork()\n"
                  "if child:\n"
                  " os._exit(0)\n"
                  "raw=open('/proc/self/stat').read().rsplit(') ',1)[1].split()\n"
                  "os.write(1,(json.dumps({'pid':os.getpid(),'ticks':raw[19]})+'\\n').encode())\n"
                  "time.sleep(30)\n")
        result = self.capture(source, seconds=0.5)
        identity = json.loads(result["streams"]["stdout"]["raw"])
        self.assertEqual(result["exit_code"], 0)
        self.assertTrue(result["leader_exit_observed_before_group_stop"])
        self.assertTrue(result["group_stop_requested"])
        self.assertTrue(result["leader_reaped"])
        self.assertEqual(result["stop_reason"], "observation_deadline")
        self.assertFalse(result["command_transport_complete"])
        self.assertFalse(result["process_group_quiescence_verified"])
        # Read only; never signal a PID learned from a historical record.
        path = Path("/proc") / str(identity["pid"]) / "stat"
        end = time.monotonic() + 0.5
        stopped = False
        while time.monotonic() < end:
            try:
                fields = path.read_text().rsplit(") ", 1)[1].split()
            except FileNotFoundError:
                stopped = True
                break
            if fields[19] != identity["ticks"] or fields[0] == "Z":
                stopped = True
                break
            time.sleep(0.005)
        self.assertTrue(stopped, "original fixture descendant remained live")

    def test_missing_observer_executable_is_explicit_unavailable(self):
        result = audit.bounded_capture(["/never-present/kernel-audit-observer"])
        self.assertFalse(result["command_started"])
        self.assertIsNone(result["exit_code"])
        self.assertFalse(result["command_transport_complete"])
        self.assertEqual(result["streams"]["stdout"]["raw"], b"")
        self.assertIn("FileNotFoundError", result["observation_error"]["error"])

    def test_late_final_completion_cannot_promote_eof_and_reaped_exit_to_complete(self):
        original_wait = audit.subprocess.Popen.wait
        def completed_then_delayed(child, *args, **kwargs):
            code = original_wait(child, *args, **kwargs)
            # The real owned process is already reaped. This models the caller
            # being descheduled before its final observation/classification.
            time.sleep(0.35)
            return code
        with patch.object(audit.subprocess.Popen, "wait", new=completed_then_delayed):
            result = self.capture("pass", seconds=0.3)
        self.assertEqual(result["exit_code"], 0)
        self.assertTrue(result["leader_reaped"])
        self.assertTrue(all(row["eof_observed"] for row in result["streams"].values()))
        self.assertGreater(result["elapsed_seconds"], result["budget_seconds"])
        self.assertTrue(result["completion_after_deadline"])
        self.assertEqual(result["stop_reason"], "completion_after_deadline")
        self.assertFalse(result["command_transport_complete"])
        with tempfile.TemporaryDirectory() as temporary:
            observer = audit.KernelAuditWindow(temporary, BINDINGS)
            report = {"status": "FAIL", "error": "original first failure"}
            with patch.object(audit, "clock_snapshot", side_effect=[clock(), clock(1_000_000)]), \
                    patch.object(audit, "bounded_capture", return_value=result):
                observer.start(); observer.finish(report)
            self.assertEqual(report["status"], "FAIL")
            self.assertEqual(report["error"], "original first failure")
            self.assertEqual(report["kernel_audit_window"]["status"], "PARTIAL_OR_UNAVAILABLE")
            self.assertFalse(report["kernel_audit_window"]["permission_cause_determined"])


class KernelAuditWindowTests(unittest.TestCase):
    def original_report(self):
        return {"status": "FAIL", "error": "original sealed exec EACCES",
                "actual_sealed_worker_exec": False,
                "cleanup": {"unit_absent": True, "no_replacement_cleanup": True}}

    def assert_original_preserved(self, report, before):
        self.assertEqual({key: report[key] for key in before}, before)
        observed = report["kernel_audit_window"]
        for key in ("execution_proved", "lease_release_authorized", "permission_cause_determined",
                    "audit_history_complete", "kernel_events_attributed_to_worker",
                    "failed_exec_child_pid_observed", "other_identity_selected",
                    "observer_identity_is_failed_exec_identity"):
            self.assertIs(observed[key], False)
        self.assertIs(observed["diagnostic_only"], True)

    def test_complete_kernel_and_audit_bytes_keep_all_authority_flags_false(self):
        raw = journal_line() + journal_line(transport="audit", message="avc: fixture pid=123")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            observer = audit.KernelAuditWindow(root, BINDINGS)
            report = self.original_report(); before = deepcopy(report)
            with patch.object(audit, "clock_snapshot", side_effect=[clock(), clock(1_000_000), clock(2_000_000)]), \
                    patch.object(audit, "bounded_capture", return_value=inert_capture(raw)) as captured:
                observer.start(); observer.failed(); observer.finish(report)
            self.assert_original_preserved(report, before)
            row = report["kernel_audit_window"]
            self.assertEqual(row["status"], "RAW_WINDOW_RETAINED")
            self.assertEqual(row["journal_envelopes"]["decoded_record_count"], 2)
            self.assertEqual(captured.call_args.args[0][0], "/usr/bin/journalctl")
            self.assertEqual(captured.call_args.args[0][-2:], ["_TRANSPORT=kernel", "_TRANSPORT=audit"])
            retained = row["original_streams"]["stdout"]
            self.assertEqual(audit.p.capture(root / retained["path"]), raw)
            self.assertEqual(retained["sha256"], hashlib.sha256(raw).hexdigest())
            self.assertEqual(retained["bytes"], len(raw))

    def test_permission_denial_retains_original_stderr_without_changing_failure(self):
        raw = b"No journal files were opened due to insufficient permissions.\n"
        with tempfile.TemporaryDirectory() as temporary:
            observer = audit.KernelAuditWindow(temporary, BINDINGS)
            report = self.original_report(); before = deepcopy(report)
            with patch.object(audit, "clock_snapshot", side_effect=[clock(), clock(2_000_000)]), \
                    patch.object(audit, "bounded_capture", return_value=inert_capture(stderr=raw, code=1)):
                observer.start(); observer.finish(report)
            self.assert_original_preserved(report, before)
            self.assertEqual(report["kernel_audit_window"]["status"], "PARTIAL_OR_UNAVAILABLE")
            self.assertEqual(audit.p.capture(Path(temporary) / "kernel-audit.stderr.bin"), raw)

    def test_original_boot_anchor_is_preserved_with_journal_hex_selector(self):
        for boot in (BOOT, BOOT.replace("-", "")):
            with self.subTest(boot=boot), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                observer = audit.KernelAuditWindow(root, BINDINGS)
                report = self.original_report(); before = deepcopy(report)
                with patch.object(audit, "clock_snapshot", side_effect=[clock(boot=boot), clock(1_000_000, boot=boot)]), \
                        patch.object(audit, "bounded_capture", return_value=inert_capture(journal_line(boot=boot))) as captured:
                    observer.start()
                    original_anchor = audit.p.capture(root / "kernel-audit-before-start.json")
                    observer.finish(report)
                self.assert_original_preserved(report, before)
                self.assertEqual(audit.p.capture(root / "kernel-audit-before-start.json"), original_anchor)
                self.assertEqual(json.loads(original_anchor)["clock"]["boot_id"], boot)
                self.assertEqual(report["kernel_audit_window"]["before_start"]["boot_id"], boot)
                self.assertEqual(report["kernel_audit_window"]["after_original_cleanup"]["boot_id"], boot)
                self.assertEqual([a for a in captured.call_args.args[0] if a.startswith("--boot=")],
                                 ["--boot=" + BOOT.replace("-", "")])
                self.assertEqual(report["kernel_audit_window"]["status"], "RAW_WINDOW_RETAINED")

    def test_invalid_boot_selectors_are_rejected_before_any_query(self):
        for boot in ("", "all", "0", "+1", BOOT + "+1", BOOT[:-1] + "g", None, 1):
            with self.subTest(boot=boot), tempfile.TemporaryDirectory() as temporary:
                observer = audit.KernelAuditWindow(temporary, BINDINGS)
                report = self.original_report(); before = deepcopy(report)
                with patch.object(audit, "clock_snapshot", side_effect=[clock(boot=boot), clock(1_000_000, boot=boot)]), \
                        patch.object(audit, "bounded_capture") as captured:
                    observer.start(); observer.finish(report)
                captured.assert_not_called()
                self.assert_original_preserved(report, before)
                self.assertEqual(report["kernel_audit_window"]["status"], "UNAVAILABLE")

    @unittest.skipUnless(sys.platform.startswith("linux") and Path(audit.JOURNALCTL).is_file(),
                         "native journalctl parser is available only on selected Linux environments")
    def test_actual_journalctl_accepts_generated_boot_selector_without_reading_host_journal(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            empty_journal = root / "empty-journal"; empty_journal.mkdir()
            observer = audit.KernelAuditWindow(root, BINDINGS)
            report = self.original_report(); before = deepcopy(report)
            with patch.object(audit, "clock_snapshot", side_effect=[clock(), clock(1_000_000)]), \
                    patch.object(audit, "bounded_capture", return_value=inert_capture()) as captured:
                observer.start(); observer.finish(report)
            self.assert_original_preserved(report, before)
            selector, = [arg for arg in captured.call_args.args[0] if arg.startswith("--boot=")]
            # Parse the actual generated selector. The empty private directory
            # and --version prevent access to any host journal or Worker.
            common = [audit.JOURNALCTL, "--directory=" + str(empty_journal)]
            old = audit.subprocess.run([*common, "--boot=" + BOOT, "--version"],
                                       stdin=audit.subprocess.DEVNULL, capture_output=True,
                                       env=audit.p.env(), timeout=audit.CAPTURE_SECONDS, check=False)
            selected = audit.subprocess.run([*common, selector, "--version"],
                                            stdin=audit.subprocess.DEVNULL, capture_output=True,
                                            env=audit.p.env(), timeout=audit.CAPTURE_SECONDS, check=False)
            self.assertNotEqual(old.returncode, 0)
            self.assertIn(b"Failed to parse boot descriptor", old.stderr)
            self.assertEqual(selected.returncode, 0, selected.stderr)
            self.assertTrue(selected.stdout.startswith(b"systemd "))
            self.assertEqual(selected.stderr, b"")
            self.assertEqual(list(empty_journal.iterdir()), [])

    def test_invalid_and_foreign_envelopes_remain_raw_evidence_not_attribution(self):
        bad = [b'{"broken":\n', journal_line(boot="ffffffff-ffff-ffff-ffff-ffffffffffff"),
               journal_line(transport="stdout"),
               b'{"_BOOT_ID":"x","_BOOT_ID":"y"}\n']
        for raw in bad:
            with self.subTest(raw=raw), tempfile.TemporaryDirectory() as temporary:
                observer = audit.KernelAuditWindow(temporary, BINDINGS)
                report = self.original_report(); before = deepcopy(report)
                with patch.object(audit, "clock_snapshot", side_effect=[clock(), clock(1_000_000)]), \
                        patch.object(audit, "bounded_capture", return_value=inert_capture(raw)):
                    observer.start(); observer.finish(report)
                self.assert_original_preserved(report, before)
                self.assertEqual(report["kernel_audit_window"]["status"], "PARTIAL_OR_UNAVAILABLE")
                self.assertEqual(audit.p.capture(Path(temporary) / "kernel-audit.stdout.bin"), raw)

    def test_record_limit_is_partial_even_when_transport_has_eof(self):
        raw = journal_line() * (audit.RECORD_LIMIT + 1)
        with tempfile.TemporaryDirectory() as temporary:
            observer = audit.KernelAuditWindow(temporary, BINDINGS)
            report = self.original_report(); before = deepcopy(report)
            with patch.object(audit, "clock_snapshot", side_effect=[clock(), clock(1_000_000)]), \
                    patch.object(audit, "bounded_capture", return_value=inert_capture(raw)):
                observer.start(); observer.finish(report)
            self.assert_original_preserved(report, before)
            self.assertTrue(report["kernel_audit_window"]["journal_envelopes"]["record_limit_reached"])
            self.assertEqual(report["kernel_audit_window"]["status"], "PARTIAL_OR_UNAVAILABLE")

    def test_changed_anchor_boot_wall_clock_or_excessive_window_refuses_query(self):
        for kind in ("anchor", "boot", "wall", "long"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as temporary:
                after = clock(1_000_000)
                if kind == "boot": after = clock(boot="ffffffff-ffff-ffff-ffff-ffffffffffff")
                if kind == "wall": after = clock(wall_extra=-2_000_000_000)
                if kind == "long": after = clock(121_000_000_000)
                observer = audit.KernelAuditWindow(temporary, BINDINGS)
                report = self.original_report(); before = deepcopy(report)
                with patch.object(audit, "clock_snapshot", side_effect=[clock(), after]), \
                        patch.object(audit, "bounded_capture") as query:
                    observer.start()
                    if kind == "anchor":
                        (Path(temporary) / "kernel-audit-before-start.json").write_bytes(b"changed")
                    observer.finish(report)
                query.assert_not_called()
                self.assert_original_preserved(report, before)
                self.assertEqual(report["kernel_audit_window"]["status"], "UNAVAILABLE")

    def test_secondary_storage_error_cannot_replace_original_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            observer = audit.KernelAuditWindow(temporary, BINDINGS)
            report = self.original_report(); before = deepcopy(report)
            with patch.object(audit, "clock_snapshot", side_effect=[clock(), clock(1_000_000)]):
                observer.start()
                with patch.object(audit, "bounded_capture", return_value=inert_capture(journal_line())), \
                        patch.object(audit.p, "publish", side_effect=OSError("fixture disk failure")):
                    observer.finish(report)
            self.assert_original_preserved(report, before)
            self.assertEqual(report["kernel_audit_window"]["status"], "UNAVAILABLE")

    def test_successful_case_performs_no_kernel_query(self):
        with tempfile.TemporaryDirectory() as temporary:
            observer = audit.KernelAuditWindow(temporary, BINDINGS)
            report = {"status": "PASS"}
            with patch.object(audit, "clock_snapshot", return_value=clock()), \
                    patch.object(audit, "bounded_capture") as query:
                observer.start(); observer.finish(report)
            query.assert_not_called()
            self.assertEqual(report["status"], "PASS")
            self.assertEqual(report["kernel_audit_window"]["status"], "NOT_REQUESTED_FOR_SUCCESS")


if __name__ == "__main__":
    unittest.main(verbosity=2)
