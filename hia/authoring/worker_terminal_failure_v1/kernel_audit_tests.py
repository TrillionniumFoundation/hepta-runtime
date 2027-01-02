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
from kernel_receive_time_exclusions_tests import ReceiveTimeExclusionsTests, SealedExecStageTests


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



class PlatformContextTests(unittest.TestCase):
    def original(self, root):
        import kernel_denial_index_tests as fixtures
        return fixtures.fixture(root)[0]

    def context(self):
        boot = {"text": BOOT + "\n", "status": "OBSERVED", "complete": True}
        uname = {"sysname": "Linux", "nodename": "fixture", "release": "7.0.0-fixture",
                 "version": "fixture only", "machine": "x86_64"}
        result = {"schema": "hepta.runtime.failed-worker-platform-context.v1",
                  "status": "OBSERVED_SAME_BOOT_CONTEXT", "diagnostic_only": True,
                  "expected_boot_id": BOOT, "uid": os.getuid(), "euid": os.geteuid(),
                  "boot_before": boot, "boot_after": deepcopy(boot),
                  "uname_before": uname, "uname_after": deepcopy(uname)}
        for key in ("permission_cause_determined", "kernel_event_birth_identity_proved",
                    "boot_image_identity_proved", "execution_proved", "lease_release_authorized",
                    "security_policy_changed", "other_identity_selected",
                    "observer_identity_is_failed_exec_identity"):
            result[key] = False
        return result

    def policy_fixture(self, root):
        profile = root / "profiles" / "unprivileged_userns.7"
        bundle = root / "raw_data" / "11"
        profile.mkdir(parents=True); bundle.mkdir(parents=True)
        body = b"non-executable synthetic policy bundle\n"
        for path, raw in {
            root / "revision": b"12\n", profile / "name": b"unprivileged_userns\n",
            profile / "mode": b"enforce\n", profile / "attach": b"unconfined\n",
            bundle / "raw_data": body,
            bundle / "sha256": (hashlib.sha256(body).hexdigest() + "\n").encode(),
            bundle / "abi": b"9\n"}.items():
            path.write_bytes(raw); path.chmod(0o400)
        for name, leaf in (("raw_data", "raw_data"), ("raw_sha256", "sha256"), ("raw_abi", "abi")):
            (profile / name).symlink_to("../../raw_data/11/" + leaf)
        original_open = os.open
        def open_fixed(path, flags, *args, **kwargs):
            self.assertFalse(flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC))
            if path == "/sys/kernel/security/apparmor/policy":
                path = str(root)
            return original_open(path, flags, *args, **kwargs)
        return profile, bundle, body, open_fixed

    def test_platform_regular_file_full_read_preserves_nine_fields(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "original"; raw = b"finite original bytes\n"
            path.write_bytes(raw); path.chmod(0o400)
            before = path.stat()
            row, found = audit.platform_read(path, len(raw))
            after = path.stat()
            self.assertEqual(found, raw); self.assertEqual(row["status"], "OBSERVED")
            self.assertEqual(row["bytes"], len(raw)); self.assertTrue(row["complete"])
            self.assertEqual(row["sha256"], hashlib.sha256(raw).hexdigest())
            self.assertEqual({k: getattr(before, k) for k in audit.PLATFORM_FIELDS},
                             {k: getattr(after, k) for k in audit.PLATFORM_FIELDS})
            self.assertEqual(row["physical_before"], row["physical_after"])
            self.assertEqual(row["path_after"], row["physical_after"])
            hashed, found = audit.platform_read(path, len(raw), keep=False)
            self.assertEqual(hashed["sha256"], row["sha256"]); self.assertIsNone(found)

    def test_platform_links_nonregular_oversize_and_changed_path_refuse(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); path = root / "original"
            path.write_bytes(b"abcdef"); (root / "link").symlink_to("original")
            os.mkfifo(root / "fifo", 0o600)
            for selected, limit in ((root / "link", 6), (root / "fifo", 6), (path, 5)):
                with self.subTest(path=selected, limit=limit):
                    row, raw = audit.platform_read(selected, limit)
                    self.assertEqual(row["status"], "UNAVAILABLE"); self.assertFalse(row["complete"])
                    self.assertIsNone(raw); self.assertNotIn("sha256", row)
            original_stat = os.stat
            def replace_before_path_stat(selected, *args, **kwargs):
                replacement = root / "replacement"; replacement.write_bytes(b"abcdef")
                os.replace(replacement, path)
                return original_stat(selected, *args, **kwargs)
            with patch.object(audit.os, "stat", side_effect=replace_before_path_stat):
                row, raw = audit.platform_read(path, 6)
            self.assertEqual(row["status"], "UNAVAILABLE"); self.assertIsNone(raw)

    def test_platform_permission_and_non_utf8_are_explicit(self):
        with patch.object(audit.os, "open", side_effect=PermissionError(13, "fixture refused")) as opened:
            row, raw = audit.platform_read("/fixed/refused", 64)
        self.assertEqual(row["errno"], 13); self.assertFalse(row["complete"]); self.assertIsNone(raw)
        self.assertFalse(opened.call_args.args[1] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT))
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "bytes"; path.write_bytes(b"\xff")
            row = audit.platform_text(path)
        self.assertEqual(row["status"], "UNAVAILABLE"); self.assertFalse(row["complete"])
        self.assertNotIn("text", row)

    def test_loaded_policy_reads_fixed_bundle_and_retains_no_authority(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); _, _, body, opened = self.policy_fixture(root)
            before = {str(p.relative_to(root)): p.lstat() for p in root.rglob("*")}
            with patch.object(audit.os, "open", side_effect=opened):
                result = audit.platform_policy()
            self.assertEqual(result["status"], "OBSERVED")
            self.assertEqual(result["profile"], "unprivileged_userns")
            self.assertEqual(result["export_bytes"]["sha256"], hashlib.sha256(body).hexdigest())
            self.assertTrue(result["export_sha256_matches_bytes"])
            self.assertFalse(result["policy_at_failed_exec_proved"])
            self.assertFalse(result["source_file_is_loaded_policy"])
            self.assertEqual(result["revision_before"], result["revision_after"])
            for path, prior in before.items():
                current = (root / path).lstat()
                self.assertEqual([getattr(prior, k) for k in audit.PLATFORM_FIELDS],
                                 [getattr(current, k) for k in audit.PLATFORM_FIELDS])

    def test_loaded_policy_escape_mismatch_duplicate_and_bound_refuse(self):
        for mutation in ("escape", "bundle", "name", "duplicate", "oversize"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary); profile, bundle, _, opened = self.policy_fixture(root)
                if mutation in ("escape", "bundle"):
                    path = profile / ("raw_data" if mutation == "escape" else "raw_abi")
                    path.unlink()
                    path.symlink_to("/etc/passwd" if mutation == "escape" else "../../raw_data/12/abi")
                elif mutation == "name":
                    (profile / "name").chmod(0o600); (profile / "name").write_bytes(b"foreign\n")
                elif mutation == "duplicate":
                    (root / "profiles" / "unprivileged_userns.8").mkdir()
                else:
                    (bundle / "raw_data").chmod(0o600); (bundle / "raw_data").write_bytes(b"x" * ((256 << 10) + 1))
                with patch.object(audit.os, "open", side_effect=opened):
                    result = audit.platform_policy()
                self.assertIn(result["status"], ("UNAVAILABLE", "PARTIAL_OR_UNAVAILABLE"))
                self.assertFalse(result["policy_at_failed_exec_proved"])
                if mutation == "oversize":
                    self.assertFalse(result["export_bytes"]["complete"])

    def test_loaded_policy_permission_refusal_has_no_alternative_reader(self):
        with patch.object(audit.os, "open", side_effect=PermissionError(13, "fixture policy denied")) as opened, \
                patch.object(audit.subprocess, "Popen") as process:
            result = audit.platform_policy()
        self.assertEqual(result["status"], "UNAVAILABLE"); self.assertEqual(result["errno"], 13)
        self.assertEqual(opened.call_count, 1); process.assert_not_called()

    def test_package_inventory_only_selects_exact_release_and_rejects_duplicate(self):
        raw = (b"Package: linux-image-7.0.0-fixture\nStatus: install ok installed\nVersion: 7.0.0-1\n\n"
               b"Package: linux-image-7.0.0-fixture-extra\nVersion: foreign\n\n"
               b"Package: apparmor\nVersion: 4.0-fixture\n\n")
        with patch.object(audit, "platform_read", return_value=({"status": "OBSERVED"}, raw)):
            result = audit.platform_packages("7.0.0-fixture")
        self.assertEqual(set(result["selected_packages"]), {"linux-image-7.0.0-fixture", "apparmor"})
        self.assertFalse(result["package_authentication_proved"])
        self.assertIn("libapparmor1", result["missing_packages"])
        with patch.object(audit, "platform_read", return_value=({"status": "OBSERVED"}, raw + raw)):
            result = audit.platform_packages("7.0.0-fixture")
        self.assertIn("duplicated", result["error"])

    def test_platform_boot_and_release_fail_before_other_reads(self):
        uname = os.uname_result(("Linux", "fixture", "../../escape", "fixture", "x86_64"))
        with patch.object(audit.os, "uname", return_value=uname), \
                patch.object(audit, "platform_text", return_value={"text": "foreign\n"}), \
                patch.object(audit, "platform_read") as read:
            result = audit.platform_context(BOOT)
        self.assertEqual(result["status"], "UNAVAILABLE"); read.assert_not_called()
        with patch.object(audit.os, "uname", return_value=uname), \
                patch.object(audit, "platform_text", return_value={"text": BOOT + "\n"}), \
                patch.object(audit, "platform_read") as read:
            with self.assertRaisesRegex(ValueError, "kernel release"):
                audit.platform_context(BOOT)
        read.assert_not_called()
        with patch.object(audit.os, "uname") as uname:
            with self.assertRaises(ValueError):
                audit.platform_context("../foreign")
        uname.assert_not_called()

    def test_platform_capture_uses_exact_child_boot_and_remaining_budget(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); case = self.original(root); before = deepcopy(case)
            raw = audit.p.canonical(self.context())
            with patch.object(audit.time, "monotonic", return_value=20.0), \
                    patch.object(audit, "bounded_capture", return_value=inert_capture(raw)) as capture:
                result = audit.capture_platform_context(root, case, case["kernel_audit_window"], 20.75)
            self.assertEqual(result["status"], "SAME_BOOT_PLATFORM_CONTEXT_RETAINED")
            self.assertEqual(capture.call_args.kwargs["seconds"], 0.75)
            self.assertEqual(capture.call_args.args[0], [
                sys.executable, "-I", "-S", "-B", str(Path(audit.__file__).resolve()),
                "--capture-platform-context", BOOT])
            self.assertEqual(result["original_child"]["pid"], 4242)
            self.assertEqual(result["original_child"]["start_ticks"], "2100")
            self.assertEqual(case, before)
            reference = result["streams"]["stdout"]
            self.assertEqual(audit.p.capture(root / reference["path"]), raw)
            self.assertFalse(result["permission_cause_determined"])
            self.assertFalse(result["kernel_event_birth_identity_proved"])

    def test_missing_changed_or_foreign_original_refusal_never_starts_platform_probe(self):
        import kernel_denial_index_tests as fixtures
        for mutation in ("missing", "path", "sha", "child", "boot", "profile", "errno", "wait", "child_digest"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary); case = self.original(root)
                row = case["failure_observations"]["files"]["worker-release-launch-diagnostic.json"]
                if mutation == "missing":
                    row["status"] = "unavailable"
                elif mutation == "path":
                    row["path"] = "../outside"
                elif mutation == "sha":
                    row["sha256"] = "0" * 64
                elif mutation == "child_digest":
                    row["value"]["child_preexec"]["sha256"] = "0" * 64
                    raw = audit.p.canonical(row["value"]); (root / row["path"]).write_bytes(raw)
                    row.update(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
                else:
                    def change(value):
                        if mutation == "child":
                            value["failed_popen"]["child_pid"] += 1
                        elif mutation == "boot":
                            value["child_preexec"]["record"]["boot_id"]["text"] = "foreign\n"
                        elif mutation == "profile":
                            value["child_preexec"]["record"]["kernel_context"]["lsm_current"]["value"]["text"] = "foreign (enforce)\n"
                        elif mutation == "errno":
                            value["errno"] = 1
                        else:
                            value["failed_popen"]["original_wait_observed"] = False
                    fixtures.observation(root, case, "worker-release-launch-diagnostic.json", change)
                with patch.object(audit, "bounded_capture") as query:
                    result = audit.capture_platform_context(root, case, case["kernel_audit_window"], time.monotonic() + 3)
                query.assert_not_called()
                self.assertIn(result["status"], ("UNAVAILABLE", "NOT_REQUESTED_NO_BOUND_REFUSAL"))
                self.assertEqual(case["status"], "FAIL")

    def test_original_observer_deadline_is_not_extended(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); case = self.original(root)
            with patch.object(audit.time, "monotonic", return_value=25.0), \
                    patch.object(audit, "bounded_capture") as query:
                result = audit.capture_platform_context(root, case, case["kernel_audit_window"], 24.0)
            query.assert_not_called()
            self.assertEqual(result["status"], "UNAVAILABLE_ORIGINAL_OBSERVER_DEADLINE")
        for elapsed in (1.25, 3.1):
            with self.subTest(elapsed=elapsed), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary); case = self.original(root)
                for name in ("kernel-audit-before-start.json", "kernel-audit.stdout.bin", "kernel-audit.stderr.bin"):
                    (root / name).unlink()
                observer = audit.KernelAuditWindow(root, BINDINGS); now = [10.0]; calls = []
                def capture(argv, **kwargs):
                    calls.append((list(argv), kwargs))
                    if argv[0] == audit.JOURNALCTL:
                        self.assertEqual(kwargs, {}); now[0] += elapsed
                        return inert_capture(journal_line())
                    return inert_capture(audit.p.canonical(self.context()))
                with patch.object(audit, "clock_snapshot", side_effect=[clock(), clock(2_000_000)]), \
                        patch.object(audit.time, "monotonic", side_effect=lambda: now[0]), \
                        patch.object(audit, "bounded_capture", side_effect=capture):
                    observer.start(); observer.finish(case)
                self.assertEqual(case["status"], "FAIL")
                self.assertEqual(case["kernel_audit_window"]["status"], "RAW_WINDOW_RETAINED")
                if elapsed < 3:
                    self.assertEqual(len(calls), 2)
                    self.assertEqual(calls[1][1]["seconds"], 3 - elapsed)
                else:
                    self.assertEqual(len(calls), 1)
                    self.assertEqual(case["kernel_audit_window"]["platform_context"]["status"],
                                     "UNAVAILABLE_ORIGINAL_OBSERVER_DEADLINE")

    def test_incomplete_foreign_or_authoritative_platform_output_is_not_promoted(self):
        for mutation in ("exit", "prefix", "timeout", "boot", "uid", "authority", "integer_false"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary); case = self.original(root); value = self.context()
                if mutation == "boot":
                    value["expected_boot_id"] = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
                elif mutation == "uid":
                    value["uid"] += 1
                elif mutation in ("authority", "integer_false"):
                    value["permission_cause_determined"] = True if mutation == "authority" else 0
                captured = inert_capture(audit.p.canonical(value))
                if mutation == "exit":
                    captured["exit_code"] = 1
                elif mutation == "prefix":
                    captured["streams"]["stdout"].update(eof_observed=False, prefix_only=True)
                elif mutation == "timeout":
                    captured["command_transport_complete"] = False
                with patch.object(audit, "bounded_capture", return_value=captured):
                    result = audit.capture_platform_context(root, case, case["kernel_audit_window"], time.monotonic() + 3)
                self.assertEqual(result["status"], "PARTIAL_OR_UNAVAILABLE")
                self.assertEqual(case["status"], "FAIL")
                self.assertFalse(result["execution_proved"])

    def test_platform_secondary_storage_error_preserves_original_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); case = self.original(root); before = deepcopy(case)
            with patch.object(audit, "bounded_capture", return_value=inert_capture(audit.p.canonical(self.context()))), \
                    patch.object(audit.p, "publish", side_effect=OSError("fixture metadata disk error")):
                result = audit.capture_platform_context(root, case, case["kernel_audit_window"], time.monotonic() + 3)
            self.assertEqual(result["status"], "UNAVAILABLE"); self.assertEqual(case, before)

    def test_platform_index_keeps_full_bytes_and_rejects_foreign_or_changed_inputs(self):
        import failure_evidence
        for mutation in ("none", "path", "sha", "boot", "prefix", "authority"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary); case = self.original(root)
                value = self.context()
                if mutation == "boot":
                    value["boot_after"] = {"text": "foreign\n"}
                elif mutation == "authority":
                    value["execution_proved"] = True
                raw = audit.p.canonical(value); audit.p.publish(root / "platform-context.stdout.bin", raw)
                reference = {"path": "platform-context.stdout.bin", "bytes": len(raw),
                             "sha256": hashlib.sha256(raw).hexdigest(), "eof_observed": True, "prefix_only": False}
                if mutation == "path":
                    reference["path"] = "../outside"
                elif mutation == "sha":
                    reference["sha256"] = "0" * 64
                elif mutation == "prefix":
                    reference["prefix_only"] = True
                case["kernel_audit_window"]["platform_context"] = {
                    "status": "SAME_BOOT_PLATFORM_CONTEXT_RETAINED",
                    "transport": {"command_transport_complete": True, "exit_code": 0},
                    "streams": {"stdout": reference}}
                result = failure_evidence.platform_index(root, case["kernel_audit_window"])
                self.assertEqual(result["status"], "RETAINED" if mutation == "none" else "UNAVAILABLE")
                self.assertFalse(result["execution_proved"])
                self.assertFalse(result["permission_cause_determined"])
                self.assertFalse(result["kernel_event_birth_identity_proved"])
                self.assertFalse(result["boot_image_identity_proved"])

    @unittest.skipUnless(sys.platform.startswith("linux") and hasattr(os, "pidfd_open"),
                         "original observer requires Linux pidfds")
    def test_actual_platform_child_wrong_boot_reads_no_policy_and_grants_nothing(self):
        actual = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        wrong = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa" if actual != "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa" else BOOT
        result = audit.bounded_capture([sys.executable, "-I", "-S", "-B",
            str(Path(audit.__file__).resolve()), "--capture-platform-context", wrong])
        self.assertTrue(result["command_transport_complete"])
        self.assertEqual(result["exit_code"], 0); self.assertTrue(result["leader_reaped"])
        value = json.loads(result["streams"]["stdout"]["raw"])
        self.assertEqual(value["status"], "UNAVAILABLE")
        self.assertEqual(value["expected_boot_id"], wrong)
        self.assertNotIn("loaded_policy", value); self.assertNotIn("files", value)
        self.assertFalse(value["security_policy_changed"])
        self.assertFalse(value["other_identity_selected"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
