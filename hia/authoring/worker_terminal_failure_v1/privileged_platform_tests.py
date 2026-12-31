# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Finite synthetic controls; no sudo, Worker, policy write or root observation."""
from copy import deepcopy
from contextlib import contextmanager
from types import SimpleNamespace
import errno
import hashlib
import os
from pathlib import Path
import struct
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import observe_kernel_audit as audit
import collect_privileged_platform as collect
import kernel_audit_tests as existing
import kernel_denial_index_tests as fixtures
import protocol as p

BOOT = fixtures.BOOT


def note(name=b"GNU\0", value=b"a" * 20, kind=3):
    return (struct.pack("<III", len(name), len(value), kind)
            + name + b"\0" * (-len(name) % 4) + value + b"\0" * (-len(value) % 4))


def case_fixture(root):
    case, _ = fixtures.fixture(root)
    def identities(value):
        value.update(uid=os.getuid(), euid=os.geteuid())
        value["child_preexec"]["record"].update(uid=os.getuid(), euid=os.geteuid())
    fixtures.observation(root, case, "worker-release-launch-diagnostic.json", identities)
    return case


def root_context(uid=None):
    value = existing.PlatformContextTests().context()
    value.update(schema="hepta.runtime.failed-worker-privileged-platform-context.v1",
                 status="OBSERVED_SAME_BOOT_ROOT_CONTEXT", uid=0, euid=0,
                 observer_scope="separate-post-failure-root-read-only",
                 original_unprivileged_uid=os.getuid() if uid is None else uid)
    return value


def retained_fixture(qualification):
    root = qualification / "formal" / "failed"
    root.mkdir(parents=True)
    case = case_fixture(root)
    raw = p.capture(root / "CASE.json")
    formal = {"schema": "hepta.runtime.worker-terminal-formal-development.v1",
              "status": "FAIL", "error": "original fixture failure",
              "failed_case": {"case": "failed", "path": "failed/CASE.json",
                              "status": "RETAINED", "bytes": len(raw),
                              "sha256": hashlib.sha256(raw).hexdigest()}}
    p.publish(qualification / "formal" / "REPORT.json", p.canonical(formal))
    raw = p.capture(qualification / "formal" / "REPORT.json")
    hosted = {"schema": "hepta.runtime.worker-hosted-qualification.v1", "status": "FAILED",
              "source_profile": "current", "steps": [{"name": "formal-worker", "status": "FAILED",
              "exit": 1, "timeout_seconds": 600, "failure_evidence": {
              "status": "RETAINED", "path": "formal/REPORT.json", "bytes": len(raw),
              "sha256": hashlib.sha256(raw).hexdigest()}}]}
    p.publish(qualification / "REPORT.json", p.canonical(hosted))
    return root, case, formal, hosted


class PrivilegedContextTests(unittest.TestCase):
    def test_gnu_notes_exact_extent_and_identifier(self):
        body = note(b"Linux\0", b"opaque", 0x100) + note()
        value = audit.kernel_gnu_build_id(body)
        self.assertEqual(value["value"], (b"a" * 20).hex())
        self.assertEqual(value["records"], 2)
        self.assertFalse(value["installed_image_match_proved"])

    def test_gnu_notes_missing_duplicate_truncated_and_oversized_refuse(self):
        bodies = (b"", note() + note(), note()[:-1], b"x" * 65537,
                  note(b"not-GNU\0"), note(value=b"b" * 65),
                  struct.pack("<III", 257, 1, 3) + b"x" * 264,
                  note(b"X\0", b"a", 0)[:-1] + b"\1",
                  note(b"X\0", b"a", 0) * 257)
        for body in bodies:
            with self.subTest(length=len(body)), self.assertRaises(ValueError):
                audit.kernel_gnu_build_id(body)

    def test_non_root_observer_reads_nothing(self):
        with patch.object(audit.os, "getuid", return_value=1001), \
                patch.object(audit.os, "geteuid", return_value=1001), \
                patch.object(audit, "platform_read") as read, \
                patch.object(audit, "platform_text") as text:
            value = audit.privileged_platform_context(BOOT, 1001)
        self.assertEqual(value["status"], "UNAVAILABLE_ROOT_OBSERVER_NOT_PRESENT")
        read.assert_not_called(); text.assert_not_called()
        self.assertFalse(value["execution_proved"])

    def test_invalid_boot_and_typed_original_uid_read_nothing(self):
        for boot, uid in ((BOOT.upper(), 1001), (BOOT, False), (BOOT, 0),
                          (BOOT, "1001"), (BOOT, 1 << 32), ("../../boot", 1001)):
            with self.subTest(boot=boot, uid=uid), patch.object(audit, "platform_read") as read, \
                    patch.object(audit, "platform_text") as text, self.assertRaises(ValueError):
                audit.privileged_platform_context(boot, uid)
            read.assert_not_called(); text.assert_not_called()

    def root_mocks(self, changed=False, malformed_notes=False, policy_hash=True):
        kernel = os.uname_result(("Linux", "fixture", "7.0.0-fixture", "fixture", "x86_64"))
        calls = []
        boot_reads = 0
        def text(path, limit=65536, **kw):
            nonlocal boot_reads
            calls.append(("text", path, limit))
            value = "fixture\n"
            if path == "/proc/sys/kernel/random/boot_id":
                boot_reads += 1
                value = ("ffffffff-ffff-ffff-ffff-ffffffffffff" if changed and boot_reads == 2 else BOOT) + "\n"
            return {"status": "OBSERVED", "complete": True, "path": path, "text": value}
        def read(path, limit, **kw):
            calls.append(("read", path, limit, kw))
            body = b"bad" if malformed_notes else note()
            return ({"status": "OBSERVED", "complete": True, "path": path,
                     "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()},
                    None if kw.get("keep") is False else body)
        policy = {"status": "OBSERVED", "profile": "unprivileged_userns",
                  "export_sha256_matches_bytes": policy_hash, "policy_at_failed_exec_proved": False}
        return kernel, calls, text, read, policy

    def run_root(self, **kw):
        kernel, calls, text, read, policy = self.root_mocks(**kw)
        with patch.object(audit.os, "getuid", return_value=0), \
                patch.object(audit.os, "geteuid", return_value=0), \
                patch.object(audit.os, "uname", return_value=kernel), \
                patch.object(audit.os, "readlink", side_effect=lambda path: path.rsplit("/", 1)[-1] + ":[123]"), \
                patch.object(audit, "platform_text", side_effect=text), \
                patch.object(audit, "platform_read", side_effect=read), \
                patch.object(audit, "platform_policy", return_value=policy), \
                patch.object(audit, "platform_packages", return_value={"selected_packages": {}, "package_authentication_proved": False}):
            return audit.privileged_platform_context(BOOT, 1001), calls

    def test_root_context_records_only_fixed_paths_and_no_exec_authority(self):
        value, calls = self.run_root()
        self.assertEqual(value["status"], "OBSERVED_SAME_BOOT_ROOT_CONTEXT")
        self.assertEqual((value["uid"], value["euid"], value["original_unprivileged_uid"]), (0, 0, 1001))
        self.assertTrue(value["selected_policy_bytes_complete"])
        self.assertIn(("read", "/sys/kernel/notes", 65536, {}), calls)
        self.assertIn(("read", "/boot/vmlinuz-7.0.0-fixture", 64 << 20, {"keep": False}), calls)
        self.assertNotIn("/sys/kernel/security/apparmor/profiles", [x[1] for x in calls])
        for key in ("permission_cause_determined", "kernel_event_birth_identity_proved",
                    "boot_image_identity_proved", "execution_proved", "lease_release_authorized",
                    "security_policy_changed", "other_identity_selected",
                    "observer_identity_is_failed_exec_identity", "installed_file_is_boot_image_proof"):
            self.assertIs(value[key], False)

    def test_changed_boot_never_gets_same_boot_status(self):
        value, _ = self.run_root(changed=True)
        self.assertEqual(value["status"], "UNAVAILABLE")

    def test_malformed_notes_do_not_invent_build_id(self):
        value, _ = self.run_root(malformed_notes=True)
        self.assertEqual(value["kernel_notes"]["gnu_build_id"]["status"], "UNAVAILABLE")
        self.assertFalse(value["boot_image_identity_proved"])

    def test_policy_hash_disagreement_never_becomes_complete(self):
        value, _ = self.run_root(policy_hash=False)
        self.assertFalse(value["selected_policy_bytes_complete"])
        self.assertFalse(value["execution_proved"])

    def test_wrong_original_boot_does_not_read_policy_image_or_packages(self):
        kernel = os.uname_result(("Linux", "fixture", "7.0.0-fixture", "fixture", "x86_64"))
        with patch.object(audit.os, "getuid", return_value=0), patch.object(audit.os, "geteuid", return_value=0), \
                patch.object(audit.os, "uname", return_value=kernel), \
                patch.object(audit, "platform_text", return_value={"status": "OBSERVED", "complete": True, "text": "wrong\n"}), \
                patch.object(audit, "platform_read") as read, patch.object(audit, "platform_policy") as policy, \
                patch.object(audit, "platform_packages") as packages:
            value = audit.privileged_platform_context(BOOT, 1001)
        self.assertEqual(value["status"], "UNAVAILABLE")
        read.assert_not_called(); policy.assert_not_called(); packages.assert_not_called()

    def test_actual_non_root_child_never_uses_sudo_or_platform_reads(self):
        self.assertNotEqual(os.getuid(), 0)
        result = audit.bounded_capture([sys.executable, "-I", "-S", "-B",
            str(Path(audit.__file__).resolve()), "--capture-privileged-platform-context", BOOT, str(os.getuid())])
        self.assertTrue(result["command_transport_complete"])
        self.assertEqual(result["exit_code"], 0)
        value = p.decode(result["streams"]["stdout"]["raw"])
        self.assertEqual(value["status"], "UNAVAILABLE_ROOT_OBSERVER_NOT_PRESENT")
        self.assertNotIn("kernel_notes", value); self.assertNotIn("loaded_policy", value)

    def test_original_failure_selection_is_read_only_and_retains_exact_four_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            q = Path(temporary) / "hia-worker-terminal"
            root, case, _, _ = retained_fixture(q)
            before = {str(x): x.read_bytes() for x in q.rglob("*") if x.is_file()}
            with patch.object(p, "publish", side_effect=AssertionError("read-only")):
                found, report, window, held = collect.select_original(q)
            self.assertEqual(found, root); self.assertEqual(report, case)
            self.assertEqual(window, case["kernel_audit_window"]); self.assertEqual(len(held), 4)
            self.assertEqual(before, {str(x): x.read_bytes() for x in q.rglob("*") if x.is_file()})

    def test_non_hosted_failure_labels_cannot_select_original(self):
        for status in ("FAIL", "PASS", "RUNNING", None, False):
            with self.subTest(status=status), tempfile.TemporaryDirectory() as temporary:
                q = Path(temporary) / "hia-worker-terminal"
                _, _, _, hosted = retained_fixture(q)
                hosted["status"] = status
                (q / "REPORT.json").write_bytes(p.canonical(hosted))
                with self.assertRaises(ValueError):
                    collect.select_original(q)

    def test_hosted_formal_wrong_profile_pending_and_index_changes_refuse(self):
        for change in ("profile", "status", "exit_bool", "timeout", "sha", "path", "duplicate"):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as temporary:
                q = Path(temporary) / "hia-worker-terminal"
                _, _, _, hosted = retained_fixture(q)
                if change == "profile": hosted["source_profile"] = "current-system-manager-owned-parent-sudo-n"
                elif change == "status": hosted["steps"][0]["status"] = "RUNNING"
                elif change == "exit_bool": hosted["steps"][0]["exit"] = True
                elif change == "timeout": hosted["steps"][0]["timeout_seconds"] = 601
                elif change == "sha": hosted["steps"][0]["failure_evidence"]["sha256"] = "0" * 64
                elif change == "path": hosted["steps"][0]["failure_evidence"]["path"] = "../REPORT.json"
                else: hosted["steps"].append(deepcopy(hosted["steps"][0]))
                (q / "REPORT.json").write_bytes(p.canonical(hosted))
                with self.assertRaises(ValueError):
                    collect.select_original(q)

    def test_corrupt_original_case_or_anchor_refuses(self):
        for relative in ("formal/failed/CASE.json", "formal/failed/kernel-audit-before-start.json"):
            with self.subTest(relative=relative), tempfile.TemporaryDirectory() as temporary:
                q = Path(temporary) / "hia-worker-terminal"; retained_fixture(q)
                (q / relative).write_bytes(b"{}\n")
                with self.assertRaises(ValueError):
                    collect.select_original(q)

    def test_separate_root_transport_exact_argv_and_original_failure_unchanged(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "original"; output = Path(temporary) / "separate"
            root.mkdir(); output.mkdir(); case = case_fixture(root); before = deepcopy(case)
            original = {x.name: x.read_bytes() for x in root.iterdir()}
            captured = existing.inert_capture(p.canonical(root_context()))
            with patch.object(collect, "bounded_capture", return_value=captured) as command:
                result = collect.capture_privileged_context(root, case, case["kernel_audit_window"], output,
                                                            time.monotonic() + 3, "/usr/bin/python3.12")
            self.assertEqual(result["status"], "SAME_BOOT_ROOT_PLATFORM_CONTEXT_RETAINED")
            self.assertEqual(command.call_args.args[0], ["/usr/bin/sudo", "-n", "--", "/usr/bin/timeout",
                "--signal=TERM", "--kill-after=0.25s", "2s", "/usr/bin/python3.12", "-I", "-S", "-B",
                str(Path(audit.__file__).resolve()), "--capture-privileged-platform-context", BOOT, str(os.getuid())])
            self.assertGreater(command.call_args.kwargs["seconds"], 2.5)
            self.assertLessEqual(command.call_args.kwargs["seconds"], 3)
            self.assertEqual(case, before)
            self.assertEqual(original, {x.name: x.read_bytes() for x in root.iterdir()})
            self.assertEqual(p.capture(output / "privileged-platform-context.stdout.bin"), p.canonical(root_context()))

    def test_original_child_uid_bool_root_foreign_profile_and_errno_refuse_before_sudo(self):
        for change in ("uid_bool", "uid_root", "uid_foreign", "profile", "errno", "wait"):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary) / "original"; output = Path(temporary) / "separate"
                root.mkdir(); output.mkdir(); case = case_fixture(root)
                def mutate(value):
                    record = value["child_preexec"]["record"]
                    if change == "uid_bool": record["uid"] = True
                    elif change == "uid_root": record["uid"] = record["euid"] = 0
                    elif change == "uid_foreign": record["uid"] += 1
                    elif change == "profile": record["kernel_context"]["lsm_current"]["value"]["text"] = "another\n"
                    elif change == "errno": value["errno"] = 1
                    else: value["failed_popen"]["original_wait_observed"] = False
                fixtures.observation(root, case, "worker-release-launch-diagnostic.json", mutate)
                with patch.object(collect, "bounded_capture") as command:
                    result = collect.capture_privileged_context(root, case, case["kernel_audit_window"], output,
                                                                time.monotonic() + 3, "/usr/bin/python3.12")
                command.assert_not_called()
                self.assertEqual(result["status"], "NOT_REQUESTED_NO_BOUND_REFUSAL")

    def test_missing_changed_or_successful_original_never_starts_root_observer(self):
        for change in ("missing", "changed", "success"):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary) / "original"; output = Path(temporary) / "separate"
                root.mkdir(); output.mkdir(); case = case_fixture(root)
                path = root / "failed-original-worker-release-launch-diagnostic.json"
                if change == "missing": path.unlink()
                elif change == "changed": path.write_bytes(b"{}\n")
                else: case["status"] = "PASS"
                with patch.object(collect, "bounded_capture") as command:
                    result = collect.capture_privileged_context(root, case, case["kernel_audit_window"], output,
                                                                time.monotonic() + 3, "/usr/bin/python3.12")
                command.assert_not_called()
                self.assertNotEqual(result["status"], "SAME_BOOT_ROOT_PLATFORM_CONTEXT_RETAINED")

    def test_insufficient_new_observer_budget_never_starts_sudo(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); case = case_fixture(root)
            with patch.object(collect, "bounded_capture") as command:
                result = collect.capture_privileged_context(root, case, case["kernel_audit_window"], root,
                                                            time.monotonic() + 2, "/usr/bin/python3.12")
            command.assert_not_called(); self.assertEqual(result["status"], "UNAVAILABLE_ORIGINAL_OBSERVER_DEADLINE")

    def test_root_response_uid_boot_scope_prefix_and_authority_cannot_be_promoted(self):
        for change in ("uid", "uid_bool", "original_uid", "boot", "scope", "authority", "prefix", "exit"):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary) / "original"; output = Path(temporary) / "separate"
                root.mkdir(); output.mkdir(); case = case_fixture(root); value = root_context()
                if change == "uid": value["uid"] = 1001
                elif change == "uid_bool": value["uid"] = False
                elif change == "original_uid": value["original_unprivileged_uid"] += 1
                elif change == "boot": value["boot_after"] = {"text": "wrong\n"}
                elif change == "scope": value["observer_scope"] = "original-worker"
                elif change == "authority": value["execution_proved"] = True
                captured = existing.inert_capture(p.canonical(value))
                if change == "prefix": captured["streams"]["stdout"].update(eof_observed=False, prefix_only=True); captured["command_transport_complete"] = False
                if change == "exit": captured["exit_code"] = 124
                with patch.object(collect, "bounded_capture", return_value=captured):
                    result = collect.capture_privileged_context(root, case, case["kernel_audit_window"], output,
                                                                time.monotonic() + 3, "/usr/bin/python3.12")
                self.assertEqual(result["status"], "PARTIAL_OR_UNAVAILABLE")
                self.assertFalse(result["execution_proved"])

    def test_original_diagnostic_mutation_during_root_observation_refuses(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "original"; output = Path(temporary) / "separate"
            root.mkdir(); output.mkdir(); case = case_fixture(root)
            def captured(*args, **kwargs):
                (root / "failed-original-worker-release-launch-diagnostic.json").write_bytes(b"{}\n")
                return existing.inert_capture(p.canonical(root_context()))
            with patch.object(collect, "bounded_capture", side_effect=captured):
                result = collect.capture_privileged_context(root, case, case["kernel_audit_window"], output,
                                                            time.monotonic() + 3, "/usr/bin/python3.12")
            self.assertEqual(result["status"], "UNAVAILABLE"); self.assertEqual(case["status"], "FAIL")

    def test_secondary_storage_error_never_reclassifies_original_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); case = case_fixture(root); before = deepcopy(case)
            with patch.object(collect, "bounded_capture", return_value=existing.inert_capture(p.canonical(root_context()))), \
                    patch.object(p, "publish", side_effect=OSError("synthetic separate output failure")):
                result = collect.capture_privileged_context(root, case, case["kernel_audit_window"], root,
                                                            time.monotonic() + 3, "/usr/bin/python3.12")
            self.assertEqual(result["status"], "UNAVAILABLE"); self.assertEqual(case, before)



@contextmanager
def revision_event_protocol(*, opened=None, frames=None, first_eagain=(), change=None,
                            close_error=False):
    """Real owned fds; only the kernel's record/EAGAIN protocol is simulated."""
    original_open, original_read, original_close = os.open, os.read, os.close
    open_file = original_open if opened is None else opened
    active = {}
    state = {"opens": [], "reads": [], "closed": []}
    def open_record(path, flags, *args, **kwargs):
        index = len(state["opens"])
        if path == "revision" and change is not None:
            change(index)
        fd = open_file(path, flags, *args, **kwargs)
        if path == "revision":
            state["opens"].append((fd, flags, kwargs.get("dir_fd")))
            active[fd] = [index, 0]
        return fd
    def read_record(fd, size):
        if fd not in active:
            return original_read(fd, size)
        index, count = active[fd]
        active[fd][1] += 1
        state["reads"].append((index, fd, size))
        if count or index in first_eagain:
            raise BlockingIOError(errno.EAGAIN, "revision has no next notification")
        if frames is not None and index in frames:
            return frames[index]
        return original_read(fd, size)
    def close_record(fd):
        revision = fd in active
        original_close(fd)
        if revision:
            del active[fd]
            state["closed"].append(fd)
            if close_error:
                raise OSError(errno.EIO, "synthetic close completion unavailable")
    with patch.object(audit.os, "open", side_effect=open_record), \
            patch.object(audit.os, "read", side_effect=read_record), \
            patch.object(audit.os, "close", side_effect=close_record):
        yield state
    if active:
        raise AssertionError("revision descriptor leaked")


class RevisionRecordTests(unittest.TestCase):
    def bound_directory(self, root, raw=b"12\n"):
        path = root / "revision"
        path.write_bytes(raw)
        path.chmod(0o400)
        return os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)

    def assert_closed(self, fd):
        with self.assertRaises(OSError) as error:
            os.fstat(fd)
        self.assertEqual(error.exception.errno, errno.EBADF)

    def test_one_complete_notification_uses_one_read_and_closes_real_fd(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = self.bound_directory(Path(temporary))
            try:
                with revision_event_protocol() as events:
                    row, raw = audit.platform_revision(directory)
                self.assertEqual(raw, b"12\n")
                self.assertEqual(row["status"], "OBSERVED")
                self.assertTrue(row["complete"]); self.assertTrue(row["descriptor_closed"])
                self.assertEqual(row["revision"], 12)
                self.assertEqual(row["sha256"], hashlib.sha256(raw).hexdigest())
                self.assertEqual(row["read_calls"], 1); self.assertFalse(row["eof_required"])
                self.assertEqual(len(events["opens"]), 1)
                fd, flags, base = events["opens"][0]
                self.assertEqual(base, directory)
                self.assertEqual(flags, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
                self.assertEqual(events["reads"], [(0, fd, 32)])
                self.assertEqual(events["closed"], [fd]); self.assert_closed(fd)
                self.assertEqual(row["physical_before"], row["physical_after"])
                self.assertEqual(row["physical_after"], row["path_after"])
                self.assertEqual(set(row["physical_before"]), set(audit.PLATFORM_FIELDS))
            finally:
                os.close(directory)

    def test_generic_eof_reader_still_refuses_record_then_eagain(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = self.bound_directory(Path(temporary))
            try:
                with revision_event_protocol() as events:
                    row, raw = audit.platform_read("revision", 256, directory=directory)
                self.assertEqual(row["status"], "UNAVAILABLE"); self.assertIsNone(raw)
                self.assertEqual(row["errno"], errno.EAGAIN); self.assertFalse(row["complete"])
                self.assertEqual(len(events["reads"]), 2)
                self.assertEqual(events["closed"], [events["opens"][0][0]])
                self.assert_closed(events["opens"][0][0])
            finally:
                os.close(directory)

    def test_first_read_eagain_is_not_eof_success_or_a_retry(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = self.bound_directory(Path(temporary))
            try:
                with revision_event_protocol(first_eagain=(0,)) as events, \
                        patch.object(audit.subprocess, "Popen") as process:
                    row, raw = audit.platform_revision(directory)
                self.assertEqual(row["status"], "UNAVAILABLE"); self.assertIsNone(raw)
                self.assertFalse(row["complete"]); self.assertEqual(row["errno"], errno.EAGAIN)
                self.assertTrue(row["descriptor_closed"])
                self.assertEqual(len(events["opens"]), 1); self.assertEqual(len(events["reads"]), 1)
                self.assert_closed(events["opens"][0][0]); process.assert_not_called()
            finally:
                os.close(directory)

    def test_canonical_decimal_line_and_signed_long_bound(self):
        for raw in (b"0\n", b"12\n", b"9223372036854775807\n"):
            with self.subTest(raw=raw), tempfile.TemporaryDirectory() as temporary:
                directory = self.bound_directory(Path(temporary), raw)
                try:
                    row, found = audit.platform_revision(directory)
                    self.assertEqual(found, raw); self.assertEqual(row["status"], "OBSERVED")
                    self.assertEqual(row["revision"], int(raw[:-1])); self.assertTrue(row["descriptor_closed"])
                finally:
                    os.close(directory)

    def test_incomplete_noncanonical_duplicate_and_overflow_records_refuse(self):
        cases = (b"", b"\n", b"12", b"01\n", b"+1\n", b"-1\n", b"-0\n",
                 b" 1\n", b"1 \n", b"1\r\n", b"1.0\n", b"1\0\n", b"\xff\n",
                 b"1\n2\n", b"1\n\n", b"1\ntrailer", b"9223372036854775808\n",
                 b"9999999999999999999\n", b"1" * 100 + b"\n")
        for raw in cases:
            with self.subTest(raw=raw), tempfile.TemporaryDirectory() as temporary:
                directory = self.bound_directory(Path(temporary), raw)
                try:
                    with revision_event_protocol() as events:
                        row, found = audit.platform_revision(directory)
                    self.assertEqual(row["status"], "UNAVAILABLE"); self.assertIsNone(found)
                    self.assertFalse(row["complete"]); self.assertTrue(row["descriptor_closed"])
                    self.assertNotIn("revision", row)
                    self.assertEqual(len(events["reads"]), 1)
                    self.assert_closed(events["opens"][0][0])
                finally:
                    os.close(directory)

    def test_missing_symlink_nonregular_and_multiple_links_never_read(self):
        for kind in ("missing", "symlink", "fifo", "directory", "hardlink"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary); path = root / "revision"
                if kind in ("symlink", "hardlink"):
                    (root / "target").write_bytes(b"12\n")
                    if kind == "symlink": path.symlink_to("target")
                    else: os.link(root / "target", path)
                elif kind == "fifo": os.mkfifo(path, 0o600)
                elif kind == "directory": path.mkdir()
                directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
                try:
                    with patch.object(audit.os, "read") as read:
                        row, raw = audit.platform_revision(directory)
                    self.assertEqual(row["status"], "UNAVAILABLE"); self.assertIsNone(raw)
                    self.assertFalse(row["complete"]); read.assert_not_called()
                finally:
                    os.close(directory)

    def test_all_nine_fd_identity_changes_are_rejected(self):
        for field in audit.PLATFORM_FIELDS:
            with self.subTest(field=field), tempfile.TemporaryDirectory() as temporary:
                directory = self.bound_directory(Path(temporary))
                original_fstat = os.fstat
                calls = 0
                def changed(fd):
                    nonlocal calls
                    value = original_fstat(fd); calls += 1
                    if calls == 2:
                        fields = {key: getattr(value, key) for key in audit.PLATFORM_FIELDS}
                        fields[field] += 1
                        return SimpleNamespace(**fields)
                    return value
                try:
                    with revision_event_protocol() as events, patch.object(audit.os, "fstat", side_effect=changed):
                        row, raw = audit.platform_revision(directory)
                    self.assertEqual(row["status"], "UNAVAILABLE"); self.assertIsNone(raw)
                    self.assertFalse(row["complete"]); self.assertTrue(row["descriptor_closed"])
                    self.assert_closed(events["opens"][0][0])
                finally:
                    os.close(directory)

    def test_same_bytes_new_path_inode_during_read_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); directory = self.bound_directory(root)
            original_stat = os.stat
            def replace(path, *args, **kwargs):
                replacement = root / "replacement"
                replacement.write_bytes(b"12\n"); replacement.chmod(0o400)
                os.replace(replacement, root / "revision")
                return original_stat(path, *args, **kwargs)
            try:
                with revision_event_protocol() as events, patch.object(audit.os, "stat", side_effect=replace):
                    row, raw = audit.platform_revision(directory)
                self.assertEqual(row["status"], "UNAVAILABLE"); self.assertIsNone(raw)
                self.assertTrue(row["descriptor_closed"]); self.assert_closed(events["opens"][0][0])
            finally:
                os.close(directory)

    def test_close_failure_cannot_publish_a_successful_record(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = self.bound_directory(Path(temporary))
            try:
                with revision_event_protocol(close_error=True) as events:
                    row, raw = audit.platform_revision(directory)
                self.assertEqual(row["status"], "UNAVAILABLE"); self.assertIsNone(raw)
                self.assertFalse(row["complete"]); self.assertFalse(row["descriptor_closed"])
                self.assertEqual(row["errno"], errno.EIO)
                self.assertEqual(len(events["closed"]), 1); self.assert_closed(events["closed"][0])
            finally:
                os.close(directory)

    def test_policy_uses_two_fresh_record_opens_and_keeps_authority_false(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _, _, body, opened = existing.PlatformContextTests().policy_fixture(root)
            with revision_event_protocol(opened=opened) as events:
                result = audit.platform_policy()
            self.assertEqual(result["status"], "OBSERVED")
            self.assertEqual(len(events["opens"]), 2)
            self.assertEqual([x[0] for x in events["reads"]], [0, 1])
            self.assertEqual([x[2] for x in events["reads"]], [32, 32])
            self.assertEqual(events["closed"], [x[0] for x in events["opens"]])
            self.assertEqual(result["revision_before"], result["revision_after"])
            self.assertEqual(result["export_bytes"]["sha256"], hashlib.sha256(body).hexdigest())
            self.assertFalse(result["policy_at_failed_exec_proved"])
            self.assertFalse(result["source_file_is_loaded_policy"])

    def test_policy_changed_or_unavailable_revision_refuses_complete_status(self):
        for change in ("value", "first_eagain", "second_eagain", "same_value_new_inode"):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                _, _, _, opened = existing.PlatformContextTests().policy_fixture(root)
                def replace(index):
                    if change == "same_value_new_inode" and index == 1:
                        new = root / "replacement"; new.write_bytes(b"12\n"); new.chmod(0o400)
                        os.replace(new, root / "revision")
                errors = (0,) if change == "first_eagain" else (1,) if change == "second_eagain" else ()
                frames = {1: b"13\n"} if change == "value" else None
                with revision_event_protocol(opened=opened, frames=frames, first_eagain=errors,
                                             change=replace) as events:
                    result = audit.platform_policy()
                self.assertEqual(result["status"], "UNAVAILABLE")
                self.assertFalse(result["policy_at_failed_exec_proved"])
                self.assertFalse(result["source_file_is_loaded_policy"])
                self.assertEqual(events["closed"], [x[0] for x in events["opens"]])

    def test_config_has_its_own_bound_in_both_observers(self):
        helper = PrivilegedContextTests()
        privileged, calls = helper.run_root()
        self.assertEqual(privileged["status"], "OBSERVED_SAME_BOOT_ROOT_CONTEXT")
        self.assertIn(("text", "/boot/config-7.0.0-fixture", 512 << 10), calls)
        self.assertTrue(all(item[2] <= 65536 for item in calls
                            if item[0] == "text" and not item[1].startswith("/boot/config-")))
        kernel, calls, text, read, policy = helper.root_mocks()
        with patch.object(audit.os, "uname", return_value=kernel), \
                patch.object(audit, "platform_text", side_effect=text), \
                patch.object(audit, "platform_read", side_effect=read), \
                patch.object(audit, "platform_policy", return_value=policy), \
                patch.object(audit, "platform_packages", return_value={}):
            ordinary = audit.platform_context(BOOT)
        self.assertEqual(ordinary["status"], "OBSERVED_SAME_BOOT_CONTEXT")
        self.assertIn(("text", "/boot/config-7.0.0-fixture", 512 << 10), calls)
        self.assertFalse(ordinary["permission_cause_determined"])
        self.assertFalse(ordinary["boot_image_identity_proved"])

    def test_config_size_boundary_does_not_expand_general_eof_reader(self):
        for size in (280895, 512 << 10, (512 << 10) + 1):
            with self.subTest(size=size), tempfile.TemporaryDirectory() as temporary:
                path = Path(temporary) / "config"; path.write_bytes(b"x" * size)
                general = audit.platform_text(path)
                selected = audit.platform_text(path, 512 << 10)
                self.assertEqual(general["status"], "UNAVAILABLE")
                if size <= 512 << 10:
                    self.assertEqual(selected["status"], "OBSERVED")
                    self.assertEqual(selected["bytes"], size); self.assertEqual(len(selected["text"]), size)
                else:
                    self.assertEqual(selected["status"], "UNAVAILABLE"); self.assertFalse(selected["complete"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
