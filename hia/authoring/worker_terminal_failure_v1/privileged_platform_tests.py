# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Finite synthetic controls; no sudo, Worker, policy write or root observation."""
from copy import deepcopy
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
