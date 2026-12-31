# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Synthetic retained-file controls; no Worker, service or journal execution."""
from copy import deepcopy
from pathlib import Path
import os
import tempfile
import unittest
from unittest.mock import patch
import kernel_denial_index as denial
import failure_evidence
import protocol as p

BOOT = "12345678-1234-1234-1234-123456789abc"


def fixture(root):
    binding = {"job_id": "fixture-original-failed", "unit": "hepta-runtime-job-fixture-original-failed",
               "request_digest": "a" * 64, "subject_sha256": "b" * 64}
    image = {"device": 1, "inode": 19, "uid": 1001, "gid": 1001, "bytes": 976, "mode": 0o500}
    clock = {"boot_id": BOOT, "monotonic_before_ns": 20_000_000_000, "monotonic_after_ns": 20_000_000_001}
    record = {"schema": "hepta.hia.worker-child-preexec.v1", "pid": 4242, "parent_pid": 4000,
        "start_ticks": "2100", "boot_id": {"complete": True, "text": BOOT + "\n"},
        "image": deepcopy(image), "image_seals": {"status": "observed", "value": 15},
        "kernel_context": {"lsm_current": {"status": "observed",
            "value": {"complete": True, "text": "unprivileged_userns (enforce)\n"}}},
        "process_status": {"complete": True, "fields": {"Uid": "1001\t1001\t1001\t1001"}},
        "started_monotonic": 21.0, "finished_monotonic": 21.0001}
    child_raw = p.canonical(record)[:-1]
    diagnostic = {"schema": "hepta.hia.worker-launch-diagnostic.v1", "pid": 4000,
        "errno": 13, "error_type": "PermissionError", "target": "/proc/self/fd/20",
        "child_preexec": {"status": "observed", "child_birth_identity_observed": True,
            "bytes": len(child_raw), "sha256": denial.digest(child_raw), "record": record},
        "failed_popen": {"status": "observed", "original_wait_observed": True,
            "constructor_returned": False, "child_pid": 4242,
            "source": "original_cpython_popen_exception_traceback"},
        "image_before": {"status": "observed", "value": {**image, "regular_file": True}},
        "image_after": {"status": "observed", "value": {**image, "regular_file": True}},
        "observed_monotonic": 21.001, "original_deadline_monotonic": 29.0}
    values = {"request.json": {"job_id": binding["job_id"], "unit": binding["unit"],
        "request_digest": binding["request_digest"], "launch_nonce": "c" * 32,
        "hia_worker_release": {"subject_sha256": binding["subject_sha256"]}},
        "worker-release-cgroup.json": {**binding, "unit": binding["unit"] + ".service",
            "boot_id": BOOT, "supervisor_pid": 4000, "launch_nonce": "c" * 32},
        "worker-release-entry.json": {**binding, "image_bytes": 976, "image_mode": 0o500,
            "image_seals": 15, "original_deadline_monotonic": 29.0},
        "worker-release-launch-diagnostic.json": diagnostic,
        "exit.json": {"job_id": binding["job_id"], "launch_nonce": "c" * 32, "exit_code": 127,
            "launch_error": "[Errno 13] Permission denied: '/proc/self/fd/20'"}}
    values["exit.witness.json"] = {"job_id": binding["job_id"], "launch_nonce": "c" * 32,
        "exit_sha256": denial.digest(p.canonical(values["exit.json"]))}
    files = {}
    for name, value in values.items():
        raw, path = p.canonical(value), "failed-original-" + name
        p.publish(root / path, raw)
        files[name] = {"status": "retained", "path": path, "bytes": len(raw),
                       "sha256": denial.digest(raw), "value": value}
    raw = p.canonical({"schema": "hepta.runtime.original-worker-kernel-audit-anchor.v1",
                       "clock": clock, "original_bindings": binding})
    p.publish(root / "kernel-audit-before-start.json", raw)
    anchor = {"path": "kernel-audit-before-start.json", "bytes": len(raw), "sha256": denial.digest(raw)}
    event = {"_BOOT_ID": BOOT.replace("-", ""), "_TRANSPORT": "kernel",
        "__MONOTONIC_TIMESTAMP": "21000400", "_SOURCE_MONOTONIC_TIMESTAMP": "21100000",
        "MESSAGE": 'audit: type=1400 audit(1700000001.000:129): apparmor="DENIED" operation="exec" '
            'class="file" info="Failed name lookup - disconnected path" error=-13 '
            'profile="unprivileged_userns" name="/proc/self/fd/20" pid=4242 comm="python3" '
            'requested_mask="x" denied_mask="x" fsuid=1001 ouid=1001'}
    streams = {}
    for name, raw in (("stdout", p.canonical(event)), ("stderr", b"")):
        path = "kernel-audit." + name + ".bin"
        p.publish(root / path, raw)
        streams[name] = {"path": path, "bytes": len(raw), "sha256": denial.digest(raw),
                         "eof_observed": True, "prefix_only": False}
    case = {"case": "failed", "status": "FAIL", "error": "original loaded unit invocation was not observed",
        "failure_observations": {"files": files}, "kernel_audit_window": {
            "status": "RAW_WINDOW_RETAINED", "original_bindings": binding,
            "transport": {"command_transport_complete": True, "exit_code": 0}, "anchor": anchor,
            "before_start": clock, "at_first_failure": {**clock, "monotonic_before_ns": 21_100_000_000},
            "after_original_cleanup": {**clock, "monotonic_before_ns": 21_200_000_000},
            "original_streams": streams}}
    p.publish(root / "CASE.json", p.canonical(case))
    return case, event


def save_case(root, case):
    (root / "CASE.json").write_bytes(p.canonical(case))


def observation(root, case, name, change):
    row = case["failure_observations"]["files"][name]
    change(row["value"])
    if name == "worker-release-launch-diagnostic.json":
        child = row["value"]["child_preexec"]; raw = p.canonical(child["record"])[:-1]
        child.update(bytes=len(raw), sha256=denial.digest(raw))
    raw = p.canonical(row["value"]); (root / row["path"]).write_bytes(raw)
    row.update(bytes=len(raw), sha256=denial.digest(raw)); save_case(root, case)


def stream(root, case, raw):
    row = case["kernel_audit_window"]["original_streams"]["stdout"]
    (root / row["path"]).write_bytes(raw)
    row.update(bytes=len(raw), sha256=denial.digest(raw)); save_case(root, case)


class KernelDenialIndexTests(unittest.TestCase):
    def assert_no_authority(self, value):
        self.assertTrue(value["diagnostic_only"])
        self.assertTrue(value["journal_receive_time_only"])
        for name in ("execution_proved", "lease_release_authorized", "permission_cause_determined",
                     "kernel_events_attributed_to_worker", "kernel_event_birth_identity_proved"):
            self.assertIs(value[name], False)

    def test_matching_observations_preserve_bytes_and_authority_boundaries(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve(); case, _ = fixture(root)
            before = {path.name: path.read_bytes() for path in root.iterdir()}; original = deepcopy(case)
            with patch.object(p, "publish", side_effect=AssertionError("read only")):
                value = denial.index(root, case)
            self.assertEqual((value["status"], value["matched_event_count"]), ("MATCHING_REPORTED_DENIAL", 1))
            self.assertEqual(value["reported_denial"]["journal_receive_monotonic_us"], 21000400)
            self.assertEqual(value["child_observation"]["start_ticks"], "2100")
            self.assertEqual(value["environment_prerequisite"]["code"], "HIA_WORKER_SEALED_EXEC_LSM_PREREQUISITE")
            self.assertFalse(value["environment_prerequisite"]["automatic_fallback"])
            self.assertFalse(value["environment_prerequisite"]["default_route_qualified"])
            self.assert_no_authority(value); self.assertEqual(case, original)
            self.assertEqual({path.name: path.read_bytes() for path in root.iterdir()}, before)

    def test_case_index_keeps_original_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve(); directory = root / "failed"; directory.mkdir()
            case, _ = fixture(directory); value = failure_evidence.case_index(root, "failed")
            self.assertEqual((value["status"], value["reported_status"]), ("RETAINED", "FAIL"))
            self.assertEqual(value["reported_error"], case["error"])
            self.assertEqual(value["kernel_exec_denial"]["status"], "MATCHING_REPORTED_DENIAL")
            self.assert_no_authority(value["kernel_exec_denial"])

    def test_other_pid_target_uid_profile_or_error_never_supplies_original_denial(self):
        for old, new in [('pid=4242', 'pid=4243'), ('fsuid=1001', 'fsuid=1002'), ('ouid=1001', 'ouid=0'),
            ('name="/proc/self/fd/20"', 'name="/proc/self/fd/21"'), ('profile="unprivileged_userns"', 'profile="other"'),
            ('error=-13', 'error=-1'), ('operation="exec"', 'operation="open"'), ('denied_mask="x"', 'denied_mask="r"')]:
            with self.subTest(new=new), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve(); case, event = fixture(root)
                event["MESSAGE"] = event["MESSAGE"].replace(old, new); stream(root, case, p.canonical(event))
                value = denial.index(root, case)
                self.assertEqual((value["status"], value["matched_event_count"]), ("NO_UNIQUE_MATCH", 0))
                self.assert_no_authority(value)

    def test_request_origin_entry_nonce_and_witness_must_agree(self):
        changes = [("request.json", lambda x: x.update(job_id="another-job")),
            ("worker-release-cgroup.json", lambda x: x.update(supervisor_pid=4001)),
            ("worker-release-entry.json", lambda x: x.update(subject_sha256="d" * 64)),
            ("exit.json", lambda x: x.update(launch_nonce="d" * 32)),
            ("exit.witness.json", lambda x: x.update(exit_sha256="d" * 64))]
        for name, change in changes:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve(); case, _ = fixture(root); observation(root, case, name, change)
                value = denial.index(root, case)
                self.assertEqual(value["status"], "UNAVAILABLE"); self.assert_no_authority(value)

    def test_child_needs_original_birth_wait_image_and_deadline(self):
        for number, change in enumerate([lambda x: x["failed_popen"].update(original_wait_observed=False),
            lambda x: x["failed_popen"].update(child_pid=4243),
            lambda x: x["child_preexec"].update(child_birth_identity_observed=False),
            lambda x: x["child_preexec"]["record"].update(schema="other"),
            lambda x: x["child_preexec"]["record"]["image"].update(inode=20),
            lambda x: x["child_preexec"]["record"].update(start_ticks=""),
            lambda x: x["child_preexec"]["record"].update(finished_monotonic=29.1),
            lambda x: x.update(observed_monotonic=29.1),
            lambda x: x["child_preexec"]["record"]["kernel_context"]["lsm_current"]["value"].update(complete=False)]):
            with self.subTest(change=number), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve(); case, _ = fixture(root)
                observation(root, case, "worker-release-launch-diagnostic.json", change)
                value = denial.index(root, case)
                self.assertEqual(value["status"], "UNAVAILABLE"); self.assert_no_authority(value)

    def test_foreign_boot_or_transport_refuses_matching_message(self):
        for name, changed in (("_BOOT_ID", "f" * 32), ("_TRANSPORT", "stdout")):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve(); case, event = fixture(root)
                event[name] = changed; stream(root, case, p.canonical(event)); value = denial.index(root, case)
                self.assertEqual(value["status"], "UNAVAILABLE"); self.assert_no_authority(value)

    def test_receive_time_outside_original_failure_window_does_not_match(self):
        for received in ("20999998", "21100001"):
            with self.subTest(received=received), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve(); case, event = fixture(root)
                event["__MONOTONIC_TIMESTAMP"] = received; stream(root, case, p.canonical(event))
                value = denial.index(root, case)
                self.assertEqual((value["status"], value["matched_event_count"]), ("NO_UNIQUE_MATCH", 0))

    def test_delayed_receive_after_child_return_remains_only_a_reported_denial(self):
        for received in ("21001002", "21001106", "21100000"):
            with self.subTest(received=received), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve(); case, event = fixture(root)
                event["__MONOTONIC_TIMESTAMP"] = received
                stream(root, case, p.canonical(event))
                before = {path.name: path.read_bytes() for path in root.iterdir()}
                value = denial.index(root, case)
                self.assertEqual((value["status"], value["matched_event_count"]),
                                 ("MATCHING_REPORTED_DENIAL", 1))
                self.assertEqual(value["journal_receive_window"], {
                    "lower_monotonic_us": 21000000, "upper_monotonic_us": 21100000,
                    "lower_origin": "original_child_preexec",
                    "upper_origin": "original_first_failure_capped_by_launch_deadline",
                    "syscall_time_or_birth_identity_proved": False})
                self.assert_no_authority(value)
                self.assertEqual({path.name: path.read_bytes() for path in root.iterdir()}, before)

    def test_delayed_receive_never_extends_the_original_launch_deadline(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve(); case, event = fixture(root)
            case["kernel_audit_window"]["at_first_failure"]["monotonic_before_ns"] = 30_000_000_000
            case["kernel_audit_window"]["after_original_cleanup"]["monotonic_before_ns"] = 31_000_000_000
            event["__MONOTONIC_TIMESTAMP"] = "29000001"
            stream(root, case, p.canonical(event)); value = denial.index(root, case)
            self.assertEqual((value["status"], value["matched_event_count"]), ("NO_UNIQUE_MATCH", 0))
            self.assertEqual(value["journal_receive_window"]["upper_monotonic_us"], 29000000)
            self.assert_no_authority(value)

    def test_failure_observation_clocks_require_exact_nonnegative_integers(self):
        for clock in ("at_first_failure", "after_original_cleanup"):
            for bad in (True, 21100000000.0, -1, "21100000000"):
                with self.subTest(clock=clock, bad=bad), tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary).resolve(); case, event = fixture(root)
                    case["kernel_audit_window"][clock]["monotonic_before_ns"] = bad
                    save_case(root, case); value = denial.index(root, case)
                    self.assertEqual(value["status"], "UNAVAILABLE")
                    self.assert_no_authority(value)

    def test_source_timestamp_cannot_substitute_for_receive_time(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve(); case, event = fixture(root)
            event["_SOURCE_MONOTONIC_TIMESTAMP"] = event.pop("__MONOTONIC_TIMESTAMP")
            stream(root, case, p.canonical(event)); value = denial.index(root, case)
            self.assertEqual(value["status"], "UNAVAILABLE"); self.assert_no_authority(value)

    def test_duplicate_denials_are_not_uniquely_selected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve(); case, event = fixture(root)
            stream(root, case, p.canonical(event) * 2); value = denial.index(root, case)
            self.assertEqual((value["status"], value["matched_event_count"]), ("NO_UNIQUE_MATCH", 2))
            self.assertNotIn("reported_denial", value); self.assert_no_authority(value)

    def test_duplicate_fields_and_unsupported_message_encoding_refuse(self):
        for kind in ("json", "message", "encoding"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve(); case, event = fixture(root)
                if kind == "message": event["MESSAGE"] += " pid=4242"
                if kind == "encoding": event["MESSAGE"] += ' extra="unsupported\\escape"'
                raw = p.canonical(event)
                if kind == "json": raw = b'{"_TRANSPORT":"kernel",' + raw[1:]
                stream(root, case, raw); value = denial.index(root, case)
                self.assertEqual(value["status"], "UNAVAILABLE"); self.assert_no_authority(value)

    def test_partial_window_and_record_limit_refuse(self):
        for kind in ("prefix", "transport", "limit"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve(); case, event = fixture(root)
                if kind == "prefix": case["kernel_audit_window"]["original_streams"]["stdout"]["prefix_only"] = True
                elif kind == "transport": case["kernel_audit_window"]["transport"]["command_transport_complete"] = False
                else: stream(root, case, p.canonical(event) * 1025)
                save_case(root, case); value = denial.index(root, case)
                self.assertEqual(value["status"], "UNAVAILABLE"); self.assert_no_authority(value)

    def test_retained_hash_mode_link_and_path_custody_are_required(self):
        for kind in ("bytes", "mode", "symlink", "hardlink", "path"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve(); case, _ = fixture(root)
                row = case["kernel_audit_window"]["original_streams"]["stdout"]; path = root / row["path"]
                if kind == "bytes": path.write_bytes(path.read_bytes() + b" ")
                elif kind == "mode": path.chmod(0o644)
                elif kind == "symlink": path.rename(root / "target"); path.symlink_to(root / "target")
                elif kind == "hardlink": os.link(path, root / "another-link")
                else: row["path"] = "../kernel-audit.stdout.bin"; save_case(root, case)
                value = denial.index(root, case)
                self.assertEqual(value["status"], "UNAVAILABLE"); self.assert_no_authority(value)

    def test_changed_case_during_indexing_is_not_reported_as_a_match(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve(); case, _ = fixture(root)
            capture, reads = p.capture, []
            def observe(path, limit=1 << 20):
                raw = capture(path, limit)
                if path.name == "CASE.json":
                    reads.append(path)
                    if len(reads) == 2: return raw + b" "
                return raw
            with patch.object(p, "capture", side_effect=observe): value = denial.index(root, case)
            self.assertEqual(value["status"], "UNAVAILABLE"); self.assert_no_authority(value)


if __name__ == "__main__":
    unittest.main(verbosity=2)
