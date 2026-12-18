#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Read-only diagnostic binding controls; no Worker or lease qualification."""
from copy import deepcopy
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import observe_worker_context as observer
import protocol


def fixture(directory):
    bindings = {"job_id": "diagnostic-fixture", "request_digest": "1" * 64,
                "subject_sha256": "2" * 64, "unit": "diagnostic-fixture"}
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    origin = {**bindings, "schema": "hepta.hia.worker-cgroup-origin.v1",
              "unit": bindings["unit"] + ".service", "boot_id": boot,
              "supervisor_uid": os.geteuid(), "supervisor_pid": os.getpid(),
              "supervisor_start_ticks": str(protocol.ticks(os.getpid())), "launch_nonce": "3" * 32}
    request = {"job_id": bindings["job_id"], "request_digest": bindings["request_digest"],
               "launch_nonce": origin["launch_nonce"]}
    protocol.publish(directory / "worker-release-cgroup.json", protocol.canonical(origin))
    protocol.publish(directory / "request.json", protocol.canonical(request))
    return bindings, boot, origin, request


class OriginalContextTests(unittest.TestCase):
    def test_current_process_fixture_has_real_bounded_kernel_observations(self):
        with tempfile.TemporaryDirectory() as temporary:
            bindings, _, _, _ = fixture(Path(temporary))
            value = observer.observe_original(Path(temporary), bindings)
        self.assertEqual(value["status"], "CAPTURED_ORIGINAL_SUPERVISOR_CONTEXT")
        self.assertTrue(value["original_process_alive_before_and_after"])
        self.assertIn("status", value["kernel_fields"])
        self.assertIn("NoNewPrivs:", value["kernel_fields"]["status"]["text"])
        self.assertEqual(value["namespaces"]["user"]["original"],
                         value["namespaces"]["user"]["observer"])

    def test_foreign_job_request_subject_boot_uid_and_nonce_are_not_observed(self):
        with tempfile.TemporaryDirectory() as temporary:
            bindings, boot, original, request = fixture(Path(temporary))
        mutations = {"schema": "other", "job_id": "other", "request_digest": "4" * 64,
                     "subject_sha256": "4" * 64, "unit": "other.service", "boot_id": "other",
                     "supervisor_uid": os.geteuid() + 1, "launch_nonce": "5" * 32,
                     "supervisor_pid": True, "supervisor_start_ticks": "-1"}
        for key, value in mutations.items():
            with self.subTest(key=key):
                changed = deepcopy(original)
                changed[key] = value
                with self.assertRaises(ValueError):
                    observer.bind_origin(changed, request, bindings, boot, os.geteuid())
        with self.assertRaises(ValueError):
            observer.bind_origin(original, {**request, "request_digest": "6" * 64},
                                 bindings, boot, os.geteuid())

    def test_changed_start_identity_is_rejected_before_opening_a_pidfd(self):
        with tempfile.TemporaryDirectory() as temporary:
            bindings, _, origin, _ = fixture(Path(temporary))
            with patch.object(protocol, "ticks", return_value=int(origin["supervisor_start_ticks"]) + 1), \
                    patch.object(observer.os, "pidfd_open", side_effect=AssertionError("must not open")) as opening:
                with self.assertRaisesRegex(ValueError, "incarnation"):
                    observer.observe_original(Path(temporary), bindings)
            opening.assert_not_called()

    def test_process_exit_during_capture_rejects_partial_context(self):
        with tempfile.TemporaryDirectory() as temporary:
            bindings, _, _, _ = fixture(Path(temporary))
            with patch.object(observer.select, "select", side_effect=[([], [], []), ([9], [], [])]):
                with self.assertRaisesRegex(ValueError, "exited during"):
                    observer.observe_original(Path(temporary), bindings)

    def test_missing_original_context_remains_unavailable_without_lease_authority(self):
        with tempfile.TemporaryDirectory() as temporary:
            observation = observer.SupervisorObserver(Path(temporary), {})
            observation.start()
            result = observation.finish()
        self.assertEqual(result["status"], "UNAVAILABLE")
        self.assertTrue(result["diagnostic_only"])
        for key in ("security_policy_changed", "exec_success_proved", "lease_release_authorized",
                    "replacement_process_observed"):
            self.assertIs(result[key], False)


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(OriginalContextTests)
    expected = suite.countTestCases()
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    complete = expected > 0 and result.testsRun == expected
    clean = not (result.errors or result.failures or result.skipped
                 or result.expectedFailures or result.unexpectedSuccesses)
    raise SystemExit(0 if complete and clean and result.wasSuccessful() else 1)
