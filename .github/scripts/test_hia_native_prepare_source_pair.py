"""Exercise source-phase scheduling with real children and the original Owner.

These are isolated scheduler fixtures, not native qualification. The existing
42 preparation and 16 transport controls retain their complete original bodies.
"""
from __future__ import annotations

import errno
import importlib.util
import json
import os
from pathlib import Path
import signal
import sys
import tempfile
import unittest
from unittest import mock


HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("hia_source_pair_subject", HERE / "hia_native_prepare_source_pair.py")
subject = importlib.util.module_from_spec(spec)
spec.loader.exec_module(subject)


class SourcePairOwnershipTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-source-pair-control-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.evidence = self.root / "evidence"
        self.profile = self.root / "materializer-profile.json"
        self.owner, self.identity = subject.load_owner((HERE / "hia_native_prepare.py").read_bytes(),
                                                       HERE / "hia_native_prepare.py")

    def command(self, code):
        return [sys.executable, "-I", "-B", "-c", code]

    def wait_for(self, name):
        return ("from pathlib import Path;import time;"
                "p=Path(" + repr(str(self.root / name)) + ");deadline=time.monotonic()+5\n"
                "while not p.exists():\n"
                " if time.monotonic()>=deadline: raise RuntimeError('fixture peer did not start')\n"
                " time.sleep(.005)\n")

    def touch(self, name, value="ready"):
        return "from pathlib import Path;Path(" + repr(str(self.root / name)) + ").write_text(" + repr(value) + ")\n"

    def execute(self, first, second, materialize, **kwargs):
        execution = {"controls": [self.command(first), self.command(second)],
                     "materialize": self.command(materialize), "cwd": str(self.root),
                     "profile_output": str(self.profile)}
        return subject.execute_pair(self.owner, execution, self.evidence,
            {"isolated_scheduler_fixture_only": True, "native_qualification_claimed": False},
            final_source_check=kwargs.pop("final_source_check", lambda: {"fixture": "unchanged"}), **kwargs)

    def assert_reaped(self, report):
        self.assertTrue(report["cleanup"]["complete"])
        self.assertTrue(report["cleanup"]["observed_echild"])
        self.assertEqual(report["cleanup"]["remaining_children"], [])
        self.assertEqual(report["cleanup"]["errors"], [])
        self.assertEqual(report["cleanup"]["cleanup_seconds"], 3)
        self.assertTrue(all(row["returncode"] is not None for row in report["registered_processes"]))
        self.assertEqual(json.loads((self.evidence / "source-pair-result.json").read_bytes()), report)
        self.assertFalse(report["native_preparation_launched"])
        self.assertFalse(report["new_900_clock_started"])

    def test_original_code_objects_bootstrap_without_executing_other_top_level_source(self):
        raw = (HERE / "hia_native_prepare.py").read_bytes()
        module, identity = subject.load_owner(raw + b"\nraise AssertionError('unadmitted top-level source ran')\n",
                                               HERE / "hia_native_prepare.py")
        self.assertEqual(tuple(identity["methods"]), subject.OWNER_METHODS)
        for name in subject.OWNER_METHODS:
            self.assertEqual(identity["methods"][name], subject.code_identity(getattr(module.Owner, name).__code__))
        self.assertEqual(identity["proc_table"], subject.code_identity(module.proc_table.__code__))
        self.assertEqual(identity["class_source_sha256"], subject.OWNER_SOURCE_SHA256)
        self.assertEqual(identity["require_source_sha256"], subject.REQUIRE_SOURCE_SHA256)

    def test_both_original_controls_keep_order_while_materializer_overlaps(self):
        first = self.touch("control-one-started") + self.wait_for("materialize-started") + self.touch("control-one-finished")
        second = ("from pathlib import Path;assert Path(" + repr(str(self.root / "control-one-finished"))
                  + ").exists()\n" + self.touch("control-two-finished"))
        materialize = self.touch("materialize-started") + self.wait_for("control-two-finished") + "print('{\"complete\":true}')\n"
        code, report = self.execute(first, second, materialize)
        self.assertEqual(code, 0)
        self.assertEqual(report["status"], "SOURCE_PHASE_PAIR_COMPONENTS_PASS")
        self.assertEqual([row["name"] for row in report["children"]],
                         ["source-control-1", "materialize", "source-control-2"])
        self.assertEqual(self.profile.read_bytes(), b'{"complete":true}\n')
        self.assertEqual(len(report["streams"]), 6)
        self.assertTrue(all(row["start_ticks"] is not None for row in report["children"]))
        self.assert_reaped(report)

    def test_first_control_failure_cancels_live_materializer_without_starting_second(self):
        first = self.wait_for("materialize-started") + "raise SystemExit(7)\n"
        materialize = self.touch("materialize-started") + "import time;time.sleep(30)\n"
        code, report = self.execute(first, "raise AssertionError('second must not run')", materialize)
        self.assertEqual(code, 7)
        self.assertEqual(report["status"], "HOLD")
        self.assertEqual([row["name"] for row in report["children"]], ["source-control-1", "materialize"])
        self.assertFalse(self.profile.exists())
        self.assertEqual(set(report["streams"]), {"source-control-1.stdout", "source-control-1.stderr",
                                                   "materialize.stdout", "materialize.stderr"})
        self.assert_reaped(report)

    def test_second_control_failure_cancels_materializer_and_prevents_publication(self):
        materialize = self.touch("materialize-started") + "import time;time.sleep(30)\n"
        code, report = self.execute("pass", self.wait_for("materialize-started") + "raise SystemExit(9)\n", materialize)
        self.assertEqual(code, 9)
        self.assertEqual(report["status"], "HOLD")
        self.assertEqual(len(report["children"]), 3)
        self.assertFalse(self.profile.exists())
        self.assert_reaped(report)

    def test_workflow_signal_reaps_both_arms_and_returns_signal_status(self):
        first = self.wait_for("materialize-started") + "import os,signal,time;os.kill(os.getppid(),signal.SIGTERM);time.sleep(30)\n"
        materialize = self.touch("materialize-started") + "import time;time.sleep(30)\n"
        code, report = self.execute(first, "pass", materialize)
        self.assertEqual(code, 128 + signal.SIGTERM)
        self.assertEqual(report["interrupted_signal"], signal.SIGTERM)
        self.assertEqual(report["status"], "HOLD")
        self.assertFalse(self.profile.exists())
        self.assert_reaped(report)

    def test_owned_git_admission_failure_stops_before_original_commands(self):
        def reject(git_run):
            raw = git_run(self.command("print('different-head')"))
            subject.require(raw == b"expected-head\n", "source HEAD differs")
        code, report = self.execute("raise AssertionError('control ran')", "pass", "pass", preflight=reject)
        self.assertEqual(code, 1)
        self.assertEqual([row["name"] for row in report["children"]], ["git-0"])
        self.assertEqual((self.evidence / "git-0.stdout").read_bytes(), b"different-head\n")
        self.assertEqual(report["status"], "HOLD")
        self.assertFalse(self.profile.exists())
        self.assert_reaped(report)

    def test_pidfd_open_failure_retains_registered_child_and_both_raw_streams(self):
        original = os.pidfd_open
        calls = 0
        def fail_once(pid, *args):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise OSError(errno.EMFILE, "fixture pidfd registration failure")
            return original(pid, *args)
        with mock.patch.object(os, "pidfd_open", side_effect=fail_once):
            code, report = self.execute("import time;time.sleep(30)", "pass", "pass")
        self.assertEqual(code, 1)
        self.assertEqual(report["status"], "HOLD")
        self.assertEqual(len(report["registered_processes"]), 1)
        self.assertFalse(report["registered_processes"][0]["direct_pidfd_registered"])
        self.assertEqual(report["children"][0]["pid"], report["registered_processes"][0]["pid"])
        self.assertIsNotNone(report["children"][0]["start_ticks"])
        self.assertEqual(set(report["streams"]), {"source-control-1.stdout", "source-control-1.stderr"})
        self.assertFalse(self.profile.exists())
        self.assert_reaped(report)

    def test_surviving_new_session_descendant_is_rejected_and_reaped(self):
        grandchild = self.touch("descendant-started") + "import time;time.sleep(30)\n"
        first = ("import subprocess,sys;subprocess.Popen(" + repr(self.command(grandchild))
                 + ",start_new_session=True)\n" + self.wait_for("descendant-started"))
        code, report = self.execute(first, "pass", "print('{}')")
        self.assertEqual(code, 1)
        self.assertEqual(report["status"], "HOLD")
        self.assertIn("owned descendant", report["error"]["message"])
        self.assertFalse(self.profile.exists())
        self.assertTrue(any(row["kind"] == "cleanup_signal" and row["start_ticks"] is not None
                            for row in report["events"]))
        self.assert_reaped(report)

    def test_changed_source_prevents_profile_publication_after_children_exit(self):
        def reject():
            raise ValueError("source changed during qualification")
        code, report = self.execute("pass", "pass", "print('{}')", final_source_check=reject)
        self.assertEqual(code, 1)
        self.assertEqual(report["status"], "HOLD")
        self.assertEqual(len(report["streams"]), 6)
        self.assertFalse(self.profile.exists())
        self.assert_reaped(report)

    def test_existing_profile_is_preserved_and_publication_failure_stays_hold(self):
        first = "from pathlib import Path;Path(" + repr(str(self.profile)) + ").write_bytes(b'owned-elsewhere')\n"
        code, report = self.execute(first, "pass", "print('{}')")
        self.assertEqual(code, 1)
        self.assertEqual(report["status"], "HOLD")
        self.assertEqual(self.profile.read_bytes(), b"owned-elsewhere")
        self.assertFalse(report["complete_profile_stdout_published"])
        self.assert_reaped(report)

    def test_log_publication_failure_is_recorded_in_primary_hold_result(self):
        with mock.patch.object(subject, "replay_logs", side_effect=BrokenPipeError("fixture output sink closed")):
            code, report = self.execute("pass", "pass", "print('{}')")
        self.assertEqual(code, 1)
        self.assertEqual(report["status"], "HOLD")
        self.assertEqual(report["error"]["type"], "BrokenPipeError")
        self.assertFalse(self.profile.exists())
        self.assert_reaped(report)


if __name__ == "__main__":
    unittest.main()
