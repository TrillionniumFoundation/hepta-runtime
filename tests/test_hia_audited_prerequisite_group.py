#!/usr/bin/env python3
"""Finite inert-process controls for the original prerequisite dispatcher.

These fixtures do not run Core, Runtime, SSH, native product, or a device.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import shlex
import signal
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "scripts/hia_audited_prerequisite_group.py"
group = types.ModuleType("hia_audited_prerequisite_group")
group.__file__ = str(HELPER)
exec(compile(HELPER.read_bytes(), str(HELPER), "exec"), group.__dict__)


class OriginalPrerequisiteProcessTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-prerequisite-control-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.core = self.root / "core"
        self.core.mkdir()
        (self.root / "hia-common-stage").mkdir()
        self.specs = group.plans(self.core, self.root)
        self.environment = dict(os.environ)
        self.environment["RUNNER_TEMP"] = str(self.root)
        self.environment["PATH"] = str(Path(sys.executable).parent) + ":/usr/bin:/bin"

    def inert(self, codes=(0, 0, 0, 0), body=None):
        specs = copy.deepcopy(self.specs)
        for index, spec in enumerate(specs):
            code = ("import sys; print(" + repr(spec["label"]) + "); "
                    "print(" + repr("err:" + spec["label"]) + ",file=sys.stderr); "
                    "raise SystemExit(" + str(codes[index]) + ")") if body is None else body(spec)
            spec["body"] = "set -euo pipefail\nexec " + shlex.quote(sys.executable) + " -I -B -c " + shlex.quote(code) + "\n"
        return specs

    def collect(self, specs=None, environment=None):
        specs = self.inert() if specs is None else specs
        report = group.execute_group(specs, self.root / "processes",
                                     self.environment if environment is None else environment)
        return specs, report

    def assert_closed(self, report):
        self.assertEqual(report["errors"], [])
        self.assertTrue(report["echild"])
        self.assertLess(report["cleanup_elapsed"], 3)
        for row in report["rows"]:
            if row["pid"] is not None:
                self.assertTrue(row["leader_reaped"])
                self.assertFalse(row["leader_owned"])
                self.assertTrue(row["group_absent"])

    def test_plans_preserve_all_four_original_commands_and_private_roots(self):
        self.assertEqual([p["label"] for p in self.specs],
                         ["complete_pipeline_api", "complete_pipeline_agent", "typed_installed", "typed_agent"])
        for plan, suite in zip(self.specs, group.SUITES):
            self.assertEqual(plan["cwd"], str(self.core))
            self.assertEqual(plan["declared_environment"], {
                suite[2]: str(self.root / "hia-common-cold.json"),
                suite[3]: str(self.root / suite[4])})
            self.assertEqual(plan["body"], "set -euo pipefail\numask 077\npython -I -B "
                             "tools/run_hia_unittest_gate.py " + suite[1]
                             + ' 2>&1 | tee "$RUNNER_TEMP/hia-common-stage/' + suite[5] + '"\n')

    def test_real_four_process_barrier_requires_parallel_launch(self):
        ready = self.root / "ready"
        ready.mkdir()
        def body(spec):
            return ("import pathlib,time; root=pathlib.Path(" + repr(str(ready)) + "); "
                    "(root/" + repr(spec["label"]) + ").write_text('ready'); "
                    "deadline=time.monotonic()+3\n"
                    "while len(list(root.iterdir())) != 4:\n"
                    " if time.monotonic() >= deadline: raise SystemExit(71)\n"
                    " time.sleep(0.01)\n"
                    "print('all four present')\n")
        specs, report = self.collect(self.inert(body=body))
        self.assert_closed(report)
        self.assertEqual(len({row["pid"] for row in report["rows"]}), 4)
        for spec in specs:
            self.assertEqual(group.admit_result(report, specs, spec["label"]), 0)
        self.assertGreaterEqual(min(r["terminal"]["observed_monotonic"] for r in report["rows"]),
                                max(r["started_monotonic"] for r in report["rows"]))

    def test_all_launches_precede_any_waitid(self):
        launched = []
        original_popen, original_waitid = subprocess.Popen, os.waitid
        def launch(*args, **kwargs):
            result = original_popen(*args, **kwargs)
            launched.append(result.pid)
            return result
        def observe(*args):
            self.assertEqual(len(launched), 4)
            return original_waitid(*args)
        with mock.patch.object(group.subprocess, "Popen", side_effect=launch), \
                mock.patch.object(group.os, "waitid", side_effect=observe):
            specs, report = self.collect()
        self.assert_closed(report)
        self.assertEqual(len(launched), 4)

    def test_each_real_exit_status_remains_independent(self):
        codes = (0, 7, 11, 0)
        specs, report = self.collect(self.inert(codes))
        self.assert_closed(report)
        self.assertEqual([group.admit_result(report, specs, p["label"]) for p in specs], list(codes))

    def test_complete_stdout_and_stderr_of_every_child_are_retained(self):
        specs, report = self.collect()
        self.assert_closed(report)
        for row in report["rows"]:
            label = row["plan"]["label"]
            self.assertEqual(Path(row["stdout"]["path"]).read_bytes(), (label + "\n").encode())
            self.assertEqual(Path(row["stderr"]["path"]).read_bytes(), ("err:" + label + "\n").encode())
            for field in ("stdout", "stderr", "script"):
                self.assertEqual(group.file_record(row[field]["path"]), row[field])

    def test_launch_failure_does_not_abandon_other_three_processes(self):
        actual = subprocess.Popen
        def launch(argv, **kwargs):
            if "/complete_pipeline_agent/" in argv[-1]:
                raise OSError("inert launch refusal")
            return actual(argv, **kwargs)
        with mock.patch.object(group.subprocess, "Popen", side_effect=launch):
            specs, report = self.collect()
        self.assert_closed(report)
        self.assertEqual(sum(r["pid"] is not None for r in report["rows"]), 3)
        self.assertEqual(group.admit_result(report, specs, "complete_pipeline_api"), 0)
        with self.assertRaises(ValueError):
            group.admit_result(report, specs, "complete_pipeline_agent")
        self.assertEqual(group.admit_result(report, specs, "typed_agent"), 0)

    def test_only_each_suites_two_declared_environment_fields_are_visible(self):
        keys = sorted({x for row in group.SUITES for x in row[2:4]})
        env = dict(self.environment)
        env.update({k:"foreign-suite-value" for k in keys})
        def body(spec):
            return ("import os; keys=" + repr(keys) + "; expected="
                    + repr(spec["declared_environment"])
                    + "; assert {k:os.environ[k] for k in keys if k in os.environ}==expected")
        specs, report = self.collect(self.inert(body=body), env)
        self.assert_closed(report)
        self.assertEqual([group.admit_result(report, specs, p["label"]) for p in specs], [0]*4)
        self.assertEqual({k:env[k] for k in keys}, {k:"foreign-suite-value" for k in keys})

    def test_waitid_keeps_leaders_reserved_until_group_signal_then_reap(self):
        events = []
        real_waitid, real_killpg, real_popen = os.waitid, os.killpg, subprocess.Popen
        def observe(which, identifier, flags):
            value = real_waitid(which, identifier, flags)
            if which == os.P_PID:
                self.assertTrue(flags & os.WNOWAIT)
                events.append(("observe", identifier))
            return value
        def signal_group(pid, number):
            if number:
                events.append(("signal", pid))
                self.assertNotIn(("reap", pid), events)
            return real_killpg(pid, number)
        def launch(*args, **kwargs):
            child = real_popen(*args, **kwargs)
            wait = child.wait
            def reap(*a, **kw):
                self.assertIn(("signal", child.pid), events)
                result = wait(*a, **kw)
                events.append(("reap", child.pid))
                return result
            child.wait = reap
            return child
        with mock.patch.object(group.os, "waitid", side_effect=observe), \
                mock.patch.object(group.os, "killpg", side_effect=signal_group), \
                mock.patch.object(group.subprocess, "Popen", side_effect=launch):
            specs, report = self.collect()
        self.assert_closed(report)
        self.assertEqual(len([e for e in events if e[0] == "reap"]), 4)

    def test_cancelled_real_group_reaps_all_four_without_success(self):
        started = []
        original = subprocess.Popen
        def launch(*args, **kwargs):
            result = original(*args, **kwargs)
            started.append(result.pid)
            return result
        sent = []
        def cancel():
            deadline = time.monotonic() + 5
            while len(started) != 4 and time.monotonic() < deadline:
                time.sleep(0.01)
            if len(started) == 4:
                sent.append(True)
                os.kill(os.getpid(), signal.SIGTERM)
        worker = threading.Thread(target=cancel)
        worker.start()
        try:
            with mock.patch.object(group.subprocess, "Popen", side_effect=launch):
                specs, report = self.collect(self.inert(body=lambda _: "import time; time.sleep(20)"))
        finally:
            worker.join(6)
        self.assertFalse(worker.is_alive())
        self.assertEqual(sent, [True])
        self.assert_closed(report)
        self.assertIn(signal.SIGTERM, report["signals"])
        self.assertTrue(all(r["returncode"] < 0 for r in report["rows"]))
        with self.assertRaises(ValueError):
            group.admit_result(report, specs, "complete_pipeline_api")

    def test_one_cleanup_deadline_is_shared_across_all_waits(self):
        timeouts = []
        original = subprocess.Popen
        def launch(*args, **kwargs):
            child = original(*args, **kwargs)
            wait = child.wait
            def reap(timeout=None):
                timeouts.append(timeout)
                if len(timeouts) == 1:
                    time.sleep(0.05)
                return wait(timeout=timeout)
            child.wait = reap
            return child
        with mock.patch.object(group.subprocess, "Popen", side_effect=launch):
            specs, report = self.collect()
        self.assert_closed(report)
        self.assertEqual(len(timeouts), 4)
        self.assertTrue(all(0 < t <= 3 for t in timeouts))
        self.assertLess(timeouts[1], timeouts[0]-0.03)
        self.assertEqual(timeouts, sorted(timeouts, reverse=True))

    def test_cleanup_error_is_retained_while_every_later_wait_still_occurs(self):
        children, timeouts = [], []
        original = subprocess.Popen
        def launch(*args, **kwargs):
            child = original(*args, **kwargs)
            real_wait = child.wait
            children.append((child, real_wait))
            def reap(timeout=None):
                timeouts.append(timeout)
                if len(timeouts) == 1:
                    raise subprocess.TimeoutExpired("inert cleanup fault", timeout)
                return real_wait(timeout=timeout)
            child.wait = reap
            return child
        try:
            with mock.patch.object(group.subprocess, "Popen", side_effect=launch):
                specs, report = self.collect()
        finally:
            for child, wait in children:
                wait(timeout=3)
        self.assertEqual(len(timeouts), 4)
        self.assertEqual(timeouts, sorted(timeouts, reverse=True))
        self.assertTrue(report["errors"])
        self.assertTrue(report["rows"][0]["errors"])
        self.assertTrue(all(r["leader_reaped"] for r in report["rows"][1:]))
        with self.assertRaises(ValueError):
            group.admit_result(report, specs, "typed_agent")

    def test_unknown_or_duplicate_suite_cannot_be_admitted(self):
        specs, report = self.collect()
        with self.assertRaises(ValueError):
            group.admit_result(report, specs, "unknown")
        bad = copy.deepcopy(report)
        bad["rows"].append(copy.deepcopy(bad["rows"][0]))
        with self.assertRaises(ValueError):
            group.admit_result(bad, specs, "complete_pipeline_api")

    def test_changed_environment_command_or_working_directory_refused(self):
        specs, report = self.collect()
        for field in ("cwd", "body", "declared_environment"):
            bad = copy.deepcopy(report)
            bad["rows"][2]["plan"][field] = "foreign"
            with self.subTest(field=field), self.assertRaises(ValueError):
                group.admit_result(bad, specs, "complete_pipeline_api")

    def test_selected_pid_exit_or_returncode_cannot_be_relabelled(self):
        specs, report = self.collect()
        mutations = (("pid", 1), ("pgid", 2), ("returncode", True), ("returncode", 9),
                     ("leader_reaped", False), ("group_absent", False), ("errors", ["failure"]))
        for field, value in mutations:
            bad = copy.deepcopy(report)
            bad["rows"][0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                group.admit_result(bad, specs, "complete_pipeline_api")

    def test_unselected_unclean_group_prevents_complete_collection_admission(self):
        specs, report = self.collect()
        for field in ("leader_reaped", "group_absent"):
            bad = copy.deepcopy(report)
            bad["rows"][3][field] = False
            with self.subTest(field=field), self.assertRaises(ValueError):
                group.admit_result(bad, specs, "complete_pipeline_api")

    def test_unselected_stream_change_is_detected(self):
        specs, report = self.collect()
        Path(report["rows"][3]["stderr"]["path"]).write_bytes(b"changed original bytes\n")
        with self.assertRaises(ValueError):
            group.admit_result(report, specs, "complete_pipeline_api")

    def test_exact_cleanup_deadline_and_signal_or_error_records_refuse(self):
        specs, report = self.collect()
        for field, value in (("cleanup_elapsed", 3), ("cleanup_seconds", 4), ("echild", False),
                             ("signals", [signal.SIGTERM]), ("errors", ["late capture"])):
            bad = copy.deepcopy(report)
            bad[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                group.admit_result(bad, specs, "complete_pipeline_api")

    def test_capture_rejects_symlink_and_hardlink(self):
        value = self.root / "file"
        value.write_bytes(b"immutable")
        alias = self.root / "alias"
        alias.symlink_to(value)
        with self.assertRaises(ValueError):
            group.file_record(alias)
        alias.unlink()
        os.link(value, alias)
        with self.assertRaises(ValueError):
            group.file_record(value)

    def test_capture_rejects_changed_path_after_complete_read(self):
        value = self.root / "file"
        value.write_bytes(b"immutable")
        real_lstat = Path.lstat
        def replaced(path):
            if path == value:
                path.write_bytes(b"different")
            return real_lstat(path)
        with mock.patch.object(Path, "lstat", replaced), self.assertRaises(ValueError):
            group.file_record(value)

    def test_create_only_group_directory_does_not_rewrite_existing_output(self):
        output = self.root / "processes"
        output.mkdir()
        marker = output / "kept"
        marker.write_bytes(b"original failure")
        with self.assertRaises(FileExistsError):
            group.execute_group(self.inert(), output, self.environment)
        self.assertEqual(marker.read_bytes(), b"original failure")

    def test_actual_run_identity_requires_exact_nonempty_pins(self):
        env = {"GITHUB_RUN_ID":"123", "GITHUB_RUN_ATTEMPT":"1", "GITHUB_SHA":"1"*40, "HEPTA_SOURCE_SHA":"2"*40}
        self.assertEqual(group.job_identity(env), env)
        for key in env:
            bad = dict(env)
            bad[key] = ""
            with self.subTest(key=key), self.assertRaises(ValueError):
                group.job_identity(bad)

    def test_no_new_suite_wall_budget_or_product_scope_claim_is_created(self):
        specs, report = self.collect()
        self.assertFalse(report["historical_descendant_inventory_complete"])
        self.assertEqual(report["cleanup_seconds"], 3)
        self.assertNotIn("qualification_pass", report)
        self.assertNotIn("suite_timeout_seconds", report)
        for row in report["rows"]:
            self.assertNotIn("product_pass", row)



class OriginalPrerequisiteReceiptTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-prerequisite-receipt-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.core = self.root / "core"
        (self.core / "tools").mkdir(parents=True)
        (self.root / "hia-common-stage").mkdir()
        self.helper = self.root / "dispatcher.py"
        self.helper.write_bytes(HELPER.read_bytes())
        stub = ("import sys\n"
                "names=" + repr([suite[1] for suite in group.SUITES]) + "\n"
                "assert len(sys.argv)==2 and sys.argv[1] in names\n"
                "print('inert selector:',sys.argv[1])\n"
                "raise SystemExit([0,7,0,11][names.index(sys.argv[1])])\n")
        (self.core / "tools/run_hia_unittest_gate.py").write_text(stub)
        self.environment = dict(os.environ)
        self.environment.update({"PATH":str(Path(sys.executable).parent)+":/usr/bin:/bin",
            "RUNNER_TEMP":str(self.root), "GITHUB_OUTPUT":str(self.root/"github-output"),
            "GITHUB_RUN_ID":"123", "GITHUB_RUN_ATTEMPT":"1", "GITHUB_SHA":"1"*40,
            "HEPTA_SOURCE_SHA":"2"*40})
        self.report_path = self.root / "hia-common-stage/prerequisite-processes/REPORT.json"

    def invoke(self, operation, suite, digest=None, environment=None, core=None):
        argv = [sys.executable, "-I", "-B", str(self.helper), operation, "--suite", suite,
                "--core", str(self.core if core is None else core), "--temporary", str(self.root)]
        if digest is not None:
            argv += ["--expected-report-sha256", digest]
        return subprocess.run(argv, env=self.environment if environment is None else environment,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15, check=False)

    def start_original(self):
        result = self.invoke("run", "complete_pipeline_api")
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        raw = self.report_path.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        self.assertEqual((self.root/"github-output").read_text(),
                         "prerequisites_sha256="+digest+"\n")
        return digest, raw

    def test_cli_replays_independent_original_exits_without_another_launch(self):
        digest, raw = self.start_original()
        before = group.file_record(self.report_path)
        for suite, expected in (("complete_pipeline_agent",7), ("typed_installed",0), ("typed_agent",11)):
            result = self.invoke("result", suite, digest)
            self.assertEqual(result.returncode, expected, result.stderr.decode())
            self.assertEqual(group.file_record(self.report_path), before)
        report = json.loads(raw)
        self.assertEqual(len(report["rows"]), 4)
        self.assertTrue(all(row["leader_reaped"] and row["group_absent"] for row in report["rows"]))

    def test_cli_wrong_pin_and_other_job_or_attempt_refuse(self):
        digest, _ = self.start_original()
        self.assertNotEqual(self.invoke("result", "typed_installed", "0"*64).returncode, 0)
        for key, value in (("GITHUB_RUN_ID","124"), ("GITHUB_RUN_ATTEMPT","2"),
                           ("GITHUB_SHA","3"*40), ("HEPTA_SOURCE_SHA","4"*40)):
            env = dict(self.environment)
            env[key] = value
            with self.subTest(key=key):
                self.assertNotEqual(self.invoke("result", "typed_installed", digest, env).returncode, 0)

    def test_cli_changed_dispatcher_source_refuses_published_receipt(self):
        digest, _ = self.start_original()
        self.helper.write_bytes(self.helper.read_bytes()+b"\n")
        self.assertNotEqual(self.invoke("result", "typed_installed", digest).returncode, 0)

    def test_cli_only_first_suite_can_launch_and_existing_receipt_is_not_rewritten(self):
        self.assertNotEqual(self.invoke("run", "typed_installed").returncode, 0)
        self.assertFalse(self.report_path.exists())
        digest, raw = self.start_original()
        before = group.file_record(self.report_path)
        self.assertNotEqual(self.invoke("run", "complete_pipeline_api").returncode, 0)
        self.assertEqual(group.file_record(self.report_path), before)
        self.assertEqual(self.report_path.read_bytes(), raw)

    def test_cli_foreign_working_directory_cannot_adopt_an_original_result(self):
        digest, _ = self.start_original()
        other = self.root/"foreign"
        other.mkdir()
        self.assertNotEqual(self.invoke("result", "typed_installed", digest, core=other).returncode, 0)

    def forwarding_mutation(self, when):
        digest, raw = self.start_original()
        report = json.loads(raw)
        row = next(r for r in report["rows"] if r["plan"]["label"] == "typed_installed")
        target = Path(row["stdout"]["path"])
        module = types.ModuleType("private_dispatcher")
        module.__file__ = str(self.helper)
        exec(compile(self.helper.read_bytes(), str(self.helper), "exec"), module.__dict__)
        changed = []
        class Destination:
            def write(self, block):
                if when == "write" and not changed:
                    target.write_bytes(b"changed during actual forwarding\n")
                    changed.append(True)
                return len(block)
            def flush(self):
                if when == "flush" and not changed:
                    target.write_bytes(b"changed during actual flush\n")
                    changed.append(True)
        sink = types.SimpleNamespace(buffer=Destination())
        with mock.patch.dict(os.environ, self.environment, clear=True), \
                mock.patch.object(module.sys, "stdout", sink), \
                mock.patch.object(module.sys, "stderr", sink), self.assertRaises(ValueError):
            module.main(["result", "--suite", "typed_installed", "--core", str(self.core),
                         "--temporary", str(self.root), "--expected-report-sha256", digest])
        self.assertEqual(changed, [True])

    def test_changed_original_stream_during_actual_forward_write_is_refused(self):
        self.forwarding_mutation("write")

    def test_changed_original_stream_during_actual_forward_flush_is_refused(self):
        self.forwarding_mutation("flush")


if __name__ == "__main__":
    unittest.main()
