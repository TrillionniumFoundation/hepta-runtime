"""Real-process controls for shell overlap, cancellation and descendant custody."""
from pathlib import Path
import importlib.util
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from hia_shell_check_schedule import ShellChecks
import qualify_hia_runtime_native as q

OWNER = ROOT / ".github/scripts/hia_shell_gate.py"
HARNESS = r'''
from pathlib import Path
import importlib.util,sys,time
spec=importlib.util.spec_from_file_location('shell_owner',sys.argv[1])
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
root=Path(sys.argv[2]);mode=sys.argv[3]
if mode=='observe-failure':
    def broken():
        limit=time.monotonic()+3
        while not (root/'child.pid').exists():
            if time.monotonic()>limit: raise RuntimeError('child did not start')
            time.sleep(.005)
        raise PermissionError('controlled observation failure')
    module.preparation.proc_table=broken
command=[sys.executable,'-I','-B',str(root/'fixture.py'),str(root),mode]
report=module.supervise(command,root/'ownership',{'fixture_only':True})
raise SystemExit(0 if report['status']=='OWNED_COMPONENT_GATE_COMPLETED' else 1)
'''
FIXTURE = r'''
from pathlib import Path
import json,os,signal,subprocess,sys,time
root=Path(sys.argv[1]);mode=sys.argv[2]
if mode in ('cancel','observe-failure','descendant'):
    signal.signal(signal.SIGTERM,signal.SIG_IGN)
if mode in ('cancel','orphan'):
    subprocess.Popen([sys.executable,'-I','-B',__file__,str(root),'descendant'],start_new_session=True)
    limit=time.monotonic()+3
    while not (root/'descendant.pid').exists():
        if time.monotonic()>limit: raise RuntimeError('descendant did not start')
        time.sleep(.005)
(root/('descendant.pid' if mode=='descendant' else 'child.pid')).write_text(str(os.getpid()))
print(json.dumps({'mode':mode}),flush=True)
if mode in ('cancel','observe-failure','descendant'):
    while True: time.sleep(.02)
raise SystemExit(7 if mode=='failure' else 0)
'''


def wait_for(path, process):
    deadline = time.monotonic() + 5
    while not path.exists():
        if process.poll() is not None or time.monotonic() >= deadline:
            raise AssertionError("fixture did not reach " + str(path))
        time.sleep(.005)


class ShellOwnershipControls(unittest.TestCase):
    def invoke(self, mode):
        with tempfile.TemporaryDirectory(prefix="hia-shell-owner-control-") as folder:
            root = Path(folder)
            (root / "fixture.py").write_text(FIXTURE)
            (root / "harness.py").write_text(HARNESS)
            with (root / "outer.stdout").open("wb") as stdout, (root / "outer.stderr").open("wb") as stderr:
                process = subprocess.Popen([sys.executable, "-I", "-B", str(root / "harness.py"),
                                            str(OWNER), str(root), mode], stdout=stdout, stderr=stderr)
                if mode == "cancel":
                    wait_for(root / "child.pid", process)
                    wait_for(root / "descendant.pid", process)
                    process.send_signal(signal.SIGTERM)
                try:
                    code = process.wait(timeout=8)
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.wait()
            self.assertEqual((root / "outer.stderr").read_bytes(), b"")
            report = json.loads((root / "ownership/process-owner.json").read_bytes())
            pids = [int(path.read_text()) for path in root.glob("*.pid")]
            reaped = {row["pid"] for row in report["events"] if row["kind"] == "reaped"}
            self.assertTrue(set(pids) <= reaped)
            self.assertTrue(report["cleanup"]["observed_echild"])
            return code, report

    def test_complete_child_and_streams(self):
        code, report = self.invoke("success")
        self.assertEqual(code, 0)
        self.assertEqual(report["status"], "OWNED_COMPONENT_GATE_COMPLETED")
        self.assertTrue(report["quiescent_before_cleanup"])
        self.assertGreater(report["streams"]["qualification.stdout"]["bytes"], 0)

    def test_failed_child_stays_failed(self):
        code, report = self.invoke("failure")
        self.assertEqual((code, report["child_returncode"], report["status"]), (1, 7, "FAIL"))
        self.assertTrue(report["cleanup"]["complete"])

    def test_cancel_reaps_signal_ignoring_separate_sessions(self):
        code, report = self.invoke("cancel")
        self.assertEqual((code, report["status"], report["interrupted_signal"]), (1, "CANCELLED", signal.SIGTERM))
        self.assertTrue(report["cleanup"]["complete"])
        self.assertLessEqual(report["cleanup"]["elapsed_seconds"], 3)

    def test_success_with_orphan_is_rejected_and_reaped(self):
        code, report = self.invoke("orphan")
        self.assertEqual((code, report["child_returncode"], report["status"]), (1, 0, "FAIL"))
        self.assertFalse(report["quiescent_before_cleanup"])
        self.assertTrue(report["cleanup"]["complete"])

    def test_observation_error_keeps_direct_child_custody(self):
        code, report = self.invoke("observe-failure")
        self.assertEqual((code, report["status"]), (1, "FAIL"))
        self.assertFalse(report["cleanup"]["complete"])
        self.assertIn("controlled observation failure", report["error"])


class ShellOverlapControls(unittest.TestCase):
    def test_actual_overlap_and_private_phase_receipts(self):
        with tempfile.TemporaryDirectory(prefix="hia-shell-overlap-control-") as folder:
            root = Path(folder)
            report = {"phase": "native", "checks": []}
            checks = ShellChecks(root, report, q.record_check, q.save_report, q.qualification_env())
            wait = "from pathlib import Path;import time; p=Path(" + repr(str(root)) + ");(p/'worker').touch();d=time.monotonic()+3\nwhile not (p/'main').exists():\n if time.monotonic()>d:raise RuntimeError('no actual overlap')\n time.sleep(.005)\nprint('{\"worker\":true}')"
            main = "from pathlib import Path;import time;p=Path(" + repr(str(root)) + ");d=time.monotonic()+3\nwhile not (p/'worker').exists():\n if time.monotonic()>d:raise RuntimeError('worker not started')\n time.sleep(.005)\n(p/'main').touch();print('{\"main\":true}')"
            try:
                checks.submit("independent", [sys.executable, "-I", "-B", "-c", wait], timeout=4, phase="original")
                checks.run("coordinator", [sys.executable, "-I", "-B", "-c", main], 4)
                checks.collect("independent")
            finally:
                checks.close()
            self.assertEqual([(r["name"], r["phase"]) for r in report["checks"]],
                             [("coordinator", "native"), ("independent", "original")])
            self.assertEqual(json.loads((root / "result.json").read_bytes()), report)
            self.assertEqual(len(report["independent_check_receipts"]), 1)

    def test_background_failure_is_drained_and_retained(self):
        with tempfile.TemporaryDirectory(prefix="hia-shell-failure-control-") as folder:
            root = Path(folder)
            report = {"phase": "native", "checks": []}
            checks = ShellChecks(root, report, q.record_check, q.save_report, q.qualification_env())
            checks.submit("failed", [sys.executable, "-I", "-B", "-c", "print('original failure');raise SystemExit(17)"],
                          timeout=4, phase="original")
            with self.assertRaisesRegex(RuntimeError, "failed"):
                checks.close()
            self.assertEqual(report["checks"][0]["exit_code"], 17)
            self.assertEqual((root / "failed.stdout").read_bytes(), b"original failure\n")
            self.assertEqual(len(report["independent_check_receipts"]), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
