"""Real process controls for the current, bounded native preparation scheduler."""
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest

HERE = Path(__file__).absolute().parent
SPEC = importlib.util.spec_from_file_location("native_prerequisites", HERE / "hia_native_prepare_prerequisites.py")
scheduler = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = scheduler
SPEC.loader.exec_module(scheduler)


class OwnedPrerequisiteControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.evidence = self.root / "evidence"

    def tearDown(self):
        self.temporary.cleanup()

    def command(self, code, *arguments):
        return (sys.executable, "-I", "-B", "-c", code, *(str(value) for value in arguments))

    def result(self):
        return json.loads((self.evidence / "result.json").read_bytes())

    def test_independent_commands_rendezvous_before_original_successor(self):
        child = ("import pathlib,sys,time; root=pathlib.Path(sys.argv[1]); "
                 "name=sys.argv[2]; peer=sys.argv[3]; (root/(name+'.started')).write_text('started'); "
                 "deadline=time.monotonic()+2; "
                 "\nwhile not (root/(peer+'.started')).exists():"
                 "\n if time.monotonic()>deadline: raise SystemExit(81)"
                 "\n time.sleep(.01)"
                 "\n(root/(name+'.done')).write_text('done')")
        successor = ("import pathlib,sys; p=pathlib.Path(sys.argv[1]); "
                     "assert (p/'a.done').read_text()=='done' and (p/'b.done').read_text()=='done'; "
                     "(p/'native.started').write_text('after all')")
        tasks = [scheduler.Task("a", self.command(child, self.root, "a", "b")),
                 scheduler.Task("b", self.command(child, self.root, "b", "a")),
                 scheduler.Task("native", self.command(successor, self.root), ("a", "b"))]
        self.assertEqual(scheduler.supervise(tasks, self.evidence, seconds=5), 0)
        report = self.result()
        self.assertEqual(report["status"], "PASS")
        self.assertTrue(report["cleanup"]["observed_echild"])
        rows = {row["name"]: row for row in report["commands"]}
        self.assertGreaterEqual(rows["native"]["started_at_ns"],
                                max(rows[name]["finished_at_ns"] for name in ("a", "b")))
        self.assertEqual((self.root / "native.started").read_text(), "after all")

    def test_failed_original_dependency_prevents_cold_and_reaps_detached_child(self):
        descendant = ("import os,signal,time,pathlib; os.setsid(); "
                      "signal.signal(signal.SIGTERM,signal.SIG_IGN); "
                      "pathlib.Path(" + repr(str(self.root / "owned-pid")) + ").write_text(str(os.getpid())); "
                      "time.sleep(30)")
        parent = ("import subprocess,sys,time; subprocess.Popen([sys.executable,'-I','-B','-c',"
                  + repr(descendant) + "]); time.sleep(30)")
        failing = ("import pathlib,time,sys; p=pathlib.Path(sys.argv[1]); deadline=time.monotonic()+2;"
                   "\nwhile not p.exists():"
                   "\n if time.monotonic()>deadline: raise SystemExit(82)"
                   "\n time.sleep(.01)"
                   "\nraise SystemExit(23)")
        cold = "import pathlib,sys; pathlib.Path(sys.argv[1]).write_text('incorrect cold launch')"
        tasks = [scheduler.Task("owned", self.command(parent)),
                 scheduler.Task("failure", self.command(failing, self.root / "owned-pid")),
                 scheduler.Task("cold", self.command(cold, self.root / "cold"), ("failure", "owned"))]
        self.assertEqual(scheduler.supervise(tasks, self.evidence, seconds=5), 1)
        report = self.result()
        self.assertEqual(report["status"], "FAIL")
        self.assertFalse((self.root / "cold").exists())
        self.assertTrue(report["cleanup"]["complete"])
        self.assertEqual(report["cleanup"]["remaining_children"], [])
        pid = int((self.root / "owned-pid").read_text())
        self.assertFalse(Path("/proc", str(pid)).exists())
        self.assertTrue(any(row.get("signal") == 9 for row in report["events"]))

    def test_common_deadline_stops_every_owned_branch(self):
        tasks = [scheduler.Task(name, self.command("import time; time.sleep(30)")) for name in ("a", "b")]
        started = time.monotonic()
        self.assertEqual(scheduler.supervise(tasks, self.evidence, seconds=.12), 1)
        report = self.result()
        self.assertIn("job envelope", report["error"]["message"])
        self.assertLess(time.monotonic() - started, 3.5)
        self.assertTrue(report["cleanup"]["complete"])
        self.assertEqual(report["cleanup"]["remaining_children"], [])

    def test_terminal_source_rejection_keeps_failure_and_full_original_output(self):
        tasks = [scheduler.Task("original", self.command("import sys; print('complete stdout'); print('complete stderr',file=sys.stderr)"))]
        def reject():
            raise ValueError("terminal source changed")
        self.assertEqual(scheduler.supervise(tasks, self.evidence, seconds=5, ready=reject), 1)
        report = self.result()
        self.assertEqual(report["status"], "FAIL")
        self.assertTrue(report["cleanup"]["complete"])
        self.assertEqual((self.evidence / "original.stdout").read_bytes(), b"complete stdout\n")
        self.assertEqual((self.evidence / "original.stderr").read_bytes(), b"complete stderr\n")
        self.assertEqual(report["commands"][0]["returncode"], 0)
        self.assertIn("terminal source changed", report["error"]["message"])

    def test_cyclic_dependencies_are_rejected_before_any_process(self):
        tasks = [scheduler.Task("a", self.command("raise SystemExit(0)"), ("b",)),
                 scheduler.Task("b", self.command("raise SystemExit(0)"), ("a",))]
        with self.assertRaisesRegex(ValueError, "cyclic"):
            scheduler.supervise(tasks, self.evidence, seconds=5)
        self.assertFalse(self.evidence.exists())


if __name__ == "__main__":
    unittest.main()
