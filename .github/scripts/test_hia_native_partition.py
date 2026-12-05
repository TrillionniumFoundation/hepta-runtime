"""Real child/pipe/wait controls for the current scheduling layer only."""
from pathlib import Path
import importlib.util
import copy
import hashlib
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import qualify_hia_runtime_native as q

MODULE = ROOT / ".github/scripts/hia_native_partition.py"
spec = importlib.util.spec_from_file_location("current_partition", MODULE)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

HARNESS = r'''
from pathlib import Path
import importlib.util,sys,time
spec=importlib.util.spec_from_file_location('partition_owner',sys.argv[1])
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
root=Path(sys.argv[2]);mode=sys.argv[3]
if mode=='observe-failure':
    def broken():
        deadline=time.monotonic()+3
        while not (root/'child.json').exists():
            if time.monotonic()>deadline:raise RuntimeError('fixture did not start')
            time.sleep(.005)
        raise PermissionError('controlled observation failure')
    m.preparation.proc_table=broken
command=[sys.executable,'-I','-B',str(root/'fixture.py'),str(root),mode]
identity=lambda:{'fixture':True,'source':(root/'identity').read_text()}
report=m.supervise(command,root/'owner',{'fixture_only':True},identity)
raise SystemExit(0 if report['status']=='OWNED_PARTITION_COMPLETED' else 1)
'''
FIXTURE = r'''
from pathlib import Path
import json,os,signal,subprocess,sys,time
root=Path(sys.argv[1]);mode=sys.argv[2]
if mode in ('cancel','observe-failure','descendant'):
    signal.signal(signal.SIGTERM,signal.SIG_IGN)
if mode in ('cancel','orphan'):
    subprocess.Popen([sys.executable,'-I','-B',__file__,str(root),'descendant'],start_new_session=True)
    deadline=time.monotonic()+3
    while not(root/'descendant.json').exists():
        if time.monotonic()>deadline:raise RuntimeError('descendant did not start')
        time.sleep(.005)
(root/('descendant.json' if mode=='descendant' else 'child.json')).write_text(json.dumps(
    {'pid':os.getpid(),'ppid':os.getppid(),'sid':os.getsid(0)}))
print(json.dumps({'mode':mode}),flush=True)
if mode=='source-change':(root/'identity').write_text('changed')
if mode in ('cancel','observe-failure','descendant'):
    while True:time.sleep(.01)
raise SystemExit(7 if mode=='failure' else 0)
'''

VIEW_SCHEDULE_FIXTURE = r'''
from pathlib import Path
import json,sys,time
root=Path(sys.argv[1]);name=sys.argv[2];fail_regex=sys.argv[3]=='1'
def wait(marker):
    deadline=time.monotonic()+4
    while not (root/marker).exists():
        if time.monotonic()>deadline:raise RuntimeError('missing concurrent child: '+marker)
        time.sleep(.005)
def completed(suite):
    report=json.loads((root/'result.json').read_bytes())
    rows=[row for row in report['checks'] if row['name']==suite]
    assert len(rows)==1 and rows[0]['exit_code']==0 and not rows[0]['timed_out']
if name=='test_runtime_mcp_evidence.py':
    assert not (root/'regex-started').exists() and not (root/'filesystem-started').exists()
elif name=='test_view_search_public.py':
    completed('test_runtime_mcp_evidence.py')
    (root/'literal-started').write_text('ready')
    wait('regex-started')
elif name=='test_view_regex_search_public.py':
    completed('test_runtime_mcp_evidence.py')
    (root/'regex-started').write_text('ready')
    wait('literal-started')
    (root/'regex-finished').write_text('ready')
elif name=='test_filesystem_public.py':
    completed('test_runtime_mcp_evidence.py')
    assert (root/'regex-finished').is_file()
    (root/'filesystem-started').write_text('ready')
    if not fail_regex:wait('regex-evidence-started')
elif name=='test_view_regex_search_public_evidence.py':
    completed('test_view_regex_search_public.py')
    (root/'regex-evidence-started').write_text('ready')
    wait('filesystem-started')
print(json.dumps({'actual':name,'fixture_only':True}),flush=True)
raise SystemExit(9 if fail_regex and name=='test_view_regex_search_public.py' else 0)
'''


def wait_file(path, child):
    end = time.monotonic() + 5
    while not path.exists():
        if child.poll() is not None or time.monotonic() > end:
            raise AssertionError("actual child did not create ready identity: " + str(path))
        time.sleep(.005)


class OwnerControls(unittest.TestCase):
    def invoke(self, mode, cancel_signal=signal.SIGTERM):
        with tempfile.TemporaryDirectory(prefix="hia-native-partition-owner-") as folder:
            root = Path(folder)
            (root / "fixture.py").write_text(FIXTURE)
            (root / "harness.py").write_text(HARNESS)
            (root / "identity").write_text("initial")
            with (root / "outer.stdout").open("wb") as out, (root / "outer.stderr").open("wb") as err:
                child = subprocess.Popen([sys.executable, "-I", "-B", str(root / "harness.py"),
                    str(MODULE), str(root), mode], stdout=out, stderr=err)
                if mode == "cancel":
                    wait_file(root / "child.json", child)
                    wait_file(root / "descendant.json", child)
                    child.send_signal(cancel_signal)
                try:
                    code = child.wait(timeout=8)
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.wait()
            self.assertEqual((root / "outer.stderr").read_bytes(), b"")
            result = json.loads((root / "owner/process-owner.json").read_bytes())
            actual = [json.loads(p.read_bytes()) for p in root.glob("*.json")]
            reaped = {e["pid"]: e["returncode"] for e in result["events"] if e["kind"] == "reaped"}
            self.assertTrue(actual)
            self.assertTrue({p["pid"] for p in actual} <= set(reaped))
            self.assertTrue(result["cleanup"]["observed_echild"])
            if mode in ("cancel", "orphan"):
                descendant = json.loads((root / "descendant.json").read_bytes())
                original = json.loads((root / "child.json").read_bytes())
                self.assertEqual(descendant["ppid"], original["pid"])
                self.assertEqual(descendant["sid"], descendant["pid"])
                self.assertEqual(reaped[descendant["pid"]], -signal.SIGKILL)
            return code, result

    def test_actual_success_and_stream_binding(self):
        code, result = self.invoke("success")
        self.assertEqual(code, 0)
        self.assertEqual(result["status"], "OWNED_PARTITION_COMPLETED")
        self.assertTrue(result["quiescent_before_cleanup"])
        self.assertGreater(result["streams"]["worker.stdout"]["bytes"], 0)

    def test_actual_failed_worker_cannot_pass(self):
        code, result = self.invoke("failure")
        self.assertEqual((code, result["child_returncode"], result["status"]), (1, 7, "FAIL"))

    def test_actual_orphan_reaped_but_not_qualified(self):
        code, result = self.invoke("orphan")
        self.assertEqual(code, 1)
        self.assertFalse(result["quiescent_before_cleanup"])
        self.assertTrue(result["cleanup"]["complete"])

    def test_actual_cancel_collects_new_session(self):
        code, result = self.invoke("cancel")
        self.assertEqual(code, 1)
        self.assertEqual(result["interrupted_signal"], signal.SIGTERM)
        self.assertTrue(result["cleanup"]["complete"])
        self.assertLess(result["cleanup"]["elapsed_seconds"], 3)

    def test_actual_sigint_collects_new_session(self):
        code, result = self.invoke("cancel", signal.SIGINT)
        self.assertEqual(code, 1)
        self.assertEqual(result["interrupted_signal"], signal.SIGINT)
        self.assertTrue(result["cleanup"]["complete"])

    def test_observation_failure_keeps_direct_child_identity(self):
        code, result = self.invoke("observe-failure")
        self.assertEqual(code, 1)
        self.assertIn("PermissionError", result["error"])
        self.assertFalse(result["cleanup"]["complete"])

    def test_terminal_source_change_rejected(self):
        code, result = self.invoke("source-change")
        self.assertEqual(code, 1)
        self.assertIn("source changed", result["error"])


class ScheduleControls(unittest.TestCase):
    def test_complete_domain_and_order_are_fixed(self):
        self.assertEqual(len(m.plan("view", m.VIEW_TESTS)["tests"]), 20)
        self.assertEqual(m.plan("view", m.VIEW_TESTS)["early"],
                         ["test_runtime_mcp.py", "test_view_regex_search_public.py", "test_filesystem_public.py"])
        self.assertEqual(m.plan("view", m.VIEW_TESTS)["maximum_additional_lanes"], 1)
        self.assertEqual(len(m.plan("system", m.SYSTEM_TESTS)["tests"]), 56)
        for tests in (m.VIEW_TESTS[:-1], m.VIEW_TESTS + (m.VIEW_TESTS[0],), tuple(reversed(m.VIEW_TESTS))):
            with self.assertRaisesRegex(ValueError, "complete partition"):
                m.plan("view", tests)

    def commands(self, root, failing=False):
        # The second child must run while the first waits for its marker. This
        # proves overlap without drawing a performance conclusion from sleeps.
        first = ("import json,pathlib,time,sys; p=pathlib.Path(sys.argv[1]); "
                 "(p/'early-started').write_text('ready'); deadline=time.monotonic()+4\n"
                 "while not (p/'main-started').exists():\n"
                 " if time.monotonic()>deadline: raise RuntimeError('not overlapped')\n"
                 " time.sleep(.005)\n"
                 "print(json.dumps({'actual':'early'})); sys.exit(" + ("9" if failing else "0") + ")")
        second = ("import json,pathlib,time,sys; p=pathlib.Path(sys.argv[1]); deadline=time.monotonic()+4\n"
                  "while not (p/'early-started').exists():\n"
                  " if time.monotonic()>deadline: raise RuntimeError('early child did not start')\n"
                  " time.sleep(.005)\n"
                  "(p/'main-started').write_text('ready'); print(json.dumps({'actual':'main'}))")
        return {name: [sys.executable, "-I", "-B", "-c", script, str(root)]
                for name, script in (("early.py", first), ("main.py", second))}

    def test_real_overlap_private_receipts_and_original_order(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            report = {"phase": "native_components", "checks": []}
            schedule = m.Checks(root, report, "fixture", self.commands(root), os.environ, q.record_check, q.save_report)
            try:
                schedule.submit("early.py")
                schedule.run("main.py")
                schedule.collect("early.py")
                with self.assertRaisesRegex(ValueError, "duplicate"):
                    schedule.collect("early.py")
            finally:
                schedule.close()
            self.assertEqual([c["name"] for c in report["checks"]], ["main.py", "early.py"])
            self.assertTrue(all(c["timeout_seconds"] == 180 and c["exit_code"] == 0 for c in report["checks"]))
            self.assertEqual(set(schedule.pins), {"early.py"})
            self.assertEqual(json.loads((root / "result.json").read_bytes()), report)

    def test_failed_future_is_retained_and_drained(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            report = {"phase": "native_components", "checks": []}
            schedule = m.Checks(root, report, "fixture", self.commands(root, failing=True), os.environ,
                                q.record_check, q.save_report)
            schedule.submit("early.py")
            schedule.run("main.py")
            with self.assertRaisesRegex(ValueError, "failed during drain"):
                schedule.close()
            self.assertEqual(report["checks"][-1]["exit_code"], 9)
            self.assertEqual(schedule.collected, {"early.py"})

    def test_private_receipt_replacement_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            report = {"phase": "native_components", "checks": []}
            schedule = m.Checks(root, report, "fixture", self.commands(root), os.environ, q.record_check, q.save_report)
            schedule.submit("early.py")
            schedule.run("main.py")
            future, _, path = schedule.pending["early.py"]
            future.result()
            path.write_text('{}')
            with self.assertRaisesRegex(ValueError, "incomplete"):
                schedule.collect("early.py")
            with self.assertRaisesRegex(ValueError, "failed during drain"):
                schedule.close()

    def view_schedule(self, root, report, *, fail_regex=False):
        # Exercise the unchanged process runner and all twenty scheduler slots.
        # These handshake children qualify scheduling, not native tool behavior.
        fixture = root / "view-schedule-fixture.py"
        fixture.write_text(VIEW_SCHEDULE_FIXTURE)
        commands = {name: [sys.executable, "-I", "-B", str(fixture), str(root), name,
                           "1" if fail_regex else "0"] for name in m.VIEW_TESTS}
        pipeline = SimpleNamespace(q=SimpleNamespace(ROOT=ROOT,
            native_commands=lambda *_: commands, record_check=q.record_check, save_report=q.save_report))
        return m.scheduled_checks(pipeline, root, report, "view", m.VIEW_TESTS, os.environ)

    def test_real_public_search_overlap_after_mcp_evidence_with_ordered_collection(self):
        with tempfile.TemporaryDirectory(prefix="hia-public-search-schedule-") as folder:
            root = Path(folder)
            report = {"phase": "native_components", "checks": [{"name": "compiler-full-cold"}]}
            result = self.view_schedule(root, report)
            self.assertEqual(result["status"], "COMPLETE")
            self.assertEqual([row["name"] for row in report["checks"][1:]], list(m.VIEW_TESTS))
            self.assertEqual(set(result["receipts"]), set(m.EARLY["view"]))
            self.assertTrue(all(row["timeout_seconds"] == 180 and row["exit_code"] == 0
                                for row in report["checks"][1:]))
            self.assertEqual(json.loads((root / "result.json").read_bytes()), report)
            for name in m.EARLY["view"]:
                path = root / "current-native-schedule-view" / (name + ".execution.json")
                self.assertEqual(m.pin(path), result["receipts"][name])
                self.assertEqual(json.loads(path.read_bytes())["checks"],
                                 [row for row in report["checks"] if row["name"] == name])

    def test_failed_public_regex_retains_failure_and_drains_queued_filesystem(self):
        with tempfile.TemporaryDirectory(prefix="hia-public-search-refusal-") as folder:
            root = Path(folder)
            report = {"phase": "native_components", "checks": [{"name": "compiler-full-cold"}]}
            with self.assertRaisesRegex(RuntimeError, "test_view_regex_search_public.py failed"):
                self.view_schedule(root, report, fail_regex=True)
            rows = {row["name"]: row for row in report["checks"][1:]}
            self.assertEqual(rows["test_view_regex_search_public.py"]["exit_code"], 9)
            self.assertEqual(rows["test_filesystem_public.py"]["exit_code"], 0)
            self.assertNotIn("test_view_regex_search_public_evidence.py", rows)
            self.assertFalse((root / "regex-evidence-started").exists())
            self.assertTrue(all(row["timeout_seconds"] == 180 for row in rows.values()))
            self.assertEqual(json.loads((root / "result.json").read_bytes()), report)
            for name in m.EARLY["view"]:
                path = root / "current-native-schedule-view" / (name + ".execution.json")
                self.assertEqual(json.loads(path.read_bytes())["checks"], [rows[name]])


class AdmissionControls(unittest.TestCase):
    """Synthetic receipt-schema cases, separate from the real OS owner tests.

These exercise only the additional current reader. They deliberately are not
complete historical native artifacts and cannot qualify the full collector.
"""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hia-partition-admission-model-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source, self.owners, self.shards = (self.root / n for n in ("source", "owners", "shards"))
        (self.source / "scripts").mkdir(parents=True)
        self.owners.mkdir(); self.shards.mkdir()
        fixture = ROOT / ".github/scripts/fixtures/hia_native_pipeline_6a4b29a.py"
        (self.source / "scripts/hia_native_pipeline.py").write_bytes(fixture.read_bytes())
        (self.source / "scripts/qualify_hia_runtime_native.py").write_bytes((ROOT /
            "tests/hia_native/historical_public58/batch_routing_projection_source/historical_after/scripts/qualify_hia_runtime_native.py").read_bytes())
        self.identity = m.identity(self.source)
        self.invocation, self.prepared = "fixture-only-invocation", "b" * 64
        for group in m.GROUPS:
            folder, part = self.owners / group, self.shards / group
            folder.mkdir(); (part / "data").mkdir(parents=True)
            output = self.root / "hia-runtime-native"
            command = m.worker_command(self.source, self.root / "compiler", output,
                self.root / "hia-native-shard", self.root / "hia-native-partition-owner", group,
                self.invocation, self.prepared)
            report = {"compiler_checkout": str(self.root / "compiler"),
                "checks": [{"name": "compiler-full-cold", "command": [sys.executable, "--output", str(output / "compiler-cold.json")]}]}
            files, receipts = {}, {}
            tests = m.VIEW_TESTS if group == "view" else m.SYSTEM_TESTS
            report["checks"].extend({"name": name, "fixture_only": True} for name in tests)
            rows = {row["name"]: row for row in report["checks"][1:]}
            for name in m.EARLY[group]:
                relative = "current-native-schedule-" + group + "/" + name + ".execution.json"
                path = part / "data" / relative
                path.parent.mkdir(exist_ok=True)
                self.write(path, {"phase": "native_components", "checks": [rows[name]]})
                receipts[name] = m.pin(path)
                files[relative] = {**m.pin(path), "mode": 0o644}
            self.write(part / "shard-report.json", report)
            self.write(part / "shard.json", {"binding": {"group": group}, "files": files})
            self.write(folder / "worker.stdout", {"status": "NATIVE_SHARD_PASS", "group": group,
                "checks": len(tests), "shard_sha256": m.pin(part / "shard.json")["sha256"]})
            (folder / "worker.stderr").write_bytes(b"")
            owner = {"schema": "hepta.runtime.native-partition-owner.v1", "status": "OWNED_PARTITION_COMPLETED",
                "binding": {"group": group, "invocation": self.invocation, "prepared_sha256": self.prepared},
                "identity": self.identity, "terminal_identity": self.identity, "error": None,
                "interrupted_signal": None, "child_returncode": 0, "quiescent_before_cleanup": True,
                "cleanup": {"complete": True, "observed_echild": True, "remaining_children": [], "errors": []},
                "job_timeout_minutes": 15, "additional_qualification_seconds": 0,
                "whole_runtime_replaced": False, "production_activated": False,
                "command": command, "events": [
                    {"kind": "started", "name": "worker", "pid": 100, "command": command, "at_ns": 1},
                    {"kind": "reaped", "pid": 100, "returncode": 0, "at_ns": 2}],
                "streams": {name: m.pin(folder / name) for name in ("worker.stdout", "worker.stderr")}}
            self.write(folder / "process-owner.json", owner)
            initial = {key: copy.deepcopy(owner[key]) for key in ("schema", "command", "binding", "identity",
                "job_timeout_minutes", "additional_qualification_seconds", "whole_runtime_replaced", "production_activated")}
            initial.update(status="RUNNING", child_returncode=None, interrupted_signal=None,
                           error=None, cleanup=None, events=[])
            self.write(folder / "initial.json", initial)
            self.write(folder / "schedule.json", {"schema": "hepta.runtime.native-partition-schedule.v1",
                "status": "COMPLETE", "plan": m.plan(group, tests), "receipts": receipts,
                "historical_test_source_modified": False, "historical_pass_relabelled": False,
                "whole_runtime_replaced": False})

    @staticmethod
    def write(path, value):
        path.write_text(json.dumps(value, sort_keys=True) + "\n")

    def admit(self):
        return m.verify_owners(self.source, self.owners, self.shards, self.invocation, self.prepared)

    def test_current_pipeline_cannot_replace_historical_fixture(self):
        path = self.source / "scripts/hia_native_pipeline.py"
        frozen = path.read_bytes()
        current = (ROOT / "scripts/hia_native_pipeline.py").read_bytes()
        self.assertNotEqual(frozen, current)
        path.write_bytes(current)
        try:
            with self.assertRaisesRegex(ValueError, "historical pipeline or qualification source differs"):
                m.identity(self.source)
        finally:
            path.write_bytes(frozen)
        self.assertEqual(m.identity(self.source), self.identity)

    def test_schema_baseline_still_requires_historical_collector(self):
        result = self.admit()
        self.assertEqual(result["status"], "CURRENT_PARTITION_OWNERS_ADMITTED")
        self.assertTrue(result["historical_full_collector_still_required"])
        self.assertFalse(result["whole_runtime_replaced"])

    def test_ownership_or_source_claims_cannot_replace_actual_wait(self):
        path = self.owners / "view/process-owner.json"
        baseline = json.loads(path.read_bytes())
        controls = [
            lambda v: v.update(child_returncode=False),
            lambda v: v.update(quiescent_before_cleanup=False),
            lambda v: v.update(interrupted_signal=15),
            lambda v: v.update(production_activated=True),
            lambda v: v.update(additional_qualification_seconds=False),
            lambda v: v["cleanup"].update(complete=False),
            lambda v: v["cleanup"].update(remaining_children=[1]),
            lambda v: v["binding"].update(invocation="other"),
            lambda v: v["terminal_identity"]["historical"]["scripts/hia_native_pipeline.py"].update(sha256="0" * 64),
            lambda v: v["events"].pop(),
            lambda v: v["events"][1].update(returncode=False),
            lambda v: v["events"][0].update(at_ns=True),
            lambda v: v["events"][1].update(at_ns=2.0),
            lambda v: v["events"].append({"kind": "cleanup_signal", "pid": 100}),
            lambda v: v.update(command=v["command"] + ["--skip"]),
        ]
        for index, edit in enumerate(controls):
            with self.subTest(index=index):
                value = copy.deepcopy(baseline); edit(value); self.write(path, value)
                with self.assertRaises(ValueError): self.admit()
        self.write(path, baseline)
        self.admit()

    def test_initial_owner_receipt_cannot_be_substituted(self):
        path = self.owners / "view/initial.json"
        baseline = json.loads(path.read_bytes())
        controls = [lambda v: v["binding"].update(invocation="other"),
                    lambda v: v.update(status="OWNED_PARTITION_COMPLETED"),
                    lambda v: v.update(additional_qualification_seconds=False)]
        for index, edit in enumerate(controls):
            with self.subTest(index=index):
                value = copy.deepcopy(baseline); edit(value); self.write(path, value)
                with self.assertRaises(ValueError): self.admit()
        self.write(path, baseline)
        self.admit()

    def test_schedule_or_private_receipt_cannot_be_replaced(self):
        path = self.owners / "view/schedule.json"
        baseline = json.loads(path.read_bytes())
        controls = [lambda v: v["plan"]["tests"].pop(),
                    lambda v: v["receipts"].pop("test_filesystem_public.py"),
                    lambda v: v["receipts"].pop("test_view_regex_search_public.py"),
                    lambda v: v["plan"]["early"].remove("test_view_regex_search_public.py"),
                    lambda v: v.update(historical_pass_relabelled=True),
                    lambda v: v["receipts"]["test_runtime_mcp.py"].update(sha256="0" * 64)]
        for index, edit in enumerate(controls):
            with self.subTest(index=index):
                value = copy.deepcopy(baseline); edit(value); self.write(path, value)
                with self.assertRaises(ValueError): self.admit()
        self.write(path, baseline)
        self.admit()


if __name__ == "__main__":
    unittest.main(verbosity=2)
