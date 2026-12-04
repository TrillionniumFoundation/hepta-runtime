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
        (self.source / "scripts/hia_native_pipeline.py").write_bytes(m.retained_pipeline_for_controls(ROOT))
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
                    lambda v: v.update(historical_pass_relabelled=True),
                    lambda v: v["receipts"]["test_runtime_mcp.py"].update(sha256="0" * 64)]
        for index, edit in enumerate(controls):
            with self.subTest(index=index):
                value = copy.deepcopy(baseline); edit(value); self.write(path, value)
                with self.assertRaises(ValueError): self.admit()
        self.write(path, baseline)
        self.admit()


# Source identity cases below are additional controls. The original fifteen
# owner, schedule and receipt-schema tests above remain byte-for-byte intact.
from unittest import mock


class PipelineSourceIdentityControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hia-partition-source-identity-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "source"
        (self.source / "scripts").mkdir(parents=True)
        self.pipeline = self.source / "scripts/hia_native_pipeline.py"
        self.qualifier = self.source / "scripts/qualify_hia_runtime_native.py"
        self.pipeline.write_bytes(m.retained_pipeline_for_controls(ROOT))
        self.qualifier.write_bytes((ROOT /
            "tests/hia_native/historical_public58/batch_routing_projection_source/historical_after/scripts/qualify_hia_runtime_native.py").read_bytes())
        self.relation = json.loads((MODULE.parent / m.PIPELINE_RELATION).read_bytes())

    def historical_pipeline(self):
        raw = self.pipeline.read_bytes()
        row = self.relation["files"]["scripts/hia_native_pipeline.py"]
        for edit in reversed(row["edits"]):
            raw = raw.replace(edit["current"].encode(), edit["historical"].encode())
        self.assertEqual(m.preparation.pin(raw), row["historical_input"])
        return raw

    def coordinator(self):
        root = self.root / "coordinator"
        root.mkdir()
        for name in ("hia_native_partition.py", "hia_native_prepare.py", m.PIPELINE_RELATION):
            (root / name).write_bytes((MODULE.parent / name).read_bytes())
        return root

    def admission_fixture(self):
        fixture = AdmissionControls()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        return fixture

    def test_current_whole_tuple_has_explicit_executed_identity(self):
        value = m.identity(self.source)
        self.assertEqual(value["schema"], "hepta.runtime.native-partition-source-identity.v2")
        self.assertEqual(value["source_profile"]["pipeline_source_commit"],
                         "cf5a1bfa5b047d6aa5373b97f8065ff45ddc8a80")
        self.assertTrue(value["source_profile"]["source_identity_only"])
        for name in ("current_pipeline_qualified", "current_workflow_qualified", "historical_pass_relabelled"):
            self.assertIs(value["source_profile"][name], False)
        for name, row in self.relation["files"].items():
            self.assertEqual(value["historical"][name],
                             {key: row["historical_input"][key] for key in ("bytes", "sha256")})
            self.assertEqual({key: value["executed"][name][key] for key in ("bytes", "sha256", "git_blob")},
                             row["current"])
        self.assertNotEqual(value["historical"]["scripts/hia_native_pipeline.py"]["sha256"],
                            value["executed"]["scripts/hia_native_pipeline.py"]["sha256"])

    def test_old_tuple_retains_exact_original_identity_shape(self):
        self.pipeline.write_bytes(self.historical_pipeline())
        self.pipeline.chmod(0o400)
        expected = {"current": {name: m.pin(MODULE.parent / name) for name in
                               ("hia_native_partition.py", "hia_native_prepare.py")},
                    "historical": {name: m.pin(self.source / name) for name in m.HISTORICAL_PINS},
                    "qualification_source": str(self.source)}
        self.assertEqual(m.identity(self.source), expected)
        self.assertEqual(set(expected), {"current", "historical", "qualification_source"})

    def test_legitimate_read_only_transport_modes_are_bound_without_chmod(self):
        self.pipeline.chmod(0o400)
        self.qualifier.chmod(0o400)
        value = m.identity(self.source)
        self.assertEqual({row["mode"] for row in value["executed"].values()}, {0o400})
        self.assertEqual(self.pipeline.stat().st_mode & 0o777, 0o400)
        self.assertEqual(self.qualifier.stat().st_mode & 0o777, 0o400)

    def test_unreviewed_third_pipeline_is_rejected(self):
        raw = self.pipeline.read_bytes()
        self.assertEqual(raw.count(b"LIMIT = 64"), 1)
        self.pipeline.write_bytes(raw.replace(b"LIMIT = 64", b"LIMIT = 63"))
        with self.assertRaisesRegex(ValueError, "both complete tuples"):
            m.identity(self.source)

    def test_current_or_retained_pipeline_cannot_mix_another_qualifier(self):
        current, historical = self.pipeline.read_bytes(), self.historical_pipeline()
        for pipeline in (current, historical):
            with self.subTest(pipeline_sha256=hashlib.sha256(pipeline).hexdigest()):
                self.pipeline.write_bytes(pipeline)
                self.qualifier.write_bytes((ROOT / "scripts/qualify_hia_runtime_native.py").read_bytes())
                with self.assertRaisesRegex(ValueError, "both complete tuples"):
                    m.identity(self.source)

    def test_missing_source_is_not_admitted(self):
        self.qualifier.unlink()
        with self.assertRaises((ValueError, FileNotFoundError)):
            m.identity(self.source)

    def test_current_leaf_symlink_is_rejected(self):
        target = self.pipeline.with_name("owned-target.py")
        self.pipeline.rename(target)
        self.pipeline.symlink_to(target.name)
        with self.assertRaisesRegex(ValueError, "symbolic link"):
            m.identity(self.source)

    def test_current_parent_symlink_is_rejected(self):
        target = self.source / "actual-scripts"
        (self.source / "scripts").rename(target)
        (self.source / "scripts").symlink_to(target.name, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "symbolic link"):
            m.identity(self.source)

    def test_same_bytes_rewrite_during_identity_is_rejected(self):
        reader = m._source_content
        changed = False
        def rewriting(root, name):
            nonlocal changed
            result = reader(root, name)
            if Path(root) == self.source and name == "scripts/hia_native_pipeline.py" and not changed:
                changed = True
                self.pipeline.write_bytes(result[0])
                os.utime(self.pipeline, ns=(self.pipeline.stat().st_atime_ns, result[2][-2]))
            return result
        with mock.patch.object(m, "_source_content", side_effect=rewriting):
            with self.assertRaisesRegex(ValueError, "terminal readback"):
                m.identity(self.source)
        self.assertTrue(changed)

    def test_mode_drift_after_initial_capture_is_rejected(self):
        reader = m._source_content
        changed = False
        def changing(root, name):
            nonlocal changed
            result = reader(root, name)
            if Path(root) == self.source and name == "scripts/hia_native_pipeline.py" and not changed:
                changed = True
                self.pipeline.chmod(0o400)
            return result
        with mock.patch.object(m, "_source_content", side_effect=changing):
            with self.assertRaisesRegex(ValueError, "terminal readback"):
                m.identity(self.source)

    def test_relation_cannot_authorize_itself_by_changed_claims(self):
        coordinator = self.coordinator()
        path = coordinator / m.PIPELINE_RELATION
        altered = copy.deepcopy(self.relation)
        altered["current_pipeline_qualified"] = True
        path.write_text(json.dumps(altered, sort_keys=True) + "\n")
        with mock.patch.object(m, "__file__", str(coordinator / MODULE.name)):
            with self.assertRaisesRegex(ValueError, "complete partition pipeline source relation changed"):
                m.identity(self.source)

    def test_relation_is_reread_after_complete_source_replay(self):
        coordinator = self.coordinator()
        path = coordinator / m.PIPELINE_RELATION
        reader = m._source_content
        changed = False
        def changing(root, name):
            nonlocal changed
            result = reader(root, name)
            if Path(root) == self.source and name == "scripts/qualify_hia_runtime_native.py" and not changed:
                changed = True
                path.write_bytes(path.read_bytes() + b"\n")
            return result
        with mock.patch.object(m, "__file__", str(coordinator / MODULE.name)):
            with mock.patch.object(m, "_source_content", side_effect=changing):
                with self.assertRaisesRegex(ValueError, "source relation changed at terminal"):
                    m.identity(self.source)

    def test_loaded_pipeline_has_a_terminal_source_identity_check(self):
        spec, module = mock.Mock(), mock.Mock()
        module.q.ROOT = self.source
        spec.loader.exec_module.side_effect = lambda unused: self.pipeline.chmod(0o400)
        with mock.patch.object(m.importlib.util, "spec_from_file_location", return_value=spec):
            with mock.patch.object(m.importlib.util, "module_from_spec", return_value=module):
                with self.assertRaisesRegex(ValueError, "source changed while loading"):
                    m.load_pipeline(self.source)

    def test_current_owner_cannot_relabel_profile_or_borrow_old_identity(self):
        fixture = self.admission_fixture()
        path = fixture.owners / "view/process-owner.json"
        baseline = json.loads(path.read_bytes())
        changes = [
            lambda value: value["identity"]["source_profile"].update(current_pipeline_qualified=True),
            lambda value: value["terminal_identity"]["source_profile"].update(pipeline_source_commit="0" * 40),
            lambda value: value["identity"]["executed"]["scripts/hia_native_pipeline.py"].update(sha256="0" * 64),
            lambda value: value["identity"].pop("schema"),
            lambda value: value["identity"].pop("executed"),
        ]
        for index, change in enumerate(changes):
            with self.subTest(index=index):
                value = copy.deepcopy(baseline)
                change(value)
                fixture.write(path, value)
                with self.assertRaises(ValueError):
                    fixture.admit()
        fixture.write(path, baseline)
        fixture.admit()

    def test_current_owner_mode_change_after_capture_is_rejected(self):
        fixture = self.admission_fixture()
        (fixture.source / "scripts/hia_native_pipeline.py").chmod(0o400)
        with self.assertRaisesRegex(ValueError, "successful ownership"):
            fixture.admit()

    def test_current_owner_reader_rechecks_source_at_terminal(self):
        fixture = self.admission_fixture()
        original_pin = m.pin
        calls = 0
        def changing(path):
            nonlocal calls
            result = original_pin(path)
            if Path(path).name == "process-owner.json":
                calls += 1
                if calls == 2:
                    (fixture.source / "scripts/hia_native_pipeline.py").chmod(0o400)
            return result
        with mock.patch.object(m, "pin", side_effect=changing):
            with self.assertRaisesRegex(ValueError, "source changed during owner admission"):
                fixture.admit()
        self.assertEqual(calls, 2)

    def test_source_descriptor_cleanup_after_success_and_rejection(self):
        before = len(list(Path("/proc/self/fd").iterdir()))
        for unused in range(8):
            m.identity(self.source)
        self.pipeline.write_bytes(self.pipeline.read_bytes() + b"# unreviewed\n")
        for unused in range(8):
            with self.assertRaises(ValueError):
                m.identity(self.source)
        self.assertEqual(len(list(Path("/proc/self/fd").iterdir())), before)



class PreparationSourceControls(unittest.TestCase):
    """Import exactly either declared owner profile and refuse changed sources."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hia-partition-preparation-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.module = self.root / "hia_native_partition.py"
        self.module.write_bytes(MODULE.read_bytes())
        self.source = self.root / "hia_native_prepare.py"
        self.current = (MODULE.parent / self.source.name).read_bytes()
        self.retained = (ROOT / "tests/fixtures/hia_native_prepare_owner_715ad252.txt").read_bytes()

    def invoke(self, raw, *, race=False):
        if self.source.is_symlink():
            self.source.unlink()
        self.source.write_bytes(raw)
        self.source.chmod(0o644)
        return self.read_module(race=race)

    def read_module(self, *, race=False):
        harness = """
from pathlib import Path
import hashlib,importlib.util,json,sys
if sys.argv[2] == 'race':
    original = Path.read_bytes
    def replacing_read(path):
        raw = original(path)
        if path.name == 'hia_native_prepare.py':
            path.write_bytes(raw + b'\\n')
        return raw
    Path.read_bytes = replacing_read
spec=importlib.util.spec_from_file_location('fixed_partition_import',sys.argv[1])
module=importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
print(json.dumps({'profile':module.PREPARATION_SOURCE_PROFILE,
                  'pin':module._preparation_pin}))
"""
        return subprocess.run([sys.executable, "-I", "-B", "-c", harness,
                               str(self.module), "race" if race else "ordinary"],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)

    def test_current_selected_source_matches_one_complete_known_profile(self):
        result = self.invoke(self.current)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        actual = json.loads(result.stdout)
        self.assertEqual(actual["profile"], m.PREPARATION_SOURCE_PROFILE)
        self.assertEqual(actual["pin"], m.PREPARATION_SOURCE_PINS[actual["profile"]])
        self.assertNotEqual(m.PREPARATION_SOURCE_PINS["current-coordinator"],
                            m.PREPARATION_SOURCE_PINS["retained-historical-owner"])
        self.assertEqual(self.source.read_bytes(), self.current)

    def test_retained_complete_owner_import_preserves_its_original_bytes(self):
        result = self.invoke(self.retained)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        actual = json.loads(result.stdout)
        self.assertEqual(actual["profile"], "retained-historical-owner")
        self.assertEqual(actual["pin"], m.PREPARATION_SOURCE_PINS["retained-historical-owner"])
        self.assertEqual(self.source.read_bytes(), self.retained)

    def test_unknown_bytes_cannot_select_either_known_profile(self):
        for raw in (self.current, self.retained):
            with self.subTest(bytes=len(raw)):
                result = self.invoke(raw + b"\n")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b"complete fixed preparation source profile", result.stderr)
                self.assertEqual(result.stdout, b"")

    def test_changed_source_mode_is_refused_before_import(self):
        self.source.write_bytes(self.current)
        self.source.chmod(0o755)
        result = self.read_module()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"owned single-link ordinary source", result.stderr)
        self.assertEqual(result.stdout, b"")

    def test_source_links_are_refused_before_import(self):
        outside = self.root / "outside"
        outside.write_bytes(self.current)
        outside.chmod(0o644)
        for link in ("symbolic", "hard"):
            with self.subTest(link=link):
                if self.source.exists() or self.source.is_symlink():
                    self.source.unlink()
                if link == "symbolic":
                    self.source.symlink_to(outside)
                else:
                    self.source.hardlink_to(outside)
                result = self.read_module()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b"owned single-link ordinary source", result.stderr)
                self.assertEqual(result.stdout, b"")

    def test_source_change_during_import_is_refused(self):
        result = self.invoke(self.current, race=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"preparation changed during complete source readback", result.stderr)
        self.assertEqual(result.stdout, b"")


if __name__ == "__main__":
    unittest.main(verbosity=2)

