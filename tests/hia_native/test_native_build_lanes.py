"""Actual-process controls for current native build scheduling, not native qualification."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.dont_write_bytecode = True
REPO = Path(__file__).resolve().parents[2]
SELF = "scripts/hia_native_build_lanes.py"
OWNER = ".github/scripts/hia_native_prepare.py"
ORDER = ("batch_edit_params", "batch_plan_input", "batch_diff", "view_read", "view_call",
         "runtime_mcp", "directory_service", "workdir_service", "runtime_config_span")


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


REAL = load(REPO / SELF, "_lane_control_reference")


FIXTURE = r'''
import hashlib,json,os,pathlib,subprocess,sys,time
def build(key, target, source):
    target=pathlib.Path(target)
    target.parent.mkdir(parents=True,exist_ok=True)
    mode=os.environ.get("HIA_TEST_ONLY_LANE_MODE","")
    if mode=="fail:"+key:
        raise RuntimeError("controlled original builder failure")
    if mode=="hang:"+key:
        time.sleep(60)
    if mode=="orphan:"+key:
        child=subprocess.Popen([sys.executable,"-I","-c","import time;time.sleep(60)"],
                               start_new_session=True)
        (target.parent/"orphan.pid").write_text(str(child.pid))
    time.sleep(0.08)
    if mode=="wrong:"+key:
        target=target.parent/"unexpected.json"
    target.write_text(json.dumps({"fixture_only":True,"key":key},sort_keys=True)+"\n")
    target.chmod(0o600)
    if mode=="symlink:"+key:
        real=target.with_name("actual.json")
        target.rename(real)
        target.symlink_to(real.name)
    return target
'''


class LaneControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="native-lane-controls-")
        self.base = Path(self.temp.name)
        self.source = self.base / "source"
        self.output = self.base / "output"
        self.hepta = self.base / "compiler"
        for root in (self.source, self.output, self.hepta):
            root.mkdir(mode=0o700)
        for name in REAL.BIND_FILES:
            path = self.source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("# Scheduling fixture only; no compiler or native qualification.\n")
        (self.source / SELF).write_bytes((REPO / SELF).read_bytes())
        (self.source / OWNER).write_bytes((REPO / OWNER).read_bytes())
        (self.source / "scripts/lane_fixture.py").write_text(FIXTURE)
        declarations = {
            "hia_native_runtime_mcp_build.py": ("build_runtime_mcp", "runtime_mcp", "root/'runtime-mcp/manifest.json'"),
            "hia_native_view_call_build.py": ("build_view_call", "view_call", "root/'view-call/manifest.json'"),
            "hia_native_view_read_build.py": ("build_view_read", "view_read", "root/'view-read/manifest.json'"),
            "hia_native_config_span_build.py": ("build_config_span", "runtime_config_span", "root/'result.json'"),
            "hia_native_batch_edit_params_build.py": ("build_batch_edit_params", "batch_edit_params", "root/'batch-edit-params.json'"),
            "hia_native_batch_plan_input_build.py": ("build_batch_plan_input", "batch_plan_input", "root/'members.json'"),
            "hia_native_batch_diff_pipeline.py": ("build", "batch_diff", "root/'batch-diff/build/batch-diff.json'"),
            "hia_native_directory_service_build.py": ("build_directory_service", "directory_service", "root/'directory-service'/('d'*64)/'manifest.json'"),
            "hia_native_workdir_service_build.py": ("build_workdir_service", "workdir_service", "root/'workdir-service'/('e'*64)/'manifest.json'"),
        }
        for name, (function, key, target) in declarations.items():
            raw = ("from pathlib import Path\nfrom lane_fixture import build as run_fixture\n"
                   "def " + function + "(hepta, root, *, source_root):\n"
                   "    root=Path(root)\n"
                   "    return run_fixture(" + repr(key) + ", " + target + ", source_root)\n")
            (self.source / "scripts" / name).write_text(raw)
        bootstrap = self.output / "build/bootstrap"
        bootstrap.mkdir(parents=True)
        for name in ("B1.image.bin", "B2.image.bin", "B3.image.bin", "bootstrap.json"):
            (bootstrap / name).write_bytes(b"control-fixture-not-a-qualified-compiler\n")
            (bootstrap / name).chmod(0o400)
        self.module = load(self.source / SELF, "_lane_control_" + str(id(self)))
        self.declarations = [{"key": key, "builder": key, "source": "native/" + key + ".hepta"} for key in ORDER]
        self.report = {"compiler_cold_status": "PASS", "matching_source_full_cold_qualified": True,
                       "compiler_image_sha256": "b" * 64,
                       "source_sha256": {name: value["sha256"] for name, value in self.module._bindings(self.source).items()}}
        self.cold()
        self.repo_before = {name: (REPO / name).read_bytes() for name in (SELF, OWNER)}

    def tearDown(self):
        for name, raw in self.repo_before.items():
            self.assertEqual((REPO / name).read_bytes(), raw)
        self.temp.cleanup()

    def cold(self):
        owner = {
            "schema": "hepta.hia.selfhost-process-owner.v1", "status": "OWNED_PROCESS_COMPLETED",
            "returncode": 0, "qualification_seconds": 180, "cleanup_seconds": 3,
            "subreaper_enabled": True, "exit_observed_before_deadline": True,
            "timed_out": False, "event_overflow": False, "interrupted_signals": [],
            "cleanup": {"attempted": True, "complete": True, "leader_reaped": True, "observed_echild": True,
                        "deadline_exceeded": False, "remaining_direct_children": [], "errors": []},
        }
        folder = self.output / "compiler-cold.cold"
        folder.mkdir(exist_ok=True)
        raw = (json.dumps(owner, sort_keys=True) + "\n").encode()
        (folder / "process-owner.json").write_bytes(raw)
        report = {"status": "COLD_SELFHOST_REPLAY_PASS", "returncode": 0,
                  "qualification_wall_limit_seconds": 180, "cleanup_wall_limit_seconds": 3,
                  "process_owner": {**owner, "receipt_sha256": hashlib.sha256(raw).hexdigest(),
                                    "supervisor_returncode": 0}}
        (self.output / "compiler-cold.json").write_text(json.dumps(report))

    def start(self):
        return self.module.Builds(self.source, self.hepta, self.output)

    def collect(self, lanes):
        for item in self.declarations:
            self.assertTrue(lanes.contains(item))
            path = lanes.collect(item["key"])
            self.assertEqual(json.loads(path.read_bytes())["key"], item["key"])
        return lanes

    def receipt(self):
        return json.loads((self.output / self.module.FOLDER / "owner.json").read_bytes())

    def assert_closed(self, status="FAIL"):
        value = self.receipt()
        self.assertEqual(value["status"], status)
        self.assertTrue(value["cleanup"]["complete"])
        self.assertTrue(value["cleanup"]["observed_echild"])
        self.assertEqual(value["cleanup"]["cleanup_seconds"], 3)
        self.assertLess(value["cleanup"]["elapsed_seconds"], 3)
        self.assertEqual(value["cleanup"]["remaining_children"], [])
        self.assertFalse(value["historical_pass_relabelled"])
        self.assertFalse(value["current_workflow_qualified"])
        self.assertEqual(value["maximum_additional_workers"], 2)
        return value

    def test_two_actual_workers_overlap_and_collect_original_order(self):
        source_before = self.module._bindings(self.source)
        bootstrap_before = self.module._bootstrap(self.output)
        with self.start() as lanes:
            lanes.start(self.report, self.declarations)
            self.collect(lanes)
        value = self.assert_closed("COMPLETE")
        self.assertTrue(value["normal_echild_before_cleanup"])
        self.assertEqual(value["source_ordered_collection"], list(ORDER))
        starts = [row for row in value["events"] if row["kind"] == "started"]
        self.assertEqual([row["name"] for row in starts], ["lane-0", "lane-1"])
        self.assertEqual(len({row["pid"] for row in starts}), 2)
        reports = [json.loads((self.output / self.module.FOLDER / ("lane-" + str(i) + ".result.json")).read_bytes())
                   for i in range(2)]
        intervals = [(row["started_ns"], row["finished_ns"]) for report in reports for row in report["records"]]
        self.assertLess(max(report["records"][0]["started_ns"] for report in reports),
                        min(report["records"][-1]["finished_ns"] for report in reports))
        events = sorted([(a, 1) for a, _ in intervals] + [(b, -1) for _, b in intervals])
        active = maximum = 0
        for _, delta in events:
            active += delta
            maximum = max(maximum, active)
        self.assertEqual(maximum, 2)
        self.assertEqual(source_before, self.module._bindings(self.source))
        self.assertEqual(bootstrap_before, self.module._bootstrap(self.output))
        self.assertEqual(self.report["native_build_lanes"]["maximum_additional_workers"], 2)

    def test_missing_original_cold_does_not_start_any_process(self):
        (self.output / "compiler-cold.json").unlink()
        with self.assertRaisesRegex(ValueError, "180.3 cold owner"):
            with self.start() as lanes:
                lanes.start(self.report, self.declarations)
        self.assertFalse((self.output / self.module.FOLDER).exists())

    def test_qualified_flag_without_original_echild_cannot_start(self):
        path = self.output / "compiler-cold.cold/process-owner.json"
        value = json.loads(path.read_bytes())
        value["cleanup"]["observed_echild"] = False
        path.write_text(json.dumps(value))
        with self.assertRaisesRegex(ValueError, "180.3 cold owner"):
            with self.start() as lanes:
                lanes.start(self.report, self.declarations)
        self.assertFalse((self.output / self.module.FOLDER).exists())

    def test_unqualified_original_cold_cannot_start(self):
        self.report["matching_source_full_cold_qualified"] = False
        with self.assertRaisesRegex(ValueError, "full cold admission"):
            with self.start() as lanes:
                lanes.start(self.report, self.declarations)
        self.assertFalse((self.output / self.module.FOLDER).exists())

    def test_missing_or_duplicate_declaration_cannot_start(self):
        for declarations in (self.declarations[:-1], self.declarations + [self.declarations[0]]):
            with self.assertRaisesRegex(ValueError, "complete original"):
                with self.start() as lanes:
                    lanes.start(self.report, declarations)
        self.assertFalse((self.output / self.module.FOLDER).exists())

    def test_source_not_in_original_complete_closure_cannot_start(self):
        del self.report["source_sha256"][OWNER]
        with self.assertRaisesRegex(ValueError, "complete source closure"):
            with self.start() as lanes:
                lanes.start(self.report, self.declarations)
        self.assertFalse((self.output / self.module.FOLDER).exists())

    def test_preexisting_private_namespace_is_never_reused(self):
        path = self.output / "build/runtime_mcp-bundle"
        path.mkdir()
        marker = path / "old.json"
        marker.write_bytes(b"retain original")
        with self.assertRaisesRegex(ValueError, "already used"):
            with self.start() as lanes:
                lanes.start(self.report, self.declarations)
        self.assertEqual(marker.read_bytes(), b"retain original")

    def test_preexisting_shared_module_prefix_is_never_reused(self):
        path = self.output / "build/modules/directory-existing"
        path.mkdir(parents=True)
        with self.assertRaisesRegex(ValueError, "module namespace was already used"):
            with self.start() as lanes:
                lanes.start(self.report, self.declarations)

    def test_source_order_cannot_be_self_reported_after_out_of_order_collection(self):
        with self.assertRaisesRegex(ValueError, "collection order"):
            with self.start() as lanes:
                lanes.start(self.report, self.declarations)
                lanes.collect("runtime_mcp")
        self.assert_closed()

    def test_partial_collection_cannot_seal_a_completed_owner(self):
        with self.assertRaisesRegex(ValueError, "not every original"):
            with self.start() as lanes:
                lanes.start(self.report, self.declarations)
                lanes.collect(ORDER[0])
        self.assert_closed()

    def test_declaration_drift_after_launch_fails_and_reaps_all_workers(self):
        with self.assertRaisesRegex(ValueError, "declaration changed"):
            with self.start() as lanes:
                lanes.start(self.report, self.declarations)
                lanes.contains({**self.declarations[0], "source": "other.hepta"})
        self.assert_closed()

    def test_failed_worker_cleans_the_other_real_worker_inside_three_seconds(self):
        with mock.patch.dict(os.environ, {"HIA_TEST_ONLY_LANE_MODE": "fail:runtime_mcp"}):
            with self.assertRaisesRegex(ValueError, "builder failed"):
                with self.start() as lanes:
                    lanes.start(self.report, self.declarations)
                    self.collect(lanes)
        self.assert_closed()
        self.assertNotIn("native_build_lanes", self.report)

    def test_wrong_manifest_namespace_is_refused(self):
        with mock.patch.dict(os.environ, {"HIA_TEST_ONLY_LANE_MODE": "wrong:runtime_mcp"}):
            with self.assertRaisesRegex(ValueError, "builder failed"):
                with self.start() as lanes:
                    lanes.start(self.report, self.declarations)
                    self.collect(lanes)
        self.assert_closed()

    def test_symlink_manifest_is_refused(self):
        with mock.patch.dict(os.environ, {"HIA_TEST_ONLY_LANE_MODE": "symlink:runtime_mcp"}):
            with self.assertRaisesRegex(ValueError, "builder failed"):
                with self.start() as lanes:
                    lanes.start(self.report, self.declarations)
                    self.collect(lanes)
        self.assert_closed()

    def test_successful_worker_with_new_session_orphan_does_not_pass(self):
        with mock.patch.dict(os.environ, {"HIA_TEST_ONLY_LANE_MODE": "orphan:runtime_mcp"}):
            with self.assertRaisesRegex(ValueError, "descendant"):
                with self.start() as lanes:
                    lanes.start(self.report, self.declarations)
                    self.collect(lanes)
        value = self.assert_closed()
        self.assertFalse(value["normal_echild_before_cleanup"])
        self.assertTrue(any(row["kind"] == "cleanup_signal" for row in value["events"]))

    def test_interrupt_cleans_actual_running_workers_inside_original_cleanup(self):
        with mock.patch.dict(os.environ, {"HIA_TEST_ONLY_LANE_MODE": "hang:runtime_mcp"}):
            with self.assertRaises(InterruptedError):
                with self.start() as lanes:
                    lanes.start(self.report, self.declarations)
                    os.kill(os.getpid(), signal.SIGTERM)
                    lanes.collect(ORDER[0])
        self.assert_closed()

    def test_complete_manifest_bytes_and_mode_are_reread_at_terminal(self):
        with self.assertRaisesRegex(ValueError, "manifest changed"):
            with self.start() as lanes:
                lanes.start(self.report, self.declarations)
                self.collect(lanes)
                target = self.output / self.module.MANIFESTS["runtime_mcp"]
                target.chmod(0o400)
        self.assert_closed()

    def test_same_bytes_replaced_inode_is_refused_at_terminal(self):
        with self.assertRaisesRegex(ValueError, "manifest changed"):
            with self.start() as lanes:
                lanes.start(self.report, self.declarations)
                self.collect(lanes)
                target = self.output / self.module.MANIFESTS["runtime_mcp"]
                raw = target.read_bytes()
                mode = stat.S_IMODE(target.stat().st_mode)
                replacement = target.with_suffix(".replacement")
                replacement.write_bytes(raw)
                replacement.chmod(mode)
                replacement.replace(target)
        self.assert_closed()

    def test_source_byte_drift_after_collection_cannot_seal(self):
        with self.assertRaisesRegex(ValueError, "input changed"):
            with self.start() as lanes:
                lanes.start(self.report, self.declarations)
                self.collect(lanes)
                with (self.source / "scripts/hia_native_build.py").open("ab") as handle:
                    handle.write(b"# changed after builds\n")
        self.assert_closed()

    def test_bootstrap_mode_drift_after_collection_cannot_seal(self):
        with self.assertRaisesRegex(ValueError, "input changed"):
            with self.start() as lanes:
                lanes.start(self.report, self.declarations)
                self.collect(lanes)
                (self.output / "build/bootstrap/B3.image.bin").chmod(0o600)
        self.assert_closed()

    def test_process_result_relabel_cannot_seal(self):
        with self.assertRaisesRegex(ValueError, "process result changed"):
            with self.start() as lanes:
                lanes.start(self.report, self.declarations)
                self.collect(lanes)
                path = self.output / self.module.FOLDER / "lane-0.result.json"
                value = json.loads(path.read_bytes())
                value["pid"] += 1
                path.write_text(json.dumps(value))
        self.assert_closed()

    def test_plan_changed_after_collection_cannot_seal(self):
        with self.assertRaisesRegex(ValueError, "plan or input changed"):
            with self.start() as lanes:
                lanes.start(self.report, self.declarations)
                self.collect(lanes)
                path = self.output / self.module.FOLDER / "plan.json"
                path.write_bytes(path.read_bytes() + b" ")
        self.assert_closed()


if __name__ == "__main__":
    unittest.main(verbosity=2)
