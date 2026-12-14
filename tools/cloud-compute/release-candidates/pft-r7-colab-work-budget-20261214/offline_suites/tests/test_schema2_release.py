"""Exercise the unchanged actual schema-2 dispatcher with isolated job ledgers."""
from pathlib import Path
import copy
import importlib.util
import json
import shutil
import sys
import unittest
from unittest import mock

ROOT=Path(__file__).resolve().parent.parent
sys.path.insert(0,str(ROOT/"candidate_colab"))
import test_release_dispatcher as original
import hepta_colab as adapter
spec=importlib.util.spec_from_file_location("actual_schema2_dispatcher",ROOT/"dispatcher_current.py")
dispatch=importlib.util.module_from_spec(spec);sys.modules[spec.name]=dispatch;spec.loader.exec_module(dispatch)

class Schema2ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.previous=original.dispatch
        original.dispatch=dispatch
        self.f=original.ReleaseDispatcherTests(methodName="runTest");self.f.setUp()
        self.registry=copy.deepcopy(self.f.mapping)
        self.control=self.build_control("v5","new-control")
        self.f.mapping={"schema":2,"job_registry":self.registry,"control":self.control}
        self.f.write_map()

    def tearDown(self):
        try:self.f.tearDown()
        finally:original.dispatch=self.previous

    def build_control(self,label,control_label):
        release=self.registry["releases"][label]
        root=self.f.root/control_label;root.mkdir(mode=0o700)
        for name in dispatch.REQUIRED_MODULES|{"resource_profiles.py"}:
            shutil.copyfile(Path(release["directory"])/name,root/name)
        value={"schema":"hepta-colab-control-release-v1","label":control_label,
            "base_job_release":label,
            "base_job_release_sha256":dispatch._identity_digest("hepta.colab.job-release.v1",release),
            "directory":str(root),"python":release["python"],"python_sha256":release["python_sha256"],
            "runner_sha256":release["runner_sha256"],
            "files":{p.name:original.sha(p) for p in root.glob("*.py")}}
        value["sha256"]=dispatch._identity_digest("hepta.colab.control-closure.v1",value)
        return value

    def test_new_job_and_manage_choose_separate_bound_closures(self):
        before=self.f.snapshot()
        new=self.f.plan(self.f.args_submit("new-s2-key"))
        manage=self.f.plan(["account-a","manage","readiness"])
        self.assertEqual((new.release,new.reason),("v5","verified_key_absent"))
        self.assertEqual((manage.release,manage.reason),("new-control","current_manage_control"))
        self.assertEqual(self.f.snapshot(),before)

    def test_original_job_keeps_retained_runner_after_new_current(self):
        job=self.f.submit("v4")
        before=self.f.snapshot()
        chosen=self.f.plan(["account-a","run","status","--job-id",job["job_id"],"--local"])
        self.assertEqual((chosen.release,chosen.reason),("v4","original_runner"))
        self.assertEqual(self.f.snapshot(),before)

    def test_unrelated_unknown_historical_runner_does_not_block_new_key(self):
        unknown=self.f.root/"unknown-runner.py";unknown.write_text("# unknown retained identity fixture\n")
        with mock.patch.object(adapter,"RUNNER",unknown):
            job=self.f.ledger.submit(self.f.profile,"unknown-original",self.f.code.read_text())
        before=self.f.snapshot()
        new=self.f.plan(self.f.args_submit("new-independent"))
        self.assertEqual(new.release,"v5")
        with self.assertRaisesRegex(dispatch.DispatchError,"DISPATCH_RUNNER_UNKNOWN"):
            self.f.plan(["account-a","run","status","--job-id",job["job_id"],"--local"])
        self.assertEqual(self.f.snapshot(),before)

    def test_control_cannot_use_old_job_binding_with_new_current(self):
        self.f.mapping["control"]["base_job_release"]="v4"
        self.f.write_map()
        with self.assertRaisesRegex(dispatch.DispatchError,"DISPATCH_CONTROL_BINDING_INVALID"):
            self.f.plan(["account-a","manage","readiness"])

    def test_control_recomputed_digest_still_rejects_wrong_resource_module(self):
        self.f.mapping["control"]["files"]["resource_profiles.py"]="0"*64
        unsigned={k:v for k,v in self.f.mapping["control"].items() if k!="sha256"}
        self.f.mapping["control"]["sha256"]=dispatch._identity_digest("hepta.colab.control-closure.v1",unsigned)
        self.f.write_map()
        with self.assertRaisesRegex(dispatch.DispatchError,"DISPATCH_CONTROL_BINDING_INVALID"):
            self.f.plan(["account-a","manage","readiness"])

    def test_old_resource_module_cannot_manage_new_v2_records(self):
        oldspec=importlib.util.spec_from_file_location("prior_control_resources",ROOT/"baseline_colab/resource_profiles.py")
        oldmod=importlib.util.module_from_spec(oldspec);oldspec.loader.exec_module(oldmod)
        newspec=importlib.util.spec_from_file_location("new_control_resources",ROOT/"candidate_colab/resource_profiles.py")
        newmod=importlib.util.module_from_spec(newspec);newspec.loader.exec_module(newmod)
        record={"intent":{"resource_profile":newmod.WORKFILE_RESEARCH},
                "resource_contract":newmod.contract(newmod.WORKFILE_RESEARCH)}
        self.assertEqual(newmod.from_record(record),record["resource_contract"])
        with self.assertRaises(oldmod.ResourceProfileError):oldmod.from_record(record)

    def test_registry_only_rollback_retains_new_runner_for_legacy_resource_jobs(self):
        new_job=self.f.submit("v5","new-original")
        self.f.mapping["job_registry"]["current"]="v4"
        self.f.mapping["control"]=self.build_control("v4","old-control")
        self.f.write_map()
        before=self.f.snapshot()
        later=self.f.plan(self.f.args_submit("later-absent"))
        retained=self.f.plan(["account-a","run","status","--job-id",new_job["job_id"],"--local"])
        control=self.f.plan(["account-a","manage","readiness"])
        self.assertEqual(later.release,"v4");self.assertEqual(retained.release,"v5")
        self.assertEqual(control.release,"old-control")
        self.assertEqual(self.f.snapshot(),before)

if __name__=="__main__":
    unittest.main()
