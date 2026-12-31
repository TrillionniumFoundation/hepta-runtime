"""Offline qualification of deployment safety gates; zero provider/science calls.

Filesystem/locking tests use real local descriptors and permissions. Commit and
ledger scenarios are explicitly controlled fixtures, never native H delivery
proof. Live all-retained/source qualification is recorded separately.
"""
from __future__ import annotations
import base64, copy, hashlib, importlib.util, json, os, pwd, shutil, stat, sys, tempfile, unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import Mock, patch

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("scoped_deployment_under_test", HERE / "scoped_deployment.py")
m = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = m
exec(compile((HERE / "scoped_deployment.py").read_bytes(), str(HERE / "scoped_deployment.py"), "exec"), m.__dict__)

class Temporary(unittest.TestCase):
    def setUp(self):
        self.home = Path(pwd.getpwuid(os.geteuid()).pw_dir)
        self.storage = os.environ.get("HEPTA_DEPLOYMENT_TEST_STORAGE", m.TMP_STORAGE)
        if self.storage == m.HOME_STORAGE:
            namespace = self.home / m.HOME_NAMESPACE
            info = namespace.lstat()
            self.assertTrue(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
                            and stat.S_IMODE(info.st_mode) == 0o700)
            self.root = Path(tempfile.mkdtemp(prefix="pft-deployment-qual-", dir=namespace))
        else:
            self.assertEqual(self.storage, m.TMP_STORAGE)
            self.root = Path(tempfile.mkdtemp(prefix="pft-deployment-qual-"))
    def tearDown(self):
        for directory, _, names in os.walk(self.root):
            os.chmod(directory, 0o700)
            for name in names:
                path = Path(directory) / name
                if not path.is_symlink():
                    os.chmod(path, 0o600)
        shutil.rmtree(self.root)
    def file(self, name="one", body=b"data", mode=0o600):
        path = self.root / name
        path.write_bytes(body)
        path.chmod(mode)
        return path
    def read(self, path, **kwargs):
        return m.checked(path, task_root=self.root, **kwargs)
    def plan(self):
        def pin(path, digest="a"*64): return {"path": str(path), "sha256": digest, "bytes": 1}
        old = self.home / ".hepta-colab-releases/old-dispatch/release_dispatcher.py"
        router = self.home / ".hepta-kaggle-adoption-releases/current/router/runtime-files.json"
        cfg = self.home / ".config/hepta-colab"
        guards = {str(p): {"sha256": "a"*64, "bytes": 1, "private": False} for p in
            [cfg/"accounts.json", cfg/"release-map.json", self.home/".local/bin/hepta-colab-account",
             self.home/".local/bin/hepta-compute", old, router, router.parent/"bootstrap_fixed.py"]}
        guards[str(old)]["sha256"] = m.OLD_DISPATCH_SHA
        request = self.root.name if self.storage == m.HOME_STORAGE else "fixture-new-scientific-batch"
        old_request = "fixture-protected-request"
        return {"schema": "hepta.colab.scoped-deployment.v2", "host": "fixture",
            "storage_profile": self.storage,
            "host_identity": {"uid": os.geteuid(), "hostname": os.uname().nodename},
            "home": str(self.home), "task_root": str(self.root), "transaction_id": "fixture-transaction",
            "coordinator_sha256": m.sha((HERE/"scoped_deployment.py").read_bytes()), "account": "fixture-account",
            "request_id": request, "provision_key": "hc-"+m.sha(request.encode())[:40],
            "scientific_source": pin(self.root/"science.py", "c"*64),
            "scientific_protocol": pin(self.root/"protocol.json"), "private_input_manifest": pin(self.root/"inputs.json"),
            "artifacts": ["RESULT.json"], "resource_profile": m.PROFILE,
            "candidate_source_root": str(self.root/"candidate"), "candidate_manifest": pin(self.root/"manifest.json"),
            "candidate_dispatcher": pin(self.root/"dispatcher.py", m.NEW_DISPATCH_SHA),
            "old_dispatcher": pin(old, m.OLD_DISPATCH_SHA), "old_shim_source": pin(self.root/"old-shim"),
            "retained_files": guards, "router_manifest": pin(router),
            "protected_requests": [{"request_id": old_request, "account": "fixture-account",
                "provision_key": "hc-"+m.sha(old_request.encode())[:40],
                "job_id": "11111111-1111-1111-1111-111111111111", "runner_sha256": "d"*64,
                "release": "fixture-old-release", "source_sha256": "b"*64}]}

class FileBoundaryTests(Temporary):
    def test_descriptor_read_records_actual_native_version(self):
        path = self.file()
        raw, meta = self.read(path, private=True)
        self.assertEqual(raw, b"data")
        self.assertEqual(meta["version"], ":".join(map(str, m.identity(path.stat()))))
        self.assertEqual(meta["mode"], 0o600)
    def test_group_write_is_denied(self):
        with self.assertRaisesRegex(m.Refused, "FILE_MODE"): self.read(self.file(mode=0o620))
    def test_private_group_read_is_denied(self):
        with self.assertRaisesRegex(m.Refused, "FILE_MODE"): self.read(self.file(mode=0o640), private=True)
    def test_setuid_bit_is_denied(self):
        with self.assertRaisesRegex(m.Refused, "FILE_MODE"): self.read(self.file(mode=0o4600))
    def test_hardlink_is_denied(self):
        path = self.file()
        os.link(path, self.root/"two")
        with self.assertRaisesRegex(m.Refused, "SINGLE_LINK"): self.read(path)
    def test_leaf_symlink_is_denied(self):
        path = self.file()
        (self.root/"link").symlink_to(path)
        with self.assertRaises(OSError): self.read(self.root/"link")
    def test_ancestor_symlink_is_denied(self):
        directory = self.root/"dir"; directory.mkdir()
        (directory/"file").write_bytes(b"x")
        (self.root/"link").symlink_to(directory, target_is_directory=True)
        with self.assertRaises(OSError): self.read(self.root/"link/file")
    def test_world_writable_descendant_is_denied(self):
        directory = self.root/"dir"; directory.mkdir();directory.chmod(0o777)
        (directory/"file").write_bytes(b"x")
        with self.assertRaisesRegex(m.Refused, "PARENT_OWNER_OR_MODE"): self.read(directory/"file")
    def test_nonprivate_task_root_is_denied(self):
        path = self.file();self.root.chmod(0o755)
        with self.assertRaisesRegex(m.Refused, "TASK_ROOT_NOT_PRIVATE"): self.read(path)
    def test_tmp_exception_cannot_escape_task(self):
        path = self.file()
        with self.assertRaisesRegex(m.Refused, "TASK_ROOT_SCOPE"):
            m.checked(path, task_root=Path("/tmp/another-root"))
    def test_private_read_enforces_bound(self):
        with self.assertRaisesRegex(m.Refused, "FILE_SIZE"): self.read(self.file(body=b"12345"), limit=4)
    def test_xattr_values_are_fingerprinted(self):
        path = self.file()
        os.setxattr(path, "user.hepta-test", b"one")
        _, before = self.read(path)
        os.setxattr(path, "user.hepta-test", b"two")
        _, after = self.read(path)
        self.assertNotEqual(before["xattrs"], after["xattrs"])
    def test_exclusive_create_never_overwrites(self):
        path = self.file()
        with self.assertRaises(FileExistsError):
            m.write_new(path, b"changed", task_root=self.root)
        self.assertEqual(path.read_bytes(), b"data")
    def test_real_flock_blocks_independent_descriptor(self):
        path = self.root/"lock"
        with m.lock(path, create=True, task_root=self.root):
            with self.assertRaisesRegex(m.Refused, "NORMAL_ACCOUNT_OR_REQUEST_BUSY"):
                with m.lock(path, task_root=self.root): pass
        with m.lock(path, task_root=self.root): pass
    def test_lock_symlink_is_denied(self):
        self.file("target")
        (self.root/"lock").symlink_to(self.root/"target")
        with self.assertRaises(OSError):
            with m.lock(self.root/"lock", task_root=self.root): pass
    def test_unreviewed_source_never_imports(self):
        path = self.file("unsafe.py", b"raise AssertionError('must not execute')\n")
        with self.assertRaisesRegex(m.Refused, "IMPORT_SOURCE_HASH"):
            m.load_module(path, "0"*64, "should_not_load", task_root=self.root)
        self.assertNotIn("should_not_load", sys.modules)

class PlanBoundaryTests(Temporary):
    def reject(self, mutate, code):
        plan = self.plan();mutate(plan)
        with self.assertRaisesRegex(m.Refused, code): m.Deployment(plan, "f"*64)
    def test_plan_keeps_frozen_scope(self):
        obj = m.Deployment(self.plan(), "f"*64)
        self.assertEqual(obj.release_path.name, m.LABEL)
    def test_duplicate_json_denied(self):
        with self.assertRaisesRegex(m.Refused, "DUPLICATE"): m.unique(b'{"x":1,"x":2}')
    def test_nonfinite_json_denied(self):
        with self.assertRaisesRegex(m.Refused, "NONFINITE"): m.unique(b'{"x":NaN}')
    def test_extra_plan_authority_field_denied(self):
        self.reject(lambda p:p.update(bypass=True), "PLAN_FIELDS")
    def test_request_key_mismatch_denied(self):
        self.reject(lambda p:p.update(provision_key="hc-other"), "REQUEST_PROVISION_BINDING")
    def test_host_mismatch_denied(self):
        self.reject(lambda p:p["host_identity"].update(hostname="other"), "HOST_IDENTITY")
    def test_effective_home_mismatch_denied(self):
        self.reject(lambda p:p.update(home="/home/other"), "EFFECTIVE_HOME")
    def test_larger_resource_profile_denied(self):
        self.reject(lambda p:p.update(resource_profile="unbounded"), "RESOURCE_PROFILE")
    def test_source_outside_owned_task_denied(self):
        self.reject(lambda p:p["scientific_source"].update(path="/etc/passwd"), "TASK_INPUT_SCOPE")
    def test_missing_retained_guard_denied(self):
        self.reject(lambda p:p["retained_files"].pop(str(self.home/".local/bin/hepta-compute")), "RETAINED_GUARDS")
    def test_private_old_request_cannot_be_reused(self):
        def change(p):
            p["protected_requests"][0]["request_id"]=p["request_id"]
            p["protected_requests"][0]["provision_key"]=p["provision_key"]
        self.reject(change, "OLD_REQUEST_REPLAY")
    def test_old_source_cannot_be_resubmitted_under_new_key(self):
        self.reject(lambda p:p["scientific_source"].update(sha256=p["protected_requests"][0]["source_sha256"]),
                    "OLD_REQUEST_REPLAY")
    def test_old_route_protection_cannot_be_dropped(self):
        self.reject(lambda p:p.update(protected_requests=[]), "PROTECTED_REQUESTS")
    def test_pinned_dispatcher_cannot_be_changed(self):
        self.reject(lambda p:p["candidate_dispatcher"].update(sha256="0"*64), "DISPATCH_SOURCE_PIN")
    def test_input_path_traversal_denied(self):
        self.reject(lambda p:p["scientific_source"].update(path=str(self.root)+"/a/../science.py"), "ABSOLUTE_CANONICAL")
    def test_duplicate_artifact_names_denied(self):
        self.reject(lambda p:p.update(artifacts=["RESULT.json","RESULT.json"]), "ARTIFACT_NAMES")

class StorageBoundaryTests(Temporary):
    def test_original_tmp_location_remains_bounded(self):
        profile, _ = m.task_location(Path("/tmp/fixture-owned-task"))
        self.assertEqual(profile, m.TMP_STORAGE)
        self.assertEqual(m.plan_task_root("/tmp/fixture-owned-task/plans/plan.json"),
                         Path("/tmp/fixture-owned-task"))
    def test_other_home_directory_is_not_a_storage_root(self):
        with self.assertRaisesRegex(m.Refused, "TASK_ROOT_SCOPE"):
            m.task_location(self.home / "arbitrary-task")
    def test_nested_task_cannot_expand_namespace(self):
        with self.assertRaisesRegex(m.Refused, "TASK_ROOT_SCOPE"):
            m.task_location(self.home / m.HOME_NAMESPACE / "first/second")
    def test_neighbor_namespace_is_denied(self):
        with self.assertRaisesRegex(m.Refused, "TASK_ROOT_SCOPE"):
            m.task_location(self.home / ".local/state/hepta-scoped-deployments-other/task")
    def test_profile_cannot_relabel_tmp_as_home(self):
        with self.assertRaisesRegex(m.Refused, "STORAGE_PROFILE_BINDING"):
            m.task_location("/tmp/fixture-owned-task", storage_profile=m.HOME_STORAGE)
    def test_profile_cannot_relabel_home_as_tmp(self):
        with self.assertRaisesRegex(m.Refused, "STORAGE_PROFILE_BINDING"):
            m.task_location(self.home / m.HOME_NAMESPACE / "fixture-task", storage_profile=m.TMP_STORAGE)
    def test_home_task_must_match_request(self):
        with self.assertRaisesRegex(m.Refused, "REQUEST_ROOT_BINDING"):
            m.task_location(self.home / m.HOME_NAMESPACE / "fixture-task", request_id="other-request")
    def test_missing_storage_profile_is_denied(self):
        plan=self.plan();plan.pop("storage_profile")
        with self.assertRaisesRegex(m.Refused,"PLAN_FIELDS"):m.Deployment(plan,"f"*64)
    def test_unknown_storage_profile_is_denied(self):
        plan=self.plan();plan["storage_profile"]="all-home"
        with self.assertRaisesRegex(m.Refused,"STORAGE_PROFILE"):m.Deployment(plan,"f"*64)
    def test_implicit_v1_schema_is_not_silently_migrated(self):
        plan=self.plan();plan["schema"]="hepta.colab.scoped-deployment.v1"
        with self.assertRaisesRegex(m.Refused,"PLAN_SCHEMA"):m.Deployment(plan,"f"*64)
    def test_plan_directly_in_namespace_is_denied(self):
        with self.assertRaisesRegex(m.Refused,"PLAN_TASK_SCOPE"):
            m.plan_task_root(self.home/m.HOME_NAMESPACE/"plan.json")
    def test_plan_outside_exact_namespace_is_denied(self):
        with self.assertRaisesRegex(m.Refused,"PLAN_TASK_SCOPE"):
            m.plan_task_root(self.home/"elsewhere/plan.json")

class HomeNamespaceFilesystemTests(unittest.TestCase):
    """Only pwd's home identity is a fixture; descriptor and mode checks are real.

    A private disposable home under the real home avoids changing permissions of
    a shared production namespace or consuming quota on the /tmp filesystem.
    """
    def setUp(self):
        real_home=Path(pwd.getpwuid(os.geteuid()).pw_dir)
        self.home=Path(tempfile.mkdtemp(prefix=".pft-home-scope-test-",dir=real_home))
        self.namespace=self.home/m.HOME_NAMESPACE
        parent=self.home
        for part in m.HOME_NAMESPACE.parts:
            parent/=part;parent.mkdir(mode=0o700)
        self.root=self.namespace/"fixture-request";self.root.mkdir(mode=0o700)
        self.path=self.root/"plan.json";self.path.write_bytes(b"fixture");self.path.chmod(0o600)
        self.mapping=patch.object(m.pwd,"getpwuid",return_value=type("Home",(),{"pw_dir":str(self.home)})())
        self.mapping.start()
    def tearDown(self):
        self.mapping.stop()
        for directory,_,_ in os.walk(self.home):os.chmod(directory,0o700)
        shutil.rmtree(self.home)
    def read(self):return m.checked(self.path,private=True,task_root=self.root)
    def test_private_home_descriptor_path_passes(self):
        self.assertEqual(self.read()[0],b"fixture")
        self.assertEqual(m.plan_task_root(self.path),self.root)
        self.assertEqual(m.task_location(self.root,request_id=self.root.name,
                         storage_profile=m.HOME_STORAGE)[0],m.HOME_STORAGE)
    def test_readable_namespace_is_denied(self):
        self.namespace.chmod(0o750)
        with self.assertRaisesRegex(m.Refused,"HOME_NAMESPACE_NOT_PRIVATE"):self.read()
    def test_writable_namespace_is_denied(self):
        self.namespace.chmod(0o770)
        with self.assertRaisesRegex(m.Refused,"PARENT_OWNER_OR_MODE"):self.read()
    def test_readonly_home_task_is_not_accepted_for_staging(self):
        self.root.chmod(0o500)
        with self.assertRaisesRegex(m.Refused,"TASK_ROOT_NOT_PRIVATE"):self.read()
    def test_intermediate_ancestor_write_permission_is_denied(self):
        (self.home/".local").chmod(0o770)
        with self.assertRaisesRegex(m.Refused,"PARENT_OWNER_OR_MODE"):self.read()
    def test_home_namespace_symlink_is_denied(self):
        moved=self.namespace.with_name("kept-namespace")
        self.namespace.rename(moved);self.namespace.symlink_to(moved,target_is_directory=True)
        with self.assertRaises(OSError):self.read()
    def test_home_task_symlink_is_denied(self):
        moved=self.root.with_name("kept-task")
        self.root.rename(moved);self.root.symlink_to(moved,target_is_directory=True)
        with self.assertRaises(OSError):self.read()
    def test_home_file_hardlink_is_denied(self):
        os.link(self.path,self.root/"duplicate")
        with self.assertRaisesRegex(m.Refused,"SINGLE_LINK"):self.read()

class StageBoundaryTests(Temporary):
    def setUp(self):
        super().setUp()
        self.install = Path(tempfile.mkdtemp(prefix=".pft-deploy-stage-test-", dir=self.home))
        self.obj = object.__new__(m.Deployment)
    def tearDown(self):
        for directory, _, names in os.walk(self.install):
            os.chmod(directory, 0o700)
            for name in names: os.chmod(Path(directory)/name, 0o600)
        shutil.rmtree(self.install)
        super().tearDown()
    def test_stage_is_private_and_exact(self):
        path = self.install/"release"
        self.obj.stage_directory(path, {"one.py": b"x=1\n"})
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o500)
        self.assertEqual(stat.S_IMODE((path/"one.py").stat().st_mode), 0o400)
        self.obj.stage_directory(path, {"one.py": b"x=1\n"})
    def test_incomplete_stage_is_not_repaired(self):
        path = self.install/"release";path.mkdir(mode=0o700)
        with self.assertRaisesRegex(m.Refused, "STAGED_DIRECTORY_MODE"):
            self.obj.stage_directory(path, {"one.py": b"x=1\n"})
        self.assertFalse((path/"one.py").exists())
    def test_existing_source_is_never_overwritten(self):
        path = self.install/"release"
        self.obj.stage_directory(path, {"one.py": b"x=1\n"})
        with self.assertRaisesRegex(m.Refused, "STAGED_FILE_CHANGED"):
            self.obj.stage_directory(path, {"one.py": b"x=2\n"})
        self.assertEqual((path/"one.py").read_bytes(), b"x=1\n")
    def test_extra_noncode_entry_is_denied(self):
        path = self.install/"release"
        self.obj.stage_directory(path, {"one.py": b"x=1\n"})
        path.chmod(0o700);(path/"unexpected").write_bytes(b"x");path.chmod(0o500)
        with self.assertRaisesRegex(m.Refused, "STAGED_DIRECTORY_CONTENTS"):
            self.obj.stage_directory(path, {"one.py": b"x=1\n"})

class NativeCommitFixtureTests(unittest.TestCase):
    def setUp(self):
        self.obj = object.__new__(m.Deployment)
        self.obj.plan = {"host":"fixture", "transaction_id":"fixture"}
        self.obj.plan_sha256 = "f"*64
        self.obj.shim = Path("/home/fixture/active-shim")
        self.records = []
        self.obj.emit = lambda name,value: self.records.append((name,value)) or value
        self.obj.verify_bookends = Mock()
        self.obj.candidate_job_count = Mock(return_value=0)
        self.metadata = {"version":"1:2:3:4:5","uid":1000,"gid":1000,"mode":0o700,"xattrs":{}}
        self.after_metadata = {**self.metadata, "version":"1:7:8:9:10"}
    def perform(self, current, metadata=None, mode="activate", times=(0,0)):
        with patch.object(m, "checked", return_value=(current,metadata or self.after_metadata)), \
             patch.object(m.time, "monotonic", side_effect=times), patch.object(m.time,"sleep"), \
             patch.object(os,"execve", side_effect=AssertionError("no execution")):
            return self.obj.wait_commit(mode,b"before",b"after",self.metadata,{},10)
    def test_observed_postimage_requires_all_bookends(self):
        result=self.perform(b"after")
        self.assertEqual(result["status"],"ACTIVE_VERIFIED")
        self.obj.verify_bookends.assert_called_once_with({})
        ready=self.records[0][1]
        self.assertEqual(ready["native_binary_write"]["expected_version"],self.metadata["version"])
        self.assertEqual(base64.b64decode(ready["native_binary_write"]["data_base64"]),b"after")
        self.assertEqual(ready["aggregate_science_closures"],17)
        self.assertEqual(ready["aggregate_source_closures"],19)
    def test_pointer_divergence_never_retries(self):
        result=self.perform(b"unexpected")
        self.assertEqual(result["status"],"POINTER_DIVERGED_RECONCILIATION_REQUIRED")
        self.assertFalse(result["automatic_retry_authorized"])
        self.obj.verify_bookends.assert_not_called()
    def test_same_content_new_version_is_divergence(self):
        result=self.perform(b"before")
        self.assertEqual(result["status"],"POINTER_DIVERGED_RECONCILIATION_REQUIRED")
    def test_timeout_does_not_prove_nonactivation(self):
        result=self.perform(b"before",self.metadata,times=(0,0,11))
        self.assertEqual(result["status"],"COMMIT_NOT_OBSERVED_RECONCILIATION_REQUIRED")
        self.assertEqual(result["native_delivery_outcome"],"UNKNOWN")
        self.assertFalse(result["automatic_retry_authorized"])
        self.assertTrue(result["new_runner_source_retained"])
    def test_changed_mode_cannot_be_success(self):
        with self.assertRaisesRegex(m.Refused,"CAS_METADATA_CHANGED"):
            self.perform(b"after",{**self.after_metadata,"mode":0o777})
    def test_changed_xattr_cannot_be_success(self):
        with self.assertRaisesRegex(m.Refused,"CAS_METADATA_CHANGED"):
            self.perform(b"after",{**self.after_metadata,"xattrs":{"user.changed":"0"*64}})
    def test_failed_final_source_gate_cannot_be_success(self):
        self.obj.verify_bookends.side_effect=m.Refused("SOURCE_CHANGED")
        with self.assertRaisesRegex(m.Refused,"SOURCE_CHANGED"):self.perform(b"after")
        self.assertFalse(any(v.get("status")=="ACTIVE_VERIFIED" for _,v in self.records))
    def test_rollback_race_to_new_job_never_marks_success(self):
        self.obj.candidate_job_count.return_value=1
        with self.assertRaisesRegex(m.Refused,"NEW_JOB_EXISTS_RETAIN_ROUTING"):self.perform(b"after",mode="rollback")

class LifecycleFixtureTests(Temporary):
    def skeleton(self):
        obj=object.__new__(m.Deployment)
        obj.plan={"coordinator_sha256":m.sha(b"coordinator")}
        obj.task_root=self.root
        obj.transaction=self.root/"transaction";obj.transaction.mkdir(mode=0o700)
        obj.plan_sha256=m.sha(m.canonical(obj.plan))
        binding=obj.transaction/"plan-binding.private.json"
        binding.write_bytes(m.canonical({"plan_sha256":obj.plan_sha256}))
        binding.chmod(0o600)
        obj.shim=self.root/"active"
        obj.old_shim_bytes=b"before";obj.new_shim_bytes=b"after"
        for name in ("acquire","modules","candidate","verify_bookends"):
            setattr(obj,name,Mock())
        for name in ("guards","retained","science","verify_stage"):
            setattr(obj,name,Mock(return_value={}))
        obj.candidate_job_count=Mock(return_value=0)
        obj.wait_commit=Mock(return_value={"status":"READY_FIXTURE"})
        obj.emit=lambda name,value:value
        return obj
    @contextmanager
    def checked_fixture(self,obj,current=b"after"):
        metadata={"version":"1:2:3:4:5","uid":os.geteuid(),"gid":os.getegid(),"mode":0o700,"xattrs":{}}
        original_checked=m.checked
        def read(path,**kwargs):
            if Path(path)==obj.transaction/"plan-binding.private.json":
                return original_checked(path,**kwargs)
            return (b"coordinator",metadata) if Path(path)==Path(m.__file__) else (current,metadata)
        with patch.object(m,"checked",side_effect=read):yield
    def test_any_new_job_prevents_rollback_before_native_request(self):
        obj=self.skeleton();obj.candidate_job_count.return_value=1
        with self.checked_fixture(obj):result=obj.run("rollback",10)
        self.assertEqual(result["status"],"RETAIN_NEW_RUNNER_ROUTING")
        self.assertIsNone(result["native_binary_write"])
        obj.wait_commit.assert_not_called()
    def test_zero_new_jobs_allows_only_reviewable_rollback_request(self):
        obj=self.skeleton()
        with self.checked_fixture(obj):result=obj.run("rollback",10)
        self.assertEqual(result["status"],"READY_FIXTURE")
        args=obj.wait_commit.call_args.args
        self.assertEqual(args[:3],("rollback",b"after",b"before"))
    def test_readonly_old_pointer_observation_has_no_historical_claim(self):
        obj=self.skeleton()
        with self.checked_fixture(obj,current=b"before"):result=obj.run("verify",10)
        self.assertEqual(result["status"],"PREIMAGE_CURRENTLY_OBSERVED")
        self.assertFalse(result["historical_native_delivery_outcome_inferred"])
        obj.wait_commit.assert_not_called()
    def test_unknown_pointer_cannot_trigger_rollback(self):
        obj=self.skeleton()
        with self.checked_fixture(obj,current=b"third"):
            with self.assertRaisesRegex(m.Refused,"ACTIVE_SHIM_DIVERGED"):obj.run("rollback",10)
        obj.wait_commit.assert_not_called()
    def test_prior_ready_receipt_requires_verify_not_reemit(self):
        obj=self.skeleton();obj.plan_sha256="f"*64
        (obj.transaction/"plan-binding.private.json").write_bytes(m.canonical({"plan_sha256":obj.plan_sha256}))
        (obj.transaction/"activate-ready.private.json").write_bytes(b"{}")
        for path in obj.transaction.iterdir():path.chmod(0o600)
        with self.assertRaisesRegex(m.Refused,"PRIOR_CAS_REQUEST_EXISTS_USE_VERIFY"):obj.run("activate",10)
        obj.modules.assert_not_called()

    def test_verify_missing_transaction_plan_binding_refuses_before_locks(self):
        obj=self.skeleton()
        (obj.transaction/"plan-binding.private.json").unlink()
        with self.checked_fixture(obj):
            with self.assertRaises(FileNotFoundError):obj.run("verify",10)
        obj.acquire.assert_not_called()
        obj.verify_bookends.assert_not_called()
        obj.wait_commit.assert_not_called()
    def test_rollback_missing_transaction_plan_binding_refuses_before_locks(self):
        obj=self.skeleton()
        (obj.transaction/"plan-binding.private.json").unlink()
        with self.checked_fixture(obj):
            with self.assertRaises(FileNotFoundError):obj.run("rollback",10)
        obj.acquire.assert_not_called()
        obj.verify_bookends.assert_not_called()
        obj.wait_commit.assert_not_called()
    def test_verify_changed_complete_plan_refuses_before_locks(self):
        obj=self.skeleton()
        obj.plan["host"]="different-fixture-host"
        obj.plan_sha256=m.sha(m.canonical(obj.plan))
        with self.checked_fixture(obj):
            with self.assertRaisesRegex(m.Refused,"TRANSACTION_PLAN_CHANGED"):obj.run("verify",10)
        obj.acquire.assert_not_called()
        obj.verify_bookends.assert_not_called()
        obj.wait_commit.assert_not_called()
    def test_rollback_changed_complete_plan_refuses_before_locks(self):
        obj=self.skeleton()
        obj.plan["scientific_source"]={"path":str(self.root/"different.py"),"bytes":1,"sha256":"c"*64}
        obj.plan_sha256=m.sha(m.canonical(obj.plan))
        with self.checked_fixture(obj):
            with self.assertRaisesRegex(m.Refused,"TRANSACTION_PLAN_CHANGED"):obj.run("rollback",10)
        obj.acquire.assert_not_called()
        obj.verify_bookends.assert_not_called()
        obj.wait_commit.assert_not_called()

if __name__=="__main__":
    unittest.main(verbosity=2)
