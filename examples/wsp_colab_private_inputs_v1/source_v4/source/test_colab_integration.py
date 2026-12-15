# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Actual local router/ledger; fake SDK and fake Popen, no scientific child."""
import base64, copy, hashlib, io, json, os, subprocess, sys, tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import unittest
import colab_input_stage as st
import colab_input_adapter as adapter
import colab_input_router as hooks
import cloud120_owner as owner
import hepta_compute_base as router
import hepta_colab as engine_mod
import release_dispatcher as dispatch
from test_colab_input_stage import FakeContents

def put(p, raw):
    st.write_new(p, raw)
    return {"path":str(p),"bytes":len(raw),"sha256":st.digest(raw)}

class LocalProvider:
    def __init__(self, contents): self.contents, self.closed = contents, 0
    def close(self): self.closed += 1

class LocalRoute(router.Router):
    def evaluate(self, **kwargs):
        return {"candidates":[{"provider":"colab","account":"fixture",
            "ready":True,"blockers":[],
            "account_identity_sha256":st.digest(b"colab:fixture@example.invalid")}]}
    def try_retire_absent_locked(self, record, **kwargs):
        return False  # Neither absence nor retirement is asserted.

class LocalLauncher:
    def __init__(self, profile, engine):
        self.profile, self.engine = profile, engine
        self.calls=[]; self.runs=0; self.run_unknown=False; self.provision_key=None
    def call(self, provider, account, args, timeout=90, lease_fd=None):
        self.calls.append((provider,account,list(args)))
        if provider!="colab" or account!="fixture" or args[:1]==["batch"]:
            raise AssertionError("unexpected provider/account/legacy preparation")
        if args==["manage","account"]:
            return {"status":"authorized","account_email":"fixture@example.invalid"}
        if args[:2]==["manage","create"]:
            self.provision_key=args[args.index("--key")+1]
            return {"key":self.provision_key,"phase":"runtime_ready",
                "owned_runtime":True,"owned_kernel":False,
                "runtime_submit_attempts":1,"kernel_submit_attempts":0,
                "endpoint":self.profile.endpoint,
                "requested_spec":{"variant":"DEFAULT","accelerator":"NONE","shape":"STANDARD"}}
        if len(args)>3 and args[2:4]==["manage","bind"]:
            return {"phase":"bound","key":self.provision_key,"owned_runtime":True,
                "owned_kernel":True,"runtime_submit_attempts":1,"kernel_submit_attempts":1,
                "endpoint":self.profile.endpoint,"kernel_id":self.profile.kernel_id,
                "profile_hash":self.profile.fingerprint}

        if len(args)>3 and args[2]=="run":
            verb=args[3]
            def val(flag): return args[args.index(flag)+1]
            if verb=="submit":
                return self.engine.submit(val("--key"),Path(val("--code-file")).read_text(),
                    ["hepta-input-attestation.json"],int(val("--wall-seconds")))
            if verb in {"input-stage","input-inspect"}:
                return adapter.stage(self.engine,val("--job-id"),val("--manifest"),
                    val("--manifest-sha256"),val("--router-lease-context"),
                    val("--router-lease-context-sha256"),lease_fd,verb=="input-inspect")
            if verb=="run":
                self.runs+=1
                adapter.require_ready(self.engine,self.engine._job(val("--job-id")))
                if self.run_unknown:
                    raise router.RouterError("FIXTURE_RUN_RESPONSE_UNKNOWN")
                return {"job_id":val("--job-id"),"state":"running","submit_attempts":1}
            if verb=="status":
                return {"job_id":val("--job-id"),"state":"running","submit_attempts":1,
                    "cloud_execution_stopped":False}
        raise AssertionError("unexpected command")

class IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix="colab-bridge-control-")
        self.base=Path(self.tmp.name).resolve()
        self.content=FakeContents()
        self.profile=engine_mod.Profile(name="fixture",session_name="fixture",
            state_file=str(self.base/"absent-session.json"),endpoint="fixture-endpoint",
            kernel_id="fixture-kernel",session_id="fixture-session",
            expected_account_email="fixture@example.invalid")
        self.providers=[]
        def factory(_):
            p=LocalProvider(self.content);self.providers.append(p);return p
        self.engine=engine_mod.Engine(self.profile,engine_mod.Ledger(self.base/"ledger"),factory)
        self.launcher=LocalLauncher(self.profile,self.engine)
        self.route=LocalRoute(home=self.base,state=self.base/"router",launcher=self.launcher)
        self.payload=b"# fixture source; not executed by fake launcher\n"
        self.source=self.base/"original.py";put(self.source,self.payload)
        self.data=self.base/"input.bin";rec=put(self.data,b"original input\x00\xff")
        self.m={"schema":"hepta-private-input-manifest-v1","owning_task":"fixture-task",
            "is_private":True,"license_name":"user-private-research","total_bytes":rec["bytes"],
            "files":[{"name":"inputs.tar",**rec}]}
        self.manifest=self.base/"manifest.json";put(self.manifest,st.canonical(self.m)+b"\n")
    def tearDown(self): self.tmp.cleanup()
    def plan(self):
        return self.route.plan("fixture-task",str(self.source),provider="colab",
            account="fixture",accelerator="cpu",wall_seconds=120,
            private_input_manifest=str(self.manifest))
    def execute(self):
        self.plan()
        return self.route.execute("fixture-task")

    def test_01_colab_plan_envelope_binds_original(self):
        r=self.plan()
        self.assertEqual(r["effects"],{})
        body=Path(r["execution_source"]["path"]).read_bytes()
        d=adapter.declaration(body.decode())
        self.assertEqual(d["original_source_sha256"],st.digest(self.payload))
        self.assertNotIn(str(self.data),body.decode())
        self.assertEqual(hooks.execution_path(r,self.payload),r["execution_source"]["path"])
    def test_02_full_actual_router_stage_then_one_fake_run(self):
        r=self.execute()
        self.assertEqual(r["state"],"RUNNING")
        self.assertEqual(self.launcher.runs,1)
        self.assertEqual(len(self.content.puts),3)
        self.assertTrue(hooks.ready(r,r["receipts"]["input_stage"]))
        self.assertTrue(all(p.closed==1 for p in self.providers))
        self.assertNotIn("session_id",r["receipts"]["bind"])
    def test_03_execute_again_never_replays_run(self):
        self.execute()
        self.route.execute("fixture-task")
        self.assertEqual(self.launcher.runs,1)
        self.assertEqual(len(self.content.puts),3)
    def test_04_unknown_put_observed_not_replayed(self):
        self.content.fail_name="inputs.tar"
        r=self.execute()
        self.assertNotIn("run",r["effects"])
        n=len(self.content.puts)
        self.route.inspect("fixture-task")
        self.route.execute("fixture-task")
        self.assertEqual(len(self.content.puts),n)
        self.assertEqual(self.launcher.runs,0)
    def test_05_lost_put_reply_recovers_exact_original(self):
        self.content.fail_name="inputs.tar";self.content.fail_after_write=True
        r=self.execute();self.assertEqual(self.launcher.runs,0)
        self.route.inspect("fixture-task")
        r=self.route.execute("fixture-task")
        self.assertEqual(self.launcher.runs,1)
        self.assertEqual(len(self.content.puts),3)
    def test_06_unknown_run_never_replayed(self):
        self.launcher.run_unknown=True
        self.execute();self.route.execute("fixture-task")
        self.assertEqual(self.launcher.runs,1)
    def test_07_context_job_mismatch_fails(self):
        r=self.execute();r["effects"].pop("run")
        r["receipts"]["submit_local"]["kernel_id"]="wrong"
        with self.route.store.account_lock("colab","fixture"):
            with self.assertRaises(st.StageError):
                hooks.context_for(self.route,r,router.private_input_lease_fd)
    def test_08_ready_cross_job_refused(self):
        r=self.execute();receipt=copy.deepcopy(r["receipts"]["input_stage"])
        receipt["context"]["job_id"]="foreign"
        self.assertFalse(hooks.ready(r,receipt))
    def test_09_missing_ready_stops_before_factory(self):
        r=self.plan()
        j=self.engine.submit("queued-only",Path(r["execution_source"]["path"]).read_text())
        with self.assertRaises((st.StageError,FileNotFoundError)):
            self.engine.run(j["job_id"])
        self.assertEqual(self.engine._job(j["job_id"])["submit_attempts"],0)
        self.assertEqual(len(self.providers),0)
    def test_10_profile_mismatch_refused_before_put(self):
        r=self.execute();job=self.engine._job(r["adapter_job_id"])
        c=copy.deepcopy(r["receipts"]["input_stage"]["context"]);c["profile_hash"]="0"*64
        n=len(self.content.puts)
        with self.assertRaises(st.StageError):
            st.check_context(c,job,self.profile,c["manifest_sha256"])
        self.assertEqual(len(self.content.puts),n)

    def test_11_network_and_reference_policy_not_weakened(self):
        r=self.plan()
        for extra in ({"kaggle_internet":True},{"kaggle_dataset_sources":["a/b"]}):
            with self.assertRaises(router.RouterError):
                router.validate_provider_intent("colab",{**r["intent"],**extra},self.payload)
    def test_12_oversized_declared_colab_inputs_rejected(self):
        r=self.plan();v=copy.deepcopy(r["intent"]);v["private_input_total_bytes"]=33554433
        with self.assertRaises(router.RouterError):
            router.validate_provider_intent("colab",v,self.payload)
    def attestation(self,r):
        j=r["receipts"]["submit_local"]
        return {"schema":"hepta-colab-input-attestation-v1","request_id":r["request_id"],
            "intent_sha256":r["digest"],"manifest_sha256":r["intent"]["private_input_manifest_sha256"],
            "remote_root":hooks.declaration(r)["remote_root"],"files":r["intent"]["private_input_files"],
            "all_file_bytes_verified":True,"before_task_execution":True,
            "exclusive_namespace_required":True,
            **{k:j[k] for k in ("job_id","payload_sha256","endpoint","kernel_id","session_id")}}
    def test_13_exact_attestation_accepted(self):
        r=self.execute();r["outcome"]={"compute_succeeded":True}
        out=self.base/"outputs";out.mkdir(mode=0o700);(out/"artifacts").mkdir(mode=0o700)
        put(out/"artifacts"/"hepta-input-attestation.json",st.canonical(self.attestation(r))+b"\n")
        self.assertEqual(hooks.attest(r,out)["state"],"all_original_bytes_verified_before_task")
    def test_14_foreign_attestation_rejected(self):
        r=self.execute();r["outcome"]={"compute_succeeded":True}
        out=self.base/"outputs";out.mkdir(mode=0o700);(out/"artifacts").mkdir(mode=0o700)
        a=self.attestation(r);a["job_id"]="foreign"
        put(out/"artifacts"/"hepta-input-attestation.json",st.canonical(a)+b"\n")
        with self.assertRaises(st.StageError):hooks.attest(r,out)

    def stage_argv(self):
        return ["fixture","--provision-key","fixture-key","run","input-stage",
            "--job-id","fixture-job","--manifest","/fixture/m.json","--manifest-sha256","0"*64,
            "--router-lease-context","/fixture/context.json",
            "--router-lease-context-sha256","1"*64,"--router-lease-fd","9"]
    def test_15_dispatcher_only_admits_fixed_stage_arguments(self):
        args,field,key=dispatch._parse(self.stage_argv())
        self.assertEqual((args.action,field,key),("run","job_id","fixture-job"))
    def test_16_dispatcher_identity_override_still_refused(self):
        with self.assertRaises(dispatch.DispatchError):
            dispatch._parse(self.stage_argv()+["--profile","/wrong"])
    def test_17_dispatcher_duplicate_stage_flag_refused(self):
        with self.assertRaises(dispatch.DispatchError):
            dispatch._parse(self.stage_argv()+["--manifest","/wrong"])
    def test_18_missing_runtime_bound_fails_closed(self):
        r=self.plan();r["effects"]={"run":{"status":"unknown"}}
        with self.assertRaises(st.StageError):
            hooks.context_for(self.route,r,lambda _:None)

    def test_29_store_roundtrip_envelope_exact_bytes(self):
        r=self.plan();restored=json.loads(st.canonical(r))
        self.assertEqual(hooks.source_bytes(r,self.payload),hooks.source_bytes(restored,self.payload))
        self.assertEqual(hooks.execution_path(restored,self.payload),r["execution_source"]["path"])

class Clock:
    def __init__(self): self.t=0
    def __call__(self): return self.t
    def sleep(self,t): self.t+=t
class FakeChild:
    def __init__(self,clock,exit_at=None,code=0,term_exits=True,kill_exits=True):
        self.clock=clock;self.exit_at=exit_at;self.code=code
        self.term_exits=term_exits;self.kill_exits=kill_exits
        self.returncode=None;self.pid=987654321;self.terms=0;self.kills=0;self.waits=0
    def poll(self):
        if self.exit_at is not None and self.clock()>=self.exit_at:
            self.returncode=self.code
        return self.returncode
    def terminate(self):
        self.terms+=1
        if self.term_exits:self.returncode=-15
    def kill(self):
        self.kills+=1
        if self.kill_exits:self.returncode=-9
    def wait(self,timeout):
        self.waits+=1
        if self.poll() is not None:return self.returncode
        if self.exit_at is not None and self.exit_at-self.clock()<=timeout:
            self.clock.t=self.exit_at;return self.poll()
        self.clock.sleep(timeout)
        if self.poll() is None:raise subprocess.TimeoutExpired("fake",timeout)
        return self.returncode

class OwnerTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix="colab-owner-control-")
        self.base=Path(self.tmp.name).resolve()
        self.clock=Clock();self.calls=[];self.options={}
        py=put(self.base/"python-fixture",b"not an executable; fake Popen only")
        script=put(self.base/"script-fixture",b"# never executed\n")
        self.config={"request_id":"owner-fixture","argv":[py["path"],"-I","-B",script["path"]],
            "cwd":str(self.base),"cpu_id":min(os.sched_getaffinity(0)),
            "python":py,"script":script,"owner_dir":str(self.base/"owner"),
            "source_seal_sha256":"1"*64,"actual_binding_sha256":"2"*64}
    def tearDown(self):self.tmp.cleanup()
    def popen(self,argv,**kwargs):
        self.calls.append((argv,kwargs))
        self.assertFalse(kwargs["start_new_session"])
        self.assertTrue(kwargs["close_fds"])
        if self.options.pop("launch_error",False):raise OSError("fixture")
        if self.options.pop("big_log",False):kwargs["stdout"].write(b"x"*1048577)
        self.child=FakeChild(self.clock,**self.options)
        return self.child
    def run_owner(self):
        return owner.run(self.config,popen=self.popen,clock=self.clock,sleep=self.clock.sleep)
    def test_19_normal_zero_reaped(self):
        self.options={"exit_at":0.1}
        r=self.run_owner()
        self.assertTrue(r["accepted"]);self.assertTrue(r["child_reaped"])
        self.assertEqual(len(self.calls),1)
        self.assertFalse(r["descendant_quiescence_inferred"])
    def test_20_nonzero_reaped_is_failure(self):
        self.options={"exit_at":0.1,"code":7}
        r=self.run_owner()
        self.assertFalse(r["accepted"]);self.assertEqual(r["child_exit_code"],7)
    def test_21_term_at_stop_threshold(self):
        r=self.run_owner()
        self.assertFalse(r["accepted"]);self.assertTrue(r["termination_requested"])
        self.assertLessEqual(r["child_interval_seconds"],114)
        self.assertEqual(self.child.terms,1)
    def test_22_kill_then_actual_wait(self):
        self.options={"term_exits":False}
        r=self.run_owner()
        self.assertTrue(r["kill_requested"]);self.assertTrue(r["child_reaped"])
        self.assertLessEqual(r["child_interval_seconds"],120)
    def test_23_unreaped_has_no_final_log_hash_claim(self):
        self.options={"term_exits":False,"kill_exits":False}
        r=self.run_owner()
        self.assertFalse(r["accepted"]);self.assertFalse(r["child_reaped"])
        self.assertFalse(r["logs_final"])
        self.assertTrue(all("sha256" not in v for v in r["original_logs"]))
        self.assertEqual(len(self.calls),1)
    def test_24_bad_source_identity_zero_launch(self):
        self.config["script"]["sha256"]="0"*64
        r=self.run_owner()
        self.assertFalse(r["launch_attempted"]);self.assertEqual(self.calls,[])
    def test_25_duplicate_claim_zero_second_launch(self):
        self.options={"exit_at":0.1};self.run_owner()
        with self.assertRaises(FileExistsError):self.run_owner()
        self.assertEqual(len(self.calls),1)
    def test_26_launch_error_preserves_one_attempt(self):
        self.options={"launch_error":True}
        r=self.run_owner()
        self.assertTrue(r["launch_attempted"]);self.assertFalse(r["child_started"])
        self.assertFalse(r["accepted"]);self.assertEqual(len(self.calls),1)
    def test_27_large_logs_reject_zero_exit(self):
        self.options={"big_log":True,"exit_at":0.1}
        r=self.run_owner()
        self.assertFalse(r["accepted"]);self.assertEqual(r["reason"],"log_acceptance_limit")
    def test_28_command_path_mismatch_prevents_launch(self):
        self.config["argv"][3]=str(self.base/"different")
        r=self.run_owner()
        self.assertFalse(r["launch_attempted"]);self.assertEqual(self.calls,[])
