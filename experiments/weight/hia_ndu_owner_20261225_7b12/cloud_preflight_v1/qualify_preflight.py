"""Real local journal/SQLite fault qualification; external provider is a fixture."""
from __future__ import annotations
import argparse, ast, copy, hashlib, importlib.util, json, os, shutil, signal, stat
import subprocess, sys, time, types
from pathlib import Path
HERE=Path(__file__).resolve().parent
ACCOUNT="owner@example.test"
ACCOUNT_SHA=hashlib.sha256(("colab:"+ACCOUNT).encode()).hexdigest()
PINS={"authorize_colab.py":"2d4a8013e1645c4c46c646a5e9c941e10ecd9e00cadd265499de74ff18a878a9",
      "resource_profiles.py":"c1ce19614cdf869abb19f77b4bede6c49fb6dffc5a859eb44a6a960065fe97fa"}

def canonical(v):return json.dumps(v,ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def forbidden(*a,**k):raise AssertionError("unqualified external operation")
def load(path,name):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec)
    sys.modules[name]=m;spec.loader.exec_module(m);return m

def modules(patch):
    for name,expected in PINS.items():assert pin((HERE/name).read_bytes())["sha256"]==expected
    resources=load(HERE/"resource_profiles.py","resource_profiles")
    auth=types.ModuleType("authorize_colab");auth.__dict__.update(os=os,stat=stat)
    tree=ast.parse((HERE/"authorize_colab.py").read_text())
    kept=[n for n in tree.body if isinstance(n,(ast.ClassDef,ast.FunctionDef)) and n.name in {"AuthFailure","_open_status_parent"}]
    assert len(kept)==2
    exec(compile(ast.Module(body=kept,type_ignores=[]),str(HERE/"authorize_colab.py"),"exec"),auth.__dict__)
    auth.authorize=forbidden;sys.modules["authorize_colab"]=auth
    adapter=types.ModuleType("hepta_colab");adapter.canonical=canonical
    adapter.Profile=adapter.Ledger=object;adapter.ACTIVE=frozenset()
    adapter.cached_credentials=adapter.cached_account=adapter.read_only_ledger=forbidden
    sys.modules["hepta_colab"]=adapter
    stale=types.ModuleType("stale_bound_contract");stale.ContractError=type("ContractError",(Exception,),{})
    stale.MANAGER_PHASE="__unexercised_stale_fixture__";stale.validate_manager_terminal=stale.original_manager=forbidden
    sys.modules["stale_bound_contract"]=stale
    absent=types.ModuleType("stage_absence_contract");absent.PHASE="__unexercised_absence_fixture__"
    absent.validate_retained=absent.public_retirement=forbidden;sys.modules["stage_absence_contract"]=absent
    failure=types.ModuleType("stage_failure_evidence");failure.ContinuationError=type("ContinuationError",(Exception,),{})
    sys.modules["stage_failure_evidence"]=failure
    for n in ("colab_private_protocol","colab_private_cpu600","colab_private_owned_encoder"):sys.modules[n]=types.ModuleType(n)
    return load(patch/"manage_colab.py","qualified_prospective_manager"),load(patch/"hepta_compute_base.py","qualified_prospective_router"),resources

class FixtureBackend:
    """No SDK, credentials, HTTP or cloud; one durable local fixture call log."""
    def __init__(self,module,directory,mode="happy"):
        self.module,self.directory,self.mode=module,Path(directory),mode
        self.account={"status":"authorized","account_email":ACCOUNT};self.journal=self.key=None
    def log(self,name):
        with (self.directory/"PROVIDER_FIXTURE_CALLS.jsonl").open("ab") as f:
            f.write(canonical({"call":name,"pid":os.getpid()})+b"\n");f.flush();os.fsync(f.fileno())
    def counts(self):
        p=self.directory/"PROVIDER_FIXTURE_CALLS.jsonl"
        rows=[] if not p.exists() else [json.loads(x) for x in p.read_bytes().splitlines()]
        return {n:sum(r["call"]==n for r in rows) for n in ("inventory","assign","assignments","reconcile_assignment")}
    def assignment(self):return types.SimpleNamespace(endpoint="fixture-endpoint",variant="DEFAULT",accelerator="NONE",machine_shape="STANDARD")
    def inventory(self):
        self.log("inventory");r=self.journal.load(self.key)
        assert r["phase"]=="preflight_pending" and r["runtime_submit_attempts"]==0
        if self.mode=="inventory_error":raise RuntimeError("SECRET_SENTINEL https://private.example/?token=never-publish")
        if self.mode=="kill_in_inventory":os.kill(os.getpid(),signal.SIGKILL)
        if self.mode=="concurrent":time.sleep(.25)
        specs=[] if self.mode=="selection_error" else [{"variant":"DEFAULT","accelerator":"NONE","shape":"STANDARD","eligible":True}]
        return {"assignments":{"status":"available","runtimes":[]},"eligibility":{"status":"available","runtime_specs":specs}}
    def assign(self,notebook_hash,spec):
        r=self.journal.load(self.key)
        assert r["phase"]=="allocation_unknown" and r["runtime_submit_attempts"]==1
        assert r["allocation_preflight"]["status"]=="dispatch_intent";self.log("assign")
        if self.mode=="assign_error":raise RuntimeError("SECRET_SENTINEL lost response")
        if self.mode=="assign_refused":raise self.module.AllocationRefused("ALLOCATION_REFUSED_PRECONDITION")
        return self.assignment()
    def assignments(self):
        self.log("assignments")
        return [self.assignment()] if self.counts()["assign"] and self.mode!="assign_refused" else []
    def reconcile_assignment(self,*args):
        self.log("reconcile_assignment")
        return self.assignment() if self.counts()["assign"] and self.mode!="assign_refused" else None

def fixture(m,root,key,mode="happy",prepare=True):
    root=Path(root);root.mkdir(mode=0o700,exist_ok=True);b=FixtureBackend(m,root,mode)
    j=m.Journal(root/"bootstrap");owner=m.Manager(j,b);b.journal,b.key=j,key
    identity=owner.readiness()["allocation_preflight_identity"] if prepare else owner._preflight_identity()
    return owner,b,identity
def create(owner,identity,key):
    return owner.create(key,"cpu","NONE","standard",preflight_owner_sha256=hashlib.sha256(canonical(identity)).hexdigest())
def inject_save(owner,boundary):
    original=owner.journal.save;fired=[False]
    def save(r):
        relevant=((boundary in ("initial_save_before","kill_after_initial") and r["phase"]=="preflight_pending" and len(r["allocation_evidence"]["events"])==1)
                  or (boundary=="kill_after_selected" and r["phase"]=="preflight_ready")
                  or (boundary in ("dispatch_save_before","dispatch_save_after","kill_after_dispatch") and r["phase"]=="allocation_unknown" and r["allocation_preflight"]["status"]=="dispatch_intent"))
        if relevant and not fired[0]:
            fired[0]=True
            if boundary in ("initial_save_before","dispatch_save_before"):raise OSError("SECRET_SENTINEL pre-commit write failure")
            original(r)
            if boundary=="dispatch_save_after":raise OSError("SECRET_SENTINEL post-commit write failure")
            os.kill(os.getpid(),signal.SIGKILL)
        return original(r)
    owner.journal.save=save;return fired

class FixtureLauncher:
    def __init__(self,owner,router):self.owner,self.router,self.calls=owner,router,[]
    def call(self,provider,account,args,timeout=90,**kwargs):
        self.calls.append(list(args));assert provider=="colab" and account=="fixture"
        assert args[:2] in (["manage","account"],["manage","create"],["manage","reconcile"],["manage","inventory"],["manage","readiness"])
        if args[:2]==["manage","account"]:return self.owner.backend.account
        if args[:2]==["manage","readiness"]:return self.owner.readiness()
        if args[:2]==["manage","inventory"]:
            return {"account":self.owner.backend.account,"observed_at":self.router.now(),
                    "assignments":{"status":"available","runtimes":[]},
                    "eligibility":{"status":"available","runtime_specs":[
                        {"variant":"DEFAULT","accelerator":"NONE","shape":"STANDARD","eligible":True}]}}
        key=args[args.index("--key")+1]
        try:
            if args[:2]==["manage","reconcile"]:return self.owner.reconcile(key)
            assert "--preflight-owner-sha256" in args
            return self.owner.create(key,"cpu","NONE","standard",preflight_owner_sha256=args[args.index("--preflight-owner-sha256")+1])
        except Exception as e:raise self.router.RouterError(getattr(e,"code","BOOTSTRAP_OPERATION_FAILED")) from None

def router_fixture(m,directory,identity,key,launcher,*,legacy=False,state="PLANNED"):
    directory.mkdir(mode=0o700,exist_ok=True);router=m.Router(home=directory,state=directory/"router_state",launcher=launcher)
    source=directory/"source.py";source.write_bytes(b"print('fixture only')\n")
    intent={"accelerator":"cpu","artifacts":["result.json"],"timeout":60,"requested_provider":"colab","requested_account":"fixture",
            "source_sha256":hashlib.sha256(source.read_bytes()).hexdigest(),"kaggle_internet":False,"kaggle_private":True}
    r={"schema":"hepta-compute-job-v1","request_id":"fixture-"+key,"provider_request_id":key,"provision_key":key,
       "provider":"colab","account":"fixture","account_identity_sha256":ACCOUNT_SHA,"digest":hashlib.sha256(canonical(intent)).hexdigest(),
       "intent":intent,"source":str(source),"state":state,"lease_until":time.time()+600,"created_at":m.now(),"updated_at":m.now(),
       "receipts":{},"events":[],"effects":{} if state=="PLANNED" else {"allocate":{"status":"unknown","at":m.now()}}}
    if not legacy:r["allocation_preflight_identity"]=identity
    with router.store.connection() as db:
        db.execute("INSERT INTO jobs VALUES (?,?,?,?,?,?,?)",(r["request_id"],r["digest"],"colab","fixture",state,r["lease_until"],canonical(r).decode()))
    return router,r

def child(patch,root,key,mode,boundary,ready_file):
    m,_,_=modules(patch);owner,b,identity=fixture(m,root,key,mode,prepare=False)
    if boundary:inject_save(owner,boundary)
    r=create(owner,identity,key)
    if ready_file:Path(ready_file).write_bytes(canonical({"phase":r["phase"],"counts":b.counts()})+b"\n")

def main(patch,output):
    output.mkdir(mode=0o700,exist_ok=False);m,rm,resources=modules(patch);cases=[];positives=[]
    for mode in ("inventory_error","selection_error"):
        key="future-"+mode.replace("_","-");owner,b,identity=fixture(m,output/mode,key,mode)
        launcher=FixtureLauncher(owner,rm);router,r=router_fixture(rm,output/(mode+"-router"),identity,key,launcher)
        result=router.execute(r["request_id"])
        assert result["state"]=="REJECTED" and result["outcome"]["never_dispatched"] is True
        assert result["outcome"]["resource_released"] is False and b.counts()["assign"]==0 and b.counts()["inventory"]==1
        durable=owner.journal.load(key)
        assert durable["phase"]=="preflight_failed" and b"SECRET_SENTINEL" not in canonical(durable)
        before=b.counts();assert create(owner,identity,key)==m.public_record(owner.journal.load(key));assert b.counts()==before
        calls=copy.deepcopy(launcher.calls);assert router.execute(r["request_id"])["state"]=="REJECTED" and launcher.calls==calls
        positives.append((copy.deepcopy(r),copy.deepcopy(durable),identity,router))
        cases.append({"case":mode,"manager_phase":durable["phase"],"router_state":result["state"],"provider_fixture_counts":b.counts(),
                      "cold_terminal_router_calls":0,"owner_reentry_inventory_calls":0,"sensitive_exception_text_retained":False})
    owner,b,identity=fixture(m,output/"happy","future-happy")
    assert create(owner,identity,"future-happy")["phase"]=="runtime_ready";before=b.counts()
    assert create(owner,identity,"future-happy")["phase"]=="runtime_ready"
    assert b.counts()["assign"]==1 and b.counts()["inventory"]==before["inventory"]
    cases.append({"case":"successful_one_dispatch_and_same_key_observation","provider_fixture_counts":b.counts()})
    for boundary in ("initial_save_before","dispatch_save_before","dispatch_save_after"):
        key="future-"+boundary.replace("_","-");owner,b,identity=fixture(m,output/boundary,key);fired=inject_save(owner,boundary)
        launcher=FixtureLauncher(owner,rm);router,r=router_fixture(rm,output/(boundary+"-router"),identity,key,launcher)
        result=router.execute(r["request_id"]);assert fired[0] and result["state"]=="RECONCILIATION_REQUIRED"
        assert b.counts()["assign"]==0 and "never_dispatched" not in result.get("outcome",{})
        before=b.counts();result=router.execute(r["request_id"])
        assert result["state"]=="RECONCILIATION_REQUIRED" and b.counts()["assign"]==0 and b.counts()["inventory"]==before["inventory"]
        durable=owner.journal.load(key)
        cases.append({"case":boundary,"router_state":result["state"],"durable_phase":None if durable is None else durable["phase"],
                      "durable_runtime_submit_attempts":None if durable is None else durable["runtime_submit_attempts"],
                      "provider_fixture_counts":b.counts(),"invented_absence":False})
    for boundary,mode in (("kill_after_initial","happy"),("","kill_in_inventory"),("kill_after_selected","happy"),("kill_after_dispatch","happy")):
        label=boundary or mode;key="future-"+label.replace("_","-");directory=output/label
        owner,b,identity=fixture(m,directory,key);inode=(owner.journal.root/"bootstrap.lock").stat().st_ino
        command=[sys.executable,"-B",str(Path(__file__).resolve()),"--patch",str(patch),"--child","--root",str(directory),"--key",key,"--mode",mode]
        if boundary:command+=["--boundary",boundary]
        p=subprocess.run(command,capture_output=True,timeout=20);assert p.returncode==-9,(label,p.returncode,p.stderr.decode())
        before=b.counts();replay=create(owner,identity,key)
        assert b.counts()["assign"]==0 and b.counts()["inventory"]==before["inventory"]
        assert (owner.journal.root/"bootstrap.lock").stat().st_ino==inode
        assert replay["phase"] in ("preflight_pending","preflight_ready","allocation_unknown")
        cases.append({"case":label,"exit":-9,"reentry_phase":replay["phase"],"provider_fixture_counts":b.counts(),
                      "same_lock_inode":True,"lock_deleted":False,"replayed_assign":False})
    for mode in ("assign_error","assign_refused"):
        key="future-"+mode.replace("_","-");owner,b,identity=fixture(m,output/mode,key,mode);receipt=create(owner,identity,key)
        assert receipt["runtime_submit_attempts"]==1 and b.counts()["assign"]==1
        assert not m.preflight_not_dispatched_certificate(receipt,identity,key,{"kind":"cpu","accelerator":"NONE","shape":"standard"},resources.contract())
        create(owner,identity,key);assert b.counts()["assign"]==1 and b"SECRET_SENTINEL" not in canonical(owner.journal.load(key))
        cases.append({"case":mode,"initial_phase":receipt["phase"],"runtime_submit_attempts":1,"provider_fixture_counts":b.counts(),"not_dispatched_certificate":False})
    key="future-concurrent";directory=output/"concurrent";owner,b,identity=fixture(m,directory,key);children=[]
    for i in range(2):
        command=[sys.executable,"-B",str(Path(__file__).resolve()),"--patch",str(patch),"--child","--root",str(directory),
                 "--key",key,"--mode","concurrent","--ready-file",str(directory/("child-%d.json"%i))]
        children.append(subprocess.Popen(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE))
    for p in children:
        stdout,stderr=p.communicate(timeout=20);assert p.returncode==0,(p.returncode,stdout.decode(),stderr.decode())
    assert b.counts()["inventory"]==1 and b.counts()["assign"]==1
    assert all(json.loads((directory/("child-%d.json"%i)).read_bytes())["phase"]=="runtime_ready" for i in range(2))
    cases.append({"case":"two_process_same_key_serialized_by_existing_owner_lock","children":2,"provider_fixture_counts":b.counts(),"successful_dispatches":1})
    key="future-cross-owner";first,_,first_id=fixture(m,output/"cross-a",key,"inventory_error");receipt=create(first,first_id,key)
    second,_,second_id=fixture(m,output/"cross-b",key);assert first_id["owner_id"]!=second_id["owner_id"]
    assert not m.preflight_not_dispatched_certificate(receipt,second_id,key,{"kind":"cpu","accelerator":"NONE","shape":"standard"},resources.contract())
    shutil.copyfile(first.journal.root/"provision-owner-v1.json",second.journal.root/"provision-owner-v1.json")
    try:
        second.readiness();raise AssertionError("copied owner accepted")
    except m.BootstrapError as e:assert e.code=="PREFLIGHT_OWNER_IDENTITY_MISMATCH"
    cases.append({"case":"cross_journal_identity_and_copied_owner_file_rejected","physical_journals":2})
    record0,receipt0,identity,router=positives[0]
    record0.update(state="RECONCILIATION_REQUIRED",effects={"allocate":{"status":"unknown"}},receipts={},lease_until=0);record0.pop("outcome",None)
    mutations={
        "no_plan_identity":lambda r,p:r.pop("allocation_preflight_identity"),
        "other_owner":lambda r,p:p["allocation_preflight"]["identity"].update(owner_id="a"*32),
        "other_program":lambda r,p:p["allocation_preflight"]["identity"].update(program_sha256="a"*64),
        "other_account":lambda r,p:p.update(account_identity_sha256="b"*64),
        "other_key":lambda r,p:p.update(key="other"),
        "other_key_digest":lambda r,p:p["allocation_preflight"].update(key_sha256="c"*64),
        "other_intent":lambda r,p:p["allocation_preflight"].update(intent_sha256="d"*64),
        "other_contract":lambda r,p:p["allocation_preflight"].update(resource_contract_sha256="e"*64),
        "extra_effect":lambda r,p:r["effects"].update(bind={"status":"unknown"}),
        "existing_job":lambda r,p:r.update(adapter_job_id="existing"),
        "runtime_one":lambda r,p:p.update(runtime_submit_attempts=1),
        "runtime_bool":lambda r,p:p.update(runtime_submit_attempts=False),
        "release_bool":lambda r,p:p.update(release_submit_attempts=False),
        "release_float":lambda r,p:p.update(release_submit_attempts=0.0),
        "kernel_one":lambda r,p:p.update(kernel_submit_attempts=1),
        "owner_true":lambda r,p:p.update(owned_runtime=True),
        "endpoint":lambda r,p:p.update(endpoint="observed"),
        "profile":lambda r,p:p.update(profile_hash="a"*64),
        "pending":lambda r,p:p["allocation_preflight"].update(status="pending"),
        "missing_first_failure":lambda r,p:p["allocation_evidence"].pop("first_failure"),
        "dispatch_event":lambda r,p:p["allocation_evidence"]["events"].append({"seq":3,"stage":"ASSIGNMENT_POST","phase":"dispatch_intent","at":p["created_at"]}),
        "persistence_failed":lambda r,p:p["allocation_evidence"].update(persistence_failed=True),
        "evidence_program":lambda r,p:p["allocation_evidence"].update(program_sha256="f"*64),
        "extra_private_text":lambda r,p:p["allocation_preflight"].update(message="SECRET_SENTINEL"),
        "prior_dispatch":lambda r,p:r["receipts"].update(allocate={"runtime_submit_attempts":1}),
        "prior_counter_bool":lambda r,p:r["receipts"].update(allocate={"runtime_submit_attempts":False}),
        "prior_counter_float":lambda r,p:r["receipts"].update(allocate={"kernel_submit_attempts":0.0}),
        "prior_ownership":lambda r,p:r["receipts"].update(allocation_origin={"owned_runtime":True}),
        "wrong_started_at":lambda r,p:p.update(created_at="2000-01-01T00:00:00+00:00"),
    }
    save=router.store.save;router.store.save=forbidden
    try:
        for name,change in mutations.items():
            r,p=copy.deepcopy(record0),copy.deepcopy(receipt0);change(r,p);before=canonical(r)
            assert router.retire_preflight_not_dispatched(r,p) is False,name
            assert canonical(r)==before,name
    finally:router.store.save=save
    cases.append({"case":"contradictory_or_unbound_proof_rejected_atomically","mutations":sorted(mutations),"rejections":len(mutations),"router_writes":0})
    key="original-legacy-missing";owner,b,identity=fixture(m,output/"legacy-missing",key);launcher=FixtureLauncher(owner,rm)
    router,r=router_fixture(rm,output/"legacy-router",identity,key,launcher,legacy=True,state="RECONCILIATION_REQUIRED")
    result=router.execute(r["request_id"])
    assert result["state"]=="RECONCILIATION_REQUIRED" and result["observation_error"]=="PROVISIONING_REQUEST_NOT_FOUND"
    assert b.counts()["assign"]==b.counts()["inventory"]==0 and launcher.calls==[["manage","reconcile","--key",key]]
    cases.append({"case":"legacy_missing_record_stays_unknown","state":result["state"],"error":result["observation_error"],
                  "provider_fixture_counts":b.counts(),"new_create_calls":0,"claimed_resource_retirement":False})
    cases.extend(qualify_handoff(m,rm,resources,output))
    result={"schema":"wsp-colab-preflight-fault-qualification-v1","completed":True,"deployed":False,
            "old_live_key_modified":False,"real_provider_calls":0,"live_cloud_ledger_writes":0,"new_scientific_worlds":0,
            "model_forward_calls":0,"weight_updates":0,
            "patched_source_pins":{n:pin((patch/n).read_bytes()) for n in ("manage_colab.py","hepta_compute_base.py")},
            "existing_source_pins":PINS,"cases":cases,
            "scope":"complete patched manager/router; exact existing private path guard; real local fsync/flock journal and SQLite WAL/FULL; external SDK/provider and unrelated stale-bound modules replaced by explicit refusing fixtures",
            "remaining_limits":["no installed release or live cloud owner changed",
                "authentication before Manager and first-journal persistence failures remain unknown without positive evidence",
                "crashed preflight is observed without automatic retry",
                "deployment needs versioned paired control/router manifests; no historical migration"]}
    raw=json.dumps(result,sort_keys=True,indent=2).encode()+b"\n";(output/"RESULT.json").write_bytes(raw)
    print(json.dumps({"completed":True,"cases":len(cases),"mutations":len(mutations),"result":str(output/"RESULT.json"),**pin(raw)}))

def qualify_handoff(m,rm,resources,output):
    cases=[]
    class LostReply(FixtureLauncher):
        def __init__(self,*args):super().__init__(*args);self.failed=False
        def call(self,provider,account,args,**kwargs):
            result=super().call(provider,account,args,**kwargs)
            if args[:2]==["manage","create"] and not self.failed:
                self.failed=True
                raise self.router.RouterError("PROVIDER_RESPONSE_INVALID")
            return result
    for label,launcher_type in (("full_plan_owner_handoff",FixtureLauncher),("lost_terminal_reply_original_owner_reconcile",LostReply)):
        directory=output/label;directory.mkdir(mode=0o700)
        owner,b,identity=fixture(m,directory/"owner","unallocated-before-plan","inventory_error")
        home=directory/"home";home.mkdir(mode=0o700)
        config=home/".config/hepta-colab";config.mkdir(mode=0o700,parents=True)
        (config/"accounts.json").write_bytes(canonical({"accounts":{"fixture":{}},"default_account":"fixture"}))
        source=directory/"source.py";source.write_bytes(b"print('qualification only')\n")
        launcher=launcher_type(owner,rm);router=rm.Router(home=home,state=directory/"router_state",launcher=launcher)
        planned=router.plan(label,source,provider="colab",account="fixture",accelerator="cpu",wall_seconds=60,artifacts=["result.json"])
        assert planned["state"]=="PLANNED" and planned["allocation_preflight_identity"]==identity
        assert planned["evaluation"]["candidates"][0]["allocation_preflight_identity"]==identity
        b.key=planned["provision_key"];result=router.execute(label)
        assert result["state"]=="REJECTED" and result["outcome"]["never_dispatched"] is True and b.counts()["assign"]==0
        receipt=result["receipts"]["allocate"]
        assert m.preflight_not_dispatched_certificate(receipt,identity,b.key,
            {"kind":"cpu","accelerator":"NONE","shape":"standard"},resources.contract())
        if launcher_type is LostReply:
            assert launcher.failed and any(c[:2]==["manage","reconcile"] for c in launcher.calls)
        cases.append({"case":label,"plan_state":"PLANNED","terminal_state":result["state"],"owner_identity_frozen_before_effect":True,
                      "provider_fixture_counts":b.counts(),"exact_original_owner_observed_after_lost_response":launcher_type is LostReply})
        if label=="full_plan_owner_handoff":
            captured_raw=m.public_record(owner.journal.load(b.key))
            original_run=rm.subprocess.run
            def run(argv,**kwargs):
                assert argv[1]=="fixture" and argv[2:4]==["manage","create"]
                return rm.subprocess.CompletedProcess(argv,0,canonical(captured_raw),b"SECRET_SENTINEL private stderr")
            rm.subprocess.run=run
            try:
                captured=rm.Launcher(home).call("colab","fixture",["manage","create","--key",b.key])
            finally:rm.subprocess.run=original_run
            assert captured["adapter_output"]["stderr"]["bytes"]==len(b"SECRET_SENTINEL private stderr")
            safe=rm.safe_receipt(captured)
            assert b"SECRET_SENTINEL" not in canonical(safe) and "account_email" not in safe
            assert m.preflight_not_dispatched_certificate(safe,identity,b.key,
                {"kind":"cpu","accelerator":"NONE","shape":"standard"},resources.contract())
            cases.append({"case":"actual_launcher_typed_projection_preserves_proof_without_sensitive_stderr",
                          "subprocess_fixture_calls":1,"actual_subprocess_calls":0,"exact_certificate_after_projection":True})
    return cases

if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--patch",type=Path,default=HERE/"patch_v1")
    ap.add_argument("--output",type=Path,default=HERE/"qualification_v1");ap.add_argument("--child",action="store_true")
    ap.add_argument("--root",type=Path);ap.add_argument("--key");ap.add_argument("--mode",default="happy")
    ap.add_argument("--boundary",default="");ap.add_argument("--ready-file");a=ap.parse_args();old=os.umask(0o077)
    try:
        if a.child:child(a.patch,a.root,a.key,a.mode,a.boundary,a.ready_file)
        else:main(a.patch,a.output)
    finally:os.umask(old)
