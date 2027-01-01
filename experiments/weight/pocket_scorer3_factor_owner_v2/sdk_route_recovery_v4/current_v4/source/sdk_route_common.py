# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Shared closure and ordinary, task-private HIA service boundary.

This file is source only until its independently admitted phase is dispatched.
It never clears a selector or uses a reference backend for parameter edits.
"""
from __future__ import annotations
import hashlib,importlib,importlib.util,json,os,shutil,stat,sys,time,types
from pathlib import Path
from bound_open_guard import install_bound_open_guard

COMMIT="329f2fa161091262ae6f24bff91256a66047e4f5"
INPUT_SHA="b5c47132632d6005628d2ee559e8cad89ab9c016ba6f0556405cac2954e8cc0a"
OWNER_FREEZE_SHA="55f6db06db81f8d6fecdae30ab538367c62e1a95023680d0475736a94deb7373"
OWNER_REVIEW_SHA="4495f8581d321d262b06e9aa4c800eb705faa3213e572fde4409f2454dcb01bb"
TASKS=Path("/home/qian-qi/HeptaRuntimeTasks")
PHASES={"metadata":(30,20,0),"qualification":(60,45,4),"transactions":(40,30,10)}

def need(value,code):
    if not value:raise ValueError(code)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def wire(value):return (json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
def path_check(value):
    p=Path(value)
    need(p.is_absolute() and p.resolve()==p,"ABSOLUTE_CANONICAL_NO_SYMLINK_PATH")
    return p
def read_exact(d,*,retain=True):
    p=path_check(d["path"])
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    output=[];h=hashlib.sha256();count=0
    try:
        before=os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_size==d["bytes"],"EXACT_REGULAR_FILE_EXTENT")
        while True:
            part=os.read(fd,1024*1024)
            if not part:break
            count+=len(part);need(count<=d["bytes"],"FILE_GREW")
            h.update(part)
            if retain:output.append(part)
        after=os.fstat(fd)
        need((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==
             (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns),
             "INPUT_MUTATED_DURING_READ")
    finally:os.close(fd)
    need(count==d["bytes"] and h.hexdigest()==d["sha256"],"EXACT_INPUT_SHA256")
    return b"".join(output) if retain else None
def describe(path):
    p=path_check(path);s=p.stat();need(stat.S_ISREG(s.st_mode),"REGULAR_FILE")
    h=hashlib.sha256()
    with p.open("rb") as f:
        for b in iter(lambda:f.read(1024*1024),b""):h.update(b)
    return {"path":str(p),"bytes":s.st_size,"sha256":h.hexdigest()}
def create(path,raw):
    p=path_check(path);p.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,"wb",closefd=False) as f:f.write(raw);f.flush();os.fsync(f.fileno())
    finally:os.close(fd)
    parent=os.open(p.parent,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(parent)
    finally:os.close(parent)
    return {"path":str(p),"bytes":len(raw),"sha256":sha(raw)}
def load_module(name,path):
    need(name not in sys.modules,"UNEXPECTED_PRELOADED_RESEARCH_MODULE")
    spec=importlib.util.spec_from_file_location(name,path)
    need(spec is not None and spec.loader is not None,"EXACT_MODULE_SPEC")
    module=importlib.util.module_from_spec(spec);sys.modules[name]=module
    spec.loader.exec_module(module)
    need(Path(module.__file__).resolve()==Path(path),"LOADED_MODULE_PATH")
    return module

class Boundary:
    def __init__(self,config_path,config_sha,admission_path,admission_sha,deadline_ns):
        self.deadline_ns=int(deadline_ns)
        need(self.deadline_ns>time.monotonic_ns(),"ABSOLUTE_ROOT_DEADLINE")
        cd=describe(config_path);need(cd["sha256"]==config_sha,"CONFIG_SHA")
        self.config=json.loads(read_exact(cd));c=self.config
        need(c.get("revision")==4,"PROFILE_FASTPATH_REVISION_FOUR_CONFIG")
        self.phase=c["phase"];need(self.phase in PHASES,"PHASE")
        self.admission_desc=describe(admission_path)
        need(self.admission_desc["sha256"]==admission_sha,"ROOT_ADMISSION_SHA")
        ad=json.loads(read_exact(self.admission_desc))
        need(ad["schema"]=="hepta.pocket768.sdk-root-phase-admission.v1"
             and ad["phase"]==self.phase and ad["run_config_sha256"]==config_sha
             and ad["source_freeze_sha256"]==c["source_freeze"]["sha256"]
             and ad["production_adoption_admitted"] is False,"ROOT_SCOPE_BINDING")
        need(ad["metadata_execution_admitted"] is True
             and ad["scientific_execution_admitted"] is (self.phase!="metadata")
             and ad["maximum_target_native_calls"]==PHASES[self.phase][2],"ROOT_PHASE_SCOPE")
        self.config_descriptor=cd;self.admission=ad
        self.out=path_check(c["output_root"]);need(not self.out.exists(),"NEW_PHASE_OUTPUT_ONLY")
        self.out.mkdir(mode=0o700)
        self.source_root=path_check(c["source_root"]);self.owner_root=path_check(c["owner_root"])
        self.service_root=path_check(c["service_root"])
        self.frozen={};self.read_counts={"closure_files":0,"closure_bytes":0}
        for descriptor in (cd,self.admission_desc,c["source_freeze"],c["compiler_freeze"],c["input_binding"],
                           c["compiler_resource_supplement"]):
            self.add(descriptor)
        need(c["input_binding"]["sha256"]==INPUT_SHA,"ORIGINAL_ACTUAL_INPUT_ENV_BINDING")
        self.binding=json.loads(self.bytes(c["input_binding"]["path"]))
        need(self.binding["source_freeze_sha256"]==OWNER_FREEZE_SHA
             and self.binding["source_review_sha256"]==OWNER_REVIEW_SHA,"REVIEWED_OWNER_BINDING")
        for d in self.binding["copied_outputs"]:
            if d["relative_path"].startswith(("source_bundle/","inputs/")):self.add(d)
        for d in self.binding["runtime_key_files"]:self.add(d)
        own=describe(self.owner_root/"SOURCE_FREEZE.json")
        need(own["sha256"]==OWNER_FREEZE_SHA,"OWNER_SOURCE_FREEZE")
        owner_freeze=json.loads(read_exact(own))
        for d in owner_freeze["files"]:
            self.add({"path":str(self.owner_root/d["path"]),"bytes":d["bytes"],"sha256":d["sha256"]})
        cf=json.loads(self.bytes(c["compiler_freeze"]["path"]))
        need(cf["source_commit"]==COMMIT and cf["source_repository"]=="TrillionniumFoundation/Hepta"
             and cf["selected_files"]==492 and cf["selected_bytes"]==30163227,"FIXED_COMPILER_SOURCE_CLOSURE")
        self.compiler=path_check(cf["compiler_root"]);self.compiler_freeze=cf
        for d in cf["files"]:
            need(path_check(d["absolute_path"])==self.compiler/d["path"],"COMPILER_FILE_ROOT")
            self.add({"path":d["absolute_path"],"bytes":d["bytes"],"sha256":d["sha256"]})
        self.bind_compiler_resources()
        sf=json.loads(self.bytes(c["source_freeze"]["path"]))
        need(sf["schema"]=="hepta.pocket768.sdk-route-source-freeze.v1"
             and sf.get("revision")==4,"ROUTE_SOURCE_FREEZE")
        for d in sf["files"]:
            self.add({"path":str(self.source_root/d["path"]),"bytes":d["bytes"],"sha256":d["sha256"]})
        for key in ("source_review","preflight","qualification_result","qualification_independent_review",
                    "qualification_external_terminal"):
            if key in c:self.add(c[key])
        for group in ("numeric_contracts","candidate_admissions"):
            for d in c.get(group,{}).values():self.add(d)
        self.verify_all()
        review=json.loads(self.bytes(c["source_review"]["path"]))
        need(review["schema"]=="hepta.pocket768.sdk-route-source-review.v1"
             and review["review_pass"] is True
             and review["source_freeze_sha256"]==c["source_freeze"]["sha256"],
             "INDEPENDENT_ROUTE_SOURCE_REVIEW")
        env=self.binding["actual_environment"]
        need(sys.version==env["python"] and sys.executable==env["executable"]
             and sys.byteorder=="little" and os.uname().machine=="x86_64"
             and sys.platform=="linux","ACTUAL_BOUND_PYTHON_PLATFORM")
        need(sys.flags.isolated==1 and sys.dont_write_bytecode,"ISOLATED_NO_PYC_WRITES")
        for name in ("OMP_NUM_THREADS","MKL_NUM_THREADS","OPENBLAS_NUM_THREADS","NUMEXPR_NUM_THREADS"):
            need(os.environ.get(name)=="1","EXPLICIT_SINGLE_THREAD_RUNTIME")
        self.access_audit={"absent_bytecode_probes":0,"unbound_task_refusals":0,"frozen_write_refusals":0}
        self.install_guard()
        create(self.out/"PHASE_INTENT.json",wire({"schema":"hepta.pocket768.sdk-phase-intent.v1",
            "phase":self.phase,"config":cd,"root_admission":self.admission_desc,
            "pid":os.getpid(),"ppid":os.getppid(),"pgid":os.getpgrp(),
            "absolute_success_deadline_ns":str(self.deadline_ns),
            "old_unknown_replayed":False,"target_native_calls_before_phase":0}))
        self.journal_path=self.out/"SDK_CALLS.private.jsonl"
        self.journal=self.journal_path.open("xb");os.fchmod(self.journal.fileno(),0o600)
        self.counts={"service_constructor_attempts":0,"service_constructor_completed":0,
            "compile_entries":0,"native_runner_entries":0,"reference_runner_entries":0,
            "sdk_acquire_attempts":0,"sdk_acquire_completed":0,
            "sdk_release_attempts":0,"sdk_release_completed":0,
            "target_native_confirmed_calls":0,"new_training_steps":0,"new_head_calls":0}
        self.unknown=False

    def due(self,reserve=0):
        need(time.monotonic_ns()<self.deadline_ns-int(reserve*1e9),"ABSOLUTE_PHASE_DEADLINE")
    def add(self,d):
        p=str(path_check(d["path"]));row={"path":p,"bytes":d["bytes"],"sha256":d["sha256"]}
        need(type(row["bytes"]) is int and row["bytes"]>=0,"INPUT_DESCRIPTOR")
        if p in self.frozen:need(self.frozen[p]==row,"CONFLICTING_INPUT_DESCRIPTOR")
        else:self.frozen[p]=row
    def bytes(self,p):return read_exact(self.frozen[str(path_check(p))])
    def verify_all(self):
        for d in self.frozen.values():
            self.due();read_exact(d,retain=False)
            self.read_counts["closure_files"]+=1;self.read_counts["closure_bytes"]+=d["bytes"]
    def bind_compiler_resources(self):
        """Append the original checkout marker; preserve all 492 prior bindings."""
        c=self.config;sd=c["compiler_resource_supplement"]
        need(path_check(sd["path"])==self.source_root/"COMPILER_RESOURCE_SUPPLEMENT.json"
             and sd["bytes"]==64045 and sd["sha256"]=="52874888062453912b66378f78dcf7616e5902632a72d2ccae0be86999849c33",
             "FIXED_RESOURCE_SUPPLEMENT_INPUT")
        r=json.loads(self.bytes(sd["path"]))
        need(r["schema"]=="hepta.hia.source-checkout-resource-supplement.v1"
             and r["source_repository"]=="TrillionniumFoundation/Hepta"
             and r["source_commit"]==COMMIT and path_check(r["compiler_root"])==self.compiler,
             "ORIGINAL_SDK_RESOURCE_SOURCE_IDENTITY")
        need(r["original_compiler_freeze"]==c["compiler_freeze"]
             and c["compiler_freeze"]["sha256"]=="f5393ea9b18305606dde82af70cbd2310ddebb7edc012df7ae95c971b11e2aee"
             and r["original_selected_files"]==492 and r["original_selected_bytes"]==30163227,
             "ORIGINAL_492_FREEZE_UNCHANGED")
        required=r["required_resources"]
        need(r["required_resources_count"]==198 and len(required)==198
             and len({d["path"] for d in required})==198
             and r["required_resources_missing_from_original_freeze"]==[],
             "COMPLETE_198_RESOURCE_INVENTORY")
        for d in required:
            self.due()
            rel=Path(d["path"])
            need(not rel.is_absolute() and ".." not in rel.parts
                 and rel.as_posix()==d["path"],"FLAT_CANONICAL_RESOURCE_RELATIVE_PATH")
            p=str(self.compiler/rel)
            need(self.frozen.get(p)=={"path":p,"bytes":d["bytes"],"sha256":d["sha256"]},
                 "RESOURCE_ALREADY_BOUND_BY_ORIGINAL_492_FREEZE")
        for d in r["source_rule_bindings"]:
            p=str(self.compiler/d["path"])
            need(self.frozen.get(p)=={"path":p,"bytes":d["bytes"],"sha256":d["sha256"]},
                 "ORIGINAL_RESOURCE_RULE_SOURCE_BOUND")
        marker=r["marker"]
        need(path_check(marker["path"])==self.compiler/"pyproject.toml"
             and marker["bytes"]==426
             and marker["sha256"]=="97b48ef4d10f96bab48f1149d8f4093e4080c4bfb9cb361a9e4951bbbf54eb0e"
             and marker["git_blob_sha"]=="ca913dcef0c60ef1b3d27447e25f732e4dcd517f",
             "ORIGINAL_PYPROJECT_MARKER_ONLY")
        self.add(marker)
        need(r["branch"]=="SOURCE_CHECKOUT_SELECTED_BY_ORIGINAL_REGULAR_PYPROJECT"
             and r["expected_catalog_path"]==str(self.compiler/"docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json")
             and r["packaged_fallback_allowed"] is False
             and r["empty_or_synthetic_marker_allowed"] is False,
             "EXPLICIT_ORIGINAL_CHECKOUT_RESOURCE_BRANCH")
        self.resource_supplement=r
        self.resource_resolution=None

    def install_guard(self):
        install_bound_open_guard(self,TASKS)
    def record(self,event):
        self.journal.write((json.dumps(event,sort_keys=True,allow_nan=False)+"\n").encode());self.journal.flush();os.fsync(self.journal.fileno())
    def activate_import_paths(self):
        for p in (self.compiler,self.compiler/"tools",self.owner_root/"source",
                  self.owner_root/"upstream_runtime",self.owner_root/"upstream_pocket"/"bridge"):
            sys.path.insert(0,str(p))
        need("hepta" not in sys.modules and "torch" not in sys.modules,"NO_PRELOADED_EXECUTION_IMPLEMENTATION")
    def ordinary_selectors(self):
        specs=(("hia_compiler_producer","selected_compiler_producer"),
               ("hia_scalar_call_execution_scope","selected_scalar_call_execution"),
               ("hia_hosted_scalar_producer","selected_hosted_scalar_producer"),
               ("hia_typed_workspace_producer","selected_typed_workspace_producer"),
               ("hia_complete_pipeline_producer","selected_complete_pipeline_producer"),
               ("hia_candidate_budget_native","selected_candidate_budget"),
               ("hia_slot_ledger_native","selected_slot_ledger"),
               ("hia_slot_result_native","selected_slot_result"))
        observed={}
        # Observe and reject; never modify environment or scope selectors.
        manifests=sorted(k for k,v in os.environ.items()
                         if k.startswith("HEPTA_HIA_") and k.endswith("_MANIFEST") and v)
        need(not manifests,"NO_INHERITED_NATIVE_HELPER_JOURNAL_OR_RESOURCE_MANIFEST")
        for module,name in specs:
            m=importlib.import_module("hepta."+module)
            observed[name]=getattr(m,name)() is None
        need(all(observed.values()),"ORDINARY_DIRECT_SELECTOR_REQUIRED_NO_OVERRIDE")
        from hepta.hia_native_helpers import native_helpers_identity,_selectors
        need(_selectors()=={} and native_helpers_identity()=={},"NO_SELECTED_NATIVE_HELPERS")
        return observed
    def make_service(self,*,fresh):
        self.due()
        self.selectors=self.ordinary_selectors()
        from hepta.hia_agent_service import HIAAgentService
        from hepta.hia_agent_contract import CATALOG_PATH,ROOT as SDK_ROOT
        need(SDK_ROOT==self.compiler
             and CATALOG_PATH==self.compiler/"docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json",
             "ACTUAL_ORIGINAL_SOURCE_CHECKOUT_RESOURCE_RESOLUTION")
        self.resource_resolution={"mode":"SOURCE_CHECKOUT",
            "catalog_path":str(CATALOG_PATH),"compiler_resource_supplement":self.config["compiler_resource_supplement"],
            "original_marker":self.resource_supplement["marker"],
            "fixed_resources_already_in_original_492":198,"SDK_source_modified":False}
        if fresh:need(not self.service_root.exists(),"FRESH_PRIVATE_SERVICE_STORE")
        else:need(self.service_root.is_dir(),"EXACT_RETAINED_PRIVATE_SERVICE_STORE")
        self.counts["service_constructor_attempts"]+=1
        service=HIAAgentService(self.service_root,artifact_roots=(self.owner_root,))
        self.counts["service_constructor_completed"]+=1
        self.service=service;self.service_closed=False
        need(service.producer is None and service.hosted_scalar is None
             and service.typed_workspace is None and service.complete_pipeline_source is None
             and service.scalar_call_execution is None and service._slot_result is None
             and service._candidate_budget is None and service._slot_ledger is None,
             "REAL_DEFAULT_SERVICE_NO_NATIVE_CONTROL_SELECTOR")
        service._reject_hosted_execution()
        need(service._scalar_delivery() is False and service._checked_execution() is False,
             "ORDINARY_DIRECT_NOT_INSTALLED_SELFHOST_EXECUTION")
        return service
    def linker(self):
        resolved=shutil.which("ld");need(resolved is not None,"EXISTING_GNU_LD_REQUIRED")
        # Actual compile_program_machine verifies GNU ld identity again.
        return describe(Path(resolved).resolve())
    def installation(self):
        service=self.service
        raw_profiles={k:service.store.get(v)[0] for k,v in service.profile_artifacts.items()}
        profiles={k:json.loads(raw) for k,raw in raw_profiles.items()}
        need(profiles["compiler"]["backend"]=="hia-direct"
             and profiles["backend"]["self_hosted"] is False
             and "hepta.hia.program.v9" in profiles["backend"]["core_schemas"]
             and profiles["backend"]["shared_linker"]=="GNU ld only","ACTUAL_ORDINARY_DIRECT_PROFILE")
        return {"implementation":service.identities,"profile_selectors":service.profiles,
                "profile_refs":service.profile_artifacts,
                "profile_bodies":profiles,"profile_raw_sha256":{k:sha(v) for k,v in raw_profiles.items()},
                "selectors_none":self.selectors,
                "linker":self.linker(),"compiler_source_freeze":self.config["compiler_freeze"],
                "original_input_environment_binding":self.config["input_binding"],
                "resource_resolution":self.resource_resolution}
    def compare_preflight(self):
        p=json.loads(self.bytes(self.config["preflight"]["path"]))
        need(p["status"]=="completed_source_environment_metadata"
             and p["compiler_calls"]==p["target_native_calls"]==p["lease_acquisitions"]==0,
             "TRUE_METADATA_ONLY_PREFLIGHT")
        need(stable_installation(p["installation"])==stable_installation(self.installation()),
             "ACTUAL_SDK_INSTALLATION_PROFILE_AND_LINKER")
    def profile(self,frame,event,arg):
        if event!="call":return
        fn=frame.f_code.co_name
        if fn not in ("_compile","run_native_batch"):return
        file=Path(frame.f_code.co_filename)
        if file==self.compiler/"hepta"/"hia_agent_service.py" and fn=="_compile":
            self.counts["compile_entries"]+=1
            need(self.phase=="qualification" and self.counts["compile_entries"]<=4,"COMPILER_PHASE_CALL_CAP")
        if file==self.compiler/"hepta"/"hia_agent_runner.py" and fn=="run_native_batch":
            key="reference_runner_entries" if frame.f_locals.get("_mode")=="reference" else "native_runner_entries"
            self.counts[key]+=1
            limit=4 if key=="reference_runner_entries" and self.phase=="qualification" else (
                PHASES[self.phase][2] if key=="native_runner_entries" else 0)
            need(self.counts[key]<=limit,"EXACT_RUNNER_ENTRY_CAP")
    def acquire(self,slot):
        self.due(3);self.record({"event":"ACQUIRE_INTENT","slot":slot})
        self.counts["sdk_acquire_attempts"]+=1
        lease=self.service.acquire_slot(slot);self.counts["sdk_acquire_completed"]+=1
        self.record({"event":"ACQUIRE_RETURN","lease":lease});return lease
    def release(self,lease):
        self.due();self.record({"event":"RELEASE_INTENT","lease":lease})
        self.counts["sdk_release_attempts"]+=1
        result=self.service.release_slot(lease);self.counts["sdk_release_completed"]+=1
        need(result["released"] is True,"REAL_LEASE_RELEASE")
        self.record({"event":"RELEASE_RETURN","lease":lease,"result":result});return result
    def close_service(self):
        if hasattr(self,"service") and not getattr(self,"service_closed",False):
            try:self.service.close()
            finally:self.service_closed=True
    def close(self):
        self.close_service()
        self.journal.flush();os.fsync(self.journal.fileno());self.journal.close()

def stable_installation(value):
    # Fresh stores issue independent UUID artifact refs; preserve them in each
    # report but compare actual stable profile bytes and implementation identity.
    result=dict(value);result.pop("profile_refs",None)
    return result

class StrictRecordedClient:
    """Use original unconditional service input/output validation; no patched API."""
    def __init__(self,boundary):self.b=boundary
    def result(self,tool,arguments):
        self.b.due()
        frozen=json.loads(json.dumps(arguments,allow_nan=False))
        self.b.record({"event":"TOOL_INTENT","tool":tool,"arguments":frozen})
        answer=self.b.service.call(tool,frozen)
        self.b.record({"event":"TOOL_RETURN","tool":tool,"answer":answer})
        need(type(answer) is dict and answer.get("status")=="completed","REAL_SERVICE_REJECTED_"+tool)
        return answer["result"]
