# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Separate fixed public-fixture qualification; never model or old-SDK replay."""
from __future__ import annotations
import hashlib,importlib,importlib.util,json,os,shutil,stat,sys,time
from pathlib import Path
from bound_open_guard import install_bound_open_guard

COMMIT="329f2fa161091262ae6f24bff91256a66047e4f5"
COMPILER_FREEZE_SHA="f5393ea9b18305606dde82af70cbd2310ddebb7edc012df7ae95c971b11e2aee"
RESOURCE_SHA="52874888062453912b66378f78dcf7616e5902632a72d2ccae0be86999849c33"
RUNTIME_BASIS_SHA="b5c47132632d6005628d2ee559e8cad89ab9c016ba6f0556405cac2954e8cc0a"
LINKER={"path":"/usr/bin/x86_64-linux-gnu-ld.bfd","bytes":1890472,
        "sha256":"0dcc0b9181fe2263dc83173d516728c3894eab796e32c498539dcb778ecfe6ad"}
TASKS=Path("/home/qian-qi/HeptaRuntimeTasks")
PHASES={"metadata":{"wall":45,"cpu":35,"native":0,"vm":0,"compile":0},
        "qualification":{"wall":240,"cpu":220,"native":180,"vm":180,"compile":4}}
JOURNAL_CAP=32*1024*1024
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


def relative(value):
    need(type(value) is str and value and "\\" not in value,"RELATIVE_SOURCE_STRING")
    p=Path(value)
    need(not p.is_absolute() and ".." not in p.parts and p.as_posix()==value,
         "EXACT_CANONICAL_RELATIVE_SOURCE")
    return p

class Boundary:
    def __init__(self,config_path,config_sha,admission_path,admission_sha,deadline_ns):
        self.deadline_ns=int(deadline_ns)
        need(time.monotonic_ns()<self.deadline_ns,"ROOT_ABSOLUTE_DEADLINE")
        self.config_descriptor=describe(config_path)
        need(self.config_descriptor["sha256"]==config_sha,"CONFIG_SHA")
        self.config=json.loads(read_exact(self.config_descriptor));c=self.config
        need(c.get("schema")=="hepta.future-exact-norm.sdk-run-config.v1"
             and type(c.get("revision")) is int and c["revision"]==1,"NEW_CONFIG_SCHEMA")
        self.phase=c["phase"];need(self.phase in PHASES,"FIXED_PHASE")
        self.phase_limits=PHASES[self.phase]
        self.admission_descriptor=describe(admission_path)
        need(self.admission_descriptor["sha256"]==admission_sha,"ROOT_ADMISSION_SHA")
        self.admission=json.loads(read_exact(self.admission_descriptor));a=self.admission
        need(a.get("schema")=="hepta.future-exact-norm.sdk-root-admission.v1"
             and a["phase"]==self.phase and a["run_config_sha256"]==config_sha
             and a["source_freeze_sha256"]==c["source_freeze"]["sha256"]
             and a["metadata_execution_admitted"] is True
             and a["scientific_execution_admitted"] is (self.phase=="qualification")
             and type(a["maximum_target_native_calls"]) is int
             and a["maximum_target_native_calls"]==self.phase_limits["native"]
             and type(a["maximum_VM_cases"]) is int
             and a["maximum_VM_cases"]==self.phase_limits["vm"]
             and a["model_array_access_admitted"] is False
             and a["production_adoption_admitted"] is False
             and a["historical_runs_may_be_replayed"] is False,"NEW_ROOT_SCOPE_ONLY")
        self.source_root=path_check(c["source_root"])
        self.run_root=path_check(c["run_root"])
        need(self.source_root.is_relative_to(TASKS) and self.run_root.is_relative_to(TASKS)
             and not self.run_root.is_relative_to(self.source_root),"SEPARATE_CONFIGURED_TASK_ROOTS")
        self.out=self.run_root/"phase"
        self.service_root=self.out/"sdk_store"
        need(self.run_root.is_dir() and not self.out.exists(),"EXTERNAL_OWNER_CREATED_ONLY_RUN_ROOT")
        self.out.mkdir(mode=0o700)
        self.frozen={};self.read_counts={"closure_files":0,"closure_bytes":0}
        for d in (self.config_descriptor,self.admission_descriptor,c["source_freeze"],
                  c["source_review"],c["compiler_freeze"],c["runtime_basis"],
                  c["compiler_resource_supplement"]):
            self.add(d)
        sf=json.loads(self.bytes(c["source_freeze"]["path"]))
        need(sf.get("schema")=="hepta.future-exact-norm.sdk-source-freeze.v1"
             and sf["scope"]=="FIXED_90_PUBLIC_FIXTURES_ONLY"
             and sf["SDK_commit"]==COMMIT,"NEW_SOURCE_FREEZE")
        need(type(sf["files"]) is list and 1<=len(sf["files"])<=128,"BOUNDED_SOURCE_LIST")
        for d in sf["files"]:
            self.add({"path":str(self.source_root/relative(d["path"])),
                      "bytes":d["bytes"],"sha256":d["sha256"]})
        need(len({d["path"] for d in sf["files"]})==len(sf["files"]),"UNIQUE_SOURCE_PATHS")
        need(str(Path(__file__).resolve()) in self.frozen,"THIS_COMMON_SOURCE_BOUND")
        review=json.loads(self.bytes(c["source_review"]["path"]))
        need(review.get("schema")=="hepta.future-exact-norm.sdk-source-review.v1"
             and review["review_pass"] is True
             and review["source_freeze_sha256"]==c["source_freeze"]["sha256"],
             "INDEPENDENT_SOURCE_REVIEW_BOUND")

        need(c["runtime_basis"]["sha256"]==RUNTIME_BASIS_SHA,"SAVED_V4_RUNTIME_BASIS_ONLY")
        basis=json.loads(self.bytes(c["runtime_basis"]["path"]))
        # Deliberately do not visit copied_outputs/inputs/arrays from this record.
        runtime=basis["runtime_key_files"]
        need(type(runtime) is list and len(runtime)==92,"EXACT_SAVED_92_KEY_FILES")
        for d in runtime:
            need(Path(d["path"]).suffix.lower() not in
                 (".npz",".npy",".safetensors",".jsonl",".csv"),"NO_ARRAY_DATA_INPUT")
            self.add(d)
        self.environment=basis["actual_environment"]
        need(sys.version==self.environment["python"]
             and sys.executable==self.environment["executable"]
             and sys.flags.isolated==1 and sys.flags.optimize==0
             and sys.dont_write_bytecode and sys.byteorder=="little"
             and sys.platform=="linux" and os.uname().machine=="x86_64",
             "BOUND_FRESH_INTERPRETER_PLATFORM")
        for key in ("OMP_NUM_THREADS","MKL_NUM_THREADS","OPENBLAS_NUM_THREADS","NUMEXPR_NUM_THREADS"):
            need(os.environ.get(key)=="1","EXPLICIT_SINGLE_THREAD_ENVIRONMENT")
        self.add(LINKER)
        cf=json.loads(self.bytes(c["compiler_freeze"]["path"]))
        need(c["compiler_freeze"]["sha256"]==COMPILER_FREEZE_SHA
             and cf["source_commit"]==COMMIT
             and cf["source_repository"]=="TrillionniumFoundation/Hepta"
             and cf["selected_files"]==492 and cf["selected_bytes"]==30163227,
             "UNCHANGED_ORIGINAL_COMPILER_492_FREEZE")
        self.compiler=path_check(cf["compiler_root"]);self.compiler_freeze=cf
        for d in cf["files"]:
            need(path_check(d["absolute_path"])==self.compiler/relative(d["path"]),
                 "ORIGINAL_COMPILER_PATH")
            self.add({"path":d["absolute_path"],"bytes":d["bytes"],"sha256":d["sha256"]})
        self.bind_compiler_resources()
        if self.phase=="qualification":
            self.add(c["preflight"])
            p=json.loads(self.bytes(c["preflight"]["path"]))
            need(p.get("schema")=="hepta.future-exact-norm.sdk-metadata-result.v1"
                 and p["status"]=="completed_source_environment_metadata"
                 and p["source_freeze_sha256"]==c["source_freeze"]["sha256"]
                 and p["counts_finalized"] is True
                 and p["actual_route_counts"]["compile_entries"]==0
                 and p["actual_route_counts"]["native_runner_entries"]==0
                 and p["actual_route_counts"]["reference_runner_entries"]==0,
                 "ACTUAL_NEW_ZERO_TARGET_PREFLIGHT")
            self.preflight=p
        self.verify_all()
        self.access_audit={"absent_bytecode_probes":0,"unbound_task_refusals":0,"frozen_write_refusals":0}
        install_bound_open_guard(self,TASKS)
        self.counts={
          "service_constructor_attempts":0,"service_constructor_completed":0,
          "compile_entries":0,"compile_returned_tuples":0,
          "native_runner_entries":0,"reference_runner_entries":0,
          "native_planned_cases_at_entry":0,"VM_planned_cases_at_entry":0,
          "native_runner_terminal_returns":0,"reference_runner_terminal_returns":0,
          "native_calls_reported":0,"VM_cases_reported":0,
          "native_full_success_cases":0,"VM_full_success_cases":0,
          "sdk_acquire_attempts":0,"sdk_acquire_completed":0,
          "sdk_release_attempts":0,"sdk_release_completed":0,
          "fixture_records_loaded":0,"fixture_input_bytes_decoded":0,
          "fixture_initial_output_bytes_decoded":0,"fixture_expected_output_bytes_decoded":0,
          "workload_serializations":0,"canonical_workload_serializations":0,
           "workload_path_artifact_attempts":0,"workload_path_artifact_returns":0,
           "workload_path_artifacts_verified":0,"modules_completed":0,
          "new_model_calls":0,"new_fits":0,"new_training_steps":0,
          "new_statistical_samples":0,"new_seed_selection":0}
        self.active_frames={};self.active_subject=None
        self.unknown=False
        self.journal_path=self.out/"SDK_CALLS.private.jsonl"
        self.journal=self.journal_path.open("xb");os.fchmod(self.journal.fileno(),0o600)
        self.journal_bytes=0
        create(self.out/"PHASE_INTENT.json",wire({
          "schema":"hepta.future-exact-norm.sdk-phase-intent.v1",
          "phase":self.phase,"config":self.config_descriptor,
          "root_admission":self.admission_descriptor,"pid":os.getpid(),"pgid":os.getpgrp(),
          "success_deadline_ns":str(self.deadline_ns),
          "fixed_fixtures":90,"historical_4_or_10_replayed":False,
          "future_582_full_tensor_step_admitted":False,
          "public_fixture_inputs_only":True,"automatic_retry":False}))

    def due(self,reserve=0):
        need(time.monotonic_ns()<self.deadline_ns-int(reserve*1_000_000_000),"ABSOLUTE_PHASE_DEADLINE")
    def add(self,d):
        need(type(d) is dict and type(d.get("bytes")) is int and 0<=d["bytes"]<=4*1024*1024*1024
             and type(d.get("sha256")) is str and len(d["sha256"])==64
             and all(x in "0123456789abcdef" for x in d["sha256"]),"TYPED_FILE_DESCRIPTOR")
        p=str(path_check(d["path"]));r={"path":p,"bytes":d["bytes"],"sha256":d["sha256"]}
        if p in self.frozen:need(self.frozen[p]==r,"CONFLICTING_DESCRIPTOR")
        else:self.frozen[p]=r
    def bytes(self,p):return read_exact(self.frozen[str(path_check(p))])
    def verify_all(self):
        for d in self.frozen.values():
            self.due();read_exact(d,retain=False)
            self.read_counts["closure_files"]+=1;self.read_counts["closure_bytes"]+=d["bytes"]
    def bind_compiler_resources(self):
        c=self.config;sd=c["compiler_resource_supplement"]
        need(sd["bytes"]==64045 and sd["sha256"]==RESOURCE_SHA,"UNCHANGED_198_RESOURCE_SUPPLEMENT")
        r=json.loads(self.bytes(sd["path"]))
        need(r["schema"]=="hepta.hia.source-checkout-resource-supplement.v1"
             and r["source_repository"]=="TrillionniumFoundation/Hepta"
             and r["source_commit"]==COMMIT and path_check(r["compiler_root"])==self.compiler
             and r["original_compiler_freeze"]==c["compiler_freeze"]
             and r["original_selected_files"]==492 and r["original_selected_bytes"]==30163227,
             "ORIGINAL_RESOURCE_CHECKOUT_IDENTITY")
        need(r["required_resources_count"]==198 and len(r["required_resources"])==198
             and len({d["path"] for d in r["required_resources"]})==198
             and r["required_resources_missing_from_original_freeze"]==[],
             "ORIGINAL_198_ALL_ALREADY_FROZEN")
        for d in r["required_resources"]+r["source_rule_bindings"]:
            p=str(self.compiler/relative(d["path"]))
            need(self.frozen.get(p)=={"path":p,"bytes":d["bytes"],"sha256":d["sha256"]},
                 "RESOURCE_IDENTITY_ALREADY_IN_492")
        marker=r["marker"]
        need(path_check(marker["path"])==self.compiler/"pyproject.toml"
             and marker["bytes"]==426
             and marker["sha256"]=="97b48ef4d10f96bab48f1149d8f4093e4080c4bfb9cb361a9e4951bbbf54eb0e"
             and marker["git_blob_sha"]=="ca913dcef0c60ef1b3d27447e25f732e4dcd517f",
             "ORIGINAL_REGULAR_PYPROJECT_MARKER")
        self.add(marker)
        need(r["branch"]=="SOURCE_CHECKOUT_SELECTED_BY_ORIGINAL_REGULAR_PYPROJECT"
             and r["expected_catalog_path"]==str(self.compiler/"docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json")
             and r["packaged_fallback_allowed"] is False
             and r["empty_or_synthetic_marker_allowed"] is False,
             "NO_FALLBACK_OR_SYNTHETIC_MARKER")
        self.resource_supplement=r;self.resource_resolution=None
    def record(self,event):
        raw=(json.dumps(event,sort_keys=True,allow_nan=False)+"\n").encode()
        need(self.journal_bytes+len(raw)<=JOURNAL_CAP,"BOUNDED_PRIVATE_JOURNAL")
        self.journal.write(raw);self.journal.flush();os.fsync(self.journal.fileno())
        self.journal_bytes+=len(raw)
    def activate_import_paths(self):
        need("hepta" not in sys.modules and "torch" not in sys.modules and "numpy" not in sys.modules,
             "NO_PRELOADED_SDK_OR_MODEL_RUNTIME")
        for p in (self.compiler,self.compiler/"tools"):
            sys.path.insert(0,str(p))
    def ordinary_selectors(self):
        specs=(("hia_compiler_producer","selected_compiler_producer"),
               ("hia_scalar_call_execution_scope","selected_scalar_call_execution"),
               ("hia_hosted_scalar_producer","selected_hosted_scalar_producer"),
               ("hia_typed_workspace_producer","selected_typed_workspace_producer"),
               ("hia_complete_pipeline_producer","selected_complete_pipeline_producer"),
               ("hia_candidate_budget_native","selected_candidate_budget"),
               ("hia_slot_ledger_native","selected_slot_ledger"),
               ("hia_slot_result_native","selected_slot_result"))
        need(not [k for k,v in os.environ.items()
                  if k.startswith("HEPTA_HIA_") and k.endswith("_MANIFEST") and v],
             "NO_INHERITED_SELECTED_NATIVE_MANIFEST")
        observed={}
        for module,name in specs:
            observed[name]=getattr(importlib.import_module("hepta."+module),name)() is None
        from hepta.hia_native_helpers import native_helpers_identity,_selectors
        need(all(observed.values()) and _selectors()=={} and native_helpers_identity()=={},
             "OBSERVE_AND_REJECT_NONDEFAULT_SELECTOR_NEVER_CLEAR")
        return observed
    def make_service(self):
        self.due();self.selectors=self.ordinary_selectors()
        from hepta.hia_agent_service import HIAAgentService
        from hepta.hia_agent_contract import ROOT as SDK_ROOT,CATALOG_PATH
        need(SDK_ROOT==self.compiler
             and CATALOG_PATH==self.compiler/"docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json",
             "ORIGINAL_SOURCE_RESOURCE_RESOLUTION")
        self.resource_resolution={"mode":"SOURCE_CHECKOUT",
            "catalog_path":str(CATALOG_PATH),"compiler_resource_supplement":self.config["compiler_resource_supplement"],
            "original_marker":self.resource_supplement["marker"],"fixed_resources_already_in_original_492":198,
            "SDK_source_modified":False}
        need(not self.service_root.exists(),"FRESH_ISOLATED_STORE_NO_REPLAY")
        self.counts["service_constructor_attempts"]+=1
        s=HIAAgentService(self.service_root,artifact_roots=(self.source_root,))
        self.counts["service_constructor_completed"]+=1
        self.service=s;self.service_closed=False
        need(s.producer is None and s.hosted_scalar is None and s.typed_workspace is None
             and s.complete_pipeline_source is None and s.scalar_call_execution is None
             and s._slot_result is None and s._candidate_budget is None and s._slot_ledger is None,
             "ORIGINAL_ORDINARY_DIRECT_SERVICE")
        s._reject_hosted_execution()
        need(s._scalar_delivery() is False and s._checked_execution() is False,"NO_INSTALLED_SERVICE_FALLBACK")
        return s
    def installation(self):
        s=self.service;raw={k:s.store.get(v)[0] for k,v in s.profile_artifacts.items()}
        profiles={k:json.loads(v) for k,v in raw.items()}
        need(profiles["compiler"]["backend"]=="hia-direct"
             and profiles["backend"]["self_hosted"] is False
             and "hepta.hia.program.v9" in profiles["backend"]["core_schemas"]
             and profiles["backend"]["shared_linker"]=="GNU ld only","ACTUAL_DIRECT_PROFILE")
        ld=shutil.which("ld");need(ld is not None,"EXISTING_LINKER")
        linker=describe(Path(ld).resolve())
        need(linker==LINKER,"EXACT_PREVIOUSLY_OBSERVED_LD_RECHECKED")
        return {"implementation":s.identities,"profile_selectors":s.profiles,
          "profile_refs":s.profile_artifacts,"profile_bodies":profiles,
          "profile_raw_sha256":{k:sha(v) for k,v in raw.items()},
          "selectors_none":self.selectors,"linker":linker,
          "compiler_source_freeze":self.config["compiler_freeze"],
          "runtime_basis":self.config["runtime_basis"],
          "runtime_basis_scope":"92 key files plus separately bound GNU ld; not full runtime image",
          "full_runtime_image_byte_identity_claimed":False,
          "resource_resolution":self.resource_resolution}
    def compare_preflight(self):
        need(stable_installation(self.preflight["installation"])==stable_installation(self.installation()),
             "ACTUAL_INSTALLATION_PROFILE_SOURCE_LD_MATCH_NEW_METADATA")
    def profile(self,frame,event,arg):
        # Preserve successful v4 fast path: inspect no paths for unrelated calls.
        if event not in ("call","return"):return
        fn=frame.f_code.co_name
        if fn not in ("_compile","run_native_batch"):return
        file=Path(frame.f_code.co_filename)
        compile_call=file==self.compiler/"hepta"/"hia_agent_service.py" and fn=="_compile"
        runner_call=file==self.compiler/"hepta"/"hia_agent_runner.py" and fn=="run_native_batch"
        if not compile_call and not runner_call:return
        key=id(frame)
        if event=="call":
            if compile_call:
                self.counts["compile_entries"]+=1
                need(self.phase=="qualification" and self.counts["compile_entries"]<=4,
                     "FIXED_FOUR_COMPILE_ENTRY_CAP")
                self.active_frames[key]={"kind":"compile"}
                self.record({"event":"COMPILE_ENTRY","ordinal":self.counts["compile_entries"]})
                return
            mode=frame.f_locals.get("_mode","native")
            need(mode in ("reference","native") and self.phase=="qualification",
                 "ONLY_FIXED_REFERENCE_AND_NATIVE_RUNNERS")
            cases=frame.f_locals["cases"];n=len(cases)
            need(self.active_subject in ("page","merge")
                 and n==({"page":33,"merge":57}[self.active_subject])
                 and all(c["function"]=="dyadic_norm_"+self.active_subject+"_v1" for c in cases),
                 "EXACT_MODULE_CASE_SET_ENTRY")
            native=mode=="native";countkey="native_runner_entries" if native else "reference_runner_entries"
            plkey="native_planned_cases_at_entry" if native else "VM_planned_cases_at_entry"
            self.counts[countkey]+=1;self.counts[plkey]+=n
            need(self.counts[countkey]<=4 and self.counts[plkey]<=180,"FIXED_RUNNER_CAP")
            need(frame.f_locals.get("warmup")==0 and frame.f_locals.get("repetitions")==1,
                 "NO_HIDDEN_WARMUP_OR_REPETITION")
            self.active_frames[key]={"kind":mode,"planned_cases":n,"subject":self.active_subject}
            self.record({"event":"RUNNER_ENTRY","kind":mode,"subject":self.active_subject,
                         "planned_cases":n,"ordinal":self.counts[countkey]})
            return
        active=self.active_frames.pop(key,None)
        if active is None:return
        if active["kind"]=="compile":
            if type(arg) is tuple and len(arg)==2:self.counts["compile_returned_tuples"]+=1
            self.record({"event":"COMPILE_RETURN","returned_tuple":type(arg) is tuple})
            return
        mode=active["kind"];n=active["planned_cases"];native=mode=="native"
        terminal=type(arg) is dict and arg.get("termination_confirmed") is True
        if terminal:self.counts["native_runner_terminal_returns" if native else "reference_runner_terminal_returns"]+=1
        report=arg.get("report") if type(arg) is dict else None
        observed=None
        if type(report) is dict:
            observed=report.get("measured_calls") if native else report.get("completed_cases")
            need(type(observed) is int and 0<=observed<=n,"BOUNDED_ACTUAL_REPORT_COUNT")
            self.counts["native_calls_reported" if native else "VM_cases_reported"]+=observed
            full=(terminal and arg.get("status")=="returned" and report.get("complete") is True
                  and report.get("completed_cases")==n and observed==n)
            if full:self.counts["native_full_success_cases" if native else "VM_full_success_cases"]+=n
        else:full=False
        if not terminal:self.unknown=True
        self.record({"event":"RUNNER_RETURN","kind":mode,"subject":active["subject"],
            "planned_cases":n,"termination_confirmed":terminal,
            "status":arg.get("status") if type(arg) is dict else None,
            "reported_completed_calls_or_cases":observed,"full_returned_report":full,
            "unobserved_work_not_assigned_zero":observed is None})
    def acquire(self,slot):
        self.due(3);self.record({"event":"ACQUIRE_INTENT","slot":slot})
        self.counts["sdk_acquire_attempts"]+=1
        lease=self.service.acquire_slot(slot);self.counts["sdk_acquire_completed"]+=1
        self.record({"event":"ACQUIRE_RETURN","lease":lease});return lease
    def release(self,lease):
        self.due();self.record({"event":"RELEASE_INTENT","lease":lease})
        self.counts["sdk_release_attempts"]+=1
        value=self.service.release_slot(lease);self.counts["sdk_release_completed"]+=1
        need(value["released"] is True,"ACTUAL_NEW_QUALIFICATION_LEASE_RELEASE")
        self.record({"event":"RELEASE_RETURN","lease":lease,"result":value});return value
    def close_service(self):
        if hasattr(self,"service") and not getattr(self,"service_closed",False):
            try:self.service.close()
            finally:self.service_closed=True
    def close(self):
        self.close_service()
        if hasattr(self,"journal"):
            self.journal.flush();os.fsync(self.journal.fileno());self.journal.close()

def stable_installation(value):
    result=dict(value);result.pop("profile_refs",None)
    return result

class StrictRecordedClient:
    def __init__(self,b):self.b=b
    def result(self,tool,arguments):
        self.b.due()
        frozen=json.loads(json.dumps(arguments,allow_nan=False))
        self.b.record({"event":"TOOL_INTENT","tool":tool,"arguments":frozen})
        answer=self.b.service.call(tool,frozen)
        self.b.record({"event":"TOOL_RETURN","tool":tool,"answer":answer})
        need(type(answer) is dict and answer.get("status")=="completed","ORIGINAL_SERVICE_REJECTED_"+tool)
        return answer["result"]
