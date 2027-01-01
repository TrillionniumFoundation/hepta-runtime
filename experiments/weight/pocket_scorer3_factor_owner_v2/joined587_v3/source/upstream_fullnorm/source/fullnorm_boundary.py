"""One new same-image scope, using reviewed r4 utilities without changing SDK."""
from __future__ import annotations
import fcntl,importlib,json,os,stat,sys,time
from pathlib import Path
from norm90_common import (Boundary as ReviewedBoundary,COMMIT,COMPILER_FREEZE_SHA,
    RESOURCE_SHA,RUNTIME_BASIS_SHA,LINKER,TASKS,read_exact,describe,relative,StrictRecordedClient)
from fullnorm_common import need,sha,wire,create,exact_path,LAYERS
from capture_guard import install
R4_FREEZE="e257e416c455da60f43fce9bd83ddd8862c766e53a6ad81df0ab9fbab916b82e"
R4_RESULT="58ca087c04128db7d7e98c3376f0f45a6e92ddd77bde8f987f4c2489e931ce37"
R4_REVIEW="076d520882a438b1670326023410cb42a8ac71d32896a77ddb84d6bc92e7dd2f"
R4_SQL="d1de57ea59e1664ff28fcffe08f8449e2b1c86cf164a9eebbff73cea6a64ea83"
SOURCE_PYTHON={"pocket_scorer3_bytes.py","original_parent_budget.py","original_norm_receiver.py"}
ORIGINAL_PYTHON={"upstream_pocket/original_source/model.py",
 "upstream_pocket/original_source/resident_model.py","upstream_pocket/original_source/integrity.py",
 "upstream_pocket/original_source/tokenizer.py","upstream_pocket/bridge/deployed_oracles.py",
 "upstream_pocket/bridge/act_contract.py","upstream_pocket/bridge/act_numeric.py"}

class Boundary(ReviewedBoundary):
    def __init__(self,config_path,config_sha,admission_path,admission_sha,deadline_ns):
        self.deadline_ns=int(deadline_ns);self.due()
        self.config_descriptor=describe(config_path)
        need(self.config_descriptor["sha256"]==config_sha,"CONFIG_SHA")
        self.config=json.loads(read_exact(self.config_descriptor));c=self.config
        self.admission_descriptor=describe(admission_path)
        need(self.admission_descriptor["sha256"]==admission_sha,"ADMISSION_SHA")
        self.admission=json.loads(read_exact(self.admission_descriptor));a=self.admission
        need(c.get("schema")=="hepta.full-image-exact-norm582.run-config.v1"
          and c.get("phase")=="full_image"
          and c.get("selection") in ("DIRECT_RIDGE","BP_FIXED_BRIER")
          and type(c.get("scope_key")) is str and 8<=len(c["scope_key"])<=80
          and all(ch in "abcdefghijklmnopqrstuvwxyz0123456789_-" for ch in c["scope_key"])
          and a.get("schema")=="hepta.full-image-exact-norm582.root-admission.v1"
          and a.get("run_config_sha256")==config_sha
          and a.get("source_freeze_sha256")==c["source_freeze"]["sha256"]
          and a.get("scientific_execution_admitted") is True
          and a.get("complete_original_F32_image_read_admitted") is True
          and a.get("new_finite_capture_artifact_root_admitted") is True
          and a.get("reuse_retained_code_with_new_leases_admitted") is True
          and a.get("retained_store_exclusive_scope_admitted") is True
          and type(a.get("maximum_native_calls")) is int and a["maximum_native_calls"]==582
          and type(a.get("maximum_original_norm_calls")) is int and a["maximum_original_norm_calls"]==1
          and type(a.get("compilations")) is int and type(a.get("VM_cases")) is int
          and a["compilations"]==a["VM_cases"]==0
          and a.get("production_adoption_admitted") is False
          and a.get("historical_runs_may_be_replayed") is False,"NEW_ROOT_FULL_IMAGE_SCOPE_ONLY")
        self.source_root=exact_path(c["source_root"]);self.run_root=exact_path(c["run_root"])
        need(self.source_root.is_relative_to(TASKS) and self.run_root.is_relative_to(TASKS)
          and not self.run_root.is_relative_to(self.source_root),"NEW_TASK_NAMESPACE")
        self.out=self.run_root/"phase"
        need(self.run_root.is_dir() and not self.out.exists(),"OWNER_ONLY_CREATED_RUN_ROOT")
        self.out.mkdir(mode=0o700)
        self.frozen={};self.read_counts={"closure_files":0,"closure_bytes":0}
        for k in ("source_freeze","source_review","runtime_basis","compiler_freeze",
          "compiler_resource_supplement","qualification_result","qualification_outer",
          "qualification_config","qualification_independent_review"):self.add(c[k])
        self.add(self.config_descriptor);self.add(self.admission_descriptor)
        sf=json.loads(self.bytes(c["source_freeze"]["path"]))
        need(sf.get("schema")=="hepta.full-image-exact-norm582.source-freeze.v1"
          and sf["scope"]=="ONE_FROZEN_CANDIDATE_591104_COMPLETE_F32_WORDS"
          and 1<=len(sf["files"])<=128,"NEW_FULL_IMAGE_SOURCE_FREEZE")
        for d in sf["files"]:
            self.add({"path":str(self.source_root/relative(d["path"])),"bytes":d["bytes"],"sha256":d["sha256"]})
        need(len({d["path"] for d in sf["files"]})==len(sf["files"]),"UNIQUE_SOURCE_FILES")
        review=json.loads(self.bytes(c["source_review"]["path"]))
        need(review.get("schema")=="hepta.full-image-exact-norm582.source-review.v1"
          and review.get("review_pass") is True
          and review.get("source_freeze_sha256")==c["source_freeze"]["sha256"],"INDEPENDENT_SOURCE_REVIEW")
        need(c["runtime_basis"]["sha256"]==RUNTIME_BASIS_SHA,"ORIGINAL_ACTUAL_INPUT_RUNTIME_BINDING")
        basis=json.loads(self.bytes(c["runtime_basis"]["path"]));self.basis=basis
        self.environment=basis["actual_environment"]
        need(sys.version==self.environment["python"] and sys.executable==self.environment["executable"]
          and sys.flags.isolated==1 and sys.flags.optimize==0 and sys.dont_write_bytecode
          and sys.byteorder=="little" and sys.platform=="linux" and os.uname().machine=="x86_64",
          "SAME_VERIFIED_PYTHON_3_12_3_CPU_RUNTIME")
        for k in ("OMP_NUM_THREADS","MKL_NUM_THREADS","OPENBLAS_NUM_THREADS","NUMEXPR_NUM_THREADS"):
            need(os.environ.get(k)=="1","EXPLICIT_ONE_THREAD")
        need(len(basis["runtime_key_files"])==92,"ORIGINAL_92_RUNTIME_KEYS")
        for d in basis["runtime_key_files"]:self.add(d)
        self.add(LINKER)
        cf=json.loads(self.bytes(c["compiler_freeze"]["path"]))
        need(c["compiler_freeze"]["sha256"]==COMPILER_FREEZE_SHA and cf["source_commit"]==COMMIT
          and cf["selected_files"]==492 and cf["selected_bytes"]==30163227,"ORIGINAL_FIXED_COMPILER")
        self.compiler=exact_path(cf["compiler_root"]);self.compiler_freeze=cf
        for d in cf["files"]:
            need(exact_path(d["absolute_path"])==self.compiler/relative(d["path"]),"ORIGINAL_COMPILER_PATH")
            self.add({"path":d["absolute_path"],"bytes":d["bytes"],"sha256":d["sha256"]})
        self.bind_compiler_resources()
        self.bind_original_inputs(basis);self.bind_completed_qualification()
        need(str(Path(__file__).resolve()) in self.frozen and
          str(Path(__file__).resolve().parent/"norm90_common.py") in self.frozen,
          "BOUND_NEW_AND_REUSED_SOURCE")
        self.verify_all()
        self.access_audit={"absent_bytecode_probes":0,"unbound_task_refusals":0,"frozen_write_refusals":0}
        self.counts={"service_constructor_attempts":0,"service_constructor_completed":0,
          "compile_entries":0,"reference_runner_entries":0,"native_runner_entries":0,
          "native_runner_terminal_returns":0,"native_calls_reported":0,
          "native_full_success_cases":0,"sdk_acquire_attempts":0,"sdk_acquire_completed":0,
          "sdk_release_attempts":0,"sdk_release_completed":0,"formal_image_path_captures":0,
          "page_reference_calls":0,"merge_reference_calls":0,"complete_word_pairs":0,
          "effective_F32_image_files":0,"original_norm_calls":0}
        self.active_frames={};self.active_native=None;self.unknown=False;self.capture_counts={}
        self.phase="full_image";self.journal_bytes=0
        self.journal_path=self.out/"SDK_CALLS.private.jsonl"
        self.journal=self.journal_path.open("xb");os.fchmod(self.journal.fileno(),0o600)
        self.bound_open_guard=install(self,TASKS)
        create(self.out/"PHASE_INTENT.json",wire({"schema":"hepta.full-image-exact-norm582.phase-intent.v1",
          "config":self.config_descriptor,"admission":self.admission_descriptor,"pid":os.getpid(),
          "pgid":os.getpgrp(),"deadline_ns":str(self.deadline_ns),"selection":c["selection"],
          "maximum_native_calls":582,"new_VM_or_compiler_allowed":False,
          "old_released_lease_reuse_allowed":False,"production_adoption_count":0}))

    def bind_original_inputs(self,basis):
        root=exact_path(self.config["runtime_basis"]["path"]).parent
        self.owner_root=root/"source_bundle";self.input_root=root/"inputs"
        rows={d["relative_path"]:d for d in basis["copied_outputs"]}
        need(len(rows)==len(basis["copied_outputs"]),"UNIQUE_COPIED_ORIGINAL_INPUTS")
        chosen=["inputs/snapshot/MANIFEST.json","inputs/CHILD.adapter.safetensors",
                "inputs/"+self.config["selection"]+".adapter.safetensors"]
        chosen += [r for r in rows if r.startswith("inputs/snapshot/") and r.endswith(".f32le")]
        chosen += ["source_bundle/source/"+p for p in sorted(SOURCE_PYTHON)]
        chosen += ["source_bundle/"+p for p in sorted(ORIGINAL_PYTHON)]
        need(len([x for x in chosen if x.endswith(".f32le")])==11,"EXACT_ELEVEN_PARTS_NINE_IMAGES")
        for rel in chosen:
            d=rows[rel];need(exact_path(d["path"])==root/rel,"ORIGINAL_COPIED_PATH")
            self.add(d)
        self.input_closure=[self.frozen[str(root/rel)] for rel in chosen]
        self.explicit_original_input_roles=chosen
        # The other 762 original records are not opened or decoded.

    def bind_completed_qualification(self):
        c=self.config
        need(c["qualification_result"]["sha256"]==R4_RESULT
          and c["qualification_independent_review"]["sha256"]==R4_REVIEW,"ACTUAL_AUDITED_R4_SUCCESS")
        q=json.loads(self.bytes(c["qualification_result"]["path"]))
        r=json.loads(self.bytes(c["qualification_independent_review"]["path"]))
        o=json.loads(self.bytes(c["qualification_outer"]["path"]))
        qc=json.loads(self.bytes(c["qualification_config"]["path"]))
        need(q["schema"]=="hepta.future-exact-norm.sdk-qualification-result.v1"
          and q["status"]=="completed_fixed_90_fixture_qualification"
          and q["source_freeze_sha256"]==R4_FREEZE and q["counts_finalized"]
          and q["all_cases_qualified"] and q["all_new_leases_released"]
          and q["source_input_environment_postcheck"]
          and q["VM_actual_completed_cases"]==q["native_actual_completed_entries"]==180,
          "COMPLETE_ACTUAL_90_NOT_SOURCE_ONLY")
        need(r["schema"]=="hepta.norm90.r4-saved-complete-run-independent-review.v1"
          and r["review_pass"] and r["full_90_case_qualification_pass"]
          and r["bindings"]["original_result"]["sha256"]==R4_RESULT
          and r["bindings"]["SQL"]["sha256"]==R4_SQL
          and r["SQL"]["all_artifact_bytes_sha_verified"],"ACTUAL_CUSTODY_REVIEW")
        need(o["status"]=="completed" and o["worker_exit_code"]==0 and o["worker_reaped"]
          and o["all_target_children_known_terminal"] is True and o["deadline_pass"]
          and o["result"]["sha256"]==R4_RESULT
          and r["provider"]["exit_code"]==0 and r["provider"]["output_durable"]
          and r["provider"]["terminal_publication_confirmed"],"REAL_PROVIDER_TERMINAL")
        need(q["phase_config"]==c["qualification_config"]
          and o["run_config_sha256"]==c["qualification_config"]["sha256"],"REAL_QUALIFICATION_CONFIG")
        self.service_root=exact_path(qc["run_root"])/"phase"/"sdk_store"
        need(exact_path(c["retained_service_root"])==self.service_root
          and self.service_root.is_relative_to(TASKS) and self.service_root.is_dir()
          and not self.run_root.is_relative_to(self.service_root)
          and not self.service_root.is_relative_to(self.run_root),"EXACT_RETAINED_PRIVATE_STORE")
        sql=c["retained_SQL_before"]
        need(exact_path(sql["path"])==self.service_root/"state.sqlite3"
          and sql["sha256"]==R4_SQL and sql["bytes"]==188416,"EXACT_AUDITED_SQL_BEFORE_NEW_LEASES")
        self.scope_lock_fd=os.open(sql["path"],os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
        fcntl.flock(self.scope_lock_fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        held=os.fstat(self.scope_lock_fd);current=os.stat(sql["path"],follow_symlinks=False)
        need(stat.S_ISREG(held.st_mode) and (held.st_dev,held.st_ino)==(current.st_dev,current.st_ino),
          "COOPERATIVE_NEW_SCOPE_LOCK_ON_EXACT_SQL_INODE")
        read_exact(sql,retain=False)
        need(not (self.service_root/"state.sqlite3-wal").exists()
          and not (self.service_root/"state.sqlite3-shm").exists(),"QUIESCENT_ORIGINAL_CLOSED_STORE")
        self.qualification=q;self.qualification_review=r;self.preflight=q

    def activate_import_paths(self):
        need("hepta" not in sys.modules and "torch" not in sys.modules
          and "numpy" not in sys.modules,"FRESH_SOURCE_AND_MODEL_RUNTIME")
        for p in (self.compiler,self.compiler/"tools",self.owner_root/"source",
                  self.owner_root/"upstream_pocket"/"bridge"):
            sys.path.insert(0,str(p))

    def make_service(self):
        self.due();self.selectors=self.ordinary_selectors()
        from hepta.hia_agent_service import HIAAgentService
        from hepta.hia_agent_contract import ROOT as SDK_ROOT,CATALOG_PATH
        need(SDK_ROOT==self.compiler and CATALOG_PATH==self.compiler/"docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json",
          "UNCHANGED_329F_RESOURCE_BRANCH")
        need(self.bound_open_guard.capture_registered,"SIX_IMAGES_BOUND_BEFORE_SERVICE")
        self.resource_resolution={"mode":"SOURCE_CHECKOUT","catalog_path":str(CATALOG_PATH),
          "compiler_resource_supplement":self.config["compiler_resource_supplement"],
          "original_marker":self.resource_supplement["marker"],"fixed_resources_already_in_original_492":198,
          "SDK_source_modified":False}
        self.counts["service_constructor_attempts"]+=1
        self.service=HIAAgentService(self.service_root,artifact_roots=(self.out/"captured_images",))
        self.service_closed=False;self.counts["service_constructor_completed"]+=1
        s=self.service
        need(s.producer is None and s.hosted_scalar is None and s.typed_workspace is None
          and s.complete_pipeline_source is None and s.scalar_call_execution is None
          and s._slot_result is None and s._candidate_budget is None and s._slot_ledger is None,
          "ORDINARY_DIRECT_PRIVATE_INSTANCE")
        s._reject_hosted_execution()
        need(not s._scalar_delivery() and not s._checked_execution(),"NO_SELECTED_EXECUTION_PROFILE_BYPASS")
        old=self.qualification["installation"];new=self.installation()
        for k in ("implementation","selectors_none","linker","compiler_source_freeze","runtime_basis"):
            need(old[k]==new[k],"RETAINED_CODE_COMPILER_RUNTIME_IDENTITY")
        need(set(old["profile_bodies"])==set(new["profile_bodies"]),"EXACT_PROFILE_SET")
        for k in old["profile_bodies"]:
            if k!="artifact":
                need(old["profile_selectors"][k]==new["profile_selectors"][k]
                  and old["profile_bodies"][k]==new["profile_bodies"][k]
                  and old["profile_raw_sha256"][k]==new["profile_raw_sha256"][k],"UNCHANGED_EXECUTION_PROFILES")
        old_art=dict(old["profile_bodies"]["artifact"]);new_art=dict(new["profile_bodies"]["artifact"])
        old_art.pop("path_roots_sha256");new_art.pop("path_roots_sha256")
        need(old_art==new_art and new_art["max_path_bytes"]==8388608
          and new_art["path_root_count"]==1 and new_art["symlink_capture"] is False,
          "ONLY_EXPLICIT_FINITE_IMAGE_ROOT_CHANGES_NO_LIMIT_RELAXATION")
        self.new_installation=new
        return s

    def profile(self,frame,event,arg):
        if event not in ("call","return"):return
        name=frame.f_code.co_name
        if name not in ("_compile","run_native_batch"):return
        p=Path(frame.f_code.co_filename)
        if name=="_compile" and p==self.compiler/"hepta/hia_agent_service.py":
            if event=="call":self.counts["compile_entries"]+=1;raise PermissionError("NO_NEW_COMPILATION")
            return
        if name!="run_native_batch" or p!=self.compiler/"hepta/hia_agent_runner.py":return
        key=id(frame)
        if event=="call":
            mode=frame.f_locals.get("_mode","native")
            if mode=="reference":self.counts["reference_runner_entries"]+=1
            need(mode=="native","NO_NEW_VM_REFERENCE")
            planned=self.active_native
            need(type(planned) is dict and len(frame.f_locals["cases"])==1
              and frame.f_locals["cases"][0]==planned["case"]
              and frame.f_locals.get("warmup")==0 and frame.f_locals.get("repetitions")==1
              and frame.f_locals.get("capture_buffers") is True,"ONE_EXACT_OWNED_CALL")
            self.counts["native_runner_entries"]+=1
            need(self.counts["native_runner_entries"]<=582,"FIXED_582_ENTRY_CAP")
            self.active_frames[key]=planned
            self.record({"event":"RUNNER_ENTRY","ordinal":self.counts["native_runner_entries"],
              "kind":"native","function":planned["case"]["function"],"input_sha256":planned["input_sha256"]})
            return
        active=self.active_frames.pop(key,None)
        if active is None:return
        terminal=type(arg) is dict and arg.get("termination_confirmed") is True
        report=arg.get("report") if type(arg) is dict else None
        observed=report.get("measured_calls") if type(report) is dict else None
        need(observed is None or type(observed) is int and 0<=observed<=1,"BOUNDED_REPORTED_NATIVE_WORK")
        if terminal:self.counts["native_runner_terminal_returns"]+=1
        if observed is not None:self.counts["native_calls_reported"]+=observed
        full=(terminal and arg.get("status")=="returned" and type(report) is dict
          and report.get("complete") is True and report.get("completed_cases")==1
          and observed==1 and report.get("warmup")==0 and report.get("repetitions")==1)
        if full:self.counts["native_full_success_cases"]+=1
        if not terminal:self.unknown=True
        active["runner_summary"]={"termination_confirmed":terminal,
          "status":arg.get("status") if type(arg) is dict else None,"measured_calls":observed,
          "complete":full,"returncode":arg.get("returncode") if type(arg) is dict else None,
          "wall_ns":arg.get("wall_ns") if type(arg) is dict else None,
          "report":json.loads(json.dumps(report,allow_nan=False)) if type(report) is dict else None}
        self.record({"event":"RUNNER_RETURN","ordinal":self.counts["native_runner_entries"],
          "summary":active["runner_summary"]})

    def close(self):
        try:super().close()
        finally:
            fd=getattr(self,"scope_lock_fd",None)
            if fd is not None:
                try:fcntl.flock(fd,fcntl.LOCK_UN)
                finally:os.close(fd);self.scope_lock_fd=None

class RecordedPathClient(StrictRecordedClient):
    def result(self,tool,arguments):
        need(tool in ("hia_describe","hia_read","hia_artifact"),"ONLY_FORMAL_READ_AND_PATH_CAPTURE_APIS")
        if tool=="hia_artifact":
            need(arguments.get("source",{}).get("kind")=="path","NO_NEW_INLINE_WORKLOAD_OR_CODE")
        return super().result(tool,arguments)
