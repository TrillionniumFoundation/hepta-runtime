"""New execution boundary for one 5+582 scope; defaults never grant admission.

Only unchanged methods for original norm invocation/profile/resource identity
are inherited. The old constructor and old two-lease SQL baseline are NOT run.
"""
from __future__ import annotations
import json
import os
import stat
import sys
from pathlib import Path
from fullnorm_common import need,sha,wire,create,exact_path
from fullnorm_boundary import Boundary as OriginalNormBoundary
from norm90_common import (COMMIT,COMPILER_FREEZE_SHA,RESOURCE_SHA,RUNTIME_BASIS_SHA,
                           LINKER,TASKS,read_exact,describe,relative)
from current_sql_baselines import RetainedBaselines
from owner587_guards import install

PARAMETER_ROOT=TASKS/"wsp-pocket768-sdk-route-bd719729-v4/native_service"
NORM_ROOT=TASKS/"wsp-dyadic-norm90-bd719729-20261231-v4.qualification_r2_once/phase/sdk_store"
PARAMETER_QUALIFICATION_SHA="9a54f8bd11a062106350f7be51468cf86a547ab84a90838070d14bfc604646ab"
NORM_QUALIFICATION_SHA="58ca087c04128db7d7e98c3376f0f45a6e92ddd77bde8f987f4c2489e931ce37"
PREVIOUS_TRANSACTION_SHA="558d7b80b45a7e145909885fdd9f3b22783fd17d56234a5f6170552c3287fc41"
PREVIOUS_FULLNORM_SHA="7800927c6e20769e772046070e5a8efb0e0a5002af0c349708d25d5b9fa7bb81"
CURRENT_NORM_SQL_SHA="d43979550ba8809f4b7ae744930ca17ea393245e975e2d72ffa9bb12a7e47429"
CURRENT_NORM_SQL_BYTES=1085440
SOURCE_SCHEMA="hepta.target-word.original-owner587.source-freeze.v1"
SOURCE_ROOT=TASKS/"wsp-target-word-owner587-bd719729-v3"
SCOPE_KEY="target-word-owner587-bd719729-v3-direct-ridge"

class Boundary(OriginalNormBoundary):
    def __init__(self,config_path,config_sha,admission_path,admission_sha,deadline_ns):
        # The worker holds this object before __init__ starts.  Every owned
        # handle and failure counter is initialized before the first fallible
        # validation, so partial construction still reaches explicit cleanup.
        self.initialization_completed=False;self.out=None;self.journal=None
        self.cgroup_observation=None;self.cgroup_observation_descriptor=None
        self.service=None;self.service_closed=True;self.parameter_service=None;self.parameter_service_closed=True
        self.owner=None;self.baselines=None;self.parameter_profile=None;self.parameter_leases={}
        self.frozen={};self.read_counts={"closure_files":0,"closure_bytes":0}
        self.counts={key:0 for key in ("service_constructor_attempts","service_constructor_completed",
          "compile_entries","reference_runner_entries","native_runner_entries","native_runner_terminal_returns",
          "native_calls_reported","native_full_success_cases","sdk_acquire_attempts","sdk_acquire_completed",
          "sdk_release_attempts","sdk_release_completed","formal_image_path_captures","page_reference_calls",
          "merge_reference_calls","complete_word_pairs","effective_F32_image_files","original_norm_calls")}
        self.parameter_counts={key:0 for key in ("constructor_attempts","constructor_completed",
          "acquire_attempts","acquire_completed","release_attempts","release_completed")}
        self.active_frames={};self.active_native=None;self.unknown=False;self.capture_counts={};self.phase="owner587"
        self.access_audit={"absent_bytecode_probes":0,"unbound_task_refusals":0,"frozen_write_refusals":0}
        self.success_deadline_ns=self.deadline_ns=int(deadline_ns)
        self.norm_deadline_ns=self.success_deadline_ns-60_000_000_000
        self.due(65)
        self.config_descriptor=describe(config_path);self.admission_descriptor=describe(admission_path)
        need(self.config_descriptor["sha256"]==config_sha and self.admission_descriptor["sha256"]==admission_sha,
             "ROOT_CONFIG_AND_ADMISSION_RAW_IDENTITY")
        self.config=json.loads(read_exact(self.config_descriptor));self.admission=json.loads(read_exact(self.admission_descriptor))
        c,a=self.config,self.admission
        need(c.get("schema")=="hepta.target-word.original-owner587.run-config.v1"
             and c.get("phase")=="owner587" and c.get("selection")=="DIRECT_RIDGE"
             and a.get("schema")=="hepta.target-word.original-owner587.root-admission.v1"
             and a.get("run_config_sha256")==config_sha
             and a.get("source_freeze_sha256")==c["source_freeze"]["sha256"]
             and a.get("scientific_execution_admitted") is True
             and a.get("three_retained_stores_exclusive_scope_admitted") is True
             and a.get("fresh_two_parameter_and_two_norm_leases_admitted") is True
             and a.get("finite_derived_image_artifact_root_admitted") is True
             and a.get("always_restore_only") is True
             and a.get("production_adoption_admitted") is False
             and a.get("replay_or_recovery_admitted") is False
             and type(a.get("maximum_native_calls")) is int and a["maximum_native_calls"]==587
             and type(a.get("maximum_original_norm_calls")) is int and a["maximum_original_norm_calls"]==1
             and type(a.get("compilations")) is int and type(a.get("VM_cases")) is int
             and a["compilations"]==a["VM_cases"]==0,"NEW_SCOPE_ROOT_AUTHORITY")
        self.source_root=exact_path(c["source_root"]);self.run_root=exact_path(c["run_root"])
        need(self.source_root==SOURCE_ROOT and self.run_root==Path(str(SOURCE_ROOT)+".DIRECT_RIDGE_once")
             and c["scope_key"]==SCOPE_KEY
             and c["stage_key"]=="target-word-owner587-bd719729-v3/DIRECT_RIDGE/stage"
             and c["decision_key"]=="target-word-owner587-bd719729-v3/DIRECT_RIDGE/decide",
             "EXACT_NEW_SOURCE_RUN_AND_OPERATION_IDENTITIES")
        self.out=self.run_root/"phase"
        need(self.source_root.is_relative_to(TASKS) and self.run_root.is_relative_to(TASKS)
             and self.source_root!=self.run_root and not self.run_root.is_relative_to(self.source_root)
             and self.run_root.is_dir() and not self.out.exists(),"FRESH_ROOT_OWNED_NAMESPACE")
        self.out.mkdir(mode=0o700)
        self.journal_bytes=0;self.journal_path=self.out/"SDK_CALLS.private.jsonl"
        self.journal=self.journal_path.open("xb");os.fchmod(self.journal.fileno(),0o600)
        self.add(self.config_descriptor);self.add(self.admission_descriptor)
        for key in ("source_freeze","source_review","actual_metadata","runtime_basis","compiler_freeze",
                    "compiler_resource_supplement","qualification_result","parameter_qualification_result",
                    "previous_transaction_result","previous_fullnorm_result","previous_transaction_config",
                    "original_numeric_contract","original_candidate_admission","target_word_ir"):
            self.add(c[key])
        sf=json.loads(self.bytes(c["source_freeze"]["path"]))
        need(sf["schema"]==SOURCE_SCHEMA and type(sf["files"]) is list and 1<=len(sf["files"])<=160,
             "FIXED_NEW_SOURCE_CLOSURE")
        for d in sf["files"]:
            self.add({"path":str(self.source_root/relative(d["path"])),"bytes":d["bytes"],"sha256":d["sha256"]})
        need(len({d["path"] for d in sf["files"]})==len(sf["files"]),"UNIQUE_SOURCE_PATHS")
        r=json.loads(self.bytes(c["source_review"]["path"]))
        need(r.get("schema")=="hepta.target-word.original-owner587.source-review.v1"
             and r.get("review_pass") is True and r.get("source_freeze_sha256")==c["source_freeze"]["sha256"],
             "INDEPENDENT_NEW_SOURCE_REVIEW")
        m=json.loads(self.bytes(c["actual_metadata"]["path"]));self.metadata=m
        need(m.get("schema")=="hepta.target-word.original-owner587.current-binding.v1"
             and m.get("metadata_pass") is True and m.get("source_freeze_sha256")==c["source_freeze"]["sha256"]
             and a.get("actual_metadata_sha256")==c["actual_metadata"]["sha256"]
             and m.get("current_store_bindings")==c["current_store_bindings"]
             and m.get("target_word_ir")==c["target_word_ir"]
             and m.get("SDK_constructors")==m.get("native_calls")==m.get("model_calls")==0,
             "REAL_READONLY_CURRENT_METADATA_NOT_A_TEMPLATE")
        for d in m["immutable_bindings"]:self.add(d)
        need(c["runtime_basis"]["sha256"]==RUNTIME_BASIS_SHA,"ORIGINAL_92_KEY_RUNTIME_BASIS")
        basis=json.loads(self.bytes(c["runtime_basis"]["path"]));self.basis=basis;self.environment=basis["actual_environment"]
        need(sys.version==self.environment["python"] and sys.executable==self.environment["executable"]
             and sys.flags.isolated==1 and sys.flags.optimize==0 and sys.dont_write_bytecode
             and sys.platform=="linux" and sys.byteorder=="little" and os.uname().machine=="x86_64",
             "EXACT_ORIGINAL_PYTHON_3_12_3_RUNTIME")
        for k in ("OMP_NUM_THREADS","MKL_NUM_THREADS","OPENBLAS_NUM_THREADS","NUMEXPR_NUM_THREADS"):
            need(os.environ.get(k)=="1","ONE_THREAD_ENVIRONMENT")
        need(len(basis["runtime_key_files"])==92,"ORIGINAL_92_RUNTIME_KEYS")
        for d in basis["runtime_key_files"]:self.add(d)
        self.add(LINKER)
        cf=json.loads(self.bytes(c["compiler_freeze"]["path"]))
        need(c["compiler_freeze"]["sha256"]==COMPILER_FREEZE_SHA and cf["source_commit"]==COMMIT
             and cf["selected_files"]==492 and cf["selected_bytes"]==30163227,"ORIGINAL_329F_COMPILER_CLOSURE")
        self.compiler=exact_path(cf["compiler_root"]);self.compiler_freeze=cf
        for d in cf["files"]:
            need(exact_path(d["absolute_path"])==self.compiler/relative(d["path"]),"ORIGINAL_COMPILER_PATH")
            self.add({"path":d["absolute_path"],"bytes":d["bytes"],"sha256":d["sha256"]})
        self.bind_compiler_resources()
        self.bind_original_inputs(basis)
        # Parameter owner dependencies beyond the original norm-only input set
        # must be explicitly selected from the same immutable input binding.
        rows={d["relative_path"]:d for d in basis["copied_outputs"]}
        # Exact original paths are verified against the source-derived mapping;
        # metadata cannot insert arbitrary modules or alter their bytes.
        source_map=json.loads(self.bytes(self.source_root/"ORIGINAL_OWNER_SOURCE_MAP.json"))
        need(set(source_map)=={"pocket_factor_owner.py","paged_owner.py","owner_metadata_v2.py",
                               "native_owner_integration.py","f32_page.py","leased_backend.py","word_patch.py"},"SEVEN_ORIGINAL_OWNER_MODULES")
        self.original_owner_paths={}
        for name,d in source_map.items():
            matched=[x for x in rows.values() if x["sha256"]==d["sha256"] and x["bytes"]==d["bytes"]
                     and Path(x["path"]).name==name]
            need(len(matched)==1,"UNIQUE_ORIGINAL_OWNER_SOURCE_FROM_BASIS")
            expected_path=self.owner_root/("source" if name=="pocket_factor_owner.py" else "upstream_runtime")/name
            need(exact_path(matched[0]["path"])==expected_path,"EXACT_ORIGINAL_OWNER_PATH_NOT_REVIEW_COPY")
            self.add(matched[0])
            self.original_owner_paths[name]=str(expected_path)
        self.original_owner_sources=source_map
        self.parameter_root=exact_path(c["parameter_service_root"]);self.service_root=exact_path(c["norm_service_root"])
        need(self.parameter_root==PARAMETER_ROOT and self.service_root==NORM_ROOT,"TWO_EXISTING_QUALIFIED_SERVICE_ROOTS")
        oldconfig=json.loads(self.bytes(c["previous_transaction_config"]["path"]))
        oldresult=json.loads(self.bytes(c["previous_transaction_result"]["path"]))
        self.previous_transaction=oldresult
        need(c["previous_transaction_result"]["sha256"]==PREVIOUS_TRANSACTION_SHA
             and oldresult["phase_config"]==c["previous_transaction_config"]
             and oldresult["all_cases_qualified"] is True and oldresult["always_restore_pass"] is True,
             "SAVED_PREVIOUS_PARAMETER_TRANSACTION_IDENTITY")
        self.owner_db_path=exact_path(c["owner_database"])
        need(self.owner_db_path==exact_path(oldconfig["output_root"])/"DIRECT_RIDGE.owner.sqlite",
             "ORIGINAL_EXISTING_OWNER_SQL_NOT_NEW_INITIALIZATION")
        need(c["previous_fullnorm_result"]["sha256"]==PREVIOUS_FULLNORM_SHA,"SAVED_PREVIOUS_FULLNORM_IDENTITY")
        prior_norm=json.loads(self.bytes(c["previous_fullnorm_result"]["path"]))
        need(prior_norm["all_new_leases_released"] is True and prior_norm["new_native_calls"]==582
             and prior_norm["selection"]=="DIRECT_RIDGE","PREVIOUS_FULLNORM_COMPLETE_SCOPE")
        need(c["parameter_qualification_result"]["sha256"]==PARAMETER_QUALIFICATION_SHA
             and c["qualification_result"]["sha256"]==NORM_QUALIFICATION_SHA,"TWO_ORIGINAL_CODE_QUALIFICATIONS")
        self.parameter_qualification=json.loads(self.bytes(c["parameter_qualification_result"]["path"]))
        self.qualification=json.loads(self.bytes(c["qualification_result"]["path"]))
        need(self.parameter_qualification["all_qualification_leases_released"] is True
             and self.parameter_qualification["new_target_native_calls"]==4
             and self.qualification["all_new_leases_released"] is True
             and self.qualification["all_cases_qualified"] is True,"ACTUAL_ORIGINAL_QUALIFIED_MODULES")
        for d in c["current_store_bindings"].values():
            self.add(d["logical_rows"])
            if d["artifact_inventory"] is not None:self.add(d["artifact_inventory"])
        self.verify_all()
        self.cgroup_observation=self.check_cgroup()
        self.cgroup_observation_descriptor=create(self.out/"CGROUP_OBSERVATION.private.json",wire({
          "schema":"hepta.target-word.original-owner587.cgroup-observation.v1",
          "observation_point":"CHECK_PASSED_BEFORE_BASELINES_CONTROLLER_IMPORT_AND_SDK",
          "config":self.config_descriptor,"source_freeze":c["source_freeze"],
          "pid":os.getpid(),"observed":self.cgroup_observation,
          "parameter_constructor_attempts":self.parameter_counts["constructor_attempts"],
          "norm_constructor_attempts":self.counts["service_constructor_attempts"],
          "not_a_claim_of_continuous_enforcement_observation":True}))
        self.baselines=RetainedBaselines(self,c["current_store_bindings"])
        need(c["current_store_bindings"]["norm"]["SQL"]["sha256"]==CURRENT_NORM_SQL_SHA
             and c["current_store_bindings"]["norm"]["SQL"]["bytes"]==CURRENT_NORM_SQL_BYTES,
             "SAVED_POST_582_SQL_NOT_OLD_TWO_LEASE_BASELINE")
        owner_wire=lambda v:json.dumps(v,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
        need(owner_wire(self.baselines.rows["owner"]["head"])==owner_wire(next(x for x in oldresult["case_results"]
             if x["selection"]=="DIRECT_RIDGE")["decision"]["head"]),"NO_INTERVENING_OWNER_STATE")
        self.access_audit={"absent_bytecode_probes":0,"unbound_task_refusals":0,"frozen_write_refusals":0}
        install(self,TASKS)
        create(self.out/"PHASE_INTENT.private.json",wire({"schema":"hepta.target-word.original-owner587.intent.v1",
          "source_freeze":c["source_freeze"],"config":self.config_descriptor,"root_admission":self.admission_descriptor,
          "current_metadata":c["actual_metadata"],"parameter_root":str(self.parameter_root),"norm_root":str(self.service_root),
          "owner_database":str(self.owner_db_path),"maximum_native_calls":587,"positive_acceptance_calls":0,
          "ordinary_service_constructor_internal_discovery_parse_verify_may_occur":True,
          "success_deadline_ns":str(self.success_deadline_ns),"norm_deadline_ns":str(self.norm_deadline_ns)}))
        self.initialization_completed=True

    def check_cgroup(self):
        raw=Path("/proc/self/cgroup").read_text();rows=[x.split(":",2) for x in raw.splitlines()]
        paths=[x[2] for x in rows if len(x)==3 and x[0]=="0" and x[1]==""]
        need(len(paths)==1 and ".." not in Path(paths[0]).parts,"CGROUP_V2_OBSERVED")
        root=Path("/sys/fs/cgroup")/paths[0].lstrip("/")
        cpu=(root/"cpu.max").read_text().strip().split();memory=(root/"memory.max").read_text().strip()
        need(len(cpu)==2 and cpu[0]!="max" and 0<int(cpu[0])<=int(cpu[1])
             and memory!="max" and 0<int(memory)<=1073741824,"ACTUAL_ONE_CORE_ONE_GIB_CGROUP")
        need(os.getpriority(os.PRIO_PROCESS,0)>=15,"ACTUAL_RESEARCH_NICE_PRIORITY")
        return {"path":str(root),"cpu_max":cpu,"memory_max":memory,"nice":os.getpriority(os.PRIO_PROCESS,0),
                "observed_not_inferred_from_H_request":True}

    def activate_import_paths(self):
        need("hepta" not in sys.modules and "torch" not in sys.modules and "numpy" not in sys.modules,"FRESH_RUNTIME")
        folders={self.compiler,self.compiler/"tools",self.owner_root/"source",self.owner_root/"upstream_pocket/bridge"}
        # Add the exact original directories selected by the source map, never
        # an arbitrary user module path or a replacement owner implementation.
        need(set(self.original_owner_paths)==set(self.original_owner_sources),"COMPLETE_EXACT_ORIGINAL_OWNER_PATHS")
        for name,path in self.original_owner_paths.items():
            d=self.frozen[path];expected=self.original_owner_sources[name]
            need(d["sha256"]==expected["sha256"] and d["bytes"]==expected["bytes"],"EXACT_ORIGINAL_OWNER_IMPORT_ROOT")
            folders.add(Path(path).parent)
        for p in sorted(folders,key=str):sys.path.insert(0,str(p))

    def make_parameter_service(self):
        self.due(50);selectors=self.ordinary_selectors()
        from hepta.hia_agent_service import HIAAgentService
        from hepta.hia_agent_contract import ROOT as SDK_ROOT,CATALOG_PATH
        need(SDK_ROOT==self.compiler and CATALOG_PATH==self.compiler/"docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json",
             "ORIGINAL_RESOURCE_BRANCH")
        self.parameter_counts["constructor_attempts"]+=1
        self.parameter_service=HIAAgentService(self.parameter_root,artifact_roots=(self.owner_root,))
        self.parameter_service_closed=False;self.parameter_counts["constructor_completed"]+=1
        s=self.parameter_service
        need(s.producer is None and s.hosted_scalar is None and s.typed_workspace is None
             and s.complete_pipeline_source is None and s.scalar_call_execution is None
             and s._slot_result is None and s._candidate_budget is None and s._slot_ledger is None,
             "NO_PARAMETER_PROFILE_OVERRIDE")
        s._reject_hosted_execution()
        need(not s._scalar_delivery() and not s._checked_execution(),"ORIGINAL_DIRECT_SERVICE")
        raw={k:s.store.get(v)[0] for k,v in s.profile_artifacts.items()}
        old=self.parameter_qualification["installation"]
        need(s.identities==old["implementation"] and s.profiles==old["profile_selectors"]
             and selectors==old["selectors_none"]
             and {k:json.loads(v) for k,v in raw.items()}==old["profile_bodies"]
             and {k:sha(v) for k,v in raw.items()}==old["profile_raw_sha256"]
             and old["compiler_source_freeze"]==self.config["compiler_freeze"]
             and old["original_input_environment_binding"]==self.config["runtime_basis"]
             and old["linker"]==LINKER,"UNCHANGED_PARAMETER_PROFILE_CODE_RUNTIME_AND_ARTIFACT_ROOT")
        return s

    def acquire(self,slot):
        value=super().acquire(slot)
        old_ids={r["id"] for r in self.baselines.rows["norm"]["tables"]["leases"]["rows"]}
        need(value["id"] not in old_ids,"NEW_NORM_LEASE_NOT_ANY_OLD_RELEASED_ID")
        return value

    def close_services_only(self):
        sys.setprofile(None)
        try:
            if getattr(self,"owner",None) is not None:
                try:self.owner.close()
                finally:self.owner=None
        finally:
            try:
                if getattr(self,"parameter_service",None) is not None and not getattr(self,"parameter_service_closed",False):
                    try:self.parameter_service.close()
                    finally:self.parameter_service_closed=True
            finally:self.close_service()

    def close(self):
        try:self.close_services_only()
        finally:
            try:
                if getattr(self,"baselines",None) is not None:self.baselines.close()
            finally:
                if getattr(self,"journal",None) is not None and not self.journal.closed:
                    try:self.journal.flush();os.fsync(self.journal.fileno())
                    finally:self.journal.close()
