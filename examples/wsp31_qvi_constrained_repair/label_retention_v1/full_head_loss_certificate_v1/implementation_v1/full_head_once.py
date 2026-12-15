"""One fixed full-head outer-certificate attempt; no candidate, model, or training call."""
from pathlib import Path
import argparse,datetime,hashlib,importlib,json,os,resource,signal,stat,sys,time,traceback

OWN=Path("/home/qian-qi/qvi_readout_20261214_5177_v1/wsp31_repair_20261214_v1/label_retention_full90_outer_v1")
PLAN_SHA="0a13ca899d9a8ed4d2c5f60cff57cc407a1a2fa75c1f49be106bb1509098f7d4"
PROPOSAL_SHA="037dc0e7e9f41701aeda51ade9545673bf4598f0d0760d492fae4331250c5be3"
HELPERS=("common.py","exact_intervals.py","retained_inputs.py","joint_problem.py","exact_duals.py","proposal_adapter.py")

def boot_need(ok,message):
    if not ok:raise RuntimeError(message)

def boot_read(path,cap):
    path=Path(path)
    boot_need(path.is_absolute() and path.resolve(strict=True)==path,"Noncanonical bootstrap path")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        first=os.fstat(fd)
        boot_need(stat.S_ISREG(first.st_mode) and first.st_nlink==1 and 0<=first.st_size<=cap,"Bootstrap file type/size")
        with os.fdopen(os.dup(fd),"rb") as stream:raw=stream.read(cap+1)
        last=os.fstat(fd)
        boot_need(len(raw)==first.st_size and all(getattr(first,k)==getattr(last,k) for k in
                  ("st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns")),"Bootstrap file changed")
        return raw
    finally:os.close(fd)

def boot_sha(raw):return hashlib.sha256(raw).hexdigest()

def boot_sync(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)

def boot_save(path,value):
    raw=(json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
    boot_need(len(raw)<=65536,"Bootstrap receipt cap")
    with path.open("xb") as stream:
        boot_need(stream.write(raw)==len(raw),"Bootstrap short write")
        stream.flush();os.fsync(stream.fileno())
    boot_sync(path.parent)
    boot_need(boot_read(path,len(raw))==raw,"Bootstrap receipt readback")

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--source-sha256",required=True);args=parser.parse_args()
    os.umask(0o077)
    entry=Path(__file__).absolute()
    boot_need(entry.parent==OWN and entry.name=="full_head_once.py" and Path.cwd()==OWN,"Fixed entry/cwd")
    boot_need(boot_sha(boot_read(entry,65536))==args.source_sha256,"Entry source identity")
    attempt=OWN/"attempt_v1"
    attempt.mkdir(mode=0o700,exist_ok=False);boot_sync(OWN)
    public=attempt/"public";private=attempt/"private"
    public.mkdir(mode=0o700);private.mkdir(mode=0o700);boot_sync(attempt)
    started=time.monotonic();cpu_started=time.process_time()
    progress={"stage":"bootstrap"};failure=None;trace=None
    common=None;adapter=None;budget=None;row_evidence=None;fixed=None
    load_fixed_dispatch_started=False
    audit=[];result={"schema":"wsp31-full90-joint-outer-result-v1","status":"INCOMPLETE",
        "source_sha256":args.source_sha256,"plan_sha256":PLAN_SHA,"proposal_sha256":PROPOSAL_SHA,
        "controller_complete":False,"accepted_candidate":False,"original_parent_retained":True,
        "original_results_rewritten":False,"original_gate_relaxed":False,
        "prior_primary_secondary_roles_preserved":True,
        "full_model_or_oracle_calls":0,"baseline_forwards":0,"cached_candidate_screens":0,
        "candidate_serializations":0,"checkpoint_writes":0,"backpropagation_calls":0,"training_steps":0,
        "QP_calls":0,"QCQP_calls":0,"conic_solver_calls":0,"covariance_calculations":0,
        "test_examples":0,"new_scales":0,"new_targets":0,"old_root_audit_reexecuted":False,
        "platform_exp_calls":0,"platform_log_calls":0,"adaptive_precision":False,
        "analytic_derivative_based_planning":True,"fully_derivative_free":False,
        "machine_F64_exclusion_claim":False,"global_NDU_or_live_trading_claim":False,
        "scope":"One original 90-word head, fixed H, fixed R/E and box. Only separately stated ideal-real outer domains."}
    def deadline(signum,frame):raise TimeoutError("Fixed 1800-second inner deadline")
    signal.signal(signal.SIGALRM,deadline);signal.setitimer(signal.ITIMER_REAL,1800)
    try:
        boot_save(public/"ATTEMPT_CLAIM.json",{"request_id":"wsp31-full90-ce-brier-outer-20261214-5177-v1",
            "source_sha256":args.source_sha256,"plan_sha256":PLAN_SHA,
            "utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "attempt_claim_created":True,"scientific_work_not_started_at_claim":True,
            "attempts_max":1,"no_retry":True,"inner_seconds":1800,"outer_hard_seconds":2400})
        available=os.sched_getaffinity(0);boot_need(bool(available),"No admitted CPU")
        os.sched_setaffinity(0,{min(available)})
        resource.setrlimit(resource.RLIMIT_AS,(4294967296,4294967296))
        for name in ("OPENBLAS_NUM_THREADS","OMP_NUM_THREADS","MKL_NUM_THREADS",
                     "NUMEXPR_NUM_THREADS","VECLIB_MAXIMUM_THREADS"):
            os.environ[name]="1"
        plan_raw=boot_read(OWN/"RUN_PLAN.json",65536)
        boot_need(boot_sha(plan_raw)==PLAN_SHA,"Frozen plan identity")
        plan=json.loads(plan_raw)
        boot_need(plan["own_directory"]==str(OWN) and plan["budgets"]["attempts"]==1
                  and plan["budgets"]["inner_seconds"]==1800 and plan["budgets"]["LP_calls"]==1,
                  "Frozen plan execution contract")
        by_name={item["file"]:item for item in plan["source_files"]}
        boot_need(len(by_name)==len(HELPERS) and set(by_name)==set(HELPERS),"Exact helper whitelist")
        for name in HELPERS:
            item=by_name[name];raw=boot_read(OWN/name,item["bytes"])
            boot_need(len(raw)==item["bytes"] and boot_sha(raw)==item["sha256"],"Helper identity: "+name)
            audit.append({"path":str(OWN/name),"bytes":len(raw),"sha256":boot_sha(raw)})
        sys.path.insert(0,str(OWN))
        common=importlib.import_module("common")
        boot_need(Path(common.__file__).absolute()==OWN/"common.py","Common module path")
        budget=common.Budget()
        common.save_json(public/"STARTED.json",{"source_sha256":args.source_sha256,"plan_sha256":PLAN_SHA,
            "budgets":plan["budgets"],"scientific_work_completed_at_start":0})
        proposal_raw=common.bound(dict(plan["proposal"],path=str(OWN/plan["proposal"]["file"])),audit)
        common.need(common.sha(proposal_raw)==PROPOSAL_SHA,"Proposal identity")
        proposal=common.parse(proposal_raw)
        common.bound(dict(plan["derivation"],path=str(OWN/plan["derivation"]["file"])),audit)
        common.need(proposal["parent"]=="trained_anchored_folded" and
            proposal["domain"]["protected_rows"]==6792 and proposal["domain"]["target_original_row_id"]==0
            and proposal["domain"]["radius"]=="1" and proposal["domain"]["tau"]=="1/1048576"
            and proposal["budgets"]["LP_run_calls"]==1 and proposal["dual"]["reconstructions"]==2,
            "Original finite proposal contract")
        free=os.statvfs(OWN)
        common.need(free.f_bavail*free.f_frsize>=plan["storage"]["minimum_free_bytes_before_input_arithmetic"],
                    "Insufficient admitted evidence storage before scientific input arithmetic")
        runtime=plan["runtime"]
        common.need(tuple(sys.version_info[:3])==tuple(runtime["python_version"]) and
                    str(Path(sys.executable).absolute())==runtime["interpreter"],"Interpreter identity")
        executable=common.regular(runtime["interpreter"],33554432)
        common.need(common.sha(executable)==runtime["python_executable_sha256"],"Interpreter ELF identity")
        audit.append({"path":runtime["interpreter"],"bytes":len(executable),"sha256":common.sha(executable)})
        for binding in runtime["binary_bindings"]:common.bound(binding,audit)
        common.need(Path(runtime["deps_root"]).resolve(strict=True)==Path(runtime["deps_root"]),"Dependency root path")
        sys.path.append(runtime["deps_root"])
        modules={}
        for name in HELPERS[1:]:
            module=importlib.import_module(name[:-3])
            common.need(Path(module.__file__).absolute()==OWN/name,"Imported helper path")
            modules[name]=module
        adapter=modules["proposal_adapter.py"]
        profile=adapter.assert_profile()
        import numpy,scipy
        common.need(Path(numpy.__file__).resolve().is_relative_to(Path(runtime["deps_root"])) and
                    Path(scipy.__file__).resolve().is_relative_to(Path(runtime["deps_root"])) and
                    Path(adapter.hcore.__file__).resolve()==Path(runtime["deps_root"])/"scipy/optimize/_highspy/_core.cpython-312-x86_64-linux-gnu.so",
                    "Imported numerical package roots")
        common.need(adapter.RUN_CALLS==0 and adapter.OPTIONS["time_limit"]==600.0 and
                    adapter.OPTIONS["threads"]==1,"Fixed single LP profile")
        common.save_json(public/"PROFILE.json",{"profile":profile,
            "interpreter_sha256":runtime["python_executable_sha256"],
            "binary_bindings":[{"bytes":b["bytes"],"sha256":b["sha256"]} for b in runtime["binary_bindings"]],
            "old_solver_qualification_reexecuted":False,"single_CPU_affinity":sorted(os.sched_getaffinity(0)),
            "dependency_installations":0,"runtime_scope":runtime["profile_scope"]})
        progress["stage"]="retained_input_binding"
        load_fixed_dispatch_started=True
        fixed=modules["retained_inputs.py"].load_fixed(proposal,plan,audit,budget)
        common.save_json(public/"INPUT_BINDING.json",{"original_protocol_sha256":proposal["original_protocol_sha256"],
            "parent_sha256":proposal["inputs"]["parent"]["sha256"],
            "fixed_inputs":[{"name":k,"bytes":v["bytes"],"sha256":v["sha256"]} for k,v in proposal["inputs"].items()],
            "reused_probability_evidence":[{"name":v["name"],"bytes":v["bytes"],"sha256":v["sha256"]}
                                          for v in proposal["reused_probability_evidence"]],
            "prior_root_audit_result_sha256":plan["provenance_files"]["root_audit_result"]["sha256"],
            "input_files":fixed["input_file_bindings"],"input_bytes":fixed["input_bytes"],
            "npz_inventory_members":16,"npz_payload_members":fixed["npz_payloads"],
            "original_train_or_test_loaders_opened":0,"provenance_scope":fixed["provenance_scope"]})
        row_evidence=common.RowEvidence(private,budget)
        problem_module=modules["joint_problem.py"]
        problem=problem_module.assemble_exact(fixed,budget,row_evidence,private,progress)
        progress["stage"]="floating_proposal_construction"
        c,matrix,lower,cl,cu,layout,summary=problem_module.numerical_proposal(problem,budget)
        common.save_json(public/"ASSEMBLY.json",{"protected_rows":len(problem["R"]),
            "Brier_qualified_rows":len(problem["Brier_eligible_ranks"]),
            "Brier_cut_omissions":len(problem["Brier_omitted"]),
            "required_CE_rows":budget.counts["CE_cuts"],"R_and_E_unchanged":True,
            "numeric_proposal":summary,"row_evidence_chunks":row_evidence.files,
            "candidate_acceptance_from_necessary_cuts":False})
        if time.monotonic()-started>1080:
            result["status"]="UNRESOLVED_PRE_LP_RESOURCE_RESERVATION"
        else:
            progress["stage"]="one_floating_LP"
            budget.add("lp_dispatch_intents")
            common.save_json(public/"LP_DISPATCH_INTENT.json",{"intent":1,"source_sha256":args.source_sha256,
                "plan_sha256":PLAN_SHA,"maximum_h_run_calls":1,"solver_time_limit_seconds":600,
                "matrix_rows":matrix.shape[0],"matrix_columns":matrix.shape[1],"row_layout":layout,
                "no_second_solver":True,"floating_status_cannot_certify_domain":True})
            lp=adapter.solve(c,matrix,lower,cl,cu)
            common.need(adapter.RUN_CALLS==1 and lp["run_calls"]==1,"Single actual LP call")
            common.save_json(private/"LP_PROPOSAL.json",lp)
            result["solver"]={k:v for k,v in lp.items() if k not in ("col_value","row_dual","col_dual")}
            progress["stage"]="two_exact_weak_duals"
            duals=modules["exact_duals.py"].make_duals(problem,layout,lp,budget,private)
            result["duals"]=duals
            result["status"]=duals["status"] if duals["valid"] else "UNRESOLVED_MULTIPLIER_PROPOSAL"
        common.need(not any(name in sys.modules for name in ("torch","qvi_io","numpy_oracle","full_forward")),
                    "Unexpected model/training module imported")
        result["controller_complete"]=True;progress["stage"]="complete"
    except BaseException as error:
        failure={"type":type(error).__name__,"message":str(error),"stage":dict(progress)}
        trace=traceback.format_exc()
        result["status"]="UNRESOLVED_INCOMPLETE_ATTEMPT";result["controller_complete"]=False
        if "duals" in result:result["partial_duals_not_aggregate_claim"]=result.pop("duals")
    finally:
        signal.setitimer(signal.ITIMER_REAL,0)
        if budget is not None:
            calls=int(adapter.RUN_CALLS) if adapter is not None else 0
            budget.counts["lp_run_calls"]=calls
            if calls>1:
                failure={"type":"ContractError","message":"Single LP counter exceeded","stage":dict(progress)}
                result["status"]="UNRESOLVED_COUNTER_CONTRACT";result["controller_complete"]=False
    # Only evidence serialization, hashing, and already accumulated counters below.
    result.update(failure=failure,progress=progress,
        counts=budget.counts if budget is not None else None,
        wall_seconds=time.monotonic()-started,cpu_seconds=time.process_time()-cpu_started)
    result["load_fixed_dispatch_started"]=load_fixed_dispatch_started
    result["fixed_inputs_assembled_successfully"]=fixed is not None
    if fixed is not None:
        result["numeric_rows_decoded_by_member"]=fixed["reader"].numeric_rows_by_member
    if common is None:
        boot_save(public/"EARLY_FAILURE.json",result)
        print(json.dumps({"event":"early_attempt_failure","status":result["status"],
                          "failure":failure,"original_attempt_preserved":True,"no_retry":True}),flush=True)
        return 1
    finalization_errors=[]
    def retain_metadata(action,name):
        try:return action()
        except BaseException as error:
            finalization_errors.append({"step":name,"type":type(error).__name__,"message":str(error)})
            return None
    if row_evidence is not None:retain_metadata(row_evidence.finish,"pending_row_chunk")
    retain_metadata(lambda:common.save_json(private/"INPUT_AUDIT.json",{"reads":audit,
        "load_fixed_dispatch_started":load_fixed_dispatch_started,
        "fixed_inputs_assembled_successfully":fixed is not None,"source_or_model_files_modified":False}),"input_audit")
    if failure is not None:
        retain_metadata(lambda:common.save_json(private/"FAILURE.json",dict(failure,traceback=trace)),"private_failure")
    private_inventory=retain_metadata(lambda:common.inventory(private),"private_inventory")
    result["private_artifacts"]=private_inventory
    result["output_bytes_charged_before_final_public"]=dict(common.OUTPUT_CHARGED)
    if finalization_errors:
        result["status_before_evidence_failure"]=result["status"]
        result["status"]="UNRESOLVED_EVIDENCE_INCOMPLETE";result["controller_complete"]=False
        result["evidence_finalization_errors"]=finalization_errors
        if "duals" in result:result["partial_duals_not_aggregate_claim"]=result.pop("duals")
    try:
        result_id=common.save_json(public/"RESULTS.json",result)
        manifest_id=common.save_json(public/"MANIFEST.json",{"public_files":common.inventory(public),
            "private_files":private_inventory,"private_inventory_complete":private_inventory is not None,
            "evidence_finalization_errors":finalization_errors})
        complete_id=common.save_json(public/"COMPLETE.json",{"status":result["status"],
            "controller_complete":result["controller_complete"],"result":result_id,"manifest":manifest_id,
            "counts":budget.counts if budget is not None else None,
            "accepted_candidate":False,"original_parent_retained":True,
            "machine_F64_or_full_model_exclusion":False,"no_retry":True})
        print(json.dumps({"event":"full_head_outer_attempt_complete","status":result["status"],
            "controller_complete":result["controller_complete"],"result":result_id,"complete":complete_id,
            "counts":budget.counts if budget is not None else None,
            "accepted_candidate":False,"original_parent_retained":True},sort_keys=True),flush=True)
    except BaseException as error:
        print(json.dumps({"event":"EVIDENCE_FINALIZATION_FAILED","type":type(error).__name__,
            "message":str(error),"prior_status":result["status"],"progress":progress,
            "counts":budget.counts if budget is not None else None,"existing_attempt_preserved":True,
            "no_retry":True},sort_keys=True),flush=True)
        return 2
    return 0 if failure is None and not finalization_errors else 1

if __name__=="__main__":
    try:raise SystemExit(main())
    except SystemExit:raise
    except BaseException as error:
        print(json.dumps({"event":"ENTRY_OR_EXISTING_CLAIM_REJECTED","type":type(error).__name__,
            "message":str(error),"no_retry":True,"existing_attempt_not_removed":True},sort_keys=True),flush=True)
        raise SystemExit(2)
