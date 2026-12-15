"""One registered CE-only followup. No original module, model, exp, QP or training call."""
from pathlib import Path
import argparse,hashlib,importlib,json,os,resource,signal,stat,sys,time,traceback
OWN=Path("/home/qian-qi/qvi_readout_20261214_5177_v1/wsp31_repair_20261214_v1/label_retention_ce_only_outer_v1")
KEY="wsp31-ce-only-outer-20261215-5177-v1"
HELPERS=("common.py","cached_problem.py","exact_ce_dual.py","proposal_adapter.py")
START=time.monotonic()
CPU_START=time.process_time()
def require(ok,why):
    if not ok:raise RuntimeError(why)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def read(path,cap):
    path=Path(path)
    require(path.is_absolute() and path.resolve(strict=True)==path,"Canonical bootstrap file")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        a=os.fstat(fd)
        require(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and 0<=a.st_size<=cap,"Bootstrap extent")
        with os.fdopen(os.dup(fd),"rb") as f:raw=f.read(cap+1)
        b=os.fstat(fd)
        require(len(raw)==a.st_size and all(getattr(a,k)==getattr(b,k) for k in
                ("st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns")),"Bootstrap stable read")
        return raw
    finally:os.close(fd)
def sync(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
def boot_doc(path,value):
    raw=(json.dumps(value,sort_keys=True,allow_nan=False)+"\n").encode()
    require(len(raw)<=65536,"Bootstrap evidence cap")
    with Path(path).open("xb") as f:
        require(f.write(raw)==len(raw),"Bootstrap short write")
        f.flush();os.fsync(f.fileno())
    sync(Path(path).parent)
def timeout(signum,frame):raise TimeoutError("Frozen 300-second scientific window exhausted")
def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--plan",required=True);parser.add_argument("--plan-sha256",required=True)
    parser.add_argument("--out",required=True);args=parser.parse_args()
    os.umask(0o077)
    sys.set_int_max_str_digits(50000)
    require(Path(__file__).absolute()==OWN/"ce_only_once.py" and Path.cwd()==OWN,"Fixed entry and cwd")
    require(Path(args.plan)==OWN/"RUN_PLAN.json" and Path(args.out)==OWN/"attempt_v1","Fixed plan/output")
    raw=read(Path(args.plan),131072)
    require(sha(raw)==args.plan_sha256,"Frozen plan hash")
    plan=json.loads(raw)
    require(plan["schema"]=="wsp31-independent-ce-only-plan-v1" and plan["request_id"]==KEY
            and plan["root"]==str(OWN) and plan["out"]==args.out,"Frozen request identity")
    require(plan["source"]["file"]=="ce_only_once.py" and
            sha(read(OWN/"ce_only_once.py",65536))==plan["source"]["sha256"],"Entry source identity")
    out=Path(args.out)
    out.mkdir(mode=0o700,exist_ok=False);sync(OWN)
    public=out/"public";private=out/"private"
    public.mkdir(mode=0o700);private.mkdir(mode=0o700);sync(out)
    boot_doc(public/"ATTEMPT_CLAIM.json",{"request_id":KEY,"plan_sha256":args.plan_sha256,
        "source_sha256":plan["source"]["sha256"],"attempts_max":1,"scientific_work_started":False,
        "no_retry":True,"original_results_rewritten":False})
    common=None;budget=None;cache=None;adapter=None;proposal=None;shortcut=None;dual=None
    input_started=False;prefix_complete=False;all_cached_rows_complete=False
    lp_dispatch=False;failure=None;audit=[];stage="bootstrap";final_errors=[]
    result={"schema":"wsp31-independent-ce-only-result-v1","status":"INCOMPLETE",
        "request_id":KEY,"plan_sha256":args.plan_sha256,"source_sha256":plan["source"]["sha256"],
        "controller_complete":False,"accepted_candidate":False,"original_parent_retained":True,
        "original_results_rewritten":False,"original_gates_relaxed":False,
        "model_forwards":0,"baseline_forwards":0,"new_exp_enclosures":0,"new_gradient_intervals":0,
        "platform_exp_log_calls":0,"QP_calls":0,"BP_calls":0,"training_steps":0,"test_examples":0,
        "candidate_serializations":0,"candidate_screens":0,"new_targets":0,"new_model_scales":0,
        "old_root_audit_reexecuted":False,"Brier_rows_and_multipliers_in_new_LP":0,
        "analytic_derivative_based_planning":True,"fully_derivative_free":False,
        "machine_F64_exclusion_claim":False,"full_model_NDU_or_live_trading_claim":False,
        "scope":"Frozen ideal-real affine 90-word head; original R/E/radius/tau; label and per-row CE necessary outer domain"}
    signal.signal(signal.SIGALRM,timeout)
    remaining=300-(time.monotonic()-START)
    require(remaining>0,"Scientific window unavailable")
    signal.setitimer(signal.ITIMER_REAL,remaining)
    try:
        require(plan["budgets"]["inner_seconds"]==300 and plan["budgets"]["LP_calls_max"]==1
                and plan["budgets"]["LP_seconds"]==120
                and plan["budgets"]["latest_LP_dispatch_seconds"]==150,
                "Frozen operation/time budget")
        require(len(os.sched_getaffinity(0))==1,"One actual ROG CPU")
        require(resource.getrlimit(resource.RLIMIT_AS)==(1984*1024**2,)*2
                and resource.getrlimit(resource.RLIMIT_CPU)==(320,320),"Actual ROG child resource limits")
        require(list(sys.version_info[:3])==[3,12,16],"Existing qualified Python version")
        free=os.statvfs(OWN)
        require(free.f_bavail*free.f_frsize>=268435456,"Minimum evidence disk 256MiB")
        table={x["file"]:x for x in plan["helpers"]}
        require(len(table)==4 and set(table)==set(HELPERS),"Exact local module whitelist")
        for name in HELPERS:
            spec=table[name];b=read(OWN/name,spec["bytes"])
            require(len(b)==spec["bytes"] and sha(b)==spec["sha256"],"Helper SHA: "+name)
            audit.append({"path":str(OWN/name),"bytes":len(b),"sha256":sha(b)})
        sys.path.insert(0,str(OWN))
        common=importlib.import_module("common")
        cp=importlib.import_module("cached_problem")
        ed=importlib.import_module("exact_ce_dual")
        for module,name in ((common,"common.py"),(cp,"cached_problem.py"),(ed,"exact_ce_dual.py")):
            require(Path(module.__file__).absolute()==OWN/name,"Imported source path")
        budget=common.Budget()
        require(budget.counts.keys()==plan["operation_caps"].keys(),"Frozen counted operations")
        require(common.LIMITS==plan["operation_caps"],"Exact counted operation ceilings")
        common.save_json(public/"STARTED.json",{"request_id":KEY,"budgets":plan["budgets"],
            "scientific_work_started":False,"initial_stage":stage})
        stage="cached_input_prefix"
        input_started=True
        cache=cp.CachedRows(plan,budget,audit)
        cache.prefix();prefix_complete=True
        stage="exact_old_dual_scale"
        shortcut=ed.rescale_old_CE_dual(cache,budget,private)
        common.save_json(public/"DUAL_SCALE_SUMMARY.json",shortcut)
        if shortcut["strictly_below_tau"]:
            result["status"]="CERTIFIED_IDEAL_CE_LABEL_OUTER_EXCLUSION_BY_FIXED_DUAL_SCALE"
            result["no_new_LP_reason"]="Exact registered old-dual family already gives U < original tau"
        else:
            stage="complete_cached_rows"
            problem=cache.complete();all_cached_rows_complete=True
            for binding in plan["runtime"]["binary_bindings"]:common.bound(binding,audit)
            for name in ("OMP_NUM_THREADS","OPENBLAS_NUM_THREADS","MKL_NUM_THREADS",
                         "NUMEXPR_NUM_THREADS","VECLIB_MAXIMUM_THREADS"):
                os.environ[name]="1"
            sys.path.insert(1,plan["runtime"]["deps_root"])
            adapter=importlib.import_module("proposal_adapter")
            require(Path(adapter.__file__).absolute()==OWN/"proposal_adapter.py","New fixed adapter path")
            require(adapter.OPTIONS["time_limit"]==120.0 and adapter.RUN_CALLS==0,"One bounded independent LP")
            stage="build_independent_CE_only_LP"
            c,matrix,lo,cl,cu,matrix_summary=cp.numerical_proposal(problem,budget)
            common.save_json(public/"NUMERIC_PROPOSAL_MATRIX.json",matrix_summary)
            require(time.monotonic()-START<=150,"No LP dispatch after 150 seconds")
            budget.add("lp_dispatch_intents");lp_dispatch=True
            common.save_json(public/"LP_DISPATCH_INTENT.json",{
                "request_id":KEY,"at_most_one_call":True,"rows":67929,"columns":91,
                "Brier_rows":0,"time_limit_seconds":120,"controller_elapsed":time.monotonic()-START})
            stage="one_independent_CE_only_LP"
            try:
                proposal=adapter.solve(c,matrix,lo,cl,cu)
            finally:
                budget.add("lp_run_calls",adapter.RUN_CALLS)
            common.save_json(private/"LP_PROPOSAL.json",proposal)
            result["solver"]={k:v for k,v in proposal.items() if k not in ("col_value","row_dual","col_dual")}
            del c,matrix,lo,cl,cu
            stage="original_exact_CE_only_dual"
            dual=ed.one_LP_exact_dual(problem,proposal,budget,private)
            common.save_json(public/"INDEPENDENT_CE_DUAL_SUMMARY.json",dual)
            result["status"]=("CERTIFIED_IDEAL_CE_LABEL_OUTER_EXCLUSION_BY_INDEPENDENT_LP"
                              if dual.get("valid") and dual["strictly_below_tau"]
                              else "UNRESOLVED_ONE_INDEPENDENT_CE_ONLY_LP")
        result["controller_complete"]=True
        stage="scientific_steps_complete"
    except BaseException as error:
        failure={"error_type":type(error).__name__,"message":str(error)[:2048],"stage":stage}
        result["status"]="ERROR_OR_BUDGET_UNRESOLVED"
        try:
            if common:common.save_json(private/"FAILURE_TRACE.json",{"failure":failure,
                "trace":traceback.format_exc()[:32768]})
            else:boot_doc(public/"BOOTSTRAP_FAILURE.json",failure)
        except BaseException as writing:
            final_errors.append({"operation":"failure_receipt","error_type":type(writing).__name__})
    finally:
        signal.setitimer(signal.ITIMER_REAL,0)
        result.update(failure=failure,stage=stage,
            cached_load_dispatch_started=input_started,
            cached_prefix_assembled_successfully=prefix_complete,
            all_6792_cached_rows_assembled_successfully=all_cached_rows_complete,
            lp_dispatch_intent=lp_dispatch,
            actual_LP_run_calls=adapter.RUN_CALLS if adapter else 0,
            counts=budget.counts if budget else {},
            dual_scale=shortcut,independent_CE_dual=dual,
            wall_seconds=time.monotonic()-START,CPU_seconds=time.process_time()-CPU_START,
            source_scope_trust="Cached coefficient provenance remains that of the preserved full90 producer and separately reported root audit")
        if common:
            try:
                common.save_json(private/"INPUT_AUDIT.json",{"files":audit,
                    "cached_load_dispatch_started":input_started,
                    "cached_prefix_assembled_successfully":prefix_complete,
                    "all_6792_cached_rows_assembled_successfully":all_cached_rows_complete,
                    "chunks_started":sorted(cache.loaded) if cache else [],
                    "no_checkpoint_NPZ_read":True,"old_source_imports":0,
                    "probability_intervals_and_CE_cuts_reused_without_new_exp_or_gradient_arithmetic":True})
            except BaseException as writing:final_errors.append(
                    {"operation":"INPUT_AUDIT.json","error_type":type(writing).__name__})
            try:result["private_artifacts"]=common.inventory(private)
            except BaseException as writing:final_errors.append(
                {"operation":"private_inventory","error_type":type(writing).__name__})
            result["evidence_finalization_errors"]=list(final_errors)
            try:
                identity=common.save_json(public/"RESULTS.json",result)
                manifest=common.save_json(public/"MANIFEST.json",{
                    "schema":"ce-only-followup-artifact-manifest-v1",
                    "private_files":result.get("private_artifacts",[]),
                    "public_files":common.inventory(public),
                    "private_inventory_complete":"private_artifacts" in result,
                    "evidence_finalization_errors":list(final_errors),
                    "source_sha256":plan["source"]["sha256"],"plan_sha256":args.plan_sha256})
                common.save_json(public/"COMPLETE.json",{
                    "controller_complete":result["controller_complete"],
                    "status":result["status"],"results":identity,"manifest":manifest,
                    "evidence_finalization_errors":list(final_errors),
                    "accepted_candidate":False,"original_parent_retained":True})
            except BaseException as writing:final_errors.append(
                {"operation":"final_public_evidence","error_type":type(writing).__name__})
        else:
            try:boot_doc(public/"UNRESOLVED_BOOTSTRAP.json",result)
            except BaseException as writing:final_errors.append(
                {"operation":"fallback_public","error_type":type(writing).__name__})
        print(json.dumps({"status":result["status"],"controller_complete":result["controller_complete"],
            "actual_LP_run_calls":result["actual_LP_run_calls"],"wall_seconds":result["wall_seconds"],
            "finalization_errors":final_errors,"out":str(out)},sort_keys=True),flush=True)
    return 0 if result["controller_complete"] and not final_errors else 1
if __name__=="__main__":raise SystemExit(main())
