"""One retained-data rational comparison; no original audit, model, or solver replay."""
import argparse,hashlib,json,os,resource,shutil,signal,stat,time
from pathlib import Path
from fractions import Fraction as F

def need(ok,msg):
    if not ok:raise ValueError(msg)
def canon(x):return json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False)
def sha(b):return hashlib.sha256(b).hexdigest()
def identity(b):return {"bytes":len(b),"sha256":sha(b)}
def readpin(pin):
    fd=os.open(pin["path"],os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd)
        need(stat.S_ISREG(a.st_mode) and a.st_size==pin["bytes"]<=1048576,"input extent")
        with os.fdopen(os.dup(fd),"rb") as f:b=f.read(pin["bytes"]+1)
        z=os.fstat(fd)
        need((a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==
             (z.st_dev,z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns),"stable input")
        need(identity(b)=={k:pin[k] for k in ("bytes","sha256")},"exact original input bytes")
        return json.loads(b)
    finally:os.close(fd)
def fraction(s):
    need(type(s) is str and 0<len(s)<=2048,"bounded rational text")
    v=F(s);need(str(v)==s,"canonical exact rational")
    return v
def save(root,name,obj):
    b=(canon(obj)+"\n").encode();need(len(b)<=1048576,"output cap")
    with (root/name).open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
    return identity(b)

def main():
    ap=argparse.ArgumentParser();ap.add_argument("--source-sha256",required=True)
    ap.add_argument("--plan-sha256",required=True);a=ap.parse_args()
    start=time.perf_counter();cpu=time.process_time();here=Path(__file__).resolve().parent
    need(sha(Path(__file__).read_bytes())==a.source_sha256,"source frozen")
    pb=(here/"PLAN.json").read_bytes();need(sha(pb)==a.plan_sha256,"plan frozen")
    plan=json.loads(pb);lim=plan["limits"]
    available=sorted(os.sched_getaffinity(0));need(bool(available),"CPU available")
    os.sched_setaffinity(0,{available[0]})
    resource.setrlimit(resource.RLIMIT_AS,(lim["address_space_bytes"],)*2)
    resource.setrlimit(resource.RLIMIT_CPU,(lim["CPU_seconds"],)*2)
    resource.setrlimit(resource.RLIMIT_FSIZE,(lim["output_bytes"],)*2)
    def expired(_s,_f):raise TimeoutError("single scalar comparison deadline")
    signal.signal(signal.SIGALRM,expired);signal.alarm(lim["inner_wall_seconds"])
    root=Path(plan["output"]);files={};created=False;status="FAILED_NO_RETRY"
    error=None;proof=None;summary=None
    counts={"prior_JSON_documents_decoded":0,"three_input_documents_decoded":0,
            "exact_rational_inputs":0,"threshold_products":0,
            "bound_gap_subtractions":0,"strict_exclusion_comparisons":0}
    try:
        need(root.parent.is_dir() and shutil.disk_usage(root.parent).free>=
             lim["minimum_free_disk_bytes"],"bounded output admission")
        root.mkdir(exist_ok=False);created=True;(root/"private").mkdir()
        files["STARTED.json"]=save(root,"STARTED.json",{
           "request_id":plan["request_id"],"source_sha256":a.source_sha256,
           "plan_sha256":a.plan_sha256,"one_attempt":True,"prior_audit_replayed":False})
        binding=plan["input_binding"]
        old=readpin(binding["prior_public_result"]);private=readpin(binding["prior_private_reconstruction"])
        counts["prior_JSON_documents_decoded"]=2
        three=readpin(binding["three_inputs"]);counts["three_input_documents_decoded"]=1
        need(old["status"]==plan["preserve_prior_status"] and old["error"] is None,
             "original successful unresolved status retained")
        sm=old["summary"]
        need(private["public_summary"]=={k:v for k,v in sm.items() if k!="private_reconstruction"},
             "prior public/private summary chain")
        need(sm["supported_rows"]==38 and sm["unresolved_supported_row_count"]==
             sm["unresolved_supported_state_count"]==1 and
             not sm["fixed_target_safe_OR_reference_box_excluded"],
             "original one unresolved positive support")
        need(len(private["support_rows"])==38 and
             sum(r["closed_row_necessity_proven"] is True for r in private["support_rows"])==37,
             "remaining37 prior proved necessary closed comparisons")
        unresolved=[r for r in private["support_rows"] if r["closed_row_necessity_proven"] is False]
        need(len(unresolved)==1 and unresolved[0]["role"]=="non_target_T","one unresolved row")
        row=unresolved[0]
        branches=private["unresolved_safe_action_branches"];need(len(branches)==1,"one retained branch")
        branch=branches[0]
        need(branch["supported_rows"]==[row["original_support"]["row"]] and
             len(branch["safe_actions"])==2 and branch["A_action"] in branch["safe_actions"] and
             len(branch["not_certified_A_dominated_safe_alternatives"])==1,
             "exact retained two-safe branch")
        states=[s for s in private["selected_states"]
                if s["world"]==branch["world"] and s["state_index"]==branch["state_index"]]
        need(len(states)==1,"one original state record")
        state=states[0];alt=branch["not_certified_A_dominated_safe_alternatives"][0]
        need(state["common_safe_actions"]==branch["safe_actions"] and
             set(branch["safe_actions"])=={branch["A_action"],alt} and
             row["original_support"]["target"]==branch["A_action"] and
             row["original_support"]["competitor"] not in branch["safe_actions"],
             "original row A-minus-unsafe and complete safe set")
        bounds=state["safe_alternative_box_bounds"]
        need(len(bounds)==1 and bounds[0]["alternative_safe_action"]==alt and
             bounds[0]["nominal_radius_exact"]=="1/16" and
             bounds[0]["A_score_weakly_dominates_whole_box"] is False,
             "one original nominal alternative lower bound")
        need(three=={"schema":"safe-OR-three-inputs-v1",
             "upper_by_radius_exact":sm["uncapped_upper_by_radius_exact"],
             "positive_multiplier_exact":row["mu_exact"],
             "nominal_alternative_lower_bound_exact":bounds[0]["box_min_exact"]},
             "frozen three inputs exactly extracted from original proof")
        need(row["mu_exact"]==row["original_support"]["mu_exact"],"original multiplier identity")
        radii={k:fraction(v) for k,v in plan["radii_exact"].items()}
        need(F(0)<radii["work"]<radii["serialization_guard"]<radii["nominal"]==F(1,16),
             "three nested distinct radii")
        mu=fraction(three["positive_multiplier_exact"])
        L=fraction(three["nominal_alternative_lower_bound_exact"])
        need(mu>0 and L<0,"positive original multiplier and unresolved nominal lower bound")
        ell=min(F(0),L);threshold=mu*ell;counts["threshold_products"]=1
        cases={}
        for name,radius in radii.items():
            upper=fraction(three["upper_by_radius_exact"][plan["upper_key"][name]])
            gap=threshold-upper;passed=upper<threshold
            counts["bound_gap_subtractions"]+=1;counts["strict_exclusion_comparisons"]+=1
            cases[name]={"radius_exact":str(radius),"original_upper_exact":str(upper),
                 "safe_OR_necessary_weighted_lower_exact":str(threshold),
                 "strict_certificate_gap_exact":str(gap),
                 "strict_certificate_gap_float_display":float(gap),
                 "comparison":"<" if upper<threshold else "=" if upper==threshold else ">",
                 "closed_safe_OR_reference_domain_excluded":passed,
                 "first_index_safe_OR_reference_domain_excluded":passed,
                 "nominal_lower_is_conservative_for_this_radius":name!="nominal",
                 "actual_BLAS_domain_excluded":False}
        counts["exact_rational_inputs"]=8
        passed=sum(x["closed_safe_OR_reference_domain_excluded"] for x in cases.values())
        status=("ALL_THREE_FIXED_TARGET_SAFE_OR_REFERENCE_BOXES_EXCLUDED" if passed==3 else
                "SOME_REFERENCE_BOXES_EXCLUDED" if passed else "SAFE_OR_REFERENCE_NOT_EXCLUDED")
        proof={"three_inputs":three,"ell_nominal_exact":str(ell),
               "threshold_exact":str(threshold),"cases":cases,
               "inherited_37_closed_necessary_rows":37,"same_original_positive_mu":True,
               "same_original_q_direction":True,"all_safe_OR_lower_proof":
               "If safe winner is A or b, A-u >= min(0,L_nominal). All other37 supported rows >=0.",
               "closed_outer_domain_includes_first_index":True,
               "zero_gap_not_claimed_excluded":True,"input_binding":binding}
        files["private/EXACT_SCALAR_PROOF.json"]=save(root,"private/EXACT_SCALAR_PROOF.json",proof)
        summary={"radii":{k:{"radius_exact":v["radius_exact"],
                   "closed_reference_OR_excluded":v["closed_safe_OR_reference_domain_excluded"],
                   "first_index_reference_OR_excluded":v["first_index_safe_OR_reference_domain_excluded"],
                   "strict_gap_positive":v["closed_safe_OR_reference_domain_excluded"],
                   "nominal_lower_is_conservative":v["nominal_lower_is_conservative_for_this_radius"]}
                   for k,v in cases.items()},
                 "private_proof":files["private/EXACT_SCALAR_PROOF.json"],
                 "scope":plan["scope"],"actual_BLAS_F64_exclusion":False,
                 "prior_unresolved_status_unchanged":True}
    except BaseException as exc:error={"type":type(exc).__name__,"message":str(exc)[:1200]}
    finally:
        signal.alarm(0)
        result={"schema":"safe-OR-scalar-result-v1","request_id":plan["request_id"],
            "status":status,"error":error,"counts":counts,"summary":summary,
            "source_sha256":a.source_sha256,"plan_sha256":a.plan_sha256,
            "prior_audit_replayed":False,"new_LP_QP_DP_model_H_candidate":0,
            "old_inputs_modified":False,"wall_seconds":time.perf_counter()-start,
            "CPU_seconds":time.process_time()-cpu}
        if created:
            files["RESULTS.json"]=save(root,"RESULTS.json",result)
            save(root,"OUTPUT_MANIFEST.json",{"files":files})
        else:print(canon(result))
    return 1 if error else 0
if __name__=="__main__":raise SystemExit(main())
