"""Independent exact arithmetic audit of retained PG3 output; producer modules never imported."""
from pathlib import Path
from fractions import Fraction as F
import argparse,base64,gzip,hashlib,io,json,os,resource,signal,stat,time,traceback

COUNTS={"checks":0,"exact_primary_root_inputs":0,"root_distributions":0,"stored_risk_atoms":0,
        "group_mixtures":0,"new_model_calls":0,"new_DP_passes":0,"new_candidates":0,
        "new_solver_calls":0,"new_native_calls":0,"producer_imports":0}
def need(ok,msg):
    COUNTS["checks"]+=1
    if not ok:raise ValueError(msg)
def ident(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def canonical(x):return json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
def parse(b):
    def pairs(rows):
        out={}
        for k,v in rows:
            need(k not in out,"duplicate key");out[k]=v
        return out
    def bad(_):raise ValueError("nonfinite JSON")
    return json.loads(b,object_pairs_hook=pairs,parse_constant=bad)
def read(p,pin,limit=2*1024*1024):
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd)
        need(stat.S_ISREG(a.st_mode) and a.st_size==pin["bytes"]<=limit,"bounded exact input")
        with os.fdopen(os.dup(fd),"rb") as f:b=f.read(limit+1)
        c=os.fstat(fd)
        need((a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==
             (c.st_dev,c.st_ino,c.st_size,c.st_mtime_ns,c.st_ctime_ns),"stable input")
        need(ident(b)==pin,"whole input digest");return b
    finally:os.close(fd)
def Q(s):
    need(type(s) is str and len(s)<=65536,"exact rational string")
    x=F(s);need(str(x)==s,"canonical rational");return x
def eq(a,b,name):need(a==b,name)
WORLDS=tuple(f"{s}_{i:02d}" for s in ("iid","ood") for i in range(16))
LAWS=("learned","independent")
GROUPS=tuple(s+"/"+l for s in ("iid","ood") for l in LAWS)
ROOTS=tuple(w+"/"+l for w in WORLDS for l in LAWS)
ALPHA=F(1,20)
def root_aggregate(raw):
    eq(set(raw),set(ROOTS),"complete64 roots")
    values={k:Q(v) for k,v in raw.items()};COUNTS["exact_primary_root_inputs"]+=64
    groups={g:sum((v for k,v in values.items() if k.split("_")[0]+"/"+k.split("/")[1]==g),F(0))/16
            for g in GROUPS}
    mean=sum(values.values(),F(0))/64
    eq(mean,sum(groups.values(),F(0))/4,"four group/64 root identity")
    return values,groups,mean
def distribution(rows):
    need(type(rows) is list and 0<len(rows)<=1458,"bounded complete original distribution")
    d={}
    for pair in rows:
        need(type(pair) is list and len(pair)==2,"payoff-mass record")
        x,p=map(Q,pair);need(p>0 and x not in d,"positive unique original atoms")
        d[x]=p;COUNTS["stored_risk_atoms"]+=1
    eq(sum(d.values(),F(0)),F(1),"original root distribution mass")
    COUNTS["root_distributions"]+=1;return d
def metrics(d):
    eq(sum(d.values(),F(0)),F(1),"complete metric mass")
    xs=sorted(d);mass=F(0);tau=None
    for x in xs:
        mass+=d[x]
        if mass>=ALPHA:tau=x;break
    need(tau is not None,"lower quantile exists")
    below=sum((p for x,p in d.items() if x<tau),F(0))
    need(below<ALPHA<=below+d[tau],"first crossing lower quantile")
    loss=sum(((tau-x)*p for x,p in d.items() if x<tau),F(0))
    cvar=tau-loss/ALPHA
    primal=(sum((x*p for x,p in d.items() if x<tau),F(0))+
            tau*(ALPHA-below))/ALPHA
    eq(cvar,primal,"CVaR stop-loss and fractional boundary integral")
    mean=sum((x*p for x,p in d.items()),F(0))
    return {"mean":mean,"variance":sum((x*x*p for x,p in d.items()),F(0))-mean*mean,
            "negative_probability":sum((p for x,p in d.items() if x<0),F(0)),
            "expected_shortfall_at_zero":sum((-x*p for x,p in d.items() if x<0),F(0)),
            "lower_CVaR_5_percent":cvar}
def exact_string_map(d):return {k:str(v) for k,v in d.items()}
def display_map(d):return {k:{"exact":str(v),"approximate":float(v)} for k,v in d.items()}
def risk_aggregate(raw,reported,perworld):
    eq(set(raw),{"A","4","5"},"exact retained policy set")
    allmix={}
    for policy in ("A","4","5"):
        eq(set(raw[policy]),set(GROUPS),"risk group set");allmix[policy]={}
        for g in GROUPS:
            rows=raw[policy][g];eq(len(rows),16,"sixteen original roots before mixing")
            mixed={};one=[];terms=0
            for row in rows:
                d=distribution(row);terms+=len(d);one.append(metrics(d))
                for x,p in d.items():mixed[x]=mixed.get(x,F(0))+p/16
            mm=metrics(mixed);COUNTS["group_mixtures"]+=1
            rep=reported[policy][g]
            for k,v in mm.items():eq(v,Q(rep[k]),"independent mixed risk "+policy+"/"+g+"/"+k)
            eq(terms,rep["mixture_input_terms"],"retained atom count")
            eq(len(mixed),rep["mixture_atoms"],"pooled unique atom count")
            for k in mm:
                average=sum((d[k] for d in one),F(0))/16
                eq(average,Q(perworld[policy][g][k]),"original per-root metric average")
            allmix[policy][g]=mm
    eq(COUNTS["root_distributions"],192,"complete192 retained root distributions")
    eq(COUNTS["stored_risk_atoms"],756,"complete756 stored atoms")
    return allmix

def audit_authority(inputs,raw,r):
    manifest=inputs["PG3_MANIFEST.json"];complete=inputs["PG3_COMPLETE.json"]
    owner=inputs["PG3_OWNER_RESULT.json"];started=inputs["PG3_STARTED.json"]
    eq(complete["results"],ident(raw["PG3_RESULTS.json"]),"COMPLETE/result full bytes")
    eq(complete["manifest"],ident(raw["PG3_MANIFEST.json"]),"COMPLETE/manifest full bytes")
    eq(manifest["files"]["RESULTS.json"],complete["results"],"manifest/result")
    for name in ("CHECKPOINT_IDENTITIES.json","NUMERIC_PROFILE_BEFORE.json","NUMERIC_PROFILE_AFTER.json",
                 "STAGE_A_LINK.json","STARTED.json","QUALIFICATION_BINDING.json"):
        eq(manifest["files"][name],ident(raw["PG3_"+name]),"manifest/support "+name)
    eq(r["status"],"COMPLETE_ACTUAL_PG3_POINTS","completed PG3 result")
    eq(complete["status"],r["status"],"complete/result status")
    eq(owner["status"],"CHILD_SUCCEEDED","observed owner success")
    need(owner["exit_code"]==0 and owner["reaped"] is True and owner["stage"]=="B","owned original child reaped")
    eq(owner["child_pid"],started["pid"],"same child PID")
    eq(owner["request"],started["request"],"same original request identity")
    eq(owner["execution_context"],r["execution_context"],"same execution context")
    eq(r["source_seal"],ident(raw["PRODUCER_SEAL.json"]),"whole original source seal")
    eq(started["source_seal"],r["source_seal"],"started/source seal")
    eq(r["protocol"],ident(raw["PRODUCER_PROTOCOL.json"]),"whole frozen economic protocol")
    seal=inputs["PRODUCER_SEAL.json"]
    for name,original in (("PRODUCER_STAGE_B.py","stage_b.py"),("PRODUCER_CONTRACT.py","matched_contract.py")):
        eq(seal["files"][original],ident(raw[name]),"same original executed source "+original)
    eq(r["counts"],complete["counts"],"all retained operation counters")
    expected={"actual_predict_returned":45198,"actual_predict_started":45198,
        "candidate_checkpoint_readbacks":2,"candidate_checkpoint_writes_completed":2,
        "candidate_value_passes":128,"candidate_value_updates":60264,"risk_distribution_passes":128,
        "original_role_reads_completed":226,"original_role_bytes":186402025,"worlds_read":32,
        "state_rows_read":15066,"baseline_risk_metric_substitutions":30132,
        "baseline_root_risk_distribution_checks":64,"original_actor_source_reads_completed":4,
        "native_calls":0,"model_training_steps":0,"solver_calls":0,"new_H_capture":0,
        "new_baseline_value_DP":0,"new_baseline_risk_DP":0}
    for key,v in expected.items():eq(r["counts"][key],v,"retained counter "+key)
    eq(inputs["PG3_NUMERIC_PROFILE_BEFORE.json"],inputs["PG3_NUMERIC_PROFILE_AFTER.json"],"profile before/after")
    eq(inputs["PG3_NUMERIC_PROFILE_BEFORE.json"],inputs["INHERITED_RUNTIME.json"],"original numeric contract")
    eq(inputs["PG3_CHECKPOINT_IDENTITIES.json"],r["checkpoint_identities"],"checkpoint identity metadata")
    for k,cp in r["checkpoint_identities"].items():
        eq(manifest["files"][f"private/candidate_{int(k):02d}.json.gz"],cp["gzip"],"bound candidate artifact")
        need(cp["only_three_Q_bias_words_editable"] is True and cp["all_other_content_unchanged"] is True,
             "producer retained support word verdict")
        eq(max(map(lambda v:abs(Q(v)),cp["actual_delta_exact"])),Q(cp["actual_Linf_exact"]),"exact stored three-bias norm")
        need(Q(cp["actual_Linf_exact"])<=F(1,16),"same original parameter box")
    eq(r["stage_a_link"],inputs["PG3_STAGE_A_LINK.json"],"retained original training/selection link")
    eq(r["stage_a_link"]["COMPLETE"],ident(raw["PG3_A_COMPLETE.json"]),"original training complete byte pin")
    for label in ("PG3_A","B4_A"):
        o=inputs[label+"_OWNER_RESULT.json"]
        need(o["status"]=="CHILD_SUCCEEDED" and o["exit_code"]==0 and o["reaped"] is True,"original A-stage owner "+label)
    need(r["production_adoption"] is False and
         r["all_state_or_individual_root_non_drop_gate"] is False,"declared research gate scope")
    return {"verdict":"SOURCE_AND_OWNER_CHAIN_CONSISTENT",
        "independent_numeric_forward_reexecution":False,
        "whole_forward_word_gates":"inherited from complete source-bound original execution; not independently recalculated here",
        "candidate_parameter_view":"identity metadata and exact reported norm audited; candidate JSON weights not decoded",
        "qualification_artifacts":"bound existing qualification identity inherited, not rerun"}
def execute(inputs,raw,risk):
    r=inputs["PG3_RESULTS.json"];b4=inputs["B4_RESULTS.json"]
    authority=audit_authority(inputs,raw,r)
    selected=r["selected_ordinals"]
    eq(selected,[4,5],"original fixed two selected PG3 points")
    eq(set(r["candidate_evaluations"]),{"4","5"},"all selected actual evaluations")
    base,bgroups,bmean=root_aggregate(r["baseline_roots_exact"])
    mix=risk_aggregate(risk,r["root_mixture_risk_metrics"],r["original_per_world_metric_means_descriptive"])
    results={};accepted=[]
    for i in selected:
        k=str(i);reported=r["candidate_evaluations"][k]
        vv,groups,mean=root_aggregate(reported["root_values_exact"])
        delta=mean-bmean
        dg={g:groups[g]-bgroups[g] for g in GROUPS}
        dc={g:mix[k][g]["lower_CVaR_5_percent"]-mix["A"][g]["lower_CVaR_5_percent"] for g in GROUPS}
        de={g:mix[k][g]["expected_shortfall_at_zero"]-mix["A"][g]["expected_shortfall_at_zero"] for g in GROUPS}
        eq(delta,Q(reported["delta_J_exact"]),"exact primary gain "+k)
        for g in GROUPS:
            eq(dg[g],Q(reported["group_primary_delta_exact"][g]),"exact primary group "+k+"/"+g)
            eq(dc[g],Q(reported["group_legacy_CVaR_delta_exact"][g]),"exact CVaR change "+k+"/"+g)
            eq(de[g],Q(reported["group_legacy_shortfall_delta_exact"][g]),"exact ES0 change "+k+"/"+g)
        gates={"evidence_complete":True,"strict_primary_mean_gain":delta>0,
            "four_group_primary_mean_non_drop":all(x>=0 for x in dg.values()),
            "four_group_legacy_CVaR_non_drop":all(x>=0 for x in dc.values()),
            "four_group_legacy_shortfall_non_increase":all(x<=0 for x in de.values())}
        eq(gates,reported["gates"],"independent five gate decisions "+k)
        decision="LOCAL_RESEARCH_ACCEPT" if all(gates.values()) else "REJECT_RETAIN_A"
        eq(decision,reported["status"],"status from recomputed gates "+k)
        if decision=="LOCAL_RESEARCH_ACCEPT":
            accepted.append((delta,Q(r["checkpoint_identities"][k]["actual_Linf_exact"]),i))
        losses={root:vv[root]-base[root] for root in ROOTS}
        results[k]={"status":decision,"gates":gates,"primary_mean":display_map({"A":bmean,"candidate":mean,"delta":delta}),
            "primary_group_changes":display_map(dg),"mixed_CVaR_changes":display_map(dc),
            "mixed_ES0_changes":display_map(de),"individual_root_negative_count":sum(v<0 for v in losses.values()),
            "individual_root_minimum_delta_exact":str(min(losses.values())),
            "reference_action_disagreements_reported":reported["reference_action_disagreements"],
            "evidence_gate_trust_scope":authority}
    accepted.sort(key=lambda x:(-x[0],x[1],x[2]))
    choice=accepted[0][2] if accepted else None
    eq(choice,r["accepted_pool_ordinal"],"final selection from five gates")
    eq(choice is None,r["PG3_is_A_alias"],"frozen final alias to original A")
    eq(b4["baseline_roots_exact"],r["baseline_roots_exact"],"B4/PG3 same64 primary baseline")
    bv,bg,bm=root_aggregate(b4["candidate_evaluations"]["4"]["root_values_exact"])
    eq(bm-bmean,Q(b4["candidate_evaluations"]["4"]["delta_J_exact"]),"independent B4 primary gain")
    for g in GROUPS:eq(bg[g]-bgroups[g],Q(b4["candidate_evaluations"]["4"]["group_primary_delta_exact"][g]),"B4 group gain")
    ca=inputs["PG3_A_COMPLETE.json"]["counts"];da=inputs["B4_A_COMPLETE.json"]["counts"]
    comparisons={"B4_primary_mean_exact":str(bm),"B4_primary_gain_exact":str(bm-bmean),
        "B4_primary_mean_approximate":float(bm),"B4_primary_gain_approximate":float(bm-bmean),
        "B4_tail_verdict_scope":"original completed B4 five-gate/192-native evidence inherited; this audit does not recompute B4 risk distributions",
        "PG3_training_counts":ca,"direct12_reference_counts":da,
        "PG3_StageB_counts":r["counts"],"direct12_StageB_counts":b4["counts"],
        "PG3_StageA_science_wall":inputs["PG3_A_COMPLETE.json"]["scientific_acceptance_elapsed_seconds"],
        "PG3_StageB_science_wall":r["scientific_wall_seconds"],
        "direct12_StageA_science_wall":inputs["B4_A_COMPLETE.json"]["scientific_acceptance_elapsed_seconds"],
        "direct12_StageB_science_wall":b4["scientific_wall_seconds"],
        "same_search_set":False,"same_candidate_selection_and_actual_gates":True,
        "equal_compute_budget_claim":False,"best_gradient_method_claim":False}
    return {"status":"PASS_INDEPENDENT_EXISTING_OUTPUT_AGGREGATION","counts":dict(COUNTS),
       "candidate_evaluations_recomputed":results,"accepted_pool_ordinal_recomputed":choice,
       "retain_original_A_under_frozen_protocol":choice is None,
       "rollback_scope":"REJECT_RETAIN_A/alias decision only. Source wrote separate candidate files; this evidence is not an inverse edit or whole-artifact rollback of a production pointer.",
       "native_rollback_performed_by_this_audit":False,"whole_forward_replay_performed":False,
       "source_bound_authority":authority,"cost_and_target_comparison":comparisons,
       "data_scope":"same exposed32 development worlds and two fixed evaluation laws; no new holdout"}

def write(path,obj):
    b=canonical(obj)+b"\n"
    with path.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
    return ident(b)
def main():
    p=argparse.ArgumentParser();p.add_argument("--inputs",type=Path,required=True)
    p.add_argument("--pins",type=Path,required=True);p.add_argument("--pins-bytes",type=int,required=True)
    p.add_argument("--pins-sha256",required=True);p.add_argument("--output",type=Path,required=True)
    a=p.parse_args();start=time.monotonic();cpu=time.process_time()
    cfgraw=read(a.pins,{"bytes":a.pins_bytes,"sha256":a.pins_sha256})
    cfg=parse(cfgraw)
    os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
    resource.setrlimit(resource.RLIMIT_AS,(256*1024**2,)*2)
    resource.setrlimit(resource.RLIMIT_CPU,(15,)*2)
    def deadline(*_):raise TimeoutError("independent arithmetic audit wall bound")
    signal.signal(signal.SIGALRM,deadline);signal.alarm(30)
    os.umask(0o077);a.output.mkdir(mode=0o700,parents=False,exist_ok=False)
    write(a.output/"STARTED.json",{"source":ident(Path(__file__).read_bytes()),"input_pins":ident(cfgraw),
        "pid":os.getpid(),"affinity":sorted(os.sched_getaffinity(0)),
        "bounds":{"AS":256*1024**2,"CPU":15,"alarm":30},"new_model_DP_solver_native":0})
    try:
        raw={n:read(a.inputs/n,pin) for n,pin in cfg["files"].items()}
        inputs={n:parse(b) for n,b in raw.items() if n.endswith(".json")}
        eq(ident(raw["PG3_RESULTS.json"]),cfg["original_result_pin"],"fixed original result identity")
        b64=raw["PG3_ROOT_RISK.json.gz.b64"].removesuffix(b"\n")
        gz=base64.b64decode(b64,validate=True)
        eq(base64.b64encode(gz),b64,"canonical byte transport")
        eq(ident(gz),cfg["decoded_risk"],"original compressed complete risk output")
        eq(inputs["PG3_MANIFEST.json"]["files"]["private/ROOT_RISK_DISTRIBUTIONS.json.gz"],
           cfg["decoded_risk"],"risk output manifest binding")
        with gzip.GzipFile(fileobj=io.BytesIO(gz)) as f:logical=f.read(2*1024**2+1)
        need(len(logical)<=2*1024**2,"bounded complete retained root-risk JSON")
        risk=parse(logical)
        result=execute(inputs,raw,risk)
        result.update(counts=dict(COUNTS),source=ident(Path(__file__).read_bytes()),
          input_pins=ident(cfgraw),read_inputs={n:ident(b) for n,b in raw.items()},
          original_risk_gzip=cfg["decoded_risk"],decoded_risk_json=ident(logical),
          wall_seconds=time.monotonic()-start,CPU_seconds=time.process_time()-cpu,
          actual_array_forward_DP_solver_native_calls=0)
        rp=write(a.output/"RESULTS.json",result)
        cp=write(a.output/"COMPLETE.json",{"status":result["status"],"results":rp,
           "source":result["source"],"input_pins":result["input_pins"],"counts":result["counts"]})
        print(json.dumps({"status":result["status"],"results":rp,"complete":cp,
              "counts":result["counts"],"wall_seconds":result["wall_seconds"]}),flush=True)
    except BaseException as e:
        try:write(a.output/"FAILURE.json",{"error":type(e).__name__,"message":str(e),
            "traceback":traceback.format_exc(),"counts":dict(COUNTS),"no_retry":True})
        except BaseException:pass
        raise
    finally:signal.alarm(0)
if __name__=="__main__":main()
