"""Single exposed-world oracle diagnostic. No fit, no new checkpoint, no new test."""
import argparse, gzip, hashlib, importlib.util, json, math, resource, struct, sys, time
from fractions import Fraction as F
from pathlib import Path
TERMINAL=(0,4,5)
def sha(b): return hashlib.sha256(b).hexdigest()
def need(x,m):
    if not x: raise ValueError(m)
def save(p,x):
    with p.open("x") as f: json.dump(x,f,ensure_ascii=False,sort_keys=True,indent=2);f.write("\n")
def summary(v,ids):
    return dict(states=len(ids),positive=sum(v[i]>0 for i in ids),negative=sum(v[i]<0 for i in ids),
                zero=sum(v[i]==0 for i in ids),min_exact=str(min(v[i] for i in ids)),
                max_exact=str(max(v[i] for i in ids)),positive_states=[i for i in ids if v[i]>0],
                negative_states=[i for i in ids if v[i]<0])
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--protocol",required=True);ap.add_argument("--out",required=True);a=ap.parse_args()
    pp=Path(a.protocol).resolve();p=json.loads(pp.read_text());out=Path(a.out).resolve();out.mkdir(parents=True,exist_ok=False)
    t0=time.perf_counter_ns();c0=time.process_time_ns()
    counts=dict(new_Actor_calls=0,new_head_forwards=0,new_weight_candidates=0,new_gradient_steps=0,new_test_worlds=0,
                optimal_DP_passes=0,optimal_DP_state_updates=0,optimal_DP_action_rows=0,optimal_DP_edge_terms=0)
    try:
        need(sha(Path(__file__).read_bytes())==p["sources"]["diagnose.py"],"source frozen")
        save(out/"STARTED.json",dict(protocol_sha256=sha(pp.read_bytes()),python=sys.version))
        raw={}
        for role,z in p["inputs"].items():
            b=(pp.parent/z["path"]).read_bytes()
            need(len(b)==z["bytes"] and sha(b)==z["sha256"],"input "+role);raw[role]=b
        w=json.loads(gzip.decompress(raw["world"]));states=w["states"];masks=w["masks"];n=len(states);root=w["root"]
        need(n==319 and root==0,"world extent");ids=list(range(n));deadline=[i for i,s in enumerate(states) if s["tick"]==6]
        need(len(deadline)==196,"deadline extent")
        need([sum(m[a] for m in masks) for a in range(6)]==[319,123,69,24,319,319],"legal extent")
        prior=json.loads(raw["bridge_result"])
        need(prior["scientific_completed"] and prior["full_Actor_calls"]==957,"cached Actor provenance")
        need(prior["candidate"]["same_as_prior_quarantined_e6"],"e6 alias")
        models={a:json.loads(gzip.decompress(raw[a+"_checkpoint"])) for a in ("parent","r3","e6")}
        rows={};acts={}
        for arm in models:
            m=json.loads(json.dumps(models[arm]));m["network"]["w2"][:3]=models["r3"]["network"]["w2"][:3]
            m["network"]["b2"][:3]=models["r3"]["network"]["b2"][:3];need(m==models["r3"],"non-Q literals")
            b=raw[arm+"_forward"];need(len(b)==n*50*8,"forward bytes")
            vals=struct.unpack("<"+str(n*50)+"d",b);need(all(math.isfinite(x) for x in vals),"finite forward")
            rows[arm]=[vals[i*50:(i+1)*50] for i in ids];acts[arm]=list(raw[arm+"_actions"])
            need(len(acts[arm])==n,"actions extent");need(raw[arm+"_hidden"]==raw["parent_hidden"],"hidden exact")
            for i in ids:
                need(acts[arm][i]==max((a for a in range(6) if masks[i][a]),key=lambda a:rows[arm][i][a]),"native tie and mask")
        for arm in rows:
            for i in ids:
                for j in (0,4,5,*range(6,50)):
                    need(struct.pack("<d",rows[arm][i][j])==struct.pack("<d",rows["parent"][i][j]),"fixed output bits")
        bars=[max((a for a in TERMINAL if masks[i][a]),key=lambda a:rows["parent"][i][a]) for i in ids]
        sp=importlib.util.spec_from_file_location("frozen_original_value",pp.parent/p["inputs"]["value_core"]["path"])
        core=importlib.util.module_from_spec(sp);sp.loader.exec_module(core)
        exact={};reports={}
        for ln in ("independent","learned"):
            law=core.prepare_law(w["raw_laws"][ln],states,masks,counts)
            old=json.loads(raw["saved_"+ln])["values"];base={}
            for arm,key in (("parent","parent"),("r3","reference_r3"),("e6","candidate")):
                base[arm]=list(map(F,old[key]));core.verify_baseline(law,acts[arm],base[arm],counts)
            oracle={}
            for kind in ("full","restricted"):
                v=[F(0)]*n;pol=[0]*n;opts=[None]*n;qsaved=[None]*n;counts["optimal_DP_passes"]+=1
                for i in range(n-1,-1,-1):
                    counts["optimal_DP_state_updates"]+=1
                    allowed=[a for a in range(6) if masks[i][a] and (kind=="full" or a in (1,2,3) or a==bars[i])]
                    qs={}
                    for a in allowed:
                        counts["optimal_DP_action_rows"]+=1
                        if a in TERMINAL: qs[a]=law["rewards"][i][a]
                        else:
                            es=law["edges"][i][a];counts["optimal_DP_edge_terms"]+=len(es)
                            qs[a]=sum((pr*(v[ch]-fee) for pr,ch,fee in es),F(0))
                    v[i]=max(qs.values());opts[i]=[a for a in allowed if qs[a]==v[i]];pol[i]=min(opts[i])
                    qsaved[i]={str(a):str(q) for a,q in qs.items()}
                core.verify_baseline(law,pol,v,counts)
                oracle[kind]=dict(values=v,policy=pol,optimal_actions=opts,q_exact=qsaved)
            star=oracle["full"]["values"];dagger=oracle["restricted"]["values"]
            loss=[star[i]-dagger[i] for i in ids];need(all(x>=0 for x in loss),"restricted upper")
            gaps={a:[dagger[i]-v[i] for i in ids] for a,v in base.items()}
            for arm,gap in gaps.items():
                need(all(x>=0 for x in gap),"baseline belongs to restricted class")
                need(all(star[i]-base[arm][i]==loss[i]+gap[i] for i in ids),"gap decomposition")
            reports[ln]=dict(full_root_exact=str(star[root]),full_root_float=float(star[root]),
                restricted_root_exact=str(dagger[root]),restricted_root_float=float(dagger[root]),
                root_fixed_terminal_loss_exact=str(loss[root]),root_fixed_terminal_loss_float=float(loss[root]),
                fixed_terminal_loss=summary(loss,ids),deadline_fixed_terminal_loss=summary(loss,deadline),
                baselines={a:dict(root_value_exact=str(v[root]),root_value_float=float(v[root]),
                    root_Q147_gap_exact=str(gaps[a][root]),root_Q147_gap_float=float(gaps[a][root]),
                    Q147_gap=summary(gaps[a],ids),deadline_Q147_gap=summary(gaps[a],deadline),
                    root_Q147_gain_excluded=gaps[a][root]==0,
                    all_state_Q147_gain_excluded=all(x==0 for x in gaps[a])) for a,v in base.items()})
            exact[ln]=dict(baseline_values={a:list(map(str,v)) for a,v in base.items()},
                oracle={k:dict(values=list(map(str,z["values"])),policy=z["policy"],
                    optimal_actions=z["optimal_actions"],q_exact=z["q_exact"]) for k,z in oracle.items()},
                fixed_terminal_loss=list(map(str,loss)),Q147_gap={a:list(map(str,v)) for a,v in gaps.items()})
        cross={}
        for k in ("full","restricted"):
            sets=[sorted(set(exact["independent"]["oracle"][k]["optimal_actions"][i])&
                         set(exact["learned"]["oracle"][k]["optimal_actions"][i])) for i in ids]
            cross[k]=dict(sets=sets,empty_states=[i for i,g in enumerate(sets) if not g],
                          root_common_actions=sets[root],shared_parameter_realizability_proved=False)
        need(counts["optimal_DP_passes"]==4 and counts["optimal_DP_state_updates"]==1276,"DP budget")
        save(out/"EXACT_ROWS.json",dict(states=n,root=root,terminal_best_actions=bars,cached_actions=acts,
                                       laws=exact,cross_law_optimal_sets=cross))
        result=dict(status="DIAGNOSTIC_COMPLETE",case_id=p["case_id"],already_exposed_train=True,new_holdout=False,
            deployment_admission=False,counts=counts,laws=reports,protocol_sha256=sha(pp.read_bytes()),
            cross_law_optimal_sets={k:{a:b for a,b in v.items() if a!="sets"} for k,v in cross.items()})
        for role,z in p["inputs"].items():need(sha((pp.parent/z["path"]).read_bytes())==z["sha256"],"input unchanged "+role)
        result.update(cpu_ns=time.process_time_ns()-c0,wall_ns=time.perf_counter_ns()-t0,maxrss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
        save(out/"RESULT.json",result)
        save(out/"OUTPUT_MANIFEST.json",[dict(path=x.name,bytes=x.stat().st_size,sha256=sha(x.read_bytes())) for x in sorted(out.iterdir()) if x.is_file()])
        print(json.dumps(dict(status=result["status"],cpu_ns=result["cpu_ns"],wall_ns=result["wall_ns"])))
    except BaseException as e:
        save(out/"FAILED.json",dict(error=repr(e),counts=counts,cpu_ns=time.process_time_ns()-c0,wall_ns=time.perf_counter_ns()-t0));raise
if __name__=="__main__": main()


