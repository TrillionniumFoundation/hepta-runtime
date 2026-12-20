"""One fixed16 posthoc 2x2x2 attribution. Six new original Actor cells; cached endpoints."""
from pathlib import Path
from fractions import Fraction as F
import gzip,io,json,os,resource,signal,sys,time,traceback,zipfile
from attribution_core import ARMS,NEW_ARMS,FACTORS,canonical,need,unpair,pair,attribution,audit_pair,verify_crossover
from support import ROOT,THREAD_KEYS,sha,validate_bindings,write_once,read_world,baseline_cache
for _k in THREAD_KEYS:os.environ[_k]="1"
from pinned_parent_death_guard import install

LIMITS={"cpu_seconds":120,"wall_seconds":180,"worker_wall_seconds":150,"owner_wait_seconds":195,
        "address_space_bytes":2147483648,"worker_rss_bytes":536870912,"output_bytes":134217728,
        "minimum_free_disk_bytes":536870912,"Actor_predictions":37182,"DP_passes":192,
        "DP_state_updates":74364,"worlds":16,"states":6197}
def delta_summary(values,baseline):
    ds=[a-b for a,b in zip(values,baseline)]
    return {"negative":sum(d<0 for d in ds),"zero":sum(d==0 for d in ds),"positive":sum(d>0 for d in ds),
            "minimum":min(ds),"maximum":max(ds)}
def signal_stop(_a,_b):raise RuntimeError("worker stopped; no further scientific calls")
def main():
    supervisor=int(sys.argv[1]);need(os.getppid()==supervisor,"original live supervisor");parent_guard=install(supervisor)
    resource.setrlimit(resource.RLIMIT_CPU,(119,120));resource.setrlimit(resource.RLIMIT_AS,(2147483648,2147483648))
    resource.setrlimit(resource.RLIMIT_FSIZE,(134217728,134217728));signal.alarm(150)
    signal.signal(signal.SIGTERM,signal_stop)
    p,binding=validate_bindings();need(p["limits"]==LIMITS,"all fixed operation and resource limits")
    start=time.monotonic();cpu=time.process_time()
    c={k:0 for k in ("RNG_calls","entropy_calls","new_worlds","new_laws","Oracle_instances","context_policy_instances",
       "optimizer_calls","gradient_steps","parameter_edits_during_execution","actor_source_reads","original_actor_AST_loads",
       "Actor_instances_started","Actor_instances_completed","Actor_predictions_started","Actor_predictions_completed",
       "metadata_worlds_verified_before_science","execution_world_input_reads","cached_action_mask_rows",
       "worlds_completed","states_total","attribution_world_law_states","dividend_values","shapley_values")}
    reports=[];current_world=current_arm=current_law=None;partial=[]
    write_once(ROOT/"run/STARTED.json",{"event_key":p["event_key"],"bindings":binding,"counts":dict(c),
              "parent_guard":parent_guard,"posthoc":True,"no_retry":True})
    try:
        from observe_runtime import actual
        expected=json.loads((ROOT/"NUMERIC_PROFILE.json").read_bytes())
        need(set(expected["affinity"])<=set(os.sched_getaffinity(0)),"frozen affinity available")
        os.sched_setaffinity(0,expected["affinity"])
        observed,guard,np=actual();need(canonical(observed)==canonical(expected),"original numeric profile before Actor")
        original_profile=json.loads((ROOT/"inputs/ORIGINAL_NUMERIC_PROFILE.json").read_bytes())
        need(canonical({k:v for k,v in original_profile.items() if k not in ("rng_contract","scope")})==canonical(expected),
             "cached endpoints share same numerical contract")
        old_protocol=json.loads((ROOT/"inputs/ORIGINAL_PROTOCOL.json").read_bytes())
        old_result=json.loads((ROOT/"inputs/ORIGINAL_RESULT.json").read_bytes())
        old_supervisor=json.loads((ROOT/"inputs/ORIGINAL_SUPERVISOR_RESULT.json").read_bytes())
        need(old_supervisor["status"]=="COMPLETE" and old_supervisor["exit_code"]==0 and
             old_supervisor["worker_result_sha256"]==sha((ROOT/"inputs/ORIGINAL_RESULT.json").read_bytes()),"original completed baseline event")
        need(old_result["arms"]==["parent","reference","r3","accepted_lp"],"known original endpoint identity roster")
        roster=json.loads((ROOT/"CANDIDATES.json").read_bytes())
        need(set(roster["arms"])==set(ARMS) and roster["new_arms"]==list(NEW_ARMS),"all eight frozen cells")
        models={}
        for bits,rec in roster["arms"].items():
            raw=Path(rec["artifact"]["path"]).read_bytes()
            need(sha(raw)==rec["artifact"]["sha256"] and len(raw)==rec["artifact"]["bytes"],"candidate bytes")
            models[bits]=json.loads(gzip.decompress(raw))
        audit_pair(models["000"],models["111"])
        for bits in ARMS:verify_crossover(models["000"],models["111"],models[bits],bits)
        for bits,label in (("000","parent"),("111","reference")):
            need(roster["arms"][bits]["artifact"]["sha256"]==old_protocol["models"][label]["sha256"] and
                 roster["arms"][bits]["cached_original_arm"]==label,"original endpoint parameter SHA")
        original_manifest=json.loads((ROOT/"inputs/ORIGINAL_OUTPUT_MANIFEST.json").read_bytes())
        ib=json.loads((ROOT/"INPUT_BINDINGS.json").read_bytes())
        with zipfile.ZipFile(ib["archive"]["path"]) as z:
            for rec in ib["provenance"]:
                raw=Path(rec["path"]).read_bytes()
                need(z.read(rec["archive_member"])==raw,"source/profile/inputs byte-exact original archive")
            for rec in ib["files"]:
                raw=Path(rec["path"]).read_bytes()
                need(original_manifest["files"][rec["original_manifest_key"]]=={"bytes":len(raw),"sha256":sha(raw)},
                     "original all-state output identity")
        for wi in range(16):
            _,_,receipt=read_world(wi);c["metadata_worlds_verified_before_science"]+=1
        need(c["metadata_worlds_verified_before_science"]==16,"all metadata checked before new Actor")
        write_once(ROOT/"run/BEFORE_ANY_ACTOR.json",{"counts":dict(c),"model_artifacts":{a:r["artifact"] for a,r in roster["arms"].items()},
             "all_worlds_preverified":True,"profile_sha256":sha((ROOT/"NUMERIC_PROFILE.json").read_bytes())})
        from actor_loader import load_actor
        from fixed_value_core import prepare_law,verify_baseline,evaluate
        source_pins=json.loads((ROOT/"ACTOR_SOURCE_PINS.json").read_bytes())
        Actor=load_actor(np,ROOT/"inputs/original_sources",source_pins,c)
        actors={}
        for arm in NEW_ARMS:
            c["Actor_instances_started"]+=1;actors[arm]=Actor(models[arm]);c["Actor_instances_completed"]+=1
        for wi in range(16):
            current_world=wi;guard.check();path,data,receipt=read_world(wi);c["execution_world_input_reads"]+=1
            n=len(data["states"]);root=data["root"];masks=data["masks"]
            saved=json.loads(gzip.decompress((path/"ALL_EXACT_VALUES.json.gz").read_bytes()))
            baseline_actions={bits:baseline_cache(np,path,label,masks,n,c) for bits,label in (("000","parent"),("111","reference"))}
            laws={};values={};actions=dict(baseline_actions)
            for lname in ("learned","independent"):
                law=prepare_law(data["raw_laws"][lname],data["states"],masks,c);laws[lname]=law;values[lname]={}
                for bits,label in (("000","parent"),("111","reference")):
                    vv=[unpair(x) for x in saved["values"][lname][label]]
                    need(len(vv)==n,"complete original exact endpoint values")
                    verify_baseline(law,baseline_actions[bits],vv,c);values[lname][bits]=vv
            for arm in NEW_ARMS:
                current_arm=arm;current_law=None;partial=[]
                write_once(ROOT/"run"/("BEFORE_FORWARD_"+format(wi,"02d")+"_"+arm+".json"),
                           {"world":wi,"arm":arm,"states":n,"counts":dict(c)})
                for state in data["states"]:
                    need(c["Actor_predictions_started"]<37182,"pre-call fixed prediction cap")
                    if c["Actor_predictions_started"]%64==0:guard.check()
                    c["Actor_predictions_started"]+=1;pred=actors[arm].predict(data["public"],state);c["Actor_predictions_completed"]+=1
                    need(set(pred)=={"q","belief","logit","mass","bank"},"complete original prediction")
                    partial.append(pred)
                arrays={name:np.asarray([r[name] for r in partial],dtype=np.float64) for name in ("q","belief","logit","mass","bank")}
                need(all(np.isfinite(a).all() for a in arrays.values()),"finite original forward")
                need(arrays["q"].shape==(n,6) and arrays["belief"].shape==arrays["logit"].shape==(n,) and
                     arrays["mass"].shape==(n,33) and arrays["bank"].shape==(n,9),"complete fixed Actor output axes")
                need(np.array_equal(arrays["q"][:,0],np.zeros(n)) and
                     np.array_equal(arrays["q"][:,4],1-2*arrays["belief"]) and
                     np.array_equal(arrays["q"][:,5],2*arrays["belief"]-1),"unchanged terminal decoder")
                legal=np.asarray(masks,dtype=bool)
                selected=np.argmax(np.where(legal,arrays["q"],-np.inf),axis=1).astype(np.int64)
                actions[arm]=selected.tolist();buf=io.BytesIO()
                np.savez_compressed(buf,**arrays,actions=selected,legal_masks=legal)
                prefix=ROOT/"run/private"/("world_"+format(wi,"02d"))
                write_once(prefix/(arm+"_ORIGINAL_FORWARD.npz"),buf.getvalue());partial=[]
                for lname in ("learned","independent"):
                    current_law=lname
                    need(c.get("fresh_value_passes",0)<192 and c.get("fresh_value_updates",0)+n<=74364,"pre-call new DP cap")
                    write_once(ROOT/"run"/("BEFORE_DP_"+format(wi,"02d")+"_"+arm+"_"+lname+".json"),
                               {"world":wi,"arm":arm,"law":lname,"counts":dict(c)})
                    values[lname][arm]=evaluate(laws[lname],actions[arm],c,192,74364)
            world_report={"world":wi,"split":receipt["split"],"split_index":receipt["index"],"states":n,"root":root,
                          "state_order_sha256":receipt["state_order_sha256"],"laws":{}}
            detailed={"world":wi,"split":receipt["split"],"split_index":receipt["index"],"root":root,
                      "state_order_sha256":receipt["state_order_sha256"],"law_results":{}}
            for lname in ("learned","independent"):
                vals=values[lname];divs={t:[] for t in ARMS[1:]};phis={f:[] for f in FACTORS}
                for i in range(n):
                    ds,ps=attribution({a:vals[a][i] for a in ARMS})
                    c["attribution_world_law_states"]+=1;c["dividend_values"]+=7;c["shapley_values"]+=3
                    for t,v in ds.items():divs[t].append(v)
                    for f,v in ps.items():phis[f].append(v)
                world_report["laws"][lname]={
                    "root_values":{a:vals[a][root] for a in ARMS},
                    "root_dividends":{t:v[root] for t,v in divs.items()},
                    "root_shapley":{f:v[root] for f,v in phis.items()},
                    "all_state_vs_parent":{a:delta_summary(vals[a],vals["000"]) for a in ARMS},
                    "all_state_vs_reference":{a:delta_summary(vals[a],vals["111"]) for a in ARMS},
                    "all_state_shapley":{f:{"negative":sum(x<0 for x in v),"zero":sum(x==0 for x in v),
                       "positive":sum(x>0 for x in v),"minimum":min(v),"maximum":max(v),"sum":sum(v,F(0))} for f,v in phis.items()},
                    "action_changes_vs_parent":{a:sum(x!=y for x,y in zip(actions[a],actions["000"])) for a in ARMS},
                    "action_changes_vs_reference":{a:sum(x!=y for x,y in zip(actions[a],actions["111"])) for a in ARMS}}
                detailed["law_results"][lname]={
                    "values":{a:[pair(x) for x in vals[a]] for a in ARMS},
                    "dividends":{t:[pair(x) for x in v] for t,v in divs.items()},
                    "shapley":{f:[pair(x) for x in v] for f,v in phis.items()},
                    "baseline_values_imported_not_recomputed":["000","111"]}
            prefix=ROOT/"run/private"/("world_"+format(wi,"02d"))
            write_once(prefix/"FACTORIAL_EXACT_VALUES_AND_ATTRIBUTION.private.json.gz",gzip.compress(canonical(detailed),mtime=0))
            c["worlds_completed"]+=1;c["states_total"]+=n
            write_once(ROOT/"run"/("WORLD_"+format(wi,"02d")+"_COMPLETE.json"),world_report);reports.append(world_report)
            current_world=current_arm=current_law=None
        expected_counts={"worlds_completed":16,"states_total":6197,"metadata_worlds_verified_before_science":16,
            "execution_world_input_reads":16,"Actor_instances_started":6,"Actor_instances_completed":6,
            "Actor_predictions_started":37182,"Actor_predictions_completed":37182,"fresh_value_passes":192,
            "fresh_value_updates":74364,"cached_action_mask_rows":12394,"baseline_residual_rows":24788,
            "law_graphs_validated":32,"all_action_edges_validated":13248,"attribution_world_law_states":12394,
            "dividend_values":86758,"shapley_values":37182,"actor_source_reads":3,"original_actor_AST_loads":1}
        for k,v in expected_counts.items():need(c[k]==v,"exact final count "+k)
        for k in ("RNG_calls","entropy_calls","new_worlds","new_laws","Oracle_instances","context_policy_instances",
                  "optimizer_calls","gradient_steps","parameter_edits_during_execution"):need(c[k]==0,"forbidden call "+k)
        aggregates={}
        for split in ("iid","ood"):
            group=[w for w in reports if w["split"]==split];need(len(group)==8,"eight original worlds per endpoint")
            for lname in ("learned","independent"):
                rows=[w["laws"][lname] for w in group];armstats={}
                for arm in ARMS:
                    roots=[r["root_values"][arm] for r in rows];ds=[r["root_values"][arm]-r["root_values"]["000"] for r in rows]
                    armstats[arm]={"mean_root_value":sum(roots,F(0))/8,"mean_root_delta_vs_parent":sum(ds,F(0))/8,
                        "negative_worlds":sum(d<0 for d in ds),"equal_worlds":sum(d==0 for d in ds),"positive_worlds":sum(d>0 for d in ds),
                        "worst_root_delta_vs_parent":min(ds),"best_root_delta_vs_parent":max(ds)}
                aggregates[split+"/"+lname]={"n_worlds":8,"arms":armstats,
                    "mean_root_dividends":{t:sum((r["root_dividends"][t] for r in rows),F(0))/8 for t in ARMS[1:]},
                    "mean_root_shapley":{f:sum((r["root_shapley"][f] for r in rows),F(0))/8 for f in FACTORS}}
        observed_end,_,_=actual();need(canonical(observed_end)==canonical(expected),"numeric environment unchanged")
        _,after=validate_bindings();need(after==binding,"all original identities unchanged")
        guard.check()
        result={"status":"COMPLETE_PENDING_SUPERVISOR","event_key":p["event_key"],"posthoc":True,"quality_admission":False,
            "counts":c,"aggregate":aggregates,"worlds":reports,"bindings_before":binding,"bindings_after":after,
            "inner_wall_seconds":time.monotonic()-start,"inner_cpu_seconds":time.process_time()-cpu,
            "scope":"Fixed16 exposed simulations; 3 selected parameter blocks; all8 cells; exact parent-anchored dividends and Shapley.",
            "not_claimed":["fresh generalization","independent mechanisms","training causality","production improvement",
                           "new candidate selection","independent samples for states or the two laws"]}
        write_once(ROOT/"run/RESULT.json",result)
        files={}
        for f in sorted((ROOT/"run").rglob("*")):
            if f.is_file():files[str(f.relative_to(ROOT/"run"))]={"bytes":f.stat().st_size,"sha256":sha(f.read_bytes())}
        write_once(ROOT/"run/MANIFEST.json",{"files":files,"self_excluded":True})
        signal.alarm(0)
        print(json.dumps({"status":result["status"],"counts":c},sort_keys=True));return 0
    except BaseException as err:
        if partial:
            try:write_once(ROOT/"run/private/PARTIAL_CURRENT_FORWARD.json.gz",gzip.compress(canonical(
                {"world":current_world,"arm":current_arm,"law":current_law,"predictions":partial,"incomplete":True}),mtime=0))
            except BaseException:pass
        write_once(ROOT/"run/FAILURE.json",{"status":"INCOMPLETE","world":current_world,"arm":current_arm,"law":current_law,
            "type":type(err).__name__,"message":str(err)[:4096],"traceback":traceback.format_exc()[-12000:],
            "counts":dict(c),"no_retry":True})
        raise
if __name__=="__main__":raise SystemExit(main())

